package webhooks

import (
	"container/list"
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ucp/signing"
	"github.com/abcubed3/ucp-ap2-go/ucp/telemetry"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport"
)

const (
	defaultDedupCap       = 1024
	defaultDedupLeaseTTL  = 30 * time.Second
	defaultDedupRecordTTL = 24 * time.Hour
)

// ErrDeduplicationInFlight indicates another worker or replica currently holds
// the active processing lease for this webhook event.
var ErrDeduplicationInFlight = errors.New("webhooks: event processing in flight")

// EventLease represents an exclusive processing lease for a single webhook event.
type EventLease interface {
	MarkProcessed(ctx context.Context, ttl time.Duration) error
	Release(ctx context.Context) error
}

// DeduplicationStore coordinates atomic event-level deduplication across
// concurrent deliveries and multiple receiver instances.
type DeduplicationStore interface {
	TryAcquire(ctx context.Context, scope, eventID string, leaseTTL time.Duration) (lease EventLease, acquired bool, err error)
}

// HandlerFunc processes a verified, deduplicated inbound webhook [Event].
type HandlerFunc func(ctx context.Context, event Event) error

// ReceiverOption configures a webhook receiver [http.Handler].
type ReceiverOption func(*receiver)

// WithKeyResolver sets the [signing.KeyResolver] used to verify RFC 9421 signatures.
func WithKeyResolver(resolver signing.KeyResolver) ReceiverOption {
	return func(r *receiver) { r.resolver = resolver }
}

// WithPublicKey sets a single static P-256 verification key for inbound webhooks.
func WithPublicKey(pub *ecdsa.PublicKey) ReceiverOption {
	return func(r *receiver) { r.publicKey = pub }
}

// WithReceiverClock overrides the clock used for 5m created-window enforcement
// and telemetry timing.
func WithReceiverClock(clock func() time.Time) ReceiverOption {
	return func(r *receiver) {
		if clock != nil {
			r.clock = clock
		}
	}
}

// WithMaxSignatureAge sets the maximum age of the RFC 9421 created timestamp
// (default 5m).
func WithMaxSignatureAge(d time.Duration) ReceiverOption {
	return func(r *receiver) {
		if d > 0 {
			r.maxAge = d
		}
	}
}

// WithClockSkew sets the allowed clock skew around the created timestamp.
func WithClockSkew(d time.Duration) ReceiverOption {
	return func(r *receiver) {
		if d >= 0 {
			r.clockSkew = d
			r.hasClockSkew = true
		}
	}
}

// WithReceiverTelemetryHook attaches a [telemetry.Hook] to receive inbound webhook events.
func WithReceiverTelemetryHook(hook telemetry.Hook) ReceiverOption {
	return func(r *receiver) { r.hook = telemetry.Safe(hook) }
}

// WithMaxBodyBytes caps inbound webhook request body sizes (default 1 MiB).
func WithMaxBodyBytes(n int64) ReceiverOption {
	return func(r *receiver) {
		if n > 0 {
			r.maxBodyBytes = n
		}
	}
}

// WithDeduplicationCap configures the bounded LRU capacity for EventID
// deduplication (0 disables default in-memory deduplication; default 1024).
func WithDeduplicationCap(n int) ReceiverOption {
	return func(r *receiver) {
		if n >= 0 {
			r.dedupCap = n
		}
	}
}

// WithDeduplicationStore configures a custom [DeduplicationStore] (such as a
// shared Redis or SQL store) for cross-instance webhook deduplication.
func WithDeduplicationStore(store DeduplicationStore) ReceiverOption {
	return func(r *receiver) {
		r.dedupStore = store
	}
}

type receiver struct {
	fn             HandlerFunc
	resolver       signing.KeyResolver
	publicKey      *ecdsa.PublicKey
	clock          func() time.Time
	maxAge         time.Duration
	clockSkew      time.Duration
	hasClockSkew   bool
	hook           telemetry.Hook
	maxBodyBytes   int64
	dedupCap       int
	dedupLeaseTTL  time.Duration
	dedupRecordTTL time.Duration
	dedupStore     DeduplicationStore
}

// NewReceiverHandler constructs an [http.Handler] that verifies RFC 9421
// signatures, RFC 9530 Content-Digest, Idempotency-Key == event.EventID, and
// a 5m created-timestamp window, deduplicates repeated deliveries, emits
// [telemetry.Hook.OnWebhook] events, and responds with HTTP 200 OK [Ack].
func NewReceiverHandler(fn HandlerFunc, opts ...ReceiverOption) http.Handler {
	r := &receiver{
		fn:             fn,
		clock:          time.Now,
		maxAge:         DefaultMaxSignatureAge,
		clockSkew:      signing.DefaultClockSkew,
		hook:           telemetry.Nop(),
		maxBodyBytes:   DefaultMaxBodyBytes,
		dedupCap:       defaultDedupCap,
		dedupLeaseTTL:  defaultDedupLeaseTTL,
		dedupRecordTTL: defaultDedupRecordTTL,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(r)
		}
	}
	if r.dedupStore == nil && r.dedupCap > 0 {
		r.dedupStore = newMemoryDeduplicationStore(r.dedupCap, r.clock)
	}
	return r
}

func (r *receiver) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	start := r.clock()
	ctx := telemetry.ExtractHTTP(req.Context(), r.hook, req.Header)
	spanCtx, endSpan := telemetry.StartWebhook(ctx, r.hook, "inbound", "")
	if spanCtx != req.Context() {
		req = req.WithContext(spanCtx)
	}
	ev := telemetry.WebhookEvent{
		Direction: "inbound",
		Attempt:   1,
	}
	defer func() {
		ev.Duration = r.clock().Sub(start)
		endSpan(ev)
	}()

	if req.Method != http.MethodPost {
		ev.StatusCode = http.StatusMethodNotAllowed
		ev.Err = errors.New("webhooks: method not allowed")
		w.Header().Set("Allow", http.MethodPost)
		writeErrorJSON(w, http.StatusMethodNotAllowed, "method_not_allowed", "POST method required")
		return
	}

	idemKey := req.Header.Get(HeaderIdempotencyKey)
	if idemKey == "" {
		ev.StatusCode = http.StatusBadRequest
		ev.Err = ErrMissingIdempotencyKey
		writeErrorJSON(w, http.StatusBadRequest, "missing_idempotency_key", ErrMissingIdempotencyKey.Error())
		return
	}
	ev.EventID = idemKey

	required := []string{"@method", "@authority", "@path"}
	if req.URL != nil && req.URL.RawQuery != "" {
		required = append(required, "@query")
	}
	required = append(required, "content-digest", "idempotency-key")

	verifyRes, err := signing.VerifyRequest(req, signing.VerifyOptions{
		Resolver:             r.resolver,
		PublicKey:            r.publicKey,
		Clock:                r.clock,
		MaxAge:               r.maxAge,
		ClockSkew:            r.clockSkew,
		DisableClockSkew:     r.hasClockSkew && r.clockSkew == 0,
		RequiredComponents:   required,
		RequireContentDigest: true,
		MaxBodyBytes:         r.maxBodyBytes,
	})
	if err != nil {
		status := http.StatusUnauthorized
		code := "invalid_signature"
		if errors.Is(err, signing.ErrContentDigestMismatch) || errors.Is(err, signing.ErrMissingComponent) {
			status = http.StatusBadRequest
			code = "invalid_digest"
		}
		ev.StatusCode = status
		ev.Err = fmt.Errorf("%w: %w", ErrInvalidWebhookSignature, err)
		writeErrorJSON(w, status, code, ev.Err.Error())
		return
	}

	body := verifyRes.Body
	if int64(len(body)) > r.maxBodyBytes {
		ev.StatusCode = http.StatusRequestEntityTooLarge
		ev.Err = errors.New("webhooks: payload exceeds limit")
		writeErrorJSON(w, http.StatusRequestEntityTooLarge, "payload_too_large", ev.Err.Error())
		return
	}

	var event Event
	if err := json.Unmarshal(body, &event); err != nil {
		ev.StatusCode = http.StatusBadRequest
		ev.Err = fmt.Errorf("%w: %w", ErrInvalidEvent, err)
		writeErrorJSON(w, http.StatusBadRequest, "invalid_json", "invalid webhook JSON")
		return
	}
	ev.EventType = event.EventType
	if err := event.Validate(); err != nil {
		ev.StatusCode = http.StatusUnprocessableEntity
		ev.Err = err
		writeErrorJSON(w, http.StatusUnprocessableEntity, "invalid_event", err.Error())
		return
	}
	if event.EventID != idemKey {
		ev.StatusCode = http.StatusBadRequest
		ev.Err = fmt.Errorf("%w: Idempotency-Key does not match event_id", ErrInvalidEvent)
		writeErrorJSON(w, http.StatusBadRequest, "idempotency_key_mismatch", ev.Err.Error())
		return
	}

	now := r.clock().UTC()
	var lease EventLease
	if r.dedupStore != nil {
		var acquired bool
		var err error
		lease, acquired, err = r.dedupStore.TryAcquire(req.Context(), event.MerchantID, event.EventID, r.dedupLeaseTTL)
		if err != nil {
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				ev.StatusCode = http.StatusRequestTimeout
				ev.Err = err
				writeErrorJSON(w, http.StatusRequestTimeout, "request_canceled", "request canceled while waiting for duplicate event")
				return
			}
			ev.StatusCode = http.StatusServiceUnavailable
			ev.Err = err
			if errors.Is(err, ErrDeduplicationInFlight) {
				writeErrorJSON(w, http.StatusServiceUnavailable, "deduplication_in_flight", err.Error())
			} else {
				writeErrorJSON(w, http.StatusServiceUnavailable, "deduplication_unavailable", "deduplication store unavailable")
			}
			return
		}
		if !acquired {
			ev.StatusCode = http.StatusOK
			writeAck(w, Ack{
				Status:     "accepted",
				EventID:    event.EventID,
				Duplicate:  true,
				ReceivedAt: now,
			})
			return
		}
	}

	marked := false
	defer func() {
		if lease != nil && !marked {
			_ = lease.Release(context.WithoutCancel(req.Context()))
		}
	}()

	if r.fn != nil {
		if err := r.fn(req.Context(), event); err != nil {
			ev.StatusCode = http.StatusInternalServerError
			ev.Err = err
			writeErrorJSON(w, http.StatusInternalServerError, "handler_error", "webhook handler failed")
			return
		}
	}

	if lease != nil {
		if mErr := lease.MarkProcessed(context.WithoutCancel(req.Context()), r.dedupRecordTTL); mErr == nil {
			marked = true
		}
	}
	ev.StatusCode = http.StatusOK
	writeAck(w, Ack{
		Status:     "accepted",
		EventID:    event.EventID,
		ReceivedAt: now,
	})
}

type dedupKey struct {
	scope   string
	eventID string
}

type dedupEntry struct {
	key            dedupKey
	token          uint64
	processed      bool
	leaseExpiresAt time.Time
	expiresAt      time.Time
	done           chan struct{}
	lruElem        *list.Element
}

type memoryDeduplicationStore struct {
	mu         sync.Mutex
	maxEntries int
	clock      func() time.Time
	nextToken  uint64
	entries    map[dedupKey]*dedupEntry
	lru        *list.List
}

// NewMemoryDeduplicationStore constructs a bounded, concurrency-safe in-memory
// [DeduplicationStore] with lease expiration, token fencing, and LRU eviction.
func NewMemoryDeduplicationStore(maxEntries int, clock func() time.Time) DeduplicationStore {
	return newMemoryDeduplicationStore(maxEntries, clock)
}

func newMemoryDeduplicationStore(maxEntries int, clock func() time.Time) *memoryDeduplicationStore {
	if maxEntries <= 0 {
		maxEntries = defaultDedupCap
	}
	if clock == nil {
		clock = time.Now
	}
	return &memoryDeduplicationStore{
		maxEntries: maxEntries,
		clock:      clock,
		entries:    make(map[dedupKey]*dedupEntry),
		lru:        list.New(),
	}
}

func (s *memoryDeduplicationStore) TryAcquire(ctx context.Context, scope, eventID string, leaseTTL time.Duration) (EventLease, bool, error) {
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}
	if leaseTTL <= 0 {
		leaseTTL = defaultDedupLeaseTTL
	}
	key := dedupKey{scope: scope, eventID: eventID}

	for {
		if err := ctx.Err(); err != nil {
			return nil, false, err
		}

		s.mu.Lock()
		now := s.clock()
		if ent, ok := s.entries[key]; ok {
			switch {
			case ent.processed:
				if !ent.expiresAt.IsZero() && !now.Before(ent.expiresAt) {
					s.removeLocked(ent)
				} else {
					s.lru.MoveToFront(ent.lruElem)
					s.mu.Unlock()
					return nil, false, nil
				}
			case !ent.leaseExpiresAt.IsZero() && !now.Before(ent.leaseExpiresAt):
				s.removeLocked(ent)
			default:
				ch := ent.done
				s.mu.Unlock()
				select {
				case <-ctx.Done():
					return nil, false, ctx.Err()
				case <-ch:
					continue
				}
			}
		}

		if len(s.entries) >= s.maxEntries {
			s.evictExpiredLocked(now)
		}
		if len(s.entries) >= s.maxEntries {
			if !s.evictOldestProcessedLocked(now) {
				s.mu.Unlock()
				return nil, false, ErrDeduplicationInFlight
			}
		}

		s.nextToken++
		tok := s.nextToken
		ent := &dedupEntry{
			key:            key,
			token:          tok,
			leaseExpiresAt: now.Add(leaseTTL),
			done:           make(chan struct{}),
		}
		ent.lruElem = s.lru.PushFront(ent)
		s.entries[key] = ent
		s.mu.Unlock()

		return &memoryEventLease{
			store: s,
			key:   key,
			token: tok,
		}, true, nil
	}
}

func (s *memoryDeduplicationStore) removeLocked(ent *dedupEntry) {
	delete(s.entries, ent.key)
	if ent.lruElem != nil {
		s.lru.Remove(ent.lruElem)
		ent.lruElem = nil
	}
	if ent.done != nil {
		close(ent.done)
		ent.done = nil
	}
}

func (s *memoryDeduplicationStore) evictExpiredLocked(now time.Time) {
	for el := s.lru.Back(); el != nil; {
		prev := el.Prev()
		if ent, ok := el.Value.(*dedupEntry); ok {
			if (ent.processed && !ent.expiresAt.IsZero() && !now.Before(ent.expiresAt)) ||
				(!ent.processed && !ent.leaseExpiresAt.IsZero() && !now.Before(ent.leaseExpiresAt)) {
				s.removeLocked(ent)
			}
		}
		el = prev
	}
}

func (s *memoryDeduplicationStore) evictOldestProcessedLocked(now time.Time) bool {
	for el := s.lru.Back(); el != nil; el = el.Prev() {
		ent, ok := el.Value.(*dedupEntry)
		if !ok {
			continue
		}
		if ent.processed || (!ent.leaseExpiresAt.IsZero() && !now.Before(ent.leaseExpiresAt)) {
			s.removeLocked(ent)
			return true
		}
	}
	return false
}

type memoryEventLease struct {
	store *memoryDeduplicationStore
	key   dedupKey
	token uint64
}

func (l *memoryEventLease) MarkProcessed(ctx context.Context, ttl time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if ttl <= 0 {
		ttl = defaultDedupRecordTTL
	}

	l.store.mu.Lock()
	defer l.store.mu.Unlock()

	ent, ok := l.store.entries[l.key]
	if !ok || ent.token != l.token {
		return nil
	}
	ent.processed = true
	ent.expiresAt = l.store.clock().Add(ttl)
	l.store.lru.MoveToFront(ent.lruElem)
	if ent.done != nil {
		close(ent.done)
		ent.done = nil
	}
	return nil
}

func (l *memoryEventLease) Release(_ context.Context) error {
	l.store.mu.Lock()
	defer l.store.mu.Unlock()

	ent, ok := l.store.entries[l.key]
	if ok && !ent.processed && ent.token == l.token {
		l.store.removeLocked(ent)
	}
	return nil
}

func writeAck(w http.ResponseWriter, ack Ack) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(ack)
}

func writeErrorJSON(w http.ResponseWriter, statusCode int, code, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(statusCode)
	_ = json.NewEncoder(w).Encode(struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	}{Code: code, Message: transport.SanitizeMessage(msg)})
}
