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

const defaultDedupCap = 1024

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
// deduplication (0 disables deduplication; default 1024).
func WithDeduplicationCap(n int) ReceiverOption {
	return func(r *receiver) {
		if n >= 0 {
			r.dedupCap = n
		}
	}
}

type receiver struct {
	fn           HandlerFunc
	resolver     signing.KeyResolver
	publicKey    *ecdsa.PublicKey
	clock        func() time.Time
	maxAge       time.Duration
	clockSkew    time.Duration
	hasClockSkew bool
	hook         telemetry.Hook
	maxBodyBytes int64
	dedupCap     int

	mu       sync.Mutex
	seenMap  map[string]*list.Element
	seenLRU  *list.List
	inFlight map[string]chan struct{}
}

// NewReceiverHandler constructs an [http.Handler] that verifies RFC 9421
// signatures, RFC 9530 Content-Digest, Idempotency-Key == event.EventID, and
// a 5m created-timestamp window, deduplicates repeated deliveries, emits
// [telemetry.Hook.OnWebhook] events, and responds with HTTP 200 OK [Ack].
func NewReceiverHandler(fn HandlerFunc, opts ...ReceiverOption) http.Handler {
	r := &receiver{
		fn:           fn,
		clock:        time.Now,
		maxAge:       DefaultMaxSignatureAge,
		clockSkew:    signing.DefaultClockSkew,
		hook:         telemetry.Nop(),
		maxBodyBytes: DefaultMaxBodyBytes,
		dedupCap:     defaultDedupCap,
		seenMap:      make(map[string]*list.Element),
		seenLRU:      list.New(),
		inFlight:     make(map[string]chan struct{}),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(r)
		}
	}
	return r
}

func (r *receiver) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	start := r.clock()
	ev := telemetry.WebhookEvent{
		Direction: "inbound",
		Attempt:   1,
	}
	defer func() {
		ev.Duration = r.clock().Sub(start)
		r.hook.OnWebhook(req.Context(), ev)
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

	verifyRes, err := signing.VerifyRequest(req, signing.VerifyOptions{
		Resolver:             r.resolver,
		PublicKey:            r.publicKey,
		Clock:                r.clock,
		MaxAge:               r.maxAge,
		ClockSkew:            r.clockSkew,
		DisableClockSkew:     r.hasClockSkew && r.clockSkew == 0,
		RequiredComponents:   []string{"@method", "@authority", "@path", "content-digest", "idempotency-key"},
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
	var release func(bool)
	if r.dedupCap > 0 {
		dup, rel, err := r.acquireDedup(req.Context(), event.EventID)
		if err != nil {
			ev.StatusCode = http.StatusRequestTimeout
			ev.Err = err
			writeErrorJSON(w, http.StatusRequestTimeout, "request_canceled", "request canceled while waiting for duplicate event")
			return
		}
		if dup {
			ev.StatusCode = http.StatusOK
			writeAck(w, Ack{
				Status:     "accepted",
				EventID:    event.EventID,
				Duplicate:  true,
				ReceivedAt: now,
			})
			return
		}
		release = rel
	}

	succeeded := false
	defer func() {
		if release != nil {
			release(succeeded)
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

	succeeded = true
	ev.StatusCode = http.StatusOK
	writeAck(w, Ack{
		Status:     "accepted",
		EventID:    event.EventID,
		ReceivedAt: now,
	})
}

func (r *receiver) acquireDedup(ctx context.Context, eventID string) (bool, func(bool), error) {
	for {
		r.mu.Lock()
		if elem, ok := r.seenMap[eventID]; ok {
			r.seenLRU.MoveToFront(elem)
			r.mu.Unlock()
			return true, nil, nil
		}
		if ch, busy := r.inFlight[eventID]; busy {
			r.mu.Unlock()
			select {
			case <-ctx.Done():
				return false, nil, ctx.Err()
			case <-ch:
				continue
			}
		}
		ch := make(chan struct{})
		r.inFlight[eventID] = ch
		r.mu.Unlock()

		release := func(succeeded bool) {
			r.mu.Lock()
			if succeeded {
				r.markSeenLocked(eventID)
			}
			delete(r.inFlight, eventID)
			close(ch)
			r.mu.Unlock()
		}
		return false, release, nil
	}
}

func (r *receiver) markSeenLocked(eventID string) {
	if elem, ok := r.seenMap[eventID]; ok {
		r.seenLRU.MoveToFront(elem)
		return
	}
	if r.seenLRU.Len() >= r.dedupCap {
		if back := r.seenLRU.Back(); back != nil {
			if old, ok := back.Value.(string); ok {
				delete(r.seenMap, old)
			}
			r.seenLRU.Remove(back)
		}
	}
	elem := r.seenLRU.PushFront(eventID)
	r.seenMap[eventID] = elem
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
