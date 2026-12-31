package webhooks

import (
	"bytes"
	"cmp"
	"container/heap"
	"container/list"
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"ucp.abcubed3.dev/discovery"
	"ucp.abcubed3.dev/schema"
	"ucp.abcubed3.dev/signing"
	"ucp.abcubed3.dev/telemetry"
	"ucp.abcubed3.dev/transport"
)

const (
	defaultDedupCap       = 1024
	defaultDedupLeaseTTL  = 30 * time.Second
	defaultDedupRecordTTL = 24 * time.Hour
)

// ErrDeduplicationInFlight indicates another worker or replica currently holds
// the active processing lease for this webhook event.
var ErrDeduplicationInFlight = errors.New("webhooks: event processing in flight")

// ErrUntrustedSender indicates an inbound webhook's UCP-Agent profile or claimed
// merchant identity is not authorized for the receiver.
var ErrUntrustedSender = errors.New("webhooks: untrusted webhook sender")

var errSenderProfileFetch = errors.New("webhooks: sender profile fetch failed")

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

// OrderSnapshotHandlerFunc processes a verified, deduplicated inbound UCP
// full-order snapshot webhook payload.
type OrderSnapshotHandlerFunc func(ctx context.Context, order *schema.Order, eventID string) error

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

// WithProfileFetcher configures a [*discovery.Fetcher] used to dynamically
// resolve the sender's /.well-known/ucp profile from the UCP-Agent header,
// cache it in the request context via [transport.ContextWithVerifiedAgent], and
// resolve verification keys via [signing.ProfileKeyResolver].
func WithProfileFetcher(f *discovery.Fetcher) ReceiverOption {
	return func(r *receiver) { r.fetcher = f }
}

// WithAllowedSenderProfiles restricts dynamic UCP-Agent webhook key discovery
// to profiles whose origin (scheme, host, and effective port) matches one of the
// supplied URLs. Unauthorized senders are rejected with HTTP 403 before any
// outbound profile fetch occurs.
func WithAllowedSenderProfiles(profileURLs ...string) ReceiverOption {
	return func(r *receiver) {
		if r.allowedSenderOrigins == nil {
			r.allowedSenderOrigins = make(map[string]struct{}, len(profileURLs))
		}
		for _, raw := range profileURLs {
			if okOrigin, ok := normalizedOrigin(raw); ok {
				r.allowedSenderOrigins[okOrigin] = struct{}{}
			}
		}
	}
}

// WithSenderAuthorizer installs a pre-fetch authorization callback invoked with
// the parsed UCP-Agent profile URL before [WithProfileFetcher] contacts the sender.
// Returning a non-nil error rejects the request with HTTP 403.
func WithSenderAuthorizer(fn func(ctx context.Context, profileURL string) error) ReceiverOption {
	return func(r *receiver) { r.senderAuthorizer = fn }
}

// WithRequireUCPAgent requires inbound webhook requests to carry a valid,
// RFC 9421-signed UCP-Agent header.
func WithRequireUCPAgent(required bool) ReceiverOption {
	return func(r *receiver) { r.requireUCPAgent = required }
}

// WithAllowReceiverInsecureLoopback permits plain HTTP loopback UCP-Agent
// profile URLs on localhost, 127.0.0.1, and [::1] for local development.
func WithAllowReceiverInsecureLoopback(allow bool) ReceiverOption {
	return func(r *receiver) { r.allowLoopback = allow }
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
	fn              HandlerFunc
	resolver        signing.KeyResolver
	publicKey       *ecdsa.PublicKey
	fetcher              *discovery.Fetcher
	allowedSenderOrigins map[string]struct{}
	senderAuthorizer     func(ctx context.Context, profileURL string) error
	requireUCPAgent      bool
	allowLoopback   bool
	clock           func() time.Time
	maxAge          time.Duration
	clockSkew       time.Duration
	hasClockSkew    bool
	hook            telemetry.Hook
	maxBodyBytes    int64
	dedupCap        int
	dedupLeaseTTL   time.Duration
	dedupRecordTTL  time.Duration
	dedupStore      DeduplicationStore
}

// NewOrderSnapshotReceiverHandler constructs an [http.Handler] backed by
// [NewReceiverHandler] that delivers verified full-order snapshot payloads to fn.
func NewOrderSnapshotReceiverHandler(fn OrderSnapshotHandlerFunc, opts ...ReceiverOption) http.Handler {
	return NewReceiverHandler(func(ctx context.Context, ev Event) error {
		if ev.Order == nil {
			return fmt.Errorf("%w: webhook payload missing order", ErrInvalidEvent)
		}
		if fn != nil {
			return fn(ctx, ev.Order, ev.EventID)
		}
		return nil
	}, opts...)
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
	reqID := transport.ResolveOrGenerateRequestID(req.Context(), req.Header)
	if reqID != "" {
		w.Header().Set(transport.HeaderRequestID, reqID)
		req = req.WithContext(transport.ContextWithRequestID(req.Context(), reqID))
	}
	ctx := telemetry.ExtractHTTP(req.Context(), r.hook, req.Header)
	spanCtx, endSpan := telemetry.StartWebhook(ctx, r.hook, "inbound", "")
	if spanCtx != req.Context() {
		req = req.WithContext(spanCtx)
	}
	ev := telemetry.WebhookEvent{
		Direction: "inbound",
		RequestID: reqID,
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

	idemVals := req.Header.Values(HeaderIdempotencyKey)
	if len(idemVals) > 1 {
		ev.StatusCode = http.StatusBadRequest
		ev.Err = ErrInvalidEvent
		writeErrorJSON(w, http.StatusBadRequest, "invalid_idempotency_key", "multiple Idempotency-Key headers are not allowed")
		return
	}
	idemKey := ""
	if len(idemVals) == 1 {
		idemKey = idemVals[0]
	}
	if idemKey == "" {
		ev.StatusCode = http.StatusBadRequest
		ev.Err = ErrMissingIdempotencyKey
		writeErrorJSON(w, http.StatusBadRequest, "missing_idempotency_key", ErrMissingIdempotencyKey.Error())
		return
	}
	ev.EventID = idemKey

	ucpAgentVals := req.Header.Values("UCP-Agent")
	ucpAgentHdr := strings.TrimSpace(strings.Join(ucpAgentVals, ", "))
	if r.requireUCPAgent && ucpAgentHdr == "" {
		ev.StatusCode = http.StatusBadRequest
		ev.Err = ErrMissingUCPAgent
		writeErrorJSON(w, http.StatusBadRequest, "missing_ucp_agent", ErrMissingUCPAgent.Error())
		return
	}

	var (
		parsedAgent           *signing.UCPAgent
		verifiedProf          *discovery.Profile
		resolver              = r.resolver
		requireAgentComponent = r.requireUCPAgent
	)
	if len(ucpAgentVals) > 0 {
		// Whenever any UCP-Agent header is present, require strict parsing AND
		// require "ucp-agent" to be cryptographically covered by the signature.
		requireAgentComponent = true
		parsed, err := signing.ParseUCPAgentWithOptions(ucpAgentHdr, r.allowLoopback)
		if err != nil {
			ev.StatusCode = http.StatusBadRequest
			ev.Err = err
			writeErrorJSON(w, http.StatusBadRequest, "invalid_ucp_agent", err.Error())
			return
		}
		parsedAgent = &parsed
		// Defer outbound profile fetching into the lazy KeyResolver so signature
		// syntax, required components, timestamps, and Content-Digest are all
		// verified BEFORE any outbound network request is triggered.
		if r.fetcher != nil && resolver == nil && r.publicKey == nil {
			agentProfileURL := parsed.Profile
			if r.senderAuthorizer != nil {
				if err := r.senderAuthorizer(req.Context(), agentProfileURL); err != nil {
					ev.StatusCode = http.StatusForbidden
					ev.Err = fmt.Errorf("%w: %w", ErrUntrustedSender, err)
					writeErrorJSON(w, http.StatusForbidden, "untrusted_sender", ev.Err.Error())
					return
				}
			}
			if len(r.allowedSenderOrigins) > 0 {
				origin, ok := normalizedOrigin(agentProfileURL)
				if !ok {
					ev.StatusCode = http.StatusForbidden
					ev.Err = fmt.Errorf("%w: invalid sender profile origin", ErrUntrustedSender)
					writeErrorJSON(w, http.StatusForbidden, "untrusted_sender", ev.Err.Error())
					return
				}
				if _, allowed := r.allowedSenderOrigins[origin]; !allowed {
					ev.StatusCode = http.StatusForbidden
					ev.Err = fmt.Errorf("%w: sender profile origin %q is not allowlisted", ErrUntrustedSender, origin)
					writeErrorJSON(w, http.StatusForbidden, "untrusted_sender", ev.Err.Error())
					return
				}
			}
			var (
				profileFetched        bool
				profileFetchErr       error
				cachedProfileResolver signing.KeyResolver
			)
			resolver = func(ctx context.Context, keyID string) (*ecdsa.PublicKey, error) {
				if !profileFetched {
					profileFetched = true
					prof, fErr := r.fetcher.FetchProfileURLReadOnly(ctx, agentProfileURL)
					if fErr != nil {
						profileFetchErr = fmt.Errorf("%w: %w", errSenderProfileFetch, fErr)
						return nil, profileFetchErr
					}
					verifiedProf = prof
					cachedProfileResolver = signing.ProfileKeyResolver(prof)
				}
				if profileFetchErr != nil {
					return nil, profileFetchErr
				}
				return cachedProfileResolver(ctx, keyID)
			}
		}
	}

	required := []string{"@method", "@authority", "@path"}
	if req.URL != nil && req.URL.RawQuery != "" {
		required = append(required, "@query")
	}
	required = append(required, "content-digest", "idempotency-key")
	if requireAgentComponent {
		required = append(required, "ucp-agent")
	}

	verifyRes, err := signing.VerifyRequest(req, signing.VerifyOptions{
		Resolver:             resolver,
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
		switch {
		case errors.Is(err, signing.ErrBodyTooLarge):
			ev.StatusCode = http.StatusRequestEntityTooLarge
			ev.Err = err
			writeErrorJSON(w, http.StatusRequestEntityTooLarge, "payload_too_large", "webhooks: payload exceeds limit")
		case errors.Is(err, errSenderProfileFetch):
			if isTransientProfileFetchError(err) {
				ev.StatusCode = http.StatusServiceUnavailable
				ev.Err = err
				writeErrorJSON(w, http.StatusServiceUnavailable, "profile_unavailable", "sender profile temporarily unavailable")
			} else {
				ev.StatusCode = http.StatusUnauthorized
				ev.Err = fmt.Errorf("%w: %w", ErrInvalidWebhookSignature, err)
				writeErrorJSON(w, http.StatusUnauthorized, "invalid_signature", ErrInvalidWebhookSignature.Error())
			}
		case errors.Is(err, signing.ErrKeyResolutionFailed):
			ev.StatusCode = http.StatusServiceUnavailable
			ev.Err = err
			writeErrorJSON(w, http.StatusServiceUnavailable, "key_resolution_unavailable", "verification key resolution temporarily unavailable")
		case errors.Is(err, signing.ErrContentDigestMismatch) || errors.Is(err, signing.ErrMissingComponent):
			ev.StatusCode = http.StatusBadRequest
			ev.Err = fmt.Errorf("%w: %w", ErrInvalidWebhookSignature, err)
			writeErrorJSON(w, http.StatusBadRequest, "invalid_digest", ev.Err.Error())
		default:
			ev.StatusCode = http.StatusUnauthorized
			ev.Err = fmt.Errorf("%w: %w", ErrInvalidWebhookSignature, err)
			writeErrorJSON(w, http.StatusUnauthorized, "invalid_signature", ev.Err.Error())
		}
		return
	}

	// If fetcher is configured alongside an explicit resolver/publicKey, fetch
	// the verified sender profile strictly POST-authentication.
	if r.fetcher != nil && parsedAgent != nil && verifiedProf == nil {
		if prof, fErr := r.fetcher.FetchProfileURLReadOnly(req.Context(), parsedAgent.Profile); fErr == nil {
			verifiedProf = prof
		}
	}

	var verifiedAgentURL string
	if parsedAgent != nil || verifiedProf != nil {
		var agentVer string
		if parsedAgent != nil {
			verifiedAgentURL = parsedAgent.Profile
			agentVer = parsedAgent.Version
		}
		var keyID string
		if verifyRes != nil {
			keyID = verifyRes.KeyID
		}
		req = req.WithContext(transport.ContextWithVerifiedAgent(req.Context(), verifiedAgentURL, verifiedProf, keyID, agentVer))
	}

	body := verifyRes.Body

	now := r.clock().UTC()
	event, statusCode, errCode, parseErr := parseInboundWebhookPayload(body, idemKey, now, verifiedAgentURL)
	if parseErr != nil {
		ev.EventType = event.EventType
		ev.StatusCode = statusCode
		ev.Err = parseErr
		writeErrorJSON(w, statusCode, errCode, parseErr.Error())
		return
	}
	ev.EventType = event.EventType

	// Enforce sender-to-merchant authority binding before acquiring a dedup
	// lease so an unverified remote UCP-Agent profile cannot forge events or
	// poison deduplication for another merchant.
	if r.fetcher != nil && r.resolver == nil && r.publicKey == nil && r.senderAuthorizer == nil {
		if verifiedAgentURL == "" {
			ev.StatusCode = http.StatusForbidden
			ev.Err = fmt.Errorf("%w: missing verified UCP-Agent profile", ErrUntrustedSender)
			writeErrorJSON(w, http.StatusForbidden, "untrusted_sender", ev.Err.Error())
			return
		}
		merchantIsURL := strings.HasPrefix(event.MerchantID, "https://") || strings.HasPrefix(event.MerchantID, "http://")
		if merchantIsURL && !sameOrigin(verifiedAgentURL, event.MerchantID) {
			ev.StatusCode = http.StatusForbidden
			ev.Err = fmt.Errorf("%w: sender profile origin does not match merchant_id", ErrUntrustedSender)
			writeErrorJSON(w, http.StatusForbidden, "untrusted_sender", ev.Err.Error())
			return
		}
		if event.Order != nil && event.Order.PermalinkURL != "" && !sameOrigin(verifiedAgentURL, event.Order.PermalinkURL) {
			ev.StatusCode = http.StatusForbidden
			ev.Err = fmt.Errorf("%w: sender profile origin does not match order permalink_url", ErrUntrustedSender)
			writeErrorJSON(w, http.StatusForbidden, "untrusted_sender", ev.Err.Error())
			return
		}
		if !merchantIsURL && len(r.allowedSenderOrigins) == 0 {
			ev.StatusCode = http.StatusForbidden
			ev.Err = fmt.Errorf("%w: opaque merchant_id requires WithAllowedSenderProfiles or WithSenderAuthorizer", ErrUntrustedSender)
			writeErrorJSON(w, http.StatusForbidden, "untrusted_sender", ev.Err.Error())
			return
		}
	}

	var lease EventLease
	if r.dedupStore != nil {
		var acquired bool
		var err error
		var scope string
		if verifiedAgentURL != "" && event.MerchantID != "" && verifiedAgentURL != event.MerchantID {
			scope = verifiedAgentURL + "\x00" + event.MerchantID
		} else {
			scope = cmp.Or(verifiedAgentURL, event.MerchantID)
		}
		lease, acquired, err = r.dedupStore.TryAcquire(req.Context(), scope, event.EventID, r.dedupLeaseTTL)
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

	releaseLease := true
	defer func() {
		if lease != nil && releaseLease {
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
		// Once the handler succeeds, never release the lease even if MarkProcessed
		// fails: keeping the lease active until leaseTTL expires prevents immediate
		// concurrent duplicate processing while returning HTTP 503 for clean retry.
		releaseLease = false
		if mErr := lease.MarkProcessed(context.WithoutCancel(req.Context()), r.dedupRecordTTL); mErr != nil {
			ev.StatusCode = http.StatusServiceUnavailable
			ev.Err = mErr
			writeErrorJSON(w, http.StatusServiceUnavailable, "deduplication_unavailable", "deduplication store unavailable")
			return
		}
	}
	ev.StatusCode = http.StatusOK
	writeAck(w, Ack{
		Status:     "accepted",
		EventID:    event.EventID,
		ReceivedAt: now,
	})
}

func isTransientProfileFetchError(err error) bool {
	if err == nil {
		return false
	}
	// Permanent security, validation, and size errors always fail closed (401),
	// even when wrapped in *url.Error or *net.OpError by http.Client.Do.
	if errors.Is(err, discovery.ErrSSRFBlocked) ||
		errors.Is(err, discovery.ErrRedirectBlocked) ||
		errors.Is(err, discovery.ErrResponseTooLarge) ||
		errors.Is(err, discovery.ErrInvalidURL) ||
		errors.Is(err, discovery.ErrInsecureScheme) ||
		errors.Is(err, discovery.ErrUserinfoDisallowed) ||
		errors.Is(err, discovery.ErrTrailingSlashDisallowed) ||
		errors.Is(err, discovery.ErrQueryOrFragmentDisallowed) ||
		errors.Is(err, discovery.ErrInvalidHostname) {
		return false
	}
	var statusErr *discovery.UnexpectedStatusError
	if errors.As(err, &statusErr) {
		return shouldRetryStatus(statusErr.StatusCode)
	}
	if errors.Is(err, discovery.ErrUnexpectedStatus) {
		return false
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var netErr net.Error
	if errors.As(err, &netErr) {
		return true
	}
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		return true
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}
	return false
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
	heapIndex      int
}

func (e *dedupEntry) activeExpiry() time.Time {
	if e.processed {
		return e.expiresAt
	}
	return e.leaseExpiresAt
}

func isDedupExpired(expiresAt, now time.Time) bool {
	return !expiresAt.IsZero() && !now.Before(expiresAt)
}

type dedupExpiryHeap []*dedupEntry

func (h dedupExpiryHeap) Len() int { return len(h) }

func (h dedupExpiryHeap) Less(i, j int) bool {
	ti := h[i].activeExpiry()
	tj := h[j].activeExpiry()
	if ti.IsZero() {
		return false
	}
	if tj.IsZero() {
		return true
	}
	return ti.Before(tj)
}

func (h dedupExpiryHeap) Swap(i, j int) {
	h[i], h[j] = h[j], h[i]
	h[i].heapIndex = i
	h[j].heapIndex = j
}

func (h *dedupExpiryHeap) Push(x any) {
	ent := x.(*dedupEntry)
	ent.heapIndex = len(*h)
	*h = append(*h, ent)
}

func (h *dedupExpiryHeap) Pop() any {
	old := *h
	n := len(old)
	ent := old[n-1]
	old[n-1] = nil
	ent.heapIndex = -1
	*h = old[:n-1]
	return ent
}

type memoryDeduplicationStore struct {
	mu           sync.Mutex
	maxEntries   int
	clock        func() time.Time
	nextToken    uint64
	entries      map[dedupKey]*dedupEntry
	processedLRU *list.List
	inFlightLRU  *list.List
	expiryHeap   dedupExpiryHeap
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
		maxEntries:   maxEntries,
		clock:        clock,
		entries:      make(map[dedupKey]*dedupEntry),
		processedLRU: list.New(),
		inFlightLRU:  list.New(),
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
				if isDedupExpired(ent.expiresAt, now) {
					s.removeLocked(ent)
				} else {
					if ent.lruElem != nil {
						s.processedLRU.MoveToFront(ent.lruElem)
					}
					s.mu.Unlock()
					return nil, false, nil
				}
			case isDedupExpired(ent.leaseExpiresAt, now):
				s.removeLocked(ent)
			default:
				ch := ent.done
				waitDur := ent.leaseExpiresAt.Sub(now)
				s.mu.Unlock()
				if !ent.leaseExpiresAt.IsZero() && waitDur > 0 {
					timer := time.NewTimer(waitDur)
					select {
					case <-ctx.Done():
						timer.Stop()
						return nil, false, ctx.Err()
					case <-ch:
						timer.Stop()
						continue
					case <-timer.C:
						continue
					}
				}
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
			if !s.evictOldestProcessedLocked() {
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
			heapIndex:      -1,
		}
		ent.lruElem = s.inFlightLRU.PushFront(ent)
		s.entries[key] = ent
		heap.Push(&s.expiryHeap, ent)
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
		if ent.processed {
			s.processedLRU.Remove(ent.lruElem)
		} else {
			s.inFlightLRU.Remove(ent.lruElem)
		}
		ent.lruElem = nil
	}
	if ent.heapIndex >= 0 {
		heap.Remove(&s.expiryHeap, ent.heapIndex)
	}
	if ent.done != nil {
		close(ent.done)
		ent.done = nil
	}
}

func (s *memoryDeduplicationStore) evictExpiredLocked(now time.Time) {
	for len(s.expiryHeap) > 0 {
		top := s.expiryHeap[0]
		if !isDedupExpired(top.activeExpiry(), now) {
			break
		}
		s.removeLocked(top)
	}
}

func (s *memoryDeduplicationStore) evictOldestProcessedLocked() bool {
	back := s.processedLRU.Back()
	if back == nil {
		return false
	}
	ent, ok := back.Value.(*dedupEntry)
	if !ok {
		s.processedLRU.Remove(back)
		return true
	}
	s.removeLocked(ent)
	return true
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
	wasProcessed := ent.processed
	ent.processed = true
	ent.expiresAt = l.store.clock().Add(ttl)
	if wasProcessed {
		if ent.lruElem != nil {
			l.store.processedLRU.MoveToFront(ent.lruElem)
		}
	} else {
		if ent.lruElem != nil {
			l.store.inFlightLRU.Remove(ent.lruElem)
		}
		ent.lruElem = l.store.processedLRU.PushFront(ent)
	}
	if ent.heapIndex >= 0 {
		heap.Fix(&l.store.expiryHeap, ent.heapIndex)
	}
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

func parseInboundWebhookPayload(body []byte, idemKey string, now time.Time, verifiedAgentURL string) (Event, int, string, error) {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return Event{}, http.StatusBadRequest, "invalid_json", fmt.Errorf("%w: expected top-level JSON object", ErrInvalidEvent)
	}
	dec := jsontext.NewDecoder(bytes.NewReader(trimmed), jsontext.AllowDuplicateNames(false))
	tok, err := dec.ReadToken()
	if err != nil || tok.Kind() != '{' {
		if err == nil {
			err = errors.New("expected top-level JSON object")
		}
		return Event{}, http.StatusBadRequest, "invalid_json", fmt.Errorf("%w: %w", ErrInvalidEvent, err)
	}
	var hasEventID, hasEventType, hasID, hasLineItems, hasTotals bool
	for dec.PeekKind() != '}' {
		kt, kErr := dec.ReadToken()
		if kErr != nil || kt.Kind() != '"' {
			return Event{}, http.StatusBadRequest, "invalid_json", fmt.Errorf("%w: invalid top-level JSON object", ErrInvalidEvent)
		}
		switch kt.String() {
		case "event_id":
			hasEventID = true
		case "event_type":
			hasEventType = true
		case "id":
			hasID = true
		case "line_items":
			hasLineItems = true
		case "totals":
			hasTotals = true
		}
		if sErr := dec.SkipValue(); sErr != nil {
			return Event{}, http.StatusBadRequest, "invalid_json", fmt.Errorf("%w: %w", ErrInvalidEvent, sErr)
		}
	}
	if _, err := dec.ReadToken(); err != nil {
		return Event{}, http.StatusBadRequest, "invalid_json", fmt.Errorf("%w: %w", ErrInvalidEvent, err)
	}
	if dec.PeekKind() != 0 {
		return Event{}, http.StatusBadRequest, "invalid_json", fmt.Errorf("%w: trailing JSON data", ErrInvalidEvent)
	}

	if !hasEventID && !hasEventType && (hasID || hasLineItems || hasTotals) {
		var order schema.Order
		if err := json.Unmarshal(body, &order); err != nil {
			return Event{}, http.StatusBadRequest, "invalid_json", fmt.Errorf("%w: %w", ErrInvalidEvent, err)
		}
		if err := order.Validate(); err != nil {
			return Event{}, http.StatusUnprocessableEntity, "invalid_event", fmt.Errorf("%w: order: %w", ErrInvalidEvent, err)
		}
		occurredAt := now
		for _, ts := range []string{order.UpdatedAt, order.CreatedAt} {
			if ts != "" {
				if parsed, pErr := time.Parse(time.RFC3339Nano, ts); pErr == nil {
					occurredAt = parsed.UTC()
					break
				}
			}
		}
		return Event{
			EventID:    idemKey,
			EventType:  eventTypeForOrder(&order),
			OccurredAt: occurredAt,
			MerchantID: verifiedAgentURL,
			OrderID:    order.ID,
			CheckoutID: order.CheckoutID,
			Order:      &order,
		}, 0, "", nil
	}

	var event Event
	if err := json.Unmarshal(body, &event); err != nil {
		return Event{}, http.StatusBadRequest, "invalid_json", fmt.Errorf("%w: %w", ErrInvalidEvent, err)
	}
	if err := event.Validate(); err != nil {
		return event, http.StatusUnprocessableEntity, "invalid_event", err
	}
	if event.EventID != idemKey {
		return event, http.StatusBadRequest, "idempotency_key_mismatch", fmt.Errorf("%w: Idempotency-Key does not match event_id", ErrInvalidEvent)
	}
	return event, 0, "", nil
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

func normalizedOrigin(raw string) (string, bool) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme == "" || u.Host == "" || u.User != nil {
		return "", false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && scheme != "http" {
		return "", false
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return "", false
	}
	port := u.Port()
	if (scheme == "https" && port == "443") || (scheme == "http" && port == "80") {
		port = ""
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if port != "" {
		return scheme + "://" + host + ":" + port, true
	}
	return scheme + "://" + host, true
}

func sameOrigin(a, b string) bool {
	oa, okA := normalizedOrigin(a)
	ob, okB := normalizedOrigin(b)
	return okA && okB && oa == ob
}
