package webhooks

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/signing"
	"github.com/abcubed3/ucp-ap2-go/ucp/telemetry"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport"
)

var defaultBackoffSchedule = []time.Duration{
	100 * time.Millisecond,
	200 * time.Millisecond,
	400 * time.Millisecond,
}

// SenderOption configures a webhook [Sender].
type SenderOption func(*Sender)

// WithSigningKey sets the P-256 private key and keyid used for RFC 9421 signing.
func WithSigningKey(keyID string, priv *ecdsa.PrivateKey) SenderOption {
	return func(s *Sender) {
		s.keyID = keyID
		s.signingKey = priv
		s.signer = nil
	}
}

// WithSigner sets a P-256 [crypto.Signer] (such as KMS or HSM) and keyid used for RFC 9421 signing.
func WithSigner(keyID string, signer crypto.Signer) SenderOption {
	return func(s *Sender) {
		s.keyID = keyID
		s.signer = signer
		s.signingKey = nil
	}
}

// WithHTTPClient injects a custom *http.Client (HTTP redirects remain blocked).
func WithHTTPClient(client *http.Client) SenderOption {
	return func(s *Sender) { s.customClient = client }
}

// WithAllowPrivateNetworks permits loopback and private network targets for local testing.
func WithAllowPrivateNetworks(allow bool) SenderOption {
	return func(s *Sender) { s.allowPrivate = allow }
}

// WithAllowInsecureLoopback permits plain HTTP targets strictly on localhost,
// 127.0.0.1, and [::1] for local development while keeping private networks blocked.
func WithAllowInsecureLoopback(allow bool) SenderOption {
	return func(s *Sender) { s.allowLoopback = allow }
}

// WithClock overrides the clock used for timestamps, signatures, and telemetry.
func WithClock(clock func() time.Time) SenderOption {
	return func(s *Sender) {
		if clock != nil {
			s.clock = clock
		}
	}
}

// WithTelemetryHook attaches a [telemetry.Hook] to receive outbound webhook events.
func WithTelemetryHook(hook telemetry.Hook) SenderOption {
	return func(s *Sender) { s.hook = telemetry.Safe(hook) }
}

// WithMaxAttempts sets the maximum number of delivery attempts (default 4).
func WithMaxAttempts(n int) SenderOption {
	return func(s *Sender) {
		if n > 0 {
			s.maxAttempts = n
		}
	}
}

// WithBackoffSchedule overrides the retry backoff delays between failed attempts.
func WithBackoffSchedule(delays []time.Duration) SenderOption {
	return func(s *Sender) {
		if delays != nil {
			s.backoffs = slices.Clone(delays)
		}
	}
}

// WithRequestTimeout sets the per-attempt timeout when ctx has no deadline.
func WithRequestTimeout(d time.Duration) SenderOption {
	return func(s *Sender) {
		if d > 0 {
			s.requestTimeout = d
		}
	}
}

// WithMerchantProfileURL sets the merchant /.well-known/ucp profile URL sent in
// the UCP-Agent header (`profile="<url>"`) and covered by the RFC 9421 webhook
// signature so receivers can dynamically fetch the merchant's signing keys.
func WithMerchantProfileURL(profileURL string) SenderOption {
	return func(s *Sender) {
		s.merchantProfileURL = strings.TrimSpace(profileURL)
	}
}

// Sender signs and delivers UCP order lifecycle webhook payloads with RFC 9421
// HTTP Message Signatures, RFC 9530 Content-Digest, Idempotency-Key, optional
// UCP-Agent profile identification, and bounded retry backoff.
type Sender struct {
	keyID              string
	signingKey         *ecdsa.PrivateKey
	signer             crypto.Signer
	merchantProfileURL string
	ucpAgentHeader     string
	customClient       *http.Client
	client             *http.Client
	allowPrivate       bool
	allowLoopback      bool
	clock              func() time.Time
	hook               telemetry.Hook
	maxAttempts        int
	backoffs           []time.Duration
	requestTimeout     time.Duration
	maxRespBytes       int64
}

// NewSender constructs a signed webhook [*Sender], eagerly validating and
// caching any configured P-256 signing key or [crypto.Signer].
func NewSender(opts ...SenderOption) (*Sender, error) {
	s := &Sender{
		clock:          time.Now,
		hook:           telemetry.Nop(),
		maxAttempts:    DefaultMaxAttempts,
		backoffs:       slices.Clone(defaultBackoffSchedule),
		requestTimeout: DefaultRequestTimeout,
		maxRespBytes:   DefaultMaxBodyBytes,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	if s.signer != nil {
		cached, err := signing.ValidateP256Signer(s.signer)
		if err != nil {
			return nil, fmt.Errorf("webhooks: invalid signer: %w", err)
		}
		s.signer = cached
	}
	if s.signingKey != nil {
		if _, err := signing.ValidateP256Signer(s.signingKey); err != nil {
			return nil, fmt.Errorf("webhooks: invalid signing key: %w", err)
		}
	}
	if s.merchantProfileURL != "" {
		hdr, err := signing.FormatUCPAgentWithOptions(s.merchantProfileURL, "", s.allowLoopback)
		if err != nil {
			return nil, fmt.Errorf("webhooks: invalid merchant profile URL %q: %w", s.merchantProfileURL, err)
		}
		s.ucpAgentHeader = hdr
	}
	s.client = transport.BuildSafeHTTPClientWithOptions(s.customClient, s.allowPrivate, s.allowLoopback)
	return s, nil
}

// Deliver signs and POSTs event to targetURL, retrying on HTTP 429 and 5xx
// responses up to maxAttempts (4 by default) and failing immediately without
// retry on non-retryable 4xx statuses (400, 401, 403, 404, 422).
func (s *Sender) Deliver(ctx context.Context, targetURL string, event Event) (*Ack, error) {
	if s == nil {
		return nil, errors.New("webhooks: nil sender")
	}
	if event.OccurredAt.IsZero() {
		event.OccurredAt = s.clock().UTC()
	}
	if err := event.Validate(); err != nil {
		return nil, err
	}

	payload, err := json.Marshal(event)
	if err != nil {
		return nil, fmt.Errorf("%w: marshaling event: %w", ErrInvalidEvent, err)
	}
	return s.deliverPayload(ctx, targetURL, event.EventID, event.EventType, payload)
}

// DeliverOrderSnapshot signs and POSTs a UCP full-order JSON snapshot to
// targetURL with Idempotency-Key set to eventID and optional UCP-Agent header.
func (s *Sender) DeliverOrderSnapshot(ctx context.Context, targetURL string, order *schema.Order, eventID string) (*Ack, error) {
	if s == nil {
		return nil, errors.New("webhooks: nil sender")
	}
	eventID = strings.TrimSpace(eventID)
	if eventID == "" {
		return nil, fmt.Errorf("%w: event_id is required", ErrInvalidEvent)
	}
	if order == nil {
		return nil, fmt.Errorf("%w: order is required", ErrInvalidEvent)
	}
	if err := order.Validate(); err != nil {
		return nil, fmt.Errorf("%w: order: %w", ErrInvalidEvent, err)
	}
	payload, err := json.Marshal(order)
	if err != nil {
		return nil, fmt.Errorf("%w: marshaling order snapshot: %w", ErrInvalidEvent, err)
	}
	return s.deliverPayload(ctx, targetURL, eventID, eventTypeForOrder(order), payload)
}

func (s *Sender) deliverPayload(ctx context.Context, targetURL, eventID, eventType string, payload []byte) (*Ack, error) {
	if (s.signingKey == nil && s.signer == nil) || s.keyID == "" {
		return nil, fmt.Errorf("%w: signing key and keyID are required", ErrInvalidWebhookSignature)
	}
	u, err := discovery.ValidateURLWithOptions(targetURL, discovery.URLValidationOptions{
		AllowInsecureLoopback: s.allowLoopback,
	})
	if err != nil {
		return nil, fmt.Errorf("webhooks: invalid target URL %q: %w", targetURL, err)
	}

	eventTimestamp := strconv.FormatInt(s.clock().UTC().Unix(), 10)
	var lastErr error
	for attempt := 1; attempt <= s.maxAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		ack, retry, retryAfter, attemptErr := s.deliverOnce(ctx, u.String(), eventID, eventType, eventTimestamp, payload, attempt)
		if attemptErr == nil {
			return ack, nil
		}
		lastErr = attemptErr
		if !retry || attempt >= s.maxAttempts {
			if retry {
				return nil, fmt.Errorf("%w: %w", ErrDeliveryFailed, lastErr)
			}
			return nil, lastErr
		}

		delay := s.backoffForAttempt(attempt)
		if retryAfter > delay {
			delay = retryAfter
		}
		if err := waitWithContext(ctx, delay); err != nil {
			return nil, err
		}
	}
	return nil, fmt.Errorf("%w: %w", ErrDeliveryFailed, lastErr)
}

func (s *Sender) deliverOnce(ctx context.Context, target, eventID, eventType, eventTimestamp string, payload []byte, attempt int) (*Ack, bool, time.Duration, error) {
	start := s.clock()
	reqID := transport.ResolveOrGenerateRequestID(ctx, nil)
	spanCtx, endSpan := telemetry.StartWebhook(ctx, s.hook, "outbound", eventType)
	ev := telemetry.WebhookEvent{
		Direction: "outbound",
		EventID:   eventID,
		EventType: eventType,
		RequestID: reqID,
		Attempt:   attempt,
	}
	defer func() {
		ev.Duration = s.clock().Sub(start)
		endSpan(ev)
	}()

	reqCtx := spanCtx
	var cancel context.CancelFunc
	if _, hasDeadline := spanCtx.Deadline(); !hasDeadline && s.requestTimeout > 0 {
		reqCtx, cancel = context.WithTimeout(spanCtx, s.requestTimeout)
	}
	if cancel != nil {
		defer cancel()
	}

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, target, bytes.NewReader(payload))
	if err != nil {
		ev.Err = err
		return nil, false, 0, err
	}
	req.Host = req.URL.Host
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set(HeaderIdempotencyKey, eventID)
	req.Header.Set("Webhook-Id", eventID)
	req.Header.Set("Webhook-Timestamp", eventTimestamp)
	if reqID != "" {
		req.Header.Set(transport.HeaderRequestID, reqID)
	}
	if s.ucpAgentHeader != "" {
		req.Header.Set("UCP-Agent", s.ucpAgentHeader)
	}
	telemetry.InjectHTTP(reqCtx, s.hook, req.Header)

	covered := []string{"@method", "@authority", "@path"}
	if req.URL != nil && req.URL.RawQuery != "" {
		covered = append(covered, "@query")
	}
	covered = append(covered, "content-type", "content-digest", "idempotency-key", "webhook-id", "webhook-timestamp")
	if s.ucpAgentHeader != "" {
		covered = append(covered, "ucp-agent")
	}

	if err := signing.SignRequest(req, signing.SignOptions{
		KeyID:             s.keyID,
		PrivateKey:        s.signingKey,
		Signer:            s.signer,
		Clock:             s.clock,
		CoveredComponents: covered,
	}); err != nil {
		ev.Err = err
		return nil, false, 0, err
	}

	resp, err := s.client.Do(req) // #nosec G107,G704 -- URL validated via discovery.ValidateHTTPSURL and dialer guarded by SSRFDialControl
	if err != nil {
		ev.Err = err
		if errors.Is(err, discovery.ErrSSRFBlocked) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return nil, false, 0, err
		}
		return nil, true, 0, err
	}

	body, readErr := io.ReadAll(io.LimitReader(resp.Body, s.maxRespBytes+1))
	_, _ = io.CopyN(io.Discard, resp.Body, 4096)
	_ = resp.Body.Close()
	ev.StatusCode = resp.StatusCode

	if readErr != nil {
		ev.Err = readErr
		return nil, true, 0, fmt.Errorf("webhooks: reading response: %w", readErr)
	}
	if int64(len(body)) > s.maxRespBytes {
		err = fmt.Errorf("webhooks: response body exceeds %d bytes", s.maxRespBytes)
		ev.Err = err
		return nil, false, 0, err
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		err = fmt.Errorf("%w: HTTP %d", discovery.ErrRedirectBlocked, resp.StatusCode)
		ev.Err = err
		return nil, false, 0, err
	}

	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		var ack Ack
		if len(bytes.TrimSpace(body)) > 0 {
			if err := json.Unmarshal(body, &ack); err != nil {
				ev.Err = err
				return nil, false, 0, fmt.Errorf("webhooks: decoding ack: %w", err)
			}
		}
		if ack.Status == "" {
			ack.Status = "accepted"
		}
		if ack.EventID == "" {
			ack.EventID = eventID
		}
		return &ack, false, 0, nil
	}

	snippet := transport.SanitizeMessage(string(body))
	if shouldRetryStatus(resp.StatusCode) {
		retryAfter, _ := transport.ParseRetryAfter(resp.Header.Get("Retry-After"), s.clock())
		err = &DeliveryError{StatusCode: resp.StatusCode, Body: snippet, Err: ErrDeliveryFailed}
		ev.Err = err
		return nil, true, retryAfter, err
	}

	err = &DeliveryError{StatusCode: resp.StatusCode, Body: snippet, Err: ErrDeliveryRejected}
	ev.Err = err
	return nil, false, 0, err
}

func (s *Sender) backoffForAttempt(attempt int) time.Duration {
	if len(s.backoffs) == 0 {
		return 0
	}
	idx := attempt - 1
	if idx < 0 {
		idx = 0
	}
	if idx >= len(s.backoffs) {
		idx = len(s.backoffs) - 1
	}
	return s.backoffs[idx]
}

func waitWithContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
