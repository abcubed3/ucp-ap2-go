package transport

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"ucp.abcubed3.dev/discovery"
	"ucp.abcubed3.dev/identity"
	"ucp.abcubed3.dev/negotiate"
	"ucp.abcubed3.dev/schema"
	"ucp.abcubed3.dev/signing"
	"ucp.abcubed3.dev/telemetry"
)

// DefaultRetryBackoffs defines the exponential backoff delays between retries
// for transient 429, 502, 503, and 504 HTTP responses.
var DefaultRetryBackoffs = []time.Duration{
	100 * time.Millisecond,
	200 * time.Millisecond,
	400 * time.Millisecond,
}

// DefaultMaxResponseBytes limits client response body reads to 4 MiB.
const DefaultMaxResponseBytes int64 = 4 << 20

// HTTPClientConfig configures shared outbound HTTP behavior for REST and MCP clients.
type HTTPClientConfig struct {
	HTTPClient            *http.Client
	AllowPrivateNetworks  bool
	AllowInsecureLoopback bool
	NegotiatedVersion     string
	AgentProfileURL       string
	SigningKeyID          string
	SigningKey            *ecdsa.PrivateKey
	SigningSigner         crypto.Signer
	TokenSource           identity.TokenSource
	Clock                 func() time.Time
	TelemetryHook         telemetry.Hook
	Logger                *slog.Logger
	DebugLogging          bool
	loggerApplied         bool
	RetryBackoffs         []time.Duration
	// JitterFunc optionally applies jitter to retry backoff delays (nil keeps exact delays for deterministic tests).
	JitterFunc       func(time.Duration) time.Duration
	RequestTimeout   time.Duration
	MaxResponseBytes int64
	ClassifyDecline  func(body []byte) (isDecline bool, code string)
}

// Normalize fills in safe defaults on cfg.
func (c *HTTPClientConfig) Normalize() {
	if c.Clock == nil {
		c.Clock = time.Now
	}
	if c.TelemetryHook == nil {
		c.TelemetryHook = telemetry.Nop()
	} else {
		c.TelemetryHook = telemetry.Safe(c.TelemetryHook)
	}
	if !c.loggerApplied && (c.Logger != nil || c.DebugLogging) {
		c.TelemetryHook = telemetry.NewMultiHook(
			c.TelemetryHook,
			telemetry.NewSlogHook(c.Logger, telemetry.WithSlogDebug(c.DebugLogging)),
		)
		c.loggerApplied = true
	}
	if c.RetryBackoffs == nil {
		c.RetryBackoffs = slices.Clone(DefaultRetryBackoffs)
	}
	if c.RequestTimeout <= 0 {
		c.RequestTimeout = 10 * time.Second
	}
	if c.MaxResponseBytes <= 0 {
		c.MaxResponseBytes = DefaultMaxResponseBytes
	}
	c.HTTPClient = BuildSafeHTTPClientWithOptions(c.HTTPClient, c.AllowPrivateNetworks, c.AllowInsecureLoopback)
}

// BuildSafeHTTPClient clones customClient (or creates a default client with
// SSRF dial controls unless allowPrivate is true) and enforces redirect blocking.
// Custom clients without an explicit DialContext also retain SSRF dial controls.
func BuildSafeHTTPClient(customClient *http.Client, allowPrivate bool) *http.Client {
	return BuildSafeHTTPClientWithOptions(customClient, allowPrivate, false)
}

var defaultTransportDialContextPtr = func() uintptr {
	tr, ok := http.DefaultTransport.(*http.Transport)
	if !ok || tr.DialContext == nil {
		return 0
	}
	return reflect.ValueOf(tr.DialContext).Pointer()
}()

func isDefaultTransportDialContext(fn func(context.Context, string, string) (net.Conn, error)) bool {
	if fn == nil {
		return true
	}
	return defaultTransportDialContextPtr != 0 && reflect.ValueOf(fn).Pointer() == defaultTransportDialContextPtr
}

// BuildSafeHTTPClientWithOptions clones customClient (or creates a default
// client) and enforces redirect blocking and SSRF dial controls. When
// allowLoopback is true and allowPrivate is false, loopback IPs (127.0.0.1, ::1)
// are permitted while RFC 1918, link-local, and CGNAT ranges remain blocked.
func BuildSafeHTTPClientWithOptions(customClient *http.Client, allowPrivate, allowLoopback bool) *http.Client {
	rejectRedirects := func(_ *http.Request, _ []*http.Request) error {
		return http.ErrUseLastResponse
	}
	dialer := &net.Dialer{
		Timeout:   5 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	if !allowPrivate {
		if allowLoopback {
			dialer.Control = loopbackOnlyDialControl
		} else {
			dialer.Control = discovery.SSRFDialControl
		}
	}
	defaultTransport := &http.Transport{
		DialContext:           dialer.DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          128,
		MaxIdleConnsPerHost:   128,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: 10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}
	if customClient != nil {
		cloned := *customClient
		cloned.CheckRedirect = rejectRedirects
		if !allowPrivate {
			switch tr := cloned.Transport.(type) {
			case nil:
				cloned.Transport = defaultTransport
			case *http.Transport:
				if tr == http.DefaultTransport || (isDefaultTransportDialContext(tr.DialContext) && tr.Dial == nil) { //nolint:staticcheck // checking legacy Dial field for SSRF safety
					trClone := tr.Clone()
					trClone.DialContext = dialer.DialContext
					if trClone.MaxIdleConnsPerHost == 0 {
						trClone.MaxIdleConnsPerHost = 128
					}
					if trClone.ResponseHeaderTimeout == 0 {
						trClone.ResponseHeaderTimeout = 10 * time.Second
					}
					cloned.Transport = trClone
				}
			}
		}
		return &cloned
	}
	return &http.Client{
		Transport:     defaultTransport,
		CheckRedirect: rejectRedirects,
	}
}

func loopbackOnlyDialControl(network, address string, rc syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		host = address
	}
	if addr, pErr := netip.ParseAddr(host); pErr == nil && addr.Unmap().IsLoopback() {
		return nil
	}
	return discovery.SSRFDialControl(network, address, rc)
}

// IsRetryableStatus reports whether statusCode should trigger backoff retry.
func IsRetryableStatus(statusCode int) bool {
	switch statusCode {
	case http.StatusTooManyRequests,
		http.StatusBadGateway,
		http.StatusServiceUnavailable,
		http.StatusGatewayTimeout:
		return true
	default:
		return false
	}
}

const (
	maxResourceIDLen     = 256
	maxIdempotencyKeyLen = 256
	maxSignatureKeyIDLen = 256
)

// ValidateResourceID rejects empty, oversized, path-traversal, percent-encoded,
// query/fragment, whitespace, or control-character resource identifiers.
func ValidateResourceID(id string) error {
	if id == "" {
		return fmt.Errorf("%w: resource id must not be empty", ErrInvalidRequest)
	}
	if len(id) > maxResourceIDLen {
		return fmt.Errorf("%w: resource id exceeds %d bytes", ErrInvalidRequest, maxResourceIDLen)
	}
	if id == "." || id == ".." || strings.Contains(id, "..") {
		return fmt.Errorf("%w: resource id must not contain path traversal", ErrInvalidRequest)
	}
	for i := range len(id) {
		c := id[i]
		if c <= 0x20 || c >= 0x7f {
			return fmt.Errorf("%w: resource id contains disallowed control or whitespace character", ErrInvalidRequest)
		}
		switch c {
		case '/', '\\', '%', '?', '#':
			return fmt.Errorf("%w: resource id contains disallowed character %q", ErrInvalidRequest, c)
		}
	}
	return nil
}

// ValidateIdempotencyKey validates an optional Idempotency-Key header value.
// Empty keys are permitted; non-empty keys must be bounded printable ASCII
// without whitespace or control characters.
func ValidateIdempotencyKey(key string) error {
	if key == "" {
		return nil
	}
	if len(key) > maxIdempotencyKeyLen {
		return fmt.Errorf("%w: idempotency key exceeds %d bytes", ErrInvalidRequest, maxIdempotencyKeyLen)
	}
	for i := range len(key) {
		c := key[i]
		if c <= 0x20 || c >= 0x7f {
			return fmt.Errorf("%w: idempotency key contains disallowed control or whitespace character", ErrInvalidRequest)
		}
	}
	return nil
}

// ReadLimitedWithHint reads up to limit+1 bytes from r, pre-sizing the buffer
// from contentLength when it is positive and bounded by limit.
func ReadLimitedWithHint(r io.Reader, limit, contentLength int64) ([]byte, error) {
	if limit <= 0 {
		return nil, fmt.Errorf("%w: invalid read limit", ErrInvalidRequest)
	}
	var buf bytes.Buffer
	if contentLength > 0 {
		buf.Grow(int(min(contentLength, limit)))
	}
	lr := io.LimitReader(r, limit+1)
	if _, err := buf.ReadFrom(lr); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// GenerateIdempotencyKey returns a cryptographically random hex token.
func GenerateIdempotencyKey() (string, error) {
	var buf [16]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", fmt.Errorf("transport: generating idempotency key: %w", err)
	}
	return hex.EncodeToString(buf[:]), nil
}

// DoHTTPWithRetry executes buildReq with exponential backoff retries on
// 429/502/503/504 responses and emits client-side telemetry.
func DoHTTPWithRetry(
	ctx context.Context,
	cfg *HTTPClientConfig,
	transportKind TransportKind,
	operation string,
	buildReq func(ctx context.Context) (*http.Request, error),
) (int, http.Header, []byte, error) {
	start := cfg.Clock()
	reqID := RequestIDFromContext(ctx)
	spanCtx, endSpan := telemetry.StartTransportCall(ctx, cfg.TelemetryHook, "client", string(transportKind), operation)
	ev := telemetry.TransportEvent{
		Role:        "client",
		Transport:   string(transportKind),
		Operation:   operation,
		SpecVersion: cfg.NegotiatedVersion,
		RequestID:   reqID,
	}
	defer func() {
		ev.Duration = cfg.Clock().Sub(start)
		endSpan(ev)
	}()

	status, hdr, body, err := doHTTPRequestLoop(spanCtx, cfg, buildReq, &ev)
	if err != nil {
		return status, hdr, body, err
	}
	if status >= 200 && status < 300 {
		if cfg.ClassifyDecline != nil {
			if ok, code := cfg.ClassifyDecline(body); ok {
				ev.RecoverableDecline = true
				ev.DeclineCode = code
			}
		} else {
			urlOpts := discovery.URLValidationOptions{AllowInsecureLoopback: cfg.AllowInsecureLoopback}
			if rec, ok, recErr := TryDecodeRecoverableErrorWithOptions(body, urlOpts); ok {
				if recErr != nil {
					ev.Err = recErr
					return status, hdr, body, recErr
				}
				ev.RecoverableDecline = true
				ev.DeclineCode = rec.Code
			}
		}
	}
	return status, hdr, body, nil
}

// DoHTTPAndDecodeWithRetry executes buildReq with exponential backoff retries
// and decodes a 2xx response into *T in a single JSON unmarshal pass inside the
// transport telemetry span.
func DoHTTPAndDecodeWithRetry[T any](
	ctx context.Context,
	cfg *HTTPClientConfig,
	transportKind TransportKind,
	operation string,
	buildReq func(ctx context.Context) (*http.Request, error),
) (*T, error) {
	return doHTTPAndDecodeWithRetry[T](ctx, cfg, transportKind, operation, buildReq, "response", false)
}

// DoHTTPAndDecodeCheckoutWithRetry executes buildReq with exponential backoff
// retries and decodes a 2xx checkout response in a single JSON unmarshal pass
// inside the transport telemetry span, validating embedded continue_url values.
func DoHTTPAndDecodeCheckoutWithRetry(
	ctx context.Context,
	cfg *HTTPClientConfig,
	transportKind TransportKind,
	operation string,
	buildReq func(ctx context.Context) (*http.Request, error),
) (*schema.Checkout, error) {
	return doHTTPAndDecodeWithRetry[schema.Checkout](ctx, cfg, transportKind, operation, buildReq, "checkout", true)
}

func doHTTPAndDecodeWithRetry[T any](
	ctx context.Context,
	cfg *HTTPClientConfig,
	transportKind TransportKind,
	operation string,
	buildReq func(ctx context.Context) (*http.Request, error),
	decodeErrLabel string,
	validateCheckout bool,
) (*T, error) {
	start := cfg.Clock()
	reqID := RequestIDFromContext(ctx)
	spanCtx, endSpan := telemetry.StartTransportCall(ctx, cfg.TelemetryHook, "client", string(transportKind), operation)
	ev := telemetry.TransportEvent{
		Role:        "client",
		Transport:   string(transportKind),
		Operation:   operation,
		SpecVersion: cfg.NegotiatedVersion,
		RequestID:   reqID,
	}
	defer func() {
		ev.Duration = cfg.Clock().Sub(start)
		endSpan(ev)
	}()

	status, respHeader, respBody, err := doHTTPRequestLoop(spanCtx, cfg, buildReq, &ev)
	if err != nil {
		return nil, err
	}
	if status < 200 || status >= 300 {
		return nil, DecodeHTTPErrorWithHeader(status, respHeader, respBody)
	}
	if cfg.ClassifyDecline != nil {
		if ok, code := cfg.ClassifyDecline(respBody); ok {
			ev.RecoverableDecline = true
			ev.DeclineCode = code
		}
	}
	urlOpts := discovery.URLValidationOptions{AllowInsecureLoopback: cfg.AllowInsecureLoopback}
	out, rec, decErr := decodeSinglePass[T](respBody, urlOpts, decodeErrLabel, validateCheckout)
	if decErr != nil {
		ev.Err = decErr
		return nil, decErr
	}
	if rec != nil {
		ev.RecoverableDecline = true
		ev.DeclineCode = rec.Code
		return nil, rec
	}
	return out, nil
}

func doHTTPRequestLoop(
	spanCtx context.Context,
	cfg *HTTPClientConfig,
	buildReq func(ctx context.Context) (*http.Request, error),
	ev *telemetry.TransportEvent,
) (int, http.Header, []byte, error) {
	reqID := ev.RequestID
	maxAttempts := 1 + len(cfg.RetryBackoffs)
	var lastStatus int
	var lastHeader http.Header
	var lastBody []byte
	var lastErr error

	for attempt := 1; attempt <= maxAttempts; attempt++ {
		if err := spanCtx.Err(); err != nil {
			ev.Err = err
			return 0, nil, nil, err
		}

		reqCtx := spanCtx
		var cancel context.CancelFunc
		if _, hasDeadline := spanCtx.Deadline(); !hasDeadline && cfg.RequestTimeout > 0 {
			reqCtx, cancel = context.WithTimeout(spanCtx, cfg.RequestTimeout)
		}

		req, err := buildReq(reqCtx)
		if err != nil {
			if cancel != nil {
				cancel()
			}
			ev.Err = err
			return 0, nil, nil, err
		}
		if req.Host == "" && req.URL != nil {
			req.Host = req.URL.Host
		}
		if hdrID := SanitizeRequestID(req.Header.Get(HeaderRequestID)); hdrID != "" {
			reqID = hdrID
		} else {
			if reqID == "" {
				reqID = ResolveOrGenerateRequestID(spanCtx, nil)
			}
			if reqID != "" {
				req.Header.Set(HeaderRequestID, reqID)
			} else {
				req.Header.Del(HeaderRequestID)
			}
		}
		ev.RequestID = reqID
		if cfg.AgentProfileURL != "" && req.Header.Get("UCP-Agent") == "" {
			hdr, err := signing.FormatUCPAgentWithOptions(cfg.AgentProfileURL, cfg.NegotiatedVersion, cfg.AllowInsecureLoopback)
			if err != nil {
				if cancel != nil {
					cancel()
				}
				ev.Err = err
				return 0, nil, nil, err
			}
			req.Header.Set("UCP-Agent", hdr)
		}
		if req.Header.Get("Authorization") == "" {
			tok := identity.BearerTokenFromContext(spanCtx)
			if tok == "" && cfg.TokenSource != nil {
				var tokErr error
				tok, tokErr = cfg.TokenSource.AccessToken(reqCtx)
				if tokErr != nil {
					if cancel != nil {
						cancel()
					}
					safeErr := fmt.Errorf("%w: obtaining access token: %s", ErrUnauthorized, SanitizeMessage(tokErr.Error()))
					ev.AuthOutcome = telemetry.AuthOutcomeInvalidToken
					ev.Err = safeErr
					return 0, nil, nil, safeErr
				}
			}
			if tok != "" {
				req.Header.Set("Authorization", "Bearer "+tok)
				ev.IdentityLinked = true
			}
		} else if _, hasBearer, _ := identity.ExtractBearerToken(req.Header); hasBearer {
			ev.IdentityLinked = true
		}
		telemetry.InjectHTTP(reqCtx, cfg.TelemetryHook, req.Header)
		if cfg.SigningSigner != nil || cfg.SigningKey != nil {
			if err := signing.SignRequest(req, signing.SignOptions{
				KeyID:      cfg.SigningKeyID,
				PrivateKey: cfg.SigningKey,
				Signer:     cfg.SigningSigner,
				Clock:      cfg.Clock,
			}); err != nil {
				if cancel != nil {
					cancel()
				}
				ev.Err = err
				return 0, nil, nil, err
			}
		}

		resp, err := cfg.HTTPClient.Do(req) // #nosec G107,G704 -- URL validated by discovery and dialer guarded by SSRFDialControl
		if err != nil {
			if cancel != nil {
				cancel()
			}
			ev.Err = err
			return 0, nil, nil, err
		}

		RecordResponseMeta(spanCtx, resp.StatusCode, resp.Header)

		body, readErr := ReadLimitedWithHint(resp.Body, cfg.MaxResponseBytes, resp.ContentLength)
		_ = resp.Body.Close()
		if cancel != nil {
			cancel()
		}
		if readErr != nil {
			ev.StatusCode = resp.StatusCode
			ev.Err = readErr
			return resp.StatusCode, resp.Header, nil, fmt.Errorf("transport: reading response: %w", readErr)
		}
		if int64(len(body)) > cfg.MaxResponseBytes {
			err = fmt.Errorf("%w: response body exceeds %d bytes", ErrInvalidRequest, cfg.MaxResponseBytes)
			ev.StatusCode = resp.StatusCode
			ev.Err = err
			return resp.StatusCode, resp.Header, nil, err
		}

		lastStatus = resp.StatusCode
		lastHeader = resp.Header
		lastBody = body
		ev.StatusCode = resp.StatusCode

		if resp.StatusCode >= 300 && resp.StatusCode < 400 {
			err = fmt.Errorf("%w: HTTP %d", discovery.ErrRedirectBlocked, resp.StatusCode)
			ev.Err = err
			return resp.StatusCode, resp.Header, body, err
		}

		if !IsRetryableStatus(resp.StatusCode) {
			if resp.StatusCode < 200 || resp.StatusCode >= 300 {
				ev.Err = DecodeHTTPErrorWithHeader(resp.StatusCode, resp.Header, body)
			}
			return resp.StatusCode, resp.Header, body, nil
		}

		lastErr = DecodeHTTPErrorWithHeader(resp.StatusCode, resp.Header, body)
		if attempt < maxAttempts {
			delay := cfg.RetryBackoffs[attempt-1]
			if ra, ok := ParseRetryAfter(resp.Header.Get("Retry-After"), cfg.Clock()); ok && ra > delay {
				delay = ra
			}
			if cfg.JitterFunc != nil {
				delay = cfg.JitterFunc(delay)
			}
			if err := sleepWithContext(spanCtx, delay); err != nil {
				ev.Err = err
				return lastStatus, lastHeader, lastBody, err
			}
		}
	}

	finalErr := fmt.Errorf("%w: %w", ErrRetryExhausted, lastErr)
	ev.Err = finalErr
	return lastStatus, lastHeader, lastBody, finalErr
}

// ParseRetryAfter parses an RFC 9110 Retry-After header (delta-seconds or HTTP-date),
// capping the returned delay at 30 seconds to bound client wait time.
func ParseRetryAfter(header string, now time.Time) (time.Duration, bool) {
	header = strings.TrimSpace(header)
	if header == "" {
		return 0, false
	}
	const maxRetryAfter = 30 * time.Second
	if secs, err := strconv.ParseInt(header, 10, 64); err == nil {
		if secs <= 0 {
			return 0, false
		}
		if secs >= int64(maxRetryAfter/time.Second) {
			return maxRetryAfter, true
		}
		return time.Duration(secs) * time.Second, true
	}
	if t, err := http.ParseTime(header); err == nil {
		d := t.Sub(now)
		if d <= 0 {
			return 0, false
		}
		return min(d, maxRetryAfter), true
	}
	return 0, false
}

func sleepWithContext(ctx context.Context, d time.Duration) error {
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

// TryDecodeRecoverableError detects and decodes a UCP RecoverableError JSON
// payload returned with HTTP 200 OK or an MCP tool result.
func TryDecodeRecoverableError(data []byte) (*RecoverableError, bool, error) {
	return TryDecodeRecoverableErrorWithOptions(data, discovery.URLValidationOptions{})
}

// onTryDecodeRecoverable is an internal test hook invoked when
// TryDecodeRecoverableErrorWithOptions runs (nil in production).
var onTryDecodeRecoverable func()

// TryDecodeRecoverableErrorWithOptions detects and decodes a UCP RecoverableError
// JSON payload, validating any embedded continue_url with opts.
func TryDecodeRecoverableErrorWithOptions(raw []byte, opts discovery.URLValidationOptions) (*RecoverableError, bool, error) {
	if onTryDecodeRecoverable != nil {
		onTryDecodeRecoverable()
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, false, nil
	}
	var probe struct {
		ID       string `json:"id"`
		Code     string `json:"code"`
		Severity string `json:"severity"`
	}
	if err := json.Unmarshal(trimmed, &probe); err != nil {
		return nil, false, nil
	}
	if probe.Code == "" || probe.Severity == "" || probe.ID != "" {
		return nil, false, nil
	}
	var rec schema.RecoverableError
	if err := json.Unmarshal(trimmed, &rec); err != nil {
		return nil, true, fmt.Errorf("%w: decoding recoverable error: %w", ErrInvalidRequest, err)
	}
	if rec.ContinueURL != "" {
		if _, err := ValidateContinueURLWithOptions(rec.ContinueURL, opts); err != nil {
			return nil, true, err
		}
	}
	return NewRecoverableError(&rec), true, nil
}

// DecodeHTTPError constructs a sanitized [*StatusError] from an error HTTP response.
func DecodeHTTPError(statusCode int, body []byte) error {
	return DecodeHTTPErrorWithHeader(statusCode, nil, body)
}

// DecodeHTTPErrorWithHeader constructs a sanitized [*StatusError] from an error
// HTTP response and attaches the sanitized [HeaderRequestID] from header when
// present.
func DecodeHTTPErrorWithHeader(statusCode int, header http.Header, body []byte) error {
	var payload struct {
		Code    string `json:"code"`
		Error   string `json:"error"`
		Message string `json:"message"`
	}
	if len(bytes.TrimSpace(body)) > 0 {
		_ = json.Unmarshal(body, &payload)
	}
	code := payload.Code
	if code == "" {
		code = payload.Error
	}
	msg := payload.Message
	if msg == "" {
		msg = http.StatusText(statusCode)
	}
	cause := sentinelForHTTPStatus(statusCode)
	switch code {
	case "ap2_session_lock_violation":
		cause = ErrSessionLocked
	case "ap2_session_state_unknown":
		cause = ErrAP2SessionStateUnknown
	case "idempotency_mismatch":
		cause = ErrIdempotencyMismatch
	case "unsupported_capability":
		cause = ErrUnsupportedCapability
	case "insufficient_scope":
		cause = identity.ErrInsufficientScope
	case "invalid_token":
		cause = identity.ErrInvalidToken
	}
	stErr := NewStatusError(statusCode, code, msg, cause)
	if header != nil {
		stErr.RequestID = SanitizeRequestID(header.Get(HeaderRequestID))
	}
	return stErr
}

// DecodeCheckoutResponse unmarshals raw into *schema.Checkout, handling
// RecoverableError payloads and validating any embedded continue_url.
func DecodeCheckoutResponse(raw []byte) (*schema.Checkout, error) {
	return DecodeCheckoutResponseWithOptions(raw, discovery.URLValidationOptions{})
}

// DecodeCheckoutResponseWithOptions unmarshals raw into *schema.Checkout,
// handling RecoverableError payloads and validating embedded continue_url values
// using opts.
func DecodeCheckoutResponseWithOptions(raw []byte, opts discovery.URLValidationOptions) (*schema.Checkout, error) {
	out, rec, err := DecodeCheckoutSinglePassWithOptions(raw, opts)
	if err != nil {
		return nil, err
	}
	if rec != nil {
		return nil, rec
	}
	return out, nil
}

// DecodeCheckoutSinglePassWithOptions decodes raw into *schema.Checkout in a
// single JSON unmarshal pass, returning a validated, PII-scrubbed
// *RecoverableError when raw represents a recoverable decline payload.
func DecodeCheckoutSinglePassWithOptions(raw []byte, opts discovery.URLValidationOptions) (*schema.Checkout, *RecoverableError, error) {
	return decodeSinglePass[schema.Checkout](raw, opts, "checkout", true)
}

// DecodeJSONOrRecoverable decodes raw into *T unless raw represents a UCP RecoverableError.
func DecodeJSONOrRecoverable[T any](raw []byte) (*T, error) {
	return DecodeJSONOrRecoverableWithOptions[T](raw, discovery.URLValidationOptions{})
}

// DecodeJSONOrRecoverableWithOptions decodes raw into *T unless raw represents
// a UCP RecoverableError, validating any recoverable continue_url with opts.
func DecodeJSONOrRecoverableWithOptions[T any](raw []byte, opts discovery.URLValidationOptions) (*T, error) {
	out, rec, err := DecodeSinglePassWithOptions[T](raw, opts)
	if err != nil {
		return nil, err
	}
	if rec != nil {
		return nil, rec
	}
	return out, nil
}

// DecodeSinglePassWithOptions decodes raw into *T in a single JSON unmarshal
// pass for UCP schema types, inspecting top-level id, code, and severity fields
// to detect a UCP RecoverableError without a separate pre-parse.
func DecodeSinglePassWithOptions[T any](raw []byte, opts discovery.URLValidationOptions) (*T, *RecoverableError, error) {
	return decodeSinglePass[T](raw, opts, "response", false)
}

func decodeSinglePass[T any](
	raw []byte,
	opts discovery.URLValidationOptions,
	decodeErrLabel string,
	validateCheckout bool,
) (*T, *RecoverableError, error) {
	var out T
	if _, _, _, supported := schemaProbeInfo(&out); !supported {
		if rec, ok, err := TryDecodeRecoverableErrorWithOptions(raw, opts); ok {
			if err != nil {
				return nil, nil, err
			}
			return nil, rec, nil
		}
		if err := json.Unmarshal(raw, &out); err != nil {
			return nil, nil, fmt.Errorf("%w: decoding %s: %w", ErrInvalidRequest, decodeErrLabel, err)
		}
		return &out, nil, nil
	}

	if err := json.Unmarshal(raw, &out); err != nil {
		// Fall back to recoverable-error detection only on unmarshal failure
		// (e.g. a RecoverableError whose extension key collides in type with T).
		if rec, ok, recErr := TryDecodeRecoverableErrorWithOptions(raw, opts); ok {
			if recErr != nil {
				return nil, nil, recErr
			}
			return nil, rec, nil
		}
		return nil, nil, fmt.Errorf("%w: decoding %s: %w", ErrInvalidRequest, decodeErrLabel, err)
	}

	id, hasIDField, ext, _ := schemaProbeInfo(&out)
	if id == "" && len(ext) >= 2 && isRecoverableProbeMatch(hasIDField, ext) {
		var rec schema.RecoverableError
		if err := json.Unmarshal(bytes.TrimSpace(raw), &rec); err != nil {
			return nil, nil, fmt.Errorf("%w: decoding recoverable error: %w", ErrInvalidRequest, err)
		}
		if rec.ContinueURL != "" {
			if _, err := ValidateContinueURLWithOptions(rec.ContinueURL, opts); err != nil {
				return nil, nil, err
			}
		}
		return nil, NewRecoverableError(&rec), nil
	}

	if validateCheckout {
		if chk, ok := any(&out).(*schema.Checkout); ok {
			if err := validateCheckoutContinueURLsWithOptions(chk, opts); err != nil {
				return nil, nil, err
			}
		}
	}
	return &out, nil, nil
}

func schemaProbeInfo(v any) (id string, hasIDField bool, ext map[string]json.RawMessage, supported bool) {
	switch t := v.(type) {
	case *schema.Checkout:
		return t.ID, true, t.Extensions, true
	case *schema.Cart:
		return t.ID, true, t.Extensions, true
	case *schema.Order:
		return t.ID, true, t.Extensions, true
	case *schema.CatalogItem:
		return t.ID, true, t.Extensions, true
	case *schema.Location:
		return t.ID, true, t.Extensions, true
	case *schema.CatalogSearchResponse:
		return "", false, t.Extensions, true
	case *schema.CatalogLookupResponse:
		return "", false, t.Extensions, true
	case *schema.LocationSearchResponse:
		return "", false, t.Extensions, true
	case *schema.LocationLookupResponse:
		return "", false, t.Extensions, true
	case *schema.AskResponse:
		return "", false, t.Extensions, true
	default:
		return "", false, nil, false
	}
}

func isRecoverableProbeMatch(hasIDField bool, ext map[string]json.RawMessage) bool {
	var (
		hasCode, hasSeverity bool
		code, severity, id   string
	)
	for k, v := range ext {
		switch {
		case strings.EqualFold(k, "code"):
			if !unmarshalProbeString(v, &code) {
				return false
			}
			hasCode = true
		case strings.EqualFold(k, "severity"):
			if !unmarshalProbeString(v, &severity) {
				return false
			}
			hasSeverity = true
		case !hasIDField && strings.EqualFold(k, "id"):
			if !unmarshalProbeString(v, &id) {
				return false
			}
		}
	}
	return hasCode && hasSeverity && code != "" && severity != "" && id == ""
}

func unmarshalProbeString(raw json.RawMessage, dst *string) bool {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return true
	}
	var s string
	if err := json.Unmarshal(trimmed, &s); err != nil {
		return false
	}
	*dst = s
	return true
}

// WriteJSONError writes a sanitized JSON error body matching err's mapped HTTP status.
func WriteJSONError(w http.ResponseWriter, err error) {
	status := HTTPStatusForError(err)
	code := "internal_error"
	switch {
	case errors.Is(err, ErrAP2SessionStateUnknown):
		code = "ap2_session_state_unknown"
	case errors.Is(err, ErrSessionLocked):
		code = "ap2_session_lock_violation"
	case errors.Is(err, ErrMissingUCPAgent), errors.Is(err, signing.ErrMalformedUCPAgent):
		code = "invalid_ucp_agent"
	case errors.Is(err, ErrInvalidContinueURL):
		code = "invalid_continue_url"
	case errors.Is(err, ErrUnsupportedCapability):
		code = "unsupported_capability"
	case errors.Is(err, ErrCapacityExceeded):
		code = "capacity_exceeded"
	case errors.Is(err, ErrNotFound):
		code = "not_found"
	case errors.Is(err, ErrIdempotencyMismatch):
		code = "idempotency_mismatch"
	case errors.Is(err, ErrConflict):
		code = "conflict"
	case errors.Is(err, identity.ErrInsufficientScope):
		code = "insufficient_scope"
		w.Header().Set("WWW-Authenticate", identity.FormatWWWAuthenticate(err))
	case errors.Is(err, ErrForbidden):
		code = "forbidden"
	case errors.Is(err, identity.ErrInvalidToken):
		code = "invalid_token"
		w.Header().Set("WWW-Authenticate", identity.FormatWWWAuthenticate(err))
	case errors.Is(err, ErrUnauthorized):
		code = "unauthorized"
	case errors.Is(err, negotiate.ErrVersionMismatch):
		code = "version_unsupported"
	case errors.Is(err, ErrUnprocessable):
		code = "unprocessable_entity"
	case errors.Is(err, ErrInvalidRequest):
		code = "invalid_request"
	}
	var stErr *StatusError
	isStatusErr := errors.As(err, &stErr)
	if isStatusErr && stErr.Code != "" {
		code = stErr.Code
	}
	msg := SanitizeMessage(err.Error())
	if status == http.StatusInternalServerError && !isStatusErr {
		msg = "internal server error"
	}
	body, _ := json.Marshal(struct {
		Code    string `json:"code"`
		Message string `json:"message"`
		Content string `json:"content,omitempty"`
	}{
		Code:    code,
		Message: msg,
		Content: msg,
	})
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

type verifiedAgentContextKey struct{}

type verifiedAgentInfo struct {
	agentURL   string
	profile    *discovery.Profile
	keyID      string
	reqVersion string
}

// ContextWithVerifiedAgent attaches verified UCP-Agent metadata to ctx so
// downstream [EnvelopeEngine] calls reuse the resolved profile without refetching.
func ContextWithVerifiedAgent(ctx context.Context, agentURL string, profile *discovery.Profile, keyID string, reqVersion string) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, verifiedAgentContextKey{}, verifiedAgentInfo{
		agentURL:   agentURL,
		profile:    profile,
		keyID:      keyID,
		reqVersion: reqVersion,
	})
}

// VerifiedAgentFromContext extracts verified UCP-Agent metadata stored by
// [ContextWithVerifiedAgent].
func VerifiedAgentFromContext(ctx context.Context) (agentURL string, profile *discovery.Profile, keyID string, reqVersion string, ok bool) {
	if ctx == nil {
		return "", nil, "", "", false
	}
	info, ok := ctx.Value(verifiedAgentContextKey{}).(verifiedAgentInfo)
	if !ok {
		return "", nil, "", "", false
	}
	return info.agentURL, info.profile, info.keyID, info.reqVersion, true
}

type verifyResultContextKey struct{}

// ContextWithVerifyResult attaches a cryptographic RFC 9421 [*signing.VerifyResult]
// to ctx so downstream transports (such as A2A task owner isolation) retain the
// full verification result even when keys are resolved without a UCP-Agent profile.
func ContextWithVerifyResult(ctx context.Context, res *signing.VerifyResult) context.Context {
	if res == nil {
		return ctx
	}
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, verifyResultContextKey{}, res)
}

// VerifyResultFromContext extracts a [*signing.VerifyResult] stored by
// [ContextWithVerifyResult], or nil if absent.
func VerifyResultFromContext(ctx context.Context) *signing.VerifyResult {
	if ctx == nil {
		return nil
	}
	res, _ := ctx.Value(verifyResultContextKey{}).(*signing.VerifyResult)
	return res
}

// VerifyInboundHTTPRequest verifies an inbound HTTP request's RFC 9421 signature
// when verifyOpts is configured, resolving keys from agentProf if no
// explicit Resolver or PublicKey is set.
func VerifyInboundHTTPRequest(r *http.Request, verifyOpts *signing.VerifyOptions, agentProf *discovery.Profile) (*signing.VerifyResult, error) {
	if verifyOpts == nil {
		return nil, nil
	}
	opts := *verifyOpts
	if opts.Resolver == nil && opts.PublicKey == nil && agentProf != nil {
		opts.Resolver = signing.ProfileKeyResolver(agentProf)
	}
	return signing.VerifyRequest(r, opts)
}

// VerifyInboundHTTPRequestWithTelemetry runs [VerifyInboundHTTPRequest] and emits
// a [telemetry.SignatureRejectEvent] to hook if verification fails.
func VerifyInboundHTTPRequestWithTelemetry(r *http.Request, verifyOpts *signing.VerifyOptions, agentProf *discovery.Profile, transportKind TransportKind, op string, hook telemetry.Hook) (*signing.VerifyResult, error) {
	res, err := VerifyInboundHTTPRequest(r, verifyOpts, agentProf)
	if err != nil && r != nil {
		labelFilter := ""
		if verifyOpts != nil {
			labelFilter = verifyOpts.Label
		}
		keyID := capSignatureKeyID(extractSignatureKeyID(r.Header, labelFilter, err))
		telemetry.RecordSignatureReject(r.Context(), hook, telemetry.SignatureRejectEvent{
			Transport:  string(transportKind),
			Operation:  op,
			ReasonCode: signing.ErrorCode(err),
			KeyID:      keyID,
			Err:        err,
		})
	}
	return res, err
}

// InboundProfileResolver resolves and refreshes UCP-Agent profiles for inbound
// RFC 9421 request verification. Both [*EnvelopeEngine] and [*ServiceWrapper]
// implement this interface.
type InboundProfileResolver interface {
	ResolveAgentProfileWithVersion(ctx context.Context, meta RequestMeta) (string, *discovery.Profile, string, error)
	RefreshAgentProfile(ctx context.Context, agentURL string) (*discovery.Profile, bool, error)
}

// InboundVerifyResult holds the verified RFC 9421 signature result and any
// lazily resolved UCP-Agent profile metadata returned by
// [VerifyInboundHTTPRequestLazy].
type InboundVerifyResult struct {
	VerifyResult *signing.VerifyResult
	AgentURL     string
	AgentProfile *discovery.Profile
	RequestVer   string
}

func isNilInboundProfileResolver(r InboundProfileResolver) bool {
	if r == nil {
		return true
	}
	v := reflect.ValueOf(r)
	return v.Kind() == reflect.Pointer && v.IsNil()
}

// VerifyInboundHTTPRequestLazy verifies an inbound HTTP request's RFC 9421
// signature while deferring UCP-Agent profile resolution into a memoized lazy
// [signing.KeyResolver] closure. Local checks (presence of headers, SFV syntax,
// labels, body size, algorithm, timestamps, required components, and SHA-256
// Content-Digest) run before any outbound profile fetch occurs.
//
// When verifyOpts already configures a static Resolver or PublicKey, resolver is
// never invoked. On [signing.ErrKeyNotFound] after a successful lazy profile
// resolution, it performs one cooldown-bounded [InboundProfileResolver.RefreshAgentProfile]
// call and retries verification once. On final failure, it emits a single
// [telemetry.SignatureRejectEvent] to hook; a successful key-rotation refresh
// emits no rejection event.
func VerifyInboundHTTPRequestLazy(
	r *http.Request,
	verifyOpts *signing.VerifyOptions,
	resolver InboundProfileResolver,
	transportKind TransportKind,
	op string,
	hook telemetry.Hook,
) (*InboundVerifyResult, error) {
	if verifyOpts == nil {
		return nil, nil
	}
	opts := *verifyOpts
	var (
		resolved   bool
		agentURL   string
		agentProf  *discovery.Profile
		reqVer     string
		resolveErr error
		profKeyRes signing.KeyResolver
	)
	lazyResolve := opts.Resolver == nil && opts.PublicKey == nil && !isNilInboundProfileResolver(resolver)
	if lazyResolve {
		opts.Resolver = func(keyCtx context.Context, keyID string) (*ecdsa.PublicKey, error) {
			if !resolved {
				resolved = true
				meta := RequestMeta{
					Transport:          transportKind,
					AgentProfileHeader: r.Header.Get("UCP-Agent"),
					Headers:            r.Header,
				}
				agentURL, agentProf, reqVer, resolveErr = resolver.ResolveAgentProfileWithVersion(keyCtx, meta)
				if resolveErr == nil && agentProf != nil {
					profKeyRes = signing.ProfileKeyResolver(agentProf)
				}
			}
			if resolveErr != nil {
				return nil, resolveErr
			}
			if profKeyRes == nil {
				return nil, signing.ErrKeyNotFound
			}
			return profKeyRes(keyCtx, keyID)
		}
	}

	res, err := signing.VerifyRequest(r, opts)
	if err != nil && resolveErr != nil {
		err = resolveErr
	}
	if err != nil && resolveErr == nil && lazyResolve && errors.Is(err, signing.ErrKeyNotFound) && agentURL != "" {
		if refreshed, didRefresh, refreshErr := resolver.RefreshAgentProfile(r.Context(), agentURL); refreshErr == nil && didRefresh && refreshed != nil {
			agentProf = refreshed
			retryOpts := *verifyOpts
			retryOpts.Resolver = signing.ProfileKeyResolver(agentProf)
			res, err = signing.VerifyRequest(r, retryOpts)
		}
	}
	if err != nil {
		if r != nil {
			keyID := capSignatureKeyID(extractSignatureKeyID(r.Header, verifyOpts.Label, err))
			telemetry.RecordSignatureReject(r.Context(), hook, telemetry.SignatureRejectEvent{
				Transport:  string(transportKind),
				Operation:  op,
				ReasonCode: signing.ErrorCode(err),
				KeyID:      keyID,
				Err:        err,
			})
		}
		return nil, err
	}
	return &InboundVerifyResult{
		VerifyResult: res,
		AgentURL:     agentURL,
		AgentProfile: agentProf,
		RequestVer:   reqVer,
	}, nil
}

func capSignatureKeyID(id string) string {
	if id == "" {
		return ""
	}
	id = SanitizeMessage(id)
	if len(id) > maxSignatureKeyIDLen {
		return id[:maxSignatureKeyIDLen]
	}
	return id
}

func extractSignatureKeyID(h http.Header, labelFilter string, verifyErr error) string {
	var keyIDErr interface{ SignatureKeyID() string }
	if errors.As(verifyErr, &keyIDErr) {
		if id := keyIDErr.SignatureKeyID(); id != "" {
			return id
		}
	}
	if h == nil {
		return ""
	}
	sigIn := strings.Join(h.Values("Signature-Input"), ", ")
	if strings.TrimSpace(sigIn) == "" {
		return ""
	}
	inDict, err := signing.ParseDictionary(sigIn)
	if err != nil {
		return ""
	}
	memberKeyID := func(m signing.SFVMember) string {
		for _, p := range m.Params {
			if p.Key == "keyid" && p.HasVal && p.Value.Kind == signing.KindString {
				return p.Value.Str
			}
		}
		return ""
	}
	if labelFilter != "" {
		if m, ok := inDict.ByKey[labelFilter]; ok {
			return memberKeyID(m)
		}
		return ""
	}
	sigHdr := strings.Join(h.Values("Signature"), ", ")
	if strings.TrimSpace(sigHdr) != "" {
		if sigDict, err := signing.ParseDictionary(sigHdr); err == nil {
			for _, m := range inDict.Members {
				if _, matched := sigDict.ByKey[m.Key]; !matched {
					continue
				}
				if id := memberKeyID(m); id != "" {
					return id
				}
			}
		}
	}
	for _, m := range inDict.Members {
		if id := memberKeyID(m); id != "" {
			return id
		}
	}
	return ""
}
