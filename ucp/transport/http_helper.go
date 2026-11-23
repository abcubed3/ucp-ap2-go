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
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/signing"
	"github.com/abcubed3/ucp-ap2-go/ucp/telemetry"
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
	HTTPClient           *http.Client
	AllowPrivateNetworks bool
	AgentProfileURL      string
	SigningKeyID         string
	SigningKey           *ecdsa.PrivateKey
	SigningSigner        crypto.Signer
	Clock                func() time.Time
	TelemetryHook        telemetry.Hook
	RetryBackoffs        []time.Duration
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
	if c.RetryBackoffs == nil {
		c.RetryBackoffs = slices.Clone(DefaultRetryBackoffs)
	}
	if c.RequestTimeout <= 0 {
		c.RequestTimeout = 10 * time.Second
	}
	if c.MaxResponseBytes <= 0 {
		c.MaxResponseBytes = DefaultMaxResponseBytes
	}
	c.HTTPClient = BuildSafeHTTPClient(c.HTTPClient, c.AllowPrivateNetworks)
}

// BuildSafeHTTPClient clones customClient (or creates a default client with
// SSRF dial controls unless allowPrivate is true) and enforces redirect blocking.
// Custom clients without an explicit DialContext also retain SSRF dial controls.
func BuildSafeHTTPClient(customClient *http.Client, allowPrivate bool) *http.Client {
	rejectRedirects := func(_ *http.Request, _ []*http.Request) error {
		return http.ErrUseLastResponse
	}
	dialer := &net.Dialer{
		Timeout:   5 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	if !allowPrivate {
		dialer.Control = discovery.SSRFDialControl
	}
	defaultTransport := &http.Transport{
		DialContext:           dialer.DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          32,
		MaxIdleConnsPerHost:   32,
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
				if tr.DialContext == nil && tr.Dial == nil { //nolint:staticcheck // checking legacy Dial field for SSRF safety
					trClone := tr.Clone()
					trClone.DialContext = dialer.DialContext
					if trClone.MaxIdleConnsPerHost == 0 {
						trClone.MaxIdleConnsPerHost = 32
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
	ev := telemetry.TransportEvent{
		Role:      "client",
		Transport: string(transportKind),
		Operation: operation,
	}
	defer func() {
		ev.Duration = cfg.Clock().Sub(start)
		cfg.TelemetryHook.OnTransportCall(ctx, ev)
	}()

	maxAttempts := 1 + len(cfg.RetryBackoffs)
	var lastStatus int
	var lastHeader http.Header
	var lastBody []byte
	var lastErr error

	for attempt := 1; attempt <= maxAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			ev.Err = err
			return 0, nil, nil, err
		}

		reqCtx := ctx
		var cancel context.CancelFunc
		if _, hasDeadline := ctx.Deadline(); !hasDeadline && cfg.RequestTimeout > 0 {
			reqCtx, cancel = context.WithTimeout(ctx, cfg.RequestTimeout)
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
		if cfg.AgentProfileURL != "" && req.Header.Get("UCP-Agent") == "" {
			hdr, err := signing.FormatUCPAgent(cfg.AgentProfileURL)
			if err != nil {
				if cancel != nil {
					cancel()
				}
				ev.Err = err
				return 0, nil, nil, err
			}
			req.Header.Set("UCP-Agent", hdr)
		}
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

		body, readErr := io.ReadAll(io.LimitReader(resp.Body, cfg.MaxResponseBytes+1))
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
			if resp.StatusCode >= 200 && resp.StatusCode < 300 {
				if cfg.ClassifyDecline != nil {
					if ok, code := cfg.ClassifyDecline(body); ok {
						ev.RecoverableDecline = true
						ev.DeclineCode = code
					}
				} else if rec, ok, recErr := TryDecodeRecoverableError(body); ok {
					if recErr != nil {
						ev.Err = recErr
						return resp.StatusCode, resp.Header, body, recErr
					}
					ev.RecoverableDecline = true
					ev.DeclineCode = rec.Code
				}
			} else {
				ev.Err = DecodeHTTPError(resp.StatusCode, body)
			}
			return resp.StatusCode, resp.Header, body, nil
		}

		lastErr = DecodeHTTPError(resp.StatusCode, body)
		if attempt < maxAttempts {
			delay := cfg.RetryBackoffs[attempt-1]
			if ra, ok := ParseRetryAfter(resp.Header.Get("Retry-After"), cfg.Clock()); ok && ra > delay {
				delay = ra
			}
			if cfg.JitterFunc != nil {
				delay = cfg.JitterFunc(delay)
			}
			if err := sleepWithContext(ctx, delay); err != nil {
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
		d := min(time.Duration(secs)*time.Second, maxRetryAfter)
		return d, true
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
	trimmed := bytes.TrimSpace(data)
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
		if _, err := ValidateContinueURL(rec.ContinueURL); err != nil {
			return nil, true, err
		}
	}
	return NewRecoverableError(&rec), true, nil
}

// DecodeHTTPError constructs a sanitized [*StatusError] from an error HTTP response.
func DecodeHTTPError(statusCode int, body []byte) error {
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
	case "unsupported_capability":
		cause = ErrUnsupportedCapability
	}
	return NewStatusError(statusCode, code, msg, cause)
}

// DecodeCheckoutResponse unmarshals raw into *schema.Checkout, handling
// RecoverableError payloads and validating any embedded continue_url.
func DecodeCheckoutResponse(raw []byte) (*schema.Checkout, error) {
	if rec, ok, err := TryDecodeRecoverableError(raw); ok {
		if err != nil {
			return nil, err
		}
		return nil, rec
	}
	var chk schema.Checkout
	if err := json.Unmarshal(raw, &chk); err != nil {
		return nil, fmt.Errorf("%w: decoding checkout: %w", ErrInvalidRequest, err)
	}
	if err := validateCheckoutContinueURLs(&chk); err != nil {
		return nil, err
	}
	return &chk, nil
}

// DecodeJSONOrRecoverable decodes raw into *T unless raw represents a UCP RecoverableError.
func DecodeJSONOrRecoverable[T any](raw []byte) (*T, error) {
	if rec, ok, err := TryDecodeRecoverableError(raw); ok {
		if err != nil {
			return nil, err
		}
		return nil, rec
	}
	var out T
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("%w: decoding response: %w", ErrInvalidRequest, err)
	}
	return &out, nil
}

// WriteJSONError writes a sanitized JSON error body matching err's mapped HTTP status.
func WriteJSONError(w http.ResponseWriter, err error) {
	status := HTTPStatusForError(err)
	code := "internal_error"
	switch {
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
	case errors.Is(err, ErrConflict):
		code = "conflict"
	case errors.Is(err, ErrUnauthorized):
		code = "unauthorized"
	case errors.Is(err, ErrInvalidRequest):
		code = "invalid_request"
	}
	var stErr *StatusError
	if errors.As(err, &stErr) && stErr.Code != "" {
		code = stErr.Code
	}
	body, _ := json.Marshal(struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	}{
		Code:    code,
		Message: SanitizeMessage(err.Error()),
	})
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(body)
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
