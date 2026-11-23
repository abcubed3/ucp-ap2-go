package transport

import (
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"

	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/negotiate"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/signing"
)

var (
	// ErrRecoverableDecline indicates a UCP recoverable payment or checkout decline.
	ErrRecoverableDecline = errors.New("transport: recoverable decline")
	// ErrUnsupportedCapability indicates the negotiated session lacks a required capability.
	ErrUnsupportedCapability = errors.New("transport: unsupported capability")
	// ErrUnsupportedTransport indicates a requested transport binding is absent or unregistered.
	ErrUnsupportedTransport = errors.New("transport: unsupported transport binding")
	// ErrInvalidContinueURL indicates a continue_url failed HTTPS/userinfo validation.
	ErrInvalidContinueURL = errors.New("transport: invalid continue_url")
	// ErrMissingUCPAgent indicates a required UCP-Agent profile reference was absent.
	ErrMissingUCPAgent = errors.New("transport: missing UCP-Agent profile")
	// ErrInvalidRequest indicates a malformed transport request or schema failure.
	ErrInvalidRequest = errors.New("transport: invalid request")
	// ErrNotFound indicates the requested catalog item, location, cart, or checkout does not exist.
	ErrNotFound = errors.New("transport: resource not found")
	// ErrConflict indicates an idempotency mismatch or state conflict.
	ErrConflict = errors.New("transport: conflict")
	// ErrUnauthorized indicates missing or invalid request authentication or signature.
	ErrUnauthorized = errors.New("transport: unauthorized")
	// ErrSessionLocked indicates an attempt to downgrade or drop dev.ucp.common.payment.ap2_mandate.
	ErrSessionLocked = negotiate.ErrAP2SessionLockViolation
	// ErrRetryExhausted indicates all transient HTTP retry attempts failed.
	ErrRetryExhausted = errors.New("transport: retry attempts exhausted")
	// ErrCapacityExceeded indicates a bounded fail-closed security table (such as AP2 session locks) is full.
	ErrCapacityExceeded = errors.New("transport: capacity exceeded")
)

var (
	emailPattern      = regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}`)
	panPattern        = regexp.MustCompile(`(?:\d[ -]?){13,19}`)
	phonePattern      = regexp.MustCompile(`(?:\+?\d{1,3}[\s.-]?)?(?:\(\d{3}\)|\d{3})[\s.-]?\d{3}[\s.-]?\d{4}`)
	urlUserinfoRegexp = regexp.MustCompile(`https?://[^/\s@]+@`)
)

// RecoverableError represents a UCP recoverable payment or checkout decline
// returned with HTTP 200 OK (REST) or structured tool results (MCP).
// Its Error string never exposes buyer PII.
type RecoverableError struct {
	Code        string
	Severity    string
	Message     string
	Path        string
	Retryable   bool
	ContinueURL string
	Raw         *schema.RecoverableError
}

// NewRecoverableError constructs a PII-scrubbed [*RecoverableError] from rec.
func NewRecoverableError(rec *schema.RecoverableError) *RecoverableError {
	sanitized := SanitizeRecoverableError(rec)
	if sanitized == nil {
		return &RecoverableError{
			Code:     "unknown",
			Severity: "recoverable",
			Message:  "recoverable decline",
		}
	}
	return &RecoverableError{
		Code:        sanitized.Code,
		Severity:    sanitized.Severity,
		Message:     sanitized.Message,
		Path:        sanitized.Path,
		Retryable:   sanitized.Retryable,
		ContinueURL: sanitized.ContinueURL,
		Raw:         sanitized,
	}
}

// SanitizeRecoverableError returns a copy of rec with potential buyer PII
// scrubbed from Message and invalid URL userinfo removed.
func SanitizeRecoverableError(rec *schema.RecoverableError) *schema.RecoverableError {
	if rec == nil {
		return nil
	}
	cp := *rec
	cp.Extensions = schema.CloneExtensions(rec.Extensions)
	cp.Message = SanitizeMessage(rec.Message)
	if cp.Message == "" {
		cp.Message = "recoverable decline"
	}
	if cp.Code == "" {
		cp.Code = "recoverable_decline"
	}
	if cp.Severity == "" {
		cp.Severity = "recoverable"
	}
	return &cp
}

// SanitizeMessage redacts common buyer PII patterns (emails, phone numbers,
// payment card numbers, and URL userinfo credentials) from s.
func SanitizeMessage(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	s = urlUserinfoRegexp.ReplaceAllString(s, "https://[REDACTED]@")
	s = emailPattern.ReplaceAllString(s, "[REDACTED]")
	s = panPattern.ReplaceAllString(s, "[REDACTED]")
	s = phonePattern.ReplaceAllString(s, "[REDACTED]")
	return s
}

// Error implements error without exposing buyer PII.
func (e *RecoverableError) Error() string {
	if e == nil {
		return "<nil>"
	}
	return fmt.Sprintf("ucp recoverable error [%s] (%s): %s", e.Code, e.Severity, SanitizeMessage(e.Message))
}

// Is matches [ErrRecoverableDecline].
func (e *RecoverableError) Is(target error) bool {
	return target == ErrRecoverableDecline
}

// Unwrap exposes the underlying sanitized [*schema.RecoverableError].
func (e *RecoverableError) Unwrap() error {
	if e == nil || e.Raw == nil {
		return nil
	}
	return e.Raw
}

// StatusError represents a non-2xx HTTP or JSON-RPC transport failure.
type StatusError struct {
	StatusCode int
	Code       string
	Message    string
	Err        error
}

// NewStatusError constructs a sanitized [*StatusError].
func NewStatusError(statusCode int, code, message string, cause error) *StatusError {
	return &StatusError{
		StatusCode: statusCode,
		Code:       code,
		Message:    SanitizeMessage(message),
		Err:        cause,
	}
}

// Error implements error.
func (e *StatusError) Error() string {
	if e == nil {
		return "<nil>"
	}
	msg := SanitizeMessage(e.Message)
	switch {
	case e.Code != "" && msg != "":
		return fmt.Sprintf("transport HTTP %d [%s]: %s", e.StatusCode, e.Code, msg)
	case msg != "":
		return fmt.Sprintf("transport HTTP %d: %s", e.StatusCode, msg)
	case e.Err != nil:
		return fmt.Sprintf("transport HTTP %d: %v", e.StatusCode, e.Err)
	default:
		return fmt.Sprintf("transport HTTP %d", e.StatusCode)
	}
}

// Unwrap returns the wrapped sentinel or cause error.
func (e *StatusError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// HTTPStatusForError maps transport and protocol errors to HTTP status codes.
func HTTPStatusForError(err error) int {
	if err == nil {
		return http.StatusOK
	}
	var stErr *StatusError
	if errors.As(err, &stErr) && stErr.StatusCode > 0 {
		return stErr.StatusCode
	}
	switch {
	case errors.Is(err, ErrCapacityExceeded):
		return http.StatusServiceUnavailable
	case errors.Is(err, ErrNotFound):
		return http.StatusNotFound
	case errors.Is(err, ErrSessionLocked),
		errors.Is(err, negotiate.ErrAP2SessionLockViolation),
		errors.Is(err, ErrConflict):
		return http.StatusConflict
	case errors.Is(err, ErrUnauthorized),
		errors.Is(err, signing.ErrMissingSignature),
		errors.Is(err, signing.ErrInvalidSignature),
		errors.Is(err, signing.ErrSignatureExpired),
		errors.Is(err, signing.ErrKeyNotFound),
		errors.Is(err, signing.ErrUnsupportedAlgorithm):
		return http.StatusUnauthorized
	case errors.Is(err, ErrMissingUCPAgent),
		errors.Is(err, signing.ErrMalformedUCPAgent),
		errors.Is(err, signing.ErrContentDigestMismatch),
		errors.Is(err, signing.ErrMissingComponent),
		errors.Is(err, ErrInvalidRequest),
		errors.Is(err, ErrInvalidContinueURL),
		errors.Is(err, ErrUnsupportedCapability),
		errors.Is(err, negotiate.ErrVersionMismatch),
		errors.Is(err, negotiate.ErrExtensionCycle),
		errors.Is(err, negotiate.ErrNilProfile),
		errors.Is(err, discovery.ErrInvalidURL),
		errors.Is(err, discovery.ErrInsecureScheme),
		errors.Is(err, discovery.ErrUserinfoDisallowed):
		return http.StatusBadRequest
	default:
		return http.StatusInternalServerError
	}
}

func sentinelForHTTPStatus(statusCode int) error {
	switch statusCode {
	case http.StatusNotFound:
		return ErrNotFound
	case http.StatusUnauthorized, http.StatusForbidden:
		return ErrUnauthorized
	case http.StatusConflict:
		return ErrConflict
	case http.StatusBadRequest, http.StatusUnprocessableEntity:
		return ErrInvalidRequest
	default:
		return nil
	}
}
