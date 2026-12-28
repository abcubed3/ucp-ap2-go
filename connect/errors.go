package connect

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"connectrpc.com/connect"

	"github.com/abcubed3/ucp-ap2-go/ucp/identity"
	"github.com/abcubed3/ucp-ap2-go/ucp/negotiate"
	"github.com/abcubed3/ucp-ap2-go/ucp/signing"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport/a2a"
)

// HeaderUCPErrorCode carries the canonical machine-readable UCP/AP2/A2A error
// code inside Connect and gRPC error metadata headers.
const HeaderUCPErrorCode = "X-UCP-Error-Code"

// ErrorFromTransport converts a UCP, AP2, or A2A transport error into a
// sanitized [*connect.Error], attaching [HeaderUCPErrorCode], any valid
// [transport.HeaderRequestID], and RFC 6750 WWW-Authenticate challenge metadata
// for OAuth 2.0 Bearer errors.
func ErrorFromTransport(err error) *connect.Error {
	if err == nil {
		return nil
	}
	var existing *connect.Error
	if errors.As(err, &existing) {
		msg := transport.SanitizeMessage(existing.Message())
		ucpCode := sanitizeHeaderCode(existing.Meta().Get(HeaderUCPErrorCode))
		if existing.Code() == connect.CodeInternal && ucpCode == "" {
			msg = "internal server error"
		}
		cerr := connect.NewError(existing.Code(), errors.New(msg))
		for k, vals := range existing.Meta() {
			if sanitizeHeaderName(k) == "" {
				continue
			}
			for _, v := range vals {
				if clean := sanitizeHeaderValue(v); clean != "" {
					cerr.Meta().Add(k, clean)
				}
			}
		}
		for _, detail := range existing.Details() {
			cerr.AddDetail(detail)
		}
		return cerr
	}

	code, ucpCode := mapErrorToConnect(err)

	var stErr *transport.StatusError
	isStatusErr := errors.As(err, &stErr)
	var reqID string
	if isStatusErr {
		if clean := sanitizeHeaderCode(stErr.Code); clean != "" {
			ucpCode = clean
		}
		reqID = transport.SanitizeRequestID(stErr.RequestID)
	}

	msg := transport.SanitizeMessage(err.Error())
	if code == connect.CodeInternal && !isStatusErr {
		msg = "internal server error"
	}
	cerr := connect.NewError(code, errors.New(msg))
	if ucpCode != "" {
		cerr.Meta().Set(HeaderUCPErrorCode, ucpCode)
	}
	if reqID != "" {
		cerr.Meta().Set(transport.HeaderRequestID, reqID)
	}
	if errors.Is(err, identity.ErrInvalidToken) || errors.Is(err, identity.ErrInsufficientScope) {
		if wwwAuth := sanitizeHeaderValue(identity.FormatWWWAuthenticate(err)); wwwAuth != "" {
			cerr.Meta().Set("WWW-Authenticate", wwwAuth)
		}
	}
	return cerr
}

// TransportErrorFromConnect converts a [*connect.Error] returned by a Connect
// or gRPC client back into a sanitized [*transport.StatusError] wrapping the
// matching UCP, AP2, or A2A sentinel error. Non-Connect errors are returned as-is.
func TransportErrorFromConnect(err error) error {
	if err == nil {
		return nil
	}
	var cerr *connect.Error
	if !errors.As(err, &cerr) {
		return err
	}

	ucpCode := sanitizeHeaderCode(cerr.Meta().Get(HeaderUCPErrorCode))
	reqID := transport.SanitizeRequestID(cerr.Meta().Get(transport.HeaderRequestID))
	msg := transport.SanitizeMessage(cerr.Message())

	status, cause := mapConnectErrorToTransport(cerr.Code(), ucpCode)
	return &transport.StatusError{
		StatusCode: status,
		Code:       ucpCode,
		Message:    msg,
		RequestID:  reqID,
		Err:        cause,
	}
}

func sanitizeHeaderCode(code string) string {
	code = strings.TrimSpace(code)
	if code == "" || len(code) > 128 {
		return ""
	}
	for i := range len(code) {
		c := code[i]
		if c <= 0x20 || c >= 0x7f {
			return ""
		}
	}
	return code
}

func sanitizeHeaderName(name string) string {
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 128 {
		return ""
	}
	for i := range len(name) {
		c := name[i]
		if c <= 0x20 || c >= 0x7f {
			return ""
		}
	}
	return name
}

func sanitizeHeaderValue(v string) string {
	v = strings.TrimSpace(v)
	if v == "" || strings.ContainsAny(v, "\r\n\x00") {
		return ""
	}
	return v
}

func mapErrorToConnect(err error) (connect.Code, string) {
	switch {
	case errors.Is(err, a2a.ErrTaskNotFound):
		return connect.CodeNotFound, "task_not_found"
	case errors.Is(err, a2a.ErrTaskNotCancelable):
		return connect.CodeFailedPrecondition, "task_not_cancelable"
	case errors.Is(err, a2a.ErrMissingExtension):
		return connect.CodeInvalidArgument, "missing_extension"
	case errors.Is(err, a2a.ErrInvalidDataPart):
		return connect.CodeInvalidArgument, "invalid_data_part"
	case errors.Is(err, transport.ErrInvalidContinueURL):
		return connect.CodeInvalidArgument, "invalid_continue_url"
	case errors.Is(err, transport.ErrMissingUCPAgent),
		errors.Is(err, signing.ErrMalformedUCPAgent):
		return connect.CodeInvalidArgument, "invalid_ucp_agent"
	case errors.Is(err, negotiate.ErrVersionMismatch):
		return connect.CodeFailedPrecondition, "version_mismatch"
	case errors.Is(err, transport.ErrInvalidResponse):
		return connect.CodeInternal, "invalid_response"
	case errors.Is(err, transport.ErrSessionLocked),
		errors.Is(err, negotiate.ErrAP2SessionLockViolation):
		return connect.CodeAborted, "ap2_session_lock_violation"
	case errors.Is(err, transport.ErrAP2SessionStateUnknown),
		errors.Is(err, negotiate.ErrAP2SessionStateUnknown):
		return connect.CodeAborted, "ap2_session_state_unknown"
	case errors.Is(err, transport.ErrIdempotencyMismatch):
		return connect.CodeAborted, "idempotency_mismatch"
	case errors.Is(err, transport.ErrUnsupportedCapability):
		return connect.CodeUnimplemented, "unsupported_capability"
	case errors.Is(err, identity.ErrInsufficientScope):
		return connect.CodePermissionDenied, "insufficient_scope"
	case errors.Is(err, identity.ErrInvalidToken):
		return connect.CodeUnauthenticated, "invalid_token"
	case errors.Is(err, transport.ErrCapacityExceeded):
		return connect.CodeUnavailable, "capacity_exceeded"
	case errors.Is(err, transport.ErrNotFound):
		return connect.CodeNotFound, "not_found"
	case errors.Is(err, transport.ErrConflict):
		return connect.CodeAborted, "conflict"
	case errors.Is(err, transport.ErrUnauthorized):
		return connect.CodeUnauthenticated, "unauthorized"
	case errors.Is(err, transport.ErrForbidden):
		return connect.CodePermissionDenied, "forbidden"
	case errors.Is(err, transport.ErrUnprocessable):
		return connect.CodeFailedPrecondition, "unprocessable"
	case errors.Is(err, transport.ErrInvalidRequest):
		return connect.CodeInvalidArgument, "invalid_request"
	case errors.Is(err, context.DeadlineExceeded):
		return connect.CodeDeadlineExceeded, "deadline_exceeded"
	case errors.Is(err, context.Canceled):
		return connect.CodeCanceled, "canceled"
	}

	switch transport.HTTPStatusForError(err) {
	case http.StatusBadRequest:
		return connect.CodeInvalidArgument, "invalid_request"
	case http.StatusUnauthorized:
		return connect.CodeUnauthenticated, "unauthorized"
	case http.StatusForbidden:
		return connect.CodePermissionDenied, "forbidden"
	case http.StatusNotFound:
		return connect.CodeNotFound, "not_found"
	case http.StatusConflict:
		return connect.CodeAborted, "conflict"
	case http.StatusUnprocessableEntity:
		return connect.CodeFailedPrecondition, "unprocessable"
	case http.StatusTooManyRequests:
		return connect.CodeResourceExhausted, "rate_limited"
	case http.StatusNotImplemented:
		return connect.CodeUnimplemented, "unsupported_capability"
	case http.StatusServiceUnavailable:
		return connect.CodeUnavailable, "unavailable"
	case http.StatusGatewayTimeout:
		return connect.CodeDeadlineExceeded, "deadline_exceeded"
	default:
		return connect.CodeInternal, "internal_error"
	}
}

func mapConnectErrorToTransport(code connect.Code, ucpCode string) (int, error) {
	// Only honor remote X-UCP-Error-Code when it matches the Connect status class
	// so untrusted peers cannot downgrade or misclassify error semantics.
	switch code {
	case connect.CodeNotFound:
		if ucpCode == "task_not_found" {
			return http.StatusNotFound, a2a.ErrTaskNotFound
		}
		return http.StatusNotFound, transport.ErrNotFound
	case connect.CodeFailedPrecondition:
		switch ucpCode {
		case "task_not_cancelable":
			return http.StatusUnprocessableEntity, a2a.ErrTaskNotCancelable
		case "version_mismatch":
			return http.StatusUnprocessableEntity, negotiate.ErrVersionMismatch
		default:
			return http.StatusUnprocessableEntity, transport.ErrUnprocessable
		}
	case connect.CodeInvalidArgument:
		switch ucpCode {
		case "missing_extension":
			return http.StatusBadRequest, a2a.ErrMissingExtension
		case "invalid_data_part":
			return http.StatusBadRequest, a2a.ErrInvalidDataPart
		case "invalid_continue_url":
			return http.StatusBadRequest, transport.ErrInvalidContinueURL
		case "invalid_ucp_agent":
			return http.StatusBadRequest, transport.ErrMissingUCPAgent
		default:
			return http.StatusBadRequest, transport.ErrInvalidRequest
		}
	case connect.CodeAlreadyExists, connect.CodeAborted:
		switch ucpCode {
		case "ap2_session_lock_violation":
			return http.StatusConflict, transport.ErrSessionLocked
		case "ap2_session_state_unknown":
			return http.StatusConflict, transport.ErrAP2SessionStateUnknown
		case "idempotency_mismatch":
			return http.StatusConflict, transport.ErrIdempotencyMismatch
		default:
			return http.StatusConflict, transport.ErrConflict
		}
	case connect.CodeUnimplemented:
		return transport.HTTPStatusForError(transport.ErrUnsupportedCapability), transport.ErrUnsupportedCapability
	case connect.CodePermissionDenied:
		if ucpCode == "insufficient_scope" {
			return http.StatusForbidden, identity.ErrInsufficientScope
		}
		return http.StatusForbidden, transport.ErrForbidden
	case connect.CodeUnauthenticated:
		if ucpCode == "invalid_token" {
			return http.StatusUnauthorized, identity.ErrInvalidToken
		}
		return http.StatusUnauthorized, transport.ErrUnauthorized
	case connect.CodeResourceExhausted:
		return http.StatusTooManyRequests, transport.ErrCapacityExceeded
	case connect.CodeUnavailable:
		return http.StatusServiceUnavailable, transport.ErrCapacityExceeded
	case connect.CodeDeadlineExceeded:
		return http.StatusGatewayTimeout, context.DeadlineExceeded
	case connect.CodeCanceled:
		return 499, context.Canceled
	case connect.CodeInternal:
		if ucpCode == "invalid_response" {
			return http.StatusBadGateway, transport.ErrInvalidResponse
		}
		return http.StatusInternalServerError, nil
	default:
		return http.StatusInternalServerError, nil
	}
}
