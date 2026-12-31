package ap2bridge

import (
	"crypto"
	"errors"
	"fmt"
	"net/http"
	"time"

	"ap2.abcubed3.dev/mandate"
	"ap2.abcubed3.dev/receipt"
	"ap2.abcubed3.dev/vdc"
	"ap2.abcubed3.dev/verify"
	"ucp.abcubed3.dev/negotiate"
	"ucp.abcubed3.dev/payment"
	"ucp.abcubed3.dev/transport"
)

// Normative UCP dev.ucp.common.payment.ap2_mandate error codes.
const (
	CodeMandateRequired              = "mandate_required"
	CodeAgentMissingKey              = "agent_missing_key"
	CodeMandateInvalidSignature      = "mandate_invalid_signature"
	CodeMandateExpired               = "mandate_expired"
	CodeMandateScopeMismatch         = "mandate_scope_mismatch"
	CodeMerchantAuthorizationInvalid = "merchant_authorization_invalid"
	CodeMerchantAuthorizationMissing = "merchant_authorization_missing"
)

var (
	// ErrAP2NotNegotiated indicates dev.ucp.common.payment.ap2_mandate is not active in CurrentSession.
	ErrAP2NotNegotiated = errors.New("ap2bridge: ap2_mandate extension is not active in negotiated session")
	// ErrMissingAP2Block indicates no top-level "ap2" object was found.
	ErrMissingAP2Block = errors.New("ap2bridge: missing ap2 extension block")
	// ErrMandateRequired indicates an AP2-negotiated completion omitted a required mandate.
	ErrMandateRequired = errors.New("ap2bridge: mandate_required: missing ap2.checkout_mandate")
	// ErrMandateInvalidSignature indicates mandate JWS, SD-JWT, kb+jwt, or key resolution failed.
	ErrMandateInvalidSignature = errors.New("ap2bridge: mandate_invalid_signature")
	// ErrMandateExpired indicates a mandate or key binding is expired or not yet valid.
	ErrMandateExpired = errors.New("ap2bridge: mandate_expired")
	// ErrMandateScopeMismatch indicates embedded checkout/mandate terms or constraints mismatch the session.
	ErrMandateScopeMismatch = errors.New("ap2bridge: mandate_scope_mismatch")
	// ErrMissingMerchantAuthorization indicates ap2.merchant_authorization is empty.
	ErrMissingMerchantAuthorization = errors.New("ap2bridge: missing ap2 merchant_authorization")
	// ErrMerchantAuthorizationMissing aliases ErrMissingMerchantAuthorization for normative UCP error clarity.
	ErrMerchantAuthorizationMissing = ErrMissingMerchantAuthorization
	// ErrMerchantAuthorizationInvalid indicates ap2.merchant_authorization failed verification.
	ErrMerchantAuthorizationInvalid = errors.New("ap2bridge: merchant_authorization_invalid")
	// ErrInvalidCheckoutJSON indicates malformed or non-object checkout JSON.
	ErrInvalidCheckoutJSON = errors.New("ap2bridge: invalid checkout JSON")
	// ErrDuplicateJSONKey indicates a JSON object contained duplicate member keys.
	ErrDuplicateJSONKey = errors.New("ap2bridge: duplicate JSON object key")
	// ErrKeyNotFound indicates no verification key matched the detached JWS header.
	ErrKeyNotFound = errors.New("ap2bridge: verification key not found")
	// ErrReplayDetected indicates a mandate JTI or token digest was already redeemed.
	ErrReplayDetected = errors.New("ap2bridge: mandate replay detected")
	// ErrCumulativeBudgetExceeded indicates cumulative autonomous spending exceeds OpenPaymentMandate MaxAmount.
	ErrCumulativeBudgetExceeded = errors.New("ap2bridge: cumulative open mandate budget exceeded")
	// ErrCapacityExceeded indicates a RedemptionGuard table is full of unexpired
	// replay-protection or budget entries and refuses to evict active records.
	ErrCapacityExceeded = errors.New("ap2bridge: redemption guard capacity exceeded")
	// ErrLeaseExpired indicates a RedemptionLease expired or was already released before Commit.
	ErrLeaseExpired = errors.New("ap2bridge: redemption lease expired or released")
	// ErrMissingReceipt indicates a required CheckoutReceipt or PaymentReceipt is missing.
	ErrMissingReceipt = errors.New("ap2bridge: missing AP2 receipt")
	// ErrReceiptOrderMismatch indicates a receipt does not match the attached checkout or order.
	ErrReceiptOrderMismatch = errors.New("ap2bridge: receipt does not match checkout/order")
)

// MapVerificationError maps AP2 bridge, verification, and session-lock errors
// into [*transport.StatusError] values with the normative UCP error code,
// appropriate HTTP status code, and PII-scrubbed message while preserving
// sentinel unwrapping via errors.Is.
func MapVerificationError(err error) error {
	if err == nil {
		return nil
	}
	var stErr *transport.StatusError
	if errors.As(err, &stErr) && stErr.StatusCode > 0 {
		return err
	}

	code := ap2BridgeReasonCode(err)
	msg := transport.SanitizeMessage(err.Error())
	if msg == "" {
		msg = code
	}

	switch {
	case errors.Is(err, ErrCapacityExceeded):
		return transport.NewStatusError(http.StatusServiceUnavailable, code, msg, err)
	case errors.Is(err, ErrReplayDetected),
		errors.Is(err, ErrLeaseExpired),
		errors.Is(err, negotiate.ErrAP2SessionLockViolation),
		errors.Is(err, negotiate.ErrAP2SessionStateUnknown):
		return transport.NewStatusError(http.StatusConflict, code, msg, err)
	case errors.Is(err, ErrMandateScopeMismatch),
		errors.Is(err, ErrCumulativeBudgetExceeded),
		errors.Is(err, payment.ErrInvalidSplitAllocation),
		errors.Is(err, verify.ErrBudgetExceeded),
		errors.Is(err, verify.ErrMerchantDisallowed),
		errors.Is(err, verify.ErrInstrumentDisallowed),
		errors.Is(err, verify.ErrUnresolvedConstraint),
		errors.Is(err, verify.ErrCheckoutDigestMismatch),
		errors.Is(err, verify.ErrPaymentBindingMismatch),
		errors.Is(err, verify.ErrMissingCheckoutBinding):
		return transport.NewStatusError(http.StatusUnprocessableEntity, code, msg, err)
	case errors.Is(err, ErrMandateInvalidSignature),
		errors.Is(err, ErrMerchantAuthorizationInvalid),
		errors.Is(err, ErrMandateExpired),
		errors.Is(err, ErrKeyNotFound),
		errors.Is(err, negotiate.ErrAgentMissingKey),
		errors.Is(err, verify.ErrSignatureInvalid),
		errors.Is(err, verify.ErrExpired),
		errors.Is(err, verify.ErrNotYetValid),
		errors.Is(err, verify.ErrAlgDisallowed),
		errors.Is(err, verify.ErrCritUnsupported),
		errors.Is(err, verify.ErrCNFKeyMismatch),
		errors.Is(err, verify.ErrDisclosureTampered),
		errors.Is(err, verify.ErrMissingKeyBinding),
		errors.Is(err, verify.ErrAudienceMismatch),
		errors.Is(err, verify.ErrNonceMismatch),
		errors.Is(err, vdc.ErrSignatureInvalid),
		errors.Is(err, vdc.ErrExpired),
		errors.Is(err, vdc.ErrNotYetValid),
		errors.Is(err, vdc.ErrAlgDisallowed),
		errors.Is(err, vdc.ErrCritUnsupported),
		errors.Is(err, vdc.ErrCNFKeyMismatch),
		errors.Is(err, vdc.ErrDisclosureTampered),
		errors.Is(err, vdc.ErrMissingKeyBinding),
		errors.Is(err, vdc.ErrAudienceMismatch),
		errors.Is(err, vdc.ErrNonceMismatch),
		errors.Is(err, vdc.ErrInvalidJWK):
		return transport.NewStatusError(http.StatusUnauthorized, code, msg, err)
	case errors.Is(err, ErrMandateRequired),
		errors.Is(err, ErrMissingAP2Block),
		errors.Is(err, ErrMerchantAuthorizationMissing),
		errors.Is(err, ErrAP2NotNegotiated),
		errors.Is(err, ErrInvalidCheckoutJSON),
		errors.Is(err, ErrDuplicateJSONKey),
		errors.Is(err, ErrMissingReceipt),
		errors.Is(err, ErrReceiptOrderMismatch),
		errors.Is(err, mandate.ErrInvalidMandate),
		errors.Is(err, verify.ErrInvalidMandate),
		errors.Is(err, vdc.ErrInvalidChain),
		errors.Is(err, vdc.ErrMalformedToken),
		errors.Is(err, vdc.ErrMissingAudienceOrNonce),
		errors.Is(err, vdc.ErrLowEntropyCheckoutJWT),
		errors.Is(err, payment.ErrRawPANDetected),
		errors.Is(err, payment.ErrInvalidCredential),
		errors.Is(err, payment.ErrInvalidAuthAction):
		return transport.NewStatusError(http.StatusBadRequest, code, msg, err)
	default:
		status := transport.HTTPStatusForError(err)
		return transport.NewStatusError(status, code, msg, err)
	}
}

func ap2BridgeReasonCode(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, negotiate.ErrAgentMissingKey):
		return CodeAgentMissingKey
	case errors.Is(err, ErrMandateRequired),
		errors.Is(err, ErrMissingAP2Block):
		return CodeMandateRequired
	case errors.Is(err, ErrMerchantAuthorizationMissing):
		return CodeMerchantAuthorizationMissing
	case errors.Is(err, ErrMerchantAuthorizationInvalid):
		return CodeMerchantAuthorizationInvalid
	case errors.Is(err, ErrMandateExpired),
		errors.Is(err, verify.ErrExpired),
		errors.Is(err, verify.ErrNotYetValid),
		errors.Is(err, vdc.ErrExpired),
		errors.Is(err, vdc.ErrNotYetValid):
		return CodeMandateExpired
	case errors.Is(err, ErrMandateScopeMismatch),
		errors.Is(err, verify.ErrBudgetExceeded),
		errors.Is(err, verify.ErrMerchantDisallowed),
		errors.Is(err, verify.ErrInstrumentDisallowed),
		errors.Is(err, verify.ErrUnresolvedConstraint),
		errors.Is(err, verify.ErrCheckoutDigestMismatch),
		errors.Is(err, verify.ErrPaymentBindingMismatch),
		errors.Is(err, verify.ErrMissingCheckoutBinding),
		errors.Is(err, payment.ErrInvalidSplitAllocation):
		return CodeMandateScopeMismatch
	case errors.Is(err, ErrMandateInvalidSignature),
		errors.Is(err, ErrKeyNotFound),
		errors.Is(err, verify.ErrSignatureInvalid),
		errors.Is(err, verify.ErrAlgDisallowed),
		errors.Is(err, verify.ErrCritUnsupported),
		errors.Is(err, verify.ErrCNFKeyMismatch),
		errors.Is(err, verify.ErrDisclosureTampered),
		errors.Is(err, vdc.ErrSignatureInvalid),
		errors.Is(err, vdc.ErrAlgDisallowed),
		errors.Is(err, vdc.ErrCritUnsupported),
		errors.Is(err, vdc.ErrCNFKeyMismatch),
		errors.Is(err, vdc.ErrDisclosureTampered),
		errors.Is(err, vdc.ErrInvalidJWK):
		return CodeMandateInvalidSignature
	case errors.Is(err, verify.ErrMissingKeyBinding),
		errors.Is(err, vdc.ErrMissingKeyBinding):
		return "missing_key_binding"
	case errors.Is(err, verify.ErrAudienceMismatch),
		errors.Is(err, vdc.ErrAudienceMismatch):
		return "audience_mismatch"
	case errors.Is(err, verify.ErrNonceMismatch),
		errors.Is(err, vdc.ErrNonceMismatch):
		return "nonce_mismatch"
	case errors.Is(err, verify.ErrInvalidMandate),
		errors.Is(err, vdc.ErrInvalidChain),
		errors.Is(err, vdc.ErrMalformedToken),
		errors.Is(err, vdc.ErrMissingAudienceOrNonce),
		errors.Is(err, vdc.ErrLowEntropyCheckoutJWT):
		return "invalid_mandate"
	case errors.Is(err, ErrReplayDetected):
		return "replay_detected"
	case errors.Is(err, ErrCumulativeBudgetExceeded):
		return "cumulative_budget_exceeded"
	case errors.Is(err, ErrCapacityExceeded):
		return "capacity_exceeded"
	case errors.Is(err, ErrLeaseExpired):
		return "lease_expired"
	case errors.Is(err, negotiate.ErrAP2SessionLockViolation):
		return "session_lock_violation"
	case errors.Is(err, negotiate.ErrAP2SessionStateUnknown):
		return "session_state_unknown"
	case errors.Is(err, ErrAP2NotNegotiated):
		return "ap2_not_negotiated"
	case errors.Is(err, ErrInvalidCheckoutJSON),
		errors.Is(err, ErrDuplicateJSONKey),
		errors.Is(err, ErrMissingReceipt),
		errors.Is(err, ErrReceiptOrderMismatch),
		errors.Is(err, mandate.ErrInvalidMandate):
		return CodeMandateScopeMismatch
	case errors.Is(err, payment.ErrRawPANDetected),
		errors.Is(err, payment.ErrInvalidCredential),
		errors.Is(err, payment.ErrInvalidAuthAction):
		return "invalid_payment"
	default:
		return verify.ErrorCode(err)
	}
}

// IssueRejectionCheckoutReceipt verifies that checkoutMandateToken carries a
// syntactically parseable leaf ClosedMandateJWT and signs an AP2 Rejection
// CheckoutReceipt (Status: "Error") bound to its canonical reference so
// autonomous Shopping Agents can safely unlock in-flight leases or escalate.
// If checkoutMandateToken is empty or not parseable, it returns ("", false, nil).
func IssueRejectionCheckoutReceipt(
	signer crypto.Signer,
	keyID, merchantID, checkoutMandateToken string,
	cause error,
	now time.Time,
) (string, bool, error) {
	if signer == nil || checkoutMandateToken == "" || cause == nil {
		return "", false, nil
	}
	if _, err := receipt.MandateReference(checkoutMandateToken); err != nil {
		return "", false, nil
	}

	ap2ActionErr := receiptActionErrorCode(cause)
	desc := transport.SanitizeMessage(cause.Error())
	if desc == "" {
		desc = ap2BridgeReasonCode(cause)
	}
	if now.IsZero() {
		now = time.Now()
	}

	jwsTok, err := receipt.IssueCheckoutRejectionReceipt(
		signer,
		merchantID,
		ap2ActionErr,
		desc,
		checkoutMandateToken,
		receipt.WithKeyID(keyID),
		receipt.WithIssuedAt(now.Unix()),
	)
	if err != nil {
		return "", false, fmt.Errorf("issuing rejection checkout_receipt: %w", err)
	}
	return jwsTok, true, nil
}

func receiptActionErrorCode(cause error) string {
	switch {
	case errors.Is(cause, ErrMandateScopeMismatch),
		errors.Is(cause, ErrCumulativeBudgetExceeded),
		errors.Is(cause, verify.ErrBudgetExceeded),
		errors.Is(cause, verify.ErrMerchantDisallowed),
		errors.Is(cause, verify.ErrInstrumentDisallowed),
		errors.Is(cause, verify.ErrUnresolvedConstraint),
		errors.Is(cause, verify.ErrCheckoutDigestMismatch),
		errors.Is(cause, verify.ErrPaymentBindingMismatch):
		return receipt.ErrCodeUnresolvedConstraint
	case errors.Is(cause, ErrMandateInvalidSignature),
		errors.Is(cause, ErrMandateExpired),
		errors.Is(cause, ErrMerchantAuthorizationInvalid),
		errors.Is(cause, verify.ErrSignatureInvalid),
		errors.Is(cause, verify.ErrExpired),
		errors.Is(cause, verify.ErrNotYetValid),
		errors.Is(cause, verify.ErrCNFKeyMismatch),
		errors.Is(cause, verify.ErrDisclosureTampered),
		errors.Is(cause, verify.ErrMissingKeyBinding),
		errors.Is(cause, verify.ErrAudienceMismatch),
		errors.Is(cause, verify.ErrNonceMismatch),
		errors.Is(cause, vdc.ErrSignatureInvalid),
		errors.Is(cause, vdc.ErrExpired),
		errors.Is(cause, vdc.ErrNotYetValid),
		errors.Is(cause, vdc.ErrCNFKeyMismatch),
		errors.Is(cause, vdc.ErrMissingKeyBinding),
		errors.Is(cause, vdc.ErrAudienceMismatch),
		errors.Is(cause, vdc.ErrNonceMismatch):
		return receipt.ErrCodeInvalidCredential
	default:
		return receipt.ErrCodeInvalidMandate
	}
}

// RejectionError wraps a mapped *transport.StatusError together with an optional
// merchant-signed AP2 Rejection CheckoutReceipt JWS (Status: "Error") when the
// rejected completion request carried a syntactically parseable leaf
// ClosedMandateJWT.
type RejectionError struct {
	Status          *transport.StatusError
	CheckoutReceipt string
}

// Error implements error.
func (e *RejectionError) Error() string {
	if e == nil || e.Status == nil {
		return "<nil>"
	}
	return e.Status.Error()
}

// Unwrap preserves both [*transport.StatusError] and underlying sentinel error matching.
func (e *RejectionError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Status
}

// WrapRejectionError attaches a signed Rejection CheckoutReceipt to mappedErr
// when checkoutMandateToken carries a parseable ClosedMandateJWT and signer is
// non-nil.
func WrapRejectionError(
	mappedErr error,
	signer crypto.Signer,
	keyID, merchantID, checkoutMandateToken string,
	cause error,
	now time.Time,
) error {
	var stErr *transport.StatusError
	if !errors.As(mappedErr, &stErr) || stErr == nil {
		return mappedErr
	}
	rcptJWS, issued, rErr := IssueRejectionCheckoutReceipt(signer, keyID, merchantID, checkoutMandateToken, cause, now)
	if rErr != nil || !issued {
		return mappedErr
	}
	return &RejectionError{
		Status:          stErr,
		CheckoutReceipt: rcptJWS,
	}
}
