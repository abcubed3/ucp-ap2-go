package google

import (
	"fmt"
	"strings"

	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport"
)

// Message severity values defined by Google's UCP error-codes specification.
//
// Note: UCP 2026-08-25's checkout.schema.json enumerates only
// [SeverityRecoverable], [SeverityRequiresBuyerInput], and
// [SeverityRequiresBuyerReview] on CheckoutMessage.severity. Merchants emitting
// Google's [SeverityUnrecoverable] through [NewMerchantMux] should set
// [MerchantConfig.WireValidationMode] to transport.WireValidationRequestOnly
// (or pass transport.WithWireValidationMode(transport.WireValidationRequestOnly)).
// Down-level legacy codecs (2026-04-08, 2026-01-23, 2026-01-11) automatically
// translate messages[].message to Google's messages[].content on the wire.
const (
	SeverityRecoverable         = "recoverable"
	SeverityUnrecoverable       = "unrecoverable"
	SeverityRequiresBuyerInput  = "requires_buyer_input"
	SeverityRequiresBuyerReview = "requires_buyer_review"
)

// Canonical Google UCP business logic error codes (returned in HTTP 200 OK
// checkout/cart responses inside messages[] unless otherwise noted).
const (
	ErrCodeOutOfStock                   = "out_of_stock"
	ErrCodeItemUnavailable              = "item_unavailable"
	ErrCodeItemIneligible               = "item_ineligible"
	ErrCodeQuantityInvalidLimitExceeded = "quantity_invalid_limit_exceeded"
	ErrCodeQuantityInvalidMinimumNotMet = "quantity_invalid_minimum_not_met"
	ErrCodeTotalsInvalidMinimumNotMet   = "totals_invalid_minimum_not_met"
	ErrCodeMissingBuyerInfo             = "missing_buyer_info"
	ErrCodeAddressUndeliverable         = "address_undeliverable"
	ErrCodeAddressUnverifiable          = "address_unverifiable"
	ErrCodeMissingFulfillmentInfo       = "missing_fulfillment_info"
	ErrCodeEligibilityInvalid           = "eligibility_invalid"
	ErrCodeMissingBillingInfo           = "missing_billing_info"
	// ErrCodeIdentityRequired signals that buyer identity linking is required (REST HTTP 401).
	ErrCodeIdentityRequired = "identity_required"
	// ErrCodeInsufficientScope signals insufficient OAuth scope (REST HTTP 403).
	ErrCodeInsufficientScope = "insufficient_scope"
	ErrCodePaymentDeclined   = "payment_declined"
	ErrCodePaymentFailed     = "payment_failed"
	ErrCodePaymentIneligible = "payment_ineligible"
	ErrCodeRejectedForFraud  = "rejected_for_fraud"
)

// Canonical Google UCP warning codes returned inside messages[].
const (
	WarnCodeTotalsChanged                      = "totals_changed"
	WarnCodeDiscountCodeInvalid                = "discount_code_invalid"
	WarnCodeDiscountCodeExpired                = "discount_code_expired"
	WarnCodeDiscountCodeAlreadyApplied         = "discount_code_already_applied"
	WarnCodeDiscountCodeCombinationDisallowed  = "discount_code_combination_disallowed"
	WarnCodeDiscountCodeUserNotLoggedIn        = "discount_code_user_not_logged_in"
	WarnCodeDiscountCodeUserIneligible         = "discount_code_user_ineligible"
)

var canonicalErrorCodes = map[string]struct{}{
	ErrCodeOutOfStock:                   {},
	ErrCodeItemUnavailable:              {},
	ErrCodeItemIneligible:               {},
	ErrCodeQuantityInvalidLimitExceeded: {},
	ErrCodeQuantityInvalidMinimumNotMet: {},
	ErrCodeTotalsInvalidMinimumNotMet:   {},
	ErrCodeMissingBuyerInfo:             {},
	ErrCodeAddressUndeliverable:         {},
	ErrCodeAddressUnverifiable:          {},
	ErrCodeMissingFulfillmentInfo:       {},
	ErrCodeEligibilityInvalid:           {},
	ErrCodeMissingBillingInfo:           {},
	ErrCodeIdentityRequired:             {},
	ErrCodeInsufficientScope:            {},
	ErrCodePaymentDeclined:              {},
	ErrCodePaymentFailed:                {},
	ErrCodePaymentIneligible:            {},
	ErrCodeRejectedForFraud:             {},
}

var canonicalWarningCodes = map[string]struct{}{
	WarnCodeTotalsChanged:                     {},
	WarnCodeDiscountCodeInvalid:               {},
	WarnCodeDiscountCodeExpired:               {},
	WarnCodeDiscountCodeAlreadyApplied:        {},
	WarnCodeDiscountCodeCombinationDisallowed: {},
	WarnCodeDiscountCodeUserNotLoggedIn:       {},
	WarnCodeDiscountCodeUserIneligible:        {},
}

// IsCanonicalErrorCode reports whether code is one of Google's 18 canonical UCP
// error codes.
func IsCanonicalErrorCode(code string) bool {
	_, ok := canonicalErrorCodes[code]
	return ok
}

// IsWarningCode reports whether code is one of Google's 7 canonical UCP warning
// codes.
func IsWarningCode(code string) bool {
	_, ok := canonicalWarningCodes[code]
	return ok
}

// NewErrorMessage builds a PII-sanitized [schema.Message] of type "error".
// Empty severity defaults to [SeverityRecoverable], and content is scrubbed via
// [transport.SanitizeMessage].
func NewErrorMessage(code, severity, content, path string) schema.Message {
	sev := strings.TrimSpace(severity)
	if sev == "" {
		sev = SeverityRecoverable
	}
	msg := sanitizeContent(content, code, "checkout error")
	return schema.Message{
		Type:     "error",
		Code:     strings.TrimSpace(code),
		Severity: sev,
		Message:  msg,
		Path:     strings.TrimSpace(path),
	}
}

// NewWarningMessage builds a PII-sanitized [schema.Message] of type "warning".
func NewWarningMessage(code, content, path string) schema.Message {
	msg := sanitizeContent(content, code, "checkout warning")
	return schema.Message{
		Type:    "warning",
		Code:    strings.TrimSpace(code),
		Message: msg,
		Path:    strings.TrimSpace(path),
	}
}

// NewRecoverableError builds a PII-sanitized error [schema.Message] with
// severity [SeverityRecoverable].
func NewRecoverableError(code, content, path string) schema.Message {
	return NewErrorMessage(code, SeverityRecoverable, content, path)
}

// NewUnrecoverableError builds a PII-sanitized error [schema.Message] with
// severity [SeverityUnrecoverable] per Google's UCP error-codes specification.
//
// Because UCP 2026-08-25 strict outbound wire validation only enumerates
// recoverable, requires_buyer_input, and requires_buyer_review on
// CheckoutMessage.severity, set [MerchantConfig.WireValidationMode] to
// transport.WireValidationRequestOnly on [NewMerchantMux] when returning
// SeverityUnrecoverable in checkout.messages. Down-level legacy codecs
// automatically translate messages[].message <-> messages[].content.
func NewUnrecoverableError(code, content, path string) schema.Message {
	return NewErrorMessage(code, SeverityUnrecoverable, content, path)
}

// NewEscalationError builds a PII-sanitized error [schema.Message] with
// severity [SeverityRequiresBuyerInput] and an optional HTTPS continueURL for
// buyer handoff/escalation. If continueURL is non-empty and fails
// [discovery.ValidateHTTPSURL] (e.g. http://, javascript:, or userinfo), it is
// omitted fail-safe. Prefer [NewEscalationErrorChecked] to surface invalid URL
// errors explicitly.
func NewEscalationError(code, content, path, continueURL string) schema.Message {
	m := NewErrorMessage(code, SeverityRequiresBuyerInput, content, path)
	if trimmed := strings.TrimSpace(continueURL); trimmed != "" {
		if u, err := discovery.ValidateHTTPSURL(trimmed); err == nil {
			m.ContinueURL = u.String()
		}
	}
	return m
}

// NewEscalationErrorChecked builds a PII-sanitized error [schema.Message] with
// severity [SeverityRequiresBuyerInput], validating that any non-empty
// continueURL is a valid HTTPS URL without userinfo.
func NewEscalationErrorChecked(code, content, path, continueURL string) (schema.Message, error) {
	m := NewErrorMessage(code, SeverityRequiresBuyerInput, content, path)
	if trimmed := strings.TrimSpace(continueURL); trimmed != "" {
		u, err := discovery.ValidateHTTPSURL(trimmed)
		if err != nil {
			return schema.Message{}, fmt.Errorf("google: invalid escalation continue_url: %w", err)
		}
		m.ContinueURL = u.String()
	}
	return m, nil
}

// NewDiscountWarning builds a PII-sanitized warning [schema.Message] for a
// discount code issue (such as [WarnCodeDiscountCodeInvalid] or
// [WarnCodeDiscountCodeExpired]).
func NewDiscountWarning(code, content string) schema.Message {
	return NewWarningMessage(code, content, "")
}

func sanitizeContent(content, code, fallback string) string {
	sanitized := strings.TrimSpace(transport.SanitizeMessage(content))
	if sanitized != "" {
		return sanitized
	}
	if c := strings.TrimSpace(code); c != "" {
		return c
	}
	return fallback
}
