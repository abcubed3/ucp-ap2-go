// Package verify provides pure, stateless cryptographic verification for AP2 v0.2
// Direct and Autonomous mandate chains, constraint evaluation, and 5-step dispute auditing.
package verify

import (
	"errors"
	"fmt"

	"ap2.abcubed3.dev/vdc"
)

var (
	// ErrAlgDisallowed indicates a forbidden, unsupported, or key-mismatched JWS algorithm.
	ErrAlgDisallowed = errors.New("verify: algorithm disallowed")
	// ErrCritUnsupported indicates an unsupported or unsatisfied JWS crit header.
	ErrCritUnsupported = errors.New("verify: crit header unsupported")
	// ErrSignatureInvalid indicates a missing, malformed, or invalid cryptographic signature.
	ErrSignatureInvalid = errors.New("verify: signature invalid")
	// ErrExpired indicates a mandate or token has passed its expiration timestamp.
	ErrExpired = errors.New("verify: mandate expired")
	// ErrNotYetValid indicates a mandate or token is not yet active per nbf/not_before.
	ErrNotYetValid = errors.New("verify: mandate not yet valid")
	// ErrCNFKeyMismatch indicates missing, mismatched, or unproven cnf delegated key binding.
	ErrCNFKeyMismatch = errors.New("verify: cnf key mismatch")
	// ErrCheckoutDigestMismatch indicates the checkout payload does not match ClosedCheckoutMandate.CheckoutHash.
	ErrCheckoutDigestMismatch = errors.New("verify: checkout digest mismatch")
	// ErrMissingCheckoutBinding indicates neither CheckoutPayload nor ExpectedCheckoutDigest + ExpectedTotal was supplied.
	ErrMissingCheckoutBinding = fmt.Errorf("%w: missing checkout payload or expected checkout digest/total", ErrCheckoutDigestMismatch)
	// ErrPaymentBindingMismatch indicates ClosedPaymentMandate does not bind cleanly to ClosedCheckoutMandate.
	ErrPaymentBindingMismatch = errors.New("verify: payment binding mismatch")
	// ErrBudgetExceeded indicates checkout total or payment amount exceeds delegated MaxAmount or currency.
	ErrBudgetExceeded = errors.New("verify: budget exceeded")
	// ErrMerchantDisallowed indicates the merchant or SKU is not permitted by constraints or expectations.
	ErrMerchantDisallowed = errors.New("verify: merchant disallowed")
	// ErrInstrumentDisallowed indicates the payment instrument is not permitted by OpenPaymentMandate constraints.
	ErrInstrumentDisallowed = errors.New("verify: instrument disallowed")
	// ErrDisclosureTampered indicates tampered, duplicate, or stripped required SD-JWT disclosures or sd_hash mismatch.
	ErrDisclosureTampered = errors.New("verify: disclosure tampered")
	// ErrHumanApprovalRequired indicates an Open Mandate requires interactive human approval and cannot execute autonomously.
	ErrHumanApprovalRequired = errors.New("verify: human approval required")
	// ErrUnresolvedConstraint indicates an unknown or violated AP2 v0.2 mandate constraint.
	ErrUnresolvedConstraint = errors.New("verify: unresolved constraint")
	// ErrPresetClaimMismatch indicates a downstream delegate altered or omitted a pre-set OpenPaymentMandate claim.
	ErrPresetClaimMismatch = fmt.Errorf("%w: pre-set claim mismatch", ErrUnresolvedConstraint)
	// ErrRecurrenceExceeded indicates a payment.agent_recurrence occurrence count or period boundary was violated.
	ErrRecurrenceExceeded = fmt.Errorf("%w: recurrence limit or period violated", ErrUnresolvedConstraint)
	// ErrInvalidMandate indicates a structurally invalid mandate payload or vct version.
	ErrInvalidMandate = errors.New("verify: invalid mandate")
	// ErrMissingKeyBinding indicates a required kb+jwt key binding presentation was omitted.
	ErrMissingKeyBinding = errors.New("verify: missing key binding")
	// ErrAudienceMismatch indicates a missing, malformed, or mismatched aud claim.
	ErrAudienceMismatch = errors.New("verify: audience mismatch")
	// ErrNonceMismatch indicates a missing or mismatched nonce claim.
	ErrNonceMismatch = errors.New("verify: nonce mismatch")
)

func mapVDCError(err error) error {
	switch {
	case errors.Is(err, vdc.ErrAlgDisallowed):
		return fmt.Errorf("%w: %w", ErrAlgDisallowed, err)
	case errors.Is(err, vdc.ErrCritUnsupported):
		return fmt.Errorf("%w: %w", ErrCritUnsupported, err)
	case errors.Is(err, vdc.ErrExpired):
		return fmt.Errorf("%w: %w", ErrExpired, err)
	case errors.Is(err, vdc.ErrNotYetValid):
		return fmt.Errorf("%w: %w", ErrNotYetValid, err)
	case errors.Is(err, vdc.ErrCNFKeyMismatch):
		return fmt.Errorf("%w: %w", ErrCNFKeyMismatch, err)
	case errors.Is(err, vdc.ErrDisclosureTampered):
		return fmt.Errorf("%w: %w", ErrDisclosureTampered, err)
	case errors.Is(err, vdc.ErrCheckoutJWTMismatch):
		return fmt.Errorf("%w: %w", ErrCheckoutDigestMismatch, err)
	case errors.Is(err, vdc.ErrMissingKeyBinding):
		return fmt.Errorf("%w: %w", ErrMissingKeyBinding, err)
	case errors.Is(err, vdc.ErrAudienceMismatch):
		return fmt.Errorf("%w: %w", ErrAudienceMismatch, err)
	case errors.Is(err, vdc.ErrNonceMismatch):
		return fmt.Errorf("%w: %w", ErrNonceMismatch, err)
	case errors.Is(err, vdc.ErrInvalidChain),
		errors.Is(err, vdc.ErrMalformedToken),
		errors.Is(err, vdc.ErrLowEntropyCheckoutJWT),
		errors.Is(err, vdc.ErrMissingAudienceOrNonce):
		return fmt.Errorf("%w: %w", ErrInvalidMandate, err)
	case errors.Is(err, vdc.ErrSignatureInvalid):
		return fmt.Errorf("%w: %w", ErrSignatureInvalid, err)
	default:
		return err
	}
}

// ErrorCode returns a stable, PII-free error code string for telemetry reporting.
func ErrorCode(err error) string {
	if err == nil {
		return ""
	}
	switch {
	case errors.Is(err, ErrAlgDisallowed):
		return "alg_disallowed"
	case errors.Is(err, ErrCritUnsupported):
		return "crit_unsupported"
	case errors.Is(err, ErrCNFKeyMismatch):
		return "cnf_key_mismatch"
	case errors.Is(err, ErrMissingKeyBinding):
		return "missing_key_binding"
	case errors.Is(err, ErrAudienceMismatch):
		return "audience_mismatch"
	case errors.Is(err, ErrNonceMismatch):
		return "nonce_mismatch"
	case errors.Is(err, ErrSignatureInvalid):
		return "signature_invalid"
	case errors.Is(err, ErrExpired):
		return "expired"
	case errors.Is(err, ErrNotYetValid):
		return "not_yet_valid"
	case errors.Is(err, ErrMissingCheckoutBinding):
		return "missing_checkout_binding"
	case errors.Is(err, ErrCheckoutDigestMismatch):
		return "checkout_digest_mismatch"
	case errors.Is(err, ErrPaymentBindingMismatch):
		return "payment_binding_mismatch"
	case errors.Is(err, ErrBudgetExceeded):
		return "budget_exceeded"
	case errors.Is(err, ErrMerchantDisallowed):
		return "merchant_disallowed"
	case errors.Is(err, ErrInstrumentDisallowed):
		return "instrument_disallowed"
	case errors.Is(err, ErrDisclosureTampered):
		return "disclosure_tampered"
	case errors.Is(err, ErrHumanApprovalRequired):
		return "human_approval_required"
	case errors.Is(err, ErrPresetClaimMismatch):
		return "preset_claim_mismatch"
	case errors.Is(err, ErrRecurrenceExceeded):
		return "recurrence_exceeded"
	case errors.Is(err, ErrUnresolvedConstraint):
		return "unresolved_constraint"
	case errors.Is(err, ErrInvalidMandate):
		return "invalid_mandate"
	default:
		return "verification_error"
	}
}
