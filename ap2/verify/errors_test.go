package verify

import (
	"errors"
	"fmt"
	"testing"

	"ap2.abcubed3.dev/vdc"
)

func TestMapVDCErrorAndErrorCode(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name       string
		vdcErr     error
		wantVerify error
		wantCode   string
	}{
		{"alg_disallowed", vdc.ErrAlgDisallowed, ErrAlgDisallowed, "alg_disallowed"},
		{"crit_unsupported", vdc.ErrCritUnsupported, ErrCritUnsupported, "crit_unsupported"},
		{"expired", vdc.ErrExpired, ErrExpired, "expired"},
		{"not_yet_valid", vdc.ErrNotYetValid, ErrNotYetValid, "not_yet_valid"},
		{"cnf_key_mismatch", vdc.ErrCNFKeyMismatch, ErrCNFKeyMismatch, "cnf_key_mismatch"},
		{"disclosure_tampered", vdc.ErrDisclosureTampered, ErrDisclosureTampered, "disclosure_tampered"},
		{"checkout_jwt_mismatch", vdc.ErrCheckoutJWTMismatch, ErrCheckoutDigestMismatch, "checkout_digest_mismatch"},
		{"missing_key_binding", vdc.ErrMissingKeyBinding, ErrMissingKeyBinding, "missing_key_binding"},
		{"audience_mismatch", vdc.ErrAudienceMismatch, ErrAudienceMismatch, "audience_mismatch"},
		{"nonce_mismatch", vdc.ErrNonceMismatch, ErrNonceMismatch, "nonce_mismatch"},
		{"invalid_chain", vdc.ErrInvalidChain, ErrInvalidMandate, "invalid_mandate"},
		{"malformed_token", vdc.ErrMalformedToken, ErrInvalidMandate, "invalid_mandate"},
		{"low_entropy_checkout_jwt", vdc.ErrLowEntropyCheckoutJWT, ErrInvalidMandate, "invalid_mandate"},
		{"missing_aud_or_nonce", vdc.ErrMissingAudienceOrNonce, ErrInvalidMandate, "invalid_mandate"},
		{"signature_invalid", vdc.ErrSignatureInvalid, ErrSignatureInvalid, "signature_invalid"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			wrapped := fmt.Errorf("hop 0: %w", tc.vdcErr)
			got := mapVDCError(wrapped)
			if !errors.Is(got, tc.wantVerify) {
				t.Fatalf("mapVDCError(%v) = %v, want verify sentinel %v", tc.vdcErr, got, tc.wantVerify)
			}
			if !errors.Is(got, tc.vdcErr) {
				t.Fatalf("mapVDCError(%v) = %v, lost underlying vdc sentinel", tc.vdcErr, got)
			}
			if !errors.Is(tc.wantVerify, ErrSignatureInvalid) && errors.Is(got, ErrSignatureInvalid) {
				t.Fatalf("mapVDCError(%v) = %v, must not match ErrSignatureInvalid", tc.vdcErr, got)
			}
			if code := ErrorCode(got); code != tc.wantCode {
				t.Fatalf("ErrorCode(%v) = %q, want %q", got, code, tc.wantCode)
			}
		})
	}

	// Unrecognized errors pass through directly without being misclassified as ErrSignatureInvalid.
	customErr := errors.New("custom key provider timeout")
	got := mapVDCError(customErr)
	if !errors.Is(got, customErr) {
		t.Fatalf("mapVDCError(custom) = %v, want %v", got, customErr)
	}
	if errors.Is(got, ErrSignatureInvalid) {
		t.Fatalf("mapVDCError(custom) = %v, must not wrap ErrSignatureInvalid", got)
	}
	if code := ErrorCode(got); code != "verification_error" {
		t.Fatalf("ErrorCode(custom) = %q, want %q", code, "verification_error")
	}
}
