package ap2bridge

import (
	"bytes"
	"cmp"
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"ap2.abcubed3.dev/jcs"
	"ap2.abcubed3.dev/mandate"
	"ap2.abcubed3.dev/provider"
	"ap2.abcubed3.dev/vdc"
	"ap2.abcubed3.dev/verify"
	"ucp.abcubed3.dev/schema"
)

// PaymentMandateExtraction captures a Payment Mandate dSD-JWT chain and
// optional credential provider composite token metadata extracted from a
// UCP CompleteCheckoutRequest.
type PaymentMandateExtraction struct {
	Token  string
	Source string
	// Composite is populated only when CredentialProviderPublicKey is configured
	// and the composite JWS signature is cryptographically verified via
	// provider.ParseCompositePaymentToken.
	Composite *provider.CompositePaymentToken
}

// ExtractPaymentMandateFromRequest inspects CompleteCheckoutRequest (both
// typed structs and raw JSON payloads) for a Payment Mandate or composite
// token inside payment.instruments[*].credential.token, payment_data, or
// instruments[*], falling back to ap2.payment_mandate when enabled.
//
// When a credential carries an opaque PSP token (for Merchant-only deployments
// where VerifyPaymentMandateInProcess is false), it returns (nil, nil) without
// failing.
func ExtractPaymentMandateFromRequest(
	in CompletionInput,
	block *AP2CheckoutBlock,
	now time.Time,
) (*PaymentMandateExtraction, error) {
	return extractPaymentMandateFromRequest(in, block, now, nil)
}

func extractPaymentMandateFromRequest(
	in CompletionInput,
	block *AP2CheckoutBlock,
	now time.Time,
	parsed *parsedCompletionRequest,
) (*PaymentMandateExtraction, error) {
	if now.IsZero() {
		now = time.Now()
	}
	allowedAlgs := in.VerifyOptions.AllowedAlgs

	// 1. Inspect payment.instruments[*].credential / payment_data / instruments[*] from raw JSON first.
	if len(bytes.TrimSpace(in.CompleteRequestPayload)) > 0 {
		reqParsed := parsed
		if reqParsed == nil {
			reqParsed, _ = parseCompletionRequest(in.CompleteRequestPayload)
		}
		for _, tok := range extractRawCredentialTokensFromParsed(reqParsed) {
			ext, matched, err := parseCandidatePaymentToken(tok, "credential.token", in.CredentialProviderPublicKey, now, allowedAlgs)
			if err != nil {
				return nil, err
			}
			if matched {
				return ext, nil
			}
		}
	}

	// 2. Inspect typed CompleteCheckoutRequest instruments.
	if in.CompleteRequest != nil {
		var creds []json.RawMessage
		if in.CompleteRequest.Payment != nil {
			for i := range in.CompleteRequest.Payment.Instruments {
				creds = append(creds, in.CompleteRequest.Payment.Instruments[i].Credential)
			}
		}
		if in.CompleteRequest.PaymentData != nil {
			creds = append(creds, in.CompleteRequest.PaymentData.Credential)
		}
		for i := range in.CompleteRequest.Instruments {
			creds = append(creds, in.CompleteRequest.Instruments[i].Credential)
		}
		for _, rawCred := range creds {
			tok := tokenFromCredentialJSON(rawCred)
			if tok == "" {
				continue
			}
			ext, matched, err := parseCandidatePaymentToken(tok, "credential.token", in.CredentialProviderPublicKey, now, allowedAlgs)
			if err != nil {
				return nil, err
			}
			if matched {
				return ext, nil
			}
		}
	}

	// 3. Opt-in / fallback legacy ap2.payment_mandate field.
	// When a CredentialProviderPublicKey is configured, payment mandates must come
	// from a CP-verified composite token rather than an unverified legacy field.
	if in.AllowLegacyAP2PaymentMandate && block != nil && strings.TrimSpace(block.PaymentMandate) != "" && in.CredentialProviderPublicKey == nil {
		return &PaymentMandateExtraction{
			Token:  strings.TrimSpace(block.PaymentMandate),
			Source: "ap2.payment_mandate",
		}, nil
	}

	return nil, nil
}

func extractRawCredentialTokensFromParsed(parsed *parsedCompletionRequest) []string {
	if parsed == nil || parsed.top == nil {
		return nil
	}
	var tokens []string
	collectFromEnvs := func(envs []*schema.TopLevelEnvelope) {
		for _, item := range envs {
			if rawCred, ok := item.Get("credential"); ok {
				if tok := tokenFromCredentialJSON(rawCred); tok != "" {
					tokens = append(tokens, tok)
					continue
				}
			}
			if rawTok, ok := item.Get("token"); ok {
				if tok := decodeJSONString(rawTok); tok != "" {
					tokens = append(tokens, tok)
				}
			}
		}
	}
	if payInstEnvs, err := parsed.paymentInstrumentsEnvelopes(); err == nil {
		collectFromEnvs(payInstEnvs)
	}
	if instEnvs, err := parsed.topInstrumentsEnvelopes(); err == nil {
		collectFromEnvs(instEnvs)
	}
	if pdEnv, err := parsed.paymentDataEnvelope(); err == nil && pdEnv != nil {
		if rawCred, ok := pdEnv.Get("credential"); ok {
			if tok := tokenFromCredentialJSON(rawCred); tok != "" {
				tokens = append(tokens, tok)
				return tokens
			}
		}
		if rawTok, ok := pdEnv.Get("token"); ok {
			if tok := decodeJSONString(rawTok); tok != "" {
				tokens = append(tokens, tok)
			}
		}
	}
	return tokens
}

func tokenFromCredentialJSON(rawCred json.RawMessage) string {
	trimmed := bytes.TrimSpace(rawCred)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return ""
	}
	if trimmed[0] == '"' {
		var s string
		if json.Unmarshal(trimmed, &s) == nil {
			return strings.TrimSpace(s)
		}
		return ""
	}
	if trimmed[0] == '{' {
		env, err := schema.ParseOrderedTopLevelEnvelope(trimmed)
		if err != nil {
			return ""
		}
		if rawTok, ok := env.Get("token"); ok {
			if tok := decodeJSONString(rawTok); tok != "" {
				return strings.TrimSpace(tok)
			}
		}
		if rawChain, ok := env.Get("payment_mandate_chain"); ok {
			if chain := decodeJSONString(rawChain); chain != "" {
				return strings.TrimSpace(string(trimmed))
			}
		}
		if rawPM, ok := env.Get("payment_mandate"); ok {
			if pm := decodeJSONString(rawPM); pm != "" {
				return strings.TrimSpace(string(trimmed))
			}
		}
	}
	return ""
}

func parseCandidatePaymentToken(
	tok string,
	source string,
	cpPub crypto.PublicKey,
	now time.Time,
	allowedAlgs []string,
) (*PaymentMandateExtraction, bool, error) {
	trimmed := strings.TrimSpace(tok)
	if trimmed == "" {
		return nil, false, nil
	}

	// JSON composite object carrying payment_mandate_chain or payment_mandate.
	if strings.HasPrefix(trimmed, "{") {
		if cpPub != nil {
			return nil, true, fmt.Errorf("%w: unsigned JSON payment token rejected when CredentialProviderPublicKey is configured", ErrMandateInvalidSignature)
		}
		var obj struct {
			PaymentMandateChain string `json:"payment_mandate_chain"`
			PaymentMandate      string `json:"payment_mandate"`
			TransactionID       string `json:"transaction_id"`
		}
		if json.Unmarshal([]byte(trimmed), &obj) == nil {
			chain := cmp.Or(strings.TrimSpace(obj.PaymentMandateChain), strings.TrimSpace(obj.PaymentMandate))
			if chain != "" {
				return &PaymentMandateExtraction{Token: chain, Source: source}, true, nil
			}
		}
		return nil, false, nil
	}

	// Raw SD-JWT / dSD-JWT chain contains '~'.
	if strings.Contains(trimmed, "~") && strings.Contains(trimmed, ".") {
		if cpPub != nil {
			return nil, true, fmt.Errorf("%w: raw payment mandate chain rejected when CredentialProviderPublicKey is configured", ErrMandateInvalidSignature)
		}
		return &PaymentMandateExtraction{Token: trimmed, Source: source}, true, nil
	}

	// CP composite compact JWS (header.payload.sig) with typ ap2-payment-token+jwt.
	if strings.Count(trimmed, ".") == 2 {
		hdr, err := vdc.ParseUnverifiedJWSHeader(trimmed)
		if err == nil && hdr.Typ == provider.TypCompositePaymentToken {
			if cpPub != nil {
				comp, err := provider.ParseCompositePaymentToken(cpPub, trimmed, now, allowedAlgs)
				if err != nil {
					return nil, true, fmt.Errorf("%w: verifying composite payment token: %w", ErrMandateInvalidSignature, err)
				}
				return &PaymentMandateExtraction{
					Token:     comp.PaymentMandateChain,
					Source:    source,
					Composite: comp,
				}, true, nil
			}
			// Without CP key configured, extract only the inner dSD-JWT chain so AP2
			// VerifyPaymentMandateChain still verifies all cryptographic user/delegation
			// signatures, leaving Composite nil so unverified outer fields are never trusted.
			parts := strings.Split(trimmed, ".")
			if len(parts) == 3 && parts[1] != "" && !strings.ContainsAny(parts[1], "\r\n= \t+/") {
				if raw, dErr := base64.RawURLEncoding.Strict().DecodeString(parts[1]); dErr == nil {
					if canon, cErr := jcs.Canonicalize(raw); cErr == nil {
						var comp struct {
							PaymentMandateChain string `json:"payment_mandate_chain"`
						}
						if json.Unmarshal(canon, &comp) == nil && comp.PaymentMandateChain != "" {
							return &PaymentMandateExtraction{
								Token:  comp.PaymentMandateChain,
								Source: source,
							}, true, nil
						}
					}
				}
			}
		}
	}

	// Opaque PSP token.
	return nil, false, nil
}

func verifyEmbeddedCheckoutBinding(
	ctx context.Context,
	in CompletionInput,
	vOpts verify.ChainVerifyOptions,
	chkChain *verify.VerifiedCheckoutChain,
	canonSessionPayload []byte,
	effectiveCommitment *mandate.Amount,
) (json.RawMessage, error) {
	embeddedVal, hasEmbedded := extractEmbeddedCheckoutClaim(chkChain)
	if !hasEmbedded {
		if in.RequireEmbeddedCheckout {
			return nil, fmt.Errorf("%w: ap2.checkout_mandate does not embed signed checkout object", ErrMandateScopeMismatch)
		}
		if len(in.ExpectedSKUs) > 0 && chkChain != nil && chkChain.Checkout != nil {
			if err := verifyExpectedSKUsMatch(chkChain.Checkout.LineItems, in.ExpectedSKUs); err != nil {
				return nil, err
			}
		}
		return nil, nil
	}

	embeddedRaw, err := json.Marshal(embeddedVal)
	if err != nil {
		return nil, fmt.Errorf("%w: encoding embedded checkout claim: %w", ErrMandateScopeMismatch, err)
	}

	merchPub := in.MerchantPublicKey
	if merchPub == nil {
		merchPub = vOpts.MerchantPublicKey
	}

	var authOpts []VerifyAuthOption
	if in.MerchantProfile != nil {
		authOpts = append(authOpts, WithProfile(in.MerchantProfile))
	}
	if in.MerchantKeyResolver != nil {
		authOpts = append(authOpts, WithKeyResolver(in.MerchantKeyResolver))
	}
	if len(vOpts.AllowedAlgs) > 0 {
		authOpts = append(authOpts, WithAllowedAlgs(vOpts.AllowedAlgs...))
	}
	authOpts = append(authOpts, WithAuthContext(ctx))

	var canonEmbedded []byte
	if merchPub != nil || in.MerchantProfile != nil || in.MerchantKeyResolver != nil {
		_, _, canonEmbedded, err = verifyMerchantAuthorizationRawCanon(merchPub, embeddedRaw, authOpts...)
		if err != nil {
			return nil, err
		}
	} else {
		// Even when caller omitted a verification key, reject missing ap2.merchant_authorization field.
		blk, ok, err := ExtractAP2BlockFromJSON(embeddedRaw)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrMerchantAuthorizationInvalid, err)
		}
		if !ok || blk.MerchantAuthorization == "" {
			return nil, ErrMerchantAuthorizationMissing
		}
		canonEmbedded, err = CanonicalCheckoutWithoutAP2(embeddedRaw)
		if err != nil {
			return nil, fmt.Errorf("%w: canonicalizing embedded checkout: %w", ErrMandateScopeMismatch, err)
		}
	}

	switch {
	case len(canonSessionPayload) > 0:
		if subtle.ConstantTimeCompare(canonEmbedded, canonSessionPayload) != 1 {
			return nil, fmt.Errorf("%w: embedded checkout differs from authoritative checkout payload", ErrMandateScopeMismatch)
		}
	case in.ExpectedCheckoutDigest != "":
		sum := sha256.Sum256(canonEmbedded)
		digest := base64.RawURLEncoding.EncodeToString(sum[:])
		if subtle.ConstantTimeCompare([]byte(digest), []byte(in.ExpectedCheckoutDigest)) != 1 {
			return nil, fmt.Errorf("%w: embedded checkout digest %q != session digest %q", ErrMandateScopeMismatch, digest, in.ExpectedCheckoutDigest)
		}
	case chkChain != nil && len(chkChain.CheckoutPayload) > 0:
		if canonChk, cErr := CanonicalCheckoutWithoutAP2(chkChain.CheckoutPayload); cErr == nil {
			if subtle.ConstantTimeCompare(canonEmbedded, canonChk) != 1 {
				return nil, fmt.Errorf("%w: embedded checkout differs from signed checkout payload", ErrMandateScopeMismatch)
			}
		}
	}

	if err := verifyEmbeddedCheckoutTerms(embeddedRaw, in, effectiveCommitment); err != nil {
		return nil, err
	}
	return embeddedRaw, nil
}

func verifyCheckoutDigestMatch(expectedDigest string, chkChain *verify.VerifiedCheckoutChain) error {
	if chkChain == nil || chkChain.ClosedMandate == nil {
		return fmt.Errorf("%w: missing verified checkout mandate", ErrMandateScopeMismatch)
	}
	if subtle.ConstantTimeCompare([]byte(chkChain.ClosedMandate.CheckoutHash), []byte(expectedDigest)) == 1 {
		return nil
	}
	parts := strings.Split(chkChain.ClosedMandate.CheckoutJWT, ".")
	if len(parts) == 3 && parts[1] != "" {
		if rawPayload, err := base64.RawURLEncoding.Strict().DecodeString(parts[1]); err == nil {
			if canon, err := CanonicalCheckoutWithoutAP2(rawPayload); err == nil {
				sum := sha256.Sum256(canon)
				payloadDigest := base64.RawURLEncoding.EncodeToString(sum[:])
				if subtle.ConstantTimeCompare([]byte(payloadDigest), []byte(expectedDigest)) == 1 {
					return nil
				}
			}
		}
	}
	return fmt.Errorf("%w: checkout digest mismatch against session %q", verify.ErrCheckoutDigestMismatch, expectedDigest)
}

func extractEmbeddedCheckoutClaim(chkChain *verify.VerifiedCheckoutChain) (any, bool) {
	if chkChain == nil || chkChain.ParsedChain == nil {
		return nil, false
	}
	hop := chkChain.ParsedChain.TerminalHop
	if val, ok := hop.Claims["checkout"]; ok && val != nil {
		return val, true
	}
	for _, item := range hop.DelegateItems {
		if val, ok := item["checkout"]; ok && val != nil {
			return val, true
		}
	}
	return nil, false
}

func verifyEmbeddedCheckoutTerms(embeddedRaw []byte, in CompletionInput, effectiveCommitment *mandate.Amount) error {
	embCtx, err := verify.ExtractCheckoutContext(embeddedRaw)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrMandateScopeMismatch, err)
	}

	if in.Checkout != nil {
		if in.Checkout.ID != "" && embCtx.ID != in.Checkout.ID {
			return fmt.Errorf("%w: embedded checkout id %q != %q", ErrMandateScopeMismatch, embCtx.ID, in.Checkout.ID)
		}
		if in.Checkout.Currency != "" && embCtx.Currency != in.Checkout.Currency {
			return fmt.Errorf("%w: embedded currency %q != %q", ErrMandateScopeMismatch, embCtx.Currency, in.Checkout.Currency)
		}
		if wantTotal, ok := findTotalEntry(in.Checkout.Totals); ok && (!embCtx.HasTotal || embCtx.TotalAmount != wantTotal) {
			return fmt.Errorf("%w: embedded total %d != %d", ErrMandateScopeMismatch, embCtx.TotalAmount, wantTotal)
		}
	}

	expectedCommitment := effectiveCommitment
	if expectedCommitment == nil {
		expectedCommitment = in.ExpectedCommitmentTotal
	}
	if expectedCommitment == nil {
		expectedCommitment = in.ExpectedTotal
	}
	if expectedCommitment != nil {
		if embCtx.Currency == "" || embCtx.Currency != expectedCommitment.Currency {
			return fmt.Errorf("%w: embedded currency %q != expected %q", ErrMandateScopeMismatch, embCtx.Currency, expectedCommitment.Currency)
		}
		if !embCtx.HasTotal || embCtx.TotalAmount != expectedCommitment.Amount {
			return fmt.Errorf("%w: embedded total %d != expected %d", ErrMandateScopeMismatch, embCtx.TotalAmount, expectedCommitment.Amount)
		}
	}

	if len(in.ExpectedSKUs) > 0 {
		if err := verifyExpectedSKUsMatch(embCtx.LineItems, in.ExpectedSKUs); err != nil {
			return err
		}
	}
	return nil
}

func verifyExpectedSKUsMatch(items []verify.CartLineItem, expectedSKUs []string) error {
	embSKUs := make([]string, 0, len(items))
	for _, li := range items {
		if li.ID != "" {
			embSKUs = append(embSKUs, li.ID)
		}
	}
	slices.Sort(embSKUs)
	wantSKUs := slices.Clone(expectedSKUs)
	slices.Sort(wantSKUs)
	if !slices.Equal(embSKUs, wantSKUs) {
		return fmt.Errorf("%w: embedded line_items %v != session line_items %v", ErrMandateScopeMismatch, embSKUs, wantSKUs)
	}
	return nil
}
