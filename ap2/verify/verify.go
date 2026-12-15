package verify

import (
	"bytes"
	"context"
	"crypto"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ap2/jcs"
	"github.com/abcubed3/ucp-ap2-go/ap2/mandate"
	"github.com/abcubed3/ucp-ap2-go/ap2/telemetry"
	"github.com/abcubed3/ucp-ap2-go/ap2/vdc"
)

// DirectInput contains the mandates, checkout payload, and trust anchor for
// verifying a human-present AP2 Direct flow.
type DirectInput struct {
	ClosedCheckoutVDC      string
	ClosedPaymentVDC       string
	CheckoutPayload        []byte
	ExpectedCheckoutDigest string
	ExpectedTotal          *mandate.Money
	UserPublicKey          *vdc.JWK
	ExpectedMerchantID     string
	ExpectedAudience       string
	ExpectedNonce          string
}

// AutonomousInput contains the Open/Closed mandate chain, checkout payload, and
// trust anchor for verifying a delegated AP2 Autonomous flow.
type AutonomousInput struct {
	OpenCheckoutVDC        string
	OpenPaymentVDC         string
	ClosedCheckoutVDC      string
	ClosedPaymentVDC       string
	CheckoutPayload        []byte
	ExpectedCheckoutDigest string
	ExpectedTotal          *mandate.Money
	ExpectedSKUs           []string
	UserPublicKey          *vdc.JWK
	AgentPublicKey         *vdc.JWK
	ExpectedMerchantID     string
	ExpectedAudience       string
	ExpectedNonce          string
}

// VerifyOptions configures pure, deterministic mandate verification.
//
//nolint:revive // VerifyOptions name is required by the AP2 SDK specification.
type VerifyOptions struct {
	Clock             func() time.Time
	ClockSkew         time.Duration
	AllowedAlgs       []string
	SupportedCrit     []string
	RequireKeyBinding bool
	// MaxKeyBindingAge overrides the maximum freshness window for kb+jwt iat
	// timestamps (zero uses vdc.DefaultMaxKeyBindingAge; negative disables).
	MaxKeyBindingAge time.Duration
	// AllowMissingCheckoutPayload opts out of fail-closed CheckoutPayload digest
	// verification for decoupled payment-processor-only verifiers.
	AllowMissingCheckoutPayload bool
	// AllowMissingExpiration permits mandates without an exp / expires_at timestamp.
	AllowMissingExpiration bool
	Observer               telemetry.Observer
	Context                context.Context
}

// VerifiedSummary returns the validated identifiers, digests, amounts, and
// delegated key binding produced by a successful chain verification.
type VerifiedSummary struct {
	Mode                    string
	MerchantID              string
	CheckoutID              string
	CheckoutHash            string
	CheckoutMandateHash     string
	PaymentMandateHash      string
	OpenCheckoutMandateHash string
	OpenPaymentMandateHash  string
	OpenPaymentIssuerHash   string
	Total                   mandate.Money
	Amount                  mandate.Money
	Instrument              mandate.PaymentInstrument
	OpenCheckoutMandateID   string
	OpenPaymentMandateID    string
	ClosedCheckoutMandateID string
	ClosedPaymentMandateID  string
	OpenCheckoutJTI         string
	OpenPaymentJTI          string
	ClosedCheckoutJTI       string
	ClosedPaymentJTI        string
	OpenPaymentMaxAmount    mandate.Money
	OpenPaymentExpiresAt    time.Time
	ClosedCheckoutExpiresAt time.Time
	ClosedPaymentExpiresAt  time.Time
	AgentKeyThumbprint      string
	VerifiedAt              time.Time
}

// VerifyDirect performs pure, stateless verification of a human-present Direct
// ClosedCheckoutMandate and ClosedPaymentMandate pair.
//
//nolint:revive // VerifyDirect name is required by the AP2 SDK specification.
func VerifyDirect(input DirectInput, opts VerifyOptions) (*VerifiedSummary, error) {
	return VerifyDirectContext(opts.Context, input, opts)
}

// VerifyDirectContext performs pure, stateless verification of a human-present
// Direct ClosedCheckoutMandate and ClosedPaymentMandate pair under ctx,
// propagating active spans through [telemetry.StartVerify].
//
//nolint:revive // VerifyDirectContext name is required by the AP2 SDK specification.
func VerifyDirectContext(ctx context.Context, input DirectInput, opts VerifyOptions) (summary *VerifiedSummary, err error) {
	clk := opts.Clock
	if clk == nil {
		clk = time.Now
	}
	now := clk()
	ctx = effectiveContext(ctx, opts.Context)
	_, endSpan := telemetry.StartVerify(ctx, opts.Observer, telemetry.ModeDirect)
	defer finishVerifySpan(endSpan, telemetry.ModeDirect, clk, now, &err)

	userPub, err := validateRootPublicKey(input.UserPublicKey)
	if err != nil {
		return nil, err
	}

	ccParsed, closedCheckout, err := parseAndVerifyClosedCheckout(
		input.ClosedCheckoutVDC, userPub, false, opts.RequireKeyBinding, now, opts, input.ExpectedAudience, input.ExpectedNonce,
	)
	if err != nil {
		return nil, err
	}

	cpParsed, closedPayment, err := parseAndVerifyClosedPayment(
		input.ClosedPaymentVDC, userPub, false, opts.RequireKeyBinding, now, opts, input.ExpectedAudience, input.ExpectedNonce,
	)
	if err != nil {
		return nil, err
	}

	if err := verifyCheckoutAndPaymentBinding(
		input.CheckoutPayload,
		input.ExpectedCheckoutDigest,
		input.ExpectedTotal,
		input.ClosedCheckoutVDC,
		input.ExpectedMerchantID,
		closedCheckout,
		closedPayment,
		opts.AllowMissingCheckoutPayload,
	); err != nil {
		return nil, err
	}

	return &VerifiedSummary{
		Mode:                    telemetry.ModeDirect,
		MerchantID:              closedCheckout.MerchantID,
		CheckoutID:              closedCheckout.CheckoutID,
		CheckoutHash:            closedCheckout.CheckoutHash,
		CheckoutMandateHash:     vdc.DigestToken(input.ClosedCheckoutVDC),
		PaymentMandateHash:      vdc.DigestToken(input.ClosedPaymentVDC),
		Total:                   closedCheckout.Total,
		Amount:                  closedPayment.Amount,
		Instrument:              closedPayment.Instrument,
		ClosedCheckoutMandateID: closedCheckout.MandateID,
		ClosedPaymentMandateID:  closedPayment.MandateID,
		ClosedCheckoutJTI:       claimString(ccParsed.Claims, "jti"),
		ClosedPaymentJTI:        claimString(cpParsed.Claims, "jti"),
		ClosedCheckoutExpiresAt: effectiveExpiry(ccParsed.Claims, closedCheckout.ExpiresAt),
		ClosedPaymentExpiresAt:  effectiveExpiry(cpParsed.Claims, closedPayment.ExpiresAt),
		VerifiedAt:              now,
	}, nil
}

// VerifyAutonomous performs pure, stateless verification of a delegated AP2
// Autonomous OpenCheckout -> ClosedCheckout and OpenPayment -> ClosedPayment
// mandate chain, enforcing cnf key delegation, kb+jwt proof-of-possession,
// budget caps, merchant/instrument constraints, and checkout/payment digests.
//
//nolint:revive // VerifyAutonomous name is required by the AP2 SDK specification.
func VerifyAutonomous(input AutonomousInput, opts VerifyOptions) (*VerifiedSummary, error) {
	return VerifyAutonomousContext(opts.Context, input, opts)
}

// VerifyAutonomousContext performs pure, stateless verification of a delegated
// AP2 Autonomous mandate chain under ctx, propagating active spans through
// [telemetry.StartVerify].
//
//nolint:revive // VerifyAutonomousContext name is required by the AP2 SDK specification.
func VerifyAutonomousContext(ctx context.Context, input AutonomousInput, opts VerifyOptions) (summary *VerifiedSummary, err error) {
	clk := opts.Clock
	if clk == nil {
		clk = time.Now
	}
	now := clk()
	ctx = effectiveContext(ctx, opts.Context)
	_, endSpan := telemetry.StartVerify(ctx, opts.Observer, telemetry.ModeAutonomous)
	defer finishVerifySpan(endSpan, telemetry.ModeAutonomous, clk, now, &err)

	userPub, err := validateRootPublicKey(input.UserPublicKey)
	if err != nil {
		return nil, err
	}

	ocParsed, openCheckout, err := parseAndVerifyOpenCheckout(input.OpenCheckoutVDC, userPub, now, opts, input.ExpectedAudience, input.ExpectedNonce)
	if err != nil {
		return nil, err
	}
	opParsed, openPayment, err := parseAndVerifyOpenPayment(input.OpenPaymentVDC, userPub, now, opts, input.ExpectedAudience, input.ExpectedNonce)
	if err != nil {
		return nil, err
	}

	if !ocParsed.CNF.Equal(opParsed.CNF) {
		return nil, fmt.Errorf("%w: open checkout and open payment cnf keys differ", ErrCNFKeyMismatch)
	}
	delegatedJWK := ocParsed.CNF
	delegatedPub, err := delegatedJWK.PublicKey()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrCNFKeyMismatch, err)
	}
	delegatedThumbprint, err := delegatedJWK.Thumbprint()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrCNFKeyMismatch, err)
	}

	agentPub := delegatedPub
	if input.AgentPublicKey != nil {
		if !input.AgentPublicKey.Equal(delegatedJWK) {
			return nil, fmt.Errorf("%w: provided AgentPublicKey does not match delegated cnf key", ErrCNFKeyMismatch)
		}
		agentPub, err = input.AgentPublicKey.PublicKey()
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrCNFKeyMismatch, err)
		}
	}

	var closedAud, closedNonce string
	if opts.RequireKeyBinding {
		closedAud = input.ExpectedAudience
		closedNonce = input.ExpectedNonce
	}

	ccParsed, closedCheckout, err := parseAndVerifyClosedCheckout(
		input.ClosedCheckoutVDC, agentPub, false, opts.RequireKeyBinding, now, opts, closedAud, closedNonce,
	)
	if err != nil {
		return nil, mapAutonomousAgentKeyError(err)
	}
	if !opts.RequireKeyBinding && input.ExpectedAudience != "" {
		if rawAud, hasAud := ccParsed.Claims["aud"]; hasAud && !audienceMatches(rawAud, input.ExpectedAudience) {
			return nil, fmt.Errorf("%w: closed checkout aud mismatch", ErrSignatureInvalid)
		}
	}

	cpParsed, closedPayment, err := parseAndVerifyClosedPayment(
		input.ClosedPaymentVDC, agentPub, false, opts.RequireKeyBinding, now, opts, closedAud, closedNonce,
	)
	if err != nil {
		return nil, mapAutonomousAgentKeyError(err)
	}
	if !opts.RequireKeyBinding && input.ExpectedAudience != "" {
		if rawAud, hasAud := cpParsed.Claims["aud"]; hasAud && !audienceMatches(rawAud, input.ExpectedAudience) {
			return nil, fmt.Errorf("%w: closed payment aud mismatch", ErrSignatureInvalid)
		}
	}

	openCheckoutHash := vdc.DigestToken(input.OpenCheckoutVDC)
	if closedCheckout.OpenCheckoutMandateHash == "" ||
		!equalDigest(closedCheckout.OpenCheckoutMandateHash, openCheckoutHash) {
		return nil, fmt.Errorf("%w: closed checkout open_checkout_mandate_hash missing or mismatched", ErrCheckoutDigestMismatch)
	}
	openPaymentHash := vdc.DigestToken(input.OpenPaymentVDC)
	if closedPayment.OpenPaymentMandateHash == "" ||
		!equalDigest(closedPayment.OpenPaymentMandateHash, openPaymentHash) {
		return nil, fmt.Errorf("%w: closed payment open_payment_mandate_hash missing or mismatched", ErrPaymentBindingMismatch)
	}
	openPaymentIssuerJWT, _, _ := strings.Cut(input.OpenPaymentVDC, "~")
	openPaymentIssuerHash := vdc.DigestToken(openPaymentIssuerJWT)

	if err := verifyCheckoutAndPaymentBinding(
		input.CheckoutPayload,
		input.ExpectedCheckoutDigest,
		input.ExpectedTotal,
		input.ClosedCheckoutVDC,
		input.ExpectedMerchantID,
		closedCheckout,
		closedPayment,
		opts.AllowMissingCheckoutPayload,
	); err != nil {
		return nil, err
	}

	if err := enforceOpenCheckoutConstraints(openCheckout.Constraints, closedCheckout, input.CheckoutPayload, input.ExpectedSKUs, now, opts.ClockSkew); err != nil {
		return nil, err
	}
	if err := enforceOpenPaymentConstraints(openPayment.Constraints, closedPayment, now, opts.ClockSkew); err != nil {
		return nil, err
	}

	return &VerifiedSummary{
		Mode:                    telemetry.ModeAutonomous,
		MerchantID:              closedCheckout.MerchantID,
		CheckoutID:              closedCheckout.CheckoutID,
		CheckoutHash:            closedCheckout.CheckoutHash,
		CheckoutMandateHash:     vdc.DigestToken(input.ClosedCheckoutVDC),
		PaymentMandateHash:      vdc.DigestToken(input.ClosedPaymentVDC),
		OpenCheckoutMandateHash: openCheckoutHash,
		OpenPaymentMandateHash:  openPaymentHash,
		OpenPaymentIssuerHash:   openPaymentIssuerHash,
		Total:                   closedCheckout.Total,
		Amount:                  closedPayment.Amount,
		Instrument:              closedPayment.Instrument,
		OpenCheckoutMandateID:   openCheckout.MandateID,
		OpenPaymentMandateID:    openPayment.MandateID,
		ClosedCheckoutMandateID: closedCheckout.MandateID,
		ClosedPaymentMandateID:  closedPayment.MandateID,
		OpenCheckoutJTI:         claimString(ocParsed.Claims, "jti"),
		OpenPaymentJTI:          claimString(opParsed.Claims, "jti"),
		ClosedCheckoutJTI:       claimString(ccParsed.Claims, "jti"),
		ClosedPaymentJTI:        claimString(cpParsed.Claims, "jti"),
		OpenPaymentMaxAmount:    openPayment.Constraints.MaxAmount,
		OpenPaymentExpiresAt:    effectiveExpiry(opParsed.Claims, openPayment.ExpiresAt, openPayment.Constraints.ExpiresAt),
		ClosedCheckoutExpiresAt: effectiveExpiry(ccParsed.Claims, closedCheckout.ExpiresAt),
		ClosedPaymentExpiresAt:  effectiveExpiry(cpParsed.Claims, closedPayment.ExpiresAt),
		AgentKeyThumbprint:      delegatedThumbprint,
		VerifiedAt:              now,
	}, nil
}

func effectiveContext(primary, fallback context.Context) context.Context {
	if primary != nil {
		return primary
	}
	if fallback != nil {
		return fallback
	}
	return context.Background()
}

func finishVerifySpan(endSpan func(telemetry.VerifyEvent), mode string, clk func() time.Time, start time.Time, errPtr *error) {
	ev := telemetry.VerifyEvent{
		Mode:     mode,
		Outcome:  telemetry.OutcomeSuccess,
		Duration: clk().Sub(start),
	}
	if *errPtr != nil {
		ev.Outcome = telemetry.OutcomeFailure
		ev.ErrCode = ErrorCode(*errPtr)
		ev.Err = *errPtr
	}
	endSpan(ev)
}

func validateRootPublicKey(jwk *vdc.JWK) (crypto.PublicKey, error) {
	if jwk == nil {
		return nil, fmt.Errorf("%w: user public key is required", ErrSignatureInvalid)
	}
	pub, err := jwk.PublicKey()
	if err != nil {
		return nil, fmt.Errorf("%w: invalid user public key: %w", ErrSignatureInvalid, err)
	}
	return pub, nil
}

func parseAndVerifyOpenCheckout(token string, userPub crypto.PublicKey, now time.Time, opts VerifyOptions, aud, nonce string) (*vdc.ParsedSDJWT, *mandate.OpenCheckoutMandate, error) {
	parsed, err := vdc.ParseAndVerifySDJWT(token, vdc.VerifySDJWTOptions{
		IssuerKey:         userPub,
		Now:               now,
		ClockSkew:         opts.ClockSkew,
		AllowedAlgs:       opts.AllowedAlgs,
		SupportedCrit:     opts.SupportedCrit,
		RequireKeyBinding: true,
		MaxKeyBindingAge:  opts.MaxKeyBindingAge,
		RequiredClaims:    []string{"mandate_type", "mandate_id", "constraints"},
		ExpectedAudience:  aud,
		ExpectedNonce:     nonce,
	})
	if err != nil {
		return nil, nil, mapVDCError(err)
	}
	if parsed.CNF == nil {
		return nil, nil, fmt.Errorf("%w: open checkout mandate missing cnf claim", ErrCNFKeyMismatch)
	}
	var m mandate.OpenCheckoutMandate
	if err := vdc.DecodeClaims(parsed.Claims, &m); err != nil {
		return nil, nil, fmt.Errorf("%w: decoding OpenCheckoutMandate: %w", ErrSignatureInvalid, err)
	}
	if err := m.Validate(); err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrSignatureInvalid, err)
	}
	if err := checkMandateExpiration(parsed.Claims, m.ExpiresAt, now, opts.ClockSkew, opts.AllowMissingExpiration); err != nil {
		return nil, nil, err
	}
	if err := checkWindow(m.NotBefore, m.ExpiresAt, now, opts.ClockSkew); err != nil {
		return nil, nil, err
	}
	return parsed, &m, nil
}

func parseAndVerifyOpenPayment(token string, userPub crypto.PublicKey, now time.Time, opts VerifyOptions, aud, nonce string) (*vdc.ParsedSDJWT, *mandate.OpenPaymentMandate, error) {
	parsed, err := vdc.ParseAndVerifySDJWT(token, vdc.VerifySDJWTOptions{
		IssuerKey:         userPub,
		Now:               now,
		ClockSkew:         opts.ClockSkew,
		AllowedAlgs:       opts.AllowedAlgs,
		SupportedCrit:     opts.SupportedCrit,
		RequireKeyBinding: true,
		MaxKeyBindingAge:  opts.MaxKeyBindingAge,
		RequiredClaims:    []string{"mandate_type", "mandate_id", "constraints"},
		ExpectedAudience:  aud,
		ExpectedNonce:     nonce,
	})
	if err != nil {
		return nil, nil, mapVDCError(err)
	}
	if parsed.CNF == nil {
		return nil, nil, fmt.Errorf("%w: open payment mandate missing cnf claim", ErrCNFKeyMismatch)
	}
	var m mandate.OpenPaymentMandate
	if err := vdc.DecodeClaims(parsed.Claims, &m); err != nil {
		return nil, nil, fmt.Errorf("%w: decoding OpenPaymentMandate: %w", ErrSignatureInvalid, err)
	}
	if err := m.Validate(); err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrSignatureInvalid, err)
	}
	if err := checkMandateExpiration(parsed.Claims, m.ExpiresAt, now, opts.ClockSkew, opts.AllowMissingExpiration); err != nil {
		return nil, nil, err
	}
	if err := checkWindow(m.NotBefore, m.ExpiresAt, now, opts.ClockSkew); err != nil {
		return nil, nil, err
	}
	return parsed, &m, nil
}

func parseAndVerifyClosedCheckout(token string, pub crypto.PublicKey, allowEmbedded, requireKB bool, now time.Time, opts VerifyOptions, aud, nonce string) (*vdc.ParsedSDJWT, *mandate.ClosedCheckoutMandate, error) {
	parsed, err := vdc.ParseAndVerifySDJWT(token, vdc.VerifySDJWTOptions{
		IssuerKey:         pub,
		AllowEmbeddedJWK:  allowEmbedded,
		Now:               now,
		ClockSkew:         opts.ClockSkew,
		AllowedAlgs:       opts.AllowedAlgs,
		SupportedCrit:     opts.SupportedCrit,
		RequireKeyBinding: requireKB,
		MaxKeyBindingAge:  opts.MaxKeyBindingAge,
		RequiredClaims:    []string{"mandate_type", "mandate_id", "checkout_id", "merchant_id", "checkout_hash", "total"},
		ExpectedAudience:  aud,
		ExpectedNonce:     nonce,
	})
	if err != nil {
		return nil, nil, mapVDCError(err)
	}
	if parsed.CNF != nil && !parsed.HasKeyBinding {
		return nil, nil, fmt.Errorf("%w: closed checkout mandate has cnf without kb+jwt", ErrSignatureInvalid)
	}
	var m mandate.ClosedCheckoutMandate
	if err := vdc.DecodeClaims(parsed.Claims, &m); err != nil {
		return nil, nil, fmt.Errorf("%w: decoding ClosedCheckoutMandate: %w", ErrSignatureInvalid, err)
	}
	if err := m.Validate(); err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrSignatureInvalid, err)
	}
	if err := checkMandateExpiration(parsed.Claims, m.ExpiresAt, now, opts.ClockSkew, opts.AllowMissingExpiration); err != nil {
		return nil, nil, err
	}
	if err := checkWindow(m.NotBefore, m.ExpiresAt, now, opts.ClockSkew); err != nil {
		return nil, nil, err
	}
	return parsed, &m, nil
}

func parseAndVerifyClosedPayment(token string, pub crypto.PublicKey, allowEmbedded, requireKB bool, now time.Time, opts VerifyOptions, aud, nonce string) (*vdc.ParsedSDJWT, *mandate.ClosedPaymentMandate, error) {
	parsed, err := vdc.ParseAndVerifySDJWT(token, vdc.VerifySDJWTOptions{
		IssuerKey:         pub,
		AllowEmbeddedJWK:  allowEmbedded,
		Now:               now,
		ClockSkew:         opts.ClockSkew,
		AllowedAlgs:       opts.AllowedAlgs,
		SupportedCrit:     opts.SupportedCrit,
		RequireKeyBinding: requireKB,
		MaxKeyBindingAge:  opts.MaxKeyBindingAge,
		RequiredClaims:    []string{"mandate_type", "mandate_id", "merchant_id", "checkout_mandate_hash", "amount", "instrument"},
		ExpectedAudience:  aud,
		ExpectedNonce:     nonce,
	})
	if err != nil {
		return nil, nil, mapVDCError(err)
	}
	if parsed.CNF != nil && !parsed.HasKeyBinding {
		return nil, nil, fmt.Errorf("%w: closed payment mandate has cnf without kb+jwt", ErrSignatureInvalid)
	}
	var m mandate.ClosedPaymentMandate
	if err := vdc.DecodeClaims(parsed.Claims, &m); err != nil {
		return nil, nil, fmt.Errorf("%w: decoding ClosedPaymentMandate: %w", ErrSignatureInvalid, err)
	}
	if err := m.Validate(); err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrSignatureInvalid, err)
	}
	if err := checkMandateExpiration(parsed.Claims, m.ExpiresAt, now, opts.ClockSkew, opts.AllowMissingExpiration); err != nil {
		return nil, nil, err
	}
	if err := checkWindow(m.NotBefore, m.ExpiresAt, now, opts.ClockSkew); err != nil {
		return nil, nil, err
	}
	return parsed, &m, nil
}

func checkWindow(nbf, exp int64, now time.Time, skew time.Duration) error {
	nowUnix := now.Unix()
	if skew < 0 {
		skew = 0
	}
	skewSec := int64(skew.Seconds())
	if nbf > 0 && nowUnix+skewSec < nbf {
		return fmt.Errorf("%w: current time %d precedes not_before %d", ErrNotYetValid, nowUnix, nbf)
	}
	if exp > 0 && nowUnix-skewSec >= exp {
		return fmt.Errorf("%w: current time %d reached expires_at %d", ErrExpired, nowUnix, exp)
	}
	return nil
}

func checkMandateExpiration(claims map[string]any, expiresAt int64, now time.Time, skew time.Duration, allowMissing bool) error {
	nowUnix := now.Unix()
	if skew < 0 {
		skew = 0
	}
	skewSec := int64(skew.Seconds())

	if rawNBF, hasNBF := claims["nbf"]; hasNBF {
		nbf, err := parseNumericClaim(rawNBF)
		if err != nil {
			return fmt.Errorf("%w: invalid nbf: %w", ErrNotYetValid, err)
		}
		if nowUnix+skewSec < nbf {
			return fmt.Errorf("%w: current time %d precedes nbf %d", ErrNotYetValid, nowUnix, nbf)
		}
	}

	hasValidExp := false
	if rawExp, hasExp := claims["exp"]; hasExp {
		exp, err := parseNumericClaim(rawExp)
		if err != nil {
			return fmt.Errorf("%w: invalid exp: %w", ErrExpired, err)
		}
		if nowUnix-skewSec >= exp {
			return fmt.Errorf("%w: current time %d reached exp %d", ErrExpired, nowUnix, exp)
		}
		hasValidExp = true
	}

	if allowMissing || expiresAt > 0 || hasValidExp {
		return nil
	}
	return fmt.Errorf("%w: mandate must declare exp or expires_at", ErrExpired)
}

func parseNumericClaim(v any) (int64, error) {
	switch x := v.(type) {
	case json.Number:
		if i, err := x.Int64(); err == nil {
			return i, nil
		}
		f, err := x.Float64()
		if err != nil {
			return 0, err
		}
		return floatToInt64Checked(f)
	case float64:
		return floatToInt64Checked(x)
	case int64:
		return x, nil
	default:
		return 0, fmt.Errorf("unexpected numeric type %T (RFC 7519 NumericDate must be a JSON number)", v)
	}
}

func floatToInt64Checked(f float64) (int64, error) {
	const (
		minInt64Float = -9223372036854775808.0 // -2^63
		maxInt64Float = 9223372036854775808.0  //  2^63 (exclusive upper bound)
	)
	if math.IsNaN(f) || math.IsInf(f, 0) || f < minInt64Float || f >= maxInt64Float {
		return 0, fmt.Errorf("numeric claim %v out of int64 range", f)
	}
	return int64(f), nil
}

func verifyCheckoutAndPaymentBinding(
	checkoutPayload []byte,
	expectedCheckoutDigest string,
	expectedTotal *mandate.Money,
	closedCheckoutVDC string,
	expectedMerchantID string,
	closedCheckout *mandate.ClosedCheckoutMandate,
	closedPayment *mandate.ClosedPaymentMandate,
	allowMissingPayload bool,
) error {
	if len(checkoutPayload) == 0 {
		if !allowMissingPayload && (expectedCheckoutDigest == "" || expectedTotal == nil) {
			return fmt.Errorf("%w: checkout payload or expected checkout digest/total is required", ErrMissingCheckoutBinding)
		}
	} else {
		digest, err := jcs.DigestSHA256Base64URL(checkoutPayload)
		if err != nil {
			return fmt.Errorf("%w: canonicalizing checkout payload: %w", ErrCheckoutDigestMismatch, err)
		}
		if !equalDigest(digest, closedCheckout.CheckoutHash) {
			return fmt.Errorf("%w: checkout payload digest %q != mandate checkout_hash %q", ErrCheckoutDigestMismatch, digest, closedCheckout.CheckoutHash)
		}
	}

	if err := verifyExpectedDigestAndTotal(expectedCheckoutDigest, expectedTotal, closedCheckout, closedPayment); err != nil {
		return err
	}

	if closedCheckout.MerchantID != closedPayment.MerchantID {
		return fmt.Errorf("%w: checkout merchant %q != payment merchant %q", ErrMerchantDisallowed, closedCheckout.MerchantID, closedPayment.MerchantID)
	}
	if expectedMerchantID != "" && closedCheckout.MerchantID != expectedMerchantID {
		return fmt.Errorf("%w: merchant %q != expected %q", ErrMerchantDisallowed, closedCheckout.MerchantID, expectedMerchantID)
	}

	expectedMandateHash := vdc.DigestToken(closedCheckoutVDC)
	if !equalDigest(closedPayment.CheckoutMandateHash, expectedMandateHash) {
		return fmt.Errorf("%w: checkout_mandate_hash mismatch", ErrPaymentBindingMismatch)
	}
	if closedPayment.Amount.Currency != closedCheckout.Total.Currency ||
		closedPayment.Amount.AmountMinor != closedCheckout.Total.AmountMinor {
		return fmt.Errorf(
			"%w: payment amount %d %s != checkout total %d %s",
			ErrPaymentBindingMismatch,
			closedPayment.Amount.AmountMinor, closedPayment.Amount.Currency,
			closedCheckout.Total.AmountMinor, closedCheckout.Total.Currency,
		)
	}
	return nil
}

func verifyExpectedDigestAndTotal(
	expectedCheckoutDigest string,
	expectedTotal *mandate.Money,
	closedCheckout *mandate.ClosedCheckoutMandate,
	closedPayment *mandate.ClosedPaymentMandate,
) error {
	if expectedCheckoutDigest != "" && !equalDigest(closedCheckout.CheckoutHash, expectedCheckoutDigest) {
		return fmt.Errorf("%w: mandate checkout_hash %q != expected %q", ErrCheckoutDigestMismatch, closedCheckout.CheckoutHash, expectedCheckoutDigest)
	}
	if expectedTotal != nil {
		if closedCheckout.Total != *expectedTotal {
			return fmt.Errorf(
				"%w: checkout total %d %s != expected %d %s",
				ErrCheckoutDigestMismatch,
				closedCheckout.Total.AmountMinor, closedCheckout.Total.Currency,
				expectedTotal.AmountMinor, expectedTotal.Currency,
			)
		}
		if closedPayment.Amount != *expectedTotal {
			return fmt.Errorf(
				"%w: payment amount %d %s != expected %d %s",
				ErrPaymentBindingMismatch,
				closedPayment.Amount.AmountMinor, closedPayment.Amount.Currency,
				expectedTotal.AmountMinor, expectedTotal.Currency,
			)
		}
	}
	return nil
}

func equalDigest(a, b string) bool {
	return len(a) == len(b) && subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func mapAutonomousAgentKeyError(err error) error {
	if errors.Is(err, vdc.ErrSignatureInvalid) && !errors.Is(err, mandate.ErrInvalidMandate) {
		return fmt.Errorf("%w: %w", ErrCNFKeyMismatch, err)
	}
	return err
}

func effectiveExpiry(claims map[string]any, candidates ...int64) time.Time {
	var minExp int64
	update := func(ts int64) {
		if ts <= 0 {
			return
		}
		if minExp == 0 || ts < minExp {
			minExp = ts
		}
	}
	for _, ts := range candidates {
		update(ts)
	}
	if rawExp, ok := claims["exp"]; ok {
		if v, err := parseNumericClaim(rawExp); err == nil {
			update(v)
		}
	}
	if minExp == 0 {
		return time.Time{}
	}
	return time.Unix(minExp, 0).UTC()
}

func enforceOpenCheckoutConstraints(c mandate.Constraints, cc *mandate.ClosedCheckoutMandate, checkoutPayload []byte, expectedSKUs []string, now time.Time, skew time.Duration) error {
	if c.RequiresHumanApproval {
		return fmt.Errorf("%w: open checkout mandate requires human approval", ErrHumanApprovalRequired)
	}
	if err := checkWindow(0, c.ExpiresAt, now, skew); err != nil {
		return err
	}
	if len(c.AllowedMerchants) > 0 && !slices.Contains(c.AllowedMerchants, cc.MerchantID) {
		return fmt.Errorf("%w: merchant %q not in checkout allowed_merchants", ErrMerchantDisallowed, cc.MerchantID)
	}
	if !c.MaxAmount.IsZero() {
		if cc.Total.Currency != c.MaxAmount.Currency || cc.Total.AmountMinor > c.MaxAmount.AmountMinor {
			return fmt.Errorf(
				"%w: checkout total %d %s exceeds max_amount %d %s",
				ErrBudgetExceeded,
				cc.Total.AmountMinor, cc.Total.Currency,
				c.MaxAmount.AmountMinor, c.MaxAmount.Currency,
			)
		}
	}
	if len(c.AllowedSKUs) > 0 {
		actualSKUs, err := resolveActualCheckoutSKUs(checkoutPayload, expectedSKUs)
		if err != nil {
			return err
		}
		actualSet := make(map[string]struct{}, len(actualSKUs))
		for _, sku := range actualSKUs {
			if !slices.Contains(c.AllowedSKUs, sku) {
				return fmt.Errorf("%w: checkout sku %q not in allowed_skus", ErrMerchantDisallowed, sku)
			}
			actualSet[sku] = struct{}{}
		}
		if len(cc.LineItems) == 0 {
			return fmt.Errorf("%w: line_items required when allowed_skus constraint is set", ErrMerchantDisallowed)
		}
		mandateSet := make(map[string]struct{}, len(cc.LineItems))
		for _, item := range cc.LineItems {
			if !slices.Contains(c.AllowedSKUs, item.SKU) {
				return fmt.Errorf("%w: sku %q not in allowed_skus", ErrMerchantDisallowed, item.SKU)
			}
			mandateSet[item.SKU] = struct{}{}
		}
		if !maps.Equal(actualSet, mandateSet) {
			return fmt.Errorf("%w: closed checkout line_items SKUs do not match actual checkout SKUs", ErrMerchantDisallowed)
		}
	}
	return nil
}

func resolveActualCheckoutSKUs(checkoutPayload []byte, expectedSKUs []string) ([]string, error) {
	var payloadSKUs []string
	if len(bytes.TrimSpace(checkoutPayload)) > 0 {
		var err error
		payloadSKUs, err = extractCheckoutPayloadSKUs(checkoutPayload)
		if err != nil {
			return nil, err
		}
	}
	if len(expectedSKUs) > 0 {
		for _, sku := range expectedSKUs {
			if strings.TrimSpace(sku) == "" {
				return nil, fmt.Errorf("%w: expected checkout SKUs contain empty entry", ErrMerchantDisallowed)
			}
		}
		if len(payloadSKUs) > 0 {
			payloadSet := skuSet(payloadSKUs)
			expectedSet := skuSet(expectedSKUs)
			if !maps.Equal(payloadSet, expectedSet) {
				return nil, fmt.Errorf("%w: checkout payload SKUs do not match expected checkout SKUs", ErrMerchantDisallowed)
			}
		}
		if len(payloadSKUs) == 0 {
			return expectedSKUs, nil
		}
	}
	if len(payloadSKUs) == 0 {
		return nil, fmt.Errorf("%w: actual checkout SKUs required when allowed_skus constraint is set", ErrMerchantDisallowed)
	}
	return payloadSKUs, nil
}

func extractCheckoutPayloadSKUs(checkoutPayload []byte) ([]string, error) {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(checkoutPayload, &top); err != nil {
		return nil, fmt.Errorf("%w: decoding checkout payload line_items: %w", ErrMerchantDisallowed, err)
	}
	rawItems, ok := top["line_items"]
	if !ok || len(bytes.TrimSpace(rawItems)) == 0 || bytes.Equal(bytes.TrimSpace(rawItems), []byte("null")) {
		return nil, fmt.Errorf("%w: checkout payload missing line_items when allowed_skus constraint is set", ErrMerchantDisallowed)
	}
	var items []json.RawMessage
	if err := json.Unmarshal(rawItems, &items); err != nil {
		return nil, fmt.Errorf("%w: invalid checkout payload line_items: %w", ErrMerchantDisallowed, err)
	}
	if len(items) == 0 {
		return nil, fmt.Errorf("%w: checkout payload line_items must not be empty when allowed_skus constraint is set", ErrMerchantDisallowed)
	}
	skus := make([]string, 0, len(items))
	for i, rawItem := range items {
		sku, err := extractLineItemSKU(rawItem)
		if err != nil {
			return nil, fmt.Errorf("%w: line_items[%d]: %w", ErrMerchantDisallowed, i, err)
		}
		skus = append(skus, sku)
	}
	return skus, nil
}

func extractLineItemSKU(rawItem json.RawMessage) (string, error) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(rawItem, &fields); err != nil || fields == nil {
		return "", errors.New("line item must be a JSON object")
	}

	var candidates []string
	addCandidate := func(fieldName string, raw json.RawMessage) error {
		trimmed := bytes.TrimSpace(raw)
		if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
			return nil
		}
		var s string
		if err := json.Unmarshal(trimmed, &s); err != nil {
			return fmt.Errorf("%s must be a string", fieldName)
		}
		if strings.TrimSpace(s) == "" {
			return fmt.Errorf("%s must not be empty", fieldName)
		}
		candidates = append(candidates, s)
		return nil
	}

	if raw, ok := fields["sku"]; ok {
		if err := addCandidate("sku", raw); err != nil {
			return "", err
		}
	}
	if raw, ok := fields["item_id"]; ok {
		if err := addCandidate("item_id", raw); err != nil {
			return "", err
		}
	}
	if raw, ok := fields["item"]; ok {
		trimmed := bytes.TrimSpace(raw)
		if len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("null")) {
			var itemObj map[string]json.RawMessage
			if err := json.Unmarshal(trimmed, &itemObj); err != nil || itemObj == nil {
				return "", errors.New("item must be a JSON object")
			}
			if rawID, hasID := itemObj["id"]; hasID {
				if err := addCandidate("item.id", rawID); err != nil {
					return "", err
				}
			}
		}
	}

	if len(candidates) == 0 {
		return "", errors.New("missing sku/item_id/item.id")
	}
	sku := candidates[0]
	for _, other := range candidates[1:] {
		if other != sku {
			return "", fmt.Errorf("conflicting sku identifiers %q and %q", sku, other)
		}
	}
	return sku, nil
}

func skuSet(skus []string) map[string]struct{} {
	set := make(map[string]struct{}, len(skus))
	for _, sku := range skus {
		set[sku] = struct{}{}
	}
	return set
}

func enforceOpenPaymentConstraints(c mandate.Constraints, cp *mandate.ClosedPaymentMandate, now time.Time, skew time.Duration) error {
	if c.RequiresHumanApproval {
		return fmt.Errorf("%w: open payment mandate requires human approval", ErrHumanApprovalRequired)
	}
	if err := checkWindow(0, c.ExpiresAt, now, skew); err != nil {
		return err
	}
	if len(c.AllowedMerchants) > 0 && !slices.Contains(c.AllowedMerchants, cp.MerchantID) {
		return fmt.Errorf("%w: merchant %q not in payment allowed_merchants", ErrMerchantDisallowed, cp.MerchantID)
	}
	if !c.MaxAmount.IsZero() {
		if cp.Amount.Currency != c.MaxAmount.Currency || cp.Amount.AmountMinor > c.MaxAmount.AmountMinor {
			return fmt.Errorf(
				"%w: payment amount %d %s exceeds max_amount %d %s",
				ErrBudgetExceeded,
				cp.Amount.AmountMinor, cp.Amount.Currency,
				c.MaxAmount.AmountMinor, c.MaxAmount.Currency,
			)
		}
	}
	if len(c.AllowedInstruments) > 0 {
		if !slices.Contains(c.AllowedInstruments, cp.Instrument.ID) &&
			!slices.Contains(c.AllowedInstruments, cp.Instrument.Type) {
			return fmt.Errorf("%w: instrument %q (%s) not permitted", ErrInstrumentDisallowed, cp.Instrument.ID, cp.Instrument.Type)
		}
	}
	return nil
}

func claimString(claims map[string]any, key string) string {
	s, _ := claims[key].(string)
	return s
}

func audienceMatches(rawAud any, expected string) bool {
	switch aud := rawAud.(type) {
	case string:
		return aud == expected
	case []any:
		if len(aud) == 0 {
			return false
		}
		matched := false
		for _, item := range aud {
			s, ok := item.(string)
			if !ok {
				return false
			}
			if s == expected {
				matched = true
			}
		}
		return matched
	case []string:
		return slices.Contains(aud, expected)
	default:
		return false
	}
}
