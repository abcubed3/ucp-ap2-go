package verify

import (
	"context"
	"crypto"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"ap2.abcubed3.dev/jcs"
	"ap2.abcubed3.dev/mandate"
	"ap2.abcubed3.dev/telemetry"
	"ap2.abcubed3.dev/vdc"
)

// ChainVerifyOptions configures AP2 v0.2 Direct and Autonomous `dSD-JWT` chain verification.
type ChainVerifyOptions struct {
	RootKey                      crypto.PublicKey
	RootKeyProvider              vdc.KeyProvider
	AllowEmbeddedJWK             bool
	MerchantPublicKey            crypto.PublicKey
	MerchantKeyProvider          vdc.KeyProvider
	CheckoutJWTConfig            vdc.CheckoutJWTConfig
	Registry                     *ConstraintRegistry
	Clock                        func() time.Time
	ClockSkew                    time.Duration
	AllowedAlgs                  []string
	SupportedCrit                []string
	MaxHops                      int
	MaxKeyBindingAge             time.Duration
	AllowMissingExpiration       bool
	AllowMissingExpectedAudNonce bool
	StrictSaltEntropy            bool
	AllowHighSECDSA              bool
	AllowDPCRoot                 bool
	Location                     *time.Location
	ExpectedAudience             string
	ExpectedNonce                string
	CheckoutPayload              []byte
	AllowMissingCheckoutPayload  bool
	ExpectedCheckoutDigest       string
	ExpectedTotal                *mandate.Amount
	RequireCheckoutMerchant      bool
	ExpectedTransactionID        string
	ExpectedOpenCheckoutHash     string
	Usage                        *MandateUsageContext
	InstrumentRegistry           *mandate.InstrumentBinderRegistry
	Observer                     telemetry.Observer
}

// VerifiedCheckoutChain holds the verified artifacts from a Checkout Mandate
// (`mandate.checkout.1` or `mandate.checkout.open.1 -> ... -> mandate.checkout.1`) chain.
type VerifiedCheckoutChain struct {
	Mode                    string
	ClosedMandate           *mandate.CheckoutMandate
	OpenMandates            []*mandate.OpenCheckoutMandate
	CheckoutPayload         []byte
	Checkout                *CheckoutContext
	ChainDepth              int
	HashMode                string
	SDAlg                   string
	OpenCheckoutSDHash      string
	ClosedCheckoutReference string
	ParsedChain             *vdc.ParsedChain
}

// VerifiedPaymentChain holds the verified artifacts from a Payment Mandate
// (`mandate.payment.1` or `mandate.payment.open.1 -> ... -> mandate.payment.1`) chain.
type VerifiedPaymentChain struct {
	Mode          string
	ClosedMandate *mandate.PaymentMandate
	OpenMandates  []*mandate.OpenPaymentMandate
	ChainDepth    int
	HashMode      string
	SDAlg         string
	// OpenPaymentSDHash is the digest of the root OpenPaymentMandate's immutable
	// issuer-signed JWT (computed with its `_sd_alg`), making it invariant across
	// holder disclosure reordering and subsetting.
	OpenPaymentSDHash      string
	ClosedPaymentReference string
	ParsedChain            *vdc.ParsedChain
}

// DirectV2Input pairs Direct-mode Checkout and Payment Mandate presentations.
type DirectV2Input struct {
	CheckoutMandateToken string
	PaymentMandateToken  string
}

// AutonomousV2Input pairs Autonomous-mode Checkout and Payment `dSD-JWT` chains.
type AutonomousV2Input struct {
	CheckoutMandateChain string
	PaymentMandateChain  string
}

// VerifiedChainSummary captures the combined verification output across
// Checkout and Payment chains in AP2 v0.2 Direct or Autonomous flows.
type VerifiedChainSummary struct {
	Mode                    string
	Checkout                *VerifiedCheckoutChain
	Payment                 *VerifiedPaymentChain
	CheckoutHash            string
	OpenCheckoutSDHash      string
	ClosedCheckoutReference string
	ClosedPaymentReference  string
	VerifiedAt              time.Time
}

// VerifyCheckoutMandateChain cryptographically verifies a 1-hop Direct or
// multi-hop Autonomous `dSD-JWT` Checkout Mandate chain, enforces `vct` versions,
// validates `checkout_jwt` binding, and evaluates every intermediate
// OpenCheckoutMandate's constraints monotonically against the checkout payload.
//
//nolint:revive // Function name matches AP2 v0.2 verification API conventions.
func VerifyCheckoutMandateChain(ctx context.Context, chainToken string, opts ChainVerifyOptions) (res *VerifiedCheckoutChain, err error) {
	if ctx == nil {
		ctx = context.Background()
	}
	clk := opts.Clock
	if clk == nil {
		clk = time.Now
	}
	now := clk()
	ev := telemetry.VerifyEvent{
		Mode: telemetry.ModeAutonomous,
		VCT:  mandate.VCTCheckoutMandate,
	}
	spanCtx, endSpan := telemetry.StartVerify(ctx, opts.Observer, telemetry.ModeAutonomous)
	defer finishVerifyEvent(endSpan, &ev, clk, now, &err)

	parsed, err := vdc.VerifyChain(spanCtx, chainToken, buildVDCVerifyOpts(opts, now))
	if err != nil {
		return nil, mapVDCError(err)
	}
	if len(parsed.Hops) == 0 {
		return nil, fmt.Errorf("%w: empty chain", ErrInvalidMandate)
	}
	ev.ChainDepth = len(parsed.Hops)
	if parsed.HashMode != "" {
		ev.HashMode = parsed.HashMode
	} else {
		ev.HashMode = telemetry.HashModeNone
	}
	ev.SDAlg = parsed.TerminalHop.SDAlg

	startIdx := 0
	if opts.AllowDPCRoot && len(parsed.Hops) > 1 {
		if vct, _ := parsed.Hops[0].Claims["vct"].(string); vct == "com.emvco.dpc" {
			startIdx = 1
		}
	}

	openMandates := make([]*mandate.OpenCheckoutMandate, 0, max(0, len(parsed.Hops)-startIdx-1))
	openSDHash := ""
	for i := startIdx; i < len(parsed.Hops)-1; i++ {
		payloadMap, err := selectIntermediateMandatePayload(parsed.Hops[i], mandate.VCTOpenCheckoutMandate)
		if err != nil {
			return nil, fmt.Errorf("hop %d: %w", i, err)
		}
		vct, _ := payloadMap["vct"].(string)
		if vct != mandate.VCTOpenCheckoutMandate {
			return nil, fmt.Errorf("%w: hop %d vct %q, want %q", ErrInvalidMandate, i, vct, mandate.VCTOpenCheckoutMandate)
		}
		ocm, err := mandate.OpenCheckoutMandateFromMap(payloadMap)
		if err != nil {
			return nil, fmt.Errorf("%w: hop %d OpenCheckoutMandate: %w", ErrInvalidMandate, i, err)
		}
		if err := ocm.Validate(); err != nil {
			return nil, fmt.Errorf("%w: hop %d: %w", ErrInvalidMandate, i, err)
		}
		openMandates = append(openMandates, &ocm)
		if i == startIdx {
			openSDHash, err = vdc.DigestTokenWithAlg(parsed.Hops[i].SDAlg, parsed.Hops[i].SDJWTNoKB)
			if err != nil {
				return nil, fmt.Errorf("%w: computing open_checkout_sd_hash: %w", ErrDisclosureTampered, err)
			}
		}
	}

	termHop := parsed.TerminalHop
	termMap, err := selectMandatePayloadByVCT(termHop, mandate.VCTCheckoutMandate)
	if err != nil {
		return nil, fmt.Errorf("terminal hop: %w", err)
	}
	closed, err := mandate.CheckoutMandateFromMap(termMap)
	if err != nil {
		return nil, fmt.Errorf("%w: terminal CheckoutMandate: %w", ErrInvalidMandate, err)
	}
	if err := closed.Validate(); err != nil {
		return nil, fmt.Errorf("%w: terminal: %w", ErrInvalidMandate, err)
	}

	// Verify checkout_hash == hash_by_sd_alg(checkout_jwt) and merchant signature/payload binding.
	resolvedPayload, checkoutCtx, err := verifyCheckoutJWTAndBinding(spanCtx, &closed, termHop.SDAlg, opts, now)
	if err != nil {
		return nil, err
	}

	// Evaluate every OpenCheckoutMandate hop monotonically against CheckoutContext.
	reg := effectiveConstraintRegistry(opts.Registry)
	for i, ocm := range openMandates {
		if err := reg.EvaluateCheckout(ocm, checkoutCtx); err != nil {
			return nil, fmt.Errorf("open checkout hop %d: %w", i, err)
		}
	}

	canonTermJWT, err := vdc.CanonicalizeCompactJWS(termHop.IssuerJWT)
	if err != nil {
		return nil, fmt.Errorf("%w: canonicalizing ClosedCheckoutReference: %w", ErrSignatureInvalid, err)
	}
	closedRef, err := vdc.DigestTokenWithAlg(termHop.SDAlg, canonTermJWT)
	if err != nil {
		return nil, fmt.Errorf("%w: computing ClosedCheckoutReference: %w", ErrDisclosureTampered, err)
	}

	mode := telemetry.ModeDirect
	if len(openMandates) > 0 {
		mode = telemetry.ModeAutonomous
		ev.VCT = mandate.VCTOpenCheckoutMandate
	} else {
		ev.VCT = mandate.VCTCheckoutMandate
	}
	ev.Mode = mode

	return &VerifiedCheckoutChain{
		Mode:                    mode,
		ClosedMandate:           &closed,
		OpenMandates:            openMandates,
		CheckoutPayload:         resolvedPayload,
		Checkout:                checkoutCtx,
		ChainDepth:              len(parsed.Hops),
		HashMode:                parsed.HashMode,
		SDAlg:                   termHop.SDAlg,
		OpenCheckoutSDHash:      openSDHash,
		ClosedCheckoutReference: closedRef,
		ParsedChain:             parsed,
	}, nil
}

// PaymentFinalizeOptions configures the constraint and binding evaluation stage
// of a [PaymentVerificationSession]. Zero-valued fields inherit from the
// [ChainVerifyOptions] supplied to [ParseAndVerifyPaymentChain].
type PaymentFinalizeOptions struct {
	ExpectedTransactionID    string
	ExpectedOpenCheckoutHash string
	Usage                    *MandateUsageContext
	Registry                 *ConstraintRegistry
	Location                 *time.Location
	ClockSkew                time.Duration
	InstrumentRegistry       *mandate.InstrumentBinderRegistry
}

// PaymentVerificationSession holds the cryptographically verified artifacts of
// a Payment Mandate chain prior to constraint and cross-mandate binding
// evaluation. It intentionally does not expose ClosedMandate or OpenMandates
// until [PaymentVerificationSession.Finalize] succeeds.
type PaymentVerificationSession struct {
	chainToken       string
	verified         *VerifiedPaymentChain
	finalizeDefaults PaymentFinalizeOptions

	clk       func() time.Time
	startedAt time.Time
	endSpan   func(telemetry.VerifyEvent)
	ev        telemetry.VerifyEvent
	finished  bool
	aborted   bool
}

// ParseAndVerifyPaymentChain executes stage 1 of Payment Mandate chain
// verification: cryptographic chain verification, mandate decoding, `_sd_alg`
// extraction, `OpenPaymentSDHash` computation, and `ClosedPaymentReference`
// computation. Callers must invoke [PaymentVerificationSession.Finalize] to
// evaluate constraints and obtain a [*VerifiedPaymentChain], or
// [PaymentVerificationSession.Abort] if verification is abandoned before
// finalization.
func ParseAndVerifyPaymentChain(ctx context.Context, chainToken string, opts ChainVerifyOptions) (session *PaymentVerificationSession, err error) {
	if ctx == nil {
		ctx = context.Background()
	}
	clk := opts.Clock
	if clk == nil {
		clk = time.Now
	}
	now := clk()
	ev := telemetry.VerifyEvent{
		Mode: telemetry.ModeAutonomous,
		VCT:  mandate.VCTPaymentMandate,
	}
	spanCtx, endSpan := telemetry.StartVerify(ctx, opts.Observer, telemetry.ModeAutonomous)

	payRes, err := verifyPaymentChainCrypto(spanCtx, chainToken, opts, now)
	if err != nil {
		finishVerifyEvent(endSpan, &ev, clk, now, &err)
		return nil, err
	}
	ev.ChainDepth = payRes.ChainDepth
	if payRes.HashMode != "" {
		ev.HashMode = payRes.HashMode
	} else {
		ev.HashMode = telemetry.HashModeNone
	}
	ev.SDAlg = payRes.SDAlg

	return &PaymentVerificationSession{
		chainToken: chainToken,
		verified:   payRes,
		finalizeDefaults: PaymentFinalizeOptions{
			ExpectedTransactionID:    opts.ExpectedTransactionID,
			ExpectedOpenCheckoutHash: opts.ExpectedOpenCheckoutHash,
			Usage:                    opts.Usage,
			Registry:                 opts.Registry,
			Location:                 opts.Location,
			ClockSkew:                opts.ClockSkew,
			InstrumentRegistry:       opts.InstrumentRegistry,
		},
		clk:       clk,
		startedAt: now,
		endSpan:   endSpan,
		ev:        ev,
	}, nil
}

// SDAlg returns the leaf hop's verified `_sd_alg` hash algorithm identifier.
func (s *PaymentVerificationSession) SDAlg() string {
	if s == nil || s.verified == nil {
		return ""
	}
	return s.verified.SDAlg
}

// OpenPaymentSDHash returns the root OpenPaymentMandate's immutable issuer JWT
// digest, or "" for Direct-mode payment mandates.
func (s *PaymentVerificationSession) OpenPaymentSDHash() string {
	if s == nil || s.verified == nil {
		return ""
	}
	return s.verified.OpenPaymentSDHash
}

// ClosedPaymentReference returns the canonical leaf PaymentMandate digest used
// for receipt binding and replay protection.
func (s *PaymentVerificationSession) ClosedPaymentReference() string {
	if s == nil || s.verified == nil {
		return ""
	}
	return s.verified.ClosedPaymentReference
}

// BudgetKey returns the ledger budget key for the chain: OpenPaymentSDHash for
// Autonomous chains, or ClosedPaymentReference for Direct chains.
func (s *PaymentVerificationSession) BudgetKey() string {
	if s == nil || s.verified == nil {
		return ""
	}
	if s.verified.OpenPaymentSDHash != "" {
		return s.verified.OpenPaymentSDHash
	}
	return s.verified.ClosedPaymentReference
}

// ChainDepth returns the number of verified hops in the payment chain.
func (s *PaymentVerificationSession) ChainDepth() int {
	if s == nil || s.verified == nil {
		return 0
	}
	return s.verified.ChainDepth
}

// HashMode returns the chain's verified hash mode.
func (s *PaymentVerificationSession) HashMode() string {
	if s == nil || s.verified == nil {
		return ""
	}
	return s.verified.HashMode
}

// Mode returns telemetry.ModeDirect or telemetry.ModeAutonomous.
func (s *PaymentVerificationSession) Mode() string {
	if s == nil || s.verified == nil {
		return ""
	}
	return s.verified.Mode
}

// Abort closes the session's telemetry span with a failure outcome if
// [PaymentVerificationSession.Finalize] will not be called. Subsequent calls to
// Abort are no-ops, and subsequent calls to Finalize fail closed.
func (s *PaymentVerificationSession) Abort(err error) {
	if s == nil {
		return
	}
	s.aborted = true
	if s.finished {
		return
	}
	s.finished = true
	if s.endSpan == nil {
		return
	}
	if err == nil {
		err = ErrInvalidMandate
	}
	finishVerifyEvent(s.endSpan, &s.ev, s.clk, s.startedAt, &err)
}

// Finalize executes stage 2 of Payment Mandate verification: ExpectedTransactionID
// parity, pre-set claim immutability, recurrence co-presence invariants,
// OpenPaymentMandate constraint evaluation against opts, and InstrumentRegistry
// validation. It returns [*VerifiedPaymentChain] only when all checks pass.
func (s *PaymentVerificationSession) Finalize(opts PaymentFinalizeOptions) (res *VerifiedPaymentChain, err error) {
	if s == nil || s.verified == nil || s.verified.ClosedMandate == nil {
		return nil, fmt.Errorf("%w: nil payment verification session", ErrInvalidMandate)
	}
	if s.aborted {
		return nil, fmt.Errorf("%w: payment verification session aborted", ErrInvalidMandate)
	}

	evalOpts := ChainVerifyOptions{
		ExpectedTransactionID:    s.finalizeDefaults.ExpectedTransactionID,
		ExpectedOpenCheckoutHash: s.finalizeDefaults.ExpectedOpenCheckoutHash,
		Usage:                    s.finalizeDefaults.Usage,
		Registry:                 s.finalizeDefaults.Registry,
		Location:                 s.finalizeDefaults.Location,
		ClockSkew:                s.finalizeDefaults.ClockSkew,
		InstrumentRegistry:       s.finalizeDefaults.InstrumentRegistry,
	}
	if opts.ExpectedTransactionID != "" {
		evalOpts.ExpectedTransactionID = opts.ExpectedTransactionID
	}
	if opts.ExpectedOpenCheckoutHash != "" {
		evalOpts.ExpectedOpenCheckoutHash = opts.ExpectedOpenCheckoutHash
	}
	if opts.Usage != nil {
		evalOpts.Usage = opts.Usage
	}
	if opts.Registry != nil {
		evalOpts.Registry = opts.Registry
	}
	if opts.Location != nil {
		evalOpts.Location = opts.Location
	}
	if opts.ClockSkew > 0 {
		evalOpts.ClockSkew = opts.ClockSkew
	}
	if opts.InstrumentRegistry != nil {
		evalOpts.InstrumentRegistry = opts.InstrumentRegistry
	}

	if err = evaluatePaymentChainBindings(s.verified, s.chainToken, evalOpts, s.startedAt); err != nil {
		if !s.finished && s.endSpan != nil {
			s.finished = true
			finishVerifyEvent(s.endSpan, &s.ev, s.clk, s.startedAt, &err)
		}
		return nil, err
	}

	if len(s.verified.OpenMandates) > 0 {
		s.ev.VCT = mandate.VCTOpenPaymentMandate
	} else {
		s.ev.VCT = mandate.VCTPaymentMandate
	}
	s.ev.Mode = s.verified.Mode
	if !s.finished && s.endSpan != nil {
		s.finished = true
		var nilErr error
		finishVerifyEvent(s.endSpan, &s.ev, s.clk, s.startedAt, &nilErr)
	}
	return s.verified, nil
}

// VerifyPaymentMandateChain cryptographically verifies a 1-hop Direct or
// multi-hop Autonomous `dSD-JWT` Payment Mandate chain, enforces `vct` versions,
// `transaction_id`, pre-set claim immutability, and evaluates every intermediate
// OpenPaymentMandate's constraints monotonically against the terminal PaymentMandate.
//
//nolint:revive // Function name matches AP2 v0.2 verification API conventions.
func VerifyPaymentMandateChain(ctx context.Context, chainToken string, opts ChainVerifyOptions) (*VerifiedPaymentChain, error) {
	session, err := ParseAndVerifyPaymentChain(ctx, chainToken, opts)
	if err != nil {
		return nil, err
	}
	return session.Finalize(PaymentFinalizeOptions{})
}

// VerifyPaymentChainCrypto executes the independent cryptographic stage of
// Payment Mandate chain verification (key resolution, dSD-JWT signature and
// disclosure verification, mandate decoding, and ClosedPaymentReference
// computation) without evaluating cross-mandate bindings, constraints,
// InstrumentRegistry callbacks, or telemetry observers. Call
// [EvaluatePaymentChainBindings] on the returned chain once cross-mandate
// expectations are resolved.
//
//nolint:revive // Function name matches AP2 v0.2 verification API conventions.
func VerifyPaymentChainCrypto(ctx context.Context, chainToken string, opts ChainVerifyOptions) (*VerifiedPaymentChain, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	clk := opts.Clock
	if clk == nil {
		clk = time.Now
	}
	return verifyPaymentChainCrypto(ctx, chainToken, opts, clk())
}

// EvaluatePaymentChainBindings executes the post-crypto binding and constraint
// stage of Payment Mandate verification (ExpectedTransactionID, OpenPaymentMandate
// constraint evaluation with ExpectedOpenCheckoutHash, and InstrumentRegistry
// validation) on a chain previously verified by [VerifyPaymentChainCrypto].
//
//nolint:revive // Function name matches AP2 v0.2 verification API conventions.
func EvaluatePaymentChainBindings(res *VerifiedPaymentChain, chainToken string, opts ChainVerifyOptions) error {
	if res == nil || res.ClosedMandate == nil {
		return fmt.Errorf("%w: nil verified payment chain", ErrInvalidMandate)
	}
	clk := opts.Clock
	if clk == nil {
		clk = time.Now
	}
	return evaluatePaymentChainBindings(res, chainToken, opts, clk())
}

func verifyPaymentChainCrypto(ctx context.Context, chainToken string, opts ChainVerifyOptions, now time.Time) (*VerifiedPaymentChain, error) {
	parsed, err := vdc.VerifyChain(ctx, chainToken, buildVDCVerifyOpts(opts, now))
	if err != nil {
		return nil, mapVDCError(err)
	}
	if len(parsed.Hops) == 0 {
		return nil, fmt.Errorf("%w: empty chain", ErrInvalidMandate)
	}

	startIdx := 0
	if opts.AllowDPCRoot && len(parsed.Hops) > 1 {
		if vct, _ := parsed.Hops[0].Claims["vct"].(string); vct == "com.emvco.dpc" {
			startIdx = 1
		}
	}

	openMandates := make([]*mandate.OpenPaymentMandate, 0, max(0, len(parsed.Hops)-startIdx-1))
	openSDHash := ""
	for i := startIdx; i < len(parsed.Hops)-1; i++ {
		payloadMap, err := selectIntermediateMandatePayload(parsed.Hops[i], mandate.VCTOpenPaymentMandate)
		if err != nil {
			return nil, fmt.Errorf("hop %d: %w", i, err)
		}
		vct, _ := payloadMap["vct"].(string)
		if vct != mandate.VCTOpenPaymentMandate {
			return nil, fmt.Errorf("%w: hop %d vct %q, want %q", ErrInvalidMandate, i, vct, mandate.VCTOpenPaymentMandate)
		}
		opm, err := mandate.OpenPaymentMandateFromMap(payloadMap)
		if err != nil {
			return nil, fmt.Errorf("%w: hop %d OpenPaymentMandate: %w", ErrInvalidMandate, i, err)
		}
		if err := opm.Validate(); err != nil {
			return nil, fmt.Errorf("%w: hop %d: %w", ErrInvalidMandate, i, err)
		}
		openMandates = append(openMandates, &opm)
		if i == startIdx {
			canonOpenJWT, err := vdc.CanonicalizeCompactJWS(parsed.Hops[i].IssuerJWT)
			if err != nil {
				return nil, fmt.Errorf("%w: canonicalizing open_payment_sd_hash: %w", ErrSignatureInvalid, err)
			}
			openSDHash, err = vdc.DigestTokenWithAlg(parsed.Hops[i].SDAlg, canonOpenJWT)
			if err != nil {
				return nil, fmt.Errorf("%w: computing open_payment_sd_hash: %w", ErrDisclosureTampered, err)
			}
		}
	}

	termHop := parsed.TerminalHop
	termMap, err := selectMandatePayloadByVCT(termHop, mandate.VCTPaymentMandate)
	if err != nil {
		return nil, fmt.Errorf("terminal hop: %w", err)
	}
	closed, err := mandate.PaymentMandateFromMap(termMap)
	if err != nil {
		return nil, fmt.Errorf("%w: terminal PaymentMandate: %w", ErrInvalidMandate, err)
	}
	if err := closed.Validate(); err != nil {
		return nil, fmt.Errorf("%w: terminal: %w", ErrInvalidMandate, err)
	}

	canonTermJWT, err := vdc.CanonicalizeCompactJWS(termHop.IssuerJWT)
	if err != nil {
		return nil, fmt.Errorf("%w: canonicalizing ClosedPaymentReference: %w", ErrSignatureInvalid, err)
	}
	closedRef, err := vdc.DigestTokenWithAlg(termHop.SDAlg, canonTermJWT)
	if err != nil {
		return nil, fmt.Errorf("%w: computing ClosedPaymentReference: %w", ErrDisclosureTampered, err)
	}

	mode := telemetry.ModeDirect
	if len(openMandates) > 0 {
		mode = telemetry.ModeAutonomous
	}

	return &VerifiedPaymentChain{
		Mode:                   mode,
		ClosedMandate:          &closed,
		OpenMandates:           openMandates,
		ChainDepth:             len(parsed.Hops),
		HashMode:               parsed.HashMode,
		SDAlg:                  termHop.SDAlg,
		OpenPaymentSDHash:      openSDHash,
		ClosedPaymentReference: closedRef,
		ParsedChain:            parsed,
	}, nil
}

func evaluatePaymentChainBindings(res *VerifiedPaymentChain, chainToken string, opts ChainVerifyOptions, now time.Time) error {
	closed := res.ClosedMandate
	if opts.ExpectedTransactionID != "" && subtle.ConstantTimeCompare([]byte(closed.TransactionID), []byte(opts.ExpectedTransactionID)) != 1 {
		return fmt.Errorf("%w: payment.transaction_id %q != expected %q", ErrPaymentBindingMismatch, closed.TransactionID, opts.ExpectedTransactionID)
	}

	usage := opts.Usage
	if usage == nil {
		usage = &MandateUsageContext{
			Now:       now,
			Location:  opts.Location,
			ClockSkew: max(opts.ClockSkew, 0),
		}
	} else {
		cp := *usage
		if cp.Now.IsZero() {
			cp.Now = now
		}
		if cp.Location == nil {
			cp.Location = opts.Location
		}
		if cp.ClockSkew == 0 && opts.ClockSkew > 0 {
			cp.ClockSkew = opts.ClockSkew
		} else if cp.ClockSkew < 0 {
			cp.ClockSkew = 0
		}
		usage = &cp
	}

	reg := effectiveConstraintRegistry(opts.Registry)
	for i, opm := range res.OpenMandates {
		if err := reg.EvaluatePayment(opm, closed, opts.ExpectedOpenCheckoutHash, usage); err != nil {
			return fmt.Errorf("open payment hop %d: %w", i, err)
		}
	}
	if opts.InstrumentRegistry != nil {
		if err := opts.InstrumentRegistry.ValidateAndBind(closed.PaymentInstrument, closed, chainToken); err != nil {
			return fmt.Errorf("%w: %w", ErrInstrumentDisallowed, err)
		}
	}
	return nil
}

// VerifyDirectV2Context verifies a Direct-mode CheckoutMandate + PaymentMandate
// pair and enforces cross-mandate `transaction_id == checkout_hash` and
// payee/amount alignment.
//
//nolint:revive // Function name matches AP2 v0.2 verification API conventions.
func VerifyDirectV2Context(ctx context.Context, input DirectV2Input, opts ChainVerifyOptions) (summary *VerifiedChainSummary, err error) {
	if ctx == nil {
		ctx = context.Background()
	}
	clk := opts.Clock
	if clk == nil {
		clk = time.Now
	}
	now := clk()
	ev := telemetry.VerifyEvent{
		Mode: telemetry.ModeDirect,
		VCT:  mandate.VCTPaymentMandate,
	}
	spanCtx, endSpan := telemetry.StartVerify(ctx, opts.Observer, telemetry.ModeDirect)
	defer finishVerifyEvent(endSpan, &ev, clk, now, &err)

	fixedNow := func() time.Time { return now }
	chkOpts := opts
	chkOpts.Observer = nil
	chkOpts.Clock = fixedNow

	payOpts := opts
	payOpts.Observer = nil
	payOpts.Clock = fixedNow

	payCtx, cancelPay := context.WithCancel(spanCtx)
	defer cancelPay()

	var (
		payRes *VerifiedPaymentChain
		payErr error
		wg     sync.WaitGroup
	)
	wg.Add(1)
	go func() {
		defer wg.Done()
		payRes, payErr = verifyPaymentChainCrypto(payCtx, input.PaymentMandateToken, payOpts, now)
	}()

	chkRes, chkErr := VerifyCheckoutMandateChain(spanCtx, input.CheckoutMandateToken, chkOpts)
	if chkErr != nil {
		cancelPay()
	}
	wg.Wait()

	if chkErr != nil {
		return nil, chkErr
	}
	ev.ChainDepth = chkRes.ChainDepth
	ev.HashMode = chkRes.HashMode
	ev.SDAlg = chkRes.SDAlg
	if len(chkRes.OpenMandates) != 0 {
		return nil, fmt.Errorf("%w: Direct flow checkout mandate must not contain open delegation hops", ErrInvalidMandate)
	}

	if payErr != nil {
		return nil, payErr
	}
	payOpts.ExpectedTransactionID = chkRes.ClosedMandate.CheckoutHash
	if err := evaluatePaymentChainBindings(payRes, input.PaymentMandateToken, payOpts, now); err != nil {
		return nil, err
	}
	if payRes.ChainDepth > ev.ChainDepth {
		ev.ChainDepth = payRes.ChainDepth
	}
	if payRes.HashMode != "" {
		ev.HashMode = payRes.HashMode
	}
	if payRes.SDAlg != "" {
		ev.SDAlg = payRes.SDAlg
	}
	if len(payRes.OpenMandates) != 0 {
		return nil, fmt.Errorf("%w: Direct flow payment mandate must not contain open delegation hops", ErrInvalidMandate)
	}

	if err := verifyCrossMandateTerms(chkRes, payRes, opts.RequireCheckoutMerchant); err != nil {
		return nil, err
	}

	return &VerifiedChainSummary{
		Mode:                    telemetry.ModeDirect,
		Checkout:                chkRes,
		Payment:                 payRes,
		CheckoutHash:            chkRes.ClosedMandate.CheckoutHash,
		ClosedCheckoutReference: chkRes.ClosedCheckoutReference,
		ClosedPaymentReference:  payRes.ClosedPaymentReference,
		VerifiedAt:              now,
	}, nil
}

// VerifyAutonomousV2Context verifies an Autonomous-mode Checkout + Payment
// `dSD-JWT` pair, enforcing `payment.transaction_id == checkout_hash`,
// `payment.reference == open_checkout_sd_hash`, monotonic constraint narrowing
// across all delegation hops, and cross-mandate payee/amount parity.
//
//nolint:revive // Function name matches AP2 v0.2 verification API conventions.
func VerifyAutonomousV2Context(ctx context.Context, input AutonomousV2Input, opts ChainVerifyOptions) (summary *VerifiedChainSummary, err error) {
	if ctx == nil {
		ctx = context.Background()
	}
	clk := opts.Clock
	if clk == nil {
		clk = time.Now
	}
	now := clk()
	ev := telemetry.VerifyEvent{
		Mode: telemetry.ModeAutonomous,
		VCT:  mandate.VCTOpenPaymentMandate,
	}
	spanCtx, endSpan := telemetry.StartVerify(ctx, opts.Observer, telemetry.ModeAutonomous)
	defer finishVerifyEvent(endSpan, &ev, clk, now, &err)

	fixedNow := func() time.Time { return now }
	chkOpts := opts
	chkOpts.Observer = nil
	chkOpts.Clock = fixedNow

	payOpts := opts
	payOpts.Observer = nil
	payOpts.Clock = fixedNow

	payCtx, cancelPay := context.WithCancel(spanCtx)
	defer cancelPay()

	var (
		payRes *VerifiedPaymentChain
		payErr error
		wg     sync.WaitGroup
	)
	wg.Add(1)
	go func() {
		defer wg.Done()
		payRes, payErr = verifyPaymentChainCrypto(payCtx, input.PaymentMandateChain, payOpts, now)
	}()

	chkRes, chkErr := VerifyCheckoutMandateChain(spanCtx, input.CheckoutMandateChain, chkOpts)
	if chkErr != nil {
		cancelPay()
	}
	wg.Wait()

	if chkErr != nil {
		return nil, chkErr
	}
	ev.ChainDepth = chkRes.ChainDepth
	ev.HashMode = chkRes.HashMode
	ev.SDAlg = chkRes.SDAlg
	if len(chkRes.OpenMandates) == 0 {
		return nil, fmt.Errorf("%w: Autonomous checkout chain requires at least one OpenCheckoutMandate hop", ErrInvalidMandate)
	}

	if payErr != nil {
		return nil, payErr
	}
	payOpts.ExpectedTransactionID = chkRes.ClosedMandate.CheckoutHash
	payOpts.ExpectedOpenCheckoutHash = chkRes.OpenCheckoutSDHash
	if err := evaluatePaymentChainBindings(payRes, input.PaymentMandateChain, payOpts, now); err != nil {
		return nil, err
	}
	if payRes.ChainDepth > ev.ChainDepth {
		ev.ChainDepth = payRes.ChainDepth
	}
	if payRes.HashMode != "" {
		ev.HashMode = payRes.HashMode
	}
	if payRes.SDAlg != "" {
		ev.SDAlg = payRes.SDAlg
	}
	if len(payRes.OpenMandates) == 0 {
		return nil, fmt.Errorf("%w: Autonomous payment chain requires at least one OpenPaymentMandate hop", ErrInvalidMandate)
	}

	if err := verifyCrossMandateTerms(chkRes, payRes, opts.RequireCheckoutMerchant); err != nil {
		return nil, err
	}

	return &VerifiedChainSummary{
		Mode:                    telemetry.ModeAutonomous,
		Checkout:                chkRes,
		Payment:                 payRes,
		CheckoutHash:            chkRes.ClosedMandate.CheckoutHash,
		OpenCheckoutSDHash:      chkRes.OpenCheckoutSDHash,
		ClosedCheckoutReference: chkRes.ClosedCheckoutReference,
		ClosedPaymentReference:  payRes.ClosedPaymentReference,
		VerifiedAt:              now,
	}, nil
}

func buildVDCVerifyOpts(opts ChainVerifyOptions, now time.Time) vdc.VerifyChainOptions {
	return vdc.VerifyChainOptions{
		RootKey:                      opts.RootKey,
		RootKeyProvider:              opts.RootKeyProvider,
		AllowEmbeddedJWK:             opts.AllowEmbeddedJWK,
		Now:                          now,
		ClockSkew:                    opts.ClockSkew,
		AllowedAlgs:                  opts.AllowedAlgs,
		SupportedCrit:                opts.SupportedCrit,
		ExpectedAudience:             opts.ExpectedAudience,
		ExpectedNonce:                opts.ExpectedNonce,
		AllowMissingExpectedAudNonce: opts.AllowMissingExpectedAudNonce,
		RequireExpiration:            !opts.AllowMissingExpiration,
		MaxKeyBindingAge:             opts.MaxKeyBindingAge,
		MaxHops:                      opts.MaxHops,
		StrictSaltEntropy:            opts.StrictSaltEntropy,
		AllowHighSECDSA:              opts.AllowHighSECDSA,
	}
}

func verifyCheckoutJWTAndBinding(ctx context.Context, closed *mandate.CheckoutMandate, sdAlg string, opts ChainVerifyOptions, now time.Time) ([]byte, *CheckoutContext, error) {
	actualHash, err := vdc.DigestTokenWithAlg(sdAlg, closed.CheckoutJWT)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrDisclosureTampered, err)
	}
	if subtle.ConstantTimeCompare([]byte(actualHash), []byte(closed.CheckoutHash)) != 1 {
		return nil, nil, fmt.Errorf("%w: checkout_hash %q != hash(%s)(checkout_jwt) %q", ErrCheckoutDigestMismatch, closed.CheckoutHash, sdAlg, actualHash)
	}
	if opts.ExpectedCheckoutDigest != "" && subtle.ConstantTimeCompare([]byte(closed.CheckoutHash), []byte(opts.ExpectedCheckoutDigest)) != 1 {
		return nil, nil, fmt.Errorf("%w: checkout_hash %q != expected %q", ErrCheckoutDigestMismatch, closed.CheckoutHash, opts.ExpectedCheckoutDigest)
	}

	var jwtPayloadBytes []byte
	merchPub := opts.MerchantPublicKey
	if merchPub == nil && opts.MerchantKeyProvider != nil {
		hdr, err := vdc.ParseUnverifiedJWSHeader(closed.CheckoutJWT)
		if err != nil {
			return nil, nil, mapVDCError(err)
		}
		merchPub, err = opts.MerchantKeyProvider.ResolveKey(ctx, hdr, now)
		if err != nil {
			return nil, nil, mapVDCError(err)
		}
	}

	jwtCanon := false
	switch {
	case merchPub != nil:
		jwtCfg := opts.CheckoutJWTConfig
		if opts.AllowHighSECDSA {
			jwtCfg.AllowHighSECDSA = true
		}
		parsedJWT, err := vdc.VerifyCheckoutJWT(merchPub, closed.CheckoutJWT, closed.CheckoutHash, sdAlg, jwtCfg)
		if err != nil {
			return nil, nil, mapVDCError(err)
		}
		jwtPayloadBytes = parsedJWT.Payload
	case len(opts.CheckoutPayload) == 0 && (opts.ExpectedCheckoutDigest == "" || opts.ExpectedTotal == nil) && !opts.AllowMissingCheckoutPayload:
		return nil, nil, ErrMissingCheckoutBinding
	default:
		jwtPayloadBytes, err = decodeUnverifiedJWTPayload(closed.CheckoutJWT)
		if err != nil {
			return nil, nil, err
		}
		jwtCanon = true
	}

	if !jwtCanon {
		canonJWT, err := jcs.Canonicalize(jwtPayloadBytes)
		if err != nil {
			return nil, nil, fmt.Errorf("%w: checkout_jwt payload: %w", ErrCheckoutDigestMismatch, err)
		}
		jwtPayloadBytes = canonJWT
	}

	if len(opts.CheckoutPayload) > 0 {
		canonSupplied, err := jcs.Canonicalize(opts.CheckoutPayload)
		if err != nil {
			return nil, nil, fmt.Errorf("%w: supplied CheckoutPayload: %w", ErrCheckoutDigestMismatch, err)
		}
		if subtle.ConstantTimeCompare(canonSupplied, jwtPayloadBytes) != 1 {
			return nil, nil, fmt.Errorf("%w: supplied CheckoutPayload differs from checkout_jwt payload", ErrCheckoutDigestMismatch)
		}
	}

	checkoutCtx, err := extractCheckoutContextTrusted(jwtPayloadBytes)
	if err != nil {
		return nil, nil, err
	}
	if opts.ExpectedTotal != nil {
		if !checkoutCtx.HasTotal || checkoutCtx.TotalAmount != opts.ExpectedTotal.Amount || checkoutCtx.Currency == "" || checkoutCtx.Currency != opts.ExpectedTotal.Currency {
			return nil, nil, fmt.Errorf("%w: checkout total mismatch", ErrCheckoutDigestMismatch)
		}
	}
	return jwtPayloadBytes, checkoutCtx, nil
}

func verifyCrossMandateTerms(chk *VerifiedCheckoutChain, pay *VerifiedPaymentChain, requireMerchant bool) error {
	if subtle.ConstantTimeCompare([]byte(pay.ClosedMandate.TransactionID), []byte(chk.ClosedMandate.CheckoutHash)) != 1 {
		return fmt.Errorf("%w: payment.transaction_id != checkout.checkout_hash", ErrPaymentBindingMismatch)
	}
	if chk.Checkout != nil {
		if !chk.Checkout.HasTotal {
			return fmt.Errorf("%w: checkout payload missing total entry", ErrPaymentBindingMismatch)
		}
		if pay.ClosedMandate.PaymentAmount.Amount != chk.Checkout.TotalAmount {
			return fmt.Errorf("%w: payment_amount %d != checkout total %d", ErrPaymentBindingMismatch, pay.ClosedMandate.PaymentAmount.Amount, chk.Checkout.TotalAmount)
		}
		if chk.Checkout.Currency == "" {
			return fmt.Errorf("%w: checkout payload missing currency", ErrPaymentBindingMismatch)
		}
		if pay.ClosedMandate.PaymentAmount.Currency != chk.Checkout.Currency {
			return fmt.Errorf("%w: payment currency %q != checkout currency %q", ErrPaymentBindingMismatch, pay.ClosedMandate.PaymentAmount.Currency, chk.Checkout.Currency)
		}
		if chk.Checkout.Merchant != nil {
			if !MerchantMatches(pay.ClosedMandate.Payee, *chk.Checkout.Merchant) {
				return fmt.Errorf("%w: payment payee %q != checkout merchant %q", ErrPaymentBindingMismatch, pay.ClosedMandate.Payee.Name, chk.Checkout.Merchant.Name)
			}
		} else if requireMerchant {
			return fmt.Errorf("%w: checkout payload missing merchant", ErrPaymentBindingMismatch)
		}
	}
	return nil
}

func decodeUnverifiedJWTPayload(compactJWT string) ([]byte, error) {
	parts := strings.Split(compactJWT, ".")
	if len(parts) != 3 || parts[1] == "" {
		return nil, fmt.Errorf("%w: malformed checkout_jwt", ErrCheckoutDigestMismatch)
	}
	if strings.ContainsAny(parts[1], " \t\r\n=+/") {
		return nil, fmt.Errorf("%w: invalid base64url in checkout_jwt payload", ErrCheckoutDigestMismatch)
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("%w: decoding checkout_jwt payload: %w", ErrCheckoutDigestMismatch, err)
	}
	canon, err := jcs.Canonicalize(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: canonicalizing checkout_jwt payload: %w", ErrCheckoutDigestMismatch, err)
	}
	return canon, nil
}

func selectIntermediateMandatePayload(hop vdc.ChainHop, wantVCT string) (map[string]any, error) {
	if len(hop.DelegateItems) == 1 {
		return hop.DelegateItems[0], nil
	}
	if len(hop.DelegateItems) > 1 {
		var matched map[string]any
		for _, item := range hop.DelegateItems {
			if vct, _ := item["vct"].(string); vct == wantVCT {
				if matched != nil {
					return nil, fmt.Errorf("%w: intermediate hop %d has multiple delegate_payload entries for %q", ErrInvalidMandate, hop.Index, wantVCT)
				}
				matched = item
			}
		}
		if matched == nil {
			return nil, fmt.Errorf("%w: intermediate hop %d delegate_payload missing %q", ErrInvalidMandate, hop.Index, wantVCT)
		}
		return matched, nil
	}
	return hop.Claims, nil
}

func selectMandatePayloadByVCT(hop vdc.ChainHop, wantVCT string) (map[string]any, error) {
	if len(hop.DelegateItems) > 0 {
		var matched map[string]any
		for _, item := range hop.DelegateItems {
			if vct, _ := item["vct"].(string); vct == wantVCT {
				if matched != nil {
					return nil, fmt.Errorf("%w: terminal hop %d has multiple delegate_payload entries for %q", ErrInvalidMandate, hop.Index, wantVCT)
				}
				matched = item
			}
		}
		if matched == nil {
			return nil, fmt.Errorf("%w: delegate_payload missing vct %q", ErrInvalidMandate, wantVCT)
		}
		return matched, nil
	}
	if vct, _ := hop.Claims["vct"].(string); vct != wantVCT {
		return nil, fmt.Errorf("%w: vct %q, want %q", ErrInvalidMandate, vct, wantVCT)
	}
	return hop.Claims, nil
}

var _ = errors.Is
