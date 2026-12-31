package verify

import (
	"context"
	"crypto"
	"crypto/subtle"
	"errors"
	"fmt"
	"sync"
	"time"

	"ap2.abcubed3.dev/jcs"
	"ap2.abcubed3.dev/receipt"
	"ap2.abcubed3.dev/telemetry"
	"ap2.abcubed3.dev/vdc"
)

// Normative 5-step AP2 v0.2 dispute verification stage identifiers.
const (
	DisputeStepCheckoutMandate = 1
	DisputeStepCheckoutJWT     = 2
	DisputeStepCheckoutReceipt = 3
	DisputeStepPaymentMandate  = 4
	DisputeStepPaymentReceipt  = 5
)

// DisputeError identifies the exact normative step (1..5) at which a dispute
// verification failed while preserving the underlying typed sentinel error via Unwrap.
type DisputeError struct {
	Step     int
	StepName string
	Err      error
}

// Error formats the step number, name, and underlying error.
func (e *DisputeError) Error() string {
	if e == nil {
		return "<nil>"
	}
	return fmt.Sprintf("verify dispute step %d (%s): %v", e.Step, e.StepName, e.Err)
}

// Unwrap returns the underlying typed verification or receipt error.
func (e *DisputeError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// DisputeBundle contains all four AP2 v0.2 artifacts required to audit a completed
// transaction under the 5-step normative dispute protocol.
type DisputeBundle struct {
	CheckoutMandateToken string
	CheckoutReceiptJWT   string
	PaymentMandateToken  string
	PaymentReceiptJWT    string
}

// DisputeVerifyOptions configures cryptographic trust roots, receipt signers,
// and optional reference existence lookups for [VerifyDispute].
type DisputeVerifyOptions struct {
	ChainOptions                ChainVerifyOptions
	MerchantReceiptKey          crypto.PublicKey
	MerchantReceiptKeyProvider  vdc.KeyProvider
	ProcessorKey                crypto.PublicKey
	ProcessorKeyProvider        vdc.KeyProvider
	AllowedReceiptAlgs          []string
	ExpectedCheckoutReceiptTyp  string
	ExpectedPaymentReceiptTyp   string
	HasCheckoutReferenceInStore func(reference string) bool
	HasPaymentReferenceInStore  func(reference string) bool
}

// DisputeEvidence captures the verified mandate chains and signed Success receipts
// produced by a passing [VerifyDispute] audit.
type DisputeEvidence struct {
	Mode            string
	Checkout        *VerifiedCheckoutChain
	CheckoutReceipt *receipt.CheckoutReceipt
	Payment         *VerifiedPaymentChain
	PaymentReceipt  *receipt.PaymentReceipt
	VerifiedAt      time.Time
}

// VerifyDispute executes the normative 5-step AP2 v0.2 dispute audit:
//  1. Verify CheckoutMandateToken (Direct or Autonomous dSD-JWT chain) and constraints.
//  2. Verify checkout_jwt merchant signature and recompute hash_by_sd_alg(checkout_jwt) == checkout_hash.
//  3. Verify CheckoutReceiptJWT merchant signature (Status == "Success") and Reference == ClosedMandateJWT hash.
//  4. Verify PaymentMandateToken (Direct or Autonomous dSD-JWT chain) aligned to checkout_hash / open_checkout_sd_hash / payee / total.
//  5. Verify PaymentReceiptJWT processor signature (Status == "Success") and Reference == ClosedMandateJWT hash.
//
//nolint:revive // Function name matches AP2 v0.2 dispute verification specification.
func VerifyDispute(ctx context.Context, bundle DisputeBundle, opts DisputeVerifyOptions) (evidence *DisputeEvidence, err error) {
	if ctx == nil {
		ctx = context.Background()
	}
	clk := opts.ChainOptions.Clock
	if clk == nil {
		clk = time.Now
	}
	now := clk()

	spanCtx, endSpan := telemetry.StartVerify(ctx, opts.ChainOptions.Observer, telemetry.ModeAutonomous)
	roleCtx, endRole := telemetry.StartRoleOp(spanCtx, opts.ChainOptions.Observer, telemetry.RoleDispute, "verify_dispute")
	ev := telemetry.VerifyEvent{Mode: telemetry.ModeAutonomous}
	roleEv := telemetry.RoleEvent{Role: telemetry.RoleDispute, Operation: "verify_dispute"}
	defer func() {
		if err != nil {
			roleEv.Outcome = telemetry.OutcomeFailure
			roleEv.Err = err
			code := ErrorCode(err)
			if code == "" || code == "verification_error" {
				code = "dispute_step_failed"
			}
			roleEv.ErrCode = code
			if ev.ErrCode == "" {
				ev.ErrCode = code
			}
		} else {
			roleEv.Outcome = telemetry.OutcomeSuccess
		}
		roleEv.VCT = ev.VCT
		roleEv.ChainDepth = ev.ChainDepth
		roleEv.HashMode = ev.HashMode
		roleEv.SDAlg = ev.SDAlg
		roleEv.ReceiptStatus = ev.ReceiptStatus
		roleEv.Duration = clk().Sub(now)
		endRole(roleEv)
		finishVerifyEvent(endSpan, &ev, clk, now, &err)
	}()

	fixedNow := func() time.Time { return now }
	allowedRecAlgs := opts.AllowedReceiptAlgs
	if len(allowedRecAlgs) == 0 {
		allowedRecAlgs = opts.ChainOptions.AllowedAlgs
	}

	hasExplicitMerchRecKey := opts.MerchantReceiptKey != nil || opts.MerchantReceiptKeyProvider != nil

	workerCtx, cancelWorkers := context.WithCancel(roleCtx)
	defer cancelWorkers()

	var (
		wg sync.WaitGroup

		// Step 3 parallel crypto state (populated when explicit receipt key/provider is set).
		chkRecKeyErr error
		chkRec       *receipt.CheckoutReceipt
		chkRecErr    error

		// Step 4 parallel crypto state.
		payRes       *VerifiedPaymentChain
		payCryptoErr error

		// Step 5 parallel crypto state.
		payRecKeyErr error
		payRec       *receipt.PaymentReceipt
		payRecErr    error
	)

	if hasExplicitMerchRecKey {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var pub crypto.PublicKey
			pub, chkRecKeyErr = resolveVerificationKey(workerCtx, opts.MerchantReceiptKey, opts.MerchantReceiptKeyProvider, bundle.CheckoutReceiptJWT, now)
			if chkRecKeyErr != nil {
				return
			}
			chkRec, chkRecErr = receipt.VerifyCheckoutReceiptWithOptions(pub, bundle.CheckoutReceiptJWT, receipt.VerifyOptions{
				ExpectedTyp:     opts.ExpectedCheckoutReceiptTyp,
				AllowedAlgs:     allowedRecAlgs,
				AllowHighSECDSA: opts.ChainOptions.AllowHighSECDSA,
			})
		}()
	}

	payOpts := opts.ChainOptions
	payOpts.Observer = nil
	payOpts.Clock = fixedNow
	wg.Add(1)
	go func() {
		defer wg.Done()
		payRes, payCryptoErr = verifyPaymentChainCrypto(workerCtx, bundle.PaymentMandateToken, payOpts, now)
	}()

	wg.Add(1)
	go func() {
		defer wg.Done()
		var pub crypto.PublicKey
		pub, payRecKeyErr = resolveVerificationKey(workerCtx, opts.ProcessorKey, opts.ProcessorKeyProvider, bundle.PaymentReceiptJWT, now)
		if payRecKeyErr != nil {
			return
		}
		payRec, payRecErr = receipt.VerifyPaymentReceiptWithOptions(pub, bundle.PaymentReceiptJWT, receipt.VerifyOptions{
			ExpectedTyp:     opts.ExpectedPaymentReceiptTyp,
			AllowedAlgs:     allowedRecAlgs,
			AllowHighSECDSA: opts.ChainOptions.AllowHighSECDSA,
		})
	}()

	// Steps 1 & 2 on the main goroutine (concurrent with Steps 3, 4, and 5 crypto).
	step1Opts := opts.ChainOptions
	step1Opts.Observer = nil
	step1Opts.Clock = fixedNow
	step1Opts.MerchantPublicKey = nil
	step1Opts.MerchantKeyProvider = nil
	step1Opts.CheckoutPayload = nil
	step1Opts.AllowMissingCheckoutPayload = true

	var (
		step1Err error
		step2Err error
		merchPub crypto.PublicKey
	)
	chkRes, chkErr := VerifyCheckoutMandateChain(roleCtx, bundle.CheckoutMandateToken, step1Opts)
	if chkErr != nil {
		if errors.Is(chkErr, ErrCheckoutDigestMismatch) {
			step1Err = &DisputeError{Step: DisputeStepCheckoutJWT, StepName: "checkout_jwt", Err: chkErr}
		} else {
			step1Err = &DisputeError{Step: DisputeStepCheckoutMandate, StepName: "checkout_mandate", Err: chkErr}
		}
		cancelWorkers()
	} else {
		var keyErr error
		merchPub, keyErr = resolveVerificationKey(roleCtx, opts.ChainOptions.MerchantPublicKey, opts.ChainOptions.MerchantKeyProvider, chkRes.ClosedMandate.CheckoutJWT, now)
		if keyErr != nil {
			step2Err = &DisputeError{Step: DisputeStepCheckoutJWT, StepName: "checkout_jwt", Err: keyErr}
		} else {
			parsedChkJWT, jwtErr := vdc.VerifyCheckoutJWT(merchPub, chkRes.ClosedMandate.CheckoutJWT, chkRes.ClosedMandate.CheckoutHash, chkRes.SDAlg, opts.ChainOptions.CheckoutJWTConfig)
			if jwtErr != nil {
				step2Err = &DisputeError{Step: DisputeStepCheckoutJWT, StepName: "checkout_jwt", Err: mapVDCError(jwtErr)}
			} else if len(opts.ChainOptions.CheckoutPayload) > 0 {
				canonSupplied, canonErr := jcs.Canonicalize(opts.ChainOptions.CheckoutPayload)
				if canonErr != nil {
					step2Err = &DisputeError{
						Step:     DisputeStepCheckoutJWT,
						StepName: "checkout_jwt",
						Err:      fmt.Errorf("%w: supplied CheckoutPayload: %w", ErrCheckoutDigestMismatch, canonErr),
					}
				} else {
					canonJWT, jwtCanonErr := jcs.Canonicalize(parsedChkJWT.Payload)
					if jwtCanonErr != nil {
						step2Err = &DisputeError{
							Step:     DisputeStepCheckoutJWT,
							StepName: "checkout_jwt",
							Err:      fmt.Errorf("%w: checkout_jwt payload: %w", ErrCheckoutDigestMismatch, jwtCanonErr),
						}
					} else if subtle.ConstantTimeCompare(canonSupplied, canonJWT) != 1 {
						step2Err = &DisputeError{
							Step:     DisputeStepCheckoutJWT,
							StepName: "checkout_jwt",
							Err:      fmt.Errorf("%w: supplied CheckoutPayload differs from checkout_jwt payload", ErrCheckoutDigestMismatch),
						}
					}
				}
			}
		}
		if step2Err != nil {
			cancelWorkers()
		}
	}

	wg.Wait()

	// Post-barrier sequential evaluation strictly in Step 1 -> 5 order.

	// Step 1: CheckoutMandateToken chain & constraints.
	if step1Err != nil {
		return nil, step1Err
	}
	ev.Mode = chkRes.Mode
	ev.ChainDepth = chkRes.ChainDepth
	ev.HashMode = chkRes.HashMode
	ev.SDAlg = chkRes.SDAlg
	if len(chkRes.OpenMandates) > 0 {
		ev.VCT = "mandate.checkout.open.1"
	} else {
		ev.VCT = "mandate.checkout.1"
	}

	// Step 2: checkout_jwt merchant signature and payload parity.
	if step2Err != nil {
		return nil, step2Err
	}

	// Step 3: CheckoutReceiptJWT Merchant signature, Status == "Success", and Reference binding.
	if !hasExplicitMerchRecKey {
		var pub crypto.PublicKey
		pub, chkRecKeyErr = resolveVerificationKey(roleCtx, merchPub, nil, bundle.CheckoutReceiptJWT, now)
		if chkRecKeyErr == nil {
			chkRec, chkRecErr = receipt.VerifyCheckoutReceiptWithOptions(pub, bundle.CheckoutReceiptJWT, receipt.VerifyOptions{
				ExpectedTyp:     opts.ExpectedCheckoutReceiptTyp,
				AllowedAlgs:     allowedRecAlgs,
				AllowHighSECDSA: opts.ChainOptions.AllowHighSECDSA,
			})
		}
	}
	if chkRecKeyErr != nil {
		return nil, &DisputeError{Step: DisputeStepCheckoutReceipt, StepName: "checkout_receipt", Err: chkRecKeyErr}
	}
	expectedChkRef, err := receipt.MandateReference(bundle.CheckoutMandateToken)
	if err != nil {
		return nil, &DisputeError{Step: DisputeStepCheckoutReceipt, StepName: "checkout_receipt", Err: fmt.Errorf("%w: %w", ErrInvalidMandate, err)}
	}
	if subtle.ConstantTimeCompare([]byte(expectedChkRef), []byte(chkRes.ClosedCheckoutReference)) != 1 {
		return nil, &DisputeError{
			Step:     DisputeStepCheckoutReceipt,
			StepName: "checkout_receipt",
			Err:      fmt.Errorf("%w: closed checkout reference mismatch", receipt.ErrMandateHashMismatch),
		}
	}
	if chkRecErr != nil {
		return nil, &DisputeError{Step: DisputeStepCheckoutReceipt, StepName: "checkout_receipt", Err: chkRecErr}
	}
	chkRefMatched := subtle.ConstantTimeCompare([]byte(chkRec.Reference), []byte(expectedChkRef)) == 1
	if !chkRefMatched && opts.ChainOptions.AllowHighSECDSA && chkRes.ParsedChain != nil {
		if rawRef, rawErr := vdc.DigestTokenWithAlg(chkRes.ParsedChain.TerminalHop.SDAlg, chkRes.ParsedChain.TerminalHop.IssuerJWT); rawErr == nil && rawRef != expectedChkRef {
			chkRefMatched = subtle.ConstantTimeCompare([]byte(chkRec.Reference), []byte(rawRef)) == 1
		}
	}
	if !chkRefMatched {
		return nil, &DisputeError{
			Step:     DisputeStepCheckoutReceipt,
			StepName: "checkout_receipt",
			Err:      fmt.Errorf("%w: got %q, want %q", receipt.ErrMandateHashMismatch, chkRec.Reference, expectedChkRef),
		}
	}
	if opts.HasCheckoutReferenceInStore != nil && !opts.HasCheckoutReferenceInStore(chkRec.Reference) {
		return nil, &DisputeError{
			Step:     DisputeStepCheckoutReceipt,
			StepName: "checkout_receipt",
			Err:      fmt.Errorf("%w: %q", receipt.ErrUnknownReference, chkRec.Reference),
		}
	}
	if chkRec.Status != receipt.StatusSuccess {
		ev.ReceiptStatus = chkRec.Status
		return nil, &DisputeError{
			Step:     DisputeStepCheckoutReceipt,
			StepName: "checkout_receipt",
			Err:      fmt.Errorf("%w: checkout receipt status %q, want %q", ErrInvalidMandate, chkRec.Status, receipt.StatusSuccess),
		}
	}
	ev.ReceiptStatus = chkRec.Status

	// Step 4: PaymentMandateToken chain bound to checkout_hash and (if autonomous) open_checkout_sd_hash.
	if payCryptoErr != nil {
		return nil, &DisputeError{Step: DisputeStepPaymentMandate, StepName: "payment_mandate", Err: payCryptoErr}
	}
	payOpts.ExpectedTransactionID = chkRes.ClosedMandate.CheckoutHash
	if len(chkRes.OpenMandates) > 0 {
		payOpts.ExpectedOpenCheckoutHash = chkRes.OpenCheckoutSDHash
	}
	if err := evaluatePaymentChainBindings(payRes, bundle.PaymentMandateToken, payOpts, now); err != nil {
		return nil, &DisputeError{Step: DisputeStepPaymentMandate, StepName: "payment_mandate", Err: err}
	}
	if payRes.ChainDepth > ev.ChainDepth {
		ev.ChainDepth = payRes.ChainDepth
	}
	if len(payRes.OpenMandates) > 0 {
		ev.VCT = "mandate.payment.open.1"
	} else {
		ev.VCT = "mandate.payment.1"
	}
	if (len(chkRes.OpenMandates) > 0) != (len(payRes.OpenMandates) > 0) {
		return nil, &DisputeError{
			Step:     DisputeStepPaymentMandate,
			StepName: "payment_mandate",
			Err:      fmt.Errorf("%w: checkout mode (%s) mismatches payment mode (%s)", ErrPaymentBindingMismatch, chkRes.Mode, payRes.Mode),
		}
	}
	if err := verifyCrossMandateTerms(chkRes, payRes, opts.ChainOptions.RequireCheckoutMerchant); err != nil {
		return nil, &DisputeError{Step: DisputeStepPaymentMandate, StepName: "payment_mandate", Err: err}
	}

	// Step 5: PaymentReceiptJWT processor signature, Status == "Success", and Reference binding.
	if payRecKeyErr != nil {
		return nil, &DisputeError{Step: DisputeStepPaymentReceipt, StepName: "payment_receipt", Err: payRecKeyErr}
	}
	expectedPayRef, err := receipt.MandateReference(bundle.PaymentMandateToken)
	if err != nil {
		return nil, &DisputeError{Step: DisputeStepPaymentReceipt, StepName: "payment_receipt", Err: fmt.Errorf("%w: %w", ErrInvalidMandate, err)}
	}
	if subtle.ConstantTimeCompare([]byte(expectedPayRef), []byte(payRes.ClosedPaymentReference)) != 1 {
		return nil, &DisputeError{
			Step:     DisputeStepPaymentReceipt,
			StepName: "payment_receipt",
			Err:      fmt.Errorf("%w: closed payment reference mismatch", receipt.ErrMandateHashMismatch),
		}
	}
	if payRecErr != nil {
		return nil, &DisputeError{Step: DisputeStepPaymentReceipt, StepName: "payment_receipt", Err: payRecErr}
	}
	payRefMatched := subtle.ConstantTimeCompare([]byte(payRec.Reference), []byte(expectedPayRef)) == 1
	if !payRefMatched && opts.ChainOptions.AllowHighSECDSA && payRes.ParsedChain != nil {
		if rawRef, rawErr := vdc.DigestTokenWithAlg(payRes.ParsedChain.TerminalHop.SDAlg, payRes.ParsedChain.TerminalHop.IssuerJWT); rawErr == nil && rawRef != expectedPayRef {
			payRefMatched = subtle.ConstantTimeCompare([]byte(payRec.Reference), []byte(rawRef)) == 1
		}
	}
	if !payRefMatched {
		return nil, &DisputeError{
			Step:     DisputeStepPaymentReceipt,
			StepName: "payment_receipt",
			Err:      fmt.Errorf("%w: got %q, want %q", receipt.ErrMandateHashMismatch, payRec.Reference, expectedPayRef),
		}
	}
	if opts.HasPaymentReferenceInStore != nil && !opts.HasPaymentReferenceInStore(payRec.Reference) {
		return nil, &DisputeError{
			Step:     DisputeStepPaymentReceipt,
			StepName: "payment_receipt",
			Err:      fmt.Errorf("%w: %q", receipt.ErrUnknownReference, payRec.Reference),
		}
	}
	if payRec.Status != receipt.StatusSuccess {
		ev.ReceiptStatus = payRec.Status
		return nil, &DisputeError{
			Step:     DisputeStepPaymentReceipt,
			StepName: "payment_receipt",
			Err:      fmt.Errorf("%w: payment receipt status %q, want %q", ErrInvalidMandate, payRec.Status, receipt.StatusSuccess),
		}
	}
	ev.ReceiptStatus = payRec.Status

	return &DisputeEvidence{
		Mode:            ev.Mode,
		Checkout:        chkRes,
		CheckoutReceipt: chkRec,
		Payment:         payRes,
		PaymentReceipt:  payRec,
		VerifiedAt:      now,
	}, nil
}

func resolveVerificationKey(ctx context.Context, pub crypto.PublicKey, provider vdc.KeyProvider, compactJWS string, now time.Time) (crypto.PublicKey, error) {
	if pub != nil {
		return pub, nil
	}
	if provider == nil {
		return nil, fmt.Errorf("%w: verification public key or KeyProvider is required", ErrSignatureInvalid)
	}
	hdr, err := vdc.ParseUnverifiedJWSHeader(compactJWS)
	if err != nil {
		return nil, mapVDCError(err)
	}
	resolved, err := provider.ResolveKey(ctx, hdr, now)
	if err != nil {
		return nil, mapVDCError(err)
	}
	if resolved == nil {
		return nil, fmt.Errorf("%w: key provider returned nil key", ErrSignatureInvalid)
	}
	return resolved, nil
}
