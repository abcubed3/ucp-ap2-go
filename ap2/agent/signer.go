package agent

import (
	"bytes"
	"context"
	"crypto"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"

	"ap2.abcubed3.dev/jcs"
	"ap2.abcubed3.dev/mandate"
	"ap2.abcubed3.dev/receipt"
	"ap2.abcubed3.dev/telemetry"
	"ap2.abcubed3.dev/vdc"
	"ap2.abcubed3.dev/verify"
)

// SignCheckoutInput supplies checkout parameters referenced by an opaque handle
// so LLM callers never pass raw `dSD-JWT` strings or signing keys.
type SignCheckoutInput struct {
	CheckoutJWT     string
	CheckoutHash    string
	CheckoutPayload []byte
	Audience        string
	Nonce           string
	PeriodKey       string
}

// SignPaymentInput supplies Closed Payment Mandate terms referenced by an opaque handle.
type SignPaymentInput struct {
	Payee              mandate.Merchant
	PaymentAmount      mandate.Amount
	PaymentInstrument  mandate.PaymentInstrument
	TransactionID      string
	PISP               *mandate.PISP
	ExecutionDate      string
	OpenCheckoutSDHash string
	Audience           string
	Nonce              string
	PeriodKey          string
	ClosedExpiresAt    int64
}

// SignedPresentation holds the minimized `dSD-JWT` chain produced by [MandateSigner]
// together with its canonical `ClosedReference` for receipt correlation.
type SignedPresentation struct {
	HandleID        MandateHandleID
	LeaseID         string
	ChainToken      string
	ClosedReference string
}

// AutonomousExecutionEvent is emitted to `OnAutonomousExecution` after the
// Shopping Agent cryptographically signs a delegated Closed presentation.
type AutonomousExecutionEvent struct {
	HandleID        MandateHandleID
	Kind            MandateKind
	ClosedReference string
	TransactionID   string
	Amount          mandate.Amount
	Merchant        mandate.Merchant
	ExecutedAt      time.Time
}

// MandateSignerConfig configures [NewMandateSigner].
type MandateSignerConfig struct {
	Signer                crypto.Signer
	KeyID                 string
	Store                 MandateStore
	Registry              *verify.ConstraintRegistry
	InstrumentRegistry    *mandate.InstrumentBinderRegistry
	Clock                 func() time.Time
	ClockSkew             time.Duration
	MaxTTL                time.Duration
	Location              *time.Location
	OnAutonomousExecution func(AutonomousExecutionEvent)
	Observer              telemetry.Observer
}

// MandateSigner encapsulates the Shopping Agent's private key (`agent_sk`) and
// enforces constraint validation, minimal disclosure selection, and the normative
// anti-double-spend lock across opaque [MandateHandleID] references.
type MandateSigner struct {
	signer       crypto.Signer
	keyID        string
	store        MandateStore
	registry     *verify.ConstraintRegistry
	instRegistry *mandate.InstrumentBinderRegistry
	clock        func() time.Time
	clockSkew    time.Duration
	maxTTL       time.Duration
	location     *time.Location
	onExecution  func(AutonomousExecutionEvent)
	observer     telemetry.Observer
}

// NewMandateSigner creates a [MandateSigner] wrapping cfg.Signer with
// [vdc.NewCachedPublicKeySigner] and an atomic [MandateStore].
func NewMandateSigner(cfg MandateSignerConfig) (*MandateSigner, error) {
	if cfg.Signer == nil {
		return nil, fmt.Errorf("%w: Shopping Agent Signer is required", ErrInvalidHandle)
	}
	store := cfg.Store
	if store == nil {
		store = NewMemoryMandateStore()
	}
	reg := cfg.registryOrDefault()
	clk := cfg.Clock
	if clk == nil {
		clk = func() time.Time { return time.Now().UTC() }
	}
	loc := cfg.Location
	if loc == nil {
		loc = time.UTC
	}
	cached, err := vdc.NewCachedPublicKeySigner(cfg.Signer)
	if err != nil {
		return nil, fmt.Errorf("%w: initializing cached signer: %w", ErrInvalidHandle, err)
	}
	return &MandateSigner{
		signer:       cached,
		keyID:        cfg.KeyID,
		store:        store,
		registry:     reg,
		instRegistry: cfg.InstrumentRegistry,
		clock:        clk,
		clockSkew:    cfg.ClockSkew,
		maxTTL:       cfg.MaxTTL,
		location:     loc,
		onExecution:  cfg.OnAutonomousExecution,
		observer:     telemetry.Safe(cfg.Observer),
	}, nil
}

func (c MandateSignerConfig) registryOrDefault() *verify.ConstraintRegistry {
	if c.Registry != nil {
		return c.Registry
	}
	return verify.DefaultConstraintRegistry()
}

// Store returns the underlying [MandateStore] used by this signer.
func (s *MandateSigner) Store() MandateStore {
	return s.store
}

// PublicKey returns the cached Shopping Agent public key.
func (s *MandateSigner) PublicKey() crypto.PublicKey {
	return s.signer.Public()
}

// RegisterOpenCheckout extracts and validates an Open Checkout Mandate token/chain,
// caps TTL against `MaxTTL` if configured, and stores it behind an opaque handle.
func (s *MandateSigner) RegisterOpenCheckout(ctx context.Context, rawToken string) (MandateHandleID, error) {
	payloadMap, exp, err := extractLatestOpenPayload(rawToken, mandate.VCTOpenCheckoutMandate)
	if err != nil {
		return "", err
	}
	var ocm mandate.OpenCheckoutMandate
	if err := remarshalMap(payloadMap, &ocm); err != nil {
		return "", fmt.Errorf("%w: decoding OpenCheckoutMandate: %w", ErrInvalidHandle, err)
	}
	if err := ocm.Validate(); err != nil {
		return "", fmt.Errorf("%w: %w", ErrInvalidHandle, err)
	}
	if err := verifyCNFMismatch(s.signer.Public(), ocm.CNF); err != nil {
		return "", err
	}
	expiresAt := s.capExpiry(exp)
	if !expiresAt.After(s.clock()) {
		return "", ErrHandleExpired
	}
	return s.store.Register(ctx, StoredMandate{
		Kind:         KindOpenCheckout,
		RawToken:     rawToken,
		OpenCheckout: &ocm,
		Status:       StatusActive,
		ExpiresAt:    expiresAt,
		OneShot:      true,
		CreatedAt:    s.clock(),
	})
}

// RegisterOpenPayment extracts and validates an Open Payment Mandate token/chain,
// detects `payment.agent_recurrence` for recurring vs one-shot lease policy, caps
// TTL, and stores it behind an opaque handle.
func (s *MandateSigner) RegisterOpenPayment(ctx context.Context, rawToken string) (MandateHandleID, error) {
	payloadMap, exp, err := extractLatestOpenPayload(rawToken, mandate.VCTOpenPaymentMandate)
	if err != nil {
		return "", err
	}
	var opm mandate.OpenPaymentMandate
	if err := remarshalMap(payloadMap, &opm); err != nil {
		return "", fmt.Errorf("%w: decoding OpenPaymentMandate: %w", ErrInvalidHandle, err)
	}
	if err := opm.Validate(); err != nil {
		return "", fmt.Errorf("%w: %w", ErrInvalidHandle, err)
	}
	if err := verifyCNFMismatch(s.signer.Public(), opm.CNF); err != nil {
		return "", err
	}
	expiresAt := s.capExpiry(exp)
	if !expiresAt.After(s.clock()) {
		return "", ErrHandleExpired
	}
	oneShot := true
	for _, c := range opm.TypedConstraints {
		if c.ConstraintType() == mandate.ConstraintPaymentAgentRecurrence {
			oneShot = false
			break
		}
	}
	return s.store.Register(ctx, StoredMandate{
		Kind:        KindOpenPayment,
		RawToken:    rawToken,
		OpenPayment: &opm,
		Status:      StatusActive,
		ExpiresAt:   expiresAt,
		OneShot:     oneShot,
		CreatedAt:   s.clock(),
	})
}

// SignClosedCheckout deterministically evaluates OpenCheckout constraints against
// the checkout payload/JWT BEFORE acquiring a lease or invoking `agent_sk.Sign`,
// returning `*EscalationRequiredError` on constraint failure without locking.
func mapAgentRoleErrCode(err error) string {
	switch {
	case errors.Is(err, ErrDoubleSpendInFlight), errors.Is(err, ErrDoubleSpendBlocked), errors.Is(err, ErrHandleExhausted):
		return "double_spend_blocked"
	case errors.Is(err, verify.ErrPresetClaimMismatch):
		return "preset_claim_mismatch"
	case errors.Is(err, verify.ErrRecurrenceExceeded):
		return "recurrence_exceeded"
	case errors.Is(err, verify.ErrUnresolvedConstraint):
		return "unresolved_constraint"
	default:
		return verify.ErrorCode(err)
	}
}

// SignClosedCheckout acquires an exclusive anti-double-spend lease on id,
// verifies Open Checkout Mandate constraints against in, prunes unused
// selective disclosures before chaining, and returns a delegated dSD-JWT
// Checkout Mandate presentation.
func (s *MandateSigner) SignClosedCheckout(ctx context.Context, id MandateHandleID, in SignCheckoutInput) (*SignedPresentation, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	start := s.clock()
	spanCtx, endRole := telemetry.StartRoleOp(ctx, s.observer, telemetry.RoleAgent, "sign_closed_checkout")
	res, err := s.signClosedCheckout(spanCtx, id, in)
	ev := telemetry.RoleEvent{
		Role:      telemetry.RoleAgent,
		Operation: "sign_closed_checkout",
		VCT:       mandate.VCTCheckoutMandate,
		Outcome:   telemetry.OutcomeSuccess,
		Duration:  s.clock().Sub(start),
	}
	if err != nil {
		ev.Outcome = telemetry.OutcomeFailure
		ev.Err = err
		ev.ErrCode = mapAgentRoleErrCode(err)
	}
	endRole(ev)
	return res, err
}

func (s *MandateSigner) signClosedCheckout(ctx context.Context, id MandateHandleID, in SignCheckoutInput) (*SignedPresentation, error) {
	stored, err := s.store.Get(ctx, id)
	if err != nil {
		return nil, err
	}
	if stored.Kind != KindOpenCheckout || stored.OpenCheckout == nil {
		return nil, fmt.Errorf("%w: handle %s is not an OpenCheckout handle", ErrInvalidHandle, id)
	}
	now := s.clock()
	if !stored.ExpiresAt.After(now) {
		return nil, ErrHandleExpired
	}

	payloadBytes := in.CheckoutPayload
	if in.CheckoutJWT != "" {
		jwtPayload, decErr := decodeCompactJWTPayload(in.CheckoutJWT)
		if decErr != nil {
			return nil, fmt.Errorf("%w: invalid checkout_jwt: %w", ErrInvalidHandle, decErr)
		}
		if len(payloadBytes) > 0 {
			canonIn, cErr1 := jcs.Canonicalize(payloadBytes)
			canonJWT, cErr2 := jcs.Canonicalize(jwtPayload)
			if cErr1 != nil || cErr2 != nil {
				return nil, fmt.Errorf("%w: checkout_payload does not match checkout_jwt payload", verify.ErrCheckoutDigestMismatch)
			}
			if !bytes.Equal(canonIn, canonJWT) {
				// UCP wire checkouts include top-level "ap2" (e.g. merchant_authorization),
				// whereas checkout_jwt signs JCS(checkout \ "ap2").
				canonNoAP2, cErr3 := jcs.CanonicalizeExcluding(payloadBytes, "ap2")
				if cErr3 != nil || !bytes.Equal(canonNoAP2, canonJWT) {
					return nil, fmt.Errorf("%w: checkout_payload does not match checkout_jwt payload", verify.ErrCheckoutDigestMismatch)
				}
			}
		}
		payloadBytes = jwtPayload
	}
	chkCtx, err := verify.ExtractCheckoutContext(payloadBytes)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidHandle, err)
	}
	chkHash := in.CheckoutHash
	if in.CheckoutJWT != "" {
		computedHash, hErr := vdc.DigestTokenWithAlg(vdc.HashAlgSHA256, in.CheckoutJWT)
		if hErr != nil {
			return nil, hErr
		}
		if chkHash != "" && subtle.ConstantTimeCompare([]byte(chkHash), []byte(computedHash)) != 1 {
			return nil, fmt.Errorf("%w: checkout_hash does not match checkout_jwt digest", verify.ErrCheckoutDigestMismatch)
		}
		chkHash = computedHash
	}

	closedExp := stored.ExpiresAt.Unix()
	if now.Add(15*time.Minute).Unix() < closedExp {
		closedExp = now.Add(15 * time.Minute).Unix()
	}
	if closedExp <= now.Unix() {
		return nil, ErrHandleExpired
	}
	closedChk, err := mandate.NewCheckoutMandateBuilder().
		CheckoutJWT(in.CheckoutJWT).
		CheckoutHash(chkHash).
		IssuedAt(now.Unix()).
		ExpiresAt(closedExp).
		Build()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidHandle, err)
	}

	// Evaluate constraints BEFORE acquiring lock or touching agent_sk.Sign!
	if err := s.registry.EvaluateCheckout(stored.OpenCheckout, chkCtx); err != nil {
		return nil, &EscalationRequiredError{
			Reason: "OpenCheckout constraints violated",
			Code:   verify.ErrorCode(err),
			Action: &EscalationAction{
				HandleID:                id,
				ErrorCode:               verify.ErrorCode(err),
				Reason:                  err.Error(),
				SuggestedDirectCheckout: closedChk,
			},
			Err: err,
		}
	}

	amt := mandate.Amount{Currency: chkCtx.Currency, Amount: chkCtx.TotalAmount}
	leaseID, err := s.store.AcquireSignLease(ctx, id, now, amt, in.PeriodKey)
	if err != nil {
		return nil, err
	}

	var merchFilter mandate.Merchant
	var skus []string
	if chkCtx.Merchant != nil {
		merchFilter = *chkCtx.Merchant
	}
	for _, li := range chkCtx.LineItems {
		skus = append(skus, li.ID)
	}
	parentToken := stored.RawToken
	lastParentHopIdx := strings.Count(parentToken, "~~")
	if minAttempt, mErr := vdc.SelectMinimalMandateDisclosures(parentToken, lastParentHopIdx, vdc.MandateDisclosureFilter{
		MerchantID:      merchFilter.ID,
		MerchantName:    merchFilter.Name,
		MerchantWebsite: merchFilter.Website,
		SKUs:            skus,
	}); mErr == nil {
		parentToken = minAttempt
	}

	minimized, err := vdc.DelegateMandate(parentToken, s.signer, vdc.DelegateHopOptions{
		KeyID:    s.keyID,
		Audience: in.Audience,
		Nonce:    in.Nonce,
		IssuedAt: now.Unix(),
		HashMode: vdc.HashModeSDHash,
	}, closedChk)
	if err != nil {
		_ = s.store.ReleaseLeaseOnSignError(ctx, id, leaseID)
		return nil, err
	}
	ref, err := receipt.MandateReference(minimized)
	if err != nil {
		_ = s.store.ReleaseLeaseOnSignError(ctx, id, leaseID)
		return nil, err
	}
	if err := s.store.AttachLeaseReference(ctx, id, leaseID, ref); err != nil {
		return nil, err
	}
	if s.onExecution != nil {
		var merch mandate.Merchant
		if chkCtx.Merchant != nil {
			merch = *chkCtx.Merchant
		}
		s.onExecution(AutonomousExecutionEvent{
			HandleID:        id,
			Kind:            KindOpenCheckout,
			ClosedReference: ref,
			TransactionID:   chkHash,
			Amount:          amt,
			Merchant:        merch,
			ExecutedAt:      now,
		})
	}
	return &SignedPresentation{
		HandleID:        id,
		LeaseID:         leaseID,
		ChainToken:      minimized,
		ClosedReference: ref,
	}, nil
}

// SignClosedPayment deterministically evaluates OpenPayment constraints, preset
// claims, cumulative budget/recurrence usage, and optional InstrumentBinder rules
// BEFORE acquiring a lease or invoking `agent_sk.Sign`.
func (s *MandateSigner) SignClosedPayment(ctx context.Context, id MandateHandleID, in SignPaymentInput) (*SignedPresentation, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	start := s.clock()
	spanCtx, endRole := telemetry.StartRoleOp(ctx, s.observer, telemetry.RoleAgent, "sign_closed_payment")
	res, err := s.signClosedPayment(spanCtx, id, in)
	ev := telemetry.RoleEvent{
		Role:      telemetry.RoleAgent,
		Operation: "sign_closed_payment",
		VCT:       mandate.VCTPaymentMandate,
		Outcome:   telemetry.OutcomeSuccess,
		Duration:  s.clock().Sub(start),
	}
	if err != nil {
		ev.Outcome = telemetry.OutcomeFailure
		ev.Err = err
		ev.ErrCode = mapAgentRoleErrCode(err)
	}
	endRole(ev)
	return res, err
}

func (s *MandateSigner) signClosedPayment(ctx context.Context, id MandateHandleID, in SignPaymentInput) (*SignedPresentation, error) {
	stored, err := s.store.Get(ctx, id)
	if err != nil {
		return nil, err
	}
	if stored.Kind != KindOpenPayment || stored.OpenPayment == nil {
		return nil, fmt.Errorf("%w: handle %s is not an OpenPayment handle", ErrInvalidHandle, id)
	}
	now := s.clock()
	if !stored.ExpiresAt.After(now) {
		return nil, ErrHandleExpired
	}

	closedExp := in.ClosedExpiresAt
	maxExp := stored.ExpiresAt.Unix()
	if closedExp == 0 {
		closedExp = maxExp
		if now.Add(15*time.Minute).Unix() < closedExp {
			closedExp = now.Add(15 * time.Minute).Unix()
		}
	} else if closedExp > maxExp {
		closedExp = maxExp
	}
	if closedExp <= now.Unix() {
		return nil, ErrHandleExpired
	}
	b := mandate.NewPaymentMandateBuilder().
		TransactionID(in.TransactionID).
		Payee(in.Payee).
		PaymentAmount(in.PaymentAmount).
		PaymentInstrument(in.PaymentInstrument).
		ExecutionDate(in.ExecutionDate).
		IssuedAt(now.Unix()).
		ExpiresAt(closedExp)
	if in.PISP != nil {
		b.PISP(*in.PISP)
	}
	closedPay, err := b.Build()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidHandle, err)
	}

	usage := &verify.MandateUsageContext{
		PastSpend:  stored.Usage.PastSpend,
		TotalUses:  stored.Usage.TotalUses,
		LastUsedAt: stored.Usage.LastUsedAt,
		Now:        now,
		Location:   s.location,
		ClockSkew:  max(s.clockSkew, 0),
	}
	if err := s.registry.EvaluatePayment(stored.OpenPayment, closedPay, in.OpenCheckoutSDHash, usage); err != nil {
		return nil, &EscalationRequiredError{
			Reason: "OpenPayment constraints violated",
			Code:   verify.ErrorCode(err),
			Action: &EscalationAction{
				HandleID:               id,
				ErrorCode:              verify.ErrorCode(err),
				Reason:                 err.Error(),
				SuggestedDirectPayment: closedPay,
			},
			Err: err,
		}
	}

	var leaseID string
	var postUsage UsageStats
	openPayForReeval := stored.OpenPayment
	if leaseStore, ok := s.store.(SignLeaseUsageStore); ok {
		leaseID, postUsage, err = leaseStore.AcquireSignLeaseWithUsage(ctx, id, now, in.PaymentAmount, in.PeriodKey)
		if err != nil {
			return nil, err
		}
	} else {
		leaseID, err = s.store.AcquireSignLease(ctx, id, now, in.PaymentAmount, in.PeriodKey)
		if err != nil {
			return nil, err
		}

		// Re-verify usage under the acquired exclusive lease to close any TOCTOU window
		// where a concurrent RecordReceipt settled between the initial Get and AcquireSignLease.
		fresh, gErr := s.store.Get(ctx, id)
		if gErr != nil {
			_ = s.store.ReleaseLeaseOnSignError(ctx, id, leaseID)
			return nil, gErr
		}
		postUsage = fresh.Usage
		if fresh.OpenPayment != nil {
			openPayForReeval = fresh.OpenPayment
		}
	}

	if postUsage.TotalUses != stored.Usage.TotalUses || postUsage.PastSpend != stored.Usage.PastSpend || !equalTimePtr(postUsage.LastUsedAt, stored.Usage.LastUsedAt) {
		freshUsage := &verify.MandateUsageContext{
			PastSpend:  postUsage.PastSpend,
			TotalUses:  postUsage.TotalUses,
			LastUsedAt: postUsage.LastUsedAt,
			Now:        now,
			Location:   s.location,
			ClockSkew:  max(s.clockSkew, 0),
		}
		if evalErr := s.registry.EvaluatePayment(openPayForReeval, closedPay, in.OpenCheckoutSDHash, freshUsage); evalErr != nil {
			_ = s.store.ReleaseLeaseOnSignError(ctx, id, leaseID)
			return nil, &EscalationRequiredError{
				Reason: "OpenPayment constraints violated",
				Code:   verify.ErrorCode(evalErr),
				Action: &EscalationAction{
					HandleID:               id,
					ErrorCode:              verify.ErrorCode(evalErr),
					Reason:                 evalErr.Error(),
					SuggestedDirectPayment: closedPay,
				},
				Err: evalErr,
			}
		}
	}

	parentToken := stored.RawToken
	lastParentHopIdx := strings.Count(parentToken, "~~")
	if minAttempt, mErr := vdc.SelectMinimalMandateDisclosures(parentToken, lastParentHopIdx, vdc.MandateDisclosureFilter{
		MerchantID:      in.Payee.ID,
		MerchantName:    in.Payee.Name,
		MerchantWebsite: in.Payee.Website,
		InstrumentID:    in.PaymentInstrument.ID,
		InstrumentType:  in.PaymentInstrument.Type,
	}); mErr == nil {
		parentToken = minAttempt
	}

	minimized, err := vdc.DelegateMandate(parentToken, s.signer, vdc.DelegateHopOptions{
		KeyID:    s.keyID,
		Audience: in.Audience,
		Nonce:    in.Nonce,
		IssuedAt: now.Unix(),
		HashMode: vdc.HashModeSDHash,
	}, closedPay)
	if err != nil {
		_ = s.store.ReleaseLeaseOnSignError(ctx, id, leaseID)
		return nil, err
	}
	if s.instRegistry != nil {
		if err := s.instRegistry.ValidateAndBind(in.PaymentInstrument, closedPay, minimized); err != nil {
			_ = s.store.ReleaseLeaseOnSignError(ctx, id, leaseID)
			return nil, err
		}
	}
	ref, err := receipt.MandateReference(minimized)
	if err != nil {
		_ = s.store.ReleaseLeaseOnSignError(ctx, id, leaseID)
		return nil, err
	}
	if err := s.store.AttachLeaseReference(ctx, id, leaseID, ref); err != nil {
		return nil, err
	}
	if s.onExecution != nil {
		s.onExecution(AutonomousExecutionEvent{
			HandleID:        id,
			Kind:            KindOpenPayment,
			ClosedReference: ref,
			TransactionID:   in.TransactionID,
			Amount:          in.PaymentAmount,
			Merchant:        in.Payee,
			ExecutedAt:      now,
		})
	}
	return &SignedPresentation{
		HandleID:        id,
		LeaseID:         leaseID,
		ChainToken:      minimized,
		ClosedReference: ref,
	}, nil
}

// RecordCheckoutReceipt cryptographically verifies a merchant CheckoutReceipt
// and updates handle lock/usage state (`"Success"` or `"Error"` Rejection Receipt).
// If a verified Rejection Receipt reports `unresolved_constraint`, an [EscalationAction]
// is returned so the caller can trigger Human-Present checkout consent.
func (s *MandateSigner) RecordCheckoutReceipt(ctx context.Context, id MandateHandleID, merchantPub crypto.PublicKey, receiptJWT string, allowedAlgs []string) (*receipt.CheckoutReceipt, *EscalationAction, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	start := s.clock()
	spanCtx, endRole := telemetry.StartRoleOp(ctx, s.observer, telemetry.RoleAgent, "record_checkout_receipt")
	rec, action, err := s.recordCheckoutReceipt(spanCtx, id, merchantPub, receiptJWT, allowedAlgs)
	ev := telemetry.RoleEvent{
		Role:      telemetry.RoleAgent,
		Operation: "record_checkout_receipt",
		VCT:       mandate.VCTCheckoutMandate,
		Outcome:   telemetry.OutcomeSuccess,
		Duration:  s.clock().Sub(start),
	}
	if rec != nil {
		ev.ReceiptStatus = rec.Status
		if rec.Error != "" {
			ev.ErrCode = rec.Error
		}
	}
	if err != nil {
		ev.Outcome = telemetry.OutcomeFailure
		ev.Err = err
		if ev.ErrCode == "" {
			ev.ErrCode = "invalid_credential"
		}
	}
	endRole(ev)
	return rec, action, err
}

func (s *MandateSigner) recordCheckoutReceipt(ctx context.Context, id MandateHandleID, merchantPub crypto.PublicKey, receiptJWT string, allowedAlgs []string) (*receipt.CheckoutReceipt, *EscalationAction, error) {
	stored, err := s.store.Get(ctx, id)
	if err != nil {
		return nil, nil, err
	}
	if stored.Kind != KindOpenCheckout {
		return nil, nil, fmt.Errorf("%w: handle %s is not an OpenCheckout handle", ErrInvalidHandle, id)
	}
	rec, err := receipt.VerifyCheckoutReceiptWithOptions(merchantPub, receiptJWT, receipt.VerifyOptions{
		AllowedAlgs: allowedAlgs,
	})
	if err != nil {
		return nil, nil, err
	}
	isSuccess, err := receiptSuccessFlag(rec.Status)
	if err != nil {
		return nil, nil, err
	}
	if err := s.store.RecordReceipt(ctx, id, isSuccess, rec.Reference, s.clock()); err != nil {
		return nil, nil, err
	}
	var action *EscalationAction
	if !isSuccess && rec.Error == receipt.ErrCodeUnresolvedConstraint {
		action = &EscalationAction{
			HandleID:  id,
			ErrorCode: rec.Error,
			Reason:    rec.ErrorDescription,
		}
	}
	return rec, action, nil
}

// RecordPaymentReceipt cryptographically verifies an MPP/CP PaymentReceipt and
// unlocks/commits the in-flight handle lease on matching Reference.
func (s *MandateSigner) RecordPaymentReceipt(ctx context.Context, id MandateHandleID, issuerPub crypto.PublicKey, receiptJWT string, allowedAlgs []string) (*receipt.PaymentReceipt, *EscalationAction, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	start := s.clock()
	spanCtx, endRole := telemetry.StartRoleOp(ctx, s.observer, telemetry.RoleAgent, "record_payment_receipt")
	rec, action, err := s.recordPaymentReceipt(spanCtx, id, issuerPub, receiptJWT, allowedAlgs)
	ev := telemetry.RoleEvent{
		Role:      telemetry.RoleAgent,
		Operation: "record_payment_receipt",
		VCT:       mandate.VCTPaymentMandate,
		Outcome:   telemetry.OutcomeSuccess,
		Duration:  s.clock().Sub(start),
	}
	if rec != nil {
		ev.ReceiptStatus = rec.Status
		if rec.Error != "" {
			ev.ErrCode = rec.Error
		}
	}
	if err != nil {
		ev.Outcome = telemetry.OutcomeFailure
		ev.Err = err
		if ev.ErrCode == "" {
			ev.ErrCode = "invalid_credential"
		}
	}
	endRole(ev)
	return rec, action, err
}

func (s *MandateSigner) recordPaymentReceipt(ctx context.Context, id MandateHandleID, issuerPub crypto.PublicKey, receiptJWT string, allowedAlgs []string) (*receipt.PaymentReceipt, *EscalationAction, error) {
	stored, err := s.store.Get(ctx, id)
	if err != nil {
		return nil, nil, err
	}
	if stored.Kind != KindOpenPayment {
		return nil, nil, fmt.Errorf("%w: handle %s is not an OpenPayment handle", ErrInvalidHandle, id)
	}
	rec, err := receipt.VerifyPaymentReceiptWithOptions(issuerPub, receiptJWT, receipt.VerifyOptions{
		AllowedAlgs: allowedAlgs,
	})
	if err != nil {
		return nil, nil, err
	}
	isSuccess, err := receiptSuccessFlag(rec.Status)
	if err != nil {
		return nil, nil, err
	}
	if err := s.store.RecordReceipt(ctx, id, isSuccess, rec.Reference, s.clock()); err != nil {
		return nil, nil, err
	}
	var action *EscalationAction
	if !isSuccess && rec.Error == receipt.ErrCodeUnresolvedConstraint {
		action = &EscalationAction{
			HandleID:  id,
			ErrorCode: rec.Error,
			Reason:    rec.ErrorDescription,
		}
	}
	return rec, action, nil
}

// ConfirmNotExecuted exposes the escape hatch for orphaned in-flight handles once
// an out-of-band check proves no transaction was executed.
func (s *MandateSigner) ConfirmNotExecuted(ctx context.Context, id MandateHandleID, reason string) error {
	return s.store.ConfirmNotExecuted(ctx, id, reason)
}

func (s *MandateSigner) capExpiry(exp int64) time.Time {
	t := time.Unix(exp, 0).UTC()
	if s.maxTTL > 0 {
		capTime := s.clock().Add(s.maxTTL)
		if capTime.Before(t) {
			return capTime
		}
	}
	return t
}

func receiptSuccessFlag(status string) (bool, error) {
	switch status {
	case receipt.StatusSuccess:
		return true, nil
	case receipt.StatusError:
		return false, nil
	default:
		return false, fmt.Errorf("%w: unexpected v0.2 receipt status %q", receipt.ErrInvalidReceipt, status)
	}
}

func extractLatestOpenPayload(rawToken, wantVCT string) (map[string]any, int64, error) {
	segments := strings.Split(strings.TrimSpace(rawToken), "~~")
	lastSeg := canonicalUnverifiedSegment(segments[len(segments)-1])
	parsed, err := vdc.ParseUnverifiedSDJWT(lastSeg)
	if err != nil {
		return nil, 0, fmt.Errorf("%w: %w", ErrInvalidHandle, err)
	}
	var chosen map[string]any
	if rawDP, ok := parsed.Claims["delegate_payload"].([]any); ok && len(rawDP) > 0 {
		for _, elem := range rawDP {
			item, ok := elem.(map[string]any)
			if !ok {
				continue
			}
			if vct, _ := item["vct"].(string); vct == wantVCT {
				if chosen != nil {
					return nil, 0, fmt.Errorf("%w: duplicate delegate_payload entries for vct %q", ErrInvalidHandle, wantVCT)
				}
				chosen = item
			}
		}
	} else if vct, _ := parsed.Claims["vct"].(string); vct == wantVCT {
		chosen = parsed.Claims
	}
	if chosen == nil {
		return nil, 0, fmt.Errorf("%w: token missing payload with vct %q", ErrInvalidHandle, wantVCT)
	}
	var exp int64
	if rawExp, ok := chosen["exp"]; ok {
		exp, _ = asInt64(rawExp)
	} else if rawExp, ok := parsed.Claims["exp"]; ok {
		exp, _ = asInt64(rawExp)
	}
	if exp <= 0 {
		return nil, 0, fmt.Errorf("%w: mandate token missing positive exp claim", ErrInvalidHandle)
	}
	return chosen, exp, nil
}

func canonicalUnverifiedSegment(seg string) string {
	if strings.HasSuffix(seg, "~") {
		return seg
	}
	if !strings.Contains(seg, "~") {
		return seg + "~"
	}
	idx := strings.LastIndexByte(seg, '~')
	last := seg[idx+1:]
	if len(strings.Split(last, ".")) == 3 {
		return seg
	}
	return seg + "~"
}

func verifyCNFMismatch(agentPub crypto.PublicKey, cnf map[string]any) error {
	if agentPub == nil || len(cnf) == 0 {
		return fmt.Errorf("%w: mandate requires cnf.jwk matching Shopping Agent key", ErrInvalidHandle)
	}
	agentJWK, err := vdc.JWKFromPublicKey(agentPub)
	if err != nil {
		return err
	}
	agentThumb, err := agentJWK.Thumbprint()
	if err != nil {
		return err
	}
	var cnfJWK vdc.JWK
	if err := remarshalMap(cnf["jwk"], &cnfJWK); err != nil {
		return fmt.Errorf("%w: invalid cnf.jwk: %w", ErrInvalidHandle, err)
	}
	cnfThumb, err := cnfJWK.Thumbprint()
	if err != nil {
		return fmt.Errorf("%w: computing cnf.jwk thumbprint: %w", ErrInvalidHandle, err)
	}
	if subtle.ConstantTimeCompare([]byte(agentThumb), []byte(cnfThumb)) != 1 {
		return fmt.Errorf("%w: mandate cnf.jwk does not match Shopping Agent public key", ErrInvalidHandle)
	}
	return nil
}

func decodeCompactJWTPayload(compactJWT string) ([]byte, error) {
	parts := strings.Split(compactJWT, ".")
	if len(parts) != 3 || parts[1] == "" {
		return nil, errors.New("malformed compact JWT")
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(parts[1])
	if err != nil {
		return nil, err
	}
	return raw, nil
}

func remarshalMap(src any, dst any) error {
	raw, err := json.Marshal(src)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, dst)
}

func asInt64(v any) (int64, bool) {
	switch x := v.(type) {
	case int64:
		return x, true
	case int:
		return int64(x), true
	case float64:
		const maxExclusive = 9223372036854775808.0 // 2^63
		if math.IsNaN(x) || math.IsInf(x, 0) || math.Trunc(x) != x || x < float64(math.MinInt64) || x >= maxExclusive {
			return 0, false
		}
		return int64(x), true
	case json.Number:
		n, err := x.Int64()
		return n, err == nil
	default:
		return 0, false
	}
}

func equalTimePtr(a, b *time.Time) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.Equal(*b)
}
