package processor

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"ap2.abcubed3.dev/jcs"
	"ap2.abcubed3.dev/mandate"
	"ap2.abcubed3.dev/provider"
	"ap2.abcubed3.dev/receipt"
	"ap2.abcubed3.dev/telemetry"
	"ap2.abcubed3.dev/vdc"
	"ap2.abcubed3.dev/verify"
)

const defaultMaxSettledRefs = 100_000

type settlementState uint8

const (
	stateInFlight settlementState = 1
	stateSettled  settlementState = 2
)

// ErrInvalidProcessorConfig indicates missing required Processor configuration or inputs.
var ErrInvalidProcessorConfig = errors.New("processor: invalid processor configuration")

// AuthorizeInput carries verified transaction and mandate details into an MPP's
// PSP / card-network settlement callback.
type AuthorizeInput struct {
	TransactionID   string
	Amount          mandate.Amount
	Payee           mandate.Merchant
	Instrument      mandate.PaymentInstrument
	ExecutionDate   string
	PaymentChain    string
	ClosedReference string
	TokenID         string
}

// AuthorizeDecision represents the PSP / card-network approval or decline outcome.
type AuthorizeDecision struct {
	Approved              bool
	PaymentID             string
	PSPConfirmationID     string
	NetworkConfirmationID string
	ErrorCode             string
	ErrorDescription      string
}

// Authorizer executes actual payment authorization with downstream card networks
// or PSP rails only AFTER AP2 cryptographic verification has passed.
type Authorizer func(ctx context.Context, in AuthorizeInput) (AuthorizeDecision, error)

// TokenResolver resolves an opaque Credential Provider vault token into its
// underlying PaymentMandateChain.
type TokenResolver func(ctx context.Context, opaqueToken string) (paymentMandateChain string, err error)

// SettlementStore provides atomic replay and concurrent double-settlement
// protection across MPP replicas keyed by ClosedPaymentReference.
//
// Multi-tenant deployments should isolate references by tenant (either via
// per-tenant store instances or by scoping keys using a tenant identifier
// carried in ctx).
type SettlementStore interface {
	// BeginSettlement atomically marks closedReference as in-flight before
	// [Processor] invokes the payment Authorizer.
	//
	// Implementations must respect context cancellation when ctx is non-nil and
	// return (or wrap with %w) [verify.ErrPaymentBindingMismatch] if
	// closedReference is already settled or currently in flight.
	BeginSettlement(ctx context.Context, closedReference string) error

	// FinishSettlement finalizes an in-flight settlement after the Authorizer
	// returns. [Processor] invokes FinishSettlement with context.WithoutCancel(ctx)
	// so client disconnects cannot strand in-flight locks.
	//
	// When approved is true, implementations must promote closedReference to a
	// settled state that blocks future replay attempts. When approved is false,
	// implementations must release the in-flight lock so a legitimate retry can
	// proceed. Errors returned here are surfaced on [SettleResult.SettlementStoreErr]
	// and forwarded to [Config.OnSettlementStoreError] without dropping the signed
	// PaymentReceipt.
	FinishSettlement(ctx context.Context, closedReference string, approved bool) error
}

type memorySettlementStoreConfig struct {
	maxSettledRefs int
}

// MemorySettlementStoreOption configures [NewMemorySettlementStoreWithOptions].
type MemorySettlementStoreOption func(*memorySettlementStoreConfig)

// WithMaxSettledRefs sets the maximum number of settled references retained in
// the FIFO eviction ring of [MemorySettlementStore]. Values <= 0 fall back to
// the default (100,000).
func WithMaxSettledRefs(n int) MemorySettlementStoreOption {
	return func(c *memorySettlementStoreConfig) {
		if n > 0 {
			c.maxSettledRefs = n
		}
	}
}

// MemorySettlementStore is a concurrency-safe bounded in-memory implementation
// of [SettlementStore] for single-process MPPs and tests.
type MemorySettlementStore struct {
	mu             sync.Mutex
	maxSettledRefs int
	settlements    map[string]settlementState
	settledRing    []string
}

// NewMemorySettlementStore creates an empty [MemorySettlementStore] using the
// default settled-reference ring capacity (100,000).
func NewMemorySettlementStore() *MemorySettlementStore {
	return NewMemorySettlementStoreWithOptions()
}

// NewMemorySettlementStoreWithOptions creates an empty [MemorySettlementStore]
// configured with opts.
func NewMemorySettlementStoreWithOptions(opts ...MemorySettlementStoreOption) *MemorySettlementStore {
	cfg := memorySettlementStoreConfig{
		maxSettledRefs: defaultMaxSettledRefs,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	return &MemorySettlementStore{
		maxSettledRefs: cfg.maxSettledRefs,
		settlements:    make(map[string]settlementState),
	}
}

func (s *MemorySettlementStore) settledLimit() int {
	if s.maxSettledRefs <= 0 {
		return defaultMaxSettledRefs
	}
	return s.maxSettledRefs
}

// BeginSettlement atomically marks closedReference as in-flight, returning
// verify.ErrPaymentBindingMismatch if already settled or currently in flight.
func (s *MemorySettlementStore) BeginSettlement(ctx context.Context, closedReference string) error {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if st, exists := s.settlements[closedReference]; exists {
		if st == stateSettled {
			return fmt.Errorf("%w: payment mandate reference already settled", verify.ErrPaymentBindingMismatch)
		}
		return fmt.Errorf("%w: payment mandate reference settlement already in progress", verify.ErrPaymentBindingMismatch)
	}
	s.settlements[closedReference] = stateInFlight
	return nil
}

// FinishSettlement finalizes an in-flight settlement, promoting it to settled
// when approved or releasing the lock on decline/error.
func (s *MemorySettlementStore) FinishSettlement(_ context.Context, closedReference string, approved bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !approved {
		delete(s.settlements, closedReference)
		return nil
	}
	s.settlements[closedReference] = stateSettled
	s.settledRing = append(s.settledRing, closedReference)
	if len(s.settledRing) > s.settledLimit() {
		oldest := s.settledRing[0]
		s.settledRing = s.settledRing[1:]
		if s.settlements[oldest] == stateSettled {
			delete(s.settlements, oldest)
		}
	}
	return nil
}

// Config configures [New].
type Config struct {
	Issuer                   string
	Signer                   crypto.Signer
	KeyID                    string
	CPPublicKey              crypto.PublicKey
	TokenResolver            TokenResolver
	SettlementStore          SettlementStore
	ChainVerifyBase          verify.ChainVerifyOptions
	InstrumentRegistry       *mandate.InstrumentBinderRegistry
	AllowScheduledSettlement bool
	Clock                    func() time.Time
	OnReceiptIssued          func(ctx context.Context, res *SettleResult)
	OnSettlementStoreError   func(ctx context.Context, closedReference string, approved bool, err error)
	Observer                 telemetry.Observer
}

// Processor implements the AP2 v0.2 Merchant Payment Processor role.
type Processor struct {
	issuer               string
	signer               crypto.Signer
	keyID                string
	cpPub                crypto.PublicKey
	tokenResolver        TokenResolver
	settlementStore      SettlementStore
	baseOpts             verify.ChainVerifyOptions
	instRegistry         *mandate.InstrumentBinderRegistry
	allowScheduled       bool
	clock                func() time.Time
	onReceiptIssue       func(ctx context.Context, res *SettleResult)
	onSettlementStoreErr func(ctx context.Context, closedReference string, approved bool, err error)
	observer             telemetry.Observer
}

// New constructs an MPP [Processor].
func New(cfg Config) (*Processor, error) {
	if cfg.Signer == nil {
		return nil, fmt.Errorf("%w: Processor Signer is required", ErrInvalidProcessorConfig)
	}
	if cfg.Issuer == "" {
		return nil, fmt.Errorf("%w: Processor Issuer is required", ErrInvalidProcessorConfig)
	}
	cached, err := vdc.NewCachedPublicKeySigner(cfg.Signer)
	if err != nil {
		return nil, err
	}
	clk := cfg.Clock
	if clk == nil {
		clk = func() time.Time { return time.Now().UTC() }
	}
	store := cfg.SettlementStore
	if store == nil {
		store = NewMemorySettlementStore()
	}
	return &Processor{
		issuer:               cfg.Issuer,
		signer:               cached,
		keyID:                cfg.KeyID,
		cpPub:                cfg.CPPublicKey,
		tokenResolver:        cfg.TokenResolver,
		settlementStore:      store,
		baseOpts:             cfg.ChainVerifyBase,
		instRegistry:         cfg.InstrumentRegistry,
		allowScheduled:       cfg.AllowScheduledSettlement,
		clock:                clk,
		onReceiptIssue:       cfg.OnReceiptIssued,
		onSettlementStoreErr: cfg.OnSettlementStoreError,
		observer:             telemetry.Safe(cfg.Observer),
	}, nil
}

// PublicKey returns the processor's public signing key for receipt verification.
func (p *Processor) PublicKey() crypto.PublicKey {
	return p.signer.Public()
}

// SettleRequest captures the inputs forwarded from a Merchant (or CP/PSP gateway)
// to execute AP2 verification and payment settlement.
type SettleRequest struct {
	PaymentToken            string
	PaymentMandateChain     string
	CheckoutJWT             string
	ExpectedCheckoutHash    string
	CheckoutPayload         []byte
	OpenCheckoutSDHash      string
	ExpectedAudience        string
	ExpectedNonce           string
	MerchantPublicKey       crypto.PublicKey
	MerchantKeyProvider     vdc.KeyProvider
	AllowedCheckoutJWTAlgs  []string
	RequireCheckoutMerchant bool
	Authorizer              Authorizer
}

// SettleResult contains the signed `PaymentReceipt` (Success or Error), status,
// verified chain summary (when verification passed), and reference digest.
type SettleResult struct {
	Approved           bool
	PaymentReceipt     string
	PaymentID          string
	ClosedReference    string
	TransactionID      string
	ErrorCode          string
	ErrorDesc          string
	VerifiedPayment    *verify.VerifiedPaymentChain
	SettlementStoreErr error
}

// VerifyAndSettlePayment verifies the forwarded CP token + PaymentMandateChain
// against `checkout_jwt` / `ExpectedCheckoutHash` BEFORE calling `req.Authorizer`,
// mints a signed Success or Error `PaymentReceipt`, and fires `OnReceiptIssued`.
func (p *Processor) VerifyAndSettlePayment(ctx context.Context, req SettleRequest) (*SettleResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	start := p.clock()
	spanCtx, endRole := telemetry.StartRoleOp(ctx, p.observer, telemetry.RoleProcessor, "verify_and_settle_payment")
	res, err := p.verifyAndSettlePayment(spanCtx, req)
	ev := telemetry.RoleEvent{
		Role:      telemetry.RoleProcessor,
		Operation: "verify_and_settle_payment",
		VCT:       mandate.VCTPaymentMandate,
		Outcome:   telemetry.OutcomeSuccess,
		Duration:  p.clock().Sub(start),
	}
	if res != nil {
		if res.Approved {
			ev.ReceiptStatus = receipt.StatusSuccess
		} else {
			ev.Outcome = telemetry.OutcomeFailure
			ev.ReceiptStatus = receipt.StatusError
			if res.ErrorCode != "" {
				ev.ErrCode = res.ErrorCode
			}
		}
		if res.VerifiedPayment != nil {
			ev.ChainDepth = res.VerifiedPayment.ChainDepth
			ev.HashMode = res.VerifiedPayment.HashMode
			ev.SDAlg = res.VerifiedPayment.SDAlg
			if len(res.VerifiedPayment.OpenMandates) > 0 {
				ev.VCT = mandate.VCTOpenPaymentMandate
			}
		}
	}
	if err != nil {
		ev.Outcome = telemetry.OutcomeFailure
		ev.Err = err
		if ev.ErrCode == "" {
			ev.ErrCode = verify.ErrorCode(err)
		}
	}
	endRole(ev)
	return res, err
}

func (p *Processor) verifyAndSettlePayment(ctx context.Context, req SettleRequest) (*SettleResult, error) {
	if req.Authorizer == nil {
		return nil, fmt.Errorf("%w: Authorizer callback is required", ErrInvalidProcessorConfig)
	}
	now := p.clock()
	fixedNow := func() time.Time { return now }

	opts := p.baseOpts
	opts.Clock = fixedNow
	if req.OpenCheckoutSDHash != "" {
		opts.ExpectedOpenCheckoutHash = req.OpenCheckoutSDHash
	}
	if req.ExpectedAudience != "" {
		opts.ExpectedAudience = req.ExpectedAudience
	}
	if req.ExpectedNonce != "" {
		opts.ExpectedNonce = req.ExpectedNonce
	}
	if p.instRegistry != nil {
		opts.InstrumentRegistry = p.instRegistry
	}

	isComposite := req.PaymentToken != "" && p.cpPub != nil && strings.Count(req.PaymentToken, ".") == 2 && !strings.Contains(req.PaymentToken, "~")
	chainAlreadyPresent := req.PaymentMandateChain != "" && !isComposite

	var (
		chainToken   string
		tokenID      string
		compTxnID    string
		compRef      string
		checkoutHash string
		checkoutCtx  *verify.CheckoutContext
		verifiedPay  *verify.VerifiedPaymentChain
	)

	if chainAlreadyPresent {
		chainToken = req.PaymentMandateChain
		tokenID = req.PaymentToken

		payCryptoCtx, cancelPayCrypto := context.WithCancel(ctx)
		defer cancelPayCrypto()

		var (
			session      *verify.PaymentVerificationSession
			payCryptoErr error
			wg           sync.WaitGroup
		)
		wg.Add(1)
		go func() {
			defer wg.Done()
			session, payCryptoErr = verify.ParseAndVerifyPaymentChain(payCryptoCtx, chainToken, opts)
		}()

		var (
			canonPayload []byte
			chkErr       error
		)
		checkoutHash, checkoutCtx, canonPayload, chkErr = p.resolveCheckoutBindingStage(ctx, req, vdc.HashAlgSHA256, true, now)
		if chkErr != nil {
			cancelPayCrypto()
		}
		wg.Wait()

		if chkErr != nil {
			closedRef := ""
			if session != nil {
				closedRef = session.ClosedPaymentReference()
				session.Abort(chkErr)
			}
			return p.failWithSignedRejection(ctx, chainToken, closedRef, randomProcID("pay_err_", now), mapVerifyErrCode(chkErr), chkErr.Error(), now, chkErr)
		}
		if payCryptoErr != nil {
			return p.failWithSignedRejection(ctx, chainToken, "", randomProcID("pay_err_", now), mapVerifyErrCode(payCryptoErr), payCryptoErr.Error(), now, payCryptoErr)
		}

		closedRef := session.ClosedPaymentReference()
		checkoutHash, chkErr = finalizeCheckoutBindingDigest(req, checkoutHash, canonPayload, vdc.HashAlgSHA256, session.SDAlg())
		if chkErr != nil {
			session.Abort(chkErr)
			return p.failWithSignedRejection(ctx, chainToken, closedRef, randomProcID("pay_err_", now), mapVerifyErrCode(chkErr), chkErr.Error(), now, chkErr)
		}

		var payErr error
		verifiedPay, payErr = session.Finalize(verify.PaymentFinalizeOptions{
			ExpectedTransactionID: checkoutHash,
		})
		if payErr != nil {
			return p.failWithSignedRejection(ctx, chainToken, closedRef, randomProcID("pay_err_", now), mapVerifyErrCode(payErr), payErr.Error(), now, payErr)
		}
	} else {
		chkCtx, cancelChk := context.WithCancel(ctx)
		defer cancelChk()

		var (
			tokenErr error
			wg       sync.WaitGroup
		)
		wg.Add(1)
		go func() {
			defer wg.Done()
			chainToken, tokenID, compTxnID, compRef, tokenErr = p.resolveChainToken(ctx, req, now)
			if tokenErr != nil {
				cancelChk()
			}
		}()

		var (
			canonPayload []byte
			chkErr       error
		)
		checkoutHash, checkoutCtx, canonPayload, chkErr = p.resolveCheckoutBindingStage(chkCtx, req, vdc.HashAlgSHA256, true, now)
		wg.Wait()

		// Enforce resolveChainToken error priority before failWithSignedRejection.
		if tokenErr != nil {
			return nil, tokenErr
		}
		if chkErr != nil {
			return p.failWithSignedRejection(ctx, chainToken, "", randomProcID("pay_err_", now), mapVerifyErrCode(chkErr), chkErr.Error(), now, chkErr)
		}

		session, payErr := verify.ParseAndVerifyPaymentChain(ctx, chainToken, opts)
		if payErr != nil {
			return p.failWithSignedRejection(ctx, chainToken, "", randomProcID("pay_err_", now), mapVerifyErrCode(payErr), payErr.Error(), now, payErr)
		}

		closedRef := session.ClosedPaymentReference()
		// Recompute only the checkout digest if the verified chain uses a non-SHA-256 _sd_alg,
		// and perform deferred ExpectedCheckoutHash parity check.
		checkoutHash, chkErr = finalizeCheckoutBindingDigest(req, checkoutHash, canonPayload, vdc.HashAlgSHA256, session.SDAlg())
		if chkErr != nil {
			session.Abort(chkErr)
			return p.failWithSignedRejection(ctx, chainToken, closedRef, randomProcID("pay_err_", now), mapVerifyErrCode(chkErr), chkErr.Error(), now, chkErr)
		}
		if compTxnID != "" && subtle.ConstantTimeCompare([]byte(compTxnID), []byte(checkoutHash)) != 1 {
			bindErr := fmt.Errorf("%w: CP composite token transaction_id %q != checkout_hash %q", verify.ErrPaymentBindingMismatch, compTxnID, checkoutHash)
			session.Abort(bindErr)
			return p.failWithSignedRejection(ctx, chainToken, closedRef, randomProcID("pay_err_", now), receipt.ErrCodeInvalidMandate, bindErr.Error(), now, bindErr)
		}
		if compRef != "" && subtle.ConstantTimeCompare([]byte(compRef), []byte(closedRef)) != 1 {
			bindErr := fmt.Errorf("%w: CP composite reference mismatch", verify.ErrPaymentBindingMismatch)
			session.Abort(bindErr)
			return p.failWithSignedRejection(ctx, chainToken, closedRef, randomProcID("pay_err_", now), receipt.ErrCodeInvalidMandate, bindErr.Error(), now, bindErr)
		}

		verifiedPay, payErr = session.Finalize(verify.PaymentFinalizeOptions{
			ExpectedTransactionID: checkoutHash,
		})
		if payErr != nil {
			return p.failWithSignedRejection(ctx, chainToken, closedRef, randomProcID("pay_err_", now), mapVerifyErrCode(payErr), payErr.Error(), now, payErr)
		}
	}

	if checkoutCtx != nil {
		if !checkoutCtx.HasTotal {
			amtErr := fmt.Errorf("%w: checkout payload missing total entry", verify.ErrPaymentBindingMismatch)
			return p.failWithSignedRejection(ctx, chainToken, verifiedPay.ClosedPaymentReference, randomProcID("pay_err_", now), receipt.ErrCodeInvalidMandate, amtErr.Error(), now, amtErr)
		}
		if verifiedPay.ClosedMandate.PaymentAmount.Amount != checkoutCtx.TotalAmount {
			amtErr := fmt.Errorf("%w: payment_amount %d != checkout total %d", verify.ErrPaymentBindingMismatch, verifiedPay.ClosedMandate.PaymentAmount.Amount, checkoutCtx.TotalAmount)
			return p.failWithSignedRejection(ctx, chainToken, verifiedPay.ClosedPaymentReference, randomProcID("pay_err_", now), receipt.ErrCodeInvalidMandate, amtErr.Error(), now, amtErr)
		}
		if checkoutCtx.Currency == "" {
			curErr := fmt.Errorf("%w: checkout payload missing currency", verify.ErrPaymentBindingMismatch)
			return p.failWithSignedRejection(ctx, chainToken, verifiedPay.ClosedPaymentReference, randomProcID("pay_err_", now), receipt.ErrCodeInvalidMandate, curErr.Error(), now, curErr)
		}
		if verifiedPay.ClosedMandate.PaymentAmount.Currency != checkoutCtx.Currency {
			curErr := fmt.Errorf("%w: payment currency %q != checkout currency %q", verify.ErrPaymentBindingMismatch, verifiedPay.ClosedMandate.PaymentAmount.Currency, checkoutCtx.Currency)
			return p.failWithSignedRejection(ctx, chainToken, verifiedPay.ClosedPaymentReference, randomProcID("pay_err_", now), receipt.ErrCodeInvalidMandate, curErr.Error(), now, curErr)
		}
		if checkoutCtx.Merchant != nil {
			if !verify.MerchantMatches(verifiedPay.ClosedMandate.Payee, *checkoutCtx.Merchant) {
				payeeErr := fmt.Errorf("%w: payee %q != checkout merchant %q", verify.ErrPaymentBindingMismatch, verifiedPay.ClosedMandate.Payee.Name, checkoutCtx.Merchant.Name)
				return p.failWithSignedRejection(ctx, chainToken, verifiedPay.ClosedPaymentReference, randomProcID("pay_err_", now), receipt.ErrCodeInvalidMandate, payeeErr.Error(), now, payeeErr)
			}
		} else if p.baseOpts.RequireCheckoutMerchant || req.RequireCheckoutMerchant {
			payeeErr := fmt.Errorf("%w: checkout payload missing merchant", verify.ErrPaymentBindingMismatch)
			return p.failWithSignedRejection(ctx, chainToken, verifiedPay.ClosedPaymentReference, randomProcID("pay_err_", now), receipt.ErrCodeInvalidMandate, payeeErr.Error(), now, payeeErr)
		}
	}

	if verifiedPay.ClosedMandate.ExecutionDate != "" {
		execTime, parseErr := parseExecutionDate(verifiedPay.ClosedMandate.ExecutionDate)
		if parseErr != nil {
			execErr := fmt.Errorf("%w: invalid execution_date: %w", verify.ErrInvalidMandate, parseErr)
			return p.failWithSignedRejection(ctx, chainToken, verifiedPay.ClosedPaymentReference, randomProcID("pay_err_", now), receipt.ErrCodeInvalidMandate, execErr.Error(), now, execErr)
		}
		skew := max(p.baseOpts.ClockSkew, 0)
		if !p.allowScheduled && execTime.After(now.Add(skew)) {
			execErr := fmt.Errorf("%w: execution_date %s is in the future beyond clock skew", verify.ErrNotYetValid, execTime.Format(time.RFC3339))
			return p.failWithSignedRejection(ctx, chainToken, verifiedPay.ClosedPaymentReference, randomProcID("pay_err_", now), mapVerifyErrCode(execErr), execErr.Error(), now, execErr)
		}
	}

	// Atomically guard against replay and concurrent double-settlement for the same ClosedReference.
	if err := p.settlementStore.BeginSettlement(ctx, verifiedPay.ClosedPaymentReference); err != nil {
		return p.failWithSignedRejection(ctx, chainToken, verifiedPay.ClosedPaymentReference, randomProcID("pay_err_", now), receipt.ErrCodeInvalidMandate, err.Error(), now, err)
	}

	// Verification succeeded; invoke payment authorization callback.
	decision, authErr := req.Authorizer(ctx, AuthorizeInput{
		TransactionID:   checkoutHash,
		Amount:          verifiedPay.ClosedMandate.PaymentAmount,
		Payee:           verifiedPay.ClosedMandate.Payee,
		Instrument:      verifiedPay.ClosedMandate.PaymentInstrument,
		ExecutionDate:   verifiedPay.ClosedMandate.ExecutionDate,
		PaymentChain:    chainToken,
		ClosedReference: verifiedPay.ClosedPaymentReference,
		TokenID:         tokenID,
	})
	if authErr != nil {
		finCtx := context.WithoutCancel(ctx)
		finErr := p.settlementStore.FinishSettlement(finCtx, verifiedPay.ClosedPaymentReference, false)
		if finErr != nil && p.onSettlementStoreErr != nil {
			p.onSettlementStoreErr(finCtx, verifiedPay.ClosedPaymentReference, false, finErr)
		}
		errRec, recErr := receipt.SignPaymentReceipt(
			p.signer,
			receipt.PaymentReceipt{
				Status:           receipt.StatusError,
				ISS:              p.issuer,
				IAT:              now.Unix(),
				Reference:        verifiedPay.ClosedPaymentReference,
				PaymentID:        randomProcID("pay_decl_", now),
				Error:            receipt.ErrCodeInvalidCredential,
				ErrorDescription: authErr.Error(),
			},
			receipt.WithKeyID(p.keyID),
			receipt.WithIssuedAt(now.Unix()),
		)
		res := &SettleResult{
			Approved:           false,
			PaymentReceipt:     errRec,
			ClosedReference:    verifiedPay.ClosedPaymentReference,
			TransactionID:      checkoutHash,
			ErrorCode:          receipt.ErrCodeInvalidCredential,
			ErrorDesc:          authErr.Error(),
			VerifiedPayment:    verifiedPay,
			SettlementStoreErr: finErr,
		}
		if recErr == nil && p.onReceiptIssue != nil {
			p.onReceiptIssue(ctx, res)
		}
		return res, authErr
	}

	finCtx := context.WithoutCancel(ctx)
	finErr := p.settlementStore.FinishSettlement(finCtx, verifiedPay.ClosedPaymentReference, decision.Approved)
	if finErr != nil && p.onSettlementStoreErr != nil {
		p.onSettlementStoreErr(finCtx, verifiedPay.ClosedPaymentReference, decision.Approved, finErr)
	}
	payID := decision.PaymentID
	if payID == "" {
		payID = randomProcID("pay_", now)
	}
	if !decision.Approved {
		code := decision.ErrorCode
		if code == "" {
			code = receipt.ErrCodeInvalidCredential
		}
		desc := decision.ErrorDescription
		if desc == "" {
			desc = "payment declined"
		}
		recJWT, recErr := receipt.SignPaymentReceipt(
			p.signer,
			receipt.PaymentReceipt{
				Status:           receipt.StatusError,
				ISS:              p.issuer,
				IAT:              now.Unix(),
				Reference:        verifiedPay.ClosedPaymentReference,
				PaymentID:        payID,
				Error:            code,
				ErrorDescription: desc,
			},
			receipt.WithKeyID(p.keyID),
			receipt.WithIssuedAt(now.Unix()),
		)
		if recErr != nil {
			return nil, recErr
		}
		res := &SettleResult{
			Approved:           false,
			PaymentReceipt:     recJWT,
			PaymentID:          payID,
			ClosedReference:    verifiedPay.ClosedPaymentReference,
			TransactionID:      checkoutHash,
			ErrorCode:          code,
			ErrorDesc:          desc,
			VerifiedPayment:    verifiedPay,
			SettlementStoreErr: finErr,
		}
		if p.onReceiptIssue != nil {
			p.onReceiptIssue(ctx, res)
		}
		return res, nil
	}

	recJWT, recErr := receipt.SignPaymentReceipt(
		p.signer,
		receipt.PaymentReceipt{
			Status:                receipt.StatusSuccess,
			ISS:                   p.issuer,
			IAT:                   now.Unix(),
			Reference:             verifiedPay.ClosedPaymentReference,
			PaymentID:             payID,
			PSPConfirmationID:     decision.PSPConfirmationID,
			NetworkConfirmationID: decision.NetworkConfirmationID,
		},
		receipt.WithKeyID(p.keyID),
		receipt.WithIssuedAt(now.Unix()),
	)
	if recErr != nil {
		return nil, recErr
	}
	res := &SettleResult{
		Approved:           true,
		PaymentReceipt:     recJWT,
		PaymentID:          payID,
		ClosedReference:    verifiedPay.ClosedPaymentReference,
		TransactionID:      checkoutHash,
		VerifiedPayment:    verifiedPay,
		SettlementStoreErr: finErr,
	}
	if p.onReceiptIssue != nil {
		p.onReceiptIssue(ctx, res)
	}
	return res, nil
}

func (p *Processor) resolveChainToken(ctx context.Context, req SettleRequest, now time.Time) (chainToken, tokenID, compTxnID, compRef string, err error) {
	if req.PaymentToken != "" && p.cpPub != nil && strings.Count(req.PaymentToken, ".") == 2 && !strings.Contains(req.PaymentToken, "~") {
		comp, err := provider.ParseCompositePaymentToken(p.cpPub, req.PaymentToken, now, p.baseOpts.AllowedAlgs)
		if err != nil {
			return "", "", "", "", err
		}
		chain := req.PaymentMandateChain
		if chain == "" {
			chain = comp.PaymentMandateChain
		} else if chain != comp.PaymentMandateChain {
			return "", "", "", "", fmt.Errorf("%w: composite token chain disagrees with PaymentMandateChain", verify.ErrPaymentBindingMismatch)
		}
		return chain, comp.TokenID, comp.TransactionID, comp.ClosedPaymentReference, nil
	}
	if req.PaymentMandateChain != "" {
		return req.PaymentMandateChain, req.PaymentToken, "", "", nil
	}
	if req.PaymentToken != "" && p.tokenResolver != nil {
		resolved, err := p.tokenResolver(ctx, req.PaymentToken)
		if err != nil {
			return "", "", "", "", err
		}
		return resolved, req.PaymentToken, "", "", nil
	}
	return "", "", "", "", fmt.Errorf("%w: PaymentMandateChain or resolvable PaymentToken is required", verify.ErrInvalidMandate)
}

func (p *Processor) resolveCheckoutBindingStage(ctx context.Context, req SettleRequest, sdAlg string, deferExpectedHashCheck bool, now time.Time) (string, *verify.CheckoutContext, []byte, error) {
	if req.CheckoutJWT != "" {
		merchPub := req.MerchantPublicKey
		if merchPub == nil {
			merchPub = p.baseOpts.MerchantPublicKey
		}
		keyProv := req.MerchantKeyProvider
		if keyProv == nil {
			keyProv = p.baseOpts.MerchantKeyProvider
		}
		if merchPub == nil && keyProv != nil {
			hdr, err := vdc.ParseUnverifiedJWSHeader(req.CheckoutJWT)
			if err != nil {
				return "", nil, nil, fmt.Errorf("%w: %w", verify.ErrSignatureInvalid, err)
			}
			merchPub, err = keyProv.ResolveKey(ctx, hdr, now)
			if err != nil {
				return "", nil, nil, fmt.Errorf("%w: %w", verify.ErrSignatureInvalid, err)
			}
		}
		if merchPub == nil {
			return "", nil, nil, fmt.Errorf("%w: MerchantPublicKey required to verify checkout_jwt", verify.ErrSignatureInvalid)
		}
		if sdAlg == "" {
			sdAlg = vdc.HashAlgSHA256
		}
		chkHash, err := vdc.DigestTokenWithAlg(sdAlg, req.CheckoutJWT)
		if err != nil {
			return "", nil, nil, fmt.Errorf("%w: %w", verify.ErrCheckoutDigestMismatch, err)
		}
		jwtCfg := p.baseOpts.CheckoutJWTConfig
		if len(req.AllowedCheckoutJWTAlgs) > 0 {
			jwtCfg.AllowedAlgs = req.AllowedCheckoutJWTAlgs
		}
		parsedJWT, err := vdc.VerifyCheckoutJWT(merchPub, req.CheckoutJWT, "", sdAlg, jwtCfg)
		if err != nil {
			return "", nil, nil, fmt.Errorf("%w: %w", verify.ErrCheckoutDigestMismatch, err)
		}
		if !deferExpectedHashCheck && req.ExpectedCheckoutHash != "" && subtle.ConstantTimeCompare([]byte(chkHash), []byte(req.ExpectedCheckoutHash)) != 1 {
			return "", nil, nil, fmt.Errorf("%w: checkout_jwt hash != ExpectedCheckoutHash", verify.ErrCheckoutDigestMismatch)
		}
		chkCtx, err := verify.ExtractCheckoutContext(parsedJWT.Payload)
		if err != nil {
			return "", nil, nil, err
		}
		return chkHash, chkCtx, nil, nil
	}
	if req.ExpectedCheckoutHash != "" {
		var (
			chkCtx *verify.CheckoutContext
			canon  []byte
		)
		if len(req.CheckoutPayload) > 0 {
			var err error
			canon, err = jcs.Canonicalize(req.CheckoutPayload)
			if err != nil {
				return "", nil, nil, fmt.Errorf("%w: invalid checkout payload: %w", verify.ErrCheckoutDigestMismatch, err)
			}
			if !deferExpectedHashCheck {
				if sdAlg == "" {
					sdAlg = vdc.HashAlgSHA256
				}
				payloadHash, err := vdc.DigestTokenWithAlg(sdAlg, string(canon))
				if err != nil {
					return "", nil, nil, fmt.Errorf("%w: %w", verify.ErrCheckoutDigestMismatch, err)
				}
				if subtle.ConstantTimeCompare([]byte(payloadHash), []byte(req.ExpectedCheckoutHash)) != 1 {
					return "", nil, nil, fmt.Errorf("%w: checkout_payload hash != ExpectedCheckoutHash", verify.ErrCheckoutDigestMismatch)
				}
			}
			chkCtx, err = verify.ExtractCheckoutContextFromCanonical(canon)
			if err != nil {
				return "", nil, nil, err
			}
		}
		return req.ExpectedCheckoutHash, chkCtx, canon, nil
	}
	return "", nil, nil, verify.ErrMissingCheckoutBinding
}

func finalizeCheckoutBindingDigest(req SettleRequest, initialHash string, canonPayload []byte, initialSDAlg, actualSDAlg string) (string, error) {
	if actualSDAlg == "" {
		actualSDAlg = vdc.HashAlgSHA256
	}
	if req.CheckoutJWT != "" {
		chkHash := initialHash
		if actualSDAlg != initialSDAlg {
			var err error
			chkHash, err = vdc.DigestTokenWithAlg(actualSDAlg, req.CheckoutJWT)
			if err != nil {
				return "", fmt.Errorf("%w: %w", verify.ErrCheckoutDigestMismatch, err)
			}
		}
		if req.ExpectedCheckoutHash != "" && subtle.ConstantTimeCompare([]byte(chkHash), []byte(req.ExpectedCheckoutHash)) != 1 {
			return "", fmt.Errorf("%w: checkout_jwt hash != ExpectedCheckoutHash", verify.ErrCheckoutDigestMismatch)
		}
		return chkHash, nil
	}
	if req.ExpectedCheckoutHash != "" && len(canonPayload) > 0 {
		payloadHash, err := vdc.DigestTokenWithAlg(actualSDAlg, string(canonPayload))
		if err != nil {
			return "", fmt.Errorf("%w: %w", verify.ErrCheckoutDigestMismatch, err)
		}
		if subtle.ConstantTimeCompare([]byte(payloadHash), []byte(req.ExpectedCheckoutHash)) != 1 {
			return "", fmt.Errorf("%w: checkout_payload hash != ExpectedCheckoutHash", verify.ErrCheckoutDigestMismatch)
		}
	}
	return initialHash, nil
}

func randomProcID(prefix string, now time.Time) string {
	var raw [12]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return fmt.Sprintf("%s%d", prefix, now.UnixNano())
	}
	buf := make([]byte, len(prefix)+24)
	copy(buf, prefix)
	hex.Encode(buf[len(prefix):], raw[:])
	return string(buf)
}

func (p *Processor) failWithSignedRejection(ctx context.Context, chainToken, closedRef, payID, code, desc string, now time.Time, cause error) (*SettleResult, error) {
	ref := closedRef
	if ref == "" {
		var err error
		ref, err = receipt.MandateReference(chainToken)
		if err != nil {
			return nil, cause
		}
	}
	rejJWT, recErr := receipt.SignPaymentReceipt(
		p.signer,
		receipt.PaymentReceipt{
			Status:           receipt.StatusError,
			ISS:              p.issuer,
			IAT:              now.Unix(),
			Reference:        ref,
			PaymentID:        payID,
			Error:            code,
			ErrorDescription: desc,
		},
		receipt.WithKeyID(p.keyID),
		receipt.WithIssuedAt(now.Unix()),
	)
	if recErr != nil {
		return nil, cause
	}
	res := &SettleResult{
		Approved:        false,
		PaymentReceipt:  rejJWT,
		PaymentID:       payID,
		ClosedReference: ref,
		ErrorCode:       code,
		ErrorDesc:       desc,
	}
	if p.onReceiptIssue != nil {
		p.onReceiptIssue(ctx, res)
	}
	return res, cause
}

func mapVerifyErrCode(err error) string {
	switch {
	case errors.Is(err, verify.ErrUnresolvedConstraint), errors.Is(err, verify.ErrBudgetExceeded):
		return receipt.ErrCodeUnresolvedConstraint
	case errors.Is(err, verify.ErrSignatureInvalid), errors.Is(err, verify.ErrCNFKeyMismatch), errors.Is(err, verify.ErrAlgDisallowed):
		return receipt.ErrCodeInvalidCredential
	default:
		return receipt.ErrCodeInvalidMandate
	}
}

func parseExecutionDate(s string) (time.Time, error) {
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), nil
		}
	}
	return time.Time{}, fmt.Errorf("invalid ISO-8601 timestamp %q", s)
}
