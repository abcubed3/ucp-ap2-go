package processor

import (
	"context"
	"crypto"
	"crypto/subtle"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ap2/mandate"
	"github.com/abcubed3/ucp-ap2-go/ap2/provider"
	"github.com/abcubed3/ucp-ap2-go/ap2/receipt"
	"github.com/abcubed3/ucp-ap2-go/ap2/telemetry"
	"github.com/abcubed3/ucp-ap2-go/ap2/vdc"
	"github.com/abcubed3/ucp-ap2-go/ap2/verify"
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

// Config configures [New].
type Config struct {
	Issuer             string
	Signer             crypto.Signer
	KeyID              string
	CPPublicKey        crypto.PublicKey
	TokenResolver      TokenResolver
	ChainVerifyBase    verify.ChainVerifyOptions
	InstrumentRegistry *mandate.InstrumentBinderRegistry
	Clock              func() time.Time
	OnReceiptIssued    func(ctx context.Context, res *SettleResult)
	Observer           telemetry.Observer
}

// Processor implements the AP2 v0.2 Merchant Payment Processor role.
type Processor struct {
	issuer         string
	signer         crypto.Signer
	keyID          string
	cpPub          crypto.PublicKey
	tokenResolver  TokenResolver
	baseOpts       verify.ChainVerifyOptions
	instRegistry   *mandate.InstrumentBinderRegistry
	clock          func() time.Time
	onReceiptIssue func(ctx context.Context, res *SettleResult)
	observer       telemetry.Observer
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
	return &Processor{
		issuer:         cfg.Issuer,
		signer:         cached,
		keyID:          cfg.KeyID,
		cpPub:          cfg.CPPublicKey,
		tokenResolver:  cfg.TokenResolver,
		baseOpts:       cfg.ChainVerifyBase,
		instRegistry:   cfg.InstrumentRegistry,
		clock:          clk,
		onReceiptIssue: cfg.OnReceiptIssued,
		observer:       telemetry.Safe(cfg.Observer),
	}, nil
}

// PublicKey returns the processor's public signing key for receipt verification.
func (p *Processor) PublicKey() crypto.PublicKey {
	return p.signer.Public()
}

// SettleRequest captures the inputs forwarded from a Merchant (or CP/PSP gateway)
// to execute AP2 verification and payment settlement.
type SettleRequest struct {
	PaymentToken             string
	PaymentMandateChain      string
	CheckoutJWT              string
	ExpectedCheckoutHash     string
	CheckoutPayload          []byte
	OpenCheckoutSDHash       string
	ExpectedAudience         string
	ExpectedNonce            string
	MerchantPublicKey        crypto.PublicKey
	MerchantKeyProvider      vdc.KeyProvider
	AllowedCheckoutJWTAlgs   []string
	Authorizer               Authorizer
}

// SettleResult contains the signed `PaymentReceipt` (Success or Error), status,
// verified chain summary (when verification passed), and reference digest.
type SettleResult struct {
	Approved        bool
	PaymentReceipt  string
	PaymentID       string
	ClosedReference string
	TransactionID   string
	ErrorCode       string
	ErrorDesc       string
	VerifiedPayment *verify.VerifiedPaymentChain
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

	chainToken, tokenID, compTxnID, compRef, err := p.resolveChainToken(ctx, req, now)
	if err != nil {
		return nil, err
	}

	checkoutHash, checkoutCtx, err := p.resolveCheckoutBinding(ctx, req, now)
	if err != nil {
		return p.failWithSignedRejection(ctx, chainToken, "pay_err_"+fmt.Sprintf("%d", now.UnixNano()), mapVerifyErrCode(err), err.Error(), now, err)
	}
	if compTxnID != "" && subtle.ConstantTimeCompare([]byte(compTxnID), []byte(checkoutHash)) != 1 {
		bindErr := fmt.Errorf("%w: CP composite token transaction_id %q != checkout_hash %q", verify.ErrPaymentBindingMismatch, compTxnID, checkoutHash)
		return p.failWithSignedRejection(ctx, chainToken, "pay_err_"+fmt.Sprintf("%d", now.UnixNano()), receipt.ErrCodeInvalidMandate, bindErr.Error(), now, bindErr)
	}

	opts := p.baseOpts
	opts.Clock = func() time.Time { return now }
	opts.ExpectedTransactionID = checkoutHash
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

	verifiedPay, err := verify.VerifyPaymentMandateChain(ctx, chainToken, opts)
	if err != nil {
		return p.failWithSignedRejection(ctx, chainToken, "pay_err_"+fmt.Sprintf("%d", now.UnixNano()), mapVerifyErrCode(err), err.Error(), now, err)
	}
	if compRef != "" && subtle.ConstantTimeCompare([]byte(compRef), []byte(verifiedPay.ClosedPaymentReference)) != 1 {
		bindErr := fmt.Errorf("%w: CP composite reference mismatch", verify.ErrPaymentBindingMismatch)
		return p.failWithSignedRejection(ctx, chainToken, "pay_err_"+fmt.Sprintf("%d", now.UnixNano()), receipt.ErrCodeInvalidMandate, bindErr.Error(), now, bindErr)
	}

	if checkoutCtx != nil {
		if checkoutCtx.TotalAmount > 0 && verifiedPay.ClosedMandate.PaymentAmount.Amount != checkoutCtx.TotalAmount {
			amtErr := fmt.Errorf("%w: payment_amount %d != checkout total %d", verify.ErrPaymentBindingMismatch, verifiedPay.ClosedMandate.PaymentAmount.Amount, checkoutCtx.TotalAmount)
			return p.failWithSignedRejection(ctx, chainToken, "pay_err_"+fmt.Sprintf("%d", now.UnixNano()), receipt.ErrCodeInvalidMandate, amtErr.Error(), now, amtErr)
		}
		if checkoutCtx.Currency != "" && verifiedPay.ClosedMandate.PaymentAmount.Currency != checkoutCtx.Currency {
			curErr := fmt.Errorf("%w: payment currency %q != checkout currency %q", verify.ErrPaymentBindingMismatch, verifiedPay.ClosedMandate.PaymentAmount.Currency, checkoutCtx.Currency)
			return p.failWithSignedRejection(ctx, chainToken, "pay_err_"+fmt.Sprintf("%d", now.UnixNano()), receipt.ErrCodeInvalidMandate, curErr.Error(), now, curErr)
		}
		if checkoutCtx.Merchant != nil && !verify.MerchantMatches(verifiedPay.ClosedMandate.Payee, *checkoutCtx.Merchant) {
			payeeErr := fmt.Errorf("%w: payee %q != checkout merchant %q", verify.ErrPaymentBindingMismatch, verifiedPay.ClosedMandate.Payee.Name, checkoutCtx.Merchant.Name)
			return p.failWithSignedRejection(ctx, chainToken, "pay_err_"+fmt.Sprintf("%d", now.UnixNano()), receipt.ErrCodeInvalidMandate, payeeErr.Error(), now, payeeErr)
		}
	}

	// Verification succeeded; invoke payment authorization callback.
	decision, authErr := req.Authorizer(ctx, AuthorizeInput{
		TransactionID:   checkoutHash,
		Amount:          verifiedPay.ClosedMandate.PaymentAmount,
		Payee:           verifiedPay.ClosedMandate.Payee,
		Instrument:      verifiedPay.ClosedMandate.PaymentInstrument,
		PaymentChain:    chainToken,
		ClosedReference: verifiedPay.ClosedPaymentReference,
		TokenID:         tokenID,
	})
	if authErr != nil {
		errRec, recErr := receipt.IssuePaymentRejectionReceipt(
			p.signer,
			p.issuer,
			"pay_decl_"+fmt.Sprintf("%d", now.UnixNano()),
			receipt.ErrCodeInvalidCredential,
			authErr.Error(),
			chainToken,
			receipt.WithKeyID(p.keyID),
			receipt.WithIssuedAt(now.Unix()),
		)
		res := &SettleResult{
			Approved:        false,
			PaymentReceipt:  errRec,
			ClosedReference: verifiedPay.ClosedPaymentReference,
			TransactionID:   checkoutHash,
			ErrorCode:       receipt.ErrCodeInvalidCredential,
			ErrorDesc:       authErr.Error(),
			VerifiedPayment: verifiedPay,
		}
		if recErr == nil && p.onReceiptIssue != nil {
			p.onReceiptIssue(ctx, res)
		}
		return res, authErr
	}

	payID := decision.PaymentID
	if payID == "" {
		payID = fmt.Sprintf("pay_%d", now.UnixNano())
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
		recJWT, recErr := receipt.IssuePaymentRejectionReceipt(
			p.signer,
			p.issuer,
			payID,
			code,
			desc,
			chainToken,
			receipt.WithKeyID(p.keyID),
			receipt.WithIssuedAt(now.Unix()),
		)
		if recErr != nil {
			return nil, recErr
		}
		res := &SettleResult{
			Approved:        false,
			PaymentReceipt:  recJWT,
			PaymentID:       payID,
			ClosedReference: verifiedPay.ClosedPaymentReference,
			TransactionID:   checkoutHash,
			ErrorCode:       code,
			ErrorDesc:       desc,
			VerifiedPayment: verifiedPay,
		}
		if p.onReceiptIssue != nil {
			p.onReceiptIssue(ctx, res)
		}
		return res, nil
	}

	recJWT, recErr := receipt.IssuePaymentSuccessReceipt(
		p.signer,
		p.issuer,
		payID,
		decision.PSPConfirmationID,
		decision.NetworkConfirmationID,
		chainToken,
		receipt.WithKeyID(p.keyID),
		receipt.WithIssuedAt(now.Unix()),
	)
	if recErr != nil {
		return nil, recErr
	}
	res := &SettleResult{
		Approved:        true,
		PaymentReceipt:  recJWT,
		PaymentID:       payID,
		ClosedReference: verifiedPay.ClosedPaymentReference,
		TransactionID:   checkoutHash,
		VerifiedPayment: verifiedPay,
	}
	if p.onReceiptIssue != nil {
		p.onReceiptIssue(ctx, res)
	}
	return res, nil
}

func (p *Processor) resolveChainToken(ctx context.Context, req SettleRequest, now time.Time) (chainToken, tokenID, compTxnID, compRef string, err error) {
	if req.PaymentToken != "" && p.cpPub != nil && len(strings.Split(req.PaymentToken, ".")) == 3 && !strings.Contains(req.PaymentToken, "~") {
		comp, err := provider.ParseCompositePaymentToken(p.cpPub, req.PaymentToken, now, nil)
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

func (p *Processor) resolveCheckoutBinding(ctx context.Context, req SettleRequest, now time.Time) (string, *verify.CheckoutContext, error) {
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
				return "", nil, fmt.Errorf("%w: %w", verify.ErrSignatureInvalid, err)
			}
			merchPub, err = keyProv.ResolveKey(ctx, hdr, now)
			if err != nil {
				return "", nil, fmt.Errorf("%w: %w", verify.ErrSignatureInvalid, err)
			}
		}
		if merchPub == nil {
			return "", nil, fmt.Errorf("%w: MerchantPublicKey required to verify checkout_jwt", verify.ErrSignatureInvalid)
		}
		chkHash, err := vdc.DigestTokenWithAlg(vdc.HashAlgSHA256, req.CheckoutJWT)
		if err != nil {
			return "", nil, fmt.Errorf("%w: %w", verify.ErrCheckoutDigestMismatch, err)
		}
		parsedJWT, err := vdc.VerifyCheckoutJWT(merchPub, req.CheckoutJWT, chkHash, vdc.HashAlgSHA256, p.baseOpts.CheckoutJWTConfig)
		if err != nil {
			return "", nil, fmt.Errorf("%w: %w", verify.ErrCheckoutDigestMismatch, err)
		}
		if req.ExpectedCheckoutHash != "" && subtle.ConstantTimeCompare([]byte(chkHash), []byte(req.ExpectedCheckoutHash)) != 1 {
			return "", nil, fmt.Errorf("%w: checkout_jwt hash != ExpectedCheckoutHash", verify.ErrCheckoutDigestMismatch)
		}
		chkCtx, err := verify.ExtractCheckoutContext(parsedJWT.Payload)
		if err != nil {
			return "", nil, err
		}
		return chkHash, chkCtx, nil
	}
	if req.ExpectedCheckoutHash != "" {
		var chkCtx *verify.CheckoutContext
		if len(req.CheckoutPayload) > 0 {
			var err error
			chkCtx, err = verify.ExtractCheckoutContext(req.CheckoutPayload)
			if err != nil {
				return "", nil, err
			}
		}
		return req.ExpectedCheckoutHash, chkCtx, nil
	}
	return "", nil, verify.ErrMissingCheckoutBinding
}

func (p *Processor) failWithSignedRejection(ctx context.Context, chainToken, payID, code, desc string, now time.Time, cause error) (*SettleResult, error) {
	rejJWT, recErr := receipt.IssuePaymentRejectionReceipt(
		p.signer,
		p.issuer,
		payID,
		code,
		desc,
		chainToken,
		receipt.WithKeyID(p.keyID),
		receipt.WithIssuedAt(now.Unix()),
	)
	if recErr != nil {
		return nil, cause
	}
	ref, _ := receipt.MandateReference(chainToken)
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
