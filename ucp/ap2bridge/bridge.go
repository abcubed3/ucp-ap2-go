package ap2bridge

import (
	"bytes"
	"cmp"
	"container/heap"
	"context"
	"crypto"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"ap2.abcubed3.dev/mandate"
	"ap2.abcubed3.dev/receipt"
	"ap2.abcubed3.dev/vdc"
	"ap2.abcubed3.dev/verify"
	"ucp.abcubed3.dev/discovery"
	"ucp.abcubed3.dev/negotiate"
	"ucp.abcubed3.dev/payment"
	"ucp.abcubed3.dev/schema"
	ucptelemetry "ucp.abcubed3.dev/telemetry"
	"ucp.abcubed3.dev/transport"
)

// VerifiedSummary captures verified AP2 v0.2 checkout and optional payment
// mandate chains together with bound financial amounts, replay identifiers, and
// embedded UCP checkout JSON for middleware and redemption tracking.
type VerifiedSummary struct {
	Mode                    string
	CheckoutID              string
	CheckoutHash            string
	ClosedCheckoutReference string
	ClosedPaymentReference  string
	OpenCheckoutSDHash      string
	// OpenPaymentSDHash is the digest of the root OpenPaymentMandate's immutable
	// issuer-signed JWT, making it invariant across disclosure reordering and subsetting.
	OpenPaymentSDHash       string
	Total                   mandate.Amount
	Amount                  mandate.Amount
	PaymentInstrument       mandate.PaymentInstrument
	OpenPaymentMaxAmount    mandate.Amount
	OpenPaymentExpiresAt    time.Time
	ClosedCheckoutExpiresAt time.Time
	ClosedPaymentExpiresAt  time.Time
	ClosedCheckoutJTI       string
	ClosedPaymentJTI        string
	OpenPaymentJTI          string
	EmbeddedCheckoutJSON    json.RawMessage
	ChainSummary            *verify.VerifiedChainSummary
	VerifiedAt              time.Time
}

// RedemptionHook is an optional callback invoked by [VerifyCompletion] after
// cryptographic verification succeeds, allowing stateful callers to reject
// replayed JTIs or cumulative spending past an Open Mandate's max_amount.
type RedemptionHook func(ctx context.Context, summary *VerifiedSummary) error

// RedemptionLease represents an exclusive two-phase redemption reservation
// acquired from [RedemptionStore.Reserve].
type RedemptionLease interface {
	Commit(ctx context.Context) error
	Release(ctx context.Context) error
}

// RedemptionStore coordinates atomic two-phase anti-replay and cumulative
// Open Mandate budget reservations across concurrent checkout completions.
type RedemptionStore interface {
	Reserve(ctx context.Context, tenantID string, summary *VerifiedSummary, leaseTTL time.Duration) (RedemptionLease, error)
}

// CompletionInput configures [VerifyCompletion] for a UCP CompleteCheckout turn.
type CompletionInput struct {
	PreviousSession          *negotiate.NegotiatedSession
	CurrentSession           *negotiate.NegotiatedSession
	AllowUnnegotiatedSession bool

	Checkout               *schema.Checkout
	CompleteRequest        *schema.CompleteCheckoutRequest
	CompleteRequestPayload []byte
	CheckoutPayload        []byte

	ExpectedCheckoutDigest  string
	ExpectedTotal           *mandate.Amount
	ExpectedCommitmentTotal *mandate.Amount
	PaymentTerms            *schema.PaymentTerms
	ExpectedSKUs            []string

	AP2 *AP2CheckoutBlock

	UserPublicKey               *vdc.JWK
	AgentPublicKey              *vdc.JWK
	MerchantPublicKey           crypto.PublicKey
	MerchantProfile             *discovery.Profile
	MerchantKeyResolver         KeyResolver
	CredentialProviderPublicKey crypto.PublicKey

	ExpectedMerchantID string
	ExpectedAudience   string
	ExpectedNonce      string

	// VerifyPaymentMandateInProcess controls whether the bridge cryptographically
	// verifies a PaymentMandate chain extracted from
	// payment.instruments[*].credential.token (for combined Merchant+MPP
	// deployments) rather than forwarding opaque PSP credential.token values.
	VerifyPaymentMandateInProcess bool
	AllowLegacyAP2PaymentMandate  bool
	RequireEmbeddedCheckout       bool

	VerifyOptions    verify.ChainVerifyOptions
	RecordRedemption RedemptionHook
	Telemetry        ucptelemetry.Hook
}

// VerifyCompletion enforces the UCP AP2 session security lock, verifies
// ap2.checkout_mandate (including nested embedded_checkout.ap2.merchant_authorization
// and session term equivalence), optionally verifies an extracted PaymentMandate
// when VerifyPaymentMandateInProcess is true, and invokes [RedemptionHook] on
// success.
func VerifyCompletion(ctx context.Context, in CompletionInput) (summary *VerifiedSummary, err error) {
	summary, _, _, err = verifyCompletionInternal(ctx, in)
	return summary, err
}

func verifyCompletionInternal(ctx context.Context, in CompletionInput) (summary *VerifiedSummary, resolvedBlock *AP2CheckoutBlock, blockAttempted bool, err error) {
	if ctx == nil {
		ctx = context.Background()
	}

	clk := in.VerifyOptions.Clock
	if clk == nil {
		clk = time.Now
	}
	now := clk()
	spanCtx, endSpan := ucptelemetry.StartAP2Bridge(ctx, in.Telemetry, "verify_completion", "")
	mode := ""
	defer func() {
		ev := ucptelemetry.AP2BridgeEvent{
			Operation: "verify_completion",
			Mode:      mode,
			Outcome:   "success",
			Duration:  clk().Sub(startTimeZeroFallback(now, clk)),
			Err:       err,
		}
		if err != nil {
			ev.Outcome = "failure"
			ev.ReasonCode = ap2BridgeReasonCode(err)
		}
		endSpan(ev)
	}()

	if err = negotiate.EnforceSessionLock(in.PreviousSession, in.CurrentSession); err != nil {
		return nil, nil, false, err
	}
	if in.CurrentSession == nil {
		if !in.AllowUnnegotiatedSession {
			return nil, nil, false, fmt.Errorf("%w: missing negotiated session", ErrAP2NotNegotiated)
		}
	} else if !in.CurrentSession.AP2Locked && !in.CurrentSession.HasCapability(ExtensionID) {
		return nil, nil, false, fmt.Errorf("%w: %s", ErrAP2NotNegotiated, ExtensionID)
	}

	var parsedReq *parsedCompletionRequest
	var parseReqErr error
	if len(bytes.TrimSpace(in.CompleteRequestPayload)) > 0 {
		parsedReq, parseReqErr = parseCompletionRequest(in.CompleteRequestPayload)
	}

	blockAttempted = true
	block, err := resolveCompletionAP2BlockFromParsed(in, parsedReq, parseReqErr)
	if err != nil {
		return nil, nil, true, err
	}
	resolvedBlock = block
	if strings.TrimSpace(block.CheckoutMandate) == "" {
		return nil, resolvedBlock, true, ErrMandateRequired
	}
	if strings.Contains(block.CheckoutMandate, "~~") || block.OpenCheckoutMandate != "" || block.OpenPaymentMandate != "" {
		mode = "autonomous"
	} else {
		mode = "direct"
	}

	canonPayload, _, err := resolveOptionalCompletionPayload(in)
	if err != nil {
		return nil, resolvedBlock, true, err
	}

	effectiveExpectedTotal, effectiveCommitment, effectiveTerms, err := resolveCompletionFinancials(in)
	if err != nil {
		return nil, resolvedBlock, true, err
	}

	chkOpts, err := buildCompletionChainOpts(ctx, in, canonPayload, effectiveCommitment)
	if err != nil {
		return nil, resolvedBlock, true, err
	}

	chkChain, err := verify.VerifyCheckoutMandateChain(spanCtx, block.CheckoutMandate, chkOpts)
	if err != nil {
		return nil, resolvedBlock, true, err
	}
	if in.ExpectedCheckoutDigest != "" {
		if err := verifyCheckoutDigestMatch(in.ExpectedCheckoutDigest, chkChain); err != nil {
			return nil, resolvedBlock, true, err
		}
	}
	mode = chkChain.Mode

	embeddedRaw, err := verifyEmbeddedCheckoutBinding(spanCtx, in, chkOpts, chkChain, canonPayload, effectiveCommitment)
	if err != nil {
		return nil, resolvedBlock, true, err
	}

	payExt, err := extractPaymentMandateFromRequest(in, block, now, parsedReq)
	if err != nil {
		return nil, resolvedBlock, true, err
	}

	var payChain *verify.VerifiedPaymentChain
	if in.VerifyPaymentMandateInProcess {
		if payExt == nil || payExt.Token == "" {
			return nil, resolvedBlock, true, fmt.Errorf("%w: payment mandate required when VerifyPaymentMandateInProcess is enabled", ErrMandateRequired)
		}
		payOpts := chkOpts
		payOpts.ExpectedTransactionID = chkChain.ClosedMandate.CheckoutHash
		payOpts.ExpectedTotal = effectiveExpectedTotal
		if chkChain.OpenCheckoutSDHash != "" {
			payOpts.ExpectedOpenCheckoutHash = chkChain.OpenCheckoutSDHash
		}
		payChain, err = verify.VerifyPaymentMandateChain(spanCtx, payExt.Token, payOpts)
		if err != nil {
			return nil, resolvedBlock, true, err
		}
		if payExt.Composite != nil {
			if payExt.Composite.TransactionID != "" &&
				subtle.ConstantTimeCompare([]byte(payExt.Composite.TransactionID), []byte(payChain.ClosedMandate.TransactionID)) != 1 {
				return nil, resolvedBlock, true, fmt.Errorf("%w: composite token transaction_id != payment mandate transaction_id", ErrMandateScopeMismatch)
			}
			if payExt.Composite.ClosedPaymentReference != "" &&
				subtle.ConstantTimeCompare([]byte(payExt.Composite.ClosedPaymentReference), []byte(payChain.ClosedPaymentReference)) != 1 {
				return nil, resolvedBlock, true, fmt.Errorf("%w: composite token closed_payment_reference != payment mandate reference", ErrMandateScopeMismatch)
			}
		}
		boundAmount := effectiveExpectedTotal
		if boundAmount == nil {
			boundAmount = effectiveCommitment
		}
		if boundAmount == nil && chkChain.Checkout != nil {
			if !chkChain.Checkout.HasTotal {
				return nil, resolvedBlock, true, fmt.Errorf("%w: checkout payload missing total entry", ErrMandateScopeMismatch)
			}
			if chkChain.Checkout.Currency == "" {
				return nil, resolvedBlock, true, fmt.Errorf("%w: checkout payload missing currency", ErrMandateScopeMismatch)
			}
			boundAmount = &mandate.Amount{
				Amount:   chkChain.Checkout.TotalAmount,
				Currency: chkChain.Checkout.Currency,
			}
		}
		if boundAmount != nil && (payChain.ClosedMandate.PaymentAmount.Amount != boundAmount.Amount ||
			payChain.ClosedMandate.PaymentAmount.Currency != boundAmount.Currency) {
			return nil, resolvedBlock, true, fmt.Errorf("%w: payment mandate amount %d %s != expected %d %s",
				ErrMandateScopeMismatch,
				payChain.ClosedMandate.PaymentAmount.Amount, payChain.ClosedMandate.PaymentAmount.Currency,
				boundAmount.Amount, boundAmount.Currency)
		}
		if chkChain.Checkout != nil {
			if chkChain.Checkout.Merchant != nil {
				if !verify.MerchantMatches(payChain.ClosedMandate.Payee, *chkChain.Checkout.Merchant) {
					return nil, resolvedBlock, true, fmt.Errorf("%w: payment payee %q != checkout merchant %q",
						ErrMandateScopeMismatch, payChain.ClosedMandate.Payee.Name, chkChain.Checkout.Merchant.Name)
				}
			} else if chkOpts.RequireCheckoutMerchant {
				return nil, resolvedBlock, true, fmt.Errorf("%w: checkout payload missing merchant", ErrMandateScopeMismatch)
			}
		}
	}

	summary = buildVerifiedSummary(chkChain, payChain, embeddedRaw, effectiveCommitment, effectiveExpectedTotal, now)
	if summary.Mode == "autonomous" && !summary.OpenPaymentMaxAmount.IsZero() && effectiveCommitment != nil {
		if effectiveCommitment.Currency != summary.OpenPaymentMaxAmount.Currency ||
			effectiveCommitment.Amount > summary.OpenPaymentMaxAmount.Amount {
			return nil, resolvedBlock, true, fmt.Errorf(
				"%w: full checkout commitment %d %s exceeds open payment max_amount %d %s",
				verify.ErrBudgetExceeded,
				effectiveCommitment.Amount, effectiveCommitment.Currency,
				summary.OpenPaymentMaxAmount.Amount, summary.OpenPaymentMaxAmount.Currency,
			)
		}
	}

	if err = verifyCompletionInstruments(in, parsedReq, parseReqErr, summary, effectiveTerms); err != nil {
		return nil, resolvedBlock, true, err
	}

	if in.RecordRedemption != nil {
		if err = in.RecordRedemption(spanCtx, summary); err != nil {
			return nil, resolvedBlock, true, err
		}
	}
	return summary, resolvedBlock, true, nil
}

// parsedCompletionRequest holds a single-pass, zero-copy top-level parse of
// CompleteRequestPayload along with lazily cached nested envelopes for
// payment_data, instruments, and payment.instruments. All RawValue slices alias
// the source payload and MUST NOT be mutated.
type parsedCompletionRequest struct {
	top *schema.TopLevelEnvelope

	paymentParsed      bool
	paymentEnv         *schema.TopLevelEnvelope
	paymentInstsParsed bool
	paymentInstsEnvs   []*schema.TopLevelEnvelope
	paymentInstsErr    error

	instsParsed bool
	instsEnvs   []*schema.TopLevelEnvelope
	instsErr    error

	paymentDataParsed bool
	paymentDataEnv    *schema.TopLevelEnvelope
	paymentDataErr    error
}

func parseCompletionRequest(raw []byte) (*parsedCompletionRequest, error) {
	top, err := schema.ParseOrderedTopLevelEnvelope(raw)
	if err != nil {
		return nil, err
	}
	return &parsedCompletionRequest{top: top}, nil
}

func (p *parsedCompletionRequest) paymentDataEnvelope() (*schema.TopLevelEnvelope, error) {
	if p == nil || p.top == nil {
		return nil, nil
	}
	if p.paymentDataParsed {
		return p.paymentDataEnv, p.paymentDataErr
	}
	p.paymentDataParsed = true
	rawPD, ok := p.top.Get("payment_data")
	if !ok || !isObjectJSON(rawPD) {
		return nil, nil
	}
	env, err := schema.ParseOrderedTopLevelEnvelope(rawPD)
	if err != nil {
		p.paymentDataErr = fmt.Errorf("%w: %w", ErrInvalidCheckoutJSON, err)
		return nil, p.paymentDataErr
	}
	p.paymentDataEnv = env
	return env, nil
}

func (p *parsedCompletionRequest) topInstrumentsEnvelopes() ([]*schema.TopLevelEnvelope, error) {
	if p == nil || p.top == nil {
		return nil, nil
	}
	if p.instsParsed {
		return p.instsEnvs, p.instsErr
	}
	p.instsParsed = true
	rawInsts, ok := p.top.Get("instruments")
	if !ok || !isNonNullJSON(rawInsts) {
		return nil, nil
	}
	p.instsEnvs, p.instsErr = parseInstrumentArrayEnvelopes(rawInsts)
	return p.instsEnvs, p.instsErr
}

func (p *parsedCompletionRequest) paymentInstrumentsEnvelopes() ([]*schema.TopLevelEnvelope, error) {
	if p == nil || p.top == nil {
		return nil, nil
	}
	if p.paymentInstsParsed {
		return p.paymentInstsEnvs, p.paymentInstsErr
	}
	p.paymentInstsParsed = true
	if !p.paymentParsed {
		p.paymentParsed = true
		if rawPay, ok := p.top.Get("payment"); ok && isObjectJSON(rawPay) {
			if payEnv, err := schema.ParseOrderedTopLevelEnvelope(rawPay); err == nil {
				p.paymentEnv = payEnv
			}
		}
	}
	if p.paymentEnv == nil {
		return nil, nil
	}
	rawInsts, ok := p.paymentEnv.Get("instruments")
	if !ok || !isNonNullJSON(rawInsts) {
		return nil, nil
	}
	p.paymentInstsEnvs, p.paymentInstsErr = parseInstrumentArrayEnvelopes(rawInsts)
	return p.paymentInstsEnvs, p.paymentInstsErr
}

func parseInstrumentArrayEnvelopes(raw json.RawMessage) ([]*schema.TopLevelEnvelope, error) {
	elems, err := schema.SplitJSONArray(raw)
	if err != nil || len(elems) == 0 {
		return nil, nil
	}
	envs := make([]*schema.TopLevelEnvelope, 0, len(elems))
	for _, elem := range elems {
		if !isObjectJSON(elem) {
			continue
		}
		env, err := schema.ParseOrderedTopLevelEnvelope(elem)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrInvalidCheckoutJSON, err)
		}
		envs = append(envs, env)
	}
	return envs, nil
}

func decodeAP2BlockFromEnvelope(env *schema.TopLevelEnvelope) (*AP2CheckoutBlock, bool, error) {
	if env == nil {
		return nil, false, nil
	}
	rawAP2, ok := env.Get(AP2BlockKey)
	if !ok || !isNonNullJSON(rawAP2) {
		return nil, false, nil
	}
	var block AP2CheckoutBlock
	if err := json.Unmarshal(rawAP2, &block); err != nil {
		return nil, true, fmt.Errorf("decoding ap2 block: %w", err)
	}
	return &block, true, nil
}

func resolveCompletionAP2Block(in CompletionInput) (*AP2CheckoutBlock, error) {
	var parsedReq *parsedCompletionRequest
	var parseReqErr error
	if in.AP2 == nil && len(bytes.TrimSpace(in.CompleteRequestPayload)) > 0 {
		parsedReq, parseReqErr = parseCompletionRequest(in.CompleteRequestPayload)
	}
	return resolveCompletionAP2BlockFromParsed(in, parsedReq, parseReqErr)
}

func resolveCompletionAP2BlockFromParsed(in CompletionInput, parsedReq *parsedCompletionRequest, parseReqErr error) (*AP2CheckoutBlock, error) {
	if in.AP2 != nil {
		return in.AP2, nil
	}

	var candidates []*AP2CheckoutBlock
	if len(bytes.TrimSpace(in.CompleteRequestPayload)) > 0 {
		if parseReqErr != nil {
			return nil, fmt.Errorf("%w: %w", ErrInvalidCheckoutJSON, parseReqErr)
		}
		rawCandidates, err := extractRequestAP2BlocksFromParsed(parsedReq)
		if err != nil {
			return nil, err
		}
		candidates = append(candidates, rawCandidates...)
	}
	if in.CompleteRequest != nil {
		if b, ok, err := decodeAP2FromExt(in.CompleteRequest.Extensions); err != nil {
			return nil, err
		} else if ok {
			candidates = append(candidates, b)
		}
		if in.CompleteRequest.PaymentData != nil {
			if b, ok, err := decodeAP2FromExt(in.CompleteRequest.PaymentData.Extensions); err != nil {
				return nil, err
			} else if ok {
				candidates = append(candidates, b)
			}
		}
		for i := range in.CompleteRequest.Instruments {
			if b, ok, err := decodeAP2FromExt(in.CompleteRequest.Instruments[i].Extensions); err != nil {
				return nil, err
			} else if ok {
				candidates = append(candidates, b)
			}
		}
		if in.CompleteRequest.Payment != nil {
			for i := range in.CompleteRequest.Payment.Instruments {
				if b, ok, err := decodeAP2FromExt(in.CompleteRequest.Payment.Instruments[i].Extensions); err != nil {
					return nil, err
				} else if ok {
					candidates = append(candidates, b)
				}
			}
		}
	}
	if in.Checkout != nil {
		if b, ok, err := ExtractAP2Block(in.Checkout); err != nil {
			return nil, err
		} else if ok {
			candidates = append(candidates, b)
		}
	}
	if len(bytes.TrimSpace(in.CheckoutPayload)) > 0 {
		if b, ok, err := ExtractAP2BlockFromJSON(in.CheckoutPayload); err != nil {
			return nil, err
		} else if ok {
			candidates = append(candidates, b)
		}
	}

	if len(candidates) == 0 {
		return nil, ErrMissingAP2Block
	}
	return mergeAP2Blocks(candidates), nil
}

func extractRequestAP2BlocksFromParsed(parsed *parsedCompletionRequest) ([]*AP2CheckoutBlock, error) {
	if parsed == nil || parsed.top == nil {
		return nil, nil
	}
	var out []*AP2CheckoutBlock
	if b, ok, err := decodeAP2BlockFromEnvelope(parsed.top); err != nil {
		return nil, err
	} else if ok {
		out = append(out, b)
	}
	if pdEnv, err := parsed.paymentDataEnvelope(); err != nil {
		return nil, err
	} else if pdEnv != nil {
		if b, ok, err := decodeAP2BlockFromEnvelope(pdEnv); err != nil {
			return nil, err
		} else if ok {
			out = append(out, b)
		}
	}
	instEnvs, err := parsed.topInstrumentsEnvelopes()
	if err != nil {
		return nil, err
	}
	for _, env := range instEnvs {
		if b, ok, err := decodeAP2BlockFromEnvelope(env); err != nil {
			return nil, err
		} else if ok {
			out = append(out, b)
		}
	}
	payInstEnvs, err := parsed.paymentInstrumentsEnvelopes()
	if err != nil {
		return nil, err
	}
	for _, env := range payInstEnvs {
		if b, ok, err := decodeAP2BlockFromEnvelope(env); err != nil {
			return nil, err
		} else if ok {
			out = append(out, b)
		}
	}
	return out, nil
}

func mergeAP2Blocks(candidates []*AP2CheckoutBlock) *AP2CheckoutBlock {
	merged := *candidates[0]
	for _, c := range candidates[1:] {
		merged.MerchantAuthorization = cmp.Or(merged.MerchantAuthorization, c.MerchantAuthorization)
		merged.CheckoutMandate = cmp.Or(merged.CheckoutMandate, c.CheckoutMandate)
		merged.PaymentMandate = cmp.Or(merged.PaymentMandate, c.PaymentMandate)
		merged.OpenCheckoutMandate = cmp.Or(merged.OpenCheckoutMandate, c.OpenCheckoutMandate)
		merged.OpenPaymentMandate = cmp.Or(merged.OpenPaymentMandate, c.OpenPaymentMandate)
		merged.CheckoutReceipt = cmp.Or(merged.CheckoutReceipt, c.CheckoutReceipt)
		merged.PaymentReceipt = cmp.Or(merged.PaymentReceipt, c.PaymentReceipt)
	}
	return &merged
}

func resolveOptionalCompletionPayload(in CompletionInput) ([]byte, bool, error) {
	if len(in.CheckoutPayload) > 0 {
		c, err := CanonicalCheckoutWithoutAP2(in.CheckoutPayload)
		return c, true, err
	}
	if in.Checkout != nil {
		raw := in.Checkout.WireJSON()
		if len(raw) == 0 {
			var err error
			raw, err = json.Marshal(in.Checkout)
			if err != nil {
				return nil, false, fmt.Errorf("marshaling checkout: %w", err)
			}
		}
		c, err := CanonicalCheckoutWithoutAP2(raw)
		return c, true, err
	}
	return nil, false, nil
}

func startTimeZeroFallback(t time.Time, clk func() time.Time) time.Time {
	if t.IsZero() && clk != nil {
		return clk()
	}
	return t
}

func buildCompletionChainOpts(
	ctx context.Context,
	in CompletionInput,
	canonPayload []byte,
	effectiveCommitment *mandate.Amount,
) (verify.ChainVerifyOptions, error) {
	opts := in.VerifyOptions
	if opts.Clock == nil {
		opts.Clock = time.Now
	}
	if opts.RootKey == nil && in.UserPublicKey != nil {
		pub, err := in.UserPublicKey.PublicKey()
		if err != nil {
			return opts, fmt.Errorf("%w: invalid UserPublicKey: %w", ErrMandateInvalidSignature, err)
		}
		opts.RootKey = pub
	}
	if opts.MerchantPublicKey == nil && in.MerchantPublicKey != nil {
		opts.MerchantPublicKey = in.MerchantPublicKey
	}
	if len(opts.CheckoutPayload) == 0 && len(canonPayload) > 0 {
		opts.CheckoutPayload = canonPayload
	}
	if opts.ExpectedTotal == nil {
		if effectiveCommitment != nil {
			cp := *effectiveCommitment
			opts.ExpectedTotal = &cp
		} else if in.ExpectedTotal != nil {
			cp := *in.ExpectedTotal
			opts.ExpectedTotal = &cp
		}
	}
	opts.ExpectedAudience = cmp.Or(opts.ExpectedAudience, in.ExpectedAudience, in.ExpectedMerchantID)
	if opts.ExpectedNonce == "" {
		switch {
		case in.ExpectedNonce != "":
			opts.ExpectedNonce = in.ExpectedNonce
		case in.Checkout != nil && in.Checkout.ID != "":
			opts.ExpectedNonce = in.Checkout.ID
		case len(canonPayload) > 0:
			if top, pErr := schema.ParseTopLevelEnvelope(canonPayload); pErr == nil {
				opts.ExpectedNonce = decodeJSONString(top["id"])
			}
		}
	}
	if len(opts.CheckoutPayload) == 0 && (in.ExpectedCheckoutDigest != "" || opts.ExpectedCheckoutDigest != "") && opts.ExpectedTotal != nil {
		opts.AllowMissingCheckoutPayload = true
	}
	if len(opts.AllowedAlgs) == 0 {
		opts.AllowedAlgs = []string{vdc.AlgES256, vdc.AlgES384, vdc.AlgES512, vdc.AlgEdDSA}
	}
	if len(opts.CheckoutJWTConfig.AllowedAlgs) == 0 {
		opts.CheckoutJWTConfig.AllowedAlgs = opts.AllowedAlgs
	}
	if slices.Contains(opts.CheckoutJWTConfig.AllowedAlgs, vdc.AlgEdDSA) {
		opts.CheckoutJWTConfig.AllowEdDSACheckoutJWT = true
	}
	if opts.MerchantKeyProvider == nil && (in.MerchantProfile != nil || in.MerchantKeyResolver != nil || in.MerchantPublicKey != nil) {
		opts.MerchantKeyProvider = vdc.KeyProviderFunc(func(kCtx context.Context, hdr vdc.JWSHeader, _ time.Time) (crypto.PublicKey, error) {
			if in.MerchantKeyResolver != nil {
				pub, err := in.MerchantKeyResolver(kCtx, hdr.Kid)
				if err != nil {
					return nil, fmt.Errorf("%w: %w", ErrMerchantAuthorizationInvalid, err)
				}
				return pub, nil
			}
			if in.MerchantProfile != nil {
				return resolveProfileKeyByKid(in.MerchantProfile, hdr.Kid)
			}
			return in.MerchantPublicKey, nil
		})
	}
	_ = ctx
	return opts, nil
}

func resolveProfileKeyByKid(prof *discovery.Profile, kid string) (crypto.PublicKey, error) {
	if prof == nil {
		return nil, ErrKeyNotFound
	}
	var matched crypto.PublicKey
	matches := 0
	for _, k := range prof.Keys {
		if k.Use != "" && k.Use != "sig" {
			continue
		}
		if kid != "" && k.Kid != kid {
			continue
		}
		jwk, err := SigningKeyToJWK(k)
		if err != nil {
			continue
		}
		pub, err := jwk.PublicKey()
		if err != nil {
			continue
		}
		if kid != "" {
			return pub, nil
		}
		matched = pub
		matches++
	}
	if kid == "" && matches == 1 {
		return matched, nil
	}
	return nil, fmt.Errorf("%w: no key in merchant profile for kid %q", ErrKeyNotFound, kid)
}

func buildVerifiedSummary(
	chkChain *verify.VerifiedCheckoutChain,
	payChain *verify.VerifiedPaymentChain,
	embeddedRaw json.RawMessage,
	effectiveCommitment, effectiveExpectedTotal *mandate.Amount,
	now time.Time,
) *VerifiedSummary {
	s := &VerifiedSummary{
		Mode:                    chkChain.Mode,
		CheckoutHash:            chkChain.ClosedMandate.CheckoutHash,
		ClosedCheckoutReference: chkChain.ClosedCheckoutReference,
		OpenCheckoutSDHash:      chkChain.OpenCheckoutSDHash,
		ClosedCheckoutExpiresAt: unixTimeOrZero(chkChain.ClosedMandate.EXP),
		ClosedCheckoutJTI:       jtiFromParsedChain(chkChain.ParsedChain, true),
		EmbeddedCheckoutJSON:    embeddedRaw,
		ChainSummary: &verify.VerifiedChainSummary{
			Mode:                    chkChain.Mode,
			Checkout:                chkChain,
			Payment:                 payChain,
			CheckoutHash:            chkChain.ClosedMandate.CheckoutHash,
			OpenCheckoutSDHash:      chkChain.OpenCheckoutSDHash,
			ClosedCheckoutReference: chkChain.ClosedCheckoutReference,
			VerifiedAt:              now,
		},
		VerifiedAt: now,
	}
	if chkChain.Checkout != nil {
		s.CheckoutID = chkChain.Checkout.ID
		if chkChain.Checkout.TotalAmount > 0 && chkChain.Checkout.Currency != "" {
			s.Total = mandate.Amount{Amount: chkChain.Checkout.TotalAmount, Currency: chkChain.Checkout.Currency}
		}
	}
	if s.Total.IsZero() && effectiveCommitment != nil {
		s.Total = *effectiveCommitment
	}
	if s.Total.IsZero() && effectiveExpectedTotal != nil {
		s.Total = *effectiveExpectedTotal
	}
	if effectiveExpectedTotal != nil {
		s.Amount = *effectiveExpectedTotal
	} else {
		s.Amount = s.Total
	}

	if payChain != nil {
		s.ClosedPaymentReference = payChain.ClosedPaymentReference
		s.OpenPaymentSDHash = payChain.OpenPaymentSDHash
		s.ClosedPaymentExpiresAt = unixTimeOrZero(payChain.ClosedMandate.EXP)
		s.ClosedPaymentJTI = jtiFromParsedChain(payChain.ParsedChain, true)
		s.OpenPaymentJTI = jtiFromParsedChain(payChain.ParsedChain, false)
		s.Amount = payChain.ClosedMandate.PaymentAmount
		s.PaymentInstrument = payChain.ClosedMandate.PaymentInstrument
		s.OpenPaymentMaxAmount, s.OpenPaymentExpiresAt = extractOpenPaymentBudget(payChain)
		s.ChainSummary.ClosedPaymentReference = payChain.ClosedPaymentReference
	}
	return s
}

func unixTimeOrZero(ts int64) time.Time {
	if ts <= 0 {
		return time.Time{}
	}
	return time.Unix(ts, 0)
}

func jtiFromParsedChain(chain *vdc.ParsedChain, terminal bool) string {
	if chain == nil || len(chain.Hops) == 0 {
		return ""
	}
	idx := 0
	if terminal {
		idx = len(chain.Hops) - 1
	}
	if jti, ok := chain.Hops[idx].Claims["jti"].(string); ok {
		return jti
	}
	return ""
}

func extractOpenPaymentBudget(payChain *verify.VerifiedPaymentChain) (mandate.Amount, time.Time) {
	var minBudget mandate.Amount
	var minExp time.Time
	if payChain == nil {
		return minBudget, minExp
	}
	for _, om := range payChain.OpenMandates {
		if om.EXP > 0 {
			expT := time.Unix(om.EXP, 0)
			if minExp.IsZero() || expT.Before(minExp) {
				minExp = expT
			}
		}
		for _, c := range om.TypedConstraints {
			if bc, ok := c.(mandate.PaymentBudgetConstraint); ok && bc.Max > 0 && bc.Currency != "" {
				if minBudget.IsZero() || bc.Max < minBudget.Amount {
					minBudget = mandate.Amount{Amount: bc.Max, Currency: bc.Currency}
				}
			}
		}
	}
	return minBudget, minExp
}

func decodeAP2FromExt(ext map[string]json.RawMessage) (*AP2CheckoutBlock, bool, error) {
	var block AP2CheckoutBlock
	ok, err := schema.DecodeExtension(ext, AP2BlockKey, &block)
	if err != nil || !ok {
		return nil, ok, err
	}
	return &block, true, nil
}

// DefaultMaxRedemptions is the default bounded entry capacity per tracking
// table in [RedemptionGuard].
const DefaultMaxRedemptions = 16384

// DefaultRedemptionTTL is the fallback retention window applied to redemption
// records when a VerifiedSummary carries no mandate expiration timestamp.
const DefaultRedemptionTTL = 24 * time.Hour

const (
	defaultRedemptionLeaseTTL = 30 * time.Second
	redemptionClockSkewMargin = 5 * time.Minute
)

type redemptionKey struct {
	tenantID string
	id       string
}

type pendingSpend struct {
	amount    int64
	expiresAt time.Time
}

type openBudgetLedger struct {
	currency     string
	committed    int64
	committedExp time.Time
	pending      map[uint64]pendingSpend
}

func (l openBudgetLedger) maxExpiry() time.Time {
	var latest time.Time
	if l.committed > 0 {
		latest = l.committedExp
	}
	for _, p := range l.pending {
		if latest.IsZero() || p.expiresAt.After(latest) {
			latest = p.expiresAt
		}
	}
	return latest
}

type ttlEntry[V any] struct {
	key       redemptionKey
	val       V
	expiresAt time.Time
	leaseID   uint64
	heapIndex int
}

type ttlHeap[V any] []*ttlEntry[V]

func (h ttlHeap[V]) Len() int { return len(h) }

func (h ttlHeap[V]) Less(i, j int) bool {
	if h[i].expiresAt.IsZero() {
		return false
	}
	if h[j].expiresAt.IsZero() {
		return true
	}
	return h[i].expiresAt.Before(h[j].expiresAt)
}

func (h ttlHeap[V]) Swap(i, j int) {
	h[i], h[j] = h[j], h[i]
	h[i].heapIndex = i
	h[j].heapIndex = j
}

func (h *ttlHeap[V]) Push(x any) {
	ent := x.(*ttlEntry[V])
	ent.heapIndex = len(*h)
	*h = append(*h, ent)
}

func (h *ttlHeap[V]) Pop() any {
	old := *h
	n := len(old)
	ent := old[n-1]
	old[n-1] = nil
	ent.heapIndex = -1
	*h = old[:n-1]
	return ent
}

type ttlTable[V any] struct {
	items map[redemptionKey]*ttlEntry[V]
	heap  ttlHeap[V]
}

func (t *ttlTable[V]) get(key redemptionKey, now time.Time) (V, time.Time, bool) {
	if t.items == nil {
		var zero V
		return zero, time.Time{}, false
	}
	ent, ok := t.items[key]
	if !ok {
		var zero V
		return zero, time.Time{}, false
	}
	if !ent.expiresAt.IsZero() && !now.Before(ent.expiresAt) {
		t.removeEntry(ent)
		var zero V
		return zero, time.Time{}, false
	}
	return ent.val, ent.expiresAt, true
}

func (t *ttlTable[V]) has(key redemptionKey, now time.Time) bool {
	_, _, ok := t.get(key, now)
	return ok
}

func (t *ttlTable[V]) purgeExpired(now time.Time) {
	for len(t.heap) > 0 {
		top := t.heap[0]
		if top.expiresAt.IsZero() || now.Before(top.expiresAt) {
			break
		}
		t.removeEntry(top)
	}
}

func (t *ttlTable[V]) canPut(key redemptionKey, limit int, now time.Time) bool {
	if t.items == nil {
		return limit > 0
	}
	if _, _, exists := t.get(key, now); exists {
		return true
	}
	if len(t.items) < limit {
		return true
	}
	t.purgeExpired(now)
	return len(t.items) < limit
}

func (t *ttlTable[V]) put(key redemptionKey, val V, expiresAt time.Time, leaseID uint64) {
	if t.items == nil {
		t.items = make(map[redemptionKey]*ttlEntry[V])
	}
	if ent, ok := t.items[key]; ok {
		ent.val = val
		ent.expiresAt = expiresAt
		ent.leaseID = leaseID
		if ent.heapIndex >= 0 {
			heap.Fix(&t.heap, ent.heapIndex)
		}
		return
	}
	ent := &ttlEntry[V]{
		key:       key,
		val:       val,
		expiresAt: expiresAt,
		leaseID:   leaseID,
		heapIndex: -1,
	}
	t.items[key] = ent
	heap.Push(&t.heap, ent)
}

func (t *ttlTable[V]) del(key redemptionKey) {
	if t.items == nil {
		return
	}
	if ent, ok := t.items[key]; ok {
		t.removeEntry(ent)
	}
}

func (t *ttlTable[V]) delIfLease(key redemptionKey, leaseID uint64) {
	if t.items == nil {
		return
	}
	if ent, ok := t.items[key]; ok && ent.leaseID == leaseID {
		t.removeEntry(ent)
	}
}

func (t *ttlTable[V]) removeEntry(ent *ttlEntry[V]) {
	delete(t.items, ent.key)
	if ent.heapIndex >= 0 {
		heap.Remove(&t.heap, ent.heapIndex)
	}
}

type leaseExpiryHeap []*RedemptionReservation

func (h leaseExpiryHeap) Len() int { return len(h) }

func (h leaseExpiryHeap) Less(i, j int) bool {
	if h[i].leaseExp.IsZero() {
		return false
	}
	if h[j].leaseExp.IsZero() {
		return true
	}
	return h[i].leaseExp.Before(h[j].leaseExp)
}

func (h leaseExpiryHeap) Swap(i, j int) {
	h[i], h[j] = h[j], h[i]
	h[i].heapIndex = i
	h[j].heapIndex = j
}

func (h *leaseExpiryHeap) Push(x any) {
	r := x.(*RedemptionReservation)
	r.heapIndex = len(*h)
	*h = append(*h, r)
}

func (h *leaseExpiryHeap) Pop() any {
	old := *h
	n := len(old)
	r := old[n-1]
	old[n-1] = nil
	r.heapIndex = -1
	*h = old[:n-1]
	return r
}

type mandatePairTable struct {
	checkout ttlTable[struct{}]
	payment  ttlTable[struct{}]
}

// RedemptionOption configures a [RedemptionGuard].
type RedemptionOption func(*RedemptionGuard)

// WithMaxRedemptions bounds the maximum number of active (unexpired) entries
// retained per table in a [RedemptionGuard]. When a table reaches this limit
// with unexpired records, new redemptions fail closed with [ErrCapacityExceeded]
// rather than evicting active replay-protection or budget entries.
// Non-positive values fall back to [DefaultMaxRedemptions].
func WithMaxRedemptions(n int) RedemptionOption {
	return func(g *RedemptionGuard) {
		if n > 0 {
			g.maxEntries = n
		}
	}
}

// WithClock overrides the clock used by [RedemptionGuard] to expire stale records.
func WithClock(clock func() time.Time) RedemptionOption {
	return func(g *RedemptionGuard) {
		if clock != nil {
			g.clock = clock
		}
	}
}

// WithDefaultTTL overrides the fallback retention TTL used when a verified
// mandate summary does not carry an expiration timestamp.
func WithDefaultTTL(d time.Duration) RedemptionOption {
	return func(g *RedemptionGuard) {
		if d > 0 {
			g.defaultTTL = d
		}
	}
}

// RedemptionGuard is a thread-safe, TTL-bounded, fail-closed in-memory
// [RedemptionStore] enforcing closed-mandate JTI/digest replay protection and
// cumulative Open Payment Mandate spend accounting across concurrent redemptions.
// Active records are tracked in O(1)-peek / O(log N)-evict expiry min-heaps;
// unexpired records are never evicted before their mandate or lease expiry, and
// full tables fail closed with [ErrCapacityExceeded]. Its zero value is ready
// for immediate use.
type RedemptionGuard struct {
	mu          sync.Mutex
	maxEntries  int
	clock       func() time.Time
	defaultTTL  time.Duration
	nextLeaseID uint64
	seenJTIs    mandatePairTable
	seenDigests mandatePairTable
	openSpent   ttlTable[openBudgetLedger]
	leaseHeap   leaseExpiryHeap
}

var (
	_ RedemptionStore = (*RedemptionGuard)(nil)
	_ RedemptionLease = (*RedemptionReservation)(nil)
)

// NewRedemptionGuard returns an initialized [RedemptionGuard] configured with opts.
func NewRedemptionGuard(opts ...RedemptionOption) *RedemptionGuard {
	g := &RedemptionGuard{
		maxEntries: DefaultMaxRedemptions,
		clock:      time.Now,
		defaultTTL: DefaultRedemptionTTL,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(g)
		}
	}
	return g
}

// NewRedemptionGuardWithLimit returns a [RedemptionGuard] bounded to maxEntries
// (or [DefaultMaxRedemptions] when maxEntries <= 0).
func NewRedemptionGuardWithLimit(maxEntries int) *RedemptionGuard {
	return NewRedemptionGuard(WithMaxRedemptions(maxEntries))
}

func (g *RedemptionGuard) limit() int {
	if g.maxEntries > 0 {
		return g.maxEntries
	}
	return DefaultMaxRedemptions
}

func (g *RedemptionGuard) now() time.Time {
	if g.clock != nil {
		return g.clock().UTC()
	}
	return time.Now().UTC()
}

func (g *RedemptionGuard) ttl() time.Duration {
	if g.defaultTTL > 0 {
		return g.defaultTTL
	}
	return DefaultRedemptionTTL
}

func entryExpiry(exp time.Time, now time.Time, defaultTTL time.Duration) time.Time {
	if !exp.IsZero() {
		withMargin := exp.UTC().Add(redemptionClockSkewMargin)
		if withMargin.After(now) {
			return withMargin
		}
	}
	return now.Add(defaultTTL)
}

func maxTime(a, b time.Time) time.Time {
	if a.IsZero() {
		return b
	}
	if b.IsZero() || a.After(b) {
		return a
	}
	return b
}

// RedemptionReservation represents an in-flight two-phase reservation acquired
// from [RedemptionGuard.Reserve] and implements [RedemptionLease]. Call
// [RedemptionReservation.Commit] once downstream settlement/completion succeeds,
// or [RedemptionReservation.Release] (typically via defer) to roll back the
// JTI, digest, and budget spend on failure.
type RedemptionReservation struct {
	guard     *RedemptionGuard
	leaseID   uint64
	tenantID  string
	committed bool
	released  bool
	expired   bool
	ccJTI     string
	cpJTI     string
	chkHash   string
	payHash   string
	openKey   string
	trackOpen bool
	delta     int64
	leaseExp  time.Time
	ccRawExp  time.Time
	cpRawExp  time.Time
	opRawExp  time.Time
	heapIndex int
}

// Commit finalizes the reservation, promoting replay and spend locks to their
// mandate retention expiry so subsequent calls to [Release] are no-ops.
func (r *RedemptionReservation) Commit(ctx context.Context) error {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	if r == nil || r.guard == nil {
		return nil
	}

	g := r.guard
	g.mu.Lock()
	defer g.mu.Unlock()

	if r.committed {
		return nil
	}
	if r.released {
		return fmt.Errorf("%w: reservation already released", ErrLeaseExpired)
	}
	now := g.now()
	if r.expired || (!r.leaseExp.IsZero() && !now.Before(r.leaseExp)) {
		g.cleanupUncommittedLocked(r, now, true)
		return fmt.Errorf("%w: redemption lease expired before commit", ErrLeaseExpired)
	}

	r.committed = true
	if r.heapIndex >= 0 {
		heap.Remove(&g.leaseHeap, r.heapIndex)
	}

	defaultTTL := g.ttl()
	ccExp := entryExpiry(r.ccRawExp, now, defaultTTL)
	cpExp := entryExpiry(r.cpRawExp, now, defaultTTL)
	opExp := entryExpiry(r.opRawExp, now, defaultTTL)

	if r.ccJTI != "" {
		g.seenJTIs.checkout.put(redemptionKey{tenantID: r.tenantID, id: r.ccJTI}, struct{}{}, ccExp, 0)
	}
	if r.cpJTI != "" {
		g.seenJTIs.payment.put(redemptionKey{tenantID: r.tenantID, id: r.cpJTI}, struct{}{}, cpExp, 0)
	}
	if r.chkHash != "" {
		g.seenDigests.checkout.put(redemptionKey{tenantID: r.tenantID, id: r.chkHash}, struct{}{}, ccExp, 0)
	}
	if r.payHash != "" {
		g.seenDigests.payment.put(redemptionKey{tenantID: r.tenantID, id: r.payHash}, struct{}{}, cpExp, 0)
	}
	if r.trackOpen && r.openKey != "" {
		oKey := redemptionKey{tenantID: r.tenantID, id: r.openKey}
		cur, _, _ := g.openSpent.get(oKey, now)
		if cur.pending != nil {
			delete(cur.pending, r.leaseID)
		}
		cur.committed += r.delta
		cur.committedExp = maxTime(cur.committedExp, opExp)
		g.openSpent.put(oKey, cur, cur.maxExpiry(), 0)
	}
	return nil
}

// Release rolls back an uncommitted reservation, freeing its JTI/digest entries
// and returning its reserved spend to the Open Mandate budget. It is safe to
// call multiple times or after [Commit] (in which case it is a no-op).
func (r *RedemptionReservation) Release(ctx context.Context) error {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	if r == nil || r.guard == nil {
		return nil
	}

	g := r.guard
	g.mu.Lock()
	defer g.mu.Unlock()

	if r.committed || r.released {
		return nil
	}
	r.released = true
	g.cleanupUncommittedLocked(r, g.now(), false)
	return nil
}

func (g *RedemptionGuard) cleanupUncommittedLocked(r *RedemptionReservation, now time.Time, expired bool) {
	if expired {
		r.expired = true
	}
	if r.heapIndex >= 0 {
		heap.Remove(&g.leaseHeap, r.heapIndex)
	}
	if r.ccJTI != "" {
		g.seenJTIs.checkout.delIfLease(redemptionKey{tenantID: r.tenantID, id: r.ccJTI}, r.leaseID)
	}
	if r.cpJTI != "" {
		g.seenJTIs.payment.delIfLease(redemptionKey{tenantID: r.tenantID, id: r.cpJTI}, r.leaseID)
	}
	if r.chkHash != "" {
		g.seenDigests.checkout.delIfLease(redemptionKey{tenantID: r.tenantID, id: r.chkHash}, r.leaseID)
	}
	if r.payHash != "" {
		g.seenDigests.payment.delIfLease(redemptionKey{tenantID: r.tenantID, id: r.payHash}, r.leaseID)
	}
	if r.trackOpen && r.openKey != "" {
		oKey := redemptionKey{tenantID: r.tenantID, id: r.openKey}
		if cur, _, ok := g.openSpent.get(oKey, now); ok {
			if cur.pending != nil {
				delete(cur.pending, r.leaseID)
			}
			if cur.committed <= 0 && len(cur.pending) == 0 {
				g.openSpent.del(oKey)
			} else {
				g.openSpent.put(oKey, cur, cur.maxExpiry(), 0)
			}
		}
	}
}

func (g *RedemptionGuard) purgeExpiredLocked(now time.Time) {
	for len(g.leaseHeap) > 0 {
		top := g.leaseHeap[0]
		if top.leaseExp.IsZero() || now.Before(top.leaseExp) {
			break
		}
		g.cleanupUncommittedLocked(top, now, true)
	}
	g.seenJTIs.checkout.purgeExpired(now)
	g.seenJTIs.payment.purgeExpired(now)
	g.seenDigests.checkout.purgeExpired(now)
	g.seenDigests.payment.purgeExpired(now)
	g.openSpent.purgeExpired(now)
}

// Reserve atomically checks for closed-mandate replay, cumulative Open Mandate
// budget exhaustion, and active table capacity within tenantID, reserving the
// redemption until either [RedemptionLease.Commit], [RedemptionLease.Release],
// or leaseTTL expiration.
func (g *RedemptionGuard) Reserve(ctx context.Context, tenantID string, summary *VerifiedSummary, leaseTTL time.Duration) (RedemptionLease, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	if summary == nil {
		return nil, fmt.Errorf("%w: nil verified summary", ErrReplayDetected)
	}

	g.mu.Lock()
	defer g.mu.Unlock()

	now := g.now()
	limit := g.limit()
	defaultTTL := g.ttl()
	g.purgeExpiredLocked(now)

	ccKey := redemptionKey{tenantID: tenantID, id: summary.ClosedCheckoutJTI}
	cpKey := redemptionKey{tenantID: tenantID, id: summary.ClosedPaymentJTI}
	chkHashKey := redemptionKey{tenantID: tenantID, id: summary.ClosedCheckoutReference}
	payHashKey := redemptionKey{tenantID: tenantID, id: summary.ClosedPaymentReference}

	if summary.ClosedCheckoutJTI != "" && g.seenJTIs.checkout.has(ccKey, now) {
		return nil, fmt.Errorf("%w: duplicate closed checkout jti %q", ErrReplayDetected, summary.ClosedCheckoutJTI)
	}
	if summary.ClosedPaymentJTI != "" && g.seenJTIs.payment.has(cpKey, now) {
		return nil, fmt.Errorf("%w: duplicate closed payment jti %q", ErrReplayDetected, summary.ClosedPaymentJTI)
	}
	if summary.ClosedCheckoutReference != "" && g.seenDigests.checkout.has(chkHashKey, now) {
		return nil, fmt.Errorf("%w: duplicate checkout mandate digest", ErrReplayDetected)
	}
	if summary.ClosedPaymentReference != "" && g.seenDigests.payment.has(payHashKey, now) {
		return nil, fmt.Errorf("%w: duplicate payment mandate digest", ErrReplayDetected)
	}

	openKey := cmp.Or(summary.OpenPaymentSDHash, summary.OpenPaymentJTI)
	oKey := redemptionKey{tenantID: tenantID, id: openKey}

	var curLedger openBudgetLedger
	var trackOpen bool
	if openKey != "" && summary.OpenPaymentMaxAmount.Amount > 0 {
		trackOpen = true
		curLedger, _, _ = g.openSpent.get(oKey, now)
		if curLedger.committedExp.IsZero() || !now.Before(curLedger.committedExp) {
			if curLedger.committed > 0 && !curLedger.committedExp.IsZero() {
				curLedger.committed = 0
				curLedger.committedExp = time.Time{}
			}
		}
		var pendingTotal int64
		for id, p := range curLedger.pending {
			if !p.expiresAt.IsZero() && !now.Before(p.expiresAt) {
				delete(curLedger.pending, id)
				continue
			}
			pendingTotal += p.amount
		}
		activeSpent := curLedger.committed + pendingTotal
		if activeSpent == 0 && len(curLedger.pending) == 0 {
			curLedger.currency = ""
		}

		if curLedger.currency != "" && curLedger.currency != summary.Amount.Currency {
			return nil, fmt.Errorf("%w: currency mismatch %q vs %q", ErrCumulativeBudgetExceeded, summary.Amount.Currency, curLedger.currency)
		}
		if summary.OpenPaymentMaxAmount.Currency != "" && summary.Amount.Currency != summary.OpenPaymentMaxAmount.Currency {
			return nil, fmt.Errorf("%w: payment currency %q != max_amount currency %q", ErrCumulativeBudgetExceeded, summary.Amount.Currency, summary.OpenPaymentMaxAmount.Currency)
		}
		if summary.Amount.Amount < 0 || activeSpent > math.MaxInt64-summary.Amount.Amount {
			return nil, fmt.Errorf("%w: invalid cumulative amount", ErrCumulativeBudgetExceeded)
		}
		total := activeSpent + summary.Amount.Amount
		if total > summary.OpenPaymentMaxAmount.Amount {
			return nil, fmt.Errorf(
				"%w: cumulative spend %d %s exceeds open mandate cap %d %s",
				ErrCumulativeBudgetExceeded,
				total, summary.Amount.Currency,
				summary.OpenPaymentMaxAmount.Amount, summary.OpenPaymentMaxAmount.Currency,
			)
		}
	}

	if summary.ClosedCheckoutJTI != "" && !g.seenJTIs.checkout.canPut(ccKey, limit, now) {
		return nil, fmt.Errorf("%w: closed checkout jti table full (%d active)", ErrCapacityExceeded, limit)
	}
	if summary.ClosedPaymentJTI != "" && !g.seenJTIs.payment.canPut(cpKey, limit, now) {
		return nil, fmt.Errorf("%w: closed payment jti table full (%d active)", ErrCapacityExceeded, limit)
	}
	if summary.ClosedCheckoutReference != "" && !g.seenDigests.checkout.canPut(chkHashKey, limit, now) {
		return nil, fmt.Errorf("%w: checkout digest table full (%d active)", ErrCapacityExceeded, limit)
	}
	if summary.ClosedPaymentReference != "" && !g.seenDigests.payment.canPut(payHashKey, limit, now) {
		return nil, fmt.Errorf("%w: payment digest table full (%d active)", ErrCapacityExceeded, limit)
	}
	if trackOpen && !g.openSpent.canPut(oKey, limit, now) {
		return nil, fmt.Errorf("%w: open mandate budget table full (%d active)", ErrCapacityExceeded, limit)
	}

	g.nextLeaseID++
	leaseID := g.nextLeaseID

	var leaseExp time.Time
	if leaseTTL > 0 {
		leaseExp = now.Add(leaseTTL)
	} else {
		leaseExp = now.Add(defaultTTL)
	}

	if summary.ClosedCheckoutJTI != "" {
		g.seenJTIs.checkout.put(ccKey, struct{}{}, leaseExp, leaseID)
	}
	if summary.ClosedPaymentJTI != "" {
		g.seenJTIs.payment.put(cpKey, struct{}{}, leaseExp, leaseID)
	}
	if summary.ClosedCheckoutReference != "" {
		g.seenDigests.checkout.put(chkHashKey, struct{}{}, leaseExp, leaseID)
	}
	if summary.ClosedPaymentReference != "" {
		g.seenDigests.payment.put(payHashKey, struct{}{}, leaseExp, leaseID)
	}
	if trackOpen {
		if curLedger.pending == nil {
			curLedger.pending = make(map[uint64]pendingSpend, 1)
		}
		curLedger.currency = cmp.Or(curLedger.currency, summary.Amount.Currency)
		curLedger.pending[leaseID] = pendingSpend{
			amount:    summary.Amount.Amount,
			expiresAt: leaseExp,
		}
		g.openSpent.put(oKey, curLedger, curLedger.maxExpiry(), 0)
	}

	res := &RedemptionReservation{
		guard:     g,
		leaseID:   leaseID,
		tenantID:  tenantID,
		ccJTI:     summary.ClosedCheckoutJTI,
		cpJTI:     summary.ClosedPaymentJTI,
		chkHash:   summary.ClosedCheckoutReference,
		payHash:   summary.ClosedPaymentReference,
		openKey:   openKey,
		trackOpen: trackOpen,
		delta:     summary.Amount.Amount,
		leaseExp:  leaseExp,
		ccRawExp:  summary.ClosedCheckoutExpiresAt,
		cpRawExp:  summary.ClosedPaymentExpiresAt,
		opRawExp:  summary.OpenPaymentExpiresAt,
		heapIndex: -1,
	}
	heap.Push(&g.leaseHeap, res)
	return res, nil
}

// RecordRedemption implements [RedemptionHook], atomically checking for closed
// mandate replay and cumulative budget exhaustion before committing the spend.
func (g *RedemptionGuard) RecordRedemption(ctx context.Context, summary *VerifiedSummary) error {
	res, err := g.Reserve(ctx, "", summary, g.ttl())
	if err != nil {
		return err
	}
	return res.Commit(ctx)
}

// AttachReceipts binds signed AP2 CheckoutReceipt and PaymentReceipt JWS tokens
// into the "ap2" extension block of checkout and/or order (preserving existing
// AP2 fields such as merchant_authorization and mandate tokens).
func AttachReceipts(checkout *schema.Checkout, order *schema.Order, checkoutReceiptJWS, paymentReceiptJWS string) error {
	if checkout == nil && order == nil {
		return fmt.Errorf("%w: checkout or order is required", ErrMissingReceipt)
	}
	if checkoutReceiptJWS == "" && paymentReceiptJWS == "" {
		return fmt.Errorf("%w: at least one signed receipt JWS is required", ErrMissingReceipt)
	}

	if checkout != nil {
		if err := attachReceiptsToCheckout(checkout, checkoutReceiptJWS, paymentReceiptJWS); err != nil {
			return err
		}
		if checkout.Order != nil && checkout.Order != order {
			if err := attachReceiptsToOrder(checkout.Order, checkoutReceiptJWS, paymentReceiptJWS); err != nil {
				return err
			}
		}
	}
	if order != nil {
		if err := attachReceiptsToOrder(order, checkoutReceiptJWS, paymentReceiptJWS); err != nil {
			return err
		}
	}
	return nil
}

// AttachReceiptsRaw splices signed AP2 CheckoutReceipt and PaymentReceipt JWS
// tokens into the top-level "ap2" extension object of rawCheckout and, when
// top-level "order" is a JSON object, into nested "order.ap2" as well, while
// preserving existing AP2 fields and untouched JSON bytes.
func AttachReceiptsRaw(rawCheckout []byte, checkoutReceiptJWS, paymentReceiptJWS string) ([]byte, error) {
	if len(bytes.TrimSpace(rawCheckout)) == 0 {
		return nil, fmt.Errorf("%w: empty checkout JSON", ErrInvalidCheckoutJSON)
	}
	if checkoutReceiptJWS == "" && paymentReceiptJWS == "" {
		return nil, fmt.Errorf("%w: at least one signed receipt JWS is required", ErrMissingReceipt)
	}

	topEnv, err := schema.ParseOrderedTopLevelEnvelope(rawCheckout)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidCheckoutJSON, err)
	}
	if err := attachReceiptsToEnvelope(topEnv, checkoutReceiptJWS, paymentReceiptJWS); err != nil {
		return nil, err
	}
	updated, err := topEnv.Bytes()
	if err != nil {
		return nil, fmt.Errorf("splicing checkout ap2 receipts: %w", err)
	}
	return updated, nil
}

func attachReceiptsToEnvelope(topEnv *schema.TopLevelEnvelope, checkoutReceiptJWS, paymentReceiptJWS string) error {
	if topEnv == nil {
		return fmt.Errorf("%w: empty checkout JSON", ErrInvalidCheckoutJSON)
	}
	if checkoutReceiptJWS == "" && paymentReceiptJWS == "" {
		return fmt.Errorf("%w: at least one signed receipt JWS is required", ErrMissingReceipt)
	}

	topBlockBytes, err := mergeReceiptsIntoEnvelopeAP2(topEnv, checkoutReceiptJWS, paymentReceiptJWS)
	if err != nil {
		return err
	}
	topEnv.SetRaw(AP2BlockKey, topBlockBytes)

	if rawOrder, hasOrder := topEnv.Get("order"); hasOrder && isObjectJSON(rawOrder) {
		orderEnv, err := schema.ParseOrderedTopLevelEnvelope(rawOrder)
		if err != nil {
			return fmt.Errorf("%w: %w", ErrInvalidCheckoutJSON, err)
		}
		orderBlockBytes, err := mergeReceiptsIntoEnvelopeAP2(orderEnv, checkoutReceiptJWS, paymentReceiptJWS)
		if err != nil {
			return err
		}
		orderEnv.SetRaw(AP2BlockKey, orderBlockBytes)
		updatedOrder, err := orderEnv.Bytes()
		if err != nil {
			return fmt.Errorf("splicing order ap2 receipts: %w", err)
		}
		topEnv.SetRaw("order", updatedOrder)
	}
	return nil
}

func mergeReceiptsIntoEnvelopeAP2(env *schema.TopLevelEnvelope, checkoutReceiptJWS, paymentReceiptJWS string) (json.RawMessage, error) {
	var block AP2CheckoutBlock
	if rawAP2, ok := env.Get(AP2BlockKey); ok && isNonNullJSON(rawAP2) {
		if err := json.Unmarshal(rawAP2, &block); err != nil {
			return nil, fmt.Errorf("decoding ap2 block: %w", err)
		}
	}
	if checkoutReceiptJWS != "" {
		block.CheckoutReceipt = checkoutReceiptJWS
	}
	if paymentReceiptJWS != "" {
		block.PaymentReceipt = paymentReceiptJWS
	}
	blockBytes, err := json.Marshal(block)
	if err != nil {
		return nil, fmt.Errorf("encoding ap2 block: %w", err)
	}
	return blockBytes, nil
}

func attachReceiptsToCheckout(checkout *schema.Checkout, checkoutReceiptJWS, paymentReceiptJWS string) error {
	var block AP2CheckoutBlock
	if existing, ok, err := ExtractAP2Block(checkout); err != nil {
		return err
	} else if ok {
		block = *existing
	}
	if checkoutReceiptJWS != "" {
		block.CheckoutReceipt = checkoutReceiptJWS
	}
	if paymentReceiptJWS != "" {
		block.PaymentReceipt = paymentReceiptJWS
	}
	if err := schema.EncodeExtension(&checkout.Extensions, AP2BlockKey, block); err != nil {
		return err
	}
	if raw := checkout.WireJSON(); len(raw) > 0 {
		updated, err := updateRawJSONAP2(raw, block)
		if err != nil {
			return err
		}
		checkout.SetWireJSON(updated)
	}
	return nil
}

func attachReceiptsToOrder(order *schema.Order, checkoutReceiptJWS, paymentReceiptJWS string) error {
	var block AP2CheckoutBlock
	if existing, ok, err := decodeAP2FromExt(order.Extensions); err != nil {
		return err
	} else if ok {
		block = *existing
	}
	if checkoutReceiptJWS != "" {
		block.CheckoutReceipt = checkoutReceiptJWS
	}
	if paymentReceiptJWS != "" {
		block.PaymentReceipt = paymentReceiptJWS
	}
	return schema.EncodeExtension(&order.Extensions, AP2BlockKey, block)
}

func updateRawJSONAP2(raw []byte, block AP2CheckoutBlock) ([]byte, error) {
	blockBytes, err := json.Marshal(block)
	if err != nil {
		return nil, fmt.Errorf("encoding ap2 block: %w", err)
	}
	updated, err := schema.SpliceTopLevelFields(raw, map[string]json.RawMessage{
		AP2BlockKey: blockBytes,
	})
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidCheckoutJSON, err)
	}
	return updated, nil
}

// VerifyReceiptsInput configures [VerifyReceipts] and [VerifyReceiptsRaw].
type VerifyReceiptsInput struct {
	Checkout *schema.Checkout
	Order    *schema.Order
	AP2      *AP2CheckoutBlock

	MerchantPublicKey  crypto.PublicKey
	ProcessorPublicKey crypto.PublicKey

	// ExpectedCheckoutMandateHash and ExpectedPaymentMandateHash validate the
	// mandate bindings inside CheckoutReceipt and PaymentReceipt. When empty,
	// VerifyReceipts derives them from AP2.CheckoutMandate and AP2.PaymentMandate
	// if available.
	ExpectedCheckoutMandateHash string
	ExpectedPaymentMandateHash  string
}

// VerifiedReceipts holds the validated CheckoutReceipt, PaymentReceipt, and the
// SHA-256 base64url digest of the CheckoutReceipt JWS linking them.
type VerifiedReceipts struct {
	Checkout            *receipt.CheckoutReceipt
	Payment             *receipt.PaymentReceipt
	CheckoutReceiptHash string
}

// VerifyReceipts extracts and cryptographically verifies the signed AP2
// CheckoutReceipt and PaymentReceipt attached to a completed checkout or order.
// Extract references from v0.2 ClosedMandateJWT digests (falling back to DigestToken).
func mandateLeafRef(tok string) string {
	if tok == "" {
		return ""
	}
	if ref, err := receipt.MandateReference(tok); err == nil && ref != "" {
		return ref
	}
	if leaf, err := vdc.ClosedMandateJWT(tok); err == nil && leaf != "" {
		return vdc.DigestToken(leaf)
	}
	return vdc.DigestToken(tok)
}

// VerifyReceipts verifies both signed CheckoutReceipt and PaymentReceipt credentials in in.
func VerifyReceipts(in VerifyReceiptsInput) (*VerifiedReceipts, error) {
	block, err := resolveReceiptsBlock(in)
	if err != nil {
		return nil, err
	}
	if block.CheckoutReceipt == "" {
		return nil, fmt.Errorf("%w: checkout_receipt is empty", ErrMissingReceipt)
	}
	if block.PaymentReceipt == "" {
		return nil, fmt.Errorf("%w: payment_receipt is empty", ErrMissingReceipt)
	}

	expectedChkHash := in.ExpectedCheckoutMandateHash
	if expectedChkHash == "" && block.CheckoutMandate != "" {
		expectedChkHash = mandateLeafRef(block.CheckoutMandate)
	}
	expectedPayHash := in.ExpectedPaymentMandateHash
	if expectedPayHash == "" && block.PaymentMandate != "" {
		expectedPayHash = mandateLeafRef(block.PaymentMandate)
	}

	chkRec, err := receipt.VerifyCheckoutReceiptWithOptions(in.MerchantPublicKey, block.CheckoutReceipt, receipt.VerifyOptions{
		ExpectedReference: expectedChkHash,
	})
	if err != nil {
		return nil, err
	}
	chkReceiptHash := receipt.DigestReceipt(block.CheckoutReceipt)

	payRec, err := receipt.VerifyPaymentReceiptWithOptions(in.ProcessorPublicKey, block.PaymentReceipt, receipt.VerifyOptions{
		ExpectedReference: expectedPayHash,
	})
	if err != nil {
		return nil, err
	}

	if err := validateReceiptConsistency(in, chkRec, payRec); err != nil {
		return nil, err
	}

	return &VerifiedReceipts{
		Checkout:            chkRec,
		Payment:             payRec,
		CheckoutReceiptHash: chkReceiptHash,
	}, nil
}

// VerifyReceiptsRaw extracts and verifies the signed AP2 CheckoutReceipt and
// PaymentReceipt attached to rawCheckout (and any nested "order" JSON object),
// enforcing cross-field consistency without requiring callers to decode the full
// checkout struct beforehand.
func VerifyReceiptsRaw(ctx context.Context, rawCheckout []byte, in VerifyReceiptsInput) (*VerifiedReceipts, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	if len(bytes.TrimSpace(rawCheckout)) == 0 {
		return nil, fmt.Errorf("%w: empty checkout JSON", ErrInvalidCheckoutJSON)
	}

	top, err := schema.ParseTopLevelEnvelope(rawCheckout)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidCheckoutJSON, err)
	}

	var chk schema.Checkout
	if err := json.Unmarshal(rawCheckout, &chk); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidCheckoutJSON, err)
	}

	if in.Checkout == nil {
		in.Checkout = &chk
	}
	if in.AP2 == nil {
		var blocks []*AP2CheckoutBlock
		if b, ok, err := ExtractAP2BlockFromJSON(rawCheckout); err != nil {
			return nil, err
		} else if ok {
			blocks = append(blocks, b)
		}
		if rawOrder, ok := top["order"]; ok && isObjectJSON(rawOrder) {
			if b, ok, err := ExtractAP2BlockFromJSON(rawOrder); err != nil {
				return nil, err
			} else if ok {
				blocks = append(blocks, b)
			}
		}
		if len(blocks) > 0 {
			merged, err := mergeReceiptBlocks(blocks)
			if err != nil {
				return nil, err
			}
			in.AP2 = merged
		}
	}

	return VerifyReceipts(in)
}

func resolveReceiptsBlock(in VerifyReceiptsInput) (*AP2CheckoutBlock, error) {
	if in.AP2 != nil {
		return in.AP2, nil
	}

	var blocks []*AP2CheckoutBlock
	if in.Checkout != nil {
		if b, ok, err := ExtractAP2Block(in.Checkout); err != nil {
			return nil, err
		} else if ok {
			blocks = append(blocks, b)
		}
		if in.Checkout.Order != nil {
			if b, ok, err := decodeAP2FromExt(in.Checkout.Order.Extensions); err != nil {
				return nil, err
			} else if ok {
				blocks = append(blocks, b)
			}
		}
	}
	if in.Order != nil {
		if b, ok, err := decodeAP2FromExt(in.Order.Extensions); err != nil {
			return nil, err
		} else if ok {
			blocks = append(blocks, b)
		}
	}

	if len(blocks) == 0 {
		return nil, ErrMissingAP2Block
	}
	return mergeReceiptBlocks(blocks)
}

func mergeReceiptBlocks(blocks []*AP2CheckoutBlock) (*AP2CheckoutBlock, error) {
	merged := *blocks[0]
	for _, b := range blocks[1:] {
		if merged.CheckoutReceipt != "" && b.CheckoutReceipt != "" && merged.CheckoutReceipt != b.CheckoutReceipt {
			return nil, fmt.Errorf("%w: checkout and order carry different checkout_receipt tokens", ErrReceiptOrderMismatch)
		}
		if merged.PaymentReceipt != "" && b.PaymentReceipt != "" && merged.PaymentReceipt != b.PaymentReceipt {
			return nil, fmt.Errorf("%w: checkout and order carry different payment_receipt tokens", ErrReceiptOrderMismatch)
		}
		merged.CheckoutReceipt = cmp.Or(merged.CheckoutReceipt, b.CheckoutReceipt)
		merged.PaymentReceipt = cmp.Or(merged.PaymentReceipt, b.PaymentReceipt)
		merged.CheckoutMandate = cmp.Or(merged.CheckoutMandate, b.CheckoutMandate)
		merged.PaymentMandate = cmp.Or(merged.PaymentMandate, b.PaymentMandate)
	}
	return &merged, nil
}

func validateReceiptConsistency(in VerifyReceiptsInput, chkRec *receipt.CheckoutReceipt, payRec *receipt.PaymentReceipt) error {
	if chkRec.Status != "" && !strings.EqualFold(chkRec.Status, receipt.StatusSuccess) {
		return fmt.Errorf("%w: checkout receipt status is %q (%s)", ErrReceiptOrderMismatch, chkRec.Status, chkRec.Error)
	}
	if payRec.Status != "" && !strings.EqualFold(payRec.Status, receipt.StatusSuccess) {
		return fmt.Errorf("%w: payment receipt status is %q (%s)", ErrReceiptOrderMismatch, payRec.Status, payRec.Error)
	}

	ord := in.Order
	if ord == nil && in.Checkout != nil {
		ord = in.Checkout.Order
	}
	if ord != nil && ord.ID != "" && chkRec.OrderID != ord.ID {
		return fmt.Errorf("%w: checkout receipt order_id %q != order id %q", ErrReceiptOrderMismatch, chkRec.OrderID, ord.ID)
	}
	if in.Checkout != nil && in.Checkout.OrderID != "" && chkRec.OrderID != in.Checkout.OrderID {
		return fmt.Errorf("%w: checkout receipt order_id %q != checkout.order_id %q", ErrReceiptOrderMismatch, chkRec.OrderID, in.Checkout.OrderID)
	}
	return nil
}

func paymentTermsFromBlock(pb *schema.PaymentBlock) *schema.PaymentTerms {
	if pb == nil {
		return nil
	}
	return pb.Terms
}

func findTotalEntry(totals []schema.Total) (int64, bool) {
	for _, t := range totals {
		if t.Type == "total" {
			return t.Amount, true
		}
	}
	return 0, false
}

// CheckoutMiddlewareConfig configures [WrapCheckoutService] and [WrapEnvelopeHandler].
type CheckoutMiddlewareConfig struct {
	MerchantSigner                crypto.Signer
	MerchantKeyID                 string
	MerchantProfile               *discovery.Profile
	MerchantKeyResolver           KeyResolver
	CredentialProviderPublicKey   crypto.PublicKey
	ExpectedMerchantID            string
	ExpectedAudience              string
	TenantID                      string
	VerifyPaymentMandateInProcess bool
	AllowLegacyAP2PaymentMandate  bool
	EmitRejectionReceipts         bool
	ResolveTrustAnchors           func(ctx context.Context, meta transport.RequestMeta) (userKey, agentKey *vdc.JWK, err error)
	IssueReceipts                 func(ctx context.Context, rawCompletedCheckout []byte, summary *VerifiedSummary) (checkoutReceiptJWS, paymentReceiptJWS string, err error)
	RedemptionStore               RedemptionStore
	CheckoutSessionStore            transport.CheckoutSessionStore
	CheckoutStateResolver           transport.CheckoutStateResolver
	// DeferEnvelopeSessionPersistence skips CheckoutSessionStore.UpsertAndLock
	// in WrapEnvelopeHandler after signing and attaches precomputed checkout
	// metadata (digest, amounts, payment terms, and line item SKUs) onto
	// transport.RawCallResult.CheckoutMeta so an outer transport.EnvelopeEngine
	// sharing the same CheckoutSessionStore can perform a single validated
	// session write. Defaults to false so standalone WrapEnvelopeHandler callers
	// retain direct session persistence.
	DeferEnvelopeSessionPersistence bool
	LeaseTTL                        time.Duration
	VerifyOptions                 verify.ChainVerifyOptions
	Telemetry                     ucptelemetry.Hook
}

const maxPendingAuthLeaseTTL = 15 * time.Minute

type pendingAuthLease struct {
	lease     RedemptionLease
	summary   *VerifiedSummary
	expiresAt time.Time
}

type middlewareState struct {
	cfg                CheckoutMiddlewareConfig
	leaseTTLConfigured bool
	cachedSigner       *vdc.CachedPublicKeySigner
	mu                 sync.Mutex
	pendingLeases      map[string]pendingAuthLease
}

func newMiddlewareState(cfg CheckoutMiddlewareConfig) (*middlewareState, error) {
	var cached *vdc.CachedPublicKeySigner
	if cfg.MerchantSigner != nil {
		var err error
		cached, err = vdc.NewCachedPublicKeySigner(cfg.MerchantSigner)
		if err != nil {
			return nil, err
		}
	}
	if cfg.RedemptionStore == nil {
		cfg.RedemptionStore = NewRedemptionGuard()
	}
	if cfg.CheckoutSessionStore == nil {
		cfg.CheckoutSessionStore = transport.NewMemoryCheckoutSessionStore(0, 0, cfg.VerifyOptions.Clock)
	}
	leaseTTLConfigured := cfg.LeaseTTL > 0
	if cfg.LeaseTTL <= 0 {
		cfg.LeaseTTL = defaultRedemptionLeaseTTL
	}
	cfg.Telemetry = ucptelemetry.Safe(cfg.Telemetry)
	return &middlewareState{
		cfg:                cfg,
		leaseTTLConfigured: leaseTTLConfigured,
		cachedSigner:       cached,
		pendingLeases:      make(map[string]pendingAuthLease),
	}, nil
}

func (m *middlewareState) pendingLeaseKey(checkoutID string) string {
	return m.tenantID() + "\x00" + checkoutID
}

func (m *middlewareState) holdPendingLease(ctx context.Context, checkoutID string, lease RedemptionLease, summary *VerifiedSummary, expiresAt time.Time) error {
	if m == nil || checkoutID == "" || lease == nil {
		return nil
	}
	now := m.now()
	if expiresAt.IsZero() {
		expiresAt = now.Add(m.cfg.LeaseTTL)
	}
	key := m.pendingLeaseKey(checkoutID)
	var evicted []RedemptionLease
	m.mu.Lock()
	if m.pendingLeases == nil {
		m.pendingLeases = make(map[string]pendingAuthLease)
	}
	for k, ent := range m.pendingLeases {
		if !ent.expiresAt.IsZero() && !now.Before(ent.expiresAt) {
			evicted = append(evicted, ent.lease)
			delete(m.pendingLeases, k)
		}
	}
	if prev, exists := m.pendingLeases[key]; exists {
		evicted = append(evicted, prev.lease)
		delete(m.pendingLeases, key)
	}
	if len(m.pendingLeases) >= DefaultMaxRedemptions {
		m.mu.Unlock()
		for _, el := range evicted {
			if el != nil {
				_ = el.Release(context.WithoutCancel(ctx))
			}
		}
		return fmt.Errorf("%w: pending auth lease table reached limit %d", transport.ErrCapacityExceeded, DefaultMaxRedemptions)
	}
	m.pendingLeases[key] = pendingAuthLease{
		lease:     lease,
		summary:   summary,
		expiresAt: expiresAt,
	}
	m.mu.Unlock()
	for _, el := range evicted {
		if el != nil {
			_ = el.Release(context.WithoutCancel(ctx))
		}
	}
	return nil
}

func (m *middlewareState) peekPendingLease(checkoutID string) (pendingAuthLease, bool) {
	if m == nil || checkoutID == "" {
		return pendingAuthLease{}, false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.pendingLeases[m.pendingLeaseKey(checkoutID)]
	return p, ok
}

func (m *middlewareState) popPendingLease(checkoutID string) (pendingAuthLease, bool) {
	if m == nil || checkoutID == "" {
		return pendingAuthLease{}, false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	key := m.pendingLeaseKey(checkoutID)
	p, ok := m.pendingLeases[key]
	if ok {
		delete(m.pendingLeases, key)
	}
	return p, ok
}

func (m *middlewareState) releasePendingLease(ctx context.Context, checkoutID string) {
	if popped, ok := m.popPendingLease(checkoutID); ok && popped.lease != nil {
		_ = popped.lease.Release(ctx)
	}
}

func isSessionCompleteInProgress(rec transport.CheckoutSessionRecord) bool {
	return rec.CompleteInProgress || rec.Status == "complete_in_progress"
}

func (m *middlewareState) tenantID() string {
	return cmp.Or(m.cfg.TenantID, m.cfg.ExpectedMerchantID)
}

func (m *middlewareState) sessionMerchantID(ctx context.Context) string {
	if call, ok := transport.CallFromContext(ctx); ok {
		if mid := transport.NormalizeMerchantID(call.MerchantID); mid != "" {
			return mid
		}
	}
	return cmp.Or(
		transport.NormalizeMerchantID(m.cfg.TenantID),
		transport.NormalizeMerchantID(m.cfg.ExpectedMerchantID),
	)
}

func (m *middlewareState) lookupSession(ctx context.Context, checkoutID string) (transport.CheckoutSessionRecord, bool, error) {
	if checkoutID == "" {
		return transport.CheckoutSessionRecord{}, false, nil
	}
	candidates := m.sessionKeys(ctx, checkoutID)
	if m.cfg.CheckoutSessionStore != nil {
		for _, key := range candidates {
			rec, found, err := m.cfg.CheckoutSessionStore.Get(ctx, key)
			if err != nil {
				return transport.CheckoutSessionRecord{}, false, err
			}
			if found {
				return rec, true, nil
			}
		}
	}
	if call, ok := transport.CallFromContext(ctx); ok && call.CheckoutSession != nil {
		if call.ResourceID == "" || call.ResourceID == checkoutID {
			return *call.CheckoutSession, true, nil
		}
	}
	if m.cfg.CheckoutStateResolver != nil {
		for _, key := range candidates {
			rec, found, err := m.cfg.CheckoutStateResolver(ctx, key)
			if err != nil {
				return transport.CheckoutSessionRecord{}, false, err
			}
			if found {
				if m.cfg.CheckoutSessionStore != nil {
					if err := m.cfg.CheckoutSessionStore.UpsertAndLock(ctx, key, rec); err != nil {
						return transport.CheckoutSessionRecord{}, false, err
					}
				}
				return rec, true, nil
			}
		}
	}
	return transport.CheckoutSessionRecord{}, false, nil
}

func previousSessionFromRecord(rec transport.CheckoutSessionRecord, found bool) *negotiate.NegotiatedSession {
	if !found {
		return nil
	}
	prev := rec.Session
	if rec.AP2Locked {
		if prev == nil {
			return &negotiate.NegotiatedSession{AP2Locked: true}
		}
		if !prev.AP2Locked {
			cp := *prev
			cp.AP2Locked = true
			return &cp
		}
	}
	return prev
}

type sessionSaveMeta struct {
	digest           string
	totalAmount      int64
	authorizedAmount int64
	paymentTerms     *schema.PaymentTerms
	hasTotalAmount   bool
	hasPaymentTerms  bool
	lineItemSKUs     []string
	hasLineItemSKUs  bool
}

func (m *middlewareState) saveSession(ctx context.Context, checkoutID string, raw []byte, status string, currency string, expiresAtStr string, session *negotiate.NegotiatedSession, meta sessionSaveMeta) error {
	if checkoutID == "" || m.cfg.CheckoutSessionStore == nil {
		return nil
	}
	if status == "completed" || status == "canceled" {
		return nil
	}
	digest := meta.digest
	if digest == "" {
		var err error
		digest, err = CheckoutDigest(raw)
		if err != nil {
			return err
		}
	}
	totalAmount := meta.totalAmount
	authorizedAmount := meta.authorizedAmount
	paymentTerms := meta.paymentTerms
	lineItemSKUs := meta.lineItemSKUs
	if !meta.hasTotalAmount || !meta.hasPaymentTerms || !meta.hasLineItemSKUs || currency == "" || expiresAtStr == "" {
		if top, err := schema.ParseTopLevelEnvelope(raw); err == nil {
			if currency == "" {
				currency = decodeJSONString(top["currency"])
			}
			if !meta.hasTotalAmount || !meta.hasPaymentTerms {
				rawTotal, rawAuth, rawTerms, tErr := extractCheckoutAmountsFromRaw(top["totals"], top["payment"], currency)
				if tErr != nil {
					return fmt.Errorf("%w: %w", ErrInvalidCheckoutJSON, tErr)
				}
				if !meta.hasTotalAmount {
					totalAmount = rawTotal
					authorizedAmount = rawAuth
				}
				if !meta.hasPaymentTerms {
					paymentTerms = rawTerms
					if rawAuth > 0 {
						authorizedAmount = rawAuth
					}
				}
			}
			if !meta.hasLineItemSKUs {
				lineItemSKUs = extractLineItemSKUsFromRaw(top["line_items"])
			}
			if expiresAtStr == "" {
				expiresAtStr = decodeJSONString(top["expires_at"])
			}
		}
	}
	if authorizedAmount == 0 {
		authorizedAmount = totalAmount
	}
	paymentMode := ""
	if paymentTerms != nil {
		paymentMode = paymentTerms.Mode
	}
	expiresAt := m.now().Add(transport.DefaultSessionTTL)
	if expiresAtStr != "" {
		if parsedExp, pErr := time.Parse(time.RFC3339Nano, expiresAtStr); pErr == nil {
			maxExp := m.now().Add(7 * 24 * time.Hour)
			if parsedExp.After(maxExp) {
				expiresAt = maxExp
			} else {
				expiresAt = parsedExp
			}
		}
	}
	key := transport.SessionKey{
		MerchantID: m.sessionMerchantID(ctx),
		CheckoutID: checkoutID,
	}
	return m.cfg.CheckoutSessionStore.UpsertAndLock(ctx, key, transport.CheckoutSessionRecord{
		Session:            session,
		AP2Locked:          true,
		Status:             status,
		CompleteInProgress: status == "complete_in_progress",
		CheckoutHash:       digest,
		TotalAmount:        totalAmount,
		AuthorizedAmount:   authorizedAmount,
		PaymentMode:        paymentMode,
		PaymentTerms:       paymentTerms,
		Currency:           currency,
		LineItemSKUs:       lineItemSKUs,
		ExpiresAt:          expiresAt,
	})
}

const defaultPostSettlementTimeout = 5 * time.Second

func detachedCommitContext(ctx context.Context) (context.Context, context.CancelFunc) {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithTimeout(context.WithoutCancel(ctx), defaultPostSettlementTimeout)
}

type completionPrecheck struct {
	rec       transport.CheckoutSessionRecord
	found     bool
	userKey   *vdc.JWK
	agentKey  *vdc.JWK
	lookupErr error
	anchorErr error
}

func (m *middlewareState) lookupSessionAndTrustAnchors(
	ctx context.Context,
	checkoutID string,
	session *negotiate.NegotiatedSession,
	meta transport.RequestMeta,
) completionPrecheck {
	if !isAP2Session(session) || m.cfg.ResolveTrustAnchors == nil {
		rec, found, err := m.lookupSession(ctx, checkoutID)
		return completionPrecheck{
			rec:       rec,
			found:     found,
			lookupErr: err,
		}
	}

	anchorCtx, cancelAnchor := context.WithCancel(ctx)
	defer cancelAnchor()

	var (
		wg        sync.WaitGroup
		userKey   *vdc.JWK
		agentKey  *vdc.JWK
		anchorErr error
	)
	wg.Go(func() {
		userKey, agentKey, anchorErr = m.cfg.ResolveTrustAnchors(anchorCtx, meta)
	})

	rec, found, lookupErr := m.lookupSession(ctx, checkoutID)
	if lookupErr != nil ||
		(found && isSessionCompleteInProgress(rec)) ||
		((m.cfg.CheckoutSessionStore != nil || m.cfg.CheckoutStateResolver != nil) &&
			(!found || strings.TrimSpace(rec.CheckoutHash) == "" || strings.TrimSpace(rec.Currency) == "")) {
		cancelAnchor()
	}
	wg.Wait()

	return completionPrecheck{
		rec:       rec,
		found:     found,
		userKey:   userKey,
		agentKey:  agentKey,
		lookupErr: lookupErr,
		anchorErr: anchorErr,
	}
}

func (m *middlewareState) deleteSession(ctx context.Context, checkoutID string) {
	if checkoutID == "" || m.cfg.CheckoutSessionStore == nil {
		return
	}
	for _, key := range m.sessionKeys(ctx, checkoutID) {
		_ = m.cfg.CheckoutSessionStore.Delete(ctx, key)
	}
}

func (m *middlewareState) deleteSessionWhile(commitCtx context.Context, checkoutID string, fn func() error) error {
	if checkoutID == "" || m.cfg.CheckoutSessionStore == nil {
		return fn()
	}
	var wg sync.WaitGroup
	wg.Go(func() {
		m.deleteSession(commitCtx, checkoutID)
	})
	defer wg.Wait()
	return fn()
}

func (m *middlewareState) sessionKeys(ctx context.Context, checkoutID string) []transport.SessionKey {
	if call, ok := transport.CallFromContext(ctx); ok {
		if mid := transport.NormalizeMerchantID(call.MerchantID); mid != "" {
			return []transport.SessionKey{{MerchantID: mid, CheckoutID: checkoutID}}
		}
	}
	var keys []transport.SessionKey
	seen := make(map[string]struct{}, 3)
	add := func(mid string) {
		if _, ok := seen[mid]; ok {
			return
		}
		seen[mid] = struct{}{}
		keys = append(keys, transport.SessionKey{MerchantID: mid, CheckoutID: checkoutID})
	}
	if tid := transport.NormalizeMerchantID(m.cfg.TenantID); tid != "" {
		add(tid)
	}
	if mid := transport.NormalizeMerchantID(m.cfg.ExpectedMerchantID); mid != "" {
		add(mid)
	}
	if len(keys) == 0 {
		add("")
	}
	return keys
}

func (m *middlewareState) now() time.Time {
	if m.cfg.VerifyOptions.Clock != nil {
		return m.cfg.VerifyOptions.Clock()
	}
	return time.Now()
}

func (m *middlewareState) leaseTTLForExpiry(expiresAt time.Time) time.Duration {
	if !expiresAt.IsZero() {
		if rem := expiresAt.Sub(m.now()); rem > 0 {
			capped := min(rem, maxPendingAuthLeaseTTL)
			if m.leaseTTLConfigured && m.cfg.LeaseTTL < capped {
				return m.cfg.LeaseTTL
			}
			return capped
		}
	}
	return m.cfg.LeaseTTL
}

func (m *middlewareState) reserveRedemption(ctx context.Context, summary *VerifiedSummary, expiresAt time.Time) (RedemptionLease, error) {
	lease, err := m.cfg.RedemptionStore.Reserve(ctx, m.tenantID(), summary, m.leaseTTLForExpiry(expiresAt))
	if err != nil {
		ucptelemetry.RecordAP2Bridge(ctx, m.cfg.Telemetry, ucptelemetry.AP2BridgeEvent{
			Operation:  "reserve_redemption",
			Mode:       summaryMode(summary),
			Outcome:    "failure",
			ReasonCode: ap2BridgeReasonCode(err),
			Err:        err,
		})
		return nil, MapVerificationError(err)
	}
	return lease, nil
}

func summaryMode(s *VerifiedSummary) string {
	if s == nil {
		return ""
	}
	return s.Mode
}

func isAP2Session(session *negotiate.NegotiatedSession) bool {
	return session != nil && (session.AP2Locked || session.HasCapability(ExtensionID))
}

// WrapCheckoutService wraps svc with AP2 detached authorization signing,
// fast-path completion verification, two-phase [RedemptionStore] reservation,
// and signed receipt attachment. Non-AP2 sessions pass through untouched while
// unsolicited "ap2" blocks are rejected with [ErrAP2NotNegotiated].
func WrapCheckoutService(svc transport.CheckoutService, cfg CheckoutMiddlewareConfig) (transport.CheckoutService, error) {
	if svc == nil {
		return nil, fmt.Errorf("%w: nil checkout service", transport.ErrInvalidRequest)
	}
	state, err := newMiddlewareState(cfg)
	if err != nil {
		return nil, err
	}
	return &wrappedCheckoutService{
		svc:   svc,
		state: state,
	}, nil
}

type wrappedCheckoutService struct {
	svc   transport.CheckoutService
	state *middlewareState
}

func (w *wrappedCheckoutService) CreateCheckout(ctx context.Context, req *schema.CreateCheckoutRequest) (*schema.Checkout, error) {
	session := sessionFromCtx(ctx)
	if !isAP2Session(session) {
		if req != nil && hasAP2InExtensions(req.Extensions) {
			return nil, MapVerificationError(fmt.Errorf("%w: unsolicited ap2 block in CreateCheckout", ErrAP2NotNegotiated))
		}
		return w.svc.CreateCheckout(ctx, req)
	}

	chk, err := w.svc.CreateCheckout(ctx, req)
	if err != nil {
		return nil, err
	}
	if err := w.signAndSaveCheckout(ctx, chk, session); err != nil {
		return nil, err
	}
	return chk, nil
}

func (w *wrappedCheckoutService) GetCheckout(ctx context.Context, id string) (*schema.Checkout, error) {
	session := sessionFromCtx(ctx)
	if rec, found, lErr := w.state.lookupSession(ctx, id); lErr != nil {
		return nil, MapVerificationError(lErr)
	} else if found {
		if err := negotiate.EnforceSessionLock(previousSessionFromRecord(rec, found), session); err != nil {
			return nil, MapVerificationError(err)
		}
	}
	chk, err := w.svc.GetCheckout(ctx, id)
	if err != nil {
		return nil, err
	}
	if chk == nil {
		return nil, fmt.Errorf("%w: nil checkout returned by service", transport.ErrInvalidRequest)
	}
	resolvedID := cmp.Or(chk.ID, id)
	if _, ok := w.state.peekPendingLease(resolvedID); ok {
		switch chk.Status {
		case "completed":
			if popped, ok := w.state.popPendingLease(resolvedID); ok {
				commitCtx, cancelCommit := detachedCommitContext(ctx)
				defer cancelCommit()
				if err := popped.lease.Commit(commitCtx); err != nil {
					return nil, MapVerificationError(err)
				}
				if err := w.state.deleteSessionWhile(commitCtx, resolvedID, func() error {
					return w.finalizeCompletedCheckout(ctx, chk, session, popped.summary)
				}); err != nil {
					return nil, err
				}
				return chk, nil
			}
		case "incomplete", "canceled", "requires_escalation":
			w.state.releasePendingLease(context.WithoutCancel(ctx), resolvedID)
			if chk.Status == "canceled" {
				w.state.deleteSession(context.WithoutCancel(ctx), resolvedID)
			}
		}
	}
	if !isAP2Session(session) {
		return chk, nil
	}
	if err := w.signAndSaveCheckout(ctx, chk, session); err != nil {
		return nil, err
	}
	return chk, nil
}

func (w *wrappedCheckoutService) UpdateCheckout(ctx context.Context, id string, req *schema.UpdateCheckoutRequest) (*schema.Checkout, error) {
	rec, found, err := w.state.lookupSession(ctx, id)
	if err != nil {
		return nil, MapVerificationError(err)
	}
	if found && isSessionCompleteInProgress(rec) {
		return nil, fmt.Errorf("%w: checkout %q is complete_in_progress and cannot be modified", transport.ErrConflict, id)
	}

	session := sessionFromCtx(ctx)
	if err := negotiate.EnforceSessionLock(previousSessionFromRecord(rec, found), session); err != nil {
		return nil, MapVerificationError(err)
	}
	if !isAP2Session(session) {
		if req != nil && hasAP2InExtensions(req.Extensions) {
			return nil, MapVerificationError(fmt.Errorf("%w: unsolicited ap2 block in UpdateCheckout", ErrAP2NotNegotiated))
		}
		return w.svc.UpdateCheckout(ctx, id, req)
	}

	chk, err := w.svc.UpdateCheckout(ctx, id, req)
	if err != nil {
		return nil, err
	}
	if err := w.signAndSaveCheckout(ctx, chk, session); err != nil {
		return nil, err
	}
	return chk, nil
}

func (w *wrappedCheckoutService) CompleteCheckout(ctx context.Context, id string, req *schema.CompleteCheckoutRequest) (*schema.Checkout, error) {
	session := sessionFromCtx(ctx)
	meta := requestMetaFromCtx(ctx, transport.OpCompleteCheckout, id)
	pre := w.state.lookupSessionAndTrustAnchors(ctx, id, session, meta)
	if pre.lookupErr != nil {
		return nil, MapVerificationError(pre.lookupErr)
	}
	rec, found := pre.rec, pre.found
	if found && isSessionCompleteInProgress(rec) {
		return nil, fmt.Errorf("%w: checkout %q is complete_in_progress and cannot be re-completed", transport.ErrConflict, id)
	}

	if err := negotiate.EnforceSessionLock(previousSessionFromRecord(rec, found), session); err != nil {
		return nil, MapVerificationError(err)
	}
	if !isAP2Session(session) {
		if completeRequestHasAP2(req) {
			return nil, MapVerificationError(fmt.Errorf("%w: unsolicited ap2 block in CompleteCheckout", ErrAP2NotNegotiated))
		}
		return w.svc.CompleteCheckout(ctx, id, req)
	}

	if (w.state.cfg.CheckoutSessionStore != nil || w.state.cfg.CheckoutStateResolver != nil) &&
		(!found || strings.TrimSpace(rec.CheckoutHash) == "" || strings.TrimSpace(rec.Currency) == "") {
		return nil, MapVerificationError(fmt.Errorf("%w: missing or incomplete checkout session binding for %q", verify.ErrMissingCheckoutBinding, id))
	}

	expectedTotal, expectedCommitment := expectedMoneyFromSessionRecord(rec, found)

	if pre.anchorErr != nil {
		return nil, MapVerificationError(pre.anchorErr)
	}
	userKey, agentKey := pre.userKey, pre.agentKey

	var merchPub crypto.PublicKey
	if w.state.cachedSigner != nil {
		merchPub = w.state.cachedSigner.Public()
	}
	in := CompletionInput{
		PreviousSession:               previousSessionFromRecord(rec, found),
		CurrentSession:                session,
		CompleteRequest:               req,
		ExpectedCheckoutDigest:        rec.CheckoutHash,
		ExpectedTotal:                 expectedTotal,
		ExpectedCommitmentTotal:       expectedCommitment,
		PaymentTerms:                  rec.PaymentTerms,
		ExpectedSKUs:                  rec.LineItemSKUs,
		UserPublicKey:                 userKey,
		AgentPublicKey:                agentKey,
		MerchantPublicKey:             merchPub,
		MerchantProfile:               w.state.cfg.MerchantProfile,
		MerchantKeyResolver:           w.state.cfg.MerchantKeyResolver,
		CredentialProviderPublicKey:   w.state.cfg.CredentialProviderPublicKey,
		VerifyPaymentMandateInProcess: w.state.cfg.VerifyPaymentMandateInProcess,
		AllowLegacyAP2PaymentMandate:  w.state.cfg.AllowLegacyAP2PaymentMandate,
		ExpectedMerchantID:            w.state.cfg.ExpectedMerchantID,
		ExpectedAudience:              w.state.cfg.ExpectedAudience,
		ExpectedNonce:                 cmp.Or(w.state.cfg.VerifyOptions.ExpectedNonce, id),
		VerifyOptions:                 w.state.cfg.VerifyOptions,
		Telemetry:                     w.state.cfg.Telemetry,
	}
	summary, resolvedBlock, blockAttempted, err := verifyCompletionInternal(ctx, in)
	if err != nil {
		mapped := MapVerificationError(err)
		if w.state.cfg.EmitRejectionReceipts && w.state.cachedSigner != nil {
			blk := resolvedBlock
			if blk == nil && !blockAttempted {
				blk, _ = resolveCompletionAP2Block(in)
			}
			if blk != nil && blk.CheckoutMandate != "" {
				mapped = WrapRejectionError(mapped, w.state.cachedSigner, w.state.cfg.MerchantKeyID, w.state.tenantID(), blk.CheckoutMandate, err, w.state.now())
			}
		}
		return nil, mapped
	}

	var leaseExpiresAt time.Time
	if found {
		leaseExpiresAt = rec.ExpiresAt
	}
	lease, err := w.state.reserveRedemption(ctx, summary, leaseExpiresAt)
	if err != nil {
		return nil, err
	}

	chk, err := w.svc.CompleteCheckout(ctx, id, req)
	if err != nil {
		_ = lease.Release(context.WithoutCancel(ctx))
		return nil, err
	}
	if chk == nil {
		_ = lease.Release(context.WithoutCancel(ctx))
		return nil, fmt.Errorf("%w: nil checkout returned by service", transport.ErrInvalidRequest)
	}
	resolvedID := cmp.Or(chk.ID, id)
	if chk.Status == "complete_in_progress" {
		if err := w.state.holdPendingLease(ctx, resolvedID, lease, summary, w.state.now().Add(w.state.leaseTTLForExpiry(leaseExpiresAt))); err != nil {
			_ = lease.Release(context.WithoutCancel(ctx))
			return nil, MapVerificationError(err)
		}
		if err := w.signAndSaveCheckout(ctx, chk, session); err != nil {
			w.state.releasePendingLease(context.WithoutCancel(ctx), resolvedID)
			return nil, err
		}
		return chk, nil
	}
	if chk.Status == "canceled" {
		_ = lease.Release(context.WithoutCancel(ctx))
		w.state.deleteSession(context.WithoutCancel(ctx), resolvedID)
		return chk, nil
	}
	if chk.Status == "requires_escalation" || chk.Status == "incomplete" {
		_ = lease.Release(context.WithoutCancel(ctx))
		return chk, nil
	}

	commitCtx, cancelCommit := detachedCommitContext(ctx)
	defer cancelCommit()
	if err := lease.Commit(commitCtx); err != nil {
		return nil, MapVerificationError(err)
	}
	if err := w.state.deleteSessionWhile(commitCtx, resolvedID, func() error {
		return w.finalizeCompletedCheckout(ctx, chk, session, summary)
	}); err != nil {
		return nil, err
	}
	return chk, nil
}

func (w *wrappedCheckoutService) finalizeCompletedCheckout(ctx context.Context, chk *schema.Checkout, session *negotiate.NegotiatedSession, summary *VerifiedSummary) error {
	stripUnnegotiatedActions(chk, session)
	if chk.UCP == nil && session != nil {
		chk.UCP = session.ToUCPMeta(chk.ID)
	}
	if w.state.cfg.IssueReceipts != nil {
		rawCompleted, err := json.Marshal(chk)
		if err != nil {
			return fmt.Errorf("marshaling completed checkout: %w", err)
		}
		chkRcpt, payRcpt, err := w.state.cfg.IssueReceipts(ctx, rawCompleted, summary)
		if err != nil {
			return MapVerificationError(err)
		}
		if chkRcpt != "" || payRcpt != "" {
			if err := AttachReceipts(chk, chk.Order, chkRcpt, payRcpt); err != nil {
				return MapVerificationError(err)
			}
			freshRaw, err := json.Marshal(chk)
			if err != nil {
				return fmt.Errorf("marshaling completed checkout with receipts: %w", err)
			}
			chk.SetWireJSON(freshRaw)
		}
	}
	if w.state.cachedSigner != nil {
		if _, _, err := signCheckoutWithDigest(w.state.cachedSigner, chk, WithKeyID(w.state.cfg.MerchantKeyID)); err != nil {
			return MapVerificationError(err)
		}
	}
	return nil
}

func (w *wrappedCheckoutService) CancelCheckout(ctx context.Context, id string) (*schema.Checkout, error) {
	chk, err := w.svc.CancelCheckout(ctx, id)
	if err != nil {
		return nil, err
	}
	w.state.releasePendingLease(context.WithoutCancel(ctx), id)
	w.state.deleteSession(ctx, id)
	return chk, nil
}

func stripUnnegotiatedActions(chk *schema.Checkout, session *negotiate.NegotiatedSession) {
	if chk == nil {
		return
	}
	if session != nil && session.HasCapability(schema.PaymentAuthenticationExtensionID) {
		return
	}
	chk.Actions = nil
	if len(chk.Extensions) > 0 {
		delete(chk.Extensions, "actions")
	}
}

func (w *wrappedCheckoutService) signAndSaveCheckout(ctx context.Context, chk *schema.Checkout, session *negotiate.NegotiatedSession) error {
	if chk == nil {
		return fmt.Errorf("%w: nil checkout returned by service", transport.ErrInvalidRequest)
	}
	stripUnnegotiatedActions(chk, session)
	for actionType, list := range chk.Actions {
		actionURL := ""
		if len(list) > 0 {
			actionURL = list[0].Config.URL
		}
		ucptelemetry.RecordPaymentAction(ctx, w.state.cfg.Telemetry, ucptelemetry.PaymentActionEvent{
			ActionType:     actionType,
			LifecycleEvent: ucptelemetry.ActionEventEmitted,
			ActionURL:      actionURL,
			Outcome:        "success",
		})
	}
	if chk.UCP == nil && session != nil {
		chk.UCP = session.ToUCPMeta(chk.ID)
	}
	meta, err := checkoutSaveMeta(chk)
	if err != nil {
		return err
	}
	if w.state.cachedSigner != nil {
		_, digest, err := signCheckoutWithDigest(w.state.cachedSigner, chk, WithKeyID(w.state.cfg.MerchantKeyID))
		if err != nil {
			return MapVerificationError(err)
		}
		meta.digest = digest
	}
	raw := chk.WireJSON()
	if len(raw) == 0 {
		var err error
		raw, err = json.Marshal(chk)
		if err != nil {
			return fmt.Errorf("marshaling checkout: %w", err)
		}
		chk.SetWireJSON(raw)
	}
	return w.state.saveSession(ctx, chk.ID, raw, chk.Status, chk.Currency, chk.ExpiresAt, session, meta)
}

// checkoutSaveMeta derives the session-record financial and SKU metadata from
// the canonical typed checkout.
func checkoutSaveMeta(chk *schema.Checkout) (sessionSaveMeta, error) {
	terms := paymentTermsFromBlock(chk.Payment)
	resolvedTerms, err := payment.ResolvePaymentTerms(chk.Totals, terms, chk.Currency)
	if err != nil {
		return sessionSaveMeta{}, MapVerificationError(fmt.Errorf("%w: %w", ErrInvalidCheckoutJSON, err))
	}
	return sessionSaveMeta{
		totalAmount:      resolvedTerms.FullTotal,
		authorizedAmount: resolvedTerms.AuthorizedAmount,
		paymentTerms:     terms,
		hasTotalAmount:   true,
		hasPaymentTerms:  true,
		lineItemSKUs:     extractLineItemSKUsFromSchema(chk.LineItems),
		hasLineItemSKUs:  true,
	}, nil
}

var _ transport.CheckoutWireFinalizer = (*wrappedCheckoutService)(nil)

// FinalizeCheckoutWire implements [transport.CheckoutWireFinalizer]. When the
// typed transport adapter down-converts an AP2 checkout to a non-canonical wire
// version (e.g. via transport.WithLegacyCodecs), the detached
// ap2.merchant_authorization signed inside the service call covers the
// canonical encoding rather than the bytes actually served. This hook re-signs
// JCS(raw without "ap2") over the exact versioned wire JSON and replaces the
// stored session CheckoutHash with that digest so completion verification
// binds to what the agent saw.
func (w *wrappedCheckoutService) FinalizeCheckoutWire(ctx context.Context, op, specVersion string, chk *schema.Checkout, raw []byte, session *negotiate.NegotiatedSession) ([]byte, error) {
	if specVersion == "" || specVersion == schema.SpecVersion || chk == nil || len(raw) == 0 {
		return raw, nil
	}
	switch op {
	case transport.OpCreateCheckout, transport.OpGetCheckout, transport.OpUpdateCheckout:
	case transport.OpCompleteCheckout:
		if chk.Status != "complete_in_progress" {
			return raw, nil
		}
	default:
		// Complete (terminal) / cancel responses are not re-signed by signAndSaveCheckout.
		return raw, nil
	}
	if session == nil {
		session = sessionFromCtx(ctx)
	}
	if !isAP2Session(session) {
		return raw, nil
	}
	meta, err := checkoutSaveMeta(chk)
	if err != nil {
		return nil, err
	}
	out := raw
	if w.state.cachedSigner != nil {
		signed, sig, digest, err := signCheckoutRawWithDigest(w.state.cachedSigner, raw, nil, false, WithKeyID(w.state.cfg.MerchantKeyID))
		if err != nil {
			return nil, MapVerificationError(err)
		}
		var block AP2CheckoutBlock
		if existing, ok, err := ExtractAP2Block(chk); err == nil && ok {
			block = *existing
		}
		block.MerchantAuthorization = sig
		if err := schema.EncodeExtension(&chk.Extensions, AP2BlockKey, block); err != nil {
			return nil, err
		}
		out = signed
		meta.digest = digest
	}
	if err := w.state.saveSession(ctx, chk.ID, out, chk.Status, chk.Currency, chk.ExpiresAt, session, meta); err != nil {
		return nil, err
	}
	return out, nil
}

// WrapEnvelopeHandler wraps a raw [transport.EnvelopeHandler] (such as a proxy
// upstream forwarder) with AP2 detached authorization signing, fast-path
// completion verification, two-phase [RedemptionStore] reservation, and
// raw-JSON receipt splicing. Non-checkout operations and non-AP2 sessions pass
// through untouched, while unsolicited "ap2" blocks are rejected with
// [ErrAP2NotNegotiated].
func WrapEnvelopeHandler(h transport.EnvelopeHandler, cfg CheckoutMiddlewareConfig) (transport.EnvelopeHandler, error) {
	if h == nil {
		return nil, fmt.Errorf("%w: nil envelope handler", transport.ErrInvalidRequest)
	}
	state, err := newMiddlewareState(cfg)
	if err != nil {
		return nil, err
	}
	return &wrappedEnvelopeHandler{
		next:  h,
		state: state,
	}, nil
}

type wrappedEnvelopeHandler struct {
	next  transport.EnvelopeHandler
	state *middlewareState
}

func (w *wrappedEnvelopeHandler) HandleEnvelope(ctx context.Context, env *transport.OperationEnvelope) (*transport.RawCallResult, error) {
	if env == nil {
		return nil, fmt.Errorf("%w: nil operation envelope", transport.ErrInvalidRequest)
	}
	op := cmp.Or(env.Operation, env.Meta.Operation)
	if !isCheckoutOp(op) {
		return w.next.HandleEnvelope(ctx, env)
	}

	session := env.Session
	if session == nil {
		session = sessionFromCtx(ctx)
	}

	checkoutID := cmp.Or(env.ResourceID, env.Meta.ResourceID)
	var pre completionPrecheck
	switch op {
	case transport.OpCompleteCheckout:
		pre = w.state.lookupSessionAndTrustAnchors(ctx, checkoutID, session, env.Meta)
		if pre.lookupErr != nil {
			return nil, MapVerificationError(pre.lookupErr)
		}
		if err := negotiate.EnforceSessionLock(previousSessionFromRecord(pre.rec, pre.found), session); err != nil {
			return nil, MapVerificationError(err)
		}
	case transport.OpGetCheckout, transport.OpUpdateCheckout:
		rec, found, lErr := w.state.lookupSession(ctx, checkoutID)
		if lErr != nil {
			return nil, MapVerificationError(lErr)
		}
		if err := negotiate.EnforceSessionLock(previousSessionFromRecord(rec, found), session); err != nil {
			return nil, MapVerificationError(err)
		}
		if op == transport.OpUpdateCheckout && found && isSessionCompleteInProgress(rec) {
			return nil, fmt.Errorf("%w: checkout %q is complete_in_progress and cannot be modified", transport.ErrConflict, checkoutID)
		}
	}

	if !isAP2Session(session) {
		if rawHasAP2(env.RawRequest) {
			return nil, MapVerificationError(fmt.Errorf("%w: unsolicited ap2 block on %s", ErrAP2NotNegotiated, op))
		}
		return w.next.HandleEnvelope(ctx, env)
	}

	switch op {
	case transport.OpCreateCheckout, transport.OpUpdateCheckout:
		res, err := w.next.HandleEnvelope(ctx, env)
		if err != nil {
			return nil, err
		}
		if res == nil || res.StatusCode >= http.StatusBadRequest || res.Recoverable != nil || len(bytes.TrimSpace(res.RawBody)) == 0 {
			return res, nil
		}
		topEnv, err := schema.ParseOrderedTopLevelEnvelope(res.RawBody)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrInvalidCheckoutJSON, err)
		}
		if err := w.spliceUCPAndSignRaw(ctx, checkoutID, res, topEnv, session); err != nil {
			return nil, err
		}
		return res, nil

	case transport.OpGetCheckout:
		res, err := w.next.HandleEnvelope(ctx, env)
		if err != nil {
			return nil, err
		}
		if res == nil || res.StatusCode >= http.StatusBadRequest || res.Recoverable != nil || len(bytes.TrimSpace(res.RawBody)) == 0 {
			return res, nil
		}
		topEnv, err := schema.ParseOrderedTopLevelEnvelope(res.RawBody)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrInvalidCheckoutJSON, err)
		}
		resolvedID := cmp.Or(envelopeStringField(topEnv, "id"), checkoutID)
		st := envelopeStringField(topEnv, "status")
		if _, ok := w.state.peekPendingLease(resolvedID); ok {
			switch st {
			case "completed":
				if popped, ok := w.state.popPendingLease(resolvedID); ok {
					commitCtx, cancelCommit := detachedCommitContext(ctx)
					defer cancelCommit()
					if err := popped.lease.Commit(commitCtx); err != nil {
						return nil, MapVerificationError(err)
					}
					if err := w.state.deleteSessionWhile(commitCtx, resolvedID, func() error {
						return w.finalizeCompletedRaw(ctx, resolvedID, res, topEnv, session, popped.summary)
					}); err != nil {
						return nil, err
					}
					return res, nil
				}
			case "incomplete", "canceled", "requires_escalation":
				w.state.releasePendingLease(context.WithoutCancel(ctx), resolvedID)
				if st == "canceled" {
					w.state.deleteSession(context.WithoutCancel(ctx), resolvedID)
				}
			}
		}
		if err := w.spliceUCPAndSignRaw(ctx, resolvedID, res, topEnv, session); err != nil {
			return nil, err
		}
		return res, nil

	case transport.OpCompleteCheckout:
		return w.handleCompleteEnvelope(ctx, env, session, pre)

	case transport.OpCancelCheckout:
		res, err := w.next.HandleEnvelope(ctx, env)
		if err != nil {
			return nil, err
		}
		if res != nil && res.StatusCode < http.StatusBadRequest {
			w.state.releasePendingLease(context.WithoutCancel(ctx), checkoutID)
			w.state.deleteSession(ctx, checkoutID)
		}
		return res, nil

	default:
		return w.next.HandleEnvelope(ctx, env)
	}
}

func stripUnnegotiatedActionsEnvelope(env *schema.TopLevelEnvelope, headers http.Header, session *negotiate.NegotiatedSession) bool {
	if env == nil || (session != nil && session.HasCapability(schema.PaymentAuthenticationExtensionID)) {
		return false
	}
	if !env.Delete("actions") {
		return false
	}
	clearInvalidatedHeaders(headers)
	return true
}

func (w *wrappedEnvelopeHandler) spliceUCPAndSignRaw(ctx context.Context, resourceID string, res *transport.RawCallResult, topEnv *schema.TopLevelEnvelope, session *negotiate.NegotiatedSession) error {
	if topEnv == nil {
		var err error
		topEnv, err = schema.ParseOrderedTopLevelEnvelope(res.RawBody)
		if err != nil {
			return fmt.Errorf("%w: %w", ErrInvalidCheckoutJSON, err)
		}
	}
	stripUnnegotiatedActionsEnvelope(topEnv, res.Headers, session)

	checkoutID := cmp.Or(envelopeStringField(topEnv, "id"), resourceID)
	status := envelopeStringField(topEnv, "status")
	currency := envelopeStringField(topEnv, "currency")
	expiresAt := envelopeStringField(topEnv, "expires_at")
	rawTotals, _ := topEnv.Get("totals")
	rawPayment, _ := topEnv.Get("payment")
	rawLineItems, _ := topEnv.Get("line_items")
	rawTotal, rawAuth, rawTerms, termsErr := extractCheckoutAmountsFromRaw(rawTotals, rawPayment, currency)
	if termsErr != nil {
		return MapVerificationError(fmt.Errorf("%w: %w", ErrInvalidCheckoutJSON, termsErr))
	}
	meta := sessionSaveMeta{
		totalAmount:      rawTotal,
		authorizedAmount: rawAuth,
		paymentTerms:     rawTerms,
		hasTotalAmount:   true,
		hasPaymentTerms:  true,
		lineItemSKUs:     extractLineItemSKUsFromRaw(rawLineItems),
		hasLineItemSKUs:  true,
	}

	if session != nil && !envelopeHasNonNullKey(topEnv, "ucp") {
		ucpBytes, err := json.Marshal(session.ToUCPMeta(checkoutID))
		if err != nil {
			return fmt.Errorf("marshaling ucp metadata: %w", err)
		}
		topEnv.SetRaw("ucp", ucpBytes)
		clearInvalidatedHeaders(res.Headers)
	}

	rawBody := res.RawBody
	if w.state.cachedSigner != nil {
		signed, _, digest, err := signCheckoutEnvelopeWithDigest(w.state.cachedSigner, topEnv, rawBody, !topEnv.Dirty(), nil, false, WithKeyID(w.state.cfg.MerchantKeyID))
		if err != nil {
			return MapVerificationError(err)
		}
		rawBody = signed
		meta.digest = digest
		clearInvalidatedHeaders(res.Headers)
	} else if topEnv.Dirty() {
		updated, err := topEnv.Bytes()
		if err != nil {
			return fmt.Errorf("encoding checkout JSON: %w", err)
		}
		rawBody = updated
	}

	res.RawBody = rawBody
	res.CheckoutMeta = &transport.PrecomputedCheckoutMeta{
		CheckoutHash:     meta.digest,
		TotalAmount:      meta.totalAmount,
		AuthorizedAmount: meta.authorizedAmount,
		PaymentTerms:     meta.paymentTerms,
		HasAmounts:       meta.hasTotalAmount && meta.hasPaymentTerms,
		LineItemSKUs:     meta.lineItemSKUs,
		HasLineItemSKUs:  meta.hasLineItemSKUs,
	}
	if w.state.cfg.DeferEnvelopeSessionPersistence {
		return nil
	}
	return w.state.saveSession(ctx, checkoutID, rawBody, status, currency, expiresAt, session, meta)
}

func (w *wrappedEnvelopeHandler) handleCompleteEnvelope(ctx context.Context, env *transport.OperationEnvelope, session *negotiate.NegotiatedSession, pre completionPrecheck) (*transport.RawCallResult, error) {
	checkoutID := cmp.Or(env.ResourceID, env.Meta.ResourceID)
	rec, found := pre.rec, pre.found
	if found && isSessionCompleteInProgress(rec) {
		return nil, fmt.Errorf("%w: checkout %q is complete_in_progress and cannot be re-completed", transport.ErrConflict, checkoutID)
	}
	if (w.state.cfg.CheckoutSessionStore != nil || w.state.cfg.CheckoutStateResolver != nil) &&
		(!found || strings.TrimSpace(rec.CheckoutHash) == "" || strings.TrimSpace(rec.Currency) == "") {
		return nil, MapVerificationError(fmt.Errorf("%w: missing or incomplete checkout session binding for %q", verify.ErrMissingCheckoutBinding, checkoutID))
	}

	expectedTotal, expectedCommitment := expectedMoneyFromSessionRecord(rec, found)

	if pre.anchorErr != nil {
		return nil, MapVerificationError(pre.anchorErr)
	}
	userKey, agentKey := pre.userKey, pre.agentKey

	var merchPub crypto.PublicKey
	if w.state.cachedSigner != nil {
		merchPub = w.state.cachedSigner.Public()
	}
	in := CompletionInput{
		PreviousSession:               previousSessionFromRecord(rec, found),
		CurrentSession:                session,
		CompleteRequestPayload:        env.RawRequest,
		ExpectedCheckoutDigest:        rec.CheckoutHash,
		ExpectedTotal:                 expectedTotal,
		ExpectedCommitmentTotal:       expectedCommitment,
		PaymentTerms:                  rec.PaymentTerms,
		ExpectedSKUs:                  rec.LineItemSKUs,
		UserPublicKey:                 userKey,
		AgentPublicKey:                agentKey,
		MerchantPublicKey:             merchPub,
		MerchantProfile:               w.state.cfg.MerchantProfile,
		MerchantKeyResolver:           w.state.cfg.MerchantKeyResolver,
		CredentialProviderPublicKey:   w.state.cfg.CredentialProviderPublicKey,
		VerifyPaymentMandateInProcess: w.state.cfg.VerifyPaymentMandateInProcess,
		AllowLegacyAP2PaymentMandate:  w.state.cfg.AllowLegacyAP2PaymentMandate,
		ExpectedMerchantID:            w.state.cfg.ExpectedMerchantID,
		ExpectedAudience:              w.state.cfg.ExpectedAudience,
		ExpectedNonce:                 cmp.Or(w.state.cfg.VerifyOptions.ExpectedNonce, checkoutID),
		VerifyOptions:                 w.state.cfg.VerifyOptions,
		Telemetry:                     w.state.cfg.Telemetry,
	}
	summary, resolvedBlock, blockAttempted, err := verifyCompletionInternal(ctx, in)
	if err != nil {
		mapped := MapVerificationError(err)
		if w.state.cfg.EmitRejectionReceipts && w.state.cachedSigner != nil {
			blk := resolvedBlock
			if blk == nil && !blockAttempted {
				blk, _ = resolveCompletionAP2Block(in)
			}
			if blk != nil && blk.CheckoutMandate != "" {
				mapped = WrapRejectionError(mapped, w.state.cachedSigner, w.state.cfg.MerchantKeyID, w.state.tenantID(), blk.CheckoutMandate, err, w.state.now())
			}
		}
		return nil, mapped
	}

	var leaseExpiresAt time.Time
	if found {
		leaseExpiresAt = rec.ExpiresAt
	}
	lease, err := w.state.reserveRedemption(ctx, summary, leaseExpiresAt)
	if err != nil {
		return nil, err
	}

	res, err := w.next.HandleEnvelope(ctx, env)
	if err != nil {
		_ = lease.Release(context.WithoutCancel(ctx))
		return nil, err
	}
	if res == nil {
		_ = lease.Release(context.WithoutCancel(ctx))
		return nil, fmt.Errorf("%w: nil envelope result", transport.ErrInvalidRequest)
	}
	if res.StatusCode >= http.StatusBadRequest || res.Recoverable != nil {
		_ = lease.Release(context.WithoutCancel(ctx))
		return res, nil
	}
	var topEnv *schema.TopLevelEnvelope
	if len(bytes.TrimSpace(res.RawBody)) > 0 {
		topEnv, err = schema.ParseOrderedTopLevelEnvelope(res.RawBody)
		if err != nil {
			_ = lease.Release(context.WithoutCancel(ctx))
			return nil, fmt.Errorf("%w: %w", ErrInvalidCheckoutJSON, err)
		}
	}
	st := envelopeStringField(topEnv, "status")
	if statusRequiresAction(st) {
		_ = lease.Release(context.WithoutCancel(ctx))
		return res, nil
	}
	resolvedID := cmp.Or(envelopeStringField(topEnv, "id"), checkoutID)
	if st == "complete_in_progress" {
		if err := w.state.holdPendingLease(ctx, resolvedID, lease, summary, w.state.now().Add(w.state.leaseTTLForExpiry(leaseExpiresAt))); err != nil {
			_ = lease.Release(context.WithoutCancel(ctx))
			return nil, MapVerificationError(err)
		}
		if err := w.spliceUCPAndSignRaw(ctx, resolvedID, res, topEnv, session); err != nil {
			w.state.releasePendingLease(context.WithoutCancel(ctx), resolvedID)
			return nil, err
		}
		return res, nil
	}
	if st == "canceled" {
		_ = lease.Release(context.WithoutCancel(ctx))
		w.state.deleteSession(context.WithoutCancel(ctx), resolvedID)
		return res, nil
	}

	commitCtx, cancelCommit := detachedCommitContext(ctx)
	defer cancelCommit()
	if err := lease.Commit(commitCtx); err != nil {
		return nil, MapVerificationError(err)
	}
	if err := w.state.deleteSessionWhile(commitCtx, resolvedID, func() error {
		return w.finalizeCompletedRaw(ctx, resolvedID, res, topEnv, session, summary)
	}); err != nil {
		return nil, err
	}
	return res, nil
}

func (w *wrappedEnvelopeHandler) finalizeCompletedRaw(ctx context.Context, checkoutID string, res *transport.RawCallResult, topEnv *schema.TopLevelEnvelope, session *negotiate.NegotiatedSession, summary *VerifiedSummary) error {
	if len(bytes.TrimSpace(res.RawBody)) == 0 {
		return nil
	}
	if topEnv == nil {
		var err error
		topEnv, err = schema.ParseOrderedTopLevelEnvelope(res.RawBody)
		if err != nil {
			return fmt.Errorf("%w: %w", ErrInvalidCheckoutJSON, err)
		}
	}
	stripUnnegotiatedActionsEnvelope(topEnv, res.Headers, session)

	resolvedID := cmp.Or(envelopeStringField(topEnv, "id"), checkoutID)
	if session != nil && !envelopeHasNonNullKey(topEnv, "ucp") {
		if ucpBytes, mErr := json.Marshal(session.ToUCPMeta(resolvedID)); mErr == nil {
			topEnv.SetRaw("ucp", ucpBytes)
			clearInvalidatedHeaders(res.Headers)
		}
	}

	rawBody := res.RawBody
	rawFresh := !topEnv.Dirty()

	if w.state.cfg.IssueReceipts != nil {
		if !rawFresh {
			var err error
			rawBody, err = topEnv.Bytes()
			if err != nil {
				return fmt.Errorf("encoding checkout JSON for receipt issuance: %w", err)
			}
			res.RawBody = rawBody
			rawFresh = true
		}
		chkRcpt, payRcpt, err := w.state.cfg.IssueReceipts(ctx, rawBody, summary)
		if err != nil {
			return MapVerificationError(err)
		}
		if chkRcpt != "" || payRcpt != "" {
			if err := attachReceiptsToEnvelope(topEnv, chkRcpt, payRcpt); err != nil {
				return MapVerificationError(err)
			}
			clearInvalidatedHeaders(res.Headers)
			rawFresh = false
		}
	}

	if w.state.cachedSigner != nil {
		signed, _, _, sErr := signCheckoutEnvelopeWithDigest(w.state.cachedSigner, topEnv, rawBody, rawFresh, nil, false, WithKeyID(w.state.cfg.MerchantKeyID))
		if sErr != nil {
			return MapVerificationError(sErr)
		}
		res.RawBody = signed
		clearInvalidatedHeaders(res.Headers)
		return nil
	}

	if !rawFresh {
		updated, err := topEnv.Bytes()
		if err != nil {
			return fmt.Errorf("encoding completed checkout JSON: %w", err)
		}
		res.RawBody = updated
	}
	return nil
}

func sessionFromCtx(ctx context.Context) *negotiate.NegotiatedSession {
	call, ok := transport.CallFromContext(ctx)
	if !ok {
		return nil
	}
	return call.Session
}

func requestMetaFromCtx(ctx context.Context, op, resourceID string) transport.RequestMeta {
	meta := transport.RequestMeta{
		Operation:  op,
		ResourceID: resourceID,
	}
	if call, ok := transport.CallFromContext(ctx); ok {
		meta.Transport = call.Transport
		meta.AgentProfileURL = call.AgentProfileURL
		meta.IdempotencyKey = call.IdempotencyKey
	}
	return meta
}

func isCheckoutOp(op string) bool {
	switch op {
	case transport.OpCreateCheckout,
		transport.OpGetCheckout,
		transport.OpUpdateCheckout,
		transport.OpCompleteCheckout,
		transport.OpCancelCheckout:
		return true
	default:
		return false
	}
}

func hasAP2InExtensions(ext map[string]json.RawMessage) bool {
	raw, ok := ext[AP2BlockKey]
	return ok && isNonNullJSON(raw)
}

func completeRequestHasAP2(req *schema.CompleteCheckoutRequest) bool {
	if req == nil {
		return false
	}
	if hasAP2InExtensions(req.Extensions) {
		return true
	}
	if req.PaymentData != nil && hasAP2InExtensions(req.PaymentData.Extensions) {
		return true
	}
	for i := range req.Instruments {
		if hasAP2InExtensions(req.Instruments[i].Extensions) {
			return true
		}
	}
	if req.Payment != nil {
		for i := range req.Payment.Instruments {
			if hasAP2InExtensions(req.Payment.Instruments[i].Extensions) {
				return true
			}
		}
	}
	return false
}

func rawHasAP2(raw []byte) bool {
	if len(bytes.TrimSpace(raw)) == 0 {
		return false
	}
	top, err := schema.ParseTopLevelEnvelope(raw)
	if err != nil {
		return false
	}
	if hasNonNullKey(top, AP2BlockKey) {
		return true
	}
	if rawPD, ok := top["payment_data"]; ok && isObjectJSON(rawPD) {
		if pdTop, err := schema.ParseTopLevelEnvelope(rawPD); err == nil && hasNonNullKey(pdTop, AP2BlockKey) {
			return true
		}
	}
	if rawInsts, ok := top["instruments"]; ok && rawArrayHasAP2(rawInsts) {
		return true
	}
	if rawPay, ok := top["payment"]; ok && isObjectJSON(rawPay) {
		if payTop, err := schema.ParseTopLevelEnvelope(rawPay); err == nil {
			if rawInsts, has := payTop["instruments"]; has && rawArrayHasAP2(rawInsts) {
				return true
			}
		}
	}
	return false
}

func rawArrayHasAP2(raw json.RawMessage) bool {
	if !isNonNullJSON(raw) {
		return false
	}
	var arr []json.RawMessage
	if err := json.Unmarshal(raw, &arr); err != nil {
		return false
	}
	for _, elem := range arr {
		if isObjectJSON(elem) {
			if objTop, err := schema.ParseTopLevelEnvelope(elem); err == nil && hasNonNullKey(objTop, AP2BlockKey) {
				return true
			}
		}
	}
	return false
}

func envelopeStringField(env *schema.TopLevelEnvelope, key string) string {
	if env == nil {
		return ""
	}
	raw, ok := env.Get(key)
	if !ok {
		return ""
	}
	return decodeJSONString(raw)
}

func envelopeHasNonNullKey(env *schema.TopLevelEnvelope, key string) bool {
	if env == nil {
		return false
	}
	raw, ok := env.Get(key)
	return ok && isNonNullJSON(raw)
}

func statusRequiresAction(st string) bool {
	return st == "requires_escalation" || st == "incomplete"
}

func expectedMoneyFromSessionRecord(rec transport.CheckoutSessionRecord, found bool) (expectedTotal, expectedCommitment *mandate.Amount) {
	if !found || rec.Currency == "" {
		return nil, nil
	}
	authAmt := rec.AuthorizedAmount
	if authAmt == 0 {
		authAmt = rec.TotalAmount
	}
	expectedTotal = &mandate.Amount{
		Amount:   authAmt,
		Currency: rec.Currency,
	}
	if rec.TotalAmount > 0 {
		expectedCommitment = &mandate.Amount{
			Amount:   rec.TotalAmount,
			Currency: rec.Currency,
		}
	}
	return expectedTotal, expectedCommitment
}

func extractCheckoutAmountsFromRaw(rawTotals, rawPayment json.RawMessage, currency string) (totalAmount int64, authorizedAmount int64, terms *schema.PaymentTerms, err error) {
	var totals []schema.Total
	if isNonNullJSON(rawTotals) {
		if uErr := json.Unmarshal(rawTotals, &totals); uErr != nil {
			return 0, 0, nil, fmt.Errorf("invalid checkout totals JSON: %w", uErr)
		}
	}
	if isNonNullJSON(rawPayment) {
		var pb schema.PaymentBlock
		if uErr := json.Unmarshal(rawPayment, &pb); uErr != nil {
			return 0, 0, nil, fmt.Errorf("invalid checkout payment JSON: %w", uErr)
		}
		if pb.Terms != nil {
			terms = pb.Terms
		}
	}
	res, err := payment.ResolvePaymentTerms(totals, terms, currency)
	if err != nil {
		return 0, 0, nil, err
	}
	return res.FullTotal, res.AuthorizedAmount, terms, nil
}

func resolveCompletionFinancials(in CompletionInput) (expectedTotal *mandate.Amount, commitmentTotal *mandate.Amount, effectiveTerms *schema.PaymentTerms, err error) {
	var totals []schema.Total
	var currency string
	var chkTerms *schema.PaymentTerms

	if in.Checkout != nil {
		totals = in.Checkout.Totals
		currency = in.Checkout.Currency
		chkTerms = paymentTermsFromBlock(in.Checkout.Payment)
	} else if len(bytes.TrimSpace(in.CheckoutPayload)) > 0 {
		if top, pErr := schema.ParseTopLevelEnvelope(in.CheckoutPayload); pErr == nil {
			currency = decodeJSONString(top["currency"])
			if rawTotals, ok := top["totals"]; ok && isNonNullJSON(rawTotals) {
				_ = json.Unmarshal(rawTotals, &totals)
			}
			if rawPay, ok := top["payment"]; ok && isNonNullJSON(rawPay) {
				var pb schema.PaymentBlock
				if uErr := json.Unmarshal(rawPay, &pb); uErr == nil {
					chkTerms = pb.Terms
				}
			}
		}
	}

	if chkTerms != nil && in.PaymentTerms != nil && !paymentTermsEqual(chkTerms, in.PaymentTerms) {
		return nil, nil, nil, fmt.Errorf("%w: checkout payment.terms does not match session payment terms", verify.ErrCheckoutDigestMismatch)
	}
	effectiveTerms = chkTerms
	if effectiveTerms == nil {
		effectiveTerms = in.PaymentTerms
	}

	fullTotal, hasTotal := findTotalEntry(totals)
	if hasTotal && currency != "" {
		derivedCommitment := &mandate.Amount{Amount: fullTotal, Currency: currency}
		if in.ExpectedCommitmentTotal != nil && *in.ExpectedCommitmentTotal != *derivedCommitment {
			return nil, nil, nil, fmt.Errorf(
				"%w: checkout total commitment %d %s != expected %d %s",
				verify.ErrCheckoutDigestMismatch,
				derivedCommitment.Amount, derivedCommitment.Currency,
				in.ExpectedCommitmentTotal.Amount, in.ExpectedCommitmentTotal.Currency,
			)
		}
		if effectiveTerms != nil {
			res, rErr := payment.ResolvePaymentTerms(totals, effectiveTerms, currency)
			if rErr != nil {
				return nil, nil, nil, fmt.Errorf("%w: %w", verify.ErrPaymentBindingMismatch, rErr)
			}
			derivedAuthorized := &mandate.Amount{Amount: res.AuthorizedAmount, Currency: currency}
			if in.ExpectedTotal != nil && *in.ExpectedTotal != *derivedAuthorized {
				return nil, nil, nil, fmt.Errorf(
					"%w: expected authorized amount %d %s != payment terms due_now %d %s",
					verify.ErrPaymentBindingMismatch,
					in.ExpectedTotal.Amount, in.ExpectedTotal.Currency,
					derivedAuthorized.Amount, derivedAuthorized.Currency,
				)
			}
			return derivedAuthorized, derivedCommitment, effectiveTerms, nil
		}
		if in.ExpectedTotal == nil {
			return derivedCommitment, derivedCommitment, nil, nil
		}
		return in.ExpectedTotal, derivedCommitment, nil, nil
	}

	if effectiveTerms != nil && in.ExpectedCommitmentTotal != nil {
		synthTotals := []schema.Total{{Type: "total", Amount: in.ExpectedCommitmentTotal.Amount}}
		res, rErr := payment.ResolvePaymentTerms(synthTotals, effectiveTerms, in.ExpectedCommitmentTotal.Currency)
		if rErr != nil {
			return nil, nil, nil, fmt.Errorf("%w: %w", verify.ErrPaymentBindingMismatch, rErr)
		}
		derivedAuthorized := &mandate.Amount{Amount: res.AuthorizedAmount, Currency: in.ExpectedCommitmentTotal.Currency}
		if in.ExpectedTotal != nil && *in.ExpectedTotal != *derivedAuthorized {
			return nil, nil, nil, fmt.Errorf(
				"%w: expected authorized amount %d %s != payment terms due_now %d %s",
				verify.ErrPaymentBindingMismatch,
				in.ExpectedTotal.Amount, in.ExpectedTotal.Currency,
				derivedAuthorized.Amount, derivedAuthorized.Currency,
			)
		}
		return derivedAuthorized, in.ExpectedCommitmentTotal, effectiveTerms, nil
	}

	commitmentTotal = in.ExpectedCommitmentTotal
	if commitmentTotal == nil {
		commitmentTotal = in.ExpectedTotal
	}
	return in.ExpectedTotal, commitmentTotal, effectiveTerms, nil
}

func paymentTermsEqual(a, b *schema.PaymentTerms) bool {
	if a == b {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	if a.Mode != b.Mode || a.DeferredUntil != b.DeferredUntil || a.ScheduleID != b.ScheduleID {
		return false
	}
	if !moneyPtrEqual(a.Deposit, b.Deposit) || !moneyPtrEqual(a.DueNow, b.DueNow) {
		return false
	}
	if len(a.Installments) != len(b.Installments) {
		return false
	}
	for i := range a.Installments {
		if a.Installments[i] != b.Installments[i] {
			return false
		}
	}
	return true
}

func moneyPtrEqual(a, b *schema.Money) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	return *a == *b
}

func verifyCompletionInstruments(in CompletionInput, parsedReq *parsedCompletionRequest, parseReqErr error, summary *VerifiedSummary, terms *schema.PaymentTerms) error {
	var instruments []schema.PaymentInstrument
	if in.CompleteRequest != nil {
		instruments = payment.ExtractCompletionInstruments(in.CompleteRequest)
	}
	if len(instruments) == 0 && len(bytes.TrimSpace(in.CompleteRequestPayload)) > 0 {
		if parseReqErr != nil {
			return fmt.Errorf("%w: decoding completion request instruments: %w", verify.ErrPaymentBindingMismatch, parseReqErr)
		}
		var req schema.CompleteCheckoutRequest
		if parsedReq != nil && parsedReq.top != nil {
			if rawInsts, ok := parsedReq.top.Get("instruments"); ok && isNonNullJSON(rawInsts) {
				if err := json.Unmarshal(rawInsts, &req.Instruments); err != nil {
					return fmt.Errorf("%w: decoding completion request instruments: %w", verify.ErrPaymentBindingMismatch, err)
				}
			}
			if rawPay, ok := parsedReq.top.Get("payment"); ok && isNonNullJSON(rawPay) {
				var pay schema.PaymentBlock
				if err := json.Unmarshal(rawPay, &pay); err != nil {
					return fmt.Errorf("%w: decoding completion request instruments: %w", verify.ErrPaymentBindingMismatch, err)
				}
				req.Payment = &pay
			}
			if rawPD, ok := parsedReq.top.Get("payment_data"); ok && isNonNullJSON(rawPD) {
				var pd schema.PaymentInstrument
				if err := json.Unmarshal(rawPD, &pd); err != nil {
					return fmt.Errorf("%w: decoding completion request instruments: %w", verify.ErrPaymentBindingMismatch, err)
				}
				req.PaymentData = &pd
			}
		}
		instruments = payment.ExtractCompletionInstruments(&req)
	}
	if len(instruments) == 0 {
		return nil
	}
	if err := payment.ValidateSplitInstruments(instruments, summary.Amount.Amount, summary.Amount.Currency, terms); err != nil {
		if errors.Is(err, payment.ErrRawPANDetected) {
			return err
		}
		return fmt.Errorf("%w: %w", verify.ErrPaymentBindingMismatch, err)
	}
	return nil
}

func isObjectJSON(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	return len(trimmed) > 0 && trimmed[0] == '{'
}

func isNonNullJSON(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	return len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("null"))
}

func hasNonNullKey(top map[string]json.RawMessage, key string) bool {
	v, ok := top[key]
	return ok && isNonNullJSON(v)
}

func decodeJSONString(raw json.RawMessage) string {
	if !isNonNullJSON(raw) {
		return ""
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return ""
	}
	return s
}

func extractLineItemSKUsFromSchema(items []schema.LineItem) []string {
	if len(items) == 0 {
		return nil
	}
	skus := make([]string, 0, len(items))
	for _, item := range items {
		sku, ok := extractSingleLineItemSKUFromSchema(item)
		if !ok {
			return nil
		}
		skus = append(skus, sku)
	}
	return skus
}

func extractSingleLineItemSKUFromSchema(item schema.LineItem) (string, bool) {
	sku := strings.TrimSpace(item.Item.ID)
	if sku == "" {
		if rawSKU, ok := item.Item.Extensions["sku"]; ok && isNonNullJSON(rawSKU) {
			var s string
			if err := json.Unmarshal(rawSKU, &s); err != nil || strings.TrimSpace(s) == "" {
				return "", false
			}
			sku = s
		}
	}
	if sku == "" {
		return "", false
	}
	if len(item.Extensions) == 0 {
		return sku, true
	}
	checkCandidate := func(raw json.RawMessage) bool {
		if !isNonNullJSON(raw) {
			return true
		}
		var s string
		if err := json.Unmarshal(raw, &s); err != nil || strings.TrimSpace(s) == "" {
			return false
		}
		return s == sku
	}
	if raw, ok := item.Extensions["sku"]; ok && !checkCandidate(raw) {
		return "", false
	}
	if raw, ok := item.Extensions["item_id"]; ok && !checkCandidate(raw) {
		return "", false
	}
	return sku, true
}

type lineItemRefSKUFields struct {
	ID  *string `json:"id"`
	SKU *string `json:"sku"`
}

type lineItemSKUFields struct {
	Item   *lineItemRefSKUFields `json:"item"`
	SKU    *string               `json:"sku"`
	ItemID *string               `json:"item_id"`
}

func extractLineItemSKUsFromRaw(rawLineItems json.RawMessage) []string {
	if !isNonNullJSON(rawLineItems) {
		return nil
	}
	var items []lineItemSKUFields
	if err := json.Unmarshal(rawLineItems, &items); err != nil || len(items) == 0 {
		return nil
	}
	skus := make([]string, 0, len(items))
	for i := range items {
		sku, ok := extractLineItemSKUFromFields(&items[i])
		if !ok {
			return nil
		}
		skus = append(skus, sku)
	}
	return skus
}

func extractSingleLineItemSKU(rawItem json.RawMessage) (string, bool) {
	var fields lineItemSKUFields
	if err := json.Unmarshal(rawItem, &fields); err != nil {
		return "", false
	}
	return extractLineItemSKUFromFields(&fields)
}

func extractLineItemSKUFromFields(fields *lineItemSKUFields) (string, bool) {
	var sku string
	hasSKU := false
	addCandidate := func(s *string) bool {
		if s == nil {
			return true
		}
		if strings.TrimSpace(*s) == "" {
			return false
		}
		if !hasSKU {
			sku = *s
			hasSKU = true
			return true
		}
		return *s == sku
	}
	if fields.Item != nil {
		if fields.Item.ID != nil {
			if !addCandidate(fields.Item.ID) {
				return "", false
			}
		} else if fields.Item.SKU != nil {
			if !addCandidate(fields.Item.SKU) {
				return "", false
			}
		}
	}
	if !addCandidate(fields.SKU) {
		return "", false
	}
	if !addCandidate(fields.ItemID) {
		return "", false
	}
	if !hasSKU {
		return "", false
	}
	return sku, true
}

func clearInvalidatedHeaders(h http.Header) {
	if h == nil {
		return
	}
	h.Del("Content-Length")
	h.Del("Content-Digest")
	h.Del("ETag")
}
