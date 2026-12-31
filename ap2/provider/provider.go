package provider

import (
	"context"
	"crypto"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"
	"unicode/utf8"

	"ap2.abcubed3.dev/jcs"
	"ap2.abcubed3.dev/mandate"
	"ap2.abcubed3.dev/receipt"
	"ap2.abcubed3.dev/telemetry"
	"ap2.abcubed3.dev/vdc"
	"ap2.abcubed3.dev/verify"
)

// TokenFormat selects how [CredentialProvider] serializes issued payment tokens.
type TokenFormat string

const (
	// TokenFormatCompositeJWS emits a signed compact JWS wrapping the scoped
	// token ID, payment_mandate_chain, transaction_id, and reference (default).
	TokenFormatCompositeJWS TokenFormat = "composite_jws"
	// TokenFormatOpaque emits an opaque vault TokenID requiring PaymentTokenStore lookup.
	TokenFormatOpaque TokenFormat = "opaque"

	// TypCompositePaymentToken is the JOSE typ header on composite JWS CP tokens.
	//nolint:gosec // JOSE media typ identifier, not a hardcoded secret.
	TypCompositePaymentToken = "ap2-payment-token+jwt"
)

// CompositePaymentToken models the claims inside a CP-signed composite payment token JWS.
type CompositePaymentToken struct {
	TokenID                string `json:"token_id"`
	ISS                    string `json:"iss,omitzero"`
	PaymentMandateChain    string `json:"payment_mandate_chain"`
	TransactionID          string `json:"transaction_id"`
	ClosedPaymentReference string `json:"closed_payment_reference"`
	IAT                    int64  `json:"iat"`
	EXP                    int64  `json:"exp"`
}

// CredentialProviderConfig configures [NewCredentialProvider].
type CredentialProviderConfig struct {
	Issuer             string
	Signer             crypto.Signer
	KeyID              string
	Store              PaymentTokenStore
	DefaultTokenFormat TokenFormat
	TokenTTL           time.Duration
	Clock              func() time.Time
	ChainVerifyBase    verify.ChainVerifyOptions
	Observer           telemetry.Observer
}

// CredentialProvider implements the AP2 v0.2 Credential Provider role.
type CredentialProvider struct {
	issuer   string
	signer   crypto.Signer
	keyID    string
	store    PaymentTokenStore
	tokenFmt TokenFormat
	tokenTTL time.Duration
	clock    func() time.Time
	baseOpts verify.ChainVerifyOptions
	observer telemetry.Observer
}

// NewCredentialProvider constructs a [CredentialProvider].
func NewCredentialProvider(cfg CredentialProviderConfig) (*CredentialProvider, error) {
	if cfg.Signer == nil {
		return nil, fmt.Errorf("%w: CredentialProvider Signer is required", ErrInvalidConfig)
	}
	if cfg.Issuer == "" {
		return nil, fmt.Errorf("%w: CredentialProvider Issuer is required", ErrInvalidConfig)
	}
	cached, err := vdc.NewCachedPublicKeySigner(cfg.Signer)
	if err != nil {
		return nil, err
	}
	clk := cfg.Clock
	if clk == nil {
		clk = func() time.Time { return time.Now().UTC() }
	}
	store := cfg.Store
	if store == nil {
		store = NewMemoryPaymentTokenStoreWithOptions(WithClock(clk))
	}
	tokenFmt := cfg.DefaultTokenFormat
	if tokenFmt == "" {
		tokenFmt = TokenFormatCompositeJWS
	}
	ttl := cfg.TokenTTL
	if ttl <= 0 {
		ttl = 10 * time.Minute
	}
	return &CredentialProvider{
		issuer:   cfg.Issuer,
		signer:   cached,
		keyID:    cfg.KeyID,
		store:    store,
		tokenFmt: tokenFmt,
		tokenTTL: ttl,
		clock:    clk,
		baseOpts: cfg.ChainVerifyBase,
		observer: telemetry.Safe(cfg.Observer),
	}, nil
}

// Store returns the underlying [PaymentTokenStore].
func (p *CredentialProvider) Store() PaymentTokenStore {
	return p.store
}

// PublicKey returns the Credential Provider's public signing key.
func (p *CredentialProvider) PublicKey() crypto.PublicKey {
	return p.signer.Public()
}

// IssueCredentialRequest configures a scoped CP payment credential request.
type IssueCredentialRequest struct {
	PaymentMandateChain      string
	ExpectedAudience         string
	ExpectedNonce            string
	ExpectedTransactionID    string
	ExpectedOpenCheckoutHash string
	TokenFormat              TokenFormat
}

// IssuedCredential holds the minted composite JWS or opaque token alongside the
// reserved transaction metadata and ClosedPaymentReference.
type IssuedCredential struct {
	Format                 TokenFormat
	Token                  string
	TokenID                string
	ClosedPaymentReference string
	TransactionID          string
	Amount                 mandate.Amount
	Payee                  mandate.Merchant
	ExpiresAt              time.Time
}

// IssuePaymentCredential verifies `req.PaymentMandateChain`, reserves budget
// atomically in [PaymentTokenStore], and returns a single-use scoped credential.
// If verification or budget reservation fails, a signed CP Rejection [receipt.PaymentReceipt]
// is returned whenever a valid Closed leaf mandate JWT exists to derive `reference`.
func (p *CredentialProvider) IssuePaymentCredential(ctx context.Context, req IssueCredentialRequest) (cred *IssuedCredential, rejectionReceipt string, err error) {
	if ctx == nil {
		ctx = context.Background()
	}
	start := p.clock()
	spanCtx, endRole := telemetry.StartRoleOp(ctx, p.observer, telemetry.RoleProvider, "issue_payment_credential")
	cred, rejectionReceipt, err = p.issuePaymentCredential(spanCtx, req)
	ev := telemetry.RoleEvent{
		Role:      telemetry.RoleProvider,
		Operation: "issue_payment_credential",
		VCT:       mandate.VCTOpenPaymentMandate,
		Outcome:   telemetry.OutcomeSuccess,
		Duration:  p.clock().Sub(start),
	}
	if err != nil {
		ev.Outcome = telemetry.OutcomeFailure
		ev.Err = err
		ev.ErrCode = verify.ErrorCode(err)
		if rejectionReceipt != "" {
			ev.ReceiptStatus = receipt.StatusError
		}
	}
	endRole(ev)
	return cred, rejectionReceipt, err
}

func (p *CredentialProvider) issuePaymentCredential(ctx context.Context, req IssueCredentialRequest) (cred *IssuedCredential, rejectionReceipt string, err error) {
	now := p.clock()
	opts := p.baseOpts
	opts.Clock = func() time.Time { return now }
	if req.ExpectedAudience != "" {
		opts.ExpectedAudience = req.ExpectedAudience
	}
	if req.ExpectedNonce != "" {
		opts.ExpectedNonce = req.ExpectedNonce
	}
	if req.ExpectedTransactionID != "" {
		opts.ExpectedTransactionID = req.ExpectedTransactionID
	}
	if req.ExpectedOpenCheckoutHash != "" {
		opts.ExpectedOpenCheckoutHash = req.ExpectedOpenCheckoutHash
	}

	session, vErr := verify.ParseAndVerifyPaymentChain(ctx, req.PaymentMandateChain, opts)
	if vErr != nil {
		rej := p.trySignRejectionReceipt(req.PaymentMandateChain, "", mapVerificationErrorToReceiptCode(vErr), vErr.Error(), now)
		return nil, rej, vErr
	}

	budgetKey := session.BudgetKey()
	closedRef := session.ClosedPaymentReference()
	pastSpend, uses, lastUsed, err := p.store.CommittedAndReservedSpend(ctx, budgetKey)
	if err != nil {
		session.Abort(err)
		rej := p.trySignRejectionReceipt(req.PaymentMandateChain, closedRef, receipt.ErrCodeInvalidCredential, err.Error(), now)
		return nil, rej, err
	}

	usage := &verify.MandateUsageContext{
		PastSpend:  pastSpend,
		TotalUses:  uses,
		LastUsedAt: lastUsed,
		Now:        now,
		Location:   opts.Location,
		ClockSkew:  max(opts.ClockSkew, 0),
	}
	verified, evalErr := session.Finalize(verify.PaymentFinalizeOptions{
		Usage: usage,
	})
	if evalErr != nil {
		rej := p.trySignRejectionReceipt(req.PaymentMandateChain, closedRef, mapVerificationErrorToReceiptCode(evalErr), evalErr.Error(), now)
		return nil, rej, evalErr
	}

	var budgetCur string
	var budgetMax int64
	var hasBudget bool
	var maxOccurrences *int64
	var recurrenceFrequency string
	payCur := verified.ClosedMandate.PaymentAmount.Currency
	for _, opm := range verified.OpenMandates {
		for _, c := range opm.TypedConstraints {
			switch tc := c.(type) {
			case mandate.PaymentBudgetConstraint:
				if tc.Currency != "" && payCur != "" && tc.Currency != payCur {
					continue
				}
				if !hasBudget || tc.Max < budgetMax {
					budgetMax = tc.Max
					budgetCur = tc.Currency
					hasBudget = true
				}
			case mandate.PaymentAgentRecurrenceConstraint:
				if tc.MaxOccurrences != nil && (maxOccurrences == nil || *tc.MaxOccurrences < *maxOccurrences) {
					v := *tc.MaxOccurrences
					maxOccurrences = &v
				}
				if tc.Frequency != "" && tc.Frequency != mandate.FrequencyOnDemand {
					if recurrenceFrequency == "" || recurrenceFrequencyRank(tc.Frequency) > recurrenceFrequencyRank(recurrenceFrequency) {
						recurrenceFrequency = tc.Frequency
					}
				}
			}
		}
	}

	exp := now.Add(p.tokenTTL)
	if verified.ClosedMandate.EXP > 0 {
		mandateExp := time.Unix(verified.ClosedMandate.EXP, 0).UTC()
		if mandateExp.Before(exp) {
			exp = mandateExp
		}
	}
	if !exp.After(now) {
		rej := p.trySignRejectionReceipt(req.PaymentMandateChain, closedRef, receipt.ErrCodeInvalidMandate, verify.ErrExpired.Error(), now)
		return nil, rej, verify.ErrExpired
	}
	if verified.ClosedMandate.ExecutionDate != "" {
		execTime, parseErr := parseExecutionDate(verified.ClosedMandate.ExecutionDate)
		if parseErr != nil {
			execErr := fmt.Errorf("%w: invalid execution_date: %w", verify.ErrInvalidMandate, parseErr)
			rej := p.trySignRejectionReceipt(req.PaymentMandateChain, closedRef, receipt.ErrCodeInvalidMandate, execErr.Error(), now)
			return nil, rej, execErr
		}
		skew := max(opts.ClockSkew, 0)
		if execTime.After(exp.Add(skew)) {
			execErr := fmt.Errorf("%w: execution_date %s exceeds credential expires_at %s", verify.ErrNotYetValid, execTime.Format(time.RFC3339), exp.Format(time.RFC3339))
			rej := p.trySignRejectionReceipt(req.PaymentMandateChain, closedRef, mapVerificationErrorToReceiptCode(execErr), execErr.Error(), now)
			return nil, rej, execErr
		}
	}

	reserveReq := BudgetReserveRequest{
		Record: TokenRecord{
			ClosedPaymentReference: verified.ClosedPaymentReference,
			TransactionID:          verified.ClosedMandate.TransactionID,
			BudgetKey:              budgetKey,
			Payee:                  verified.ClosedMandate.Payee,
			Amount:                 verified.ClosedMandate.PaymentAmount,
			PaymentMandateChain:    req.PaymentMandateChain,
			IssuedAt:               now,
			ExpiresAt:              exp,
		},
		BudgetCurrency:      budgetCur,
		BudgetMax:           budgetMax,
		RecurrenceFrequency: recurrenceFrequency,
		RecurrenceLocation:  opts.Location,
	}

	var rec TokenRecord
	var rErr error
	recurrenceEnforced := false
	if rs, ok := p.store.(RecurrencePaymentTokenStore); ok {
		rec, rErr = rs.ReserveWithRecurrence(ctx, reserveReq, maxOccurrences, now)
		recurrenceEnforced = true
	} else {
		rec, rErr = p.store.Reserve(ctx, reserveReq, now)
	}
	if rErr != nil {
		rej := p.trySignRejectionReceipt(req.PaymentMandateChain, closedRef, mapVerificationErrorToReceiptCode(rErr), rErr.Error(), now)
		return nil, rej, rErr
	}

	// Post-reserve recurrence guard closes the TOCTOU window for concurrent max_occurrences
	// requests when the store does not implement RecurrencePaymentTokenStore.
	if maxOccurrences != nil && !recurrenceEnforced {
		_, postUses, _, postErr := p.store.CommittedAndReservedSpend(ctx, budgetKey)
		if postErr != nil || (postUses > 0 && postUses-1 >= *maxOccurrences) {
			_, _ = p.store.Release(ctx, rec.ClosedPaymentReference, "recurrence exceeded")
			recErr := verify.ErrRecurrenceExceeded
			if postErr != nil {
				recErr = postErr
			}
			rej := p.trySignRejectionReceipt(req.PaymentMandateChain, closedRef, receipt.ErrCodeUnresolvedConstraint, recErr.Error(), now)
			return nil, rej, recErr
		}
	}

	fmtChoice := req.TokenFormat
	if fmtChoice == "" {
		fmtChoice = p.tokenFmt
	}
	tokenStr := rec.TokenID
	if fmtChoice == TokenFormatCompositeJWS {
		tokPayload := CompositePaymentToken{
			TokenID:                rec.TokenID,
			ISS:                    p.issuer,
			PaymentMandateChain:    req.PaymentMandateChain,
			TransactionID:          rec.TransactionID,
			ClosedPaymentReference: rec.ClosedPaymentReference,
			IAT:                    now.Unix(),
			EXP:                    exp.Unix(),
		}
		canon, err := marshalCompositePaymentTokenCanonical(tokPayload)
		if err != nil {
			_, _ = p.store.Release(ctx, rec.ClosedPaymentReference, "canonicalize error")
			return nil, "", err
		}
		signed, err := vdc.SignJWS(p.signer, vdc.JWSHeader{
			Typ: TypCompositePaymentToken,
			Kid: p.keyID,
		}, canon)
		if err != nil {
			_, _ = p.store.Release(ctx, rec.ClosedPaymentReference, "sign error")
			return nil, "", err
		}
		tokenStr = signed
	}

	return &IssuedCredential{
		Format:                 fmtChoice,
		Token:                  tokenStr,
		TokenID:                rec.TokenID,
		ClosedPaymentReference: rec.ClosedPaymentReference,
		TransactionID:          rec.TransactionID,
		Amount:                 rec.Amount,
		Payee:                  rec.Payee,
		ExpiresAt:              exp,
	}, "", nil
}

// RecordPaymentReceipt verifies the MPP-signed `PaymentReceipt` (asserting
// `HasReferenceInStore`), commits reserved budget on `"Success"`, or releases
// budget and revokes the token on `"Error"`.
func (p *CredentialProvider) RecordPaymentReceipt(ctx context.Context, mppPub crypto.PublicKey, receiptJWT string, allowedAlgs []string) (*receipt.PaymentReceipt, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	start := p.clock()
	spanCtx, endRole := telemetry.StartRoleOp(ctx, p.observer, telemetry.RoleProvider, "record_payment_receipt")
	rec, err := p.recordPaymentReceipt(spanCtx, mppPub, receiptJWT, allowedAlgs)
	ev := telemetry.RoleEvent{
		Role:      telemetry.RoleProvider,
		Operation: "record_payment_receipt",
		VCT:       mandate.VCTPaymentMandate,
		Outcome:   telemetry.OutcomeSuccess,
		Duration:  p.clock().Sub(start),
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
		ev.ErrCode = "invalid_credential"
	}
	endRole(ev)
	return rec, err
}

func (p *CredentialProvider) recordPaymentReceipt(ctx context.Context, mppPub crypto.PublicKey, receiptJWT string, allowedAlgs []string) (*receipt.PaymentReceipt, error) {
	var rec *receipt.PaymentReceipt
	var err error
	if refStore, ok := p.store.(ContextReferenceStore); ok {
		// Verify JWS signature and payload BEFORE calling HasReferenceContext so
		// unauthenticated/forged receipts cannot trigger backend lookups.
		rec, err = receipt.VerifyPaymentReceiptWithOptions(mppPub, receiptJWT, receipt.VerifyOptions{
			AllowedAlgs: allowedAlgs,
		})
		if err != nil {
			return nil, err
		}
		found, refErr := refStore.HasReferenceContext(ctx, rec.Reference)
		if refErr != nil {
			return nil, refErr
		}
		if !found {
			return nil, fmt.Errorf("%w: %q", receipt.ErrUnknownReference, rec.Reference)
		}
	} else {
		rec, err = receipt.VerifyPaymentReceiptWithOptions(mppPub, receiptJWT, receipt.VerifyOptions{
			AllowedAlgs:         allowedAlgs,
			HasReferenceInStore: p.store.HasReference,
		})
		if err != nil {
			return nil, err
		}
	}
	switch rec.Status {
	case receipt.StatusSuccess:
		if ca, ok := p.store.(CommitAtPaymentTokenStore); ok {
			if _, err := ca.CommitAt(ctx, rec.Reference, p.clock()); err != nil {
				return nil, err
			}
		} else if _, err := p.store.Commit(ctx, rec.Reference); err != nil {
			return nil, err
		}
	case receipt.StatusError:
		reason := rec.Error
		if rec.ErrorDescription != "" {
			reason += ": " + rec.ErrorDescription
		}
		if _, err := p.store.Release(ctx, rec.Reference, reason); err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("%w: unexpected receipt status %q", receipt.ErrInvalidReceipt, rec.Status)
	}
	return rec, nil
}

// RevokePaymentCredential revokes an unredeemed credential and releases its reserved budget.
func (p *CredentialProvider) RevokePaymentCredential(ctx context.Context, closedPaymentReference, reason string) error {
	_, err := p.store.Release(ctx, closedPaymentReference, reason)
	return err
}

// ParseCompositePaymentToken verifies and decodes a CP-signed composite JWS
// [CompositePaymentToken], rejecting expired or malformed tokens.
func ParseCompositePaymentToken(cpPub crypto.PublicKey, token string, now time.Time, allowedAlgs []string) (*CompositePaymentToken, error) {
	parsed, err := vdc.VerifyJWS(cpPub, token, vdc.JWSVerifyOptions{
		AllowedAlgs: allowedAlgs,
		ExpectedTyp: TypCompositePaymentToken,
	})
	if err != nil {
		return nil, err
	}
	if err := jcs.Validate(parsed.Payload); err != nil {
		return nil, fmt.Errorf("%w: invalid composite payment token JSON: %w", vdc.ErrSignatureInvalid, err)
	}
	var out CompositePaymentToken
	if err := json.Unmarshal(parsed.Payload, &out); err != nil {
		return nil, fmt.Errorf("%w: decoding composite payment token: %w", vdc.ErrSignatureInvalid, err)
	}
	if out.TokenID == "" || out.PaymentMandateChain == "" || out.TransactionID == "" || out.ClosedPaymentReference == "" {
		return nil, fmt.Errorf("%w: incomplete composite payment token fields", vdc.ErrSignatureInvalid)
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if out.EXP <= 0 || now.Unix() >= out.EXP {
		return nil, verify.ErrExpired
	}
	return &out, nil
}

func (p *CredentialProvider) trySignRejectionReceipt(chainToken, closedRef, code, desc string, now time.Time) string {
	payID, err := randomID("rej_")
	if err != nil {
		payID = fmt.Sprintf("rej_%d", now.UnixNano())
	}
	if closedRef == "" {
		closedRef, err = receipt.MandateReference(chainToken)
		if err != nil {
			return ""
		}
	}
	rej, err := receipt.SignPaymentReceipt(
		p.signer,
		receipt.PaymentReceipt{
			Status:           receipt.StatusError,
			ISS:              p.issuer,
			IAT:              now.Unix(),
			Reference:        closedRef,
			PaymentID:        payID,
			Error:            code,
			ErrorDescription: desc,
		},
		receipt.WithKeyID(p.keyID),
		receipt.WithIssuedAt(now.Unix()),
	)
	if err != nil {
		return ""
	}
	return rej
}

// marshalCompositePaymentTokenCanonical serializes tok directly in RFC 8785
// canonical key order without an intermediate json.Marshal + jcs.Canonicalize pass.
func marshalCompositePaymentTokenCanonical(tok CompositePaymentToken) ([]byte, error) {
	const maxExactInt = 9007199254740991 // 2^53 - 1
	if tok.IAT < -maxExactInt || tok.IAT > maxExactInt || tok.EXP < -maxExactInt || tok.EXP > maxExactInt {
		raw, err := json.Marshal(tok)
		if err != nil {
			return nil, err
		}
		return jcs.Canonicalize(raw)
	}

	est := 160 + len(tok.ClosedPaymentReference) + len(tok.ISS) + len(tok.PaymentMandateChain) + len(tok.TokenID) + len(tok.TransactionID)
	buf := make([]byte, 0, est)
	var err error

	buf = append(buf, `{"closed_payment_reference":`...)
	if buf, err = appendCanonicalJSONString(buf, tok.ClosedPaymentReference); err != nil {
		return nil, err
	}
	buf = append(buf, `,"exp":`...)
	buf = strconv.AppendInt(buf, tok.EXP, 10)
	buf = append(buf, `,"iat":`...)
	buf = strconv.AppendInt(buf, tok.IAT, 10)
	if tok.ISS != "" {
		buf = append(buf, `,"iss":`...)
		if buf, err = appendCanonicalJSONString(buf, tok.ISS); err != nil {
			return nil, err
		}
	}
	buf = append(buf, `,"payment_mandate_chain":`...)
	if buf, err = appendCanonicalJSONString(buf, tok.PaymentMandateChain); err != nil {
		return nil, err
	}
	buf = append(buf, `,"token_id":`...)
	if buf, err = appendCanonicalJSONString(buf, tok.TokenID); err != nil {
		return nil, err
	}
	buf = append(buf, `,"transaction_id":`...)
	if buf, err = appendCanonicalJSONString(buf, tok.TransactionID); err != nil {
		return nil, err
	}
	buf = append(buf, '}')
	return buf, nil
}

func appendCanonicalJSONString(dst []byte, s string) ([]byte, error) {
	if !utf8.ValidString(s) {
		return nil, fmt.Errorf("%w: invalid UTF-8", jcs.ErrInvalidJSON)
	}
	const hex = "0123456789abcdef"
	dst = append(dst, '"')
	start := 0
	for i := 0; i < len(s); i++ {
		b := s[i]
		if b >= 0x20 && b != '"' && b != '\\' {
			continue
		}
		if start < i {
			dst = append(dst, s[start:i]...)
		}
		switch b {
		case '"':
			dst = append(dst, `\"`...)
		case '\\':
			dst = append(dst, `\\`...)
		case '\b':
			dst = append(dst, `\b`...)
		case '\f':
			dst = append(dst, `\f`...)
		case '\n':
			dst = append(dst, `\n`...)
		case '\r':
			dst = append(dst, `\r`...)
		case '\t':
			dst = append(dst, `\t`...)
		default:
			dst = append(dst, '\\', 'u', '0', '0', hex[b>>4], hex[b&0x0F])
		}
		start = i + 1
	}
	if start < len(s) {
		dst = append(dst, s[start:]...)
	}
	dst = append(dst, '"')
	return dst, nil
}

func recurrenceFrequencyRank(freq string) int {
	switch freq {
	case mandate.FrequencyDaily:
		return 1
	case mandate.FrequencyWeekly:
		return 2
	case mandate.FrequencyBiweekly:
		return 3
	case mandate.FrequencyMonthly:
		return 4
	case mandate.FrequencyQuarterly:
		return 5
	case mandate.FrequencyAnnually:
		return 6
	default:
		return 0
	}
}

func mapVerificationErrorToReceiptCode(err error) string {
	switch {
	case errors.Is(err, verify.ErrUnresolvedConstraint), errors.Is(err, verify.ErrBudgetExceeded), errors.Is(err, verify.ErrRecurrenceExceeded):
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
