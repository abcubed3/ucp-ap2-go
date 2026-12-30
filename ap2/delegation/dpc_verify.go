package delegation

import (
	"context"
	"crypto"
	"crypto/subtle"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"ap2.abcubed3.dev/mandate"
	"ap2.abcubed3.dev/telemetry"
	"ap2.abcubed3.dev/vdc"
)

var (
	// ErrDPCRootInvalid indicates the com.emvco.dpc root issuer credential failed verification.
	ErrDPCRootInvalid = errors.New("delegation: invalid DPC root credential")
	// ErrAgentKeyBindingMismatch indicates delegated mandate cnf.jwk does not match the expected Shopping Agent key.
	ErrAgentKeyBindingMismatch = errors.New("delegation: agent cnf.jwk mismatch")
)

// DPCVerifyOptions configures [VerifyDPCDelegationResponse] verification over
// an OpenID4VP wallet-returned `vp_token`.
type DPCVerifyOptions struct {
	DPCKeyProvider          vdc.KeyProvider
	DPCIssuerKey            crypto.PublicKey
	ExpectedNonce           string
	ExpectedAudience        string
	ExpectedTransactionData []string
	ExpectedAgentJWK        *vdc.JWK
	AllowedAlgs             []string
	Now                     time.Time
	ClockSkew               time.Duration
	Observer                telemetry.Observer
}

// VerifiedDPCDelegation holds the verified `com.emvco.dpc` claims, extracted
// delegation chain (`vp_token`), and individual mandate payloads ready for
// Shopping Agent presentation.
type VerifiedDPCDelegation struct {
	VPToken             string
	DPCClaims           map[string]any
	HolderJWK           *vdc.JWK
	AgentJWK            *vdc.JWK
	OpenCheckoutMandate *mandate.OpenCheckoutMandate
	OpenPaymentMandate  *mandate.OpenPaymentMandate
	CheckoutMandate     *mandate.CheckoutMandate
	PaymentMandate      *mandate.PaymentMandate
	ParsedChain         *vdc.ParsedChain
}

// VerifyDPCDelegationResponse verifies a wallet-returned `vp_token` (`dSD-JWT`
// anchored at a `com.emvco.dpc` SD-JWT issuer credential), checks holder key
// binding over `nonce`, `aud`, and `transaction_data_hashes`, cross-checks UI vs
// mandate `transaction_data` parity, and confirms delegated Shopping Agent `cnf.jwk`
// binding.
func VerifyDPCDelegationResponse(ctx context.Context, vpToken string, opts DPCVerifyOptions) (*VerifiedDPCDelegation, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	start := time.Now()
	spanCtx, endRole := telemetry.StartRoleOp(ctx, opts.Observer, telemetry.RoleDelegation, "verify_dpc_delegation")
	res, err := verifyDPCDelegationResponse(spanCtx, vpToken, opts)
	ev := telemetry.RoleEvent{
		Role:      telemetry.RoleDelegation,
		Operation: "verify_dpc_delegation",
		VCT:       VCTEMVCoDPC,
		Outcome:   telemetry.OutcomeSuccess,
		Duration:  time.Since(start),
	}
	if res != nil && res.ParsedChain != nil {
		ev.ChainDepth = len(res.ParsedChain.Hops)
		ev.HashMode = res.ParsedChain.HashMode
		ev.SDAlg = res.ParsedChain.TerminalHop.SDAlg
	}
	if err != nil {
		ev.Outcome = telemetry.OutcomeFailure
		ev.Err = err
		switch {
		case errors.Is(err, ErrTransactionDataMismatch):
			ev.ErrCode = "transaction_data_mismatch"
		case errors.Is(err, ErrAgentKeyBindingMismatch), errors.Is(err, ErrDPCRootInvalid):
			ev.ErrCode = "invalid_credential"
		default:
			ev.ErrCode = "other"
		}
	}
	endRole(ev)
	return res, err
}

func verifyDPCDelegationResponse(ctx context.Context, vpToken string, opts DPCVerifyOptions) (*VerifiedDPCDelegation, error) {
	if opts.ExpectedNonce == "" || opts.ExpectedAudience == "" {
		return nil, fmt.Errorf("%w: ExpectedNonce and ExpectedAudience are required", ErrInvalidRequest)
	}
	if len(opts.ExpectedTransactionData) == 0 {
		return nil, fmt.Errorf("%w: ExpectedTransactionData is required", ErrTransactionDataMismatch)
	}

	decodedTD, err := ParseTransactionData(opts.ExpectedTransactionData)
	if err != nil {
		return nil, err
	}

	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	parsed, err := vdc.VerifyChain(ctx, vpToken, vdc.VerifyChainOptions{
		RootKey:                opts.DPCIssuerKey,
		RootKeyProvider:        opts.DPCKeyProvider,
		Now:                    now,
		ClockSkew:              opts.ClockSkew,
		AllowedAlgs:            opts.AllowedAlgs,
		ExpectedAudience:       opts.ExpectedAudience,
		ExpectedNonce:          opts.ExpectedNonce,
		RequireExpiration:      true,
		AllowPendingDelegation: true,
	})
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrDPCRootInvalid, err)
	}
	if len(parsed.Hops) != 2 {
		return nil, fmt.Errorf("%w: DPC delegation response requires exactly 2 hops (DPC root + wallet delegation), got %d", ErrDPCRootInvalid, len(parsed.Hops))
	}
	root := parsed.Hops[0]
	vct, _ := root.Claims["vct"].(string)
	if vct != VCTEMVCoDPC {
		return nil, fmt.Errorf("%w: root credential vct %q, want %q", ErrDPCRootInvalid, vct, VCTEMVCoDPC)
	}

	// Verify transaction_data_hashes on the wallet's delegation hop (Hops[1].Claims).
	walletHop := parsed.Hops[1]
	if err := verifyTransactionDataHashesClaim(walletHop.Claims, opts.ExpectedTransactionData, decodedTD); err != nil {
		return nil, err
	}

	res := &VerifiedDPCDelegation{
		VPToken:     vpToken,
		DPCClaims:   maps.Clone(root.Claims),
		HolderJWK:   root.CNF,
		ParsedChain: parsed,
	}

	if err := extractAndVerifyDelegatedMandates(res, walletHop, opts.ExpectedAgentJWK); err != nil {
		return nil, err
	}
	if err := verifyWalletMandatesMatchTransactionData(res, decodedTD); err != nil {
		return nil, err
	}
	return res, nil
}

func verifyWalletMandatesMatchTransactionData(res *VerifiedDPCDelegation, decodedTD *DecodedTransactionData) error {
	if decodedTD == nil || len(decodedTD.PaymentCards) == 0 {
		return nil
	}
	for _, card := range decodedTD.PaymentCards {
		cardAmt, err := ParseDisplayAmount(card.Amount)
		if err != nil {
			return err
		}
		if res.PaymentMandate != nil {
			if res.PaymentMandate.PaymentAmount.Currency != cardAmt.Currency || res.PaymentMandate.PaymentAmount.Amount != cardAmt.Amount {
				return fmt.Errorf("%w: payment_card amount (%s %d) != signed PaymentMandate payment_amount (%s %d)",
					ErrTransactionDataMismatch, cardAmt.Currency, cardAmt.Amount, res.PaymentMandate.PaymentAmount.Currency, res.PaymentMandate.PaymentAmount.Amount)
			}
			if !strings.EqualFold(strings.TrimSpace(res.PaymentMandate.Payee.Name), strings.TrimSpace(card.MerchantName)) {
				return fmt.Errorf("%w: payment_card merchant_name %q != signed PaymentMandate payee.name %q",
					ErrTransactionDataMismatch, card.MerchantName, res.PaymentMandate.Payee.Name)
			}
		}
		if res.OpenPaymentMandate != nil {
			if err := checkOpenPaymentParity(res.OpenPaymentMandate, card, cardAmt); err != nil {
				return err
			}
		}
		if res.OpenCheckoutMandate != nil {
			if err := checkOpenCheckoutParity(res.OpenCheckoutMandate, card); err != nil {
				return err
			}
		}
	}
	return nil
}

func extractAndVerifyDelegatedMandates(res *VerifiedDPCDelegation, walletHop vdc.ChainHop, expectedAgentJWK *vdc.JWK) error {
	items := walletHop.DelegateItems
	if len(items) == 0 {
		return fmt.Errorf("%w: wallet delegation hop missing delegate_payload mandates", ErrDPCRootInvalid)
	}
	expectedThumb := ""
	if expectedAgentJWK != nil {
		var err error
		expectedThumb, err = expectedAgentJWK.Thumbprint()
		if err != nil {
			return fmt.Errorf("%w: invalid ExpectedAgentJWK: %w", ErrAgentKeyBindingMismatch, err)
		}
	}

	firstAgentThumb := ""
	recordAgentJWK := func(jwk *vdc.JWK) error {
		if jwk == nil {
			return nil
		}
		thumb, err := jwk.Thumbprint()
		if err != nil {
			return fmt.Errorf("%w: computing cnf.jwk thumbprint: %w", ErrAgentKeyBindingMismatch, err)
		}
		if firstAgentThumb == "" {
			firstAgentThumb = thumb
			res.AgentJWK = jwk
			return nil
		}
		if subtle.ConstantTimeCompare([]byte(thumb), []byte(firstAgentThumb)) != 1 {
			return fmt.Errorf("%w: conflicting cnf.jwk thumbprints across delegated open mandates", ErrAgentKeyBindingMismatch)
		}
		return nil
	}

	for _, item := range items {
		itemVCT, _ := item["vct"].(string)
		switch itemVCT {
		case mandate.VCTOpenCheckoutMandate:
			if res.OpenCheckoutMandate != nil {
				return fmt.Errorf("%w: duplicate delegated mandate vct %q", ErrDPCRootInvalid, itemVCT)
			}
			ocm, err := mandate.OpenCheckoutMandateFromMap(item)
			if err != nil {
				return fmt.Errorf("%w: OpenCheckoutMandate: %w", ErrDPCRootInvalid, err)
			}
			if err := ocm.Validate(); err != nil {
				return fmt.Errorf("%w: OpenCheckoutMandate: %w", ErrDPCRootInvalid, err)
			}
			agentJWK, err := checkCNFJWK(ocm.CNF, expectedThumb)
			if err != nil {
				return err
			}
			if err := recordAgentJWK(agentJWK); err != nil {
				return err
			}
			res.OpenCheckoutMandate = &ocm
		case mandate.VCTOpenPaymentMandate:
			if res.OpenPaymentMandate != nil {
				return fmt.Errorf("%w: duplicate delegated mandate vct %q", ErrDPCRootInvalid, itemVCT)
			}
			opm, err := mandate.OpenPaymentMandateFromMap(item)
			if err != nil {
				return fmt.Errorf("%w: OpenPaymentMandate: %w", ErrDPCRootInvalid, err)
			}
			if err := opm.Validate(); err != nil {
				return fmt.Errorf("%w: OpenPaymentMandate: %w", ErrDPCRootInvalid, err)
			}
			agentJWK, err := checkCNFJWK(opm.CNF, expectedThumb)
			if err != nil {
				return err
			}
			if err := recordAgentJWK(agentJWK); err != nil {
				return err
			}
			res.OpenPaymentMandate = &opm
		case mandate.VCTCheckoutMandate:
			if res.CheckoutMandate != nil {
				return fmt.Errorf("%w: duplicate delegated mandate vct %q", ErrDPCRootInvalid, itemVCT)
			}
			cm, err := mandate.CheckoutMandateFromMap(item)
			if err != nil {
				return fmt.Errorf("%w: CheckoutMandate: %w", ErrDPCRootInvalid, err)
			}
			if err := cm.Validate(); err != nil {
				return fmt.Errorf("%w: CheckoutMandate: %w", ErrDPCRootInvalid, err)
			}
			res.CheckoutMandate = &cm
		case mandate.VCTPaymentMandate:
			if res.PaymentMandate != nil {
				return fmt.Errorf("%w: duplicate delegated mandate vct %q", ErrDPCRootInvalid, itemVCT)
			}
			pm, err := mandate.PaymentMandateFromMap(item)
			if err != nil {
				return fmt.Errorf("%w: PaymentMandate: %w", ErrDPCRootInvalid, err)
			}
			if err := pm.Validate(); err != nil {
				return fmt.Errorf("%w: PaymentMandate: %w", ErrDPCRootInvalid, err)
			}
			res.PaymentMandate = &pm
		default:
			return fmt.Errorf("%w: unsupported delegated mandate vct %q", ErrDPCRootInvalid, itemVCT)
		}
	}
	if expectedThumb != "" && (res.OpenCheckoutMandate != nil || res.OpenPaymentMandate != nil) && res.AgentJWK == nil {
		return fmt.Errorf("%w: delegated open mandate missing cnf.jwk", ErrAgentKeyBindingMismatch)
	}
	return nil
}

func checkCNFJWK(cnf map[string]any, expectedThumb string) (*vdc.JWK, error) {
	if len(cnf) == 0 {
		if expectedThumb != "" {
			return nil, fmt.Errorf("%w: mandate missing cnf.jwk", ErrAgentKeyBindingMismatch)
		}
		return nil, nil
	}
	rawJWK, ok := cnf["jwk"]
	if !ok {
		if expectedThumb != "" {
			return nil, fmt.Errorf("%w: mandate cnf missing jwk", ErrAgentKeyBindingMismatch)
		}
		return nil, nil
	}
	var jwk *vdc.JWK
	switch v := rawJWK.(type) {
	case map[string]any:
		var err error
		jwk, err = vdc.JWKFromMap(v)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid mandate cnf.jwk: %w", ErrAgentKeyBindingMismatch, err)
		}
	case *vdc.JWK:
		if v == nil {
			return nil, fmt.Errorf("%w: invalid mandate cnf.jwk: nil", ErrAgentKeyBindingMismatch)
		}
		jwk = v
	default:
		return nil, fmt.Errorf("%w: invalid mandate cnf.jwk: expected object", ErrAgentKeyBindingMismatch)
	}
	thumb, err := jwk.Thumbprint()
	if err != nil {
		return nil, fmt.Errorf("%w: computing cnf.jwk thumbprint: %w", ErrAgentKeyBindingMismatch, err)
	}
	if expectedThumb != "" && subtle.ConstantTimeCompare([]byte(thumb), []byte(expectedThumb)) != 1 {
		return nil, fmt.Errorf("%w: mandate cnf.jwk thumbprint %q != expected agent key %q", ErrAgentKeyBindingMismatch, thumb, expectedThumb)
	}
	return jwk, nil
}

func verifyTransactionDataHashesClaim(claims map[string]any, encodedTD []string, decoded *DecodedTransactionData) error {
	rawHashes, ok := claims["transaction_data_hashes"].([]any)
	if !ok || len(rawHashes) != len(encodedTD) {
		return fmt.Errorf("%w: missing or mismatched transaction_data_hashes claim count", ErrTransactionDataMismatch)
	}
	alg := vdc.HashAlgSHA256
	if rawAlg, hasAlg := claims["transaction_data_hashes_alg"]; hasAlg {
		s, ok := rawAlg.(string)
		if !ok || s == "" {
			return fmt.Errorf("%w: transaction_data_hashes_alg must be a non-empty string", ErrTransactionDataMismatch)
		}
		alg = s
	}
	// Verify that claimed hash alg is acceptable to the transaction_data entries if configured.
	for _, pc := range decoded.PaymentCards {
		if len(pc.TransactionDataHashesAlg) > 0 && !slices.Contains(pc.TransactionDataHashesAlg, alg) {
			return fmt.Errorf("%w: transaction_data_hashes_alg %q not allowed by payment_card", ErrTransactionDataMismatch, alg)
		}
	}
	for _, dl := range decoded.Delegates {
		if len(dl.TransactionDataHashesAlg) > 0 && !slices.Contains(dl.TransactionDataHashesAlg, alg) {
			return fmt.Errorf("%w: transaction_data_hashes_alg %q not allowed by delegate", ErrTransactionDataMismatch, alg)
		}
	}

	expected, err := ComputeTransactionDataHashes(encodedTD, alg)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrTransactionDataMismatch, err)
	}
	for i, raw := range rawHashes {
		got, ok := raw.(string)
		if !ok || subtle.ConstantTimeCompare([]byte(got), []byte(expected[i])) != 1 {
			return fmt.Errorf("%w: transaction_data_hashes[%d] mismatch", ErrTransactionDataMismatch, i)
		}
	}
	return nil
}
