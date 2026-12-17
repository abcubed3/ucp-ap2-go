package delegation

import (
	"context"
	"crypto"
	"crypto/subtle"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ap2/mandate"
	"github.com/abcubed3/ucp-ap2-go/ap2/telemetry"
	"github.com/abcubed3/ucp-ap2-go/ap2/vdc"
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
	if len(parsed.Hops) < 2 {
		return nil, fmt.Errorf("%w: DPC delegation response requires at least 2 hops (DPC root + wallet delegation)", ErrDPCRootInvalid)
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
	return res, nil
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

	for _, item := range items {
		itemVCT, _ := item["vct"].(string)
		switch itemVCT {
		case mandate.VCTOpenCheckoutMandate:
			var ocm mandate.OpenCheckoutMandate
			if err := decodeMapToStruct(item, &ocm); err != nil {
				return fmt.Errorf("%w: OpenCheckoutMandate: %w", ErrDPCRootInvalid, err)
			}
			if err := ocm.Validate(); err != nil {
				return fmt.Errorf("%w: OpenCheckoutMandate: %w", ErrDPCRootInvalid, err)
			}
			agentJWK, err := checkCNFJWK(ocm.CNF, expectedThumb)
			if err != nil {
				return err
			}
			if res.AgentJWK == nil {
				res.AgentJWK = agentJWK
			}
			res.OpenCheckoutMandate = &ocm
		case mandate.VCTOpenPaymentMandate:
			var opm mandate.OpenPaymentMandate
			if err := decodeMapToStruct(item, &opm); err != nil {
				return fmt.Errorf("%w: OpenPaymentMandate: %w", ErrDPCRootInvalid, err)
			}
			if err := opm.Validate(); err != nil {
				return fmt.Errorf("%w: OpenPaymentMandate: %w", ErrDPCRootInvalid, err)
			}
			agentJWK, err := checkCNFJWK(opm.CNF, expectedThumb)
			if err != nil {
				return err
			}
			if res.AgentJWK == nil {
				res.AgentJWK = agentJWK
			}
			res.OpenPaymentMandate = &opm
		case mandate.VCTCheckoutMandate:
			var cm mandate.CheckoutMandate
			if err := decodeMapToStruct(item, &cm); err != nil {
				return fmt.Errorf("%w: CheckoutMandate: %w", ErrDPCRootInvalid, err)
			}
			if err := cm.Validate(); err != nil {
				return fmt.Errorf("%w: CheckoutMandate: %w", ErrDPCRootInvalid, err)
			}
			res.CheckoutMandate = &cm
		case mandate.VCTPaymentMandate:
			var pm mandate.PaymentMandate
			if err := decodeMapToStruct(item, &pm); err != nil {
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
	var jwk vdc.JWK
	if err := decodeMapToStruct(rawJWK, &jwk); err != nil {
		return nil, fmt.Errorf("%w: invalid mandate cnf.jwk: %w", ErrAgentKeyBindingMismatch, err)
	}
	thumb, err := jwk.Thumbprint()
	if err != nil {
		return nil, fmt.Errorf("%w: computing cnf.jwk thumbprint: %w", ErrAgentKeyBindingMismatch, err)
	}
	if expectedThumb != "" && subtle.ConstantTimeCompare([]byte(thumb), []byte(expectedThumb)) != 1 {
		return nil, fmt.Errorf("%w: mandate cnf.jwk thumbprint %q != expected agent key %q", ErrAgentKeyBindingMismatch, thumb, expectedThumb)
	}
	return &jwk, nil
}

func verifyTransactionDataHashesClaim(claims map[string]any, encodedTD []string, decoded *DecodedTransactionData) error {
	rawHashes, ok := claims["transaction_data_hashes"].([]any)
	if !ok || len(rawHashes) != len(encodedTD) {
		return fmt.Errorf("%w: missing or mismatched transaction_data_hashes claim count", ErrTransactionDataMismatch)
	}
	alg, _ := claims["transaction_data_hashes_alg"].(string)
	if alg == "" {
		alg = vdc.HashAlgSHA256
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
