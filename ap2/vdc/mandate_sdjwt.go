package vdc

import (
	"crypto"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/abcubed3/ucp-ap2-go/ap2/mandate"
)

// CheckoutMandateDisclosureSpec returns the schema-driven [DisclosureSpec] for
// AP2 v0.2 [mandate.CheckoutMandate] (`checkout_jwt` selectively disclosable).
func CheckoutMandateDisclosureSpec() *DisclosureSpec {
	return &DisclosureSpec{
		SDKeys: []string{"checkout_jwt"},
	}
}

// OpenCheckoutMandateDisclosureSpec returns the schema-driven [DisclosureSpec]
// for an AP2 v0.2 [mandate.OpenCheckoutMandate], marking `allowed` on
// `checkout.allowed_merchants` and `acceptable_items` on `checkout.line_items`
// as selectively disclosable arrays.
func OpenCheckoutMandateDisclosureSpec(m *mandate.OpenCheckoutMandate) *DisclosureSpec {
	if m == nil || len(m.TypedConstraints) == 0 {
		return nil
	}
	arrChildren := make(map[int]*DisclosureSpec)
	for i, c := range m.TypedConstraints {
		switch c.ConstraintType() {
		case mandate.ConstraintCheckoutAllowedMerchants:
			arrChildren[i] = &DisclosureSpec{
				Children: map[string]*DisclosureSpec{
					"allowed": {DiscloseAll: true},
				},
			}
		case mandate.ConstraintCheckoutLineItems:
			arrChildren[i] = &DisclosureSpec{
				Children: map[string]*DisclosureSpec{
					"items": {
						AllArrayChildren: &DisclosureSpec{
							Children: map[string]*DisclosureSpec{
								"acceptable_items": {DiscloseAll: true},
							},
						},
					},
				},
			}
		}
	}
	if len(arrChildren) == 0 {
		return nil
	}
	return &DisclosureSpec{
		Children: map[string]*DisclosureSpec{
			"constraints": {ArrayChildren: arrChildren},
		},
	}
}

// OpenPaymentMandateDisclosureSpec returns the schema-driven [DisclosureSpec]
// for an AP2 v0.2 [mandate.OpenPaymentMandate], marking `allowed` arrays on
// `payment.allowed_payees` and `payment.allowed_payment_instruments` as
// selectively disclosable arrays.
func OpenPaymentMandateDisclosureSpec(m *mandate.OpenPaymentMandate) *DisclosureSpec {
	if m == nil || len(m.TypedConstraints) == 0 {
		return nil
	}
	arrChildren := make(map[int]*DisclosureSpec)
	for i, c := range m.TypedConstraints {
		switch c.ConstraintType() {
		case mandate.ConstraintPaymentAllowedPayees, mandate.ConstraintPaymentAllowedInstruments:
			arrChildren[i] = &DisclosureSpec{
				Children: map[string]*DisclosureSpec{
					"allowed": {DiscloseAll: true},
				},
			}
		}
	}
	if len(arrChildren) == 0 {
		return nil
	}
	return &DisclosureSpec{
		Children: map[string]*DisclosureSpec{
			"constraints": {ArrayChildren: arrChildren},
		},
	}
}

// IssueOpenCheckoutMandateV2 validates an AP2 v0.2 [mandate.OpenCheckoutMandate]
// and issues an RFC 9901 SD-JWT with schema-driven selective disclosures on
// `allowed_merchants.allowed` and `line_items.items[*].acceptable_items`.
func IssueOpenCheckoutMandateV2(signer crypto.Signer, m *mandate.OpenCheckoutMandate, opts MandateIssueOptions) (string, error) {
	if m == nil {
		return "", fmt.Errorf("%w: nil OpenCheckoutMandate", mandate.ErrInvalidMandate)
	}
	if m.VCT == "" {
		return "", fmt.Errorf("%w: vct is required for v0.2 OpenCheckoutMandate", mandate.ErrInvalidMandate)
	}
	if err := m.Validate(); err != nil {
		return "", err
	}
	if err := validateOpenCheckoutIssuance(m); err != nil {
		return "", err
	}
	claims, err := ClaimsMap(m)
	if err != nil {
		return "", err
	}
	applyRegisteredMandateClaims(claims, opts)

	spec := opts.DisclosureSpec
	if spec == nil {
		spec = OpenCheckoutMandateDisclosureSpec(m)
	}
	return finalizeMandateSDJWT(signer, claims, spec, opts)
}

// IssueOpenPaymentMandateV2 validates an AP2 v0.2 [mandate.OpenPaymentMandate]
// and issues an RFC 9901 SD-JWT with schema-driven selective disclosures on
// `allowed_payees.allowed` and `allowed_payment_instruments.allowed`.
func IssueOpenPaymentMandateV2(signer crypto.Signer, m *mandate.OpenPaymentMandate, opts MandateIssueOptions) (string, error) {
	if m == nil {
		return "", fmt.Errorf("%w: nil OpenPaymentMandate", mandate.ErrInvalidMandate)
	}
	if m.VCT == "" {
		return "", fmt.Errorf("%w: vct is required for v0.2 OpenPaymentMandate", mandate.ErrInvalidMandate)
	}
	if err := m.Validate(); err != nil {
		return "", err
	}
	claims, err := ClaimsMap(m)
	if err != nil {
		return "", err
	}
	applyRegisteredMandateClaims(claims, opts)

	spec := opts.DisclosureSpec
	if spec == nil {
		spec = OpenPaymentMandateDisclosureSpec(m)
	}
	return finalizeMandateSDJWT(signer, claims, spec, opts)
}

// IssueDirectCheckoutMandate validates an AP2 v0.2 [mandate.CheckoutMandate] and
// issues a Direct-flow SD-JWT (with `checkout_jwt` selectively disclosable and
// optional `kb+jwt` attached when opts.KeyBinding != nil).
func IssueDirectCheckoutMandate(signer crypto.Signer, m *mandate.CheckoutMandate, opts MandateIssueOptions) (string, error) {
	if err := m.Validate(); err != nil {
		return "", err
	}
	claims, err := ClaimsMap(m)
	if err != nil {
		return "", err
	}
	applyRegisteredMandateClaims(claims, opts)

	spec := opts.DisclosureSpec
	if spec == nil {
		spec = CheckoutMandateDisclosureSpec()
	}
	return finalizeMandateSDJWT(signer, claims, spec, opts)
}

// IssueDirectPaymentMandate validates an AP2 v0.2 [mandate.PaymentMandate] and
// issues a Direct-flow SD-JWT (with optional `kb+jwt` when opts.KeyBinding != nil).
func IssueDirectPaymentMandate(signer crypto.Signer, m *mandate.PaymentMandate, opts MandateIssueOptions) (string, error) {
	if err := m.Validate(); err != nil {
		return "", err
	}
	claims, err := ClaimsMap(m)
	if err != nil {
		return "", err
	}
	applyRegisteredMandateClaims(claims, opts)
	return finalizeMandateSDJWT(signer, claims, opts.DisclosureSpec, opts)
}

func applyRegisteredMandateClaims(claims map[string]any, opts MandateIssueOptions) {
	for _, k := range slices.Sorted(maps.Keys(opts.ExtraClaims)) {
		if _, exists := claims[k]; !exists {
			claims[k] = opts.ExtraClaims[k]
		}
	}
	if opts.JTI != "" {
		claims["jti"] = opts.JTI
	}
	if opts.Issuer != "" {
		claims["iss"] = opts.Issuer
	}
	if opts.Subject != "" {
		claims["sub"] = opts.Subject
	}
	if opts.Audience != "" {
		claims["aud"] = opts.Audience
	}
}

func finalizeMandateSDJWT(signer crypto.Signer, claims map[string]any, spec *DisclosureSpec, opts MandateIssueOptions) (string, error) {
	if signer == nil {
		return "", fmt.Errorf("%w: nil signer", ErrSignatureInvalid)
	}
	if opts.KeyBinding != nil && opts.KeyBinding.HolderSigner == nil {
		return "", fmt.Errorf("%w: key binding options require HolderSigner", ErrMissingKeyBinding)
	}
	cnf := opts.CNF
	if cnf == nil && opts.KeyBinding != nil {
		var err error
		cnf, err = JWKFromPublicKey(opts.KeyBinding.HolderSigner.Public())
		if err != nil {
			return "", fmt.Errorf("%w: invalid HolderSigner public key: %w", ErrCNFKeyMismatch, err)
		}
	}
	if cnf != nil {
		if _, err := cnf.PublicKey(); err != nil {
			return "", fmt.Errorf("%w: invalid cnf key: %w", ErrCNFKeyMismatch, err)
		}
		claims["cnf"] = map[string]any{"jwk": cnf}
	}

	sdJWT, err := IssueSDJWT(signer, claims, IssueOptions{
		Type:                opts.Type,
		KeyID:               opts.KeyID,
		X5C:                 opts.X5C,
		IncludeJWK:          opts.IncludeJWK,
		SDAlg:               opts.SDAlg,
		DecoyCount:          opts.DecoyCount,
		SelectivelyDisclose: opts.SelectivelyDisclose,
		DisclosureSpec:      spec,
	})
	if err != nil {
		return "", err
	}
	if opts.KeyBinding != nil {
		return AttachKeyBinding(sdJWT, opts.KeyBinding.HolderSigner, *opts.KeyBinding)
	}
	return sdJWT, nil
}

// DelegateMandate appends one or more typed AP2 v0.2 mandates onto
// prevChainToken as a `KB-SD-JWT` (`kb+sd-jwt+kb` for intermediate Open
// Mandates with `cnf`, or `kb+sd-jwt` for terminal Closed Mandates) using
// schema-driven selective disclosure metadata.
func DelegateMandate(prevChainToken string, holderSigner crypto.Signer, opts DelegateHopOptions, payloads ...any) (string, error) {
	if len(payloads) == 0 {
		return "", fmt.Errorf("%w: DelegateMandate requires at least one payload", ErrInvalidChain)
	}

	dpMaps := make([]map[string]any, 0, len(payloads))
	var combinedSpec *DisclosureSpec
	perIndexSpecs := make(map[int]*DisclosureSpec)

	for i, p := range payloads {
		var (
			cm   map[string]any
			spec *DisclosureSpec
			err  error
		)
		switch v := p.(type) {
		case *mandate.CheckoutMandate:
			if err = v.Validate(); err != nil {
				return "", err
			}
			cm, err = ClaimsMap(v)
			spec = CheckoutMandateDisclosureSpec()
		case mandate.CheckoutMandate:
			if err = v.Validate(); err != nil {
				return "", err
			}
			cm, err = ClaimsMap(v)
			spec = CheckoutMandateDisclosureSpec()
		case *mandate.OpenCheckoutMandate:
			if v == nil || v.VCT == "" {
				return "", fmt.Errorf("%w: v0.2 OpenCheckoutMandate with vct required", mandate.ErrInvalidMandate)
			}
			if err = v.Validate(); err != nil {
				return "", err
			}
			if err = validateOpenCheckoutIssuance(v); err != nil {
				return "", err
			}
			cm, err = ClaimsMap(v)
			spec = OpenCheckoutMandateDisclosureSpec(v)
		case *mandate.PaymentMandate:
			if err = v.Validate(); err != nil {
				return "", err
			}
			cm, err = ClaimsMap(v)
		case mandate.PaymentMandate:
			if err = v.Validate(); err != nil {
				return "", err
			}
			cm, err = ClaimsMap(v)
		case *mandate.OpenPaymentMandate:
			if v == nil || v.VCT == "" {
				return "", fmt.Errorf("%w: v0.2 OpenPaymentMandate with vct required", mandate.ErrInvalidMandate)
			}
			if err = v.Validate(); err != nil {
				return "", err
			}
			cm, err = ClaimsMap(v)
			spec = OpenPaymentMandateDisclosureSpec(v)
		case map[string]any:
			cm = make(map[string]any, len(v))
			maps.Copy(cm, v)
		default:
			return "", fmt.Errorf("%w: unsupported mandate payload type %T", ErrInvalidChain, p)
		}
		if err != nil {
			return "", err
		}
		dpMaps = append(dpMaps, cm)
		if spec != nil {
			perIndexSpecs[i] = spec
		}
	}

	if opts.DelegatePayloadSpec != nil {
		combinedSpec = opts.DelegatePayloadSpec
	} else if len(perIndexSpecs) > 0 {
		// Apply per-index specs directly on delegate_payload via a custom wrapper
		// when DelegateHop runs; DelegateHop uses AllArrayChildren if uniform or
		// we can pass the merged spec when len==1.
		if len(payloads) == 1 {
			combinedSpec = perIndexSpecs[0]
		} else {
			combinedSpec = mergeDisclosureSpecs(perIndexSpecs)
		}
	}

	hopOpts := opts
	hopOpts.DelegatePayloadSpec = combinedSpec
	return DelegateHop(prevChainToken, holderSigner, dpMaps, hopOpts)
}

func mergeDisclosureSpecs(perIdx map[int]*DisclosureSpec) *DisclosureSpec {
	out := &DisclosureSpec{
		Children: make(map[string]*DisclosureSpec),
	}
	for _, spec := range perIdx {
		if spec == nil {
			continue
		}
		for _, k := range spec.SDKeys {
			if !slices.Contains(out.SDKeys, k) {
				out.SDKeys = append(out.SDKeys, k)
			}
		}
		for k, child := range spec.Children {
			out.Children[k] = child
		}
	}
	if len(out.Children) == 0 {
		out.Children = nil
	}
	return out
}

// MandateDisclosureFilter specifies which selectively disclosable allowlist
// entries to reveal in a privacy-minimized AP2 mandate presentation.
type MandateDisclosureFilter struct {
	MerchantID      string
	MerchantName    string
	MerchantWebsite string
	InstrumentID    string
	InstrumentType  string
	SKUs            []string
	HideCheckoutJWT bool
}

// SelectMinimalMandateDisclosures redacts non-matching merchants/payees,
// unused payment instruments, and unmatched `acceptable_items` entries from a
// single SD-JWT or a specific hop (`hopIndex`) in a `dSD-JWT` chain while
// keeping all required structural claims intact.
func SelectMinimalMandateDisclosures(tokenOrChain string, hopIndex int, filter MandateDisclosureFilter) (string, error) {
	skuSet := make(map[string]bool, len(filter.SKUs))
	for _, s := range filter.SKUs {
		if s != "" {
			skuSet[s] = true
		}
	}

	predicate := func(node DisclosureNode) bool {
		if filter.HideCheckoutJWT && !node.IsArray && node.Name == "checkout_jwt" {
			return false
		}
		if !node.IsArray {
			return true
		}
		n := len(node.Path)
		if n == 0 {
			return true
		}
		last := node.Path[n-1]
		switch last {
		case "allowed":
			m, ok := node.Value.(map[string]any)
			if !ok {
				return true
			}
			// Discriminate between Merchant/Payee (`name`) and PaymentInstrument (`type`).
			if instType, hasType := m["type"].(string); hasType && (filter.InstrumentID != "" || filter.InstrumentType != "") {
				id, _ := m["id"].(string)
				if filter.InstrumentID != "" && id != filter.InstrumentID {
					return false
				}
				if filter.InstrumentType != "" && instType != filter.InstrumentType {
					return false
				}
				return true
			}
			if _, hasName := m["name"]; hasName && (filter.MerchantID != "" || filter.MerchantName != "") {
				id, _ := m["id"].(string)
				name, _ := m["name"].(string)
				website, _ := m["website"].(string)
				if filter.MerchantID != "" && id != "" {
					return id == filter.MerchantID
				}
				if filter.MerchantID != "" && filter.MerchantName == "" {
					return false
				}
				return name == filter.MerchantName && (filter.MerchantWebsite == "" || website == filter.MerchantWebsite)
			}
			return true
		case "acceptable_items":
			if len(skuSet) == 0 {
				return true
			}
			m, ok := node.Value.(map[string]any)
			if !ok {
				return true
			}
			id, _ := m["id"].(string)
			return skuSet[id]
		default:
			return true
		}
	}

	if !strings.Contains(tokenOrChain, "~~") {
		return SelectDisclosuresTree(tokenOrChain, predicate)
	}
	return PresentChain(tokenOrChain, hopIndex, predicate)
}

func validateOpenCheckoutIssuance(m *mandate.OpenCheckoutMandate) error {
	for _, c := range m.TypedConstraints {
		li, ok := c.(mandate.CheckoutLineItemsConstraint)
		if !ok {
			continue
		}
		for i, item := range li.Items {
			if len(item.AcceptableItems) == 0 {
				return fmt.Errorf("%w: %s.items[%d] (%q) acceptable_items must be non-empty", mandate.ErrInvalidMandate, mandate.ConstraintCheckoutLineItems, i, item.ID)
			}
		}
	}
	return nil
}
