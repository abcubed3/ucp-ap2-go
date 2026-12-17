package delegation

import (
	"context"
	"crypto"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ap2/mandate"
	"github.com/abcubed3/ucp-ap2-go/ap2/vdc"
)

// ErrUntrustedProvider indicates an Agent Provider issuer or key is absent from
// the configured trusted provider registry.
var ErrUntrustedProvider = errors.New("delegation: untrusted agent provider")

// TrustedProviderKeyResolver resolves the signing public key for a Trusted Agent
// Provider identified by `iss` and protected JOSE header (`kid` or `x5c`).
type TrustedProviderKeyResolver interface {
	ResolveProviderKey(ctx context.Context, issuer string, header vdc.JWSHeader, now time.Time) (crypto.PublicKey, error)
}

// StaticProviderKeyRegistry is an in-memory [TrustedProviderKeyResolver] keyed
// by `(issuer, kid)` (plus optional x5c root pool + SAN DNS matching).
type StaticProviderKeyRegistry struct {
	keys  map[string]map[string]crypto.PublicKey
	roots map[string]*x509.CertPool
}

// NewStaticProviderKeyRegistry creates an empty [StaticProviderKeyRegistry].
func NewStaticProviderKeyRegistry() *StaticProviderKeyRegistry {
	return &StaticProviderKeyRegistry{
		keys:  make(map[string]map[string]crypto.PublicKey),
		roots: make(map[string]*x509.CertPool),
	}
}

// RegisterKey registers a public key under (issuer, kid).
func (r *StaticProviderKeyRegistry) RegisterKey(issuer, kid string, pub crypto.PublicKey) error {
	if issuer == "" || kid == "" || pub == nil {
		return fmt.Errorf("%w: issuer, kid, and public key are required", ErrUntrustedProvider)
	}
	byKID := r.keys[issuer]
	if byKID == nil {
		byKID = make(map[string]crypto.PublicKey)
		r.keys[issuer] = byKID
	}
	byKID[kid] = pub
	return nil
}

// RegisterX5CRoots registers an X.509 trust pool for x5c chains issued by issuer.
func (r *StaticProviderKeyRegistry) RegisterX5CRoots(issuer string, pool *x509.CertPool) error {
	if issuer == "" || pool == nil {
		return fmt.Errorf("%w: issuer and root pool are required", ErrUntrustedProvider)
	}
	r.roots[issuer] = pool
	return nil
}

// ResolveProviderKey verifies issuer trust and resolves either an x5c chain or explicit kid key.
func (r *StaticProviderKeyRegistry) ResolveProviderKey(ctx context.Context, issuer string, header vdc.JWSHeader, now time.Time) (crypto.PublicKey, error) {
	if issuer == "" {
		return nil, fmt.Errorf("%w: missing iss claim", ErrUntrustedProvider)
	}
	byKID, hasIssuer := r.keys[issuer]
	rootPool, hasRoots := r.roots[issuer]
	if !hasIssuer && !hasRoots {
		return nil, fmt.Errorf("%w: issuer %q is not trusted", ErrUntrustedProvider, issuer)
	}
	if len(header.X5C) > 0 {
		if !hasRoots {
			return nil, fmt.Errorf("%w: issuer %q has no trusted x5c roots", ErrUntrustedProvider, issuer)
		}
		prov := vdc.NewX5COrKidKeyProvider(rootPool, nil)
		pub, err := prov.ResolveKey(ctx, header, now)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrUntrustedProvider, err)
		}
		return pub, nil
	}
	if header.Kid == "" {
		return nil, fmt.Errorf("%w: missing kid for issuer %q", ErrUntrustedProvider, issuer)
	}
	pub, ok := byKID[header.Kid]
	if !ok {
		return nil, fmt.Errorf("%w: unknown kid %q for issuer %q", ErrUntrustedProvider, header.Kid, issuer)
	}
	return pub, nil
}

// AgentProviderIssueRequest configures issuing a Trusted Agent Provider `sd-jwt-vc`
// credential carrying either an Open mandate (`cnf.jwk` bound to Shopping Agent)
// or a Closed mandate for Direct flows.
type AgentProviderIssueRequest struct {
	Issuer       string
	Subject      string
	KeyID        string
	X5C          []string
	SDAlg        string
	HashMode     string
	DecoyCount   int
	OpenCheckout *mandate.OpenCheckoutMandate
	OpenPayment  *mandate.OpenPaymentMandate
	Checkout     *mandate.CheckoutMandate
	Payment      *mandate.PaymentMandate
}

// AgentProviderDelegation captures issued `SD-JWT` tokens returned by the
// Trusted Agent Provider surface.
type AgentProviderDelegation struct {
	CheckoutMandateToken string
	PaymentMandateToken  string
}

// IssueAgentProviderDelegation issues AP2 v0.2 `sd-jwt-vc` mandate token(s) signed
// by the Trusted Agent Provider platform key.
func IssueAgentProviderDelegation(signer crypto.Signer, req AgentProviderIssueRequest) (*AgentProviderDelegation, error) {
	if signer == nil {
		return nil, fmt.Errorf("%w: nil provider signer", ErrUntrustedProvider)
	}
	if req.Issuer == "" {
		return nil, fmt.Errorf("%w: provider Issuer (iss) is required", ErrInvalidRequest)
	}
	if req.OpenCheckout == nil && req.OpenPayment == nil && req.Checkout == nil && req.Payment == nil {
		return nil, fmt.Errorf("%w: at least one mandate must be supplied", ErrInvalidRequest)
	}

	opts := vdc.MandateIssueOptions{
		Issuer:     req.Issuer,
		Subject:    req.Subject,
		KeyID:      req.KeyID,
		X5C:        slices.Clone(req.X5C),
		SDAlg:      req.SDAlg,
		DecoyCount: req.DecoyCount,
	}
	out := &AgentProviderDelegation{}

	if req.OpenCheckout != nil {
		tok, err := vdc.IssueOpenCheckoutMandateV2(signer, req.OpenCheckout, opts)
		if err != nil {
			return nil, err
		}
		out.CheckoutMandateToken = tok
	} else if req.Checkout != nil {
		tok, err := vdc.IssueDirectCheckoutMandate(signer, req.Checkout, opts)
		if err != nil {
			return nil, err
		}
		out.CheckoutMandateToken = tok
	}

	if req.OpenPayment != nil {
		tok, err := vdc.IssueOpenPaymentMandateV2(signer, req.OpenPayment, opts)
		if err != nil {
			return nil, err
		}
		out.PaymentMandateToken = tok
	} else if req.Payment != nil {
		tok, err := vdc.IssueDirectPaymentMandate(signer, req.Payment, opts)
		if err != nil {
			return nil, err
		}
		out.PaymentMandateToken = tok
	}

	return out, nil
}

// AgentProviderVerifyOptions configures verifying an Agent Provider root
// `sd-jwt-vc` (and optional downstream Shopping Agent `kb+sd-jwt` hops).
type AgentProviderVerifyOptions struct {
	TrustedProviders             TrustedProviderKeyResolver
	AllowedAlgs                  []string
	Now                          time.Time
	ClockSkew                    time.Duration
	ExpectedAudience             string
	ExpectedNonce                string
	AllowMissingExpectedAudNonce bool
}

// VerifyAgentProviderDelegation validates that the root issuer (`iss`) is trusted
// by `opts.TrustedProviders`, resolves its public key via `kid` or `x5c`, and
// verifies the complete 1-hop or multi-hop `dSD-JWT` chain.
func VerifyAgentProviderDelegation(ctx context.Context, token string, opts AgentProviderVerifyOptions) (*vdc.ParsedChain, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if opts.TrustedProviders == nil {
		return nil, fmt.Errorf("%w: TrustedProviders resolver is required", ErrUntrustedProvider)
	}
	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}

	// Build a KeyProvider that pairs the unverified root iss claim with the verified header.
	rootIssuer, err := extractUnverifiedRootIssuer(token)
	if err != nil || rootIssuer == "" {
		return nil, fmt.Errorf("%w: missing or malformed root iss claim", ErrUntrustedProvider)
	}
	providerAdapter := vdc.KeyProviderFunc(func(c context.Context, hdr vdc.JWSHeader, t time.Time) (crypto.PublicKey, error) {
		return opts.TrustedProviders.ResolveProviderKey(c, rootIssuer, hdr, t)
	})

	return vdc.VerifyChain(ctx, token, vdc.VerifyChainOptions{
		RootKeyProvider:              providerAdapter,
		Now:                          now,
		ClockSkew:                    opts.ClockSkew,
		AllowedAlgs:                  slices.Clone(opts.AllowedAlgs),
		ExpectedAudience:             opts.ExpectedAudience,
		ExpectedNonce:                opts.ExpectedNonce,
		AllowMissingExpectedAudNonce: opts.AllowMissingExpectedAudNonce,
		RequireExpiration:            true,
	})
}

func extractUnverifiedRootIssuer(token string) (string, error) {
	firstSegment, _, _ := strings.Cut(token, "~")
	parts := strings.Split(firstSegment, ".")
	if len(parts) != 3 || parts[1] == "" {
		return "", fmt.Errorf("%w: malformed root JWT", ErrUntrustedProvider)
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(parts[1])
	if err != nil {
		return "", err
	}
	var claims struct {
		ISS string `json:"iss"`
	}
	if err := json.Unmarshal(raw, &claims); err != nil {
		return "", err
	}
	return claims.ISS, nil
}

func decodeMapToStruct(v any, dst any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, dst)
}
