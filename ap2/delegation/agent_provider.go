package delegation

import (
	"context"
	"crypto"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"ap2.abcubed3.dev/mandate"
	"ap2.abcubed3.dev/vdc"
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
// It is safe for concurrent use.
type StaticProviderKeyRegistry struct {
	mu           sync.RWMutex
	keys         map[string]map[string]crypto.PublicKey
	roots        map[string]*x509.CertPool
	x5cProviders map[string]*vdc.X5COrKidKeyProvider
}

// NewStaticProviderKeyRegistry creates an empty [StaticProviderKeyRegistry].
func NewStaticProviderKeyRegistry() *StaticProviderKeyRegistry {
	return &StaticProviderKeyRegistry{
		keys:         make(map[string]map[string]crypto.PublicKey),
		roots:        make(map[string]*x509.CertPool),
		x5cProviders: make(map[string]*vdc.X5COrKidKeyProvider),
	}
}

// RegisterKey registers a public key under (issuer, kid).
func (r *StaticProviderKeyRegistry) RegisterKey(issuer, kid string, pub crypto.PublicKey) error {
	if issuer == "" || kid == "" || pub == nil {
		return fmt.Errorf("%w: issuer, kid, and public key are required", ErrUntrustedProvider)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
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
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.roots == nil {
		r.roots = make(map[string]*x509.CertPool)
	}
	r.roots[issuer] = pool
	if r.x5cProviders == nil {
		r.x5cProviders = make(map[string]*vdc.X5COrKidKeyProvider)
	}
	if dnsName, err := extractIssuerDNSName(issuer); err == nil {
		r.x5cProviders[issuer] = vdc.NewX5COrKidKeyProvider(pool, nil, vdc.WithDNSName(dnsName))
	} else {
		delete(r.x5cProviders, issuer)
	}
	return nil
}

// ResolveProviderKey verifies issuer trust and resolves either an x5c chain or explicit kid key.
func (r *StaticProviderKeyRegistry) ResolveProviderKey(ctx context.Context, issuer string, header vdc.JWSHeader, now time.Time) (crypto.PublicKey, error) {
	if issuer == "" {
		return nil, fmt.Errorf("%w: missing iss claim", ErrUntrustedProvider)
	}
	r.mu.RLock()
	byKID, hasIssuer := r.keys[issuer]
	rootPool, hasRoots := r.roots[issuer]
	x5cProv := r.x5cProviders[issuer]
	var kidPub crypto.PublicKey
	var hasKID bool
	if hasIssuer && header.Kid != "" {
		kidPub, hasKID = byKID[header.Kid]
	}
	r.mu.RUnlock()

	if !hasIssuer && !hasRoots {
		return nil, fmt.Errorf("%w: issuer %q is not trusted", ErrUntrustedProvider, issuer)
	}
	if len(header.X5C) > 0 {
		if !hasRoots {
			return nil, fmt.Errorf("%w: issuer %q has no trusted x5c roots", ErrUntrustedProvider, issuer)
		}
		if x5cProv == nil {
			dnsName, err := extractIssuerDNSName(issuer)
			if err != nil {
				return nil, fmt.Errorf("%w: invalid issuer DNS binding for %q: %w", ErrUntrustedProvider, issuer, err)
			}
			x5cProv = vdc.NewX5COrKidKeyProvider(rootPool, nil, vdc.WithDNSName(dnsName))
		}
		pub, err := x5cProv.ResolveKey(ctx, header, now)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrUntrustedProvider, err)
		}
		return pub, nil
	}
	if header.Kid == "" {
		return nil, fmt.Errorf("%w: missing kid for issuer %q", ErrUntrustedProvider, issuer)
	}
	if !hasKID {
		return nil, fmt.Errorf("%w: unknown kid %q for issuer %q", ErrUntrustedProvider, header.Kid, issuer)
	}
	return kidPub, nil
}

func extractIssuerDNSName(issuer string) (string, error) {
	if strings.Contains(issuer, "://") {
		u, err := url.Parse(issuer)
		if err != nil || u.Hostname() == "" {
			return "", errors.New("issuer URL missing valid hostname")
		}
		return u.Hostname(), nil
	}
	trimmed := strings.TrimSpace(issuer)
	if trimmed == "" || strings.ContainsAny(trimmed, " /\\@:?#") {
		return "", errors.New("issuer must be a valid hostname or URL")
	}
	return trimmed, nil
}

// AgentProviderIssueRequest configures issuing a Trusted Agent Provider `sd-jwt-vc`
// credential carrying either an Open mandate (`cnf.jwk` bound to Shopping Agent)
// or a Closed mandate for Direct flows.
type AgentProviderIssueRequest struct {
	Issuer  string
	Subject string
	KeyID   string
	X5C     []string
	SDAlg   string
	// HashMode is validated against supported vdc.HashMode* values when set.
	// Root sd-jwt-vc credentials do not carry a delegation hash mode (hash mode
	// applies to delegated vdc.DelegateMandate hops).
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
	if req.HashMode != "" && req.HashMode != vdc.HashModeSDHash && req.HashMode != vdc.HashModeIssuerJWTHash {
		return nil, fmt.Errorf("%w: unsupported hash_mode %q", ErrInvalidRequest, req.HashMode)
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
	_, afterFirst, ok := strings.Cut(firstSegment, ".")
	if !ok {
		return "", fmt.Errorf("%w: malformed root JWT", ErrUntrustedProvider)
	}
	payloadSeg, sigSeg, ok := strings.Cut(afterFirst, ".")
	if !ok || payloadSeg == "" || sigSeg == "" || strings.ContainsRune(sigSeg, '.') {
		return "", fmt.Errorf("%w: malformed root JWT", ErrUntrustedProvider)
	}
	if strings.ContainsAny(payloadSeg, "\r\n= \t+/") {
		return "", fmt.Errorf("%w: invalid root JWT base64url", ErrUntrustedProvider)
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(payloadSeg)
	if err != nil {
		return "", err
	}
	var claims struct {
		ISS string `json:"iss"`
	}
	if err := json.Unmarshal(raw, &claims); err != nil {
		return "", fmt.Errorf("%w: malformed root JWT payload: %w", ErrUntrustedProvider, err)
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
