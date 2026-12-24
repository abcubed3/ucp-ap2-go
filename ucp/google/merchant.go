package google

import (
	"bytes"
	"cmp"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ucp/ap2bridge"
	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/identity"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema/legacy"
	"github.com/abcubed3/ucp-ap2-go/ucp/signing"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport/mcp"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport/rest"
)

// MerchantConfig configures [BuildProfile] and [NewMerchantMux] for a Google
// UCP merchant server.
type MerchantConfig struct {
	// BaseURL is the merchant's public origin (e.g. "https://shop.example.com").
	BaseURL string
	// Mode selects the Google UCP integration mode (ModeNativeCheckout,
	// ModeCart, or ModeFull). When empty, it is inferred from Handlers.
	Mode Mode
	// Version is the primary UCP specification version advertised in
	// /.well-known/ucp (defaults to Version20260825).
	Version string
	// SupportedVersions optionally maps alternate UCP versions to profile URLs
	// serialized under ucp.supported_versions.
	SupportedVersions map[string]string
	// RESTBasePath is the URL prefix for UCP REST endpoints (default "/ucp").
	// Set to "/" to mount REST routes directly at the origin root.
	RESTBasePath string
	// EnableMCP mounts the MCP Streamable HTTP handler alongside REST.
	EnableMCP bool
	// MCPPath is the URL path for the MCP endpoint (default "/mcp" when EnableMCP is true).
	MCPPath string
	// Handlers supplies the merchant's capability-scoped UCP service handlers.
	Handlers transport.Handlers
	// GooglePay configures the com.google.pay handler advertised in both
	// /.well-known/ucp and checkout responses.
	GooglePay *GooglePayHandler
	// PaymentHandlers optionally adds extra payment handlers beyond GooglePay.
	PaymentHandlers map[string][]schema.PaymentHandlerEntry
	// Extensions optionally adds extra capability extensions to /.well-known/ucp.
	Extensions map[string][]schema.CapabilityEntry
	// SigningKeys lists public JWK signing keys published in /.well-known/ucp.
	SigningKeys []schema.SigningKey
	// SigningKeyID and SigningKey/SigningSigner optionally publish a P-256 JWK
	// in /.well-known/ucp and (when SignResponses is true) sign REST responses.
	SigningKeyID  string
	SigningKey    *ecdsa.PrivateKey
	SigningSigner crypto.Signer
	// SignResponses enables RFC 9421 ecdsa-p256-sha256 signing on outbound REST responses.
	SignResponses bool
	// APIKey, when non-empty, protects non-well-known routes via APIKeyMiddleware.
	APIKey string
	// APIKeyOptions customizes APIKeyMiddleware behavior.
	APIKeyOptions []APIKeyOption
	// TokenVerifier configures OAuth 2.0 Bearer authentication on REST and MCP endpoints.
	TokenVerifier identity.TokenVerifier
	// RequireLinkedIdentityOps optionally enforces Bearer authentication on the listed operations.
	RequireLinkedIdentityOps []string
	// OAuthMetadata, when non-nil, mounts /.well-known/oauth-authorization-server
	// publicly and declares dev.ucp.common.identity_linking in /.well-known/ucp.
	OAuthMetadata *identity.AuthorizationServerMetadata
	// RequireSignatures enforces RFC 9421 request signature verification on REST and MCP endpoints.
	RequireSignatures bool
	// VerifySignatureOptions customizes inbound RFC 9421 signature verification.
	VerifySignatureOptions *signing.VerifyOptions
	// AgentFetcher overrides the discovery.Fetcher used to resolve UCP-Agent profiles.
	AgentFetcher *discovery.Fetcher
	// AP2Config, when non-nil, wraps Handlers.Checkout with ap2bridge.WrapCheckoutService
	// and advertises dev.ucp.common.payment.ap2_mandate in /.well-known/ucp.
	AP2Config *ap2bridge.CheckoutMiddlewareConfig
	// DeclareOrderCapability declares dev.ucp.shopping.order in /.well-known/ucp
	// even when Handlers.Order is nil (typical for merchants pushing order
	// lifecycle webhooks to Google).
	DeclareOrderCapability bool
	// ProfileCacheMaxAge sets Cache-Control max-age on /.well-known/ucp (default 5m).
	ProfileCacheMaxAge time.Duration
	// WireValidationMode overrides outbound/inbound wire schema validation on the
	// shared ServiceWrapper (e.g. transport.WireValidationRequestOnly when emitting
	// Google's "unrecoverable" error severity against 2026-08-25 schemas).
	WireValidationMode transport.WireValidationMode
	// CheckoutSessionStore, when non-nil, is shared between the ServiceWrapper
	// and ap2bridge.WrapCheckoutService (when AP2Config is enabled).
	CheckoutSessionStore transport.CheckoutSessionStore
	// WrapperOptions appends extra transport.WrapperOption values to the shared ServiceWrapper.
	WrapperOptions []transport.WrapperOption
	// RESTOptions appends extra rest.ServerOption values to the REST handler.
	RESTOptions []rest.ServerOption
	// MCPOptions appends extra mcp.ServerOption values to the MCP handler.
	MCPOptions []mcp.ServerOption
	// AllowInsecureLoopback permits plain HTTP loopback URLs for local dev and tests.
	AllowInsecureLoopback bool
}

// MerchantServer bundles the wired Google UCP HTTP mux, discovery profile,
// shared [transport.ServiceWrapper], REST handler, and optional MCP handler.
// It implements [http.Handler].
//
// Always serve the [*MerchantServer] directly (for example via
// http.Server{Handler: srv}) rather than serving [MerchantServer.Mux] so that
// top-level middleware such as [APIKeyMiddleware] is enforced.
type MerchantServer struct {
	// Mux is the underlying route multiplexer. Callers should serve
	// *MerchantServer directly so top-level middleware (such as APIKeyMiddleware)
	// runs on non-well-known routes.
	Mux     *http.ServeMux
	Profile *schema.Profile
	Wrapper *transport.ServiceWrapper
	REST    http.Handler
	MCP     http.Handler
	handler http.Handler
}

// ServeHTTP dispatches HTTP requests through the configured merchant server
// middleware stack (keeping /.well-known/ endpoints publicly accessible).
func (s *MerchantServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if s == nil || s.handler == nil {
		http.NotFound(w, r)
		return
	}
	s.handler.ServeHTTP(w, r)
}

// BuildProfile constructs and validates a Google UCP /.well-known/ucp
// [*schema.Profile] from cfg.
func BuildProfile(cfg MerchantConfig) (*schema.Profile, error) {
	baseURL := strings.TrimSpace(cfg.BaseURL)
	if baseURL == "" {
		return nil, errors.New("google: BaseURL is required")
	}
	urlOpts := discovery.URLValidationOptions{AllowInsecureLoopback: cfg.AllowInsecureLoopback}
	parsedBase, err := discovery.ValidateURLWithOptions(baseURL, urlOpts)
	if err != nil {
		return nil, fmt.Errorf("google: invalid BaseURL %q: %w", discovery.ScrubURLForTelemetry(cfg.BaseURL), err)
	}
	cleanBase := strings.TrimSuffix(parsedBase.String(), "/")

	if cfg.Mode != "" && !cfg.Mode.Valid() {
		return nil, fmt.Errorf("google: invalid integration mode %q", cfg.Mode)
	}
	mode := resolveMerchantMode(cfg)

	ver := cmp.Or(strings.TrimSpace(cfg.Version), Version20260825)
	restBasePath := resolveRESTBasePath(cfg.RESTBasePath)
	restEndpoint := cleanBase + restBasePath

	profileOpts := []transport.ProfileOption{
		transport.WithProfileRESTEndpoint(restEndpoint),
		transport.WithProfileAllowInsecureLoopback(cfg.AllowInsecureLoopback),
	}

	if cfg.EnableMCP || strings.TrimSpace(cfg.MCPPath) != "" {
		mcpPath := resolveMCPPath(cfg.MCPPath)
		profileOpts = append(profileOpts, transport.WithProfileMCPEndpoint(cleanBase+mcpPath))
	}

	signingKeys, err := collectProfileSigningKeys(cfg)
	if err != nil {
		return nil, err
	}
	if len(signingKeys) > 0 {
		profileOpts = append(profileOpts, transport.WithProfileSigningKeys(signingKeys...))
	}

	paymentHandlers := clonePaymentHandlerMap(cfg.PaymentHandlers)
	if cfg.GooglePay != nil {
		entry, err := cfg.GooglePay.ToSchemaHandler()
		if err != nil {
			return nil, err
		}
		if paymentHandlers == nil {
			paymentHandlers = make(map[string][]schema.PaymentHandlerEntry, 1)
		}
		if !containsHandlerID(paymentHandlers[GooglePayHandlerName], entry.ID) {
			paymentHandlers[GooglePayHandlerName] = append(paymentHandlers[GooglePayHandlerName], entry)
		}
	}
	if len(paymentHandlers) > 0 {
		profileOpts = append(profileOpts, transport.WithProfilePaymentHandlers(paymentHandlers))
	}

	exts := cloneCapabilityMap(cfg.Extensions)
	if cfg.OAuthMetadata != nil {
		if err := cfg.OAuthMetadata.ValidateWithOptions(urlOpts); err != nil {
			return nil, fmt.Errorf("google: invalid OAuthMetadata: %w", err)
		}
		if exts == nil {
			exts = make(map[string][]schema.CapabilityEntry)
		}
		if len(exts[schema.CapabilityIdentityLinkingID]) == 0 {
			idCfg, err := json.Marshal(schema.IdentityLinkingConfig{
				AuthorizationServer: cfg.OAuthMetadata.Issuer,
				ScopesSupported:     slices.Clone(cfg.OAuthMetadata.ScopesSupported),
			})
			if err != nil {
				return nil, fmt.Errorf("google: marshaling identity_linking config: %w", err)
			}
			exts[schema.CapabilityIdentityLinkingID] = []schema.CapabilityEntry{{
				Version: ver,
				Spec:    "https://ucp.dev/" + ver + "/specification/identity-linking",
				Schema:  "https://ucp.dev/" + ver + "/schemas/identity_linking.schema.json",
				Config:  idCfg,
			}}
		}
	}

	if (cfg.DeclareOrderCapability || mode.IncludesNativeCheckout()) && cfg.Handlers.Order == nil {
		if exts == nil {
			exts = make(map[string][]schema.CapabilityEntry)
		}
		if len(exts[schema.CapabilityOrderID]) == 0 {
			exts[schema.CapabilityOrderID] = []schema.CapabilityEntry{{
				Version: ver,
				Spec:    "https://ucp.dev/" + ver + "/specification/order",
				Schema:  "https://ucp.dev/" + ver + "/schemas/order.schema.json",
			}}
		}
	}

	if len(exts) > 0 {
		profileOpts = append(profileOpts, transport.WithProfileExtensions(exts))
	}
	if cfg.AP2Config != nil {
		profileOpts = append(profileOpts, transport.WithProfileAP2Mandate())
	}

	prof, err := transport.BuildMerchantProfile(cleanBase, ver, cfg.Handlers, profileOpts...)
	if err != nil {
		return nil, fmt.Errorf("google: building merchant profile: %w", err)
	}

	if len(cfg.SupportedVersions) > 0 {
		validated := make(map[string]string, len(cfg.SupportedVersions))
		for _, k := range slices.Sorted(maps.Keys(cfg.SupportedVersions)) {
			rawURL := strings.TrimSpace(cfg.SupportedVersions[k])
			u, err := discovery.ValidateProfileURLWithOptions(rawURL, urlOpts)
			if err != nil {
				return nil, fmt.Errorf("google: invalid supported_versions[%q] URL %q: %w", k, discovery.ScrubURLForTelemetry(rawURL), err)
			}
			validated[k] = u.String()
		}
		if err := schema.EncodeExtension(&prof.UCP.Extensions, "supported_versions", validated); err != nil {
			return nil, fmt.Errorf("google: encoding supported_versions: %w", err)
		}
	}

	return prof, nil
}

// MarshalProfile encodes profile into UCP discovery JSON formatted for version
// (defaulting to profile.UCP.Version). For 2026-08-25, 2026-04-08, and
// 2026-01-23, it emits map-shaped services/capabilities/payment_handlers (with
// signing_keys mirrored alongside keys for 2026-04-08 and 2026-01-23); for
// 2026-01-11, it down-converts to array-shaped capabilities/payment_handlers
// and signing_keys via [legacy.Codec20260111].
func MarshalProfile(profile *schema.Profile, version string) ([]byte, error) {
	if profile == nil {
		return nil, errors.New("google: nil profile")
	}
	ver := cmp.Or(strings.TrimSpace(version), profile.UCP.Version, Version20260825)
	cp := cloneProfileForVersion(profile, ver)

	if err := cp.Validate(); err != nil {
		return nil, fmt.Errorf("google: invalid profile: %w", err)
	}

	raw, err := json.Marshal(cp)
	if err != nil {
		return nil, fmt.Errorf("google: marshaling profile: %w", err)
	}

	switch ver {
	case Version20260825:
		return raw, nil
	case Version20260408:
		return legacy.Codec20260408{}.DownconvertResponseJSON("profile", raw)
	case Version20260123:
		return legacy.Codec20260123{}.DownconvertResponseJSON("profile", raw)
	case Version20260111:
		return legacy.Codec20260111{}.DownconvertResponseJSON("profile", raw)
	default:
		return raw, nil
	}
}

// cloneProfileForVersion returns a deep clone of profile with ucp.version and
// matching UCP-versioned service/capability versions and https://ucp.dev/<ver>/
// spec/schema URLs updated to targetVer, while leaving independently versioned
// entries (such as com.google.pay pinned at 2026-01-23) unchanged.
func cloneProfileForVersion(profile *schema.Profile, targetVer string) *schema.Profile {
	cp := discovery.CloneProfile(profile)
	origVer := cp.UCP.Version
	cp.UCP.Version = targetVer
	if origVer == "" || origVer == targetVer {
		return cp
	}
	oldPrefix := "https://ucp.dev/" + origVer + "/"
	newPrefix := "https://ucp.dev/" + targetVer + "/"
	rewriteURL := func(raw string) string {
		if strings.HasPrefix(raw, oldPrefix) {
			return newPrefix + strings.TrimPrefix(raw, oldPrefix)
		}
		return raw
	}
	for svcName, bindings := range cp.UCP.Services {
		for i := range bindings {
			if bindings[i].Version == origVer {
				bindings[i].Version = targetVer
			}
			bindings[i].Spec = rewriteURL(bindings[i].Spec)
			bindings[i].Schema = rewriteURL(bindings[i].Schema)
		}
		cp.UCP.Services[svcName] = bindings
	}
	for capName, entries := range cp.UCP.Capabilities {
		for i := range entries {
			if entries[i].Version == origVer {
				entries[i].Version = targetVer
			}
			entries[i].Spec = rewriteURL(entries[i].Spec)
			entries[i].Schema = rewriteURL(entries[i].Schema)
		}
		cp.UCP.Capabilities[capName] = entries
	}
	for phName, entries := range cp.UCP.PaymentHandlers {
		if phName == GooglePayHandlerName {
			continue
		}
		for i := range entries {
			if entries[i].Version == origVer {
				entries[i].Version = targetVer
			}
			entries[i].Spec = rewriteURL(entries[i].Spec)
			entries[i].Schema = rewriteURL(entries[i].Schema)
		}
		cp.UCP.PaymentHandlers[phName] = entries
	}
	return cp
}

// NewMerchantMux wires a complete Google UCP merchant [*MerchantServer] with:
//   - Public /.well-known/ucp discovery (supporting ?version= selection, ETag,
//     304 If-None-Match, Cache-Control, GET/HEAD, and 405 Method Not Allowed).
//   - Optional public /.well-known/oauth-authorization-server metadata when
//     cfg.OAuthMetadata is configured.
//   - UCP REST endpoints mounted via [rest.WithBasePath] (preserving original
//     request paths for RFC 9421 verification) with [transport.WithLegacyCodecs]
//     enabled by default for 2026-04-08, 2026-01-11, and 2026-08-25 compatibility.
//   - Optional MCP Streamable HTTP handler sharing the same ServiceWrapper.
//   - Automatic com.google.pay payment handler injection into checkout responses
//     when cfg.GooglePay is configured.
//   - Optional AP2 mandate wrapping via [ap2bridge.WrapCheckoutService].
//   - Optional [APIKeyMiddleware], OAuth Bearer [identity.TokenVerifier], and
//     RFC 9421 signature verification.
func NewMerchantMux(cfg MerchantConfig) (*MerchantServer, error) {
	profile, err := BuildProfile(cfg)
	if err != nil {
		return nil, err
	}

	handlers := cfg.Handlers
	if cfg.GooglePay != nil && handlers.Checkout != nil {
		gpayRef, err := cfg.GooglePay.ToPaymentHandlerRef()
		if err != nil {
			return nil, err
		}
		handlers.Checkout = &googlePayCheckoutWrapper{
			next: handlers.Checkout,
			ref:  gpayRef,
		}
	}

	if cfg.AP2Config != nil && handlers.Checkout != nil {
		ap2Cfg := *cfg.AP2Config
		if ap2Cfg.MerchantProfile == nil {
			ap2Cfg.MerchantProfile = profile
		}
		if ap2Cfg.ExpectedMerchantID == "" && ap2Cfg.TenantID == "" {
			ap2Cfg.ExpectedMerchantID = strings.TrimSpace(cfg.BaseURL)
		}
		if ap2Cfg.CheckoutSessionStore == nil && cfg.CheckoutSessionStore != nil {
			ap2Cfg.CheckoutSessionStore = cfg.CheckoutSessionStore
		}
		wrappedCheckout, err := ap2bridge.WrapCheckoutService(handlers.Checkout, ap2Cfg)
		if err != nil {
			return nil, fmt.Errorf("google: wrapping checkout service with AP2 bridge: %w", err)
		}
		handlers.Checkout = wrappedCheckout
	}

	fetcher := cfg.AgentFetcher
	if fetcher == nil {
		fetcher = NewGoogleAgentFetcher(discovery.WithAllowInsecureLoopback(cfg.AllowInsecureLoopback))
	}

	serverProfiles := buildNegotiableServerProfiles(profile)
	wrapperOpts := []transport.WrapperOption{
		transport.WithServerProfiles(serverProfiles...),
		transport.WithMerchantURL(strings.TrimSpace(cfg.BaseURL)),
		transport.WithProfileFetcher(fetcher),
		transport.WithLegacyCodecs(),
		transport.WithAllowInsecureLoopback(cfg.AllowInsecureLoopback),
	}
	if cfg.CheckoutSessionStore != nil {
		wrapperOpts = append(wrapperOpts, transport.WithCheckoutSessionStore(cfg.CheckoutSessionStore))
	}
	if cfg.WireValidationMode != 0 {
		wrapperOpts = append(wrapperOpts, transport.WithWireValidationMode(cfg.WireValidationMode))
	}
	if cfg.TokenVerifier != nil {
		wrapperOpts = append(wrapperOpts, transport.WithTokenVerifier(cfg.TokenVerifier))
	}
	if len(cfg.RequireLinkedIdentityOps) > 0 {
		wrapperOpts = append(wrapperOpts, transport.WithRequireLinkedIdentity(cfg.RequireLinkedIdentityOps...))
	}
	wrapperOpts = append(wrapperOpts, cfg.WrapperOptions...)

	wrapper := transport.NewServiceWrapperFromHandlers(handlers, wrapperOpts...)

	restBasePath := resolveRESTBasePath(cfg.RESTBasePath)
	restOpts := make([]rest.ServerOption, 0, 4+len(cfg.RESTOptions))
	if restBasePath != "" {
		restOpts = append(restOpts, rest.WithBasePath(restBasePath))
	}
	if cfg.VerifySignatureOptions != nil {
		restOpts = append(restOpts, rest.WithVerifySignatures(*cfg.VerifySignatureOptions))
	} else if cfg.RequireSignatures {
		restOpts = append(restOpts, rest.WithRequireSignatures(true))
	}
	if cfg.SignResponses {
		signOpts, err := buildResponseSignOptions(cfg)
		if err != nil {
			return nil, err
		}
		restOpts = append(restOpts, rest.WithSignResponses(signOpts))
	}
	restOpts = append(restOpts, cfg.RESTOptions...)
	restHandler := rest.NewHandlerFromWrapper(wrapper, restOpts...)

	var mcpHandler http.Handler
	mcpEnabled := cfg.EnableMCP || strings.TrimSpace(cfg.MCPPath) != ""
	if mcpEnabled {
		mcpOpts := make([]mcp.ServerOption, 0, 2+len(cfg.MCPOptions))
		if cfg.VerifySignatureOptions != nil {
			mcpOpts = append(mcpOpts, mcp.WithVerifySignatures(*cfg.VerifySignatureOptions))
		} else if cfg.RequireSignatures {
			mcpOpts = append(mcpOpts, mcp.WithRequireSignatures(true))
		}
		mcpOpts = append(mcpOpts, cfg.MCPOptions...)
		mcpHandler = mcp.NewHandlerFromWrapper(wrapper, mcpOpts...)
	}

	wellKnownHandler, err := newGoogleWellKnownHandler(profile, profile.UCP.Version, cfg.ProfileCacheMaxAge)
	if err != nil {
		return nil, err
	}

	mux := http.NewServeMux()
	mux.Handle(discovery.WellKnownPath, wellKnownHandler)
	if cfg.OAuthMetadata != nil {
		oauthPath := identity.WellKnownOAuthPath
		if strings.TrimSpace(cfg.OAuthMetadata.Issuer) != "" {
			if metaURL, mErr := identity.MetadataURLWithOptions(cfg.OAuthMetadata.Issuer, discovery.URLValidationOptions{AllowInsecureLoopback: cfg.AllowInsecureLoopback}); mErr == nil && metaURL.Path != "" {
				oauthPath = metaURL.Path
			}
		}
		mux.Handle(oauthPath, identity.NewMetadataHandler(*cfg.OAuthMetadata))
	}
	if restBasePath != "" {
		mux.Handle(restBasePath+"/", restHandler)
	} else {
		mux.Handle("/", restHandler)
	}
	if mcpEnabled {
		mcpPath := resolveMCPPath(cfg.MCPPath)
		mux.Handle(mcpPath, mcpHandler)
	}

	var topHandler http.Handler = mux
	if cfg.APIKey != "" {
		topHandler = APIKeyMiddleware(cfg.APIKey, cfg.APIKeyOptions...)(mux)
	}

	return &MerchantServer{
		Mux:     mux,
		Profile: profile,
		Wrapper: wrapper,
		REST:    restHandler,
		MCP:     mcpHandler,
		handler: topHandler,
	}, nil
}

func buildNegotiableServerProfiles(primary *schema.Profile) []*discovery.Profile {
	profiles := []*discovery.Profile{primary}
	seen := map[string]struct{}{
		primary.UCP.Version: {},
	}
	for _, ver := range []string{Version20260825, Version20260408, Version20260123, Version20260111} {
		if _, ok := seen[ver]; ok {
			continue
		}
		seen[ver] = struct{}{}
		profiles = append(profiles, cloneProfileForVersion(primary, ver))
	}
	return profiles
}

func resolveMerchantMode(cfg MerchantConfig) Mode {
	if cfg.Mode != "" {
		return cfg.Mode
	}
	hasCheckout := cfg.Handlers.Checkout != nil
	hasCart := cfg.Handlers.Cart != nil
	switch {
	case hasCheckout && hasCart:
		return ModeFull
	case hasCart:
		return ModeCart
	case hasCheckout:
		return ModeNativeCheckout
	default:
		return ModeNativeCheckout
	}
}

func resolveRESTBasePath(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "/ucp"
	}
	if trimmed == "/" {
		return ""
	}
	if !strings.HasPrefix(trimmed, "/") {
		trimmed = "/" + trimmed
	}
	return strings.TrimSuffix(trimmed, "/")
}

func resolveMCPPath(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "/mcp"
	}
	if !strings.HasPrefix(trimmed, "/") {
		trimmed = "/" + trimmed
	}
	return strings.TrimSuffix(trimmed, "/")
}

func collectProfileSigningKeys(cfg MerchantConfig) ([]schema.SigningKey, error) {
	keys := slices.Clone(cfg.SigningKeys)
	rawSigner := cfg.SigningSigner
	if rawSigner == nil && cfg.SigningKey != nil {
		rawSigner = cfg.SigningKey
	}
	if rawSigner != nil && strings.TrimSpace(cfg.SigningKeyID) != "" {
		cached, err := signing.ValidateP256Signer(rawSigner)
		if err != nil {
			return nil, fmt.Errorf("google: invalid merchant signing key: %w", err)
		}
		jwk, err := signing.ECDSAPublicKeyToJWK(strings.TrimSpace(cfg.SigningKeyID), cached.PublicKey())
		if err != nil {
			return nil, fmt.Errorf("google: encoding merchant signing JWK: %w", err)
		}
		alreadyPresent := false
		for _, existing := range keys {
			if existing.Kid == jwk.Kid {
				alreadyPresent = true
				break
			}
		}
		if !alreadyPresent {
			keys = append(keys, jwk)
		}
	}
	return keys, nil
}

func buildResponseSignOptions(cfg MerchantConfig) (signing.SignOptions, error) {
	keyID := strings.TrimSpace(cfg.SigningKeyID)
	if keyID == "" {
		return signing.SignOptions{}, errors.New("google: SigningKeyID is required when SignResponses is enabled")
	}
	rawSigner := cfg.SigningSigner
	if rawSigner == nil && cfg.SigningKey != nil {
		rawSigner = cfg.SigningKey
	}
	cached, err := signing.ValidateP256Signer(rawSigner)
	if err != nil {
		return signing.SignOptions{}, fmt.Errorf("google: invalid response signing key: %w", err)
	}
	return signing.SignOptions{
		KeyID:  keyID,
		Signer: cached,
	}, nil
}

func clonePaymentHandlerMap(in map[string][]schema.PaymentHandlerEntry) map[string][]schema.PaymentHandlerEntry {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string][]schema.PaymentHandlerEntry, len(in))
	for k, list := range in {
		cp := make([]schema.PaymentHandlerEntry, len(list))
		for i, item := range list {
			item.Config = bytes.Clone(item.Config)
			cp[i] = item
		}
		out[k] = cp
	}
	return out
}

func cloneCapabilityMap(in map[string][]schema.CapabilityEntry) map[string][]schema.CapabilityEntry {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string][]schema.CapabilityEntry, len(in))
	for k, list := range in {
		cp := make([]schema.CapabilityEntry, len(list))
		for i, item := range list {
			item.Extends = slices.Clone(item.Extends)
			item.Config = bytes.Clone(item.Config)
			item.Extensions = schema.CloneExtensions(item.Extensions)
			cp[i] = item
		}
		out[k] = cp
	}
	return out
}

func containsHandlerID(list []schema.PaymentHandlerEntry, id string) bool {
	for _, entry := range list {
		if entry.ID == id {
			return true
		}
	}
	return false
}

type preparedProfileResponse struct {
	body []byte
	etag string
}

func newGoogleWellKnownHandler(profile *schema.Profile, primaryVersion string, cacheMaxAge time.Duration) (http.Handler, error) {
	primaryBody, err := MarshalProfile(profile, primaryVersion)
	if err != nil {
		return nil, err
	}
	primary := preparedProfileResponse{
		body: primaryBody,
		etag: computeWeakFreeETag(primaryBody),
	}

	byVersion := map[string]preparedProfileResponse{
		primaryVersion: primary,
	}
	for _, ver := range []string{Version20260825, Version20260408, Version20260123, Version20260111} {
		if _, exists := byVersion[ver]; exists {
			continue
		}
		b, err := MarshalProfile(profile, ver)
		if err != nil {
			continue
		}
		byVersion[ver] = preparedProfileResponse{
			body: b,
			etag: computeWeakFreeETag(b),
		}
	}

	cacheControl := formatProfileCacheControl(cacheMaxAge)

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("X-Content-Type-Options", "nosniff")
			w.WriteHeader(http.StatusMethodNotAllowed)
			_, _ = w.Write([]byte(`{"code":"method_not_allowed","message":"only GET and HEAD are allowed"}`))
			return
		}

		chosen := primary
		if reqVer := strings.TrimSpace(r.URL.Query().Get("version")); reqVer != "" {
			if match, ok := byVersion[reqVer]; ok {
				chosen = match
			}
		}

		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", cacheControl)
		w.Header().Set("ETag", chosen.etag)

		if ifNoneMatchMatches(r.Header.Get("If-None-Match"), chosen.etag) {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(chosen.body)))
		w.WriteHeader(http.StatusOK)
		if r.Method != http.MethodHead {
			_, _ = w.Write(chosen.body) // #nosec G705 -- pre-marshaled JSON discovery profile with application/json and nosniff
		}
	}), nil
}

func computeWeakFreeETag(body []byte) string {
	sum := sha256.Sum256(body)
	return `"` + hex.EncodeToString(sum[:]) + `"`
}

func formatProfileCacheControl(maxAge time.Duration) string {
	if maxAge < 0 {
		return "no-store"
	}
	if maxAge == 0 {
		maxAge = 5 * time.Minute
	}
	secs := int64(maxAge / time.Second)
	return "public, max-age=" + strconv.FormatInt(secs, 10)
}

func ifNoneMatchMatches(headerVal, etag string) bool {
	if strings.TrimSpace(headerVal) == "" {
		return false
	}
	for part := range strings.SplitSeq(headerVal, ",") {
		tag := strings.TrimSpace(part)
		if tag == "*" || tag == etag || strings.TrimPrefix(tag, "W/") == etag {
			return true
		}
	}
	return false
}

// googlePayCheckoutWrapper ensures every checkout response returned by next
// advertises the merchant's com.google.pay payment handler in payment.handlers.
type googlePayCheckoutWrapper struct {
	next transport.CheckoutService
	ref  schema.PaymentHandlerRef
}

func (w *googlePayCheckoutWrapper) inject(chk *schema.Checkout) *schema.Checkout {
	if chk == nil {
		return nil
	}
	if chk.Payment == nil {
		chk.Payment = &schema.PaymentBlock{}
	}
	for _, h := range chk.Payment.Handlers {
		if h.ID == w.ref.ID && h.Name == w.ref.Name {
			return chk
		}
	}
	cp := w.ref
	cp.Config = bytes.Clone(w.ref.Config)
	chk.Payment.Handlers = append(chk.Payment.Handlers, cp)
	chk.ClearWireJSON()
	return chk
}

func (w *googlePayCheckoutWrapper) CreateCheckout(ctx context.Context, req *schema.CreateCheckoutRequest) (*schema.Checkout, error) {
	chk, err := w.next.CreateCheckout(ctx, req)
	if err != nil {
		return nil, err
	}
	return w.inject(chk), nil
}

func (w *googlePayCheckoutWrapper) GetCheckout(ctx context.Context, id string) (*schema.Checkout, error) {
	chk, err := w.next.GetCheckout(ctx, id)
	if err != nil {
		return nil, err
	}
	return w.inject(chk), nil
}

func (w *googlePayCheckoutWrapper) UpdateCheckout(ctx context.Context, id string, req *schema.UpdateCheckoutRequest) (*schema.Checkout, error) {
	chk, err := w.next.UpdateCheckout(ctx, id, req)
	if err != nil {
		return nil, err
	}
	return w.inject(chk), nil
}

func (w *googlePayCheckoutWrapper) CompleteCheckout(ctx context.Context, id string, req *schema.CompleteCheckoutRequest) (*schema.Checkout, error) {
	chk, err := w.next.CompleteCheckout(ctx, id, req)
	if err != nil {
		return nil, err
	}
	return w.inject(chk), nil
}

func (w *googlePayCheckoutWrapper) CancelCheckout(ctx context.Context, id string) (*schema.Checkout, error) {
	chk, err := w.next.CancelCheckout(ctx, id)
	if err != nil {
		return nil, err
	}
	return w.inject(chk), nil
}
