// Package merchant implements a conformant UCP 2026-08-25 merchant server
// combining /.well-known/ucp discovery, dual REST and MCP handlers, Discounts
// and Loyalty extensions, ap2bridge authorization/verification/receipts,
// OpenTelemetry instrumentation (ap2otel + ucpotel), and RFC 9421 signed
// order lifecycle webhooks.
package merchant

import (
	"cmp"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ap2/receipt"
	ap2telemetry "github.com/abcubed3/ucp-ap2-go/ap2/telemetry"
	"github.com/abcubed3/ucp-ap2-go/ap2/vdc"
	"github.com/abcubed3/ucp-ap2-go/ap2/verify"
	"github.com/abcubed3/ucp-ap2-go/ap2bridge"
	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/negotiate"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/signing"
	ucptelemetry "github.com/abcubed3/ucp-ap2-go/ucp/telemetry"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport/mcp"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport/rest"
	"github.com/abcubed3/ucp-ap2-go/ucp/ucpcheck"
	"github.com/abcubed3/ucp-ap2-go/ucp/webhooks"
)

// AgentWebhookExtensionKey is the optional discovery profile extension key
// advertising an agent's order lifecycle webhook receiver URL.
const AgentWebhookExtensionKey = "com.example.order_webhook_url"

// UserKeyResolver resolves the trusted buyer root public JWK for AP2 verification.
type UserKeyResolver func(ctx context.Context, completeReq *schema.CompleteCheckoutRequest) (*vdc.JWK, error)

// WebhookTargetResolver determines the webhook receiver URL for a completed order.
type WebhookTargetResolver func(ctx context.Context, call *transport.CallContext, req *schema.CompleteCheckoutRequest) string

// Option configures a [Server].
type Option func(*options)

type options struct {
	baseURL               string
	merchantID            string
	processorID           string
	signingKeyID          string
	signingKey            *ecdsa.PrivateKey
	processorKeyID        string
	processorKey          ed25519.PrivateKey
	userPublicKey         *vdc.JWK
	userKeyResolver       UserKeyResolver
	agentPublicKey        *vdc.JWK
	fetcher               *discovery.Fetcher
	agentResolver         transport.AgentProfileResolver
	httpClient            *http.Client
	allowPrivate          bool
	webhookURL            string
	webhookTargetResolver WebhookTargetResolver
	ap2Observer           ap2telemetry.Observer
	ucpHook               ucptelemetry.Hook
	requireSignatures     bool
	clock                 func() time.Time
	redemptionGuard       *ap2bridge.RedemptionGuard
}

// WithBaseURL overrides the merchant base URL advertised in /.well-known/ucp.
func WithBaseURL(baseURL string) Option {
	return func(o *options) { o.baseURL = strings.TrimSuffix(baseURL, "/") }
}

// WithMerchantID sets the merchant identifier enforced in AP2 mandate verification
// and Payment/Checkout receipts (defaults to the merchant base URL).
func WithMerchantID(id string) Option {
	return func(o *options) { o.merchantID = id }
}

// WithProcessorID sets the processor identifier attached to signed PaymentReceipts.
func WithProcessorID(id string) Option {
	return func(o *options) { o.processorID = id }
}

// WithSigningKey sets the merchant ECDSA P-256 signing key used for
// /.well-known/ucp signing_keys, Checkout authorizations, CheckoutReceipts, and webhooks.
func WithSigningKey(keyID string, priv *ecdsa.PrivateKey) Option {
	return func(o *options) {
		o.signingKeyID = keyID
		o.signingKey = priv
	}
}

// WithProcessorKey sets the Ed25519 key used to sign PaymentReceipts.
func WithProcessorKey(keyID string, priv ed25519.PrivateKey) Option {
	return func(o *options) {
		o.processorKeyID = keyID
		o.processorKey = priv
	}
}

// WithUserPublicKey configures the trusted root buyer JWK for AP2 mandate verification.
func WithUserPublicKey(jwk *vdc.JWK) Option {
	return func(o *options) { o.userPublicKey = jwk }
}

// WithUserKeyResolver configures dynamic resolution of trusted buyer root JWKs.
func WithUserKeyResolver(r UserKeyResolver) Option {
	return func(o *options) { o.userKeyResolver = r }
}

// WithAgentPublicKey optionally pins the expected delegated agent AP2 key JWK.
func WithAgentPublicKey(jwk *vdc.JWK) Option {
	return func(o *options) { o.agentPublicKey = jwk }
}

// WithProfileFetcher sets the [*discovery.Fetcher] used to resolve UCP-Agent profiles.
func WithProfileFetcher(f *discovery.Fetcher) Option {
	return func(o *options) { o.fetcher = f }
}

// WithAgentProfileResolver overrides UCP-Agent profile resolution.
func WithAgentProfileResolver(r transport.AgentProfileResolver) Option {
	return func(o *options) { o.agentResolver = r }
}

// WithHTTPClient injects an *http.Client used by the outbound webhook sender.
func WithHTTPClient(client *http.Client) Option {
	return func(o *options) { o.httpClient = client }
}

// WithAllowPrivateNetworks permits loopback and private network targets for local tests.
func WithAllowPrivateNetworks(allow bool) Option {
	return func(o *options) { o.allowPrivate = allow }
}

// WithWebhookURL sets a static order lifecycle webhook receiver URL.
func WithWebhookURL(targetURL string) Option {
	return func(o *options) { o.webhookURL = targetURL }
}

// WithWebhookTargetResolver resolves a webhook target URL per completed checkout.
func WithWebhookTargetResolver(r WebhookTargetResolver) Option {
	return func(o *options) { o.webhookTargetResolver = r }
}

// WithAP2Observer attaches an [ap2telemetry.Observer] (such as ap2otel) for AP2 verification telemetry.
func WithAP2Observer(obs ap2telemetry.Observer) Option {
	return func(o *options) { o.ap2Observer = obs }
}

// WithUCPHook attaches a [ucptelemetry.Hook] (such as ucpotel) for discovery,
// negotiation, transport, and webhook telemetry.
func WithUCPHook(hook ucptelemetry.Hook) Option {
	return func(o *options) { o.ucpHook = hook }
}

// WithRequireSignatures controls RFC 9421 request signature enforcement (default true).
func WithRequireSignatures(required bool) Option {
	return func(o *options) { o.requireSignatures = required }
}

// WithClock overrides the clock used for mandate validation, receipts, and telemetry.
func WithClock(clock func() time.Time) Option {
	return func(o *options) {
		if clock != nil {
			o.clock = clock
		}
	}
}

// WithRedemptionGuard injects a custom [*ap2bridge.RedemptionGuard] for anti-replay
// and cumulative budget accounting.
func WithRedemptionGuard(g *ap2bridge.RedemptionGuard) Option {
	return func(o *options) { o.redemptionGuard = g }
}

// Server exposes /.well-known/ucp, REST (/ucp/...), and MCP (/mcp) endpoints
// backed by a shared [transport.ServiceWrapper] with full AP2 mandate and
// receipt support.
type Server struct {
	baseURL        string
	merchantID     string
	processorID    string
	signingKeyID   string
	signingKey     *ecdsa.PrivateKey
	processorKeyID string
	processorKey   ed25519.PrivateKey
	processorPub   ed25519.PublicKey
	profile        *discovery.Profile
	etag           string
	wellKnownHits  atomic.Int64
	service        *ap2MerchantService
	wrapper        *transport.ServiceWrapper
	restHandler    http.Handler
	mcpHandler     http.Handler
	mux            *http.ServeMux
}

// NewServer constructs a conformant AP2-enabled UCP merchant [*Server].
func NewServer(opts ...Option) (*Server, error) {
	cfg := options{
		baseURL:           ucpcheck.DefaultBaseURL,
		processorID:       "proc.ucp-example.com",
		signingKeyID:      "merchant-es256-k1",
		processorKeyID:    "processor-ed-k1",
		ucpHook:           ucptelemetry.Nop(),
		requireSignatures: true,
		clock:             time.Now,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}

	u, err := discovery.ValidateEndpointURL(cfg.baseURL)
	if err != nil {
		return nil, fmt.Errorf("merchant: invalid baseURL %q: %w", cfg.baseURL, err)
	}
	cfg.baseURL = u.String()
	if cfg.merchantID == "" {
		cfg.merchantID = cfg.baseURL
	}

	if cfg.signingKey == nil {
		priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, fmt.Errorf("merchant: generating ECDSA P-256 key: %w", err)
		}
		cfg.signingKey = priv
	}
	var procPub ed25519.PublicKey
	if cfg.processorKey == nil {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, fmt.Errorf("merchant: generating processor Ed25519 key: %w", err)
		}
		cfg.processorKey = priv
		procPub = pub
	} else {
		var ok bool
		procPub, ok = cfg.processorKey.Public().(ed25519.PublicKey)
		if !ok {
			return nil, errors.New("merchant: processor key did not yield ed25519.PublicKey")
		}
	}

	jwk, err := signing.ECDSAPublicKeyToJWK(cfg.signingKeyID, &cfg.signingKey.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("merchant: converting signing key to JWK: %w", err)
	}

	profile := buildProfile(cfg.baseURL, jwk)
	if err := discovery.VerifyProfileAuthorities(profile); err != nil {
		return nil, fmt.Errorf("merchant: profile authority verification failed: %w", err)
	}

	guard := cfg.redemptionGuard
	if guard == nil {
		guard = ap2bridge.NewRedemptionGuard(ap2bridge.WithClock(cfg.clock))
	}

	senderOpts := []webhooks.SenderOption{
		webhooks.WithSigningKey(cfg.signingKeyID, cfg.signingKey),
		webhooks.WithClock(cfg.clock),
		webhooks.WithTelemetryHook(cfg.ucpHook),
		webhooks.WithAllowPrivateNetworks(cfg.allowPrivate),
	}
	if cfg.httpClient != nil {
		senderOpts = append(senderOpts, webhooks.WithHTTPClient(cfg.httpClient))
	}
	whSender := webhooks.NewSender(senderOpts...)

	svc := &ap2MerchantService{
		Merchant:              ucpcheck.NewMerchant(cfg.baseURL, cfg.clock),
		merchantID:            cfg.merchantID,
		processorID:           cfg.processorID,
		merchantKeyID:         cfg.signingKeyID,
		merchantKey:           cfg.signingKey,
		processorKeyID:        cfg.processorKeyID,
		processorKey:          cfg.processorKey,
		userPublicKey:         cfg.userPublicKey,
		userKeyResolver:       cfg.userKeyResolver,
		agentKey:              cfg.agentPublicKey,
		ap2Observer:           cfg.ap2Observer,
		redemptionGuard:       guard,
		webhookSender:         whSender,
		webhookURL:            cfg.webhookURL,
		webhookTargetResolver: cfg.webhookTargetResolver,
		clock:                 cfg.clock,
		sessions:              make(map[string]*negotiate.NegotiatedSession),
		signedCheckouts:       make(map[string][]byte),
		completingCheckouts:   make(map[string]struct{}),
		completedCheckouts:    make(map[string][]byte),
	}

	wrapperOpts := []transport.WrapperOption{
		transport.WithMerchantProfile(profile),
		transport.WithMerchantURL(cfg.baseURL),
		transport.WithTelemetryHook(cfg.ucpHook),
		transport.WithClock(cfg.clock),
		transport.WithRequireUCPAgent(true),
		transport.WithAllowedOrigins([]string{"https://agent.example"}),
	}
	if cfg.fetcher != nil {
		wrapperOpts = append(wrapperOpts, transport.WithProfileFetcher(cfg.fetcher))
	}
	if cfg.agentResolver != nil {
		wrapperOpts = append(wrapperOpts, transport.WithAgentProfileResolver(cfg.agentResolver))
	}
	wrapper := transport.NewServiceWrapper(svc, wrapperOpts...)

	var restOpts []rest.ServerOption
	restOpts = append(restOpts, rest.WithBasePath("/ucp"))
	if cfg.requireSignatures {
		restOpts = append(restOpts, rest.WithVerifySignatures(signing.VerifyOptions{
			Clock:                cfg.clock,
			RequireContentDigest: true,
		}))
	}
	restHandler := rest.NewHandlerFromWrapper(wrapper, restOpts...)

	var mcpOpts []mcp.ServerOption
	mcpOpts = append(mcpOpts, mcp.WithRequireSession(true))
	if cfg.requireSignatures {
		mcpOpts = append(mcpOpts, mcp.WithVerifySignatures(signing.VerifyOptions{
			Clock:                cfg.clock,
			RequireContentDigest: true,
		}))
	}
	mcpHandler := mcp.NewHandlerFromWrapper(wrapper, mcpOpts...)

	s := &Server{
		baseURL:        cfg.baseURL,
		merchantID:     cfg.merchantID,
		processorID:    cfg.processorID,
		signingKeyID:   cfg.signingKeyID,
		signingKey:     cfg.signingKey,
		processorKeyID: cfg.processorKeyID,
		processorKey:   cfg.processorKey,
		processorPub:   procPub,
		profile:        profile,
		etag:           `"ucp-merchant-2026-08-25-v1"`,
		service:        svc,
		wrapper:        wrapper,
		restHandler:    restHandler,
		mcpHandler:     mcpHandler,
		mux:            http.NewServeMux(),
	}
	s.mux.HandleFunc("GET /.well-known/ucp", s.handleWellKnown)
	s.mux.HandleFunc("GET /healthz", s.handleHealthz)
	s.mux.Handle("/ucp/", restHandler)
	s.mux.Handle("/mcp", mcpHandler)

	return s, nil
}

// ServeHTTP implements [http.Handler].
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mux.ServeHTTP(w, r)
}

// Profile returns a deep copy of the advertised /.well-known/ucp profile.
func (s *Server) Profile() *discovery.Profile { return discovery.CloneProfile(s.profile) }

// RESTEndpoint returns the merchant's UCP REST endpoint URL.
func (s *Server) RESTEndpoint() string { return s.baseURL + "/ucp" }

// MCPEndpoint returns the merchant's UCP MCP Streamable HTTP endpoint URL.
func (s *Server) MCPEndpoint() string { return s.baseURL + "/mcp" }

// MerchantID returns the merchant identifier enforced during AP2 verification.
func (s *Server) MerchantID() string { return s.merchantID }

// SigningKeyID returns the merchant's signing key identifier.
func (s *Server) SigningKeyID() string { return s.signingKeyID }

// MerchantPublicKey returns the merchant's ECDSA P-256 public verification key.
func (s *Server) MerchantPublicKey() *ecdsa.PublicKey { return &s.signingKey.PublicKey }

// ProcessorPublicKey returns the payment processor's Ed25519 public verification key.
func (s *Server) ProcessorPublicKey() ed25519.PublicKey { return slices.Clone(s.processorPub) }

// WellKnownHits returns the number of HTTP requests served by /.well-known/ucp.
func (s *Server) WellKnownHits() int64 { return s.wellKnownHits.Load() }

// WebhookAcks returns a copy of all order lifecycle webhook acknowledgments received.
func (s *Server) WebhookAcks() []webhooks.Ack {
	return s.service.webhookAckList()
}

func (s *Server) handleWellKnown(w http.ResponseWriter, r *http.Request) {
	s.wellKnownHits.Add(1)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "max-age=60")
	w.Header().Set("ETag", s.etag)
	if r.Header.Get("If-None-Match") == s.etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	_ = json.NewEncoder(w).Encode(s.profile)
}

func (s *Server) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`{"status":"ok"}`))
}

func buildProfile(baseURL string, jwk discovery.SigningKey) *discovery.Profile {
	return &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version: schema.SpecVersion,
			Services: map[string]discovery.ServiceEntry{
				transport.DefaultShoppingService: {
					Version: schema.SpecVersion,
					Spec:    "https://ucp.dev/2026-08-25/specification/overview",
					REST: &schema.TransportBinding{
						Schema:   "https://ucp.dev/2026-08-25/services/shopping/rest.openapi.json",
						Endpoint: baseURL + "/ucp",
					},
					MCP: &schema.TransportBinding{
						Schema:   "https://ucp.dev/2026-08-25/services/shopping/mcp.openrpc.json",
						Endpoint: baseURL + "/mcp",
					},
					A2A: &schema.TransportBinding{
						Schema:   "https://ucp.dev/2026-08-25/services/shopping/a2a.agent.json",
						Endpoint: baseURL + "/a2a",
					},
					Embedded: &schema.TransportBinding{
						Schema:         "https://ucp.dev/2026-08-25/services/shopping/embedded.json",
						ContinueURL:    baseURL + "/embedded/checkout",
						AllowedOrigins: []string{"https://agent.example"},
					},
				},
			},
			Capabilities: []discovery.Capability{
				{
					Name:    schema.CapabilityCheckoutID,
					Version: schema.SpecVersion,
					Spec:    "https://ucp.dev/2026-08-25/specification/checkout",
					Schema:  "https://ucp.dev/2026-08-25/schemas/checkout.schema.json",
				},
				{
					Name:    schema.CapabilityCartID,
					Version: schema.SpecVersion,
					Spec:    "https://ucp.dev/2026-08-25/specification/cart",
					Schema:  "https://ucp.dev/2026-08-25/schemas/cart.schema.json",
				},
				{
					Name:    schema.CapabilityCatalogID,
					Version: schema.SpecVersion,
					Spec:    "https://ucp.dev/2026-08-25/specification/catalog",
					Schema:  "https://ucp.dev/2026-08-25/schemas/catalog.schema.json",
				},
				{
					Name:    schema.CapabilityLocationID,
					Version: schema.SpecVersion,
					Spec:    "https://ucp.dev/2026-08-25/specification/location",
					Schema:  "https://ucp.dev/2026-08-25/schemas/location.schema.json",
				},
				{
					Name:    schema.CapabilityOrderID,
					Version: schema.SpecVersion,
					Spec:    "https://ucp.dev/2026-08-25/specification/order",
					Schema:  "https://ucp.dev/2026-08-25/schemas/order.schema.json",
				},
				{
					Name:    schema.DiscountExtensionID,
					Version: schema.SpecVersion,
					Spec:    "https://ucp.dev/2026-08-25/specification/discount",
					Schema:  "https://ucp.dev/2026-08-25/schemas/discount.schema.json",
					Extends: []string{schema.CapabilityCheckoutID},
				},
				{
					Name:    schema.LoyaltyExtensionID,
					Version: schema.SpecVersion,
					Spec:    "https://ucp.dev/2026-08-25/specification/loyalty",
					Schema:  "https://ucp.dev/2026-08-25/schemas/loyalty.schema.json",
					Extends: []string{schema.CapabilityCheckoutID},
				},
				{
					Name:    schema.AP2MandateExtensionID,
					Version: schema.SpecVersion,
					Spec:    "https://ucp.dev/2026-08-25/specification/ap2-mandate",
					Extends: []string{schema.CapabilityCheckoutID},
				},
			},
		},
		SigningKeys: []discovery.SigningKey{jwk},
		Payment: &discovery.PaymentConfig{
			Handlers: []discovery.PaymentHandlerRef{
				{ID: "card", Name: "com.example.card", Version: "1.0"},
				{ID: "ap2_mandate", Name: schema.AP2MandateExtensionID, Version: schema.SpecVersion},
			},
		},
	}
}

type ap2MerchantService struct {
	*ucpcheck.Merchant

	merchantID            string
	processorID           string
	merchantKeyID         string
	merchantKey           *ecdsa.PrivateKey
	processorKeyID        string
	processorKey          ed25519.PrivateKey
	userPublicKey         *vdc.JWK
	userKeyResolver       UserKeyResolver
	agentKey              *vdc.JWK
	ap2Observer           ap2telemetry.Observer
	redemptionGuard       *ap2bridge.RedemptionGuard
	webhookSender         *webhooks.Sender
	webhookURL            string
	webhookTargetResolver WebhookTargetResolver
	clock                 func() time.Time

	mu                  sync.Mutex
	sessions            map[string]*negotiate.NegotiatedSession
	signedCheckouts     map[string][]byte
	completingCheckouts map[string]struct{}
	completedCheckouts  map[string][]byte
	webhookAcks         []webhooks.Ack
}

func (s *ap2MerchantService) CreateCheckout(ctx context.Context, req *schema.CreateCheckoutRequest) (*schema.Checkout, error) {
	chk, err := s.Merchant.CreateCheckout(ctx, req)
	if err != nil {
		return nil, err
	}
	return s.signAndRecordCheckout(ctx, chk)
}

func (s *ap2MerchantService) UpdateCheckout(ctx context.Context, id string, req *schema.UpdateCheckoutRequest) (*schema.Checkout, error) {
	chk, err := s.Merchant.UpdateCheckout(ctx, id, req)
	if err != nil {
		return nil, err
	}
	return s.signAndRecordCheckout(ctx, chk)
}

func (s *ap2MerchantService) GetCheckout(ctx context.Context, id string) (*schema.Checkout, error) {
	chk, err := s.Merchant.GetCheckout(ctx, id)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	raw := slices.Clone(s.completedCheckouts[id])
	if len(raw) == 0 {
		raw = slices.Clone(s.signedCheckouts[id])
	}
	s.mu.Unlock()
	if len(raw) > 0 {
		var latest schema.Checkout
		if err := json.Unmarshal(raw, &latest); err == nil {
			return &latest, nil
		}
	}
	return chk, nil
}

func (s *ap2MerchantService) CompleteCheckout(ctx context.Context, id string, req *schema.CompleteCheckoutRequest) (*schema.Checkout, error) {
	if isRecoverableDeclineTrigger(req) {
		return s.Merchant.CompleteCheckout(ctx, id, req)
	}

	s.mu.Lock()
	if _, alreadyCompleted := s.completedCheckouts[id]; alreadyCompleted {
		s.mu.Unlock()
		return nil, fmt.Errorf("%w: checkout %q is already completed", transport.ErrConflict, id)
	}
	if _, inFlight := s.completingCheckouts[id]; inFlight {
		s.mu.Unlock()
		return nil, fmt.Errorf("%w: checkout %q completion already in progress", transport.ErrConflict, id)
	}
	prevSession := s.sessions[id]
	preSignedRaw := slices.Clone(s.signedCheckouts[id])
	if len(preSignedRaw) == 0 {
		s.mu.Unlock()
		return nil, fmt.Errorf("%w: checkout %q", transport.ErrNotFound, id)
	}
	s.completingCheckouts[id] = struct{}{}
	s.mu.Unlock()

	defer func() {
		s.mu.Lock()
		delete(s.completingCheckouts, id)
		s.mu.Unlock()
	}()

	var preChk schema.Checkout
	if err := json.Unmarshal(preSignedRaw, &preChk); err != nil {
		return nil, fmt.Errorf("%w: decoding stored checkout: %w", transport.ErrInvalidRequest, err)
	}

	call, _ := transport.CallFromContext(ctx)
	var curSession *negotiate.NegotiatedSession
	if call != nil {
		curSession = call.Session
	}

	userJWK, err := s.resolveUserKey(ctx, req)
	if err != nil {
		return nil, transport.NewStatusError(
			http.StatusUnauthorized,
			"missing_user_key",
			err.Error(),
			fmt.Errorf("%w: %w", transport.ErrUnauthorized, err),
		)
	}

	var reservation *ap2bridge.RedemptionReservation
	summary, err := ap2bridge.VerifyCompletion(ctx, ap2bridge.CompletionInput{
		PreviousSession:    prevSession,
		CurrentSession:     curSession,
		Checkout:           &preChk,
		CompleteRequest:    req,
		UserPublicKey:      userJWK,
		AgentPublicKey:     s.agentKey,
		ExpectedMerchantID: s.merchantID,
		ExpectedAudience:   s.merchantID,
		ExpectedNonce:      id,
		VerifyOptions: verify.VerifyOptions{
			Clock:    s.clock,
			Observer: s.ap2Observer,
			Context:  ctx,
		},
		RecordRedemption: func(rctx context.Context, sum *verify.VerifiedSummary) error {
			var rErr error
			reservation, rErr = s.redemptionGuard.Reserve(rctx, sum)
			return rErr
		},
	})
	if err != nil {
		return nil, mapAP2VerificationError(err)
	}
	defer func() {
		if reservation != nil {
			reservation.Release()
		}
	}()

	chk, err := s.Merchant.CompleteCheckout(ctx, id, req)
	if err != nil {
		return nil, err
	}

	if err := preservePreCompletionAP2Fields(&preChk, req, chk); err != nil {
		return nil, fmt.Errorf("merchant: preserving AP2 block: %w", err)
	}

	signedChkRcpt, signedPayRcpt, err := s.issueReceipts(chk, summary)
	if err != nil {
		return nil, err
	}

	// Clear stale RawJSON before AttachReceipts so ServiceWrapper marshals the
	// completed checkout (status, order, loyalty, and attached receipts) cleanly.
	chk.RawJSON = nil
	if err := ap2bridge.AttachReceipts(chk, chk.Order, signedChkRcpt, signedPayRcpt); err != nil {
		return nil, fmt.Errorf("merchant: attaching AP2 receipts: %w", err)
	}

	completedRaw, err := json.Marshal(chk)
	if err != nil {
		return nil, fmt.Errorf("merchant: encoding completed checkout: %w", err)
	}
	chk.RawJSON = completedRaw
	s.mu.Lock()
	s.completedCheckouts[id] = slices.Clone(completedRaw)
	s.mu.Unlock()

	// Finalize the redemption reservation now that checkout completion and receipts succeeded.
	reservation.Commit()

	if err := s.deliverOrderCreatedWebhook(ctx, call, req, chk); err != nil {
		return nil, err
	}

	return chk, nil
}

func (s *ap2MerchantService) signAndRecordCheckout(ctx context.Context, chk *schema.Checkout) (*schema.Checkout, error) {
	call, _ := transport.CallFromContext(ctx)
	if chk.UCP == nil && call != nil && call.Session != nil {
		chk.UCP = call.Session.ToUCPMeta(chk.ID)
	}
	chk.RawJSON = nil
	if _, err := ap2bridge.SignCheckout(s.merchantKey, chk, ap2bridge.WithKeyID(s.merchantKeyID)); err != nil {
		return nil, fmt.Errorf("merchant: signing checkout: %w", err)
	}

	s.mu.Lock()
	if call != nil && call.Session != nil {
		s.sessions[chk.ID] = call.Session
	}
	s.signedCheckouts[chk.ID] = slices.Clone(chk.RawJSON)
	s.mu.Unlock()
	return chk, nil
}

func (s *ap2MerchantService) resolveUserKey(ctx context.Context, req *schema.CompleteCheckoutRequest) (*vdc.JWK, error) {
	if s.userKeyResolver != nil {
		jwk, err := s.userKeyResolver(ctx, req)
		if err != nil {
			return nil, err
		}
		if jwk == nil {
			return nil, errors.New("resolved nil user public JWK")
		}
		return jwk, nil
	}
	if s.userPublicKey != nil {
		return s.userPublicKey, nil
	}
	return nil, errors.New("no trusted user public JWK configured")
}

func (s *ap2MerchantService) issueReceipts(chk *schema.Checkout, summary *verify.VerifiedSummary) (string, string, error) {
	issuedAt := s.clock().UTC().Unix()
	signedChkRcpt, err := receipt.SignCheckoutReceipt(s.merchantKey, receipt.CheckoutReceipt{
		ReceiptID:           "rcpt_chk_" + chk.Order.ID,
		OrderID:             chk.Order.ID,
		MerchantID:          s.merchantID,
		CheckoutMandateHash: summary.CheckoutMandateHash,
		Total:               summary.Total,
		IssuedAt:            issuedAt,
	}, receipt.WithKeyID(s.merchantKeyID))
	if err != nil {
		return "", "", fmt.Errorf("merchant: signing CheckoutReceipt: %w", err)
	}

	signedPayRcpt, err := receipt.SignPaymentReceipt(s.processorKey, receipt.PaymentReceipt{
		ReceiptID:           "rcpt_pay_" + chk.Order.ID,
		TransactionID:       "txn_" + chk.Order.ID,
		ProcessorID:         s.processorID,
		PaymentMandateHash:  summary.PaymentMandateHash,
		CheckoutReceiptHash: receipt.DigestReceipt(signedChkRcpt),
		Amount:              summary.Amount,
		Status:              receipt.StatusCaptured,
		IssuedAt:            issuedAt,
	}, receipt.WithKeyID(s.processorKeyID))
	if err != nil {
		return "", "", fmt.Errorf("merchant: signing PaymentReceipt: %w", err)
	}
	return signedChkRcpt, signedPayRcpt, nil
}

func (s *ap2MerchantService) deliverOrderCreatedWebhook(
	ctx context.Context,
	call *transport.CallContext,
	req *schema.CompleteCheckoutRequest,
	chk *schema.Checkout,
) error {
	targetURL := s.resolveWebhookTarget(ctx, call, req)
	if targetURL == "" || s.webhookSender == nil || chk.Order == nil {
		return nil
	}

	ev := webhooks.Event{
		EventID:    "evt_" + chk.Order.ID + "_created",
		EventType:  webhooks.EventOrderCreated,
		OccurredAt: s.clock().UTC(),
		MerchantID: s.merchantID,
		OrderID:    chk.Order.ID,
		CheckoutID: chk.ID,
		Order:      chk.Order,
	}
	ack, err := s.webhookSender.Deliver(ctx, targetURL, ev)
	if err != nil {
		return fmt.Errorf("merchant: delivering order.created webhook: %w", err)
	}
	if ack != nil {
		s.mu.Lock()
		s.webhookAcks = append(s.webhookAcks, *ack)
		s.mu.Unlock()
	}
	return nil
}

func (s *ap2MerchantService) resolveWebhookTarget(
	ctx context.Context,
	call *transport.CallContext,
	req *schema.CompleteCheckoutRequest,
) string {
	if s.webhookTargetResolver != nil {
		if u := s.webhookTargetResolver(ctx, call, req); u != "" {
			return u
		}
	}
	if s.webhookURL != "" {
		return s.webhookURL
	}
	if call != nil && call.AgentProfile != nil {
		var u string
		if ok, err := schema.DecodeExtension(call.AgentProfile.Extensions, AgentWebhookExtensionKey, &u); err == nil && ok && u != "" {
			return u
		}
	}
	return ""
}

func (s *ap2MerchantService) webhookAckList() []webhooks.Ack {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.webhookAcks)
}

func preservePreCompletionAP2Fields(preChk *schema.Checkout, req *schema.CompleteCheckoutRequest, chk *schema.Checkout) error {
	var block ap2bridge.AP2CheckoutBlock
	if preBlock, ok, err := ap2bridge.ExtractAP2Block(preChk); err == nil && ok {
		block.MerchantAuthorization = preBlock.MerchantAuthorization
	}
	if req != nil {
		var reqBlock ap2bridge.AP2CheckoutBlock
		if ok, err := schema.DecodeExtension(req.Extensions, ap2bridge.AP2BlockKey, &reqBlock); err == nil && ok {
			block.CheckoutMandate = cmp.Or(reqBlock.CheckoutMandate, block.CheckoutMandate)
			block.PaymentMandate = cmp.Or(reqBlock.PaymentMandate, block.PaymentMandate)
			block.OpenCheckoutMandate = cmp.Or(reqBlock.OpenCheckoutMandate, block.OpenCheckoutMandate)
			block.OpenPaymentMandate = cmp.Or(reqBlock.OpenPaymentMandate, block.OpenPaymentMandate)
		}
	}
	return schema.EncodeExtension(&chk.Extensions, ap2bridge.AP2BlockKey, block)
}

func isRecoverableDeclineTrigger(req *schema.CompleteCheckoutRequest) bool {
	if req == nil || req.PaymentData == nil {
		return false
	}
	switch req.PaymentData.Token {
	case ucpcheck.TokenDeclineRecoverable,
		ucpcheck.TokenDeclineWithPII,
		ucpcheck.Token3DSChallenge,
		ucpcheck.TokenRequiresEscalation:
		return true
	default:
		return false
	}
}

func mapAP2VerificationError(err error) error {
	switch {
	case errors.Is(err, negotiate.ErrAP2SessionLockViolation):
		return err
	case errors.Is(err, ap2bridge.ErrCapacityExceeded):
		return transport.NewStatusError(
			http.StatusServiceUnavailable,
			"ap2_capacity_exceeded",
			err.Error(),
			fmt.Errorf("%w: %w", transport.ErrCapacityExceeded, err),
		)
	case errors.Is(err, ap2bridge.ErrReplayDetected):
		return transport.NewStatusError(
			http.StatusConflict,
			"ap2_replay_detected",
			err.Error(),
			fmt.Errorf("%w: %w", transport.ErrConflict, err),
		)
	case errors.Is(err, ap2bridge.ErrCumulativeBudgetExceeded), errors.Is(err, verify.ErrBudgetExceeded):
		return transport.NewStatusError(
			http.StatusUnprocessableEntity,
			"ap2_budget_exceeded",
			err.Error(),
			fmt.Errorf("%w: %w", transport.ErrInvalidRequest, err),
		)
	case errors.Is(err, verify.ErrSignatureInvalid),
		errors.Is(err, verify.ErrCNFKeyMismatch),
		errors.Is(err, verify.ErrExpired),
		errors.Is(err, verify.ErrNotYetValid),
		errors.Is(err, verify.ErrAlgDisallowed),
		errors.Is(err, verify.ErrCritUnsupported),
		errors.Is(err, verify.ErrDisclosureTampered):
		return transport.NewStatusError(
			http.StatusUnauthorized,
			verify.ErrorCode(err),
			err.Error(),
			fmt.Errorf("%w: %w", transport.ErrUnauthorized, err),
		)
	default:
		return transport.NewStatusError(
			http.StatusBadRequest,
			"ap2_verification_failed",
			err.Error(),
			fmt.Errorf("%w: %w", transport.ErrInvalidRequest, err),
		)
	}
}
