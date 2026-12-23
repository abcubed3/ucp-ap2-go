// Package merchant implements a conformant UCP 2026-08-25 merchant server
// combining /.well-known/ucp discovery, dual REST and MCP handlers, Discounts
// and Loyalty extensions, ap2bridge authorization/verification/receipts,
// OpenTelemetry instrumentation (ap2otel + ucpotel), and RFC 9421 signed
// order lifecycle webhooks.
package merchant

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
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
	"github.com/abcubed3/ucp-ap2-go/ucp/ap2bridge"
	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/signing"
	ucptelemetry "github.com/abcubed3/ucp-ap2-go/ucp/telemetry"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport/mcp"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport/rest"
	"github.com/abcubed3/ucp-ap2-go/ucp/ucpcheck"
	"github.com/abcubed3/ucp-ap2-go/ucp/webhooks"
)

const (
	// AgentWebhookExtensionKey is the optional discovery profile extension key
	// advertising an agent's order lifecycle webhook receiver URL.
	AgentWebhookExtensionKey = "com.example.order_webhook_url"

	defaultWebhookDeliveryTimeout = 15 * time.Second
	closeFlushTimeout             = 5 * time.Second
)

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
	signer                crypto.Signer
	processorKeyID        string
	processorKey          ed25519.PrivateKey
	userPublicKey         *vdc.JWK
	userKeyResolver       UserKeyResolver
	agentPublicKey        *vdc.JWK
	fetcher               *discovery.Fetcher
	agentResolver         transport.AgentProfileResolver
	httpClient            *http.Client
	allowPrivate          bool
	allowLoopback         bool
	webhookURL            string
	webhookTargetResolver WebhookTargetResolver
	ap2Observer           ap2telemetry.Observer
	ucpHook               ucptelemetry.Hook
	logger                *slog.Logger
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
// /.well-known/ucp keys, Checkout authorizations, CheckoutReceipts, and webhooks.
func WithSigningKey(keyID string, priv *ecdsa.PrivateKey) Option {
	return func(o *options) {
		o.signingKeyID = keyID
		o.signingKey = priv
		o.signer = nil
	}
}

// WithSigner sets a P-256 [crypto.Signer] (such as KMS or HSM) used for
// /.well-known/ucp keys, Checkout authorizations, CheckoutReceipts, and webhooks.
func WithSigner(keyID string, signer crypto.Signer) Option {
	return func(o *options) {
		o.signingKeyID = keyID
		o.signer = signer
		o.signingKey = nil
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

// WithAllowInsecureLoopback permits plain HTTP URLs strictly on localhost,
// 127.0.0.1, and [::1] for local development quickstarts.
func WithAllowInsecureLoopback(allow bool) Option {
	return func(o *options) { o.allowLoopback = allow }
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

// WithLogger enables built-in [log/slog] structured diagnostics across UCP
// transport, AP2 verification, and webhooks without requiring OpenTelemetry.
func WithLogger(logger *slog.Logger) Option {
	return func(o *options) { o.logger = logger }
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
	signingPub     *ecdsa.PublicKey
	processorKeyID string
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

	urlOpts := discovery.URLValidationOptions{AllowInsecureLoopback: cfg.allowLoopback}
	u, err := discovery.ValidateEndpointURLWithOptions(cfg.baseURL, urlOpts)
	if err != nil {
		return nil, fmt.Errorf("merchant: invalid baseURL %q: %w", cfg.baseURL, err)
	}
	cfg.baseURL = u.String()
	if cfg.merchantID == "" {
		cfg.merchantID = cfg.baseURL
	}

	var merchantSigner crypto.Signer
	var cachedSigner *signing.CachedP256Signer
	if cfg.signer != nil {
		cachedSigner, err = signing.ValidateP256Signer(cfg.signer)
		if err != nil {
			return nil, fmt.Errorf("merchant: invalid signer: %w", err)
		}
		merchantSigner = cachedSigner
	} else {
		if cfg.signingKey == nil {
			priv, genErr := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if genErr != nil {
				return nil, fmt.Errorf("merchant: generating ECDSA P-256 key: %w", genErr)
			}
			cfg.signingKey = priv
		}
		cachedSigner, err = signing.ValidateP256Signer(cfg.signingKey)
		if err != nil {
			return nil, fmt.Errorf("merchant: invalid signing key: %w", err)
		}
		merchantSigner = cfg.signingKey
	}
	merchantPub := cachedSigner.PublicKey()

	var procPub ed25519.PublicKey
	if cfg.processorKey == nil {
		pub, priv, genErr := ed25519.GenerateKey(rand.Reader)
		if genErr != nil {
			return nil, fmt.Errorf("merchant: generating processor Ed25519 key: %w", genErr)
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

	jwk, err := signing.ECDSAPublicKeyToJWK(cfg.signingKeyID, merchantPub)
	if err != nil {
		return nil, fmt.Errorf("merchant: converting signing key to JWK: %w", err)
	}
	procVDCJWK, err := vdc.JWKFromPublicKey(procPub)
	if err != nil {
		return nil, fmt.Errorf("merchant: converting processor key to JWK: %w", err)
	}
	procVDCJWK.Kid = cfg.processorKeyID
	procVDCJWK.Use = "sig"
	procSigningKey, err := ap2bridge.JWKToSigningKey(procVDCJWK)
	if err != nil {
		return nil, fmt.Errorf("merchant: converting processor JWK to signing key: %w", err)
	}

	profile := buildProfile(cfg.baseURL, jwk, procSigningKey)
	if err := discovery.VerifyProfileAuthoritiesWithOptions(profile, urlOpts); err != nil {
		return nil, fmt.Errorf("merchant: profile authority verification failed: %w", err)
	}

	guard := cfg.redemptionGuard
	if guard == nil {
		guard = ap2bridge.NewRedemptionGuard(ap2bridge.WithClock(cfg.clock))
	}

	senderOpts := []webhooks.SenderOption{
		webhooks.WithSigner(cfg.signingKeyID, merchantSigner),
		webhooks.WithMerchantProfileURL(cfg.baseURL + "/.well-known/ucp"),
		webhooks.WithClock(cfg.clock),
		webhooks.WithTelemetryHook(cfg.ucpHook),
		webhooks.WithAllowPrivateNetworks(cfg.allowPrivate),
		webhooks.WithAllowInsecureLoopback(cfg.allowLoopback),
	}
	if cfg.httpClient != nil {
		senderOpts = append(senderOpts, webhooks.WithHTTPClient(cfg.httpClient))
	}
	effectiveUCPHook := cfg.ucpHook
	effectiveAP2Obs := cfg.ap2Observer
	if cfg.logger != nil {
		effectiveUCPHook = ucptelemetry.NewMultiHook(effectiveUCPHook, ucptelemetry.NewSlogHook(cfg.logger))
		effectiveAP2Obs = ap2telemetry.NewMultiObserver(effectiveAP2Obs, ap2telemetry.NewSlogObserver(cfg.logger))
	}

	whSender, err := webhooks.NewSender(senderOpts...)
	if err != nil {
		return nil, fmt.Errorf("merchant: creating webhook sender: %w", err)
	}

	baseMerchant := ucpcheck.NewMerchant(cfg.baseURL, cfg.clock)
	sessionStore := transport.NewMemoryCheckoutSessionStore(0, 0, cfg.clock)

	svc := &ap2MerchantService{
		Merchant:              baseMerchant,
		merchantID:            cfg.merchantID,
		processorID:           cfg.processorID,
		merchantKeyID:         cfg.signingKeyID,
		merchantSigner:        merchantSigner,
		processorKeyID:        cfg.processorKeyID,
		processorKey:          cfg.processorKey,
		userPublicKey:         cfg.userPublicKey,
		userKeyResolver:       cfg.userKeyResolver,
		agentKey:              cfg.agentPublicKey,
		ap2Observer:           effectiveAP2Obs,
		webhookSender:         whSender,
		webhookURL:            cfg.webhookURL,
		webhookTargetResolver: cfg.webhookTargetResolver,
		allowLoopback:         cfg.allowLoopback,
		clock:                 cfg.clock,
	}

	wrappedCheckout, err := ap2bridge.WrapCheckoutService(baseMerchant, ap2bridge.CheckoutMiddlewareConfig{
		MerchantSigner:                merchantSigner,
		MerchantKeyID:                 cfg.signingKeyID,
		ExpectedMerchantID:            cfg.merchantID,
		ExpectedAudience:              cfg.merchantID,
		TenantID:                      cfg.baseURL,
		RedemptionStore:               guard,
		CheckoutSessionStore:          sessionStore,
		VerifyPaymentMandateInProcess: true,
		VerifyOptions: verify.ChainVerifyOptions{
			Clock:    cfg.clock,
			Observer: effectiveAP2Obs,
		},
		Telemetry: effectiveUCPHook,
		ResolveTrustAnchors: func(ctx context.Context, meta transport.RequestMeta) (*vdc.JWK, *vdc.JWK, error) {
			var completeReq schema.CompleteCheckoutRequest
			if len(meta.RawRequest) > 0 {
				_ = json.Unmarshal(meta.RawRequest, &completeReq)
			}
			userJWK, rErr := svc.resolveUserKey(ctx, &completeReq)
			if rErr != nil {
				cause := fmt.Errorf("%w: %w", transport.ErrUnauthorized, rErr)
				return nil, nil, transport.NewStatusError(
					transport.HTTPStatusForError(cause),
					"missing_user_key",
					rErr.Error(),
					cause,
				)
			}
			return userJWK, cfg.agentPublicKey, nil
		},
		IssueReceipts: func(_ context.Context, rawCompleted []byte, summary *ap2bridge.VerifiedSummary) (string, string, error) {
			var completed schema.Checkout
			if err := json.Unmarshal(rawCompleted, &completed); err != nil {
				return "", "", fmt.Errorf("merchant: decoding completed checkout for receipts: %w", err)
			}
			if completed.Order == nil {
				return "", "", nil
			}
			return svc.issueReceipts(completed.Order.ID, summary)
		},
	})
	if err != nil {
		return nil, fmt.Errorf("merchant: wrapping checkout service: %w", err)
	}
	svc.checkoutSvc = wrappedCheckout

	wrapperOpts := []transport.WrapperOption{
		transport.WithMerchantProfile(profile),
		transport.WithMerchantURL(cfg.baseURL),
		transport.WithTelemetryHook(cfg.ucpHook),
		transport.WithLogger(cfg.logger),
		transport.WithClock(cfg.clock),
		transport.WithRequireUCPAgent(true),
		transport.WithAllowedOrigins([]string{"https://agent.example"}),
		transport.WithCheckoutSessionStore(sessionStore),
		transport.WithAllowInsecureLoopback(cfg.allowLoopback),
	}
	if cfg.fetcher != nil {
		wrapperOpts = append(wrapperOpts, transport.WithProfileFetcher(cfg.fetcher))
	} else if cfg.agentResolver == nil && (cfg.allowPrivate || cfg.httpClient != nil) {
		fetcherOpts := []discovery.Option{
			discovery.WithAllowPrivateNetworks(cfg.allowPrivate),
			discovery.WithAllowInsecureLoopback(cfg.allowLoopback),
			discovery.WithTelemetryHook(cfg.ucpHook),
		}
		if cfg.httpClient != nil {
			fetcherOpts = append(fetcherOpts, discovery.WithHTTPClient(cfg.httpClient))
		}
		wrapperOpts = append(wrapperOpts, transport.WithProfileFetcher(discovery.NewFetcher(fetcherOpts...)))
	}
	if cfg.agentResolver != nil {
		wrapperOpts = append(wrapperOpts, transport.WithAgentProfileResolver(cfg.agentResolver))
	}
	wrapper := transport.NewServiceWrapperFromHandlers(transport.Handlers{
		Catalog:  svc,
		Location: svc,
		Cart:     svc,
		Checkout: svc,
		Order:    svc,
	}, wrapperOpts...)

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
		signingPub:     merchantPub,
		processorKeyID: cfg.processorKeyID,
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
	s.mux.HandleFunc("POST /3ds/simulate", s.handleSimulateThreeDS)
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
func (s *Server) MerchantPublicKey() *ecdsa.PublicKey { return s.signingPub }

// ProcessorPublicKey returns the payment processor's Ed25519 public verification key.
func (s *Server) ProcessorPublicKey() ed25519.PublicKey { return slices.Clone(s.processorPub) }

// WellKnownHits returns the number of HTTP requests served by /.well-known/ucp.
func (s *Server) WellKnownHits() int64 { return s.wellKnownHits.Load() }

// WebhookAcks returns a copy of all order lifecycle webhook acknowledgments received.
func (s *Server) WebhookAcks() []webhooks.Ack {
	return s.service.webhookAckList()
}

// SimulateThreeDSAction advances or resolves an out-of-band 3DS2 authentication
// challenge on checkoutID ("authenticated", "attempted", "failed", "rejected").
func (s *Server) SimulateThreeDSAction(ctx context.Context, checkoutID, outcome string) (*schema.Checkout, error) {
	if s == nil || s.service == nil || s.service.Merchant == nil {
		return nil, errors.New("merchant: nil server")
	}
	return s.service.SimulateThreeDSAction(ctx, checkoutID, outcome)
}

// CheckoutService returns the server's wrapped AP2-enforcing checkout service.
func (s *Server) CheckoutService() transport.CheckoutService {
	if s == nil {
		return nil
	}
	return s.service
}

func (s *Server) handleSimulateThreeDS(w http.ResponseWriter, r *http.Request) {
	var body struct {
		CheckoutID string `json:"checkout_id"`
		Outcome    string `json:"outcome"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || strings.TrimSpace(body.CheckoutID) == "" {
		http.Error(w, "invalid 3DS simulation payload", http.StatusBadRequest)
		return
	}
	outcome := strings.TrimSpace(body.Outcome)
	if outcome == "" {
		outcome = "authenticated"
	}
	chk, err := s.SimulateThreeDSAction(r.Context(), body.CheckoutID, outcome)
	if err != nil {
		http.Error(w, err.Error(), transport.HTTPStatusForError(err))
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(chk)
}

// FlushWebhooks waits for all in-flight asynchronous order.created webhook
// deliveries to finish, or returns ctx.Err() if ctx expires first.
func (s *Server) FlushWebhooks(ctx context.Context) error {
	if s == nil || s.service == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	done := make(chan struct{})
	go func() {
		s.service.whWG.Wait()
		close(done)
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Close marks the server closed to new asynchronous webhook dispatches and
// flushes in-flight webhook deliveries with a 5-second timeout.
func (s *Server) Close() error {
	if s == nil || s.service == nil {
		return nil
	}
	s.service.whMu.Lock()
	s.service.whClosed = true
	s.service.whMu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), closeFlushTimeout)
	defer cancel()
	return s.FlushWebhooks(ctx)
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

func buildProfile(baseURL string, signingKeys ...discovery.SigningKey) *discovery.Profile {
	return &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version: schema.SpecVersion,
			Services: map[string][]discovery.ServiceBinding{
				transport.DefaultShoppingService: {
					{
						Version:   schema.SpecVersion,
						Spec:      "https://ucp.dev/2026-08-25/specification/overview",
						Transport: "rest",
						Schema:    "https://ucp.dev/2026-08-25/services/shopping/rest.openapi.json",
						Endpoint:  baseURL + "/ucp",
					},
					{
						Version:   schema.SpecVersion,
						Spec:      "https://ucp.dev/2026-08-25/specification/overview",
						Transport: "mcp",
						Schema:    "https://ucp.dev/2026-08-25/services/shopping/mcp.openrpc.json",
						Endpoint:  baseURL + "/mcp",
					},
					{
						Version:   schema.SpecVersion,
						Spec:      "https://ucp.dev/2026-08-25/specification/overview",
						Transport: "a2a",
						Schema:    "https://ucp.dev/2026-08-25/services/shopping/a2a.agent.json",
						Endpoint:  baseURL + "/a2a",
					},
					{
						Version:        schema.SpecVersion,
						Spec:           "https://ucp.dev/2026-08-25/specification/overview",
						Transport:      "embedded",
						Schema:         "https://ucp.dev/2026-08-25/services/shopping/embedded.json",
						ContinueURL:    baseURL + "/embedded/checkout",
						AllowedOrigins: []string{"https://agent.example"},
					},
				},
			},
			Capabilities: map[string][]discovery.CapabilityEntry{
				schema.CapabilityCheckoutID: {{
					Version: schema.SpecVersion,
					Spec:    "https://ucp.dev/2026-08-25/specification/checkout",
					Schema:  "https://ucp.dev/2026-08-25/schemas/checkout.schema.json",
				}},
				schema.CapabilityCartID: {{
					Version: schema.SpecVersion,
					Spec:    "https://ucp.dev/2026-08-25/specification/cart",
					Schema:  "https://ucp.dev/2026-08-25/schemas/cart.schema.json",
				}},
				schema.CapabilityCatalogID: {{
					Version: schema.SpecVersion,
					Spec:    "https://ucp.dev/2026-08-25/specification/catalog",
					Schema:  "https://ucp.dev/2026-08-25/schemas/catalog.schema.json",
				}},
				schema.CapabilityCatalogSearchID: {{
					Version: schema.SpecVersion,
					Spec:    "https://ucp.dev/2026-08-25/specification/catalog",
					Schema:  "https://ucp.dev/2026-08-25/schemas/catalog.schema.json",
				}},
				schema.CapabilityCatalogLookupID: {{
					Version: schema.SpecVersion,
					Spec:    "https://ucp.dev/2026-08-25/specification/catalog",
					Schema:  "https://ucp.dev/2026-08-25/schemas/catalog.schema.json",
				}},
				schema.CapabilityLocationID: {{
					Version: schema.SpecVersion,
					Spec:    "https://ucp.dev/2026-08-25/specification/location",
					Schema:  "https://ucp.dev/2026-08-25/schemas/location.schema.json",
				}},
				schema.CapabilityOrderID: {{
					Version: schema.SpecVersion,
					Spec:    "https://ucp.dev/2026-08-25/specification/order",
					Schema:  "https://ucp.dev/2026-08-25/schemas/order.schema.json",
				}},
				schema.DiscountExtensionID: {{
					Version: schema.SpecVersion,
					Spec:    "https://ucp.dev/2026-08-25/specification/discount",
					Schema:  "https://ucp.dev/2026-08-25/schemas/discount.schema.json",
					Extends: []string{schema.CapabilityCheckoutID},
				}},
				schema.LoyaltyExtensionID: {{
					Version: schema.SpecVersion,
					Spec:    "https://ucp.dev/2026-08-25/specification/loyalty",
					Schema:  "https://ucp.dev/2026-08-25/schemas/loyalty.schema.json",
					Extends: []string{schema.CapabilityCheckoutID},
				}},
				schema.AP2MandateExtensionID: {{
					Version: schema.SpecVersion,
					Spec:    "https://ucp.dev/2026-08-25/specification/ap2-mandate",
					Extends: []string{schema.CapabilityCheckoutID},
					Config:  json.RawMessage(`{"vp_formats_supported":{"dc+sd-jwt":{}}}`),
				}},
				schema.PaymentAuthenticationExtensionID: {{
					Version: schema.SpecVersion,
					Spec:    "https://ucp.dev/2026-08-25/specification/payment/extensions/authentication/",
					Schema:  "https://ucp.dev/2026-08-25/schemas/payment_authentication.schema.json",
					Extends: []string{schema.CapabilityCheckoutID},
				}},
			},
			PaymentHandlers: map[string][]discovery.PaymentHandlerEntry{
				"com.example.card": {
					{ID: "card", Version: "1.0"},
				},
				schema.AP2MandateExtensionID: {
					{ID: "ap2_mandate", Version: schema.SpecVersion},
				},
			},
		},
		Keys: slices.Clone(signingKeys),
	}
}

type ap2MerchantService struct {
	*ucpcheck.Merchant
	checkoutSvc transport.CheckoutService

	merchantID            string
	processorID           string
	merchantKeyID         string
	merchantSigner        crypto.Signer
	processorKeyID        string
	processorKey          ed25519.PrivateKey
	userPublicKey         *vdc.JWK
	userKeyResolver       UserKeyResolver
	agentKey              *vdc.JWK
	ap2Observer           ap2telemetry.Observer
	webhookSender         *webhooks.Sender
	webhookURL            string
	webhookTargetResolver WebhookTargetResolver
	allowLoopback         bool
	clock                 func() time.Time

	whMu     sync.Mutex
	whClosed bool
	whWG     sync.WaitGroup

	mu               sync.Mutex
	webhookAcks      []webhooks.Ack
	dispatchedOrders map[string]bool
}

func (s *ap2MerchantService) CreateCheckout(ctx context.Context, req *schema.CreateCheckoutRequest) (*schema.Checkout, error) {
	return s.checkoutSvc.CreateCheckout(ctx, req)
}

func (s *ap2MerchantService) GetCheckout(ctx context.Context, id string) (*schema.Checkout, error) {
	chk, err := s.checkoutSvc.GetCheckout(ctx, id)
	if err != nil {
		return nil, err
	}
	if chk != nil && chk.Order != nil && chk.Status == "completed" {
		call, _ := transport.CallFromContext(ctx)
		s.maybeDispatchOrderCreatedWebhook(ctx, call, nil, chk)
	}
	return chk, nil
}

func (s *ap2MerchantService) UpdateCheckout(ctx context.Context, id string, req *schema.UpdateCheckoutRequest) (*schema.Checkout, error) {
	return s.checkoutSvc.UpdateCheckout(ctx, id, req)
}

func (s *ap2MerchantService) CancelCheckout(ctx context.Context, id string) (*schema.Checkout, error) {
	return s.checkoutSvc.CancelCheckout(ctx, id)
}

func (s *ap2MerchantService) CompleteCheckout(ctx context.Context, id string, req *schema.CompleteCheckoutRequest) (*schema.Checkout, error) {
	chk, err := s.checkoutSvc.CompleteCheckout(ctx, id, req)
	if err != nil {
		return nil, err
	}
	if chk != nil && chk.Order != nil && chk.Status == "completed" {
		call, _ := transport.CallFromContext(ctx)
		s.maybeDispatchOrderCreatedWebhook(ctx, call, req, chk)
	}
	return chk, nil
}

func (s *ap2MerchantService) maybeDispatchOrderCreatedWebhook(
	ctx context.Context,
	call *transport.CallContext,
	req *schema.CompleteCheckoutRequest,
	chk *schema.Checkout,
) {
	if chk == nil || chk.Order == nil || chk.Order.ID == "" {
		return
	}
	s.mu.Lock()
	if s.dispatchedOrders == nil {
		s.dispatchedOrders = make(map[string]bool)
	}
	if s.dispatchedOrders[chk.Order.ID] {
		s.mu.Unlock()
		return
	}
	s.dispatchedOrders[chk.Order.ID] = true
	s.mu.Unlock()
	s.dispatchOrderCreatedWebhookAsync(ctx, call, req, chk)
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

func (s *ap2MerchantService) issueReceipts(orderID string, summary *ap2bridge.VerifiedSummary) (string, string, error) {
	issuedAt := s.clock().UTC().Unix()
	signedChkRcpt, err := receipt.SignCheckoutReceipt(s.merchantSigner, receipt.CheckoutReceipt{
		Status:    receipt.StatusSuccess,
		ISS:       s.merchantID,
		IAT:       issuedAt,
		Reference: summary.ClosedCheckoutReference,
		OrderID:   orderID,
	}, receipt.WithKeyID(s.merchantKeyID))
	if err != nil {
		return "", "", fmt.Errorf("merchant: signing CheckoutReceipt: %w", err)
	}

	if summary.ClosedPaymentReference == "" {
		return signedChkRcpt, "", nil
	}
	signedPayRcpt, err := receipt.SignPaymentReceipt(s.processorKey, receipt.PaymentReceipt{
		Status:                receipt.StatusSuccess,
		ISS:                   s.processorID,
		IAT:                   issuedAt,
		Reference:             summary.ClosedPaymentReference,
		PaymentID:             "pay_" + orderID,
		PSPConfirmationID:     "psp_" + orderID,
		NetworkConfirmationID: "net_" + orderID,
	}, receipt.WithKeyID(s.processorKeyID))
	if err != nil {
		return "", "", fmt.Errorf("merchant: signing PaymentReceipt: %w", err)
	}
	return signedChkRcpt, signedPayRcpt, nil
}

func (s *ap2MerchantService) dispatchOrderCreatedWebhookAsync(
	ctx context.Context,
	call *transport.CallContext,
	req *schema.CompleteCheckoutRequest,
	chk *schema.Checkout,
) {
	targetURL := s.resolveWebhookTarget(ctx, call, req)
	if targetURL == "" || s.webhookSender == nil || chk.Order == nil {
		return
	}

	clonedOrder, err := cloneOrder(chk.Order)
	if err != nil {
		return
	}

	ev := webhooks.Event{
		EventID:    "evt_" + clonedOrder.ID + "_created",
		EventType:  webhooks.EventOrderCreated,
		OccurredAt: s.clock().UTC(),
		MerchantID: s.merchantID,
		OrderID:    clonedOrder.ID,
		CheckoutID: chk.ID,
		Order:      clonedOrder,
	}

	s.whMu.Lock()
	if s.whClosed {
		s.whMu.Unlock()
		return
	}
	s.whWG.Add(1)
	s.whMu.Unlock()

	detachedCtx := context.WithoutCancel(ctx)
	go func() {
		defer s.whWG.Done()
		delivCtx, cancel := context.WithTimeout(detachedCtx, defaultWebhookDeliveryTimeout)
		defer cancel()

		ack, err := s.webhookSender.Deliver(delivCtx, targetURL, ev)
		if err == nil && ack != nil {
			s.mu.Lock()
			s.webhookAcks = append(s.webhookAcks, *ack)
			s.mu.Unlock()
		}
	}()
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
		if u, ok, err := webhooks.ResolveOrderWebhookURLWithOptions(call.AgentProfile, discovery.URLValidationOptions{
			AllowInsecureLoopback: s.allowLoopback,
		}); err == nil && ok && u != "" {
			return u
		}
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

func cloneOrder(ord *schema.Order) (*schema.Order, error) {
	if ord == nil {
		return nil, nil
	}
	raw, err := json.Marshal(ord)
	if err != nil {
		return nil, err
	}
	var cp schema.Order
	if err := json.Unmarshal(raw, &cp); err != nil {
		return nil, err
	}
	return &cp, nil
}
