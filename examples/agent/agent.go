// Package agent implements an autonomous UCP 2026-08-25 + AP2 v0.2 shopping
// agent performing cached /.well-known/ucp discovery (with ETag revalidation),
// capability + Discounts/Loyalty negotiation, cart-to-checkout conversion,
// MerchantAuthorization verification, AP2 Autonomous mandate signing, receipt
// verification, and signed order lifecycle webhook acknowledgment.
package agent

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ap2/mandate"
	"github.com/abcubed3/ucp-ap2-go/ap2/receipt"
	"github.com/abcubed3/ucp-ap2-go/ap2/vdc"
	"github.com/abcubed3/ucp-ap2-go/ucp/ap2bridge"
	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/negotiate"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/signing"
	ucptelemetry "github.com/abcubed3/ucp-ap2-go/ucp/telemetry"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport/embedded"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport/mcp"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport/rest"
	"github.com/abcubed3/ucp-ap2-go/ucp/ucpcheck"
	"github.com/abcubed3/ucp-ap2-go/ucp/webhooks"
)

const orderWebhookExtensionKey = "com.example.order_webhook_url"

// DelegationRequest configures User-signed AP2 Open Checkout and Open Payment Mandates.
type DelegationRequest struct {
	Issuer             string
	Subject            string
	PayerID            string
	MaxAmount          mandate.Amount
	AllowedMerchants   []string
	AllowedSKUs        []string
	Quantity           int64
	AllowedInstruments []string
	IssuedAt           int64
	NotBefore          int64
	ExpiresAt          int64
}

// DelegatedOpenMandates holds User-signed Open Mandates delegating authority
// to the agent's cnf JWK prior to merchant-specific kb+jwt binding.
type DelegatedOpenMandates struct {
	OpenCheckoutVDC string
	OpenPaymentVDC  string
}

// DelegateOpenMandates issues User-signed AP2 v0.2 SD-JWT Open Checkout and Open
// Payment Mandates delegating authority to agentJWK with selective disclosure enabled.
func DelegateOpenMandates(userPriv crypto.Signer, agentJWK *vdc.JWK, req DelegationRequest) (*DelegatedOpenMandates, error) {
	if userPriv == nil || agentJWK == nil {
		return nil, errors.New("agent: user signer and agent JWK are required")
	}

	qty := req.Quantity
	if qty <= 0 {
		qty = 4
	}
	acceptItems := make([]mandate.Item, 0, len(req.AllowedSKUs))
	for _, sku := range req.AllowedSKUs {
		acceptItems = append(acceptItems, mandate.Item{ID: sku, Title: sku})
	}

	ocBuilder := mandate.NewOpenCheckoutMandateV2Builder().
		CNF(map[string]any{"jwk": agentJWK}).
		AddConstraint(mandate.CheckoutLineItemsConstraint{
			Items: []mandate.LineItemRequirements{{
				ID:              "li_open_1",
				AcceptableItems: acceptItems,
				Quantity:        qty,
			}},
		}).
		IssuedAt(req.IssuedAt).
		ExpiresAt(req.ExpiresAt)
	oc, err := ocBuilder.Build()
	if err != nil {
		return nil, fmt.Errorf("agent: building OpenCheckoutMandate: %w", err)
	}
	openChk, err := vdc.IssueOpenCheckoutMandateV2(userPriv, oc, vdc.MandateIssueOptions{
		KeyID: "user-root-k1",
		JTI:   "jti_open_chk_" + randomHex(8),
	})
	if err != nil {
		return nil, fmt.Errorf("agent: issuing OpenCheckoutMandate SD-JWT: %w", err)
	}

	opBuilder := mandate.NewOpenPaymentMandateV2Builder().
		CNF(map[string]any{"jwk": agentJWK}).
		AddConstraint(mandate.PaymentReferenceConstraint{
			ConditionalTransactionID: vdc.DigestToken(openChk),
		}).
		IssuedAt(req.IssuedAt).
		ExpiresAt(req.ExpiresAt)
	if req.MaxAmount.Currency != "" && req.MaxAmount.Amount > 0 {
		opBuilder.AddConstraint(mandate.PaymentAmountRangeConstraint{
			Currency: req.MaxAmount.Currency,
			Max:      req.MaxAmount.Amount,
		})
	}
	if len(req.AllowedMerchants) > 0 {
		payees := make([]mandate.Merchant, 0, len(req.AllowedMerchants))
		for _, m := range req.AllowedMerchants {
			payees = append(payees, mandate.Merchant{ID: m, Name: m})
		}
		opBuilder.AddConstraint(mandate.PaymentAllowedPayeesConstraint{Allowed: payees})
	}
	if len(req.AllowedInstruments) > 0 {
		insts := make([]mandate.PaymentInstrument, 0, len(req.AllowedInstruments))
		for _, id := range req.AllowedInstruments {
			insts = append(insts, mandate.PaymentInstrument{ID: id, Type: "tokenized_card"})
		}
		opBuilder.AddConstraint(mandate.PaymentAllowedInstrumentsConstraint{Allowed: insts})
	}
	op, err := opBuilder.Build()
	if err != nil {
		return nil, fmt.Errorf("agent: building OpenPaymentMandate: %w", err)
	}
	openPay, err := vdc.IssueOpenPaymentMandateV2(userPriv, op, vdc.MandateIssueOptions{
		KeyID: "user-root-k1",
		JTI:   "jti_open_pay_" + randomHex(8),
	})
	if err != nil {
		return nil, fmt.Errorf("agent: issuing OpenPaymentMandate SD-JWT: %w", err)
	}

	return &DelegatedOpenMandates{
		OpenCheckoutVDC: openChk,
		OpenPaymentVDC:  openPay,
	}, nil
}

// Option configures a [Runner].
type Option func(*options)

type options struct {
	baseURL        string
	profilePath    string
	webhookPath    string
	httpKeyID      string
	httpKey        *ecdsa.PrivateKey
	ap2KeyID       string
	ap2Key         crypto.Signer
	httpClient     *http.Client
	allowPrivate   bool
	allowLoopback  bool
	ucpHook        ucptelemetry.Hook
	logger         *slog.Logger
	clock          func() time.Time
	discoveryClock func() time.Time
}

// WithBaseURL sets the base URL where the agent serves its profile and webhook endpoint.
func WithBaseURL(baseURL string) Option {
	return func(o *options) { o.baseURL = strings.TrimSuffix(baseURL, "/") }
}

// WithHTTPKey sets the ECDSA P-256 key used for UCP RFC 9421 request signing.
func WithHTTPKey(keyID string, priv *ecdsa.PrivateKey) Option {
	return func(o *options) {
		o.httpKeyID = keyID
		o.httpKey = priv
	}
}

// WithAP2Key sets the signer used for AP2 Closed Mandates and Open Mandate kb+jwt proofs.
func WithAP2Key(keyID string, signer crypto.Signer) Option {
	return func(o *options) {
		o.ap2KeyID = keyID
		o.ap2Key = signer
	}
}

// WithHTTPClient injects an *http.Client for discovery and commerce transport calls.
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

// WithUCPHook attaches a [ucptelemetry.Hook] for discovery, negotiation, transport,
// and inbound webhook telemetry.
func WithUCPHook(hook ucptelemetry.Hook) Option {
	return func(o *options) { o.ucpHook = hook }
}

// WithLogger enables built-in [log/slog] structured diagnostics on the agent's
// REST and MCP clients without requiring OpenTelemetry.
func WithLogger(logger *slog.Logger) Option {
	return func(o *options) { o.logger = logger }
}

// WithClock overrides the clock used for signing, mandates, and webhook verification.
func WithClock(clock func() time.Time) Option {
	return func(o *options) {
		if clock != nil {
			o.clock = clock
		}
	}
}

// WithDiscoveryClock optionally overrides only the discovery cache clock
// (for deterministic ETag 304 testing without shifting request signature clocks).
func WithDiscoveryClock(clock func() time.Time) Option {
	return func(o *options) {
		if clock != nil {
			o.discoveryClock = clock
		}
	}
}

// Runner executes autonomous UCP + AP2 shopping flows and hosts the agent's
// /.well-known/ucp profile and signed order lifecycle webhook receiver.
type Runner struct {
	baseURL       string
	profileURL    string
	webhookURL    string
	httpKeyID     string
	httpKey       *ecdsa.PrivateKey
	ap2KeyID      string
	ap2Key        crypto.Signer
	ap2JWK        *vdc.JWK
	profile       *discovery.Profile
	fetcher       *discovery.Fetcher
	httpClient    *http.Client
	allowPriv     bool
	allowLoopback bool
	ucpHook       ucptelemetry.Hook
	logger        *slog.Logger
	clock         func() time.Time
	mux           *http.ServeMux
	whHandler     http.Handler
	mu            sync.Mutex
	merchantKey   map[string]*ecdsa.PublicKey
	whEvents      []webhooks.Event
	whNotify      chan struct{}
}

// NewRunner constructs an autonomous UCP + AP2 shopping [*Runner].
func NewRunner(opts ...Option) (*Runner, error) {
	cfg := options{
		baseURL:     "https://agent.example",
		profilePath: "/agent/.well-known/ucp",
		webhookPath: "/webhooks/orders",
		httpKeyID:   "agent-http-k1",
		ap2KeyID:    "agent-ap2-k1",
		ucpHook:     ucptelemetry.Nop(),
		clock:       time.Now,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}

	urlOpts := discovery.URLValidationOptions{AllowInsecureLoopback: cfg.allowLoopback}
	u, err := discovery.ValidateEndpointURLWithOptions(cfg.baseURL, urlOpts)
	if err != nil {
		return nil, fmt.Errorf("agent: invalid baseURL %q: %w", cfg.baseURL, err)
	}
	cfg.baseURL = u.String()
	if cfg.discoveryClock == nil {
		cfg.discoveryClock = cfg.clock
	}

	if cfg.httpKey == nil {
		priv, genErr := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if genErr != nil {
			return nil, fmt.Errorf("agent: generating HTTP signing key: %w", genErr)
		}
		cfg.httpKey = priv
	}
	if cfg.ap2Key == nil {
		_, priv, genErr := ed25519.GenerateKey(rand.Reader)
		if genErr != nil {
			return nil, fmt.Errorf("agent: generating AP2 Ed25519 key: %w", genErr)
		}
		cfg.ap2Key = priv
	}

	httpJWK, err := signing.ECDSAPublicKeyToJWK(cfg.httpKeyID, &cfg.httpKey.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("agent: encoding HTTP signing JWK: %w", err)
	}
	ap2JWK, err := vdc.JWKFromPublicKey(cfg.ap2Key.Public())
	if err != nil {
		return nil, fmt.Errorf("agent: encoding AP2 public JWK: %w", err)
	}
	ap2JWK.Kid = cfg.ap2KeyID

	profileURL := cfg.baseURL + cfg.profilePath
	webhookURL := cfg.baseURL + cfg.webhookPath

	profile := buildAgentProfile(httpJWK, webhookURL)
	if err := discovery.VerifyProfileAuthoritiesWithOptions(profile, urlOpts); err != nil {
		return nil, fmt.Errorf("agent: profile authority check failed: %w", err)
	}

	effectiveHook := cfg.ucpHook
	if cfg.logger != nil {
		effectiveHook = ucptelemetry.NewMultiHook(cfg.ucpHook, ucptelemetry.NewSlogHook(cfg.logger))
	}

	fetcherOpts := []discovery.Option{
		discovery.WithClock(cfg.discoveryClock),
		discovery.WithTelemetryHook(effectiveHook),
		discovery.WithAllowPrivateNetworks(cfg.allowPrivate),
		discovery.WithAllowInsecureLoopback(cfg.allowLoopback),
	}
	if cfg.httpClient != nil {
		fetcherOpts = append(fetcherOpts, discovery.WithHTTPClient(cfg.httpClient))
	}
	fetcher := discovery.NewFetcher(fetcherOpts...)

	r := &Runner{
		baseURL:       cfg.baseURL,
		profileURL:    profileURL,
		webhookURL:    webhookURL,
		httpKeyID:     cfg.httpKeyID,
		httpKey:       cfg.httpKey,
		ap2KeyID:      cfg.ap2KeyID,
		ap2Key:        cfg.ap2Key,
		ap2JWK:        ap2JWK,
		profile:       profile,
		fetcher:       fetcher,
		httpClient:    cfg.httpClient,
		allowPriv:     cfg.allowPrivate,
		allowLoopback: cfg.allowLoopback,
		ucpHook:       cfg.ucpHook,
		logger:        cfg.logger,
		clock:         cfg.clock,
		mux:           http.NewServeMux(),
		merchantKey:   make(map[string]*ecdsa.PublicKey),
		whNotify:      make(chan struct{}),
	}

	r.whHandler = webhooks.NewReceiverHandler(
		r.recordWebhookEvent,
		webhooks.WithKeyResolver(r.resolveMerchantSigningKey),
		webhooks.WithAllowReceiverInsecureLoopback(cfg.allowLoopback),
		webhooks.WithReceiverClock(cfg.clock),
		webhooks.WithReceiverTelemetryHook(effectiveHook),
	)

	profileHandler, err := transport.AgentProfileHandler(signing.AgentProfileConfig{
		Profile:               profile,
		AllowInsecureLoopback: cfg.allowLoopback,
	})
	if err != nil {
		return nil, fmt.Errorf("agent: creating agent profile handler: %w", err)
	}

	r.mux.Handle(cfg.profilePath, profileHandler)
	if cfg.profilePath != discovery.WellKnownPath {
		r.mux.Handle(discovery.WellKnownPath, profileHandler)
	}
	r.mux.Handle("POST "+cfg.webhookPath, r.whHandler)
	return r, nil
}

// ServeHTTP implements [http.Handler].
func (r *Runner) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	r.mux.ServeHTTP(w, req)
}

// WebhookHandler returns the standalone signed webhook receiver [http.Handler].
func (r *Runner) WebhookHandler() http.Handler { return r.whHandler }

// ProfileURL returns the agent's advertised UCP profile URL.
func (r *Runner) ProfileURL() string { return r.profileURL }

// WebhookURL returns the agent's order lifecycle webhook endpoint URL.
func (r *Runner) WebhookURL() string { return r.webhookURL }

// Profile returns a deep copy of the agent's UCP discovery profile.
func (r *Runner) Profile() *discovery.Profile { return discovery.CloneProfile(r.profile) }

// AP2PublicJWK returns the agent's delegated AP2 public JWK for cnf binding.
func (r *Runner) AP2PublicJWK() *vdc.JWK {
	cp := *r.ap2JWK
	return &cp
}

// ReceivedWebhooks returns a snapshot of verified inbound webhook events.
func (r *Runner) ReceivedWebhooks() []webhooks.Event {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.whEvents)
}

// WaitForWebhooks blocks until at least minCount inbound webhook events have
// been received and verified, or until ctx is canceled.
func (r *Runner) WaitForWebhooks(ctx context.Context, minCount int) ([]webhooks.Event, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	for {
		r.mu.Lock()
		if len(r.whEvents) >= minCount {
			out := slices.Clone(r.whEvents)
			r.mu.Unlock()
			return out, nil
		}
		ch := r.whNotify
		r.mu.Unlock()

		select {
		case <-ch:
		case <-ctx.Done():
			return r.ReceivedWebhooks(), ctx.Err()
		}
	}
}

// CheckoutConfig configures a complete autonomous checkout run via [Runner.RunAutonomousCheckout].
type CheckoutConfig struct {
	MerchantURL        string
	MerchantID         string
	Transport          transport.TransportKind
	OpenCheckoutVDC    string
	OpenPaymentVDC     string
	ProcessorPublicKey crypto.PublicKey
	ItemID             string
	Quantity           int64
	DiscountCodes      []string
	LoyaltyProgramID   string
	LoyaltyMemberID    string
	LoyaltyPoints      int64
	PayerID            string
	Instrument         mandate.PaymentInstrument
	Buyer              *schema.Buyer
	BeforeRevalidate   func()
	RequireThreeDS     bool
	OnThreeDSAction    func(ctx context.Context, checkoutID string, action schema.PaymentAction) error
}

// CheckoutResult holds all artifacts verified during [Runner.RunAutonomousCheckout].
type CheckoutResult struct {
	DiscoveredProfile         *discovery.Profile
	NegotiatedSession         *negotiate.NegotiatedSession
	CatalogItem               *schema.CatalogItem
	Location                  *schema.Location
	Cart                      *schema.Cart
	SignedCheckout            *schema.Checkout
	MerchantAuth              *vdc.ParsedJWS
	CompleteRequest           *schema.CompleteCheckoutRequest
	InitialCompleteCheckout   *schema.Checkout
	CompletedCheckout         *schema.Checkout
	ThreeDSReconciled         bool
	VerifiedReceipts          *ap2bridge.VerifiedReceipts
	ClosedCheckoutMandateHash string
	ClosedPaymentMandateHash  string
}

// RunAutonomousCheckout executes the full UCP 2026-08-25 + AP2 v0.2 autonomous
// purchase lifecycle across either rest or mcp transport.
func (r *Runner) RunAutonomousCheckout(ctx context.Context, cfg CheckoutConfig) (*CheckoutResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	cfg.normalize()

	merchantProf, err := r.discoverAndRevalidate(ctx, cfg.MerchantURL, cfg.BeforeRevalidate)
	if err != nil {
		return nil, err
	}
	r.registerMerchantSigningKeys(merchantProf)

	session, err := negotiate.IntersectContext(
		ctx,
		merchantProf,
		r.profile,
		negotiate.WithTelemetryHook(r.ucpHook),
		negotiate.WithMerchantURL(cfg.MerchantURL),
		negotiate.WithAgentProfileURL(r.profileURL),
		negotiate.WithClock(r.clock),
	)
	if err != nil {
		return nil, fmt.Errorf("agent: capability negotiation failed: %w", err)
	}
	if !session.AP2Locked {
		return nil, errors.New("agent: AP2 mandate extension was not locked during negotiation")
	}
	if !session.HasCapability(schema.DiscountExtensionID) || !session.HasCapability(schema.LoyaltyExtensionID) {
		return nil, fmt.Errorf("agent: expected Discounts and Loyalty negotiated, got %v", session.ActiveNames())
	}

	client, err := r.NewCommerceClient(ctx, merchantProf, cfg.Transport)
	if err != nil {
		return nil, err
	}
	if closer, ok := client.(io.Closer); ok {
		defer func() { _ = closer.Close() }()
	}

	item, err := client.GetProduct(ctx, &schema.GetProductRequest{ID: cfg.ItemID})
	if err != nil {
		return nil, fmt.Errorf("agent: GetProduct(%q): %w", cfg.ItemID, err)
	}
	loc, err := client.LookupLocation(ctx, "loc_nyc")
	if err != nil {
		return nil, fmt.Errorf("agent: LookupLocation(loc_nyc): %w", err)
	}

	cart, err := r.prepareCart(ctx, client, cfg)
	if err != nil {
		return nil, err
	}

	chk, err := client.CreateCheckout(ctx, &schema.CreateCheckoutRequest{
		CartID:   cart.ID,
		Currency: "USD",
		Buyer:    cfg.Buyer,
	})
	if err != nil {
		return nil, fmt.Errorf("agent: CreateCheckout: %w", err)
	}

	merchantAuth, err := ap2bridge.VerifyMerchantAuthorization(nil, chk, ap2bridge.WithProfile(merchantProf))
	if err != nil {
		return nil, fmt.Errorf("agent: VerifyMerchantAuthorization: %w", err)
	}

	merchantPubKey, err := merchantAuth.Key.PublicKey()
	if err != nil {
		return nil, fmt.Errorf("agent: extracting verified merchant public key: %w", err)
	}

	completeReq, closedChkHash, closedPayHash, err := r.buildCompletionRequest(cfg, chk, merchantProf)
	if err != nil {
		return nil, err
	}

	completed, err := client.CompleteCheckout(ctx, chk.ID, completeReq)
	if err != nil {
		return nil, fmt.Errorf("agent: CompleteCheckout: %w", err)
	}
	initialCompleted := completed
	threeDSReconciled := false
	if completed.Status == "complete_in_progress" {
		if _, err := ap2bridge.VerifyMerchantAuthorization(merchantPubKey, completed); err != nil {
			return nil, fmt.Errorf("agent: VerifyMerchantAuthorization(complete_in_progress): %w", err)
		}
		completed, err = r.reconcileThreeDSChallenge(ctx, client, cfg, completed)
		if err != nil {
			return nil, err
		}
		if _, err := ap2bridge.VerifyMerchantAuthorization(merchantPubKey, completed); err != nil {
			return nil, fmt.Errorf("agent: VerifyMerchantAuthorization(reconciled): %w", err)
		}
		threeDSReconciled = true
	}

	procPub := cfg.ProcessorPublicKey
	if procPub == nil {
		procPub, err = resolveProcessorPublicKey(merchantProf, completed)
		if err != nil {
			return nil, fmt.Errorf("agent: resolving processor public key: %w", err)
		}
	}

	verifiedReceipts, err := ap2bridge.VerifyReceipts(ap2bridge.VerifyReceiptsInput{
		Checkout:                    completed,
		MerchantPublicKey:           merchantPubKey,
		ProcessorPublicKey:          procPub,
		ExpectedCheckoutMandateHash: closedChkHash,
		ExpectedPaymentMandateHash:  closedPayHash,
	})
	if err != nil {
		return nil, fmt.Errorf("agent: VerifyReceipts: %w", err)
	}

	return &CheckoutResult{
		DiscoveredProfile:         merchantProf,
		NegotiatedSession:         session,
		CatalogItem:               item,
		Location:                  loc,
		Cart:                      cart,
		SignedCheckout:            chk,
		MerchantAuth:              merchantAuth,
		CompleteRequest:           completeReq,
		InitialCompleteCheckout:   initialCompleted,
		CompletedCheckout:         completed,
		ThreeDSReconciled:         threeDSReconciled,
		VerifiedReceipts:          verifiedReceipts,
		ClosedCheckoutMandateHash: closedChkHash,
		ClosedPaymentMandateHash:  closedPayHash,
	}, nil
}

func (r *Runner) discoverAndRevalidate(ctx context.Context, merchantURL string, beforeRevalidate func()) (*discovery.Profile, error) {
	if _, err := r.fetcher.FetchProfile(ctx, merchantURL); err != nil {
		return nil, fmt.Errorf("agent: initial discovery failed: %w", err)
	}
	if _, err := r.fetcher.FetchProfile(ctx, merchantURL); err != nil {
		return nil, fmt.Errorf("agent: cached discovery failed: %w", err)
	}
	if beforeRevalidate != nil {
		beforeRevalidate()
	}
	prof, err := r.fetcher.FetchProfile(ctx, merchantURL)
	if err != nil {
		return nil, fmt.Errorf("agent: ETag revalidation discovery failed: %w", err)
	}
	return prof, nil
}

// NewCommerceClient binds a signed REST or MCP [transport.CommerceClient] to
// the discovered merchant profile.
func (r *Runner) NewCommerceClient(ctx context.Context, prof *discovery.Profile, kind transport.TransportKind) (transport.CommerceClient, error) {
	urlOpts := discovery.URLValidationOptions{AllowInsecureLoopback: r.allowLoopback}
	bindings, err := transport.DiscoverServiceBindingsWithOptions(prof, transport.DefaultShoppingService, urlOpts)
	if err != nil {
		return nil, fmt.Errorf("agent: discovering service bindings: %w", err)
	}

	switch kind {
	case transport.TransportREST:
		binding, ok := bindings[transport.TransportREST]
		if !ok {
			return nil, errors.New("agent: merchant profile missing REST binding")
		}
		opts := []rest.ClientOption{
			rest.WithAgentProfileURL(r.profileURL),
			rest.WithSigningKey(r.httpKeyID, r.httpKey),
			rest.WithTelemetryHook(r.ucpHook),
			rest.WithLogger(r.logger),
			rest.WithClock(r.clock),
			rest.WithAllowPrivateNetworks(r.allowPriv),
			rest.WithAllowInsecureLoopback(r.allowLoopback),
		}
		if r.httpClient != nil {
			opts = append(opts, rest.WithHTTPClient(r.httpClient))
		}
		client, err := rest.NewClient(binding.Endpoint, opts...)
		if err != nil {
			return nil, fmt.Errorf("agent: creating REST client: %w", err)
		}
		return client, nil

	case transport.TransportMCP:
		binding, ok := bindings[transport.TransportMCP]
		if !ok {
			return nil, errors.New("agent: merchant profile missing MCP binding")
		}
		opts := []mcp.ClientOption{
			mcp.WithAgentProfileURL(r.profileURL),
			mcp.WithSigningKey(r.httpKeyID, r.httpKey),
			mcp.WithTelemetryHook(r.ucpHook),
			mcp.WithLogger(r.logger),
			mcp.WithClock(r.clock),
			mcp.WithAllowPrivateNetworks(r.allowPriv),
			mcp.WithAllowInsecureLoopback(r.allowLoopback),
		}
		if r.httpClient != nil {
			opts = append(opts, mcp.WithHTTPClient(r.httpClient))
		}
		client, err := mcp.NewClient(binding.Endpoint, opts...)
		if err != nil {
			return nil, fmt.Errorf("agent: creating MCP client: %w", err)
		}
		tools, err := client.ListTools(ctx)
		if err != nil {
			_ = client.Close()
			return nil, fmt.Errorf("agent: MCP ListTools: %w", err)
		}
		if len(tools) == 0 {
			_ = client.Close()
			return nil, errors.New("agent: MCP server advertised zero tools")
		}
		return client, nil

	default:
		return nil, fmt.Errorf("agent: unsupported transport %q", kind)
	}
}

func (r *Runner) prepareCart(ctx context.Context, client transport.CommerceClient, cfg CheckoutConfig) (*schema.Cart, error) {
	initialQty := max(int64(1), cfg.Quantity/2)
	createReq := &schema.CreateCartRequest{
		Currency:      "USD",
		LocationID:    "loc_nyc",
		DiscountCodes: slices.Clone(cfg.DiscountCodes),
		LineItems: []schema.LineItemInput{
			{Item: schema.ItemRefInput{ID: cfg.ItemID}, Quantity: initialQty},
		},
		Loyalty: &schema.LoyaltyExtension{
			Account: &schema.LoyaltyAccount{
				ProgramID: cfg.LoyaltyProgramID,
				MemberID:  cfg.LoyaltyMemberID,
			},
			Redemptions: []schema.LoyaltyRedemption{
				{ProgramID: cfg.LoyaltyProgramID, PointsToRedeem: cfg.LoyaltyPoints},
			},
		},
	}
	cart, err := client.CreateCart(ctx, createReq)
	if err != nil {
		return nil, fmt.Errorf("agent: CreateCart: %w", err)
	}

	updated, err := client.UpdateCart(ctx, cart.ID, &schema.UpdateCartRequest{
		LineItems:     []schema.LineItemInput{{Item: schema.ItemRefInput{ID: cfg.ItemID}, Quantity: cfg.Quantity}},
		DiscountCodes: slices.Clone(cfg.DiscountCodes),
	})
	if err != nil {
		return nil, fmt.Errorf("agent: UpdateCart: %w", err)
	}
	return updated, nil
}

func (r *Runner) buildCompletionRequest(
	cfg CheckoutConfig,
	chk *schema.Checkout,
	merchantProf *discovery.Profile,
) (*schema.CompleteCheckoutRequest, string, string, error) {
	now := r.clock().UTC()
	iat := now.Unix()
	exp := now.Add(30 * time.Minute).Unix()

	chkChain, err := ap2bridge.MintUCPCheckoutMandate(context.Background(), ap2bridge.MintCheckoutMandateInput{
		RawCheckout:       chk.WireJSON(),
		MerchantProfile:   merchantProf,
		OpenCheckoutChain: cfg.OpenCheckoutVDC,
		HolderSigner:      r.ap2Key,
		HolderKeyID:       r.ap2KeyID,
		Audience:          cfg.MerchantID,
		Nonce:             chk.ID,
		IssuedAt:          iat,
		ExpiresAt:         exp,
	})
	if err != nil {
		return nil, "", "", fmt.Errorf("agent: minting CheckoutMandate: %w", err)
	}

	_, chkHash, err := ap2bridge.ReconstructCheckoutJWTFromMerchantAuth(chk.WireJSON(), vdc.HashAlgSHA256)
	if err != nil {
		return nil, "", "", fmt.Errorf("agent: reconstructing checkout_jwt digest: %w", err)
	}

	totalMoney, err := ap2bridge.ToAP2Money(schema.Money{
		Amount:   findTotalAmount(chk.Totals, "total"),
		Currency: chk.Currency,
	})
	if err != nil {
		return nil, "", "", fmt.Errorf("agent: converting checkout total: %w", err)
	}

	cp, err := mandate.NewPaymentMandateBuilder().
		TransactionID(chkHash).
		Payee(mandate.Merchant{ID: cfg.MerchantID, Name: cfg.MerchantID}).
		PaymentAmount(totalMoney).
		PaymentInstrument(cfg.Instrument).
		IssuedAt(iat).
		ExpiresAt(exp).
		Build()
	if err != nil {
		return nil, "", "", fmt.Errorf("agent: building PaymentMandate: %w", err)
	}
	payChain, err := vdc.DelegateMandate(cfg.OpenPaymentVDC, r.ap2Key, vdc.DelegateHopOptions{
		KeyID:    r.ap2KeyID,
		Audience: cfg.MerchantID,
		Nonce:    chk.ID,
		IssuedAt: iat,
	}, cp)
	if err != nil {
		return nil, "", "", fmt.Errorf("agent: delegating PaymentMandate: %w", err)
	}

	credJSON, err := json.Marshal(map[string]string{
		"type":  "ap2_payment_mandate",
		"token": payChain,
	})
	if err != nil {
		return nil, "", "", fmt.Errorf("agent: marshaling payment credential: %w", err)
	}

	instToken := ""
	if cfg.RequireThreeDS {
		instToken = ucpcheck.Token3DSChallenge
	}
	req := &schema.CompleteCheckoutRequest{
		PaymentData: &schema.PaymentInstrument{
			ID:         cfg.Instrument.ID,
			HandlerID:  "ap2_mandate",
			Type:       cfg.Instrument.Type,
			Token:      instToken,
			Credential: credJSON,
		},
	}
	if err := schema.EncodeExtension(&req.Extensions, ap2bridge.AP2BlockKey, ap2bridge.AP2CheckoutBlock{
		CheckoutMandate: chkChain,
	}); err != nil {
		return nil, "", "", fmt.Errorf("agent: encoding AP2 completion block: %w", err)
	}

	chkRef, err := receipt.MandateReference(chkChain)
	if err != nil {
		return nil, "", "", fmt.Errorf("agent: computing checkout mandate reference: %w", err)
	}
	payRef, err := receipt.MandateReference(payChain)
	if err != nil {
		return nil, "", "", fmt.Errorf("agent: computing payment mandate reference: %w", err)
	}
	return req, chkRef, payRef, nil
}

func (c *CheckoutConfig) normalize() {
	if c.MerchantID == "" {
		c.MerchantID = c.MerchantURL
	}
	if c.Transport == "" {
		c.Transport = transport.TransportREST
	}
	if c.ItemID == "" {
		c.ItemID = "sku_espresso"
	}
	if c.Quantity <= 0 {
		c.Quantity = 4
	}
	if len(c.DiscountCodes) == 0 {
		c.DiscountCodes = []string{"SAVE10"}
	}
	if c.LoyaltyProgramID == "" {
		c.LoyaltyProgramID = "prog_gold"
	}
	if c.LoyaltyMemberID == "" {
		c.LoyaltyMemberID = "mem_42"
	}
	if c.LoyaltyPoints <= 0 {
		c.LoyaltyPoints = 500
	}
	if c.PayerID == "" {
		c.PayerID = "usr_alice_01"
	}
	if c.Instrument.IsZero() {
		c.Instrument = mandate.PaymentInstrument{
			ID:   "card_visa_4242",
			Type: "tokenized_card",
		}
	}
	if c.Buyer == nil {
		c.Buyer = &schema.Buyer{
			FirstName: "Ada",
			LastName:  "Lovelace",
			Email:     "ada@example.com",
		}
	}
}

func (r *Runner) registerMerchantSigningKeys(prof *discovery.Profile) {
	if prof == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, k := range prof.Keys {
		pub, err := signing.JWKToECDSAPublicKey(k)
		if err != nil {
			continue
		}
		r.merchantKey[k.Kid] = pub
	}
}

func (r *Runner) resolveMerchantSigningKey(_ context.Context, keyID string) (*ecdsa.PublicKey, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if pub, ok := r.merchantKey[keyID]; ok {
		return pub, nil
	}
	if keyID == "" {
		for _, pub := range r.merchantKey {
			return pub, nil
		}
	}
	return nil, fmt.Errorf("%w: unknown merchant webhook signing key %q", signing.ErrKeyNotFound, keyID)
}

func (r *Runner) recordWebhookEvent(_ context.Context, ev webhooks.Event) error {
	r.mu.Lock()
	r.whEvents = append(r.whEvents, ev)
	close(r.whNotify)
	r.whNotify = make(chan struct{})
	r.mu.Unlock()
	return nil
}

func resolveProcessorPublicKey(prof *discovery.Profile, chk *schema.Checkout) (crypto.PublicKey, error) {
	if prof == nil {
		return nil, errors.New("nil merchant profile")
	}
	var wantKid string
	if block, ok, err := ap2bridge.ExtractAP2Block(chk); err == nil && ok && block.PaymentReceipt != "" {
		if hdrSeg, _, cutOK := strings.Cut(block.PaymentReceipt, "."); cutOK && hdrSeg != "" {
			if rawHdr, dErr := base64.RawURLEncoding.Strict().DecodeString(hdrSeg); dErr == nil {
				var hdr vdc.JWSHeader
				if json.Unmarshal(rawHdr, &hdr) == nil {
					wantKid = hdr.Kid
				}
			}
		}
	}
	for _, k := range prof.Keys {
		if wantKid != "" && k.Kid != wantKid {
			continue
		}
		if k.Kty != "OKP" {
			continue
		}
		jwk, err := ap2bridge.SigningKeyToJWK(k)
		if err != nil {
			continue
		}
		return jwk.PublicKey()
	}
	return nil, fmt.Errorf("no processor signing key found in merchant profile (kid=%q)", wantKid)
}

func buildAgentProfile(jwk discovery.SigningKey, webhookURL string) *discovery.Profile {
	prof := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version:         schema.SpecVersion,
			Services:        map[string][]discovery.ServiceBinding{},
			PaymentHandlers: map[string][]discovery.PaymentHandlerEntry{},
			Capabilities: map[string][]discovery.CapabilityEntry{
				schema.CapabilityCheckoutID: {{
					Version: schema.SpecVersion,
					Spec:    "https://ucp.dev/2026-08-25/specification/checkout",
				}},
				schema.CapabilityCartID: {{
					Version: schema.SpecVersion,
					Spec:    "https://ucp.dev/2026-08-25/specification/cart",
				}},
				schema.CapabilityCatalogID: {{
					Version: schema.SpecVersion,
					Spec:    "https://ucp.dev/2026-08-25/specification/catalog",
				}},
				schema.CapabilityCatalogSearchID: {{
					Version: schema.SpecVersion,
					Spec:    "https://ucp.dev/2026-08-25/specification/catalog",
				}},
				schema.CapabilityCatalogLookupID: {{
					Version: schema.SpecVersion,
					Spec:    "https://ucp.dev/2026-08-25/specification/catalog",
				}},
				schema.CapabilityLocationID: {{
					Version: schema.SpecVersion,
					Spec:    "https://ucp.dev/2026-08-25/specification/location",
				}},
				schema.CapabilityOrderID: {{
					Version: schema.SpecVersion,
					Spec:    "https://ucp.dev/2026-08-25/specification/order",
				}},
				schema.DiscountExtensionID: {{
					Version: schema.SpecVersion,
					Spec:    "https://ucp.dev/2026-08-25/specification/discount",
					Extends: []string{schema.CapabilityCheckoutID},
				}},
				schema.LoyaltyExtensionID: {{
					Version: schema.SpecVersion,
					Spec:    "https://ucp.dev/2026-08-25/specification/loyalty",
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
		},
		Keys: []discovery.SigningKey{jwk},
	}
	if webhookURL != "" {
		_ = schema.EncodeExtension(&prof.Extensions, orderWebhookExtensionKey, webhookURL)
	}
	return prof
}

func findTotalAmount(totals []schema.Total, typ string) int64 {
	for _, t := range totals {
		if t.Type == typ {
			return t.Amount
		}
	}
	return 0
}

func randomHex(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func (r *Runner) reconcileThreeDSChallenge(
	ctx context.Context,
	client transport.CommerceClient,
	cfg CheckoutConfig,
	chk *schema.Checkout,
) (*schema.Checkout, error) {
	challenges := chk.Actions["dev.ucp.common.payment.three_ds_challenge"]
	if len(challenges) == 0 {
		return nil, fmt.Errorf("agent: complete_in_progress checkout %q missing three_ds_challenge action", chk.ID)
	}
	act := challenges[0]
	hostSess, err := embedded.NewActionHostSession(embedded.ActionHostConfig{
		ActionID:              act.ID,
		ActionURL:             act.Config.URL,
		FrameID:               "frame-" + act.ID,
		AllowInsecureLoopback: r.allowLoopback,
		ActionType:            ucptelemetry.PaymentActionThreeDSChallenge,
		Telemetry:             r.ucpHook,
	})
	if err != nil {
		return nil, fmt.Errorf("agent: NewActionHostSession: %w", err)
	}

	origin := act.Config.URL
	if idx := strings.Index(origin, "://"); idx > 0 {
		restPath := origin[idx+3:]
		if slash := strings.Index(restPath, "/"); slash > 0 {
			origin = origin[:idx+3+slash]
		}
	}
	readyFrame, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      "1",
		"method":  embedded.MethodActionReady,
		"params": map[string]any{
			"id":      act.ID,
			"version": schema.SpecVersion,
		},
	})
	if _, ok, err := hostSess.HandleFrameContext(ctx, "frame-"+act.ID, origin, readyFrame); err != nil || !ok {
		return nil, fmt.Errorf("agent: action.ready failed: ok=%v err=%w", ok, err)
	}

	if cfg.OnThreeDSAction != nil {
		if err := cfg.OnThreeDSAction(ctx, chk.ID, act); err != nil {
			return nil, fmt.Errorf("agent: OnThreeDSAction: %w", err)
		}
	} else {
		simPayload, _ := json.Marshal(map[string]string{
			"checkout_id": chk.ID,
			"outcome":     "authenticated",
		})
		simReq, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimSuffix(cfg.MerchantURL, "/")+"/3ds/simulate", bytes.NewReader(simPayload))
		if err != nil {
			return nil, err
		}
		simReq.Header.Set("Content-Type", "application/json")
		hc := r.httpClient
		if hc == nil {
			hc = http.DefaultClient
		}
		simResp, err := hc.Do(simReq)
		if err != nil {
			return nil, fmt.Errorf("agent: POST /3ds/simulate: %w", err)
		}
		_ = simResp.Body.Close()
		if simResp.StatusCode >= 300 {
			return nil, fmt.Errorf("agent: /3ds/simulate returned HTTP %d", simResp.StatusCode)
		}
	}

	doneFrame, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      "2",
		"method":  embedded.MethodActionDone,
		"params":  map[string]any{"transaction_status": "Y"},
	})
	if _, ok, err := hostSess.HandleFrameContext(ctx, "frame-"+act.ID, origin, doneFrame); err != nil || !ok {
		return nil, fmt.Errorf("agent: action.done failed: ok=%v err=%w", ok, err)
	}

	outcome, err := embedded.ReconcileActionOutcome(
		ctx,
		client.GetCheckout,
		chk.ID,
		act.ID,
		embedded.ActionTriggerDone,
		embedded.ReconcileConfig{
			PollInterval: 20 * time.Millisecond,
			MaxInterval:  100 * time.Millisecond,
			MaxWait:      5 * time.Second,
			ActionType:   ucptelemetry.PaymentActionThreeDSChallenge,
			Telemetry:    r.ucpHook,
		},
	)
	if err != nil {
		return nil, fmt.Errorf("agent: ReconcileActionOutcome: %w", err)
	}
	if !outcome.Completed || outcome.Checkout == nil || outcome.Checkout.Status != "completed" {
		return nil, fmt.Errorf("agent: checkout %q did not complete after 3DS reconciliation (status=%v)", chk.ID, outcome.Checkout)
	}
	return outcome.Checkout, nil
}
