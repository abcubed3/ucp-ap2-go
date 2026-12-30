// Package agent implements an autonomous UCP 2026-08-25 + AP2 v0.2 shopping
// agent demo backed by [ucp.abcubed3.dev/agent], adding demo Open Mandate
// delegation, local /.well-known/ucp profile hosting, signed order lifecycle
// webhook reception, and interactive 3DS challenge simulation.
package agent

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"ap2.abcubed3.dev/mandate"
	"ap2.abcubed3.dev/vdc"
	ucpagent "ucp.abcubed3.dev/agent"
	"ucp.abcubed3.dev/ap2bridge"
	"ucp.abcubed3.dev/discovery"
	"ucp.abcubed3.dev/negotiate"
	"ucp.abcubed3.dev/schema"
	"ucp.abcubed3.dev/signing"
	ucptelemetry "ucp.abcubed3.dev/telemetry"
	"ucp.abcubed3.dev/transport"
	"ucp.abcubed3.dev/transport/embedded"
	"ucp.abcubed3.dev/ucpcheck"
	"ucp.abcubed3.dev/webhooks"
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

	oc, err := mandate.NewOpenCheckoutMandateV2Builder().
		CNF(map[string]any{"jwk": agentJWK}).
		AddConstraint(mandate.CheckoutLineItemsConstraint{
			Items: []mandate.LineItemRequirements{{
				ID:              "li_open_1",
				AcceptableItems: acceptItems,
				Quantity:        qty,
			}},
		}).
		IssuedAt(req.IssuedAt).
		ExpiresAt(req.ExpiresAt).
		Build()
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

// Runner executes autonomous UCP + AP2 shopping flows via [ucpagent.Client]
// and hosts the agent's /.well-known/ucp profile and signed order lifecycle
// webhook receiver.
type Runner struct {
	client        *ucpagent.Client
	webhookURL    string
	httpClient    *http.Client
	allowLoopback bool
	ucpHook       ucptelemetry.Hook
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

	profileURL := cfg.baseURL + cfg.profilePath
	webhookURL := cfg.baseURL + cfg.webhookPath

	profile := ucpagent.DefaultProfile(&httpJWK)
	if err := schema.EncodeExtension(&profile.Extensions, orderWebhookExtensionKey, webhookURL); err != nil {
		return nil, fmt.Errorf("agent: encoding webhook extension: %w", err)
	}
	if err := discovery.VerifyProfileAuthoritiesWithOptions(profile, urlOpts); err != nil {
		return nil, fmt.Errorf("agent: profile authority check failed: %w", err)
	}

	clientOpts := []ucpagent.Option{
		ucpagent.WithProfileURL(profileURL),
		ucpagent.WithProfile(profile),
		ucpagent.WithHTTPKey(cfg.httpKeyID, cfg.httpKey),
		ucpagent.WithAP2Signer(cfg.ap2KeyID, cfg.ap2Key),
		ucpagent.WithTelemetryHook(cfg.ucpHook),
		ucpagent.WithLogger(cfg.logger),
		ucpagent.WithClock(cfg.clock),
		ucpagent.WithDiscoveryClock(cfg.discoveryClock),
		ucpagent.WithAllowPrivateNetworks(cfg.allowPrivate),
		ucpagent.WithAllowInsecureLoopback(cfg.allowLoopback),
	}
	if cfg.httpClient != nil {
		clientOpts = append(clientOpts, ucpagent.WithHTTPClient(cfg.httpClient))
	}
	client, err := ucpagent.NewClient(clientOpts...)
	if err != nil {
		return nil, err
	}

	effectiveHook := cfg.ucpHook
	if cfg.logger != nil {
		effectiveHook = ucptelemetry.NewMultiHook(cfg.ucpHook, ucptelemetry.NewSlogHook(cfg.logger))
	}

	r := &Runner{
		client:        client,
		webhookURL:    webhookURL,
		httpClient:    cfg.httpClient,
		allowLoopback: cfg.allowLoopback,
		ucpHook:       cfg.ucpHook,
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
func (r *Runner) ProfileURL() string { return r.client.ProfileURL() }

// WebhookURL returns the agent's order lifecycle webhook endpoint URL.
func (r *Runner) WebhookURL() string { return r.webhookURL }

// Profile returns a deep copy of the agent's UCP discovery profile.
func (r *Runner) Profile() *discovery.Profile { return r.client.Profile() }

// AP2PublicJWK returns the agent's delegated AP2 public JWK for cnf binding.
func (r *Runner) AP2PublicJWK() *vdc.JWK { return r.client.AP2PublicJWK() }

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

// NewCommerceClient binds a signed REST or MCP [transport.CommerceClient] to
// the discovered merchant profile.
func (r *Runner) NewCommerceClient(ctx context.Context, prof *discovery.Profile, kind transport.TransportKind) (transport.CommerceClient, error) {
	return r.client.NewCommerceClient(ctx, prof, kind)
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

	sess, err := r.client.Connect(
		ctx,
		cfg.MerchantURL,
		ucpagent.WithMerchantProfile(merchantProf),
		ucpagent.WithMerchantID(cfg.MerchantID),
		ucpagent.WithConnectTransport(cfg.Transport),
		ucpagent.WithRequireAP2(true),
		ucpagent.WithVerifyMCPTools(cfg.Transport == transport.TransportMCP),
	)
	if err != nil {
		return nil, err
	}
	defer func() { _ = sess.Close() }()

	negotiated := sess.NegotiatedSession()
	if !negotiated.HasCapability(schema.DiscountExtensionID) || !negotiated.HasCapability(schema.LoyaltyExtensionID) {
		return nil, fmt.Errorf("agent: expected Discounts and Loyalty negotiated, got %v", negotiated.ActiveNames())
	}

	commerce := sess.Commerce()
	item, err := commerce.GetProduct(ctx, &schema.GetProductRequest{ID: cfg.ItemID})
	if err != nil {
		return nil, fmt.Errorf("agent: GetProduct(%q): %w", cfg.ItemID, err)
	}
	loc, err := commerce.LookupLocation(ctx, "loc_nyc")
	if err != nil {
		return nil, fmt.Errorf("agent: LookupLocation(loc_nyc): %w", err)
	}

	cart, err := r.prepareCart(ctx, commerce, cfg)
	if err != nil {
		return nil, err
	}

	chk, err := commerce.CreateCheckout(ctx, &schema.CreateCheckoutRequest{
		CartID:   cart.ID,
		Currency: "USD",
		Buyer:    cfg.Buyer,
	})
	if err != nil {
		return nil, fmt.Errorf("agent: CreateCheckout: %w", err)
	}

	instToken := ""
	if cfg.RequireThreeDS {
		instToken = ucpcheck.Token3DSChallenge
	}
	threeDSReconciled := false
	completedRes, err := sess.CompleteAutonomousCheckout(ctx, chk, ucpagent.AutonomousCompletionInput{
		MandateBindingInput: ucpagent.MandateBindingInput{
			OpenCheckoutVDC: cfg.OpenCheckoutVDC,
			OpenPaymentVDC:  cfg.OpenPaymentVDC,
			Instrument:      cfg.Instrument,
			InstrumentToken: instToken,
			MerchantID:      cfg.MerchantID,
		},
		ProcessorPublicKey: cfg.ProcessorPublicKey,
		OnCompleteInProgress: func(ctx context.Context, client transport.CommerceClient, inProgress *schema.Checkout, merchantPubKey crypto.PublicKey) (*schema.Checkout, error) {
			if _, err := ap2bridge.VerifyMerchantAuthorization(merchantPubKey, inProgress); err != nil {
				return nil, fmt.Errorf("agent: VerifyMerchantAuthorization(complete_in_progress): %w", err)
			}
			finalized, err := r.reconcileThreeDSChallenge(ctx, client, cfg, inProgress)
			if err != nil {
				return nil, err
			}
			if _, err := ap2bridge.VerifyMerchantAuthorization(merchantPubKey, finalized); err != nil {
				return nil, fmt.Errorf("agent: VerifyMerchantAuthorization(reconciled): %w", err)
			}
			threeDSReconciled = true
			return finalized, nil
		},
	})
	if err != nil {
		return nil, err
	}

	return &CheckoutResult{
		DiscoveredProfile:         merchantProf,
		NegotiatedSession:         negotiated,
		CatalogItem:               item,
		Location:                  loc,
		Cart:                      cart,
		SignedCheckout:            chk,
		MerchantAuth:              completedRes.MerchantAuth,
		CompleteRequest:           completedRes.CompleteRequest,
		InitialCompleteCheckout:   completedRes.InitialCheckout,
		CompletedCheckout:         completedRes.CompletedCheckout,
		ThreeDSReconciled:         threeDSReconciled,
		VerifiedReceipts:          completedRes.VerifiedReceipts,
		ClosedCheckoutMandateHash: completedRes.CheckoutMandateRef,
		ClosedPaymentMandateHash:  completedRes.PaymentMandateRef,
	}, nil
}

func (r *Runner) discoverAndRevalidate(ctx context.Context, merchantURL string, beforeRevalidate func()) (*discovery.Profile, error) {
	if _, err := r.client.Discover(ctx, merchantURL); err != nil {
		return nil, fmt.Errorf("agent: initial discovery failed: %w", err)
	}
	if _, err := r.client.Discover(ctx, merchantURL); err != nil {
		return nil, fmt.Errorf("agent: cached discovery failed: %w", err)
	}
	if beforeRevalidate != nil {
		beforeRevalidate()
	}
	prof, err := r.client.Discover(ctx, merchantURL)
	if err != nil {
		return nil, fmt.Errorf("agent: ETag revalidation discovery failed: %w", err)
	}
	return prof, nil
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
