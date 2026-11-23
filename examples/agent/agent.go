// Package agent implements an autonomous UCP 2026-08-25 + AP2 v0.2 shopping
// agent performing cached /.well-known/ucp discovery (with ETag revalidation),
// capability + Discounts/Loyalty negotiation, cart-to-checkout conversion,
// MerchantAuthorization verification, AP2 Autonomous mandate signing, receipt
// verification, and signed order lifecycle webhook acknowledgment.
package agent

import (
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
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ap2/mandate"
	"github.com/abcubed3/ucp-ap2-go/ap2/vdc"
	"github.com/abcubed3/ucp-ap2-go/ap2bridge"
	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/negotiate"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/signing"
	ucptelemetry "github.com/abcubed3/ucp-ap2-go/ucp/telemetry"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport/mcp"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport/rest"
	"github.com/abcubed3/ucp-ap2-go/ucp/webhooks"
)

const orderWebhookExtensionKey = "com.example.order_webhook_url"

// DelegationRequest configures User-signed AP2 Open Checkout and Open Payment Mandates.
type DelegationRequest struct {
	Issuer             string
	Subject            string
	PayerID            string
	MaxAmount          mandate.Money
	AllowedMerchants   []string
	AllowedSKUs        []string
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

// DelegateOpenMandates issues User-signed SD-JWT Open Checkout and Open Payment
// Mandates delegating authority to agentJWK with selective disclosure enabled.
func DelegateOpenMandates(userPriv crypto.Signer, agentJWK *vdc.JWK, req DelegationRequest) (*DelegatedOpenMandates, error) {
	if userPriv == nil || agentJWK == nil {
		return nil, errors.New("agent: user signer and agent JWK are required")
	}

	oc, err := mandate.NewOpenCheckoutMandateBuilder().
		MandateID("mnd_open_chk_" + randomHex(6)).
		Issuer(req.Issuer).
		Subject(req.Subject).
		PromptSummary("Autonomous shopping delegation").
		MaxAmount(req.MaxAmount).
		AllowedMerchants(req.AllowedMerchants...).
		AllowedSKUs(req.AllowedSKUs...).
		IssuedAt(req.IssuedAt).
		NotBefore(req.NotBefore).
		ExpiresAt(req.ExpiresAt).
		Build()
	if err != nil {
		return nil, fmt.Errorf("agent: building OpenCheckoutMandate: %w", err)
	}
	ocClaims, err := vdc.ClaimsMap(oc)
	if err != nil {
		return nil, fmt.Errorf("agent: mapping OpenCheckoutMandate claims: %w", err)
	}
	ocClaims["jti"] = "jti_open_chk_" + randomHex(8)
	ocClaims["iat"] = req.IssuedAt
	ocClaims["nbf"] = req.NotBefore
	ocClaims["exp"] = req.ExpiresAt
	openChk, err := vdc.IssueSDJWT(userPriv, ocClaims, vdc.IssueOptions{
		KeyID:               "user-root-k1",
		CNF:                 agentJWK,
		SelectivelyDisclose: []string{"constraints"},
	})
	if err != nil {
		return nil, fmt.Errorf("agent: issuing OpenCheckoutMandate SD-JWT: %w", err)
	}

	op, err := mandate.NewOpenPaymentMandateBuilder().
		MandateID("mnd_open_pay_" + randomHex(6)).
		Issuer(req.Issuer).
		Subject(req.Subject).
		PayerID(req.PayerID).
		MaxAmount(req.MaxAmount).
		AllowedMerchants(req.AllowedMerchants...).
		AllowedInstruments(req.AllowedInstruments...).
		IssuedAt(req.IssuedAt).
		NotBefore(req.NotBefore).
		ExpiresAt(req.ExpiresAt).
		Build()
	if err != nil {
		return nil, fmt.Errorf("agent: building OpenPaymentMandate: %w", err)
	}
	opClaims, err := vdc.ClaimsMap(op)
	if err != nil {
		return nil, fmt.Errorf("agent: mapping OpenPaymentMandate claims: %w", err)
	}
	opClaims["jti"] = "jti_open_pay_" + randomHex(8)
	opClaims["iat"] = req.IssuedAt
	opClaims["nbf"] = req.NotBefore
	opClaims["exp"] = req.ExpiresAt
	openPay, err := vdc.IssueSDJWT(userPriv, opClaims, vdc.IssueOptions{
		KeyID:               "user-root-k1",
		CNF:                 agentJWK,
		SelectivelyDisclose: []string{"constraints", "payer_id"},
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
	ucpHook        ucptelemetry.Hook
	clock          func() time.Time
	discoveryClock func() time.Time
}

// WithBaseURL sets the base HTTPS URL where the agent serves its profile and webhook endpoint.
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

// WithUCPHook attaches a [ucptelemetry.Hook] for discovery, negotiation, transport,
// and inbound webhook telemetry.
func WithUCPHook(hook ucptelemetry.Hook) Option {
	return func(o *options) { o.ucpHook = hook }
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
	baseURL     string
	profileURL  string
	webhookURL  string
	httpKeyID   string
	httpKey     *ecdsa.PrivateKey
	ap2KeyID    string
	ap2Key      crypto.Signer
	ap2JWK      *vdc.JWK
	profile     *discovery.Profile
	fetcher     *discovery.Fetcher
	httpClient  *http.Client
	allowPriv   bool
	ucpHook     ucptelemetry.Hook
	clock       func() time.Time
	mux         *http.ServeMux
	whHandler   http.Handler
	mu          sync.Mutex
	merchantKey map[string]*ecdsa.PublicKey
	whEvents    []webhooks.Event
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

	u, err := discovery.ValidateEndpointURL(cfg.baseURL)
	if err != nil {
		return nil, fmt.Errorf("agent: invalid baseURL %q: %w", cfg.baseURL, err)
	}
	cfg.baseURL = u.String()
	if cfg.discoveryClock == nil {
		cfg.discoveryClock = cfg.clock
	}

	if cfg.httpKey == nil {
		priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, fmt.Errorf("agent: generating HTTP signing key: %w", err)
		}
		cfg.httpKey = priv
	}
	if cfg.ap2Key == nil {
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, fmt.Errorf("agent: generating AP2 Ed25519 key: %w", err)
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
	if err := discovery.VerifyProfileAuthorities(profile); err != nil {
		return nil, fmt.Errorf("agent: profile authority check failed: %w", err)
	}

	fetcherOpts := []discovery.Option{
		discovery.WithClock(cfg.discoveryClock),
		discovery.WithTelemetryHook(cfg.ucpHook),
		discovery.WithAllowPrivateNetworks(cfg.allowPrivate),
	}
	if cfg.httpClient != nil {
		fetcherOpts = append(fetcherOpts, discovery.WithHTTPClient(cfg.httpClient))
	}
	fetcher := discovery.NewFetcher(fetcherOpts...)

	r := &Runner{
		baseURL:     cfg.baseURL,
		profileURL:  profileURL,
		webhookURL:  webhookURL,
		httpKeyID:   cfg.httpKeyID,
		httpKey:     cfg.httpKey,
		ap2KeyID:    cfg.ap2KeyID,
		ap2Key:      cfg.ap2Key,
		ap2JWK:      ap2JWK,
		profile:     profile,
		fetcher:     fetcher,
		httpClient:  cfg.httpClient,
		allowPriv:   cfg.allowPrivate,
		ucpHook:     cfg.ucpHook,
		clock:       cfg.clock,
		mux:         http.NewServeMux(),
		merchantKey: make(map[string]*ecdsa.PublicKey),
	}

	r.whHandler = webhooks.NewReceiverHandler(
		r.recordWebhookEvent,
		webhooks.WithKeyResolver(r.resolveMerchantSigningKey),
		webhooks.WithReceiverClock(cfg.clock),
		webhooks.WithReceiverTelemetryHook(cfg.ucpHook),
	)

	r.mux.HandleFunc("GET "+cfg.profilePath, r.handleProfile)
	r.mux.HandleFunc("GET /.well-known/ucp", r.handleProfile)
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
	CompletedCheckout         *schema.Checkout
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

	item, err := client.LookupCatalogItem(ctx, cfg.ItemID)
	if err != nil {
		return nil, fmt.Errorf("agent: LookupCatalogItem(%q): %w", cfg.ItemID, err)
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

	completeReq, closedChkHash, closedPayHash, err := r.buildCompletionRequest(cfg, chk, item)
	if err != nil {
		return nil, err
	}

	completed, err := client.CompleteCheckout(ctx, chk.ID, completeReq)
	if err != nil {
		return nil, fmt.Errorf("agent: CompleteCheckout: %w", err)
	}

	verifiedReceipts, err := ap2bridge.VerifyReceipts(ap2bridge.VerifyReceiptsInput{
		Checkout:                    completed,
		MerchantPublicKey:           merchantPubKey,
		ProcessorPublicKey:          cfg.ProcessorPublicKey,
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
		CompletedCheckout:         completed,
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
	bindings, err := transport.DiscoverServiceBindings(prof, transport.DefaultShoppingService)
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
			rest.WithClock(r.clock),
			rest.WithAllowPrivateNetworks(r.allowPriv),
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
			mcp.WithClock(r.clock),
			mcp.WithAllowPrivateNetworks(r.allowPriv),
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
			return nil, fmt.Errorf("agent: MCP ListTools: %w", err)
		}
		if len(tools) == 0 {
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
			{ItemID: cfg.ItemID, Quantity: initialQty},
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
		LineItems:     []schema.LineItemInput{{ItemID: cfg.ItemID, Quantity: cfg.Quantity}},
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
	item *schema.CatalogItem,
) (*schema.CompleteCheckoutRequest, string, string, error) {
	now := r.clock().UTC()
	nbf := now.Unix()
	exp := now.Add(30 * time.Minute).Unix()

	checkoutHash, err := ap2bridge.CheckoutDigest(chk.RawJSON)
	if err != nil {
		return nil, "", "", fmt.Errorf("agent: CheckoutDigest: %w", err)
	}

	openChkKB, err := vdc.AttachKeyBinding(cfg.OpenCheckoutVDC, r.ap2Key, vdc.KeyBindingOptions{
		Audience: cfg.MerchantID,
		Nonce:    chk.ID,
		IssuedAt: nbf,
		KeyID:    r.ap2KeyID,
	})
	if err != nil {
		return nil, "", "", fmt.Errorf("agent: attaching kb+jwt to OpenCheckoutMandate: %w", err)
	}

	openPayKB, err := vdc.AttachKeyBinding(cfg.OpenPaymentVDC, r.ap2Key, vdc.KeyBindingOptions{
		Audience: cfg.MerchantID,
		Nonce:    chk.ID,
		IssuedAt: nbf,
		KeyID:    r.ap2KeyID,
	})
	if err != nil {
		return nil, "", "", fmt.Errorf("agent: attaching kb+jwt to OpenPaymentMandate: %w", err)
	}

	totalMinor := findTotalAmount(chk.Totals, "total")
	totalMoney := mandate.Money{AmountMinor: totalMinor, Currency: chk.Currency}

	ccBuilder := mandate.NewClosedCheckoutMandateBuilder().
		MandateID("mnd_cc_" + chk.ID).
		CheckoutID(chk.ID).
		MerchantID(cfg.MerchantID).
		CheckoutHash(checkoutHash).
		OpenCheckoutMandateHash(vdc.DigestToken(openChkKB)).
		Total(totalMoney).
		IssuedAt(nbf).
		NotBefore(nbf).
		ExpiresAt(exp)
	for _, li := range chk.LineItems {
		sku := li.ItemID
		if item != nil && li.ItemID == item.ID && item.SKU != "" {
			sku = item.SKU
		}
		ccBuilder.AddLineItem(mandate.LineItem{
			SKU:       sku,
			Name:      li.Title,
			Quantity:  li.Quantity,
			UnitPrice: mandate.Money{AmountMinor: li.UnitPrice.Amount, Currency: li.UnitPrice.Currency},
		})
	}
	cc, err := ccBuilder.Build()
	if err != nil {
		return nil, "", "", fmt.Errorf("agent: building ClosedCheckoutMandate: %w", err)
	}
	ccClaims, err := vdc.ClaimsMap(cc)
	if err != nil {
		return nil, "", "", fmt.Errorf("agent: mapping ClosedCheckoutMandate claims: %w", err)
	}
	ccClaims["jti"] = "jti_cc_" + randomHex(8)
	ccClaims["iat"] = nbf
	ccClaims["nbf"] = nbf
	ccClaims["exp"] = exp
	closedChkVDC, err := vdc.IssueSDJWT(r.ap2Key, ccClaims, vdc.IssueOptions{
		KeyID:      r.ap2KeyID,
		IncludeJWK: true,
	})
	if err != nil {
		return nil, "", "", fmt.Errorf("agent: issuing ClosedCheckoutMandate SD-JWT: %w", err)
	}

	cp, err := mandate.NewClosedPaymentMandateBuilder().
		MandateID("mnd_cp_" + chk.ID).
		MerchantID(cfg.MerchantID).
		CheckoutMandateHash(vdc.DigestToken(closedChkVDC)).
		OpenPaymentMandateHash(vdc.DigestToken(openPayKB)).
		Amount(totalMoney).
		Instrument(cfg.Instrument).
		PayerID(cfg.PayerID).
		IssuedAt(nbf).
		NotBefore(nbf).
		ExpiresAt(exp).
		Build()
	if err != nil {
		return nil, "", "", fmt.Errorf("agent: building ClosedPaymentMandate: %w", err)
	}
	cpClaims, err := vdc.ClaimsMap(cp)
	if err != nil {
		return nil, "", "", fmt.Errorf("agent: mapping ClosedPaymentMandate claims: %w", err)
	}
	cpClaims["jti"] = "jti_cp_" + randomHex(8)
	cpClaims["iat"] = nbf
	cpClaims["nbf"] = nbf
	cpClaims["exp"] = exp
	closedPayVDC, err := vdc.IssueSDJWT(r.ap2Key, cpClaims, vdc.IssueOptions{
		KeyID:      r.ap2KeyID,
		IncludeJWK: true,
	})
	if err != nil {
		return nil, "", "", fmt.Errorf("agent: issuing ClosedPaymentMandate SD-JWT: %w", err)
	}

	req := &schema.CompleteCheckoutRequest{
		PaymentData: &schema.PaymentInstrument{
			ID:        cfg.Instrument.ID,
			HandlerID: "ap2_mandate",
			Type:      cfg.Instrument.Type,
		},
	}
	if err := schema.EncodeExtension(&req.Extensions, ap2bridge.AP2BlockKey, ap2bridge.AP2CheckoutBlock{
		OpenCheckoutMandate: openChkKB,
		OpenPaymentMandate:  openPayKB,
		CheckoutMandate:     closedChkVDC,
		PaymentMandate:      closedPayVDC,
	}); err != nil {
		return nil, "", "", fmt.Errorf("agent: encoding AP2 completion block: %w", err)
	}

	return req, vdc.DigestToken(closedChkVDC), vdc.DigestToken(closedPayVDC), nil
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
			ID:      "card_visa_4242",
			Type:    "tokenized_card",
			Network: "visa",
			Last4:   "4242",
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

func (r *Runner) handleProfile(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "max-age=60")
	_ = json.NewEncoder(w).Encode(r.profile)
}

func (r *Runner) registerMerchantSigningKeys(prof *discovery.Profile) {
	if prof == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, k := range prof.SigningKeys {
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
	r.mu.Unlock()
	return nil
}

func buildAgentProfile(jwk discovery.SigningKey, webhookURL string) *discovery.Profile {
	prof := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version: schema.SpecVersion,
			Capabilities: []discovery.Capability{
				{
					Name:    schema.CapabilityCheckoutID,
					Version: schema.SpecVersion,
					Spec:    "https://ucp.dev/2026-08-25/specification/checkout",
				},
				{
					Name:    schema.CapabilityCartID,
					Version: schema.SpecVersion,
					Spec:    "https://ucp.dev/2026-08-25/specification/cart",
				},
				{
					Name:    schema.CapabilityCatalogID,
					Version: schema.SpecVersion,
					Spec:    "https://ucp.dev/2026-08-25/specification/catalog",
				},
				{
					Name:    schema.CapabilityLocationID,
					Version: schema.SpecVersion,
					Spec:    "https://ucp.dev/2026-08-25/specification/location",
				},
				{
					Name:    schema.CapabilityOrderID,
					Version: schema.SpecVersion,
					Spec:    "https://ucp.dev/2026-08-25/specification/order",
				},
				{
					Name:    schema.DiscountExtensionID,
					Version: schema.SpecVersion,
					Spec:    "https://ucp.dev/2026-08-25/specification/discount",
					Extends: []string{schema.CapabilityCheckoutID},
				},
				{
					Name:    schema.LoyaltyExtensionID,
					Version: schema.SpecVersion,
					Spec:    "https://ucp.dev/2026-08-25/specification/loyalty",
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
