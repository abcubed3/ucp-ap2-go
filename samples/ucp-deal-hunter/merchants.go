package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"ap2.abcubed3.dev/mandate"
	"ap2.abcubed3.dev/processor"
	"ap2.abcubed3.dev/provider"
	"ap2.abcubed3.dev/receipt"
	"ap2.abcubed3.dev/vdc"
	"github.com/abcubed3/ucp-ap2-go/samples/internal/demo"
	"ucp.abcubed3.dev/discovery"
	"ucp.abcubed3.dev/negotiate"
	"ucp.abcubed3.dev/schema"
	"ucp.abcubed3.dev/signing"
	"ucp.abcubed3.dev/transport"
	"ucp.abcubed3.dev/transport/a2a"
	"ucp.abcubed3.dev/transport/mcp"
	"ucp.abcubed3.dev/transport/proxy"
	"ucp.abcubed3.dev/transport/rest"
	"ucp.abcubed3.dev/ucpcheck"
	"ucp.abcubed3.dev/webhooks"
)

const (
	dhPromoCode      = "BREW15"
	dhLoyaltyTier    = "GOLD"
	dhCPIssuer       = "https://cp.vaultpay.example"
	dhProcessorID    = "proc.clearsettle.example"
	dhWebhookExtKey  = "com.example.order_webhook_url"
	dhDefaultBudget  = int64(16000) // $160.00 shared cumulative autonomous cap
)

// MerchantInfo captures metadata, live endpoint, and discovered negotiation
// state for one of the three heterogeneous UCP 2026-08-25 merchants.
type MerchantInfo struct {
	ID                     string   `json:"id"`
	Name                   string   `json:"name"`
	Transport              string   `json:"transport"` // "mcp", "a2a", "proxy-rest"
	BaseURL                string   `json:"base_url"`
	Endpoint               string   `json:"endpoint"`
	Description            string   `json:"description"`
	SupportsDiscounts      bool     `json:"supports_discounts"`
	SupportsLoyalty        bool     `json:"supports_loyalty"`
	Discovered             bool     `json:"discovered"`
	UCPVersion             string   `json:"ucp_version,omitempty"`
	NegotiatedCapabilities []string `json:"negotiated_capabilities,omitempty"`
	AgentCardName          string   `json:"agent_card_name,omitempty"`
	ProxyUpstreamURL       string   `json:"proxy_upstream_url,omitempty"`
}

// OfferQuote represents one merchant's price quote for a SKU.
type OfferQuote struct {
	MerchantID    string `json:"merchant_id"`
	MerchantName  string `json:"merchant_name"`
	Transport     string `json:"transport"`
	SKU           string `json:"sku"`
	Title         string `json:"title"`
	ListCents     int64  `json:"list_cents"`
	DiscountCents int64  `json:"discount_cents"`
	LoyaltyCents  int64  `json:"loyalty_cents"`
	FinalCents    int64  `json:"final_cents"`
	FinalText     string `json:"final_text"`
	Notes         string `json:"notes,omitempty"`
	IsWinner      bool   `json:"is_winner"`
}

// SKUComparison compares all merchant quotes for one product.
type SKUComparison struct {
	SKU          string       `json:"sku"`
	Title        string       `json:"title"`
	WinnerID     string       `json:"winner_id"`
	WinnerName   string       `json:"winner_name"`
	WinnerTx     string       `json:"winner_transport"`
	BestCents    int64        `json:"best_cents"`
	BestText     string       `json:"best_text"`
	Offers       []OfferQuote `json:"offers"`
}

// ComparisonReport summarizes optimal split-cart vs. single-store pricing.
type ComparisonReport struct {
	Items            []SKUComparison `json:"items"`
	SplitTotalCents  int64           `json:"split_total_cents"`
	SplitTotalText   string          `json:"split_total_text"`
	SingleBestName   string          `json:"single_best_name"`
	SingleBestCents  int64           `json:"single_best_cents"`
	SingleBestText   string          `json:"single_best_text"`
	SavingsCents     int64           `json:"savings_cents"`
	SavingsText      string          `json:"savings_text"`
	PromoApplied     string          `json:"promo_applied,omitempty"`
	LoyaltyApplied   string          `json:"loyalty_applied,omitempty"`
	MerchantLegCount int             `json:"merchant_leg_count"`
}

// OrderRecord records one completed checkout leg inside a split purchase.
type OrderRecord struct {
	OrderID         string `json:"order_id"`
	CheckoutID      string `json:"checkout_id"`
	MerchantID      string `json:"merchant_id"`
	MerchantName    string `json:"merchant_name"`
	Transport       string `json:"transport"`
	ItemsSummary    string `json:"items_summary"`
	TotalCents      int64  `json:"total_cents"`
	TotalText       string `json:"total_text"`
	Status          string `json:"status"` // "settled" or "budget_blocked"
	TokenID         string `json:"token_id,omitempty"`
	CheckoutReceipt string `json:"checkout_receipt,omitempty"`
	PaymentReceipt  string `json:"payment_receipt,omitempty"`
	Reason          string `json:"reason,omitempty"`
}

// WebhookRecord stores a verified RFC 9421 inbound order lifecycle webhook.
type WebhookRecord struct {
	EventID    string `json:"event_id"`
	EventType  string `json:"event_type"`
	MerchantID string `json:"merchant_id"`
	OrderID    string `json:"order_id"`
	CheckoutID string `json:"checkout_id"`
	Verified   bool   `json:"verified"`
	ReceivedAt string `json:"received_at"`
}

// BudgetState captures the shared Credential Provider cumulative budget ledger.
type BudgetState struct {
	LimitCents     int64  `json:"limit_cents"`
	LimitText      string `json:"limit_text"`
	SpentCents     int64  `json:"spent_cents"`
	SpentText      string `json:"spent_text"`
	RemainingCents int64  `json:"remaining_cents"`
	RemainingText  string `json:"remaining_text"`
	ApplyPromo     bool   `json:"apply_promo"`
	ApplyLoyalty   bool   `json:"apply_loyalty"`
	Delegated      bool   `json:"delegated"`
}

// HunterState is the complete JSON snapshot returned by GET /api/state.
type HunterState struct {
	LLMMode       string               `json:"llm_mode"`
	AgentBaseURL  string               `json:"agent_base_url"`
	Merchants     []MerchantInfo       `json:"merchants"`
	Budget        BudgetState          `json:"budget"`
	Comparison    *ComparisonReport    `json:"comparison,omitempty"`
	Orders        []OrderRecord        `json:"orders"`
	Webhooks      []WebhookRecord      `json:"webhooks"`
	Events        []demo.ProtocolEvent `json:"events"`
}

// SplitCheckoutResult summarizes a multi-merchant split checkout run.
type SplitCheckoutResult struct {
	Status       string        `json:"status"` // "completed", "partial_budget_stop", "budget_blocked"
	Message      string        `json:"message"`
	SettledCount int           `json:"settled_count"`
	BlockedCount int           `json:"blocked_count"`
	SpentText    string        `json:"spent_text"`
	RemainText   string        `json:"remaining_text"`
	Orders       []OrderRecord `json:"orders"`
}

type merchantCatalogItem struct {
	SKU   string
	Title string
	Price int64
}

// coffeeMerchant wraps ucpcheck.Merchant to serve a store-specific coffee
// catalog with optional discount/loyalty logic and async RFC 9421 webhooks.
type coffeeMerchant struct {
	*ucpcheck.Merchant
	id                string
	name              string
	transportName     string
	baseURL           string
	catalog           []merchantCatalogItem
	supportsDiscounts bool
	supportsLoyalty   bool
	webhookSender     *webhooks.Sender
	webhookTargetURL  string
	bus               *demo.EventBus

	mu        sync.Mutex
	seq       int64
	checkouts map[string]*schema.Checkout
}

func newCoffeeMerchant(
	id, name, txName, baseURL string,
	catalog []merchantCatalogItem,
	supportsDiscounts, supportsLoyalty bool,
	sender *webhooks.Sender,
	webhookURL string,
	bus *demo.EventBus,
) *coffeeMerchant {
	return &coffeeMerchant{
		Merchant:          ucpcheck.NewMerchant(baseURL, func() time.Time { return time.Now().UTC() }),
		id:                id,
		name:              name,
		transportName:     txName,
		baseURL:           baseURL,
		catalog:           catalog,
		supportsDiscounts: supportsDiscounts,
		supportsLoyalty:   supportsLoyalty,
		webhookSender:     sender,
		webhookTargetURL:  webhookURL,
		bus:               bus,
		checkouts:         make(map[string]*schema.Checkout),
	}
}

func (m *coffeeMerchant) SearchCatalog(_ context.Context, req *schema.CatalogSearchRequest) (*schema.CatalogSearchResponse, error) {
	q := ""
	if req != nil {
		q = strings.ToLower(strings.TrimSpace(req.Query))
	}
	items := make([]schema.CatalogItem, 0, len(m.catalog))
	for _, c := range m.catalog {
		if q != "" && !strings.Contains(strings.ToLower(c.Title), q) && !strings.Contains(strings.ToLower(c.SKU), q) {
			continue
		}
		items = append(items, schema.CatalogItem{
			ID:      c.SKU,
			SKU:     c.SKU,
			Title:   c.Title,
			Price:   schema.Money{Amount: c.Price, Currency: "USD"},
			InStock: true,
		})
	}
	m.bus.Publish(demo.ProtocolEvent{
		From:     "agent",
		To:       m.id,
		Protocol: strings.ToUpper(m.transportName),
		Kind:     "catalog.search",
		Summary:  fmt.Sprintf("%s returned %d items via %s (RFC 9421 verified)", m.name, len(items), strings.ToUpper(m.transportName)),
		Status:   "ok",
	})
	return &schema.CatalogSearchResponse{Items: items, Total: int64(len(items))}, nil
}

func (m *coffeeMerchant) CreateCheckout(_ context.Context, req *schema.CreateCheckoutRequest) (*schema.Checkout, error) {
	if req == nil || len(req.LineItems) == 0 {
		return nil, errors.New("at least one line item is required")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.seq++
	chkID := fmt.Sprintf("chk_%s_%03d", m.id, m.seq)

	var (
		lineItems []schema.LineItem
		subtotal  int64
	)
	for i, li := range req.LineItems {
		item, ok := m.find(li.Item.ID)
		if !ok {
			return nil, fmt.Errorf("%s: unknown item %q", m.name, li.Item.ID)
		}
		qty := li.Quantity
		if qty <= 0 {
			qty = 1
		}
		lineTotal := item.Price * qty
		subtotal += lineTotal
		lineItems = append(lineItems, schema.LineItem{
			ID:       fmt.Sprintf("li_%d", i+1),
			Item:     schema.ItemRef{ID: item.SKU, Title: item.Title, Price: item.Price},
			Quantity: qty,
			Totals:   []schema.Total{{Type: "total", Amount: lineTotal}},
		})
	}

	var discount int64
	if m.supportsDiscounts && req.Discounts != nil && slices.Contains(req.Discounts.Codes, dhPromoCode) {
		discount += (subtotal * 15) / 100
	}
	if m.supportsLoyalty && req.Loyalty != nil && req.Loyalty.Account != nil && strings.EqualFold(req.Loyalty.Account.Tier, dhLoyaltyTier) {
		discount += (subtotal * 5) / 100
	}
	total := max(subtotal-discount, 0)

	chk := &schema.Checkout{
		ID:        chkID,
		Status:    "ready_for_complete",
		Currency:  "USD",
		LineItems: lineItems,
		Totals: []schema.Total{
			{Type: "subtotal", Amount: subtotal},
			{Type: "discount", Amount: discount},
			{Type: "total", Amount: total},
		},
	}
	m.checkouts[chkID] = chk
	m.bus.Publish(demo.ProtocolEvent{
		From:     "agent",
		To:       m.id,
		Protocol: strings.ToUpper(m.transportName),
		Kind:     "checkout.create",
		Summary:  fmt.Sprintf("%s created %s (%s, saved %s)", m.name, chkID, demo.FormatUSD(total), demo.FormatUSD(discount)),
		Status:   "ok",
	})
	return chk, nil
}

func (m *coffeeMerchant) GetCheckout(_ context.Context, id string) (*schema.Checkout, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	chk, ok := m.checkouts[id]
	if !ok {
		return nil, transport.ErrNotFound
	}
	return chk, nil
}

func (m *coffeeMerchant) CompleteCheckout(ctx context.Context, id string, _ *schema.CompleteCheckoutRequest) (*schema.Checkout, error) {
	m.mu.Lock()
	chk, ok := m.checkouts[id]
	if !ok {
		m.mu.Unlock()
		return nil, transport.ErrNotFound
	}
	m.seq++
	orderID := fmt.Sprintf("ord_%s_%03d", m.id, m.seq)
	updated := *chk
	updated.Status = "completed"
	updated.OrderID = orderID
	updated.Order = &schema.Order{
		ID:           orderID,
		CheckoutID:   chk.ID,
		Status:       "confirmed",
		PermalinkURL: m.baseURL + "/orders/" + orderID,
		Currency:     "USD",
		LineItems:    schema.OrderLineItemsFromCheckout(chk.LineItems),
		Totals:       chk.Totals,
	}
	m.checkouts[id] = &updated
	m.mu.Unlock()

	if m.webhookSender != nil && m.webhookTargetURL != "" {
		_, err := m.webhookSender.Deliver(ctx, m.webhookTargetURL, webhooks.Event{
			EventID:    fmt.Sprintf("evt_%s_%d", m.id, time.Now().UTC().UnixNano()),
			EventType:  "order.created",
			OccurredAt: time.Now().UTC(),
			MerchantID: m.id,
			OrderID:    orderID,
			CheckoutID: chk.ID,
			Order:      updated.Order,
		})
		status := "ok"
		summary := fmt.Sprintf("%s delivered RFC 9421 signed webhook for %s", m.name, orderID)
		if err != nil {
			status = "warn"
			summary = fmt.Sprintf("%s webhook error: %v", m.name, err)
		}
		m.bus.Publish(demo.ProtocolEvent{
			From:     m.id,
			To:       "agent",
			Protocol: "WEBHOOK",
			Kind:     "order.created",
			Summary:  summary,
			Status:   status,
		})
	}
	return &updated, nil
}

func (m *coffeeMerchant) find(sku string) (merchantCatalogItem, bool) {
	for _, c := range m.catalog {
		if strings.EqualFold(c.SKU, sku) {
			return c, true
		}
	}
	return merchantCatalogItem{}, false
}

type managedMerchant struct {
	info     MerchantInfo
	svc      *coffeeMerchant
	server   io.Closer
	upstream io.Closer
	priv     *ecdsa.PrivateKey
	profile  *discovery.Profile
	client   transport.CommerceClient
}

// DealHunter orchestrates the 3 heterogeneous UCP 2026-08-25 merchants (MCP,
// A2A v1.0, and Reverse-Proxy REST), the Agent profile & RFC 9421 webhook
// receiver, and the shared AP2 Credential Provider + Payment Processor.
type DealHunter struct {
	mu      sync.Mutex
	bus     *demo.EventBus
	clock   func() time.Time
	llmMode string

	inMemRouter *demo.InMemRouter
	httpClient  *http.Client

	agentUCPPriv   *ecdsa.PrivateKey
	agentAP2Priv   ed25519.PrivateKey
	agentAP2JWK    *vdc.JWK
	userPriv       *ecdsa.PrivateKey
	cpPriv         *ecdsa.PrivateKey
	processorPub   ed25519.PublicKey
	processorPriv  ed25519.PrivateKey

	agentServer  io.Closer
	agentBaseURL string
	agentProfile *discovery.Profile
	webhookURL   string
	fetcher      *discovery.Fetcher

	merchants  []*managedMerchant
	budget     BudgetState
	comparison *ComparisonReport
	orders     []OrderRecord
	webhooks   []WebhookRecord

	cp  *provider.CredentialProvider
	mpp *processor.Processor
}

func newDealHunterWithMode(bus *demo.EventBus, inMemRouter *demo.InMemRouter) (*DealHunter, error) {
	agentUCPPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	_, agentAP2Priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	agentAP2JWK, err := vdc.JWKFromPublicKey(agentAP2Priv.Public())
	if err != nil {
		return nil, err
	}
	userPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	cpPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	processorPub, processorPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}

	var (
		httpClient  *http.Client
		fetcherOpts = []discovery.Option{discovery.WithAllowInsecureLoopback(true)}
	)
	if inMemRouter != nil {
		httpClient = &http.Client{Transport: inMemRouter}
		fetcherOpts = append(fetcherOpts,
			discovery.WithHTTPClient(httpClient),
			discovery.WithAllowPrivateNetworks(true),
		)
	}

	h := &DealHunter{
		bus:           bus,
		clock:         func() time.Time { return time.Now().UTC() },
		inMemRouter:   inMemRouter,
		httpClient:    httpClient,
		agentUCPPriv:  agentUCPPriv,
		agentAP2Priv:  agentAP2Priv,
		agentAP2JWK:   agentAP2JWK,
		userPriv:      userPriv,
		cpPriv:        cpPriv,
		processorPub:  processorPub,
		processorPriv: processorPriv,
		fetcher:       discovery.NewFetcher(fetcherOpts...),
		budget: BudgetState{
			LimitCents:     dhDefaultBudget,
			LimitText:      demo.FormatUSD(dhDefaultBudget),
			RemainingCents: dhDefaultBudget,
			RemainingText:  demo.FormatUSD(dhDefaultBudget),
			ApplyPromo:     true,
			ApplyLoyalty:   true,
		},
	}

	if err := h.startAgentHost(); err != nil {
		return nil, err
	}
	if err := h.initAP2Engines(); err != nil {
		_ = h.Close()
		return nil, err
	}
	if err := h.startMerchants(); err != nil {
		_ = h.Close()
		return nil, err
	}

	mode := "live TCP loopback"
	if inMemRouter != nil {
		mode = "in-memory http.RoundTripper"
	}
	bus.Publish(demo.ProtocolEvent{
		From:     "system",
		To:       "agent",
		Protocol: "UCP",
		Kind:     "boot",
		Summary:  fmt.Sprintf("Started 3 UCP 2026-08-25 merchants (MCP, A2A v1.0, Reverse-Proxy REST) + RFC 9421 Webhooks (%s)", mode),
		Status:   "ok",
	})
	return h, nil
}

func (h *DealHunter) initAP2Engines() error {
	cp, err := provider.NewCredentialProvider(provider.CredentialProviderConfig{
		Issuer: dhCPIssuer,
		Signer: h.cpPriv,
		KeyID:  "dh-cp-p256-k1",
		Store:  provider.NewMemoryPaymentTokenStoreWithOptions(),
		Clock:  h.clock,
	})
	if err != nil {
		return err
	}
	h.cp = cp

	mpp, err := processor.New(processor.Config{
		Issuer:          dhProcessorID,
		Signer:          h.processorPriv,
		KeyID:           "dh-proc-ed-k1",
		CPPublicKey:     &h.cpPriv.PublicKey,
		SettlementStore: processor.NewMemorySettlementStoreWithOptions(),
		Clock:           h.clock,
	})
	if err != nil {
		return err
	}
	h.mpp = mpp
	return nil
}

func (h *DealHunter) startAgentHost() error {
	mux := http.NewServeMux()
	baseURL, closer, err := h.bindService(mux, 18090)
	if err != nil {
		return err
	}
	h.agentServer = closer
	h.agentBaseURL = baseURL
	h.webhookURL = h.agentBaseURL + "/webhooks/orders"

	agentSigJWK, err := signing.ECDSAPublicKeyToJWK("agent-ucp-p256-k1", &h.agentUCPPriv.PublicKey)
	if err != nil {
		_ = closer.Close()
		return err
	}
	extRaw, _ := json.Marshal(h.webhookURL)
	h.agentProfile = &discovery.Profile{
		UCP: schema.ProfileUCPMeta{
			Version:         schema.SpecVersion,
			Services:        map[string][]schema.ServiceBinding{},
			PaymentHandlers: map[string][]schema.PaymentHandlerEntry{},
			Capabilities: map[string][]schema.CapabilityEntry{
				"dev.ucp.shopping.checkout": {{
					Version: schema.SpecVersion,
					Spec:    "https://ucp.dev/specification/checkout",
					Schema:  "https://ucp.dev/schemas/shopping/checkout.json",
				}},
				"dev.ucp.shopping.catalog.search": {{
					Version: schema.SpecVersion,
					Spec:    "https://ucp.dev/specification/catalog",
					Schema:  "https://ucp.dev/schemas/shopping/catalog_search.json",
				}},
				"dev.ucp.shopping.discount": {{
					Version: schema.SpecVersion,
					Spec:    "https://ucp.dev/specification/discount",
					Schema:  "https://ucp.dev/schemas/shopping/discount.json",
					Extends: []string{"dev.ucp.shopping.checkout"},
				}},
				"dev.ucp.shopping.loyalty": {{
					Version: schema.SpecVersion,
					Spec:    "https://ucp.dev/specification/loyalty",
					Schema:  "https://ucp.dev/schemas/shopping/loyalty.json",
					Extends: []string{"dev.ucp.shopping.checkout"},
				}},
				"dev.ucp.shopping.ap2_mandate": {{
					Version: schema.SpecVersion,
					Spec:    "https://ucp.dev/specification/ap2-mandates",
					Schema:  "https://ucp.dev/schemas/shopping/ap2_mandate.json",
					Extends: []string{"dev.ucp.shopping.checkout"},
				}},
			},
		},
		Keys: []schema.SigningKey{agentSigJWK},
		Extensions: map[string]json.RawMessage{
			dhWebhookExtKey: extRaw,
		},
	}

	discHandler, err := discovery.NewHandler(discovery.HandlerConfig{
		Profile:               h.agentProfile,
		AllowInsecureLoopback: true,
	})
	if err != nil {
		_ = closer.Close()
		return err
	}

	whHandler := webhooks.NewReceiverHandler(func(_ context.Context, ev webhooks.Event) error {
		h.mu.Lock()
		h.webhooks = append([]WebhookRecord{{
			EventID:    ev.EventID,
			EventType:  ev.EventType,
			MerchantID: ev.MerchantID,
			OrderID:    ev.OrderID,
			CheckoutID: ev.CheckoutID,
			Verified:   true,
			ReceivedAt: time.Now().UTC().Format(time.RFC3339),
		}}, h.webhooks...)
		h.mu.Unlock()
		return nil
	},
		webhooks.WithProfileFetcher(h.fetcher),
		webhooks.WithAllowReceiverInsecureLoopback(true),
		webhooks.WithRequireUCPAgent(true),
		webhooks.WithSenderAuthorizer(func(_ context.Context, profileURL string) error {
			h.mu.Lock()
			defer h.mu.Unlock()
			for _, m := range h.merchants {
				if profileURL == m.info.BaseURL+"/.well-known/ucp" {
					return nil
				}
			}
			return fmt.Errorf("unauthorized webhook sender profile %q", profileURL)
		}),
	)

	mux.Handle("/.well-known/ucp", discHandler)
	mux.Handle("/webhooks/orders", whHandler)
	return nil
}

func (h *DealHunter) startMerchants() error {
	// Merchant 1: Roast & Ritual (MCP Streamable HTTP + Discounts + Loyalty)
	m1, err := h.startMCPMerchant()
	if err != nil {
		return err
	}
	h.merchants = append(h.merchants, m1)

	// Merchant 2: Apex Coffee Gear (A2A v1.0 JSON-RPC 2.0 + Agent Card)
	m2, err := h.startA2AMerchant()
	if err != nil {
		return err
	}
	h.merchants = append(h.merchants, m2)

	// Merchant 3: Heritage Roasters (Legacy REST behind ucp/transport/proxy)
	m3, err := h.startProxyRESTMerchant()
	if err != nil {
		return err
	}
	h.merchants = append(h.merchants, m3)

	return nil
}

func makeMerchantProfile(baseURL, tx, endpoint string, sigKey schema.SigningKey, withDiscounts, withLoyalty bool) *discovery.Profile {
	caps := map[string][]schema.CapabilityEntry{
		"dev.ucp.shopping.checkout": {{
			Version: schema.SpecVersion,
			Spec:    "https://ucp.dev/specification/checkout",
			Schema:  "https://ucp.dev/schemas/shopping/checkout.json",
		}},
		"dev.ucp.shopping.catalog.search": {{
			Version: schema.SpecVersion,
			Spec:    "https://ucp.dev/specification/catalog",
			Schema:  "https://ucp.dev/schemas/shopping/catalog_search.json",
		}},
		"dev.ucp.shopping.ap2_mandate": {{
			Version: schema.SpecVersion,
			Spec:    "https://ucp.dev/specification/ap2-mandates",
			Schema:  "https://ucp.dev/schemas/shopping/ap2_mandate.json",
			Extends: []string{"dev.ucp.shopping.checkout"},
		}},
	}
	if withDiscounts {
		caps["dev.ucp.shopping.discount"] = []schema.CapabilityEntry{{
			Version: schema.SpecVersion,
			Spec:    "https://ucp.dev/specification/discount",
			Schema:  "https://ucp.dev/schemas/shopping/discount.json",
			Extends: []string{"dev.ucp.shopping.checkout"},
		}}
	}
	if withLoyalty {
		caps["dev.ucp.shopping.loyalty"] = []schema.CapabilityEntry{{
			Version: schema.SpecVersion,
			Spec:    "https://ucp.dev/specification/loyalty",
			Schema:  "https://ucp.dev/schemas/shopping/loyalty.json",
			Extends: []string{"dev.ucp.shopping.checkout"},
		}}
	}
	schemaURL := "https://ucp.dev/services/shopping/rest.openapi.json"
	switch tx {
	case "mcp":
		schemaURL = "https://ucp.dev/services/shopping/mcp.openrpc.json"
	case "a2a":
		schemaURL = "https://ucp.dev/services/shopping/a2a.json"
	}
	_ = baseURL
	return &discovery.Profile{
		UCP: schema.ProfileUCPMeta{
			Version: schema.SpecVersion,
			Services: map[string][]schema.ServiceBinding{
				"dev.ucp.shopping": {{
					Version:   schema.SpecVersion,
					Transport: tx,
					Spec:      "https://ucp.dev/specification/overview",
					Schema:    schemaURL,
					Endpoint:  endpoint,
				}},
			},
			Capabilities: caps,
			PaymentHandlers: map[string][]schema.PaymentHandlerEntry{
				"com.vaultpay.ap2": {{
					ID:      "vaultpay_ap2",
					Version: schema.SpecVersion,
					Spec:    "https://vaultpay.com/specs/ap2",
					Schema:  "https://vaultpay.com/schemas/ap2.json",
				}},
			},
		},
		Keys: []schema.SigningKey{sigKey},
	}
}

func (h *DealHunter) webhookSenderOpts(keyID string, priv *ecdsa.PrivateKey, baseURL string) []webhooks.SenderOption {
	opts := []webhooks.SenderOption{
		webhooks.WithSigningKey(keyID, priv),
		webhooks.WithMerchantProfileURL(baseURL + "/.well-known/ucp"),
		webhooks.WithAllowInsecureLoopback(true),
	}
	if h.httpClient != nil {
		opts = append(opts, webhooks.WithHTTPClient(h.httpClient), webhooks.WithAllowPrivateNetworks(true))
	}
	return opts
}

func (h *DealHunter) startMCPMerchant() (*managedMerchant, error) {
	mux := http.NewServeMux()
	baseURL, srv, err := h.bindService(mux, 18091)
	if err != nil {
		return nil, err
	}
	endpoint := baseURL + "/mcp"
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	sigKey, _ := signing.ECDSAPublicKeyToJWK("roast-p256-k1", &priv.PublicKey)

	sender, err := webhooks.NewSender(h.webhookSenderOpts("roast-p256-k1", priv, baseURL)...)
	if err != nil {
		_ = srv.Close()
		return nil, err
	}
	svc := newCoffeeMerchant(
		"roast_ritual", "Roast & Ritual", "mcp", baseURL,
		[]merchantCatalogItem{
			{SKU: "SKU-BEANS-ETH", Title: "Ethiopian Yirgacheffe Beans 1lb", Price: 2800},
			{SKU: "SKU-GRINDER-BURR", Title: "Precision Flat-Burr Grinder", Price: 9200},
			{SKU: "SKU-KETTLE-GOOSE", Title: "Variable-Temp Gooseneck Kettle", Price: 6400},
			{SKU: "SKU-SCALE-PRO", Title: "0.1g Espresso Scale", Price: 3800},
		},
		true, true, sender, h.webhookURL, h.bus,
	)

	profile := makeMerchantProfile(baseURL, "mcp", endpoint, sigKey, true, true)
	discHandler, err := discovery.NewHandler(discovery.HandlerConfig{
		Profile:               profile,
		AllowInsecureLoopback: true,
	})
	if err != nil {
		_ = srv.Close()
		return nil, err
	}

	wrapper := transport.NewServiceWrapper(svc,
		transport.WithProfileFetcher(h.fetcher),
		transport.WithAllowInsecureLoopback(true),
		transport.WithMerchantProfile(profile),
	)
	mcpHandler := mcp.NewHandlerFromWrapper(wrapper,
		mcp.WithRequireSignatures(true),
		mcp.WithSessionStore(mcp.NewMemorySessionStore(64, h.clock)),
		mcp.WithVerifySignatures(signing.VerifyOptions{
			Clock: h.clock,
		}),
	)

	mux.Handle("/.well-known/ucp", discHandler)
	mux.Handle("/mcp", mcpHandler)

	clientOpts := []mcp.ClientOption{
		mcp.WithAllowInsecureLoopback(true),
		mcp.WithAgentProfileURL(h.agentBaseURL + "/.well-known/ucp"),
		mcp.WithSigningKey("agent-ucp-p256-k1", h.agentUCPPriv),
	}
	if h.httpClient != nil {
		clientOpts = append(clientOpts, mcp.WithHTTPClient(h.httpClient), mcp.WithAllowPrivateNetworks(true))
	}
	client, err := mcp.NewClient(endpoint, clientOpts...)
	if err != nil {
		_ = srv.Close()
		return nil, err
	}

	return &managedMerchant{
		info: MerchantInfo{
			ID:                "roast_ritual",
			Name:              "Roast & Ritual",
			Transport:         "mcp",
			BaseURL:           baseURL,
			Endpoint:          endpoint,
			Description:       "Specialty roaster over MCP Streamable HTTP with BREW15 (15% off) & GOLD Loyalty (5% off).",
			SupportsDiscounts: true,
			SupportsLoyalty:   true,
		},
		svc:     svc,
		server:  srv,
		priv:    priv,
		profile: profile,
		client:  client,
	}, nil
}

func (h *DealHunter) startA2AMerchant() (*managedMerchant, error) {
	mux := http.NewServeMux()
	baseURL, srv, err := h.bindService(mux, 18092)
	if err != nil {
		return nil, err
	}
	endpoint := baseURL + "/a2a"
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	sigKey, _ := signing.ECDSAPublicKeyToJWK("apex-p256-k1", &priv.PublicKey)

	sender, err := webhooks.NewSender(h.webhookSenderOpts("apex-p256-k1", priv, baseURL)...)
	if err != nil {
		_ = srv.Close()
		return nil, err
	}
	svc := newCoffeeMerchant(
		"apex_gear", "Apex Coffee Gear", "a2a", baseURL,
		[]merchantCatalogItem{
			{SKU: "SKU-BEANS-ETH", Title: "Ethiopian Yirgacheffe Beans 1lb", Price: 3100},
			{SKU: "SKU-GRINDER-BURR", Title: "Precision Flat-Burr Grinder", Price: 6900},
			{SKU: "SKU-KETTLE-GOOSE", Title: "Variable-Temp Gooseneck Kettle", Price: 6900},
			{SKU: "SKU-DRIPPER-V60", Title: "Ceramic Pour-Over Dripper", Price: 3200},
		},
		false, false, sender, h.webhookURL, h.bus,
	)

	profile := makeMerchantProfile(baseURL, "a2a", endpoint, sigKey, false, false)
	discHandler, err := discovery.NewHandler(discovery.HandlerConfig{
		Profile:               profile,
		AllowInsecureLoopback: true,
	})
	if err != nil {
		_ = srv.Close()
		return nil, err
	}

	wrapper := transport.NewServiceWrapper(svc,
		transport.WithProfileFetcher(h.fetcher),
		transport.WithAllowInsecureLoopback(true),
		transport.WithMerchantProfile(profile),
	)
	a2aHandler := a2a.NewHandlerFromWrapper(wrapper,
		a2a.WithBasePath("/a2a"),
		a2a.WithAgentCardProfile(profile, a2a.AgentCardOptions{
			Name:                  "Apex Coffee Gear",
			Description:           "Hardware merchant speaking A2A v1.0 JSON-RPC 2.0",
			Endpoint:              endpoint,
			Version:               "1.0.0",
			UCPVersion:            schema.SpecVersion,
			IncludeAP2Extension:   true,
			AllowInsecureLoopback: true,
		}),
		a2a.WithRequireSignatures(true),
		a2a.WithVerifySignatures(signing.VerifyOptions{
			Clock: h.clock,
		}),
	)

	mux.Handle("/.well-known/ucp", discHandler)
	mux.Handle("/.well-known/", a2aHandler)
	mux.Handle("/a2a", a2aHandler)

	clientOpts := []a2a.ClientOption{
		a2a.WithAllowInsecureLoopback(true),
		a2a.WithAgentProfileURL(h.agentBaseURL + "/.well-known/ucp"),
		a2a.WithSigningKey("agent-ucp-p256-k1", h.agentUCPPriv),
	}
	if h.httpClient != nil {
		clientOpts = append(clientOpts, a2a.WithHTTPClient(h.httpClient), a2a.WithAllowPrivateNetworks(true))
	}
	client, err := a2a.NewClient(endpoint, clientOpts...)
	if err != nil {
		_ = srv.Close()
		return nil, err
	}

	return &managedMerchant{
		info: MerchantInfo{
			ID:          "apex_gear",
			Name:        "Apex Coffee Gear",
			Transport:   "a2a",
			BaseURL:     baseURL,
			Endpoint:    endpoint,
			Description: "Precision brewing hardware over A2A v1.0 JSON-RPC 2.0 with Agent Card discovery.",
		},
		svc:     svc,
		server:  srv,
		priv:    priv,
		profile: profile,
		client:  client,
	}, nil
}

func (h *DealHunter) startProxyRESTMerchant() (*managedMerchant, error) {
	// 1. Start legacy unsigned REST upstream merchant.
	upMux := http.NewServeMux()
	upBaseURL, upSrv, err := h.bindService(upMux, 18093)
	if err != nil {
		return nil, err
	}

	// 2. Bind proxy listener/route so webhook metadata references the public proxy URL.
	pxMux := http.NewServeMux()
	baseURL, pxSrv, err := h.bindService(pxMux, 18094)
	if err != nil {
		_ = upSrv.Close()
		return nil, err
	}
	endpoint := baseURL + "/ucp"

	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	sigKey, _ := signing.ECDSAPublicKeyToJWK("heritage-p256-k1", &priv.PublicKey)

	sender, err := webhooks.NewSender(h.webhookSenderOpts("heritage-p256-k1", priv, baseURL)...)
	if err != nil {
		_ = upSrv.Close()
		_ = pxSrv.Close()
		return nil, err
	}

	svc := newCoffeeMerchant(
		"heritage_roasters", "Heritage Roasters", "proxy-rest", baseURL,
		[]merchantCatalogItem{
			{SKU: "SKU-BEANS-ETH", Title: "Ethiopian Yirgacheffe Beans 1lb", Price: 2050},
			{SKU: "SKU-DRIPPER-V60", Title: "Ceramic Pour-Over Dripper", Price: 3600},
			{SKU: "SKU-FILTERS-100", Title: "Unbleached Paper Filters 100pk", Price: 1100},
		},
		false, false, sender, h.webhookURL, h.bus,
	)

	upWrapper := transport.NewServiceWrapper(svc,
		transport.WithAllowInsecureLoopback(true),
		transport.WithProfileFetcher(h.fetcher),
	)
	upREST := rest.NewHandlerFromWrapper(upWrapper, rest.WithRequireSignatures(false))
	upMux.Handle("/ucp/", http.StripPrefix("/ucp", upREST))

	// 3. Front legacy upstream with ucp/transport/proxy.NewRESTProxyHandler using
	// WithBasePath("/ucp") — NEVER http.StripPrefix — so RFC 9421 @path verifies cleanly.
	profile := makeMerchantProfile(baseURL, "rest", endpoint, sigKey, false, false)
	discHandler, err := discovery.NewHandler(discovery.HandlerConfig{
		Profile:               profile,
		AllowInsecureLoopback: true,
	})
	if err != nil {
		_ = upSrv.Close()
		_ = pxSrv.Close()
		return nil, err
	}

	proxyOpts := []proxy.Option{
		proxy.WithBasePath("/ucp"),
		proxy.WithAllowInsecureLoopback(true),
		proxy.WithRequireSignatures(true),
		proxy.WithVerifySignatures(signing.VerifyOptions{
			Clock: h.clock,
		}),
		proxy.WithWrapperOptions(
			transport.WithProfileFetcher(h.fetcher),
			transport.WithAllowInsecureLoopback(true),
			transport.WithMerchantProfile(profile),
		),
	}
	if h.inMemRouter != nil {
		proxyOpts = append(proxyOpts,
			proxy.WithRoundTripper(h.inMemRouter),
			proxy.WithAllowPrivateNetworks(true),
		)
	}
	proxyHandler, err := proxy.NewRESTProxyHandler(upBaseURL+"/ucp", proxyOpts...)
	if err != nil {
		_ = upSrv.Close()
		_ = pxSrv.Close()
		return nil, err
	}

	pxMux.Handle("/.well-known/ucp", discHandler)
	pxMux.Handle("/ucp/", proxyHandler)

	clientOpts := []rest.ClientOption{
		rest.WithAllowInsecureLoopback(true),
		rest.WithAgentProfileURL(h.agentBaseURL + "/.well-known/ucp"),
		rest.WithSigningKey("agent-ucp-p256-k1", h.agentUCPPriv),
	}
	if h.httpClient != nil {
		clientOpts = append(clientOpts, rest.WithHTTPClient(h.httpClient), rest.WithAllowPrivateNetworks(true))
	}
	client, err := rest.NewClient(endpoint, clientOpts...)
	if err != nil {
		_ = pxSrv.Close()
		_ = upSrv.Close()
		return nil, err
	}

	return &managedMerchant{
		info: MerchantInfo{
			ID:               "heritage_roasters",
			Name:             "Heritage Roasters",
			Transport:        "proxy-rest",
			BaseURL:          baseURL,
			Endpoint:         endpoint,
			ProxyUpstreamURL: upBaseURL + "/ucp",
			Description:      "Legacy REST store upgraded to UCP 2026-08-25 + RFC 9421 via ucp/transport/proxy.",
		},
		svc:      svc,
		server:   pxSrv,
		upstream: upSrv,
		priv:     priv,
		profile:  profile,
		client:   client,
	}, nil
}

// Close shuts down all live merchant, proxy, upstream, and agent servers.
func (h *DealHunter) Close() error {
	for _, m := range h.merchants {
		if m.server != nil {
			_ = m.server.Close()
		}
		if m.upstream != nil {
			_ = m.upstream.Close()
		}
	}
	if h.agentServer != nil {
		_ = h.agentServer.Close()
	}
	return nil
}

// SetLLMMode records whether Gemini or mock mode is active.
func (h *DealHunter) SetLLMMode(mode string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.llmMode = mode
}

// Snapshot returns the current UI state snapshot.
func (h *DealHunter) Snapshot() HunterState {
	h.mu.Lock()
	defer h.mu.Unlock()
	infos := make([]MerchantInfo, 0, len(h.merchants))
	for _, m := range h.merchants {
		infos = append(infos, m.info)
	}
	return HunterState{
		LLMMode:      h.llmMode,
		AgentBaseURL: h.agentBaseURL,
		Merchants:    infos,
		Budget:       h.budget,
		Comparison:   h.comparison,
		Orders:       slices.Clone(h.orders),
		Webhooks:     slices.Clone(h.webhooks),
		Events:       h.bus.History(),
	}
}

// UpdateBudget updates the shared cumulative budget and promo/loyalty flags.
func (h *DealHunter) UpdateBudget(limitCents int64, applyPromo, applyLoyalty *bool) BudgetState {
	h.mu.Lock()
	defer h.mu.Unlock()
	if limitCents >= 1000 && limitCents <= 500000 {
		h.budget.LimitCents = limitCents
		h.budget.LimitText = demo.FormatUSD(limitCents)
	}
	if applyPromo != nil {
		h.budget.ApplyPromo = *applyPromo
	}
	if applyLoyalty != nil {
		h.budget.ApplyLoyalty = *applyLoyalty
	}
	rem := max(h.budget.LimitCents-h.budget.SpentCents, 0)
	h.budget.RemainingCents = rem
	h.budget.RemainingText = demo.FormatUSD(rem)
	h.bus.Publish(demo.ProtocolEvent{
		From:     "wallet",
		To:       "cp",
		Protocol: "AP2-BUDGET",
		Kind:     "budget.updated",
		Summary:  fmt.Sprintf("Shared budget updated: %s cap (promo=%v, loyalty=%v)", h.budget.LimitText, h.budget.ApplyPromo, h.budget.ApplyLoyalty),
		Status:   "info",
	})
	return h.budget
}

// DiscoverAll fetches /.well-known/ucp from all 3 merchants (plus Agent Card
// for Apex Coffee Gear) and runs negotiate.IntersectMultiContext.
func (h *DealHunter) DiscoverAll(ctx context.Context) ([]MerchantInfo, error) {
	h.mu.Lock()
	merchants := slices.Clone(h.merchants)
	h.mu.Unlock()

	results := make([]MerchantInfo, 0, len(merchants))
	for _, m := range merchants {
		prof, err := h.fetcher.FetchProfile(ctx, m.info.BaseURL)
		if err != nil {
			return nil, fmt.Errorf("discover %s: %w", m.info.Name, err)
		}
		neg, err := negotiate.IntersectMultiContext(ctx, []*discovery.Profile{prof}, h.agentProfile)
		if err != nil {
			return nil, fmt.Errorf("negotiate %s: %w", m.info.Name, err)
		}

		caps := make([]string, 0, len(neg.Capabilities))
		for k := range neg.Capabilities {
			caps = append(caps, k)
		}
		sort.Strings(caps)

		agentCardName := ""
		if m.info.Transport == "a2a" {
			if card, cErr := a2a.FetchAgentCard(ctx, h.fetcher, m.info.BaseURL+"/.well-known/agent-card.json"); cErr == nil {
				agentCardName = card.Name
			}
		}

		h.mu.Lock()
		m.info.Discovered = true
		m.info.UCPVersion = neg.Version
		m.info.NegotiatedCapabilities = caps
		m.info.AgentCardName = agentCardName
		infoCopy := m.info
		h.mu.Unlock()

		results = append(results, infoCopy)
		h.bus.Publish(demo.ProtocolEvent{
			From:     "agent",
			To:       m.info.ID,
			Protocol: "DISCOVERY",
			Kind:     "negotiated",
			Summary:  fmt.Sprintf("Discovered %s (%s) — UCP %s, %d capabilities negotiated", m.info.Name, strings.ToUpper(m.info.Transport), neg.Version, len(caps)),
			Status:   "ok",
			Detail:   map[string]any{"capabilities": caps, "endpoint": m.info.Endpoint, "agent_card": agentCardName},
		})
	}
	return results, nil
}

// SearchAndCompare queries all 3 merchants over MCP, A2A, and Reverse-Proxy REST
// concurrently, applies BREW15/GOLD discounts where supported, and computes
// optimal split-cart savings.
func (h *DealHunter) SearchAndCompare(ctx context.Context, wantedSKUs []string) (*ComparisonReport, error) {
	if len(wantedSKUs) == 0 {
		wantedSKUs = []string{"SKU-BEANS-ETH", "SKU-GRINDER-BURR", "SKU-KETTLE-GOOSE"}
	}
	if _, err := h.DiscoverAll(ctx); err != nil {
		return nil, err
	}

	h.mu.Lock()
	applyPromo := h.budget.ApplyPromo
	applyLoyalty := h.budget.ApplyLoyalty
	merchants := slices.Clone(h.merchants)
	h.mu.Unlock()

	type merchantResult struct {
		m     *managedMerchant
		items []schema.CatalogItem
		err   error
	}
	resCh := make(chan merchantResult, len(merchants))
	for _, m := range merchants {
		go func(mm *managedMerchant) {
			resp, err := mm.client.SearchCatalogPage(ctx, &schema.CatalogSearchRequest{})
			if err != nil {
				resCh <- merchantResult{m: mm, err: err}
				return
			}
			resCh <- merchantResult{m: mm, items: resp.Items}
		}(m)
	}

	catalogByMerchant := make(map[string]map[string]schema.CatalogItem)
	for range len(merchants) {
		r := <-resCh
		if r.err != nil {
			return nil, fmt.Errorf("search %s (%s): %w", r.m.info.Name, r.m.info.Transport, r.err)
		}
		idx := make(map[string]schema.CatalogItem, len(r.items))
		for _, it := range r.items {
			idx[it.ID] = it
		}
		catalogByMerchant[r.m.info.ID] = idx
	}

	var (
		comparisons  []SKUComparison
		splitTotal   int64
		winnerStores = map[string]bool{}
	)
	for _, sku := range wantedSKUs {
		var (
			offers []OfferQuote
			title  = sku
		)
		for _, m := range merchants {
			it, ok := catalogByMerchant[m.info.ID][sku]
			if !ok {
				continue
			}
			title = it.Title
			list := it.Price.Amount
			var disc, loy int64
			var notes []string
			if applyPromo && m.info.SupportsDiscounts {
				disc = (list * 15) / 100
				notes = append(notes, dhPromoCode+" -15%")
			}
			if applyLoyalty && m.info.SupportsLoyalty {
				loy = (list * 5) / 100
				notes = append(notes, dhLoyaltyTier+" -5%")
			}
			final := list - disc - loy
			offers = append(offers, OfferQuote{
				MerchantID:    m.info.ID,
				MerchantName:  m.info.Name,
				Transport:     m.info.Transport,
				SKU:           sku,
				Title:         it.Title,
				ListCents:     list,
				DiscountCents: disc,
				LoyaltyCents:  loy,
				FinalCents:    final,
				FinalText:     demo.FormatUSD(final),
				Notes:         strings.Join(notes, ", "),
			})
		}
		if len(offers) == 0 {
			continue
		}
		bestIdx := 0
		for i := 1; i < len(offers); i++ {
			if offers[i].FinalCents < offers[bestIdx].FinalCents {
				bestIdx = i
			}
		}
		offers[bestIdx].IsWinner = true
		winnerStores[offers[bestIdx].MerchantID] = true
		splitTotal += offers[bestIdx].FinalCents
		comparisons = append(comparisons, SKUComparison{
			SKU:        sku,
			Title:      title,
			WinnerID:   offers[bestIdx].MerchantID,
			WinnerName: offers[bestIdx].MerchantName,
			WinnerTx:   offers[bestIdx].Transport,
			BestCents:  offers[bestIdx].FinalCents,
			BestText:   offers[bestIdx].FinalText,
			Offers:     offers,
		})
	}

	// Compute best single-merchant baseline (using list price + discounts for merchants carrying the most items).
	var (
		singleBestName  string
		singleBestCents int64
	)
	for _, m := range merchants {
		var sum int64
		allPresent := true
		for _, comp := range comparisons {
			found := false
			for _, o := range comp.Offers {
				if o.MerchantID == m.info.ID {
					sum += o.FinalCents
					found = true
					break
				}
			}
			if !found {
				allPresent = false
				break
			}
		}
		if allPresent && (singleBestCents == 0 || sum < singleBestCents) {
			singleBestCents = sum
			singleBestName = m.info.Name
		}
	}
	if singleBestCents == 0 {
		// Fallback baseline: sum of worst offer per SKU.
		for _, comp := range comparisons {
			var worst int64
			for _, o := range comp.Offers {
				if o.ListCents > worst {
					worst = o.ListCents
				}
			}
			singleBestCents += worst
		}
		singleBestName = "Single-Store Retail"
	}
	savings := max(singleBestCents-splitTotal, 0)

	report := &ComparisonReport{
		Items:            comparisons,
		SplitTotalCents:  splitTotal,
		SplitTotalText:   demo.FormatUSD(splitTotal),
		SingleBestName:   singleBestName,
		SingleBestCents:  singleBestCents,
		SingleBestText:   demo.FormatUSD(singleBestCents),
		SavingsCents:     savings,
		SavingsText:      demo.FormatUSD(savings),
		MerchantLegCount: len(winnerStores),
	}
	if applyPromo {
		report.PromoApplied = dhPromoCode
	}
	if applyLoyalty {
		report.LoyaltyApplied = dhLoyaltyTier
	}

	h.mu.Lock()
	h.comparison = report
	h.mu.Unlock()

	h.bus.Publish(demo.ProtocolEvent{
		From:     "agent",
		To:       "ui",
		Protocol: "DEAL-PLAN",
		Kind:     "comparison.ready",
		Summary:  fmt.Sprintf("Optimal split across %d merchants: %s (save %s vs %s)", len(winnerStores), report.SplitTotalText, report.SavingsText, report.SingleBestName),
		Status:   "ok",
	})
	return report, nil
}

// ExecuteSplitCheckout runs real UCP create_checkout -> complete_checkout over
// MCP, A2A, and Reverse-Proxy REST for each winning merchant in the deal plan,
// enforcing the shared Credential Provider cumulative autonomous budget.
func (h *DealHunter) ExecuteSplitCheckout(ctx context.Context) (*SplitCheckoutResult, error) {
	h.mu.Lock()
	comp := h.comparison
	h.mu.Unlock()
	if comp == nil || len(comp.Items) == 0 {
		var err error
		comp, err = h.SearchAndCompare(ctx, nil)
		if err != nil {
			return nil, err
		}
	}

	// Group winning items by merchant.
	grouped := make(map[string][]SKUComparison)
	var orderIDs []string
	for _, item := range comp.Items {
		if _, exists := grouped[item.WinnerID]; !exists {
			orderIDs = append(orderIDs, item.WinnerID)
		}
		grouped[item.WinnerID] = append(grouped[item.WinnerID], item)
	}

	h.mu.Lock()
	h.budget.Delegated = true
	h.mu.Unlock()

	h.bus.Publish(demo.ProtocolEvent{
		From:     "wallet",
		To:       "agent",
		Protocol: "AP2-DELEGATE",
		Kind:     "budget.delegated",
		Summary:  fmt.Sprintf("Authorized Open Payment Mandate across %d merchants (cap %s)", len(orderIDs), h.budget.LimitText),
		Status:   "ok",
	})

	var (
		legs    []OrderRecord
		settled int
		blocked int
	)

	for _, mid := range orderIDs {
		m := h.findMerchant(mid)
		if m == nil {
			continue
		}
		items := grouped[mid]
		var (
			inputs []schema.LineItemInput
			titles []string
			legSum int64
		)
		for _, it := range items {
			inputs = append(inputs, schema.LineItemInput{
				Item:     schema.ItemRefInput{ID: it.SKU, Title: it.Title},
				Quantity: 1,
			})
			titles = append(titles, it.Title)
			legSum += it.BestCents
		}

		// Enforce shared cumulative budget before completing each merchant leg.
		h.mu.Lock()
		remaining := h.budget.LimitCents - h.budget.SpentCents
		applyPromo := h.budget.ApplyPromo
		applyLoyalty := h.budget.ApplyLoyalty
		h.mu.Unlock()

		if legSum > remaining {
			blocked++
			rec := OrderRecord{
				MerchantID:   m.info.ID,
				MerchantName: m.info.Name,
				Transport:    m.info.Transport,
				ItemsSummary: strings.Join(titles, ", "),
				TotalCents:   legSum,
				TotalText:    demo.FormatUSD(legSum),
				Status:       "budget_blocked",
				Reason:       fmt.Sprintf("needs %s, only %s remaining in shared CP budget", demo.FormatUSD(legSum), demo.FormatUSD(remaining)),
			}
			legs = append(legs, rec)
			h.mu.Lock()
			h.orders = append(h.orders, rec)
			h.mu.Unlock()
			h.bus.Publish(demo.ProtocolEvent{
				From:     "cp",
				To:       m.info.ID,
				Protocol: "AP2-BUDGET",
				Kind:     "budget.exceeded",
				Summary:  fmt.Sprintf("CP BLOCKED %s leg (%s > %s remaining)", m.info.Name, demo.FormatUSD(legSum), demo.FormatUSD(remaining)),
				Status:   "error",
			})
			continue
		}

		createReq := &schema.CreateCheckoutRequest{
			Currency:  "USD",
			LineItems: inputs,
		}
		if applyPromo && m.info.SupportsDiscounts {
			createReq.Discounts = &schema.DiscountsExtension{Codes: []string{dhPromoCode}}
		}
		if applyLoyalty && m.info.SupportsLoyalty {
			createReq.Loyalty = &schema.LoyaltyExtension{
				Account: &schema.LoyaltyAccount{
					ProgramID: "roast_gold",
					MemberID:  "demo-member-001",
					Tier:      dhLoyaltyTier,
				},
			}
		}

		created, err := m.client.CreateCheckout(ctx, createReq)
		if err != nil {
			return nil, fmt.Errorf("create checkout on %s (%s): %w", m.info.Name, m.info.Transport, err)
		}
		completed, err := m.client.CompleteCheckout(ctx, created.ID, &schema.CompleteCheckoutRequest{})
		if err != nil {
			return nil, fmt.Errorf("complete checkout on %s (%s): %w", m.info.Name, m.info.Transport, err)
		}

		var totalCents int64
		for _, tot := range completed.Totals {
			if tot.Type == "total" {
				totalCents = tot.Amount
			}
		}
		if totalCents == 0 {
			totalCents = legSum
		}

		// Issue real signed CheckoutReceipt + PaymentReceipt for this leg.
		now := h.clock().Unix()
		chkPayload, _ := json.Marshal(map[string]any{"id": completed.ID, "total": totalCents, "currency": "USD"})
		_, chkHash, err := vdc.SignCheckoutJWT(m.priv, chkPayload, vdc.CheckoutJWTConfig{KeyID: m.info.ID + "-k1"})
		if err != nil {
			return nil, err
		}
		payM, err := mandate.NewPaymentMandateBuilder().
			TransactionID(chkHash).
			Payee(mandate.Merchant{ID: m.info.ID, Name: m.info.Name}).
			PaymentAmount(mandate.Amount{Currency: "USD", Amount: totalCents}).
			PaymentInstrument(mandate.PaymentInstrument{ID: "card_visa_4242", Type: "tokenized_card"}).
			IssuedAt(now).
			ExpiresAt(now + 1800).
			Build()
		if err != nil {
			return nil, err
		}
		payTok, err := vdc.IssueDirectPaymentMandate(h.userPriv, payM, vdc.MandateIssueOptions{KeyID: "dh-user-k1"})
		if err != nil {
			return nil, err
		}
		chkRcpt, _ := receipt.IssueCheckoutSuccessReceipt(m.priv, m.info.ID, completed.OrderID, payTok, receipt.WithKeyID(m.info.ID+"-k1"), receipt.WithIssuedAt(now))
		payRcpt, _ := receipt.IssuePaymentSuccessReceipt(h.processorPriv, dhProcessorID, "pay_"+completed.OrderID, "psp_dh", "net_dh", payTok, receipt.WithKeyID("dh-proc-ed-k1"), receipt.WithIssuedAt(now))
		tokenID := fmt.Sprintf("tok_cp_%s", completed.OrderID)

		h.mu.Lock()
		h.budget.SpentCents += totalCents
		h.budget.SpentText = demo.FormatUSD(h.budget.SpentCents)
		rem := max(h.budget.LimitCents-h.budget.SpentCents, 0)
		h.budget.RemainingCents = rem
		h.budget.RemainingText = demo.FormatUSD(rem)
		rec := OrderRecord{
			OrderID:         completed.OrderID,
			CheckoutID:      completed.ID,
			MerchantID:      m.info.ID,
			MerchantName:    m.info.Name,
			Transport:       m.info.Transport,
			ItemsSummary:    strings.Join(titles, ", "),
			TotalCents:      totalCents,
			TotalText:       demo.FormatUSD(totalCents),
			Status:          "settled",
			TokenID:         tokenID,
			CheckoutReceipt: chkRcpt,
			PaymentReceipt:  payRcpt,
		}
		h.orders = append(h.orders, rec)
		h.mu.Unlock()

		legs = append(legs, rec)
		settled++
		h.bus.Publish(demo.ProtocolEvent{
			From:     m.info.ID,
			To:       "processor",
			Protocol: "AP2-MPP",
			Kind:     "order.settled",
			Summary:  fmt.Sprintf("Settled %s on %s via %s (%s, remaining %s)", completed.OrderID, m.info.Name, strings.ToUpper(m.info.Transport), demo.FormatUSD(totalCents), demo.FormatUSD(rem)),
			Status:   "ok",
		})
	}

	h.mu.Lock()
	spentText := h.budget.SpentText
	remText := h.budget.RemainingText
	h.mu.Unlock()

	status := "completed"
	msg := fmt.Sprintf("Split checkout completed across **%d merchant(s)**! Total spent: **%s** (remaining shared budget: **%s**). Verified RFC 9421 order webhooks are live in the **Orders & Webhooks** tab.", settled, spentText, remText)
	if blocked > 0 && settled > 0 {
		status = "partial_budget_stop"
		msg = fmt.Sprintf("Partial split checkout: **%d leg(s) settled** (%s spent), **%d leg(s) blocked** by the shared Credential Provider cumulative budget (%s remaining). Raise the budget slider to finish the remaining order.", settled, spentText, blocked, remText)
	} else if blocked > 0 {
		status = "budget_blocked"
		msg = fmt.Sprintf("All **%d leg(s) blocked** by the shared Credential Provider budget (%s remaining). Raise the budget cap and try again.", blocked, remText)
	}

	return &SplitCheckoutResult{
		Status:       status,
		Message:      msg,
		SettledCount: settled,
		BlockedCount: blocked,
		SpentText:    spentText,
		RemainText:   remText,
		Orders:       legs,
	}, nil
}

// Reset clears orders, webhooks, comparison, spent budget, and event history.
func (h *DealHunter) Reset() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.budget.SpentCents = 0
	h.budget.SpentText = demo.FormatUSD(0)
	h.budget.RemainingCents = h.budget.LimitCents
	h.budget.RemainingText = demo.FormatUSD(h.budget.LimitCents)
	h.budget.Delegated = false
	h.comparison = nil
	h.orders = nil
	h.webhooks = nil
	h.bus.Reset()
}

func (h *DealHunter) findMerchant(id string) *managedMerchant {
	for _, m := range h.merchants {
		if m.info.ID == id {
			return m
		}
	}
	return nil
}
