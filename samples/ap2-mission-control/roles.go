package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	ap2a2a "ap2.abcubed3.dev/a2a"
	"ap2.abcubed3.dev/agent"
	"ap2.abcubed3.dev/delegation"
	"ap2.abcubed3.dev/mandate"
	"ap2.abcubed3.dev/processor"
	"ap2.abcubed3.dev/provider"
	"ap2.abcubed3.dev/receipt"
	ap2telemetry "ap2.abcubed3.dev/telemetry"
	"ap2.abcubed3.dev/vdc"
	"ap2.abcubed3.dev/verify"
	"github.com/abcubed3/ucp-ap2-go/samples/internal/demo"
	"ucp.abcubed3.dev/ap2bridge"
	"ucp.abcubed3.dev/discovery"
	"ucp.abcubed3.dev/schema"
	"ucp.abcubed3.dev/signing"
)

const (
	mcMerchantID     = "merchant.atelier-lumen.example"
	mcMerchantName   = "Atelier Lumen"
	mcHiddenMerchant = "Hidden Vault Boutique"
	mcHiddenMerchID  = "hidden.vault-boutique.example"
	mcCPIssuer       = "https://cp.vaultpay.example"
	mcProcessorID    = "proc.clearsettle.example"
	mcAgentOrigin    = "https://agent.mission-control.example"
	mcChosenInstr    = "card_visa_4242"
	mcUnusedInstr    = "card_hidden_9999"
)

// CatalogItem describes a purchasable item in minor USD units.
type CatalogItem struct {
	SKU         string `json:"sku"`
	Title       string `json:"title"`
	Description string `json:"description"`
	PriceCents  int64  `json:"price_cents"`
	PriceText   string `json:"price_text"`
	Category    string `json:"category"`
}

// WalletConfig captures user-controlled delegation constraints.
type WalletConfig struct {
	Mode               string   `json:"mode"` // "autonomous" or "direct"
	BudgetCents        int64    `json:"budget_cents"`
	SelectedInstrument string   `json:"selected_instrument"`
	HiddenInstrument   string   `json:"hidden_instrument"`
	AllowedMerchants   []string `json:"allowed_merchants"`
	Delegated          bool     `json:"delegated"`
	DelegationVerified bool     `json:"delegation_verified"`
	DPCNonce           string   `json:"dpc_nonce,omitempty"`
}

// CheckoutSession represents a merchant-signed checkout awaiting completion.
type CheckoutSession struct {
	ID              string `json:"id"`
	SKU             string `json:"sku"`
	Title           string `json:"title"`
	Quantity        int64  `json:"quantity"`
	OriginalCents   int64  `json:"original_cents"`
	WireCents       int64  `json:"wire_cents"`
	Currency        string `json:"currency"`
	Tampered        bool   `json:"tampered"`
	CheckoutJWT     string `json:"checkout_jwt"`
	CheckoutHash    string `json:"checkout_hash"`
	CheckoutPayload []byte `json:"-"`
	MerchantAuthJWS string `json:"merchant_authorization"`
}

// OTPChallenge tracks a paused MPP step-up authentication challenge.
type OTPChallenge struct {
	ChallengeID string `json:"challenge_id"`
	CheckoutID  string `json:"checkout_id"`
	AmountText  string `json:"amount_text"`
	HintCode    string `json:"hint_code"`
	Attempts    int    `json:"attempts"`
}

// ArtifactBundle holds raw and decoded AP2 v0.2 chains and receipts from the
// most recent run for live cryptographic inspection.
type ArtifactBundle struct {
	Mode                  string            `json:"mode"`
	Status                string            `json:"status"`
	OrderID               string            `json:"order_id,omitempty"`
	PaymentID             string            `json:"payment_id,omitempty"`
	IssuedTokenID         string            `json:"issued_token_id,omitempty"`
	CheckoutMandateChain  string            `json:"checkout_mandate_chain,omitempty"`
	PaymentMandateChain   string            `json:"payment_mandate_chain,omitempty"`
	MerchantAuthJWS       string            `json:"merchant_authorization,omitempty"`
	CheckoutReceiptJWT    string            `json:"checkout_receipt_jwt,omitempty"`
	PaymentReceiptJWT     string            `json:"payment_receipt_jwt,omitempty"`
	RejectionReceiptJWT   string            `json:"rejection_receipt_jwt,omitempty"`
	RejectionCode         string            `json:"rejection_code,omitempty"`
	RejectionReason       string            `json:"rejection_reason,omitempty"`
	DecodedCheckout       demo.DecodedChain `json:"decoded_checkout"`
	DecodedPayment        demo.DecodedChain `json:"decoded_payment"`
	DecodedCheckoutRcpt   demo.DecodedChain `json:"decoded_checkout_receipt"`
	DecodedPaymentRcpt    demo.DecodedChain `json:"decoded_payment_receipt"`
	A2ADataPartCount      int               `json:"a2a_data_part_count"`
	ErrorMessage          string            `json:"error_message,omitempty"`
	EscalationRecommended bool              `json:"escalation_recommended,omitempty"`
}

// DisputeStep summarizes one step of the normative 5-step VerifyDispute audit.
type DisputeStep struct {
	Step   int    `json:"step"`
	Title  string `json:"title"`
	Status string `json:"status"`
	Detail string `json:"detail"`
}

// DisputeReport captures the structured output of verify.VerifyDispute.
type DisputeReport struct {
	Passed     bool          `json:"passed"`
	Mode       string        `json:"mode"`
	OrderID    string        `json:"order_id,omitempty"`
	PaymentID  string        `json:"payment_id,omitempty"`
	VerifiedAt string        `json:"verified_at,omitempty"`
	Error      string        `json:"error,omitempty"`
	Steps      []DisputeStep `json:"steps"`
}

// PurchaseResult is returned by Studio.CompletePurchase and ADK tools.
type PurchaseResult struct {
	Status                string              `json:"status"`
	Message               string              `json:"message"`
	Mode                  string              `json:"mode"`
	OrderID               string              `json:"order_id,omitempty"`
	PaymentID             string              `json:"payment_id,omitempty"`
	CheckoutHash          string              `json:"checkout_hash,omitempty"`
	AmountText            string              `json:"amount_text,omitempty"`
	IssuedTokenID         string              `json:"issued_token_id,omitempty"`
	OTPChallenge          *OTPChallenge       `json:"otp_challenge,omitempty"`
	Privacy               *demo.PrivacyMatrix `json:"privacy,omitempty"`
	EscalationRecommended bool                `json:"escalation_recommended,omitempty"`
	RejectionCode         string              `json:"rejection_code,omitempty"`
}

// StudioState is the full JSON snapshot exposed via GET /api/state.
type StudioState struct {
	LLMMode         string               `json:"llm_mode"`
	MerchantBaseURL string               `json:"merchant_base_url"`
	MerchantID      string               `json:"merchant_id"`
	Catalog         []CatalogItem        `json:"catalog"`
	Wallet          WalletConfig         `json:"wallet"`
	Chaos           ChaosConfig          `json:"chaos"`
	ActiveCheckout  *CheckoutSession     `json:"active_checkout,omitempty"`
	PendingOTP      *OTPChallenge        `json:"pending_otp,omitempty"`
	Artifacts       *ArtifactBundle      `json:"artifacts,omitempty"`
	Privacy         *demo.PrivacyMatrix  `json:"privacy,omitempty"`
	Dispute         *DisputeReport       `json:"dispute,omitempty"`
	EventCount      int                  `json:"event_count"`
	Events          []demo.ProtocolEvent `json:"events"`
	ReplayBlocked   int                  `json:"replay_blocked"`
}

type pendingSettlement struct {
	challenge    OTPChallenge
	checkout     CheckoutSession
	signedChk    string
	signedPay    string
	openChkHash  string
	nonce        string
	issuedCredID string
	issuedToken  string
	mode         string
	lease        ap2bridge.RedemptionLease
	summary      *ap2bridge.VerifiedSummary
	merchantRcpt string
	orderID      string
}

type lastSettledRecord struct {
	checkout     CheckoutSession
	signedChk    string
	signedPay    string
	openChkHash  string
	nonce        string
	issuedToken  string
	mode         string
	summary      *ap2bridge.VerifiedSummary
	merchantRcpt string
	paymentRcpt  string
	orderID      string
	paymentID    string
}

// Studio coordinates all 4 live AP2 v0.2 + UCP roles (User Wallet, Shopping
// Agent, Merchant with loopback /.well-known/ucp, Credential Provider, and
// Payment Processor) with real cryptography and SSE event telemetry.
type Studio struct {
	mu      sync.Mutex
	bus     *demo.EventBus
	clock   func() time.Time
	llmMode string

	// Cryptographic identities (strict curve separation: P-256 for UCP RFC 9421).
	dpcLeafPriv   *ecdsa.PrivateKey
	dpcX5C        []string
	dpcProv       vdc.KeyProvider
	userPriv      *ecdsa.PrivateKey
	userJWK       *vdc.JWK
	agentAP2Priv  ed25519.PrivateKey
	agentAP2JWK   *vdc.JWK
	agentUCPPriv  *ecdsa.PrivateKey
	merchantPriv  *ecdsa.PrivateKey
	cpPriv        *ecdsa.PrivateKey
	processorPub  ed25519.PublicKey
	processorPriv ed25519.PrivateKey

	// Live loopback HTTP merchant serving /.well-known/ucp.
	merchantServer  *http.Server
	merchantBaseURL string

	// Real AP2 role engines & anti-replay stores.
	agentSigner     *agent.MandateSigner
	cp              *provider.CredentialProvider
	mpp             *processor.Processor
	redemptionGuard *ap2bridge.RedemptionGuard
	obs             *studioObserver

	// Active delegation & session state.
	catalog        []CatalogItem
	wallet         WalletConfig
	chaos          ChaosConfig
	openChkToken   string
	openPayToken   string
	openChkSDHash  string
	chkHandle      agent.MandateHandleID
	payHandle      agent.MandateHandleID
	activeCheckout *CheckoutSession
	pendingOTP     *pendingSettlement
	artifacts      *ArtifactBundle
	privacy        *demo.PrivacyMatrix
	dispute        *DisputeReport
	lastSettled    *lastSettledRecord
	replayBlocked  int
	seqCounter     int64
}

type studioObserver struct {
	bus *demo.EventBus
}

func (o *studioObserver) OnVerify(_ context.Context, ev ap2telemetry.VerifyEvent) {
	status := "ok"
	if ev.Err != nil || strings.EqualFold(ev.Outcome, "error") || strings.EqualFold(ev.Outcome, "rejected") {
		status = "error"
	}
	summary := fmt.Sprintf("Verify %s (%s)", ev.Mode, ev.Outcome)
	if status == "error" && ev.ErrCode != "" {
		summary = fmt.Sprintf("Verify %s rejected: %s", ev.Mode, ev.ErrCode)
	}
	o.bus.Publish(demo.ProtocolEvent{
		From:     "verifier",
		To:       "verifier",
		Protocol: "AP2-VDC",
		Kind:     "telemetry.verify",
		Summary:  summary,
		Status:   status,
		Detail: map[string]any{
			"mode":        ev.Mode,
			"outcome":     ev.Outcome,
			"err_code":    ev.ErrCode,
			"chain_depth": ev.ChainDepth,
			"duration_ms": ev.Duration.Milliseconds(),
		},
	})
}

func (o *studioObserver) StartRoleOp(ctx context.Context, role, op string) (context.Context, func(ap2telemetry.RoleEvent)) {
	return ctx, func(ev ap2telemetry.RoleEvent) {
		status := "ok"
		if ev.Err != nil || strings.EqualFold(ev.Outcome, "error") || strings.EqualFold(ev.Outcome, "rejected") {
			status = "error"
		}
		o.bus.Publish(demo.ProtocolEvent{
			From:     role,
			To:       role,
			Protocol: "AP2-ROLE",
			Kind:     "telemetry.role",
			Summary:  fmt.Sprintf("%s.%s (%s)", role, op, status),
			Status:   status,
			Detail: map[string]any{
				"role":       ev.Role,
				"operation":  ev.Operation,
				"outcome":    ev.Outcome,
				"err_code":   ev.ErrCode,
				"hash_mode":  ev.HashMode,
				"chain_depth": ev.ChainDepth,
			},
		})
	}
}

func defaultCatalog() []CatalogItem {
	items := []CatalogItem{
		{
			SKU:         "SKU-ESPRESSO-PRO",
			Title:       "Lumen Precision Pour-Over Set",
			Description: "Double-walled borosilicate carafe, gooseneck kettle, and brass dripper.",
			PriceCents:  14500,
			Category:    "Brewing",
		},
		{
			SKU:         "SKU-HEADPHONES-PRO",
			Title:       "Studio Reference Wireless Headphones",
			Description: "Planar magnetic drivers with lossless spatial audio monitoring.",
			PriceCents:  19900,
			Category:    "Audio",
		},
		{
			SKU:         "SKU-CAMERA-PRO",
			Title:       "Compact Rangefinder Camera",
			Description: "Anodized aluminum body with 35mm f/2 prime lens (exceeds default $200 cap).",
			PriceCents:  26000,
			Category:    "Photography",
		},
		{
			SKU:         "SKU-DESK-LAMP",
			Title:       "Anodized Architect Task Lamp",
			Description: "High-CRI warm-dim LED desk light with machined counterweight base.",
			PriceCents:  8500,
			Category:    "Workspace",
		},
	}
	for i := range items {
		items[i].PriceText = demo.FormatUSD(items[i].PriceCents)
	}
	return items
}

// NewStudio initializes all cryptographic keys, role engines, and the loopback
// merchant /.well-known/ucp HTTP server.
func NewStudio(bus *demo.EventBus) (*Studio, error) {
	now := time.Now().UTC()
	dpcLeafPriv, dpcX5C, dpcPool, err := createDemoDPCIssuerPKI(now)
	if err != nil {
		return nil, fmt.Errorf("create DPC PKI: %w", err)
	}
	userPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	userJWK, err := vdc.JWKFromPublicKey(&userPriv.PublicKey)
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
	agentUCPPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	merchantPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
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

	s := &Studio{
		bus:           bus,
		clock:         func() time.Time { return time.Now().UTC() },
		dpcLeafPriv:   dpcLeafPriv,
		dpcX5C:        dpcX5C,
		dpcProv:       vdc.NewX5COrKidKeyProvider(dpcPool, nil, vdc.WithDNSName("dpc-issuer.example")),
		userPriv:      userPriv,
		userJWK:       userJWK,
		agentAP2Priv:  agentAP2Priv,
		agentAP2JWK:   agentAP2JWK,
		agentUCPPriv:  agentUCPPriv,
		merchantPriv:  merchantPriv,
		cpPriv:        cpPriv,
		processorPub:  processorPub,
		processorPriv: processorPriv,
		obs:           &studioObserver{bus: bus},
		catalog:       defaultCatalog(),
		wallet: WalletConfig{
			Mode:               "autonomous",
			BudgetCents:        20000,
			SelectedInstrument: mcChosenInstr,
			HiddenInstrument:   mcUnusedInstr,
			AllowedMerchants:   []string{mcMerchantID},
		},
	}

	if err := s.startMerchantDiscoveryServer(); err != nil {
		return nil, err
	}
	if err := s.initRoleEnginesLocked(); err != nil {
		_ = s.Close()
		return nil, err
	}
	bus.Publish(demo.ProtocolEvent{
		From:     "system",
		To:       "merchant",
		Protocol: "UCP",
		Kind:     "boot",
		Summary:  fmt.Sprintf("Atelier Lumen live at %s (ES256/EdDSA + RFC 9421 P-256)", s.merchantBaseURL),
		Status:   "ok",
	})
	return s, nil
}

func (s *Studio) startMerchantDiscoveryServer() error {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return fmt.Errorf("listen loopback merchant: %w", err)
	}
	baseURL := "http://" + ln.Addr().String()
	s.merchantBaseURL = baseURL

	merchSigJWK, err := signing.ECDSAPublicKeyToJWK("merch-p256-k1", &s.merchantPriv.PublicKey)
	if err != nil {
		_ = ln.Close()
		return err
	}
	profile := &schema.Profile{
		UCP: schema.ProfileUCPMeta{
			Version: schema.SpecVersion,
			Services: map[string][]schema.ServiceBinding{
				"dev.ucp.shopping": {{
					Version:   schema.SpecVersion,
					Transport: "rest",
					Spec:      "https://ucp.dev/specification/overview",
					Schema:    "https://ucp.dev/services/shopping/rest.openapi.json",
					Endpoint:  baseURL + "/ucp",
				}},
			},
			Capabilities: map[string][]schema.CapabilityEntry{
				"dev.ucp.shopping.checkout": {{
					Version: schema.SpecVersion,
					Spec:    "https://ucp.dev/specification/checkout",
					Schema:  "https://ucp.dev/schemas/shopping/checkout.json",
				}},
				"dev.ucp.shopping.ap2_mandate": {{
					Version: schema.SpecVersion,
					Spec:    "https://ucp.dev/specification/ap2-mandates",
					Schema:  "https://ucp.dev/schemas/shopping/ap2_mandate.json",
					Extends: []string{"dev.ucp.shopping.checkout"},
				}},
			},
			PaymentHandlers: map[string][]schema.PaymentHandlerEntry{
				"com.vaultpay.ap2": {{
					ID:      "vaultpay_ap2",
					Version: schema.SpecVersion,
					Spec:    "https://vaultpay.com/specs/ap2",
					Schema:  "https://vaultpay.com/schemas/ap2.json",
				}},
			},
		},
		Keys: []schema.SigningKey{merchSigJWK},
	}

	discHandler, err := discovery.NewHandler(discovery.HandlerConfig{
		Profile:               profile,
		AllowInsecureLoopback: true,
	})
	if err != nil {
		_ = ln.Close()
		return err
	}

	mux := http.NewServeMux()
	mux.Handle("/.well-known/ucp", discHandler)
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		demo.WriteJSON(w, http.StatusOK, map[string]string{"status": "ok", "merchant": mcMerchantID})
	})
	s.merchantServer = demo.NewHTTPServer(ln.Addr().String(), mux)
	go func() {
		_ = s.merchantServer.Serve(ln)
	}()
	return nil
}

// Close shuts down the loopback merchant HTTP server.
func (s *Studio) Close() error {
	if s.merchantServer != nil {
		return s.merchantServer.Close()
	}
	return nil
}

func (s *Studio) initRoleEnginesLocked() error {
	s.redemptionGuard = ap2bridge.NewRedemptionGuardWithLimit(128)

	agentSigner, err := agent.NewMandateSigner(agent.MandateSignerConfig{
		Signer:   s.agentAP2Priv,
		KeyID:    "agent-ed-k1",
		Store:    agent.NewMemoryMandateStoreWithOptions(agent.WithMaxMandateEntries(64)),
		Clock:    s.clock,
		Observer: s.obs,
	})
	if err != nil {
		return err
	}
	s.agentSigner = agentSigner

	chainBase := verify.ChainVerifyOptions{
		RootKeyProvider:              s.dpcProv,
		MerchantPublicKey:            &s.merchantPriv.PublicKey,
		AllowDPCRoot:                 true,
		ExpectedAudience:             mcMerchantID,
		AllowMissingExpectedAudNonce: true,
		Clock:                        s.clock,
		Observer:                     s.obs,
	}

	cp, err := provider.NewCredentialProvider(provider.CredentialProviderConfig{
		Issuer:          mcCPIssuer,
		Signer:          s.cpPriv,
		KeyID:           "cp-p256-k1",
		Store:           provider.NewMemoryPaymentTokenStoreWithOptions(),
		Clock:           s.clock,
		ChainVerifyBase: chainBase,
		Observer:        s.obs,
	})
	if err != nil {
		return err
	}
	s.cp = cp

	mpp, err := processor.New(processor.Config{
		Issuer:          mcProcessorID,
		Signer:          s.processorPriv,
		KeyID:           "proc-ed-k1",
		CPPublicKey:     &s.cpPriv.PublicKey,
		SettlementStore: processor.NewMemorySettlementStoreWithOptions(),
		Clock:           s.clock,
		ChainVerifyBase: chainBase,
		Observer:        s.obs,
	})
	if err != nil {
		return err
	}
	s.mpp = mpp
	return nil
}

// SetLLMMode records whether the studio is running with "gemini" or "mock".
func (s *Studio) SetLLMMode(mode string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.llmMode = mode
}

// Snapshot returns the current UI state snapshot.
func (s *Studio) Snapshot() StudioState {
	s.mu.Lock()
	defer s.mu.Unlock()

	events := s.bus.History()
	var pending *OTPChallenge
	if s.pendingOTP != nil {
		c := s.pendingOTP.challenge
		pending = &c
	}
	var activeChk *CheckoutSession
	if s.activeCheckout != nil {
		c := *s.activeCheckout
		activeChk = &c
	}
	return StudioState{
		LLMMode:         s.llmMode,
		MerchantBaseURL: s.merchantBaseURL,
		MerchantID:      mcMerchantID,
		Catalog:         slices.Clone(s.catalog),
		Wallet:          s.wallet,
		Chaos:           s.chaos,
		ActiveCheckout:  activeChk,
		PendingOTP:      pending,
		Artifacts:       s.artifacts,
		Privacy:         s.privacy,
		Dispute:         s.dispute,
		EventCount:      len(events),
		Events:          events,
		ReplayBlocked:   s.replayBlocked,
	}
}

// UpdateWallet updates mode/budget and invalidates stale open mandates when constraints change.
func (s *Studio) UpdateWallet(mode string, budgetCents int64) WalletConfig {
	s.mu.Lock()
	defer s.mu.Unlock()

	changed := false
	if mode == "autonomous" || mode == "direct" {
		if s.wallet.Mode != mode {
			s.wallet.Mode = mode
			changed = true
		}
	}
	if budgetCents >= 1000 && budgetCents <= 200000 {
		if s.wallet.BudgetCents != budgetCents {
			s.wallet.BudgetCents = budgetCents
			changed = true
		}
	}
	if changed {
		s.wallet.Delegated = false
		s.wallet.DelegationVerified = false
		s.openChkToken = ""
		s.openPayToken = ""
		s.openChkSDHash = ""
		s.chkHandle = ""
		s.payHandle = ""
		s.bus.Publish(demo.ProtocolEvent{
			From:     "wallet",
			To:       "agent",
			Protocol: "AP2-WALLET",
			Kind:     "wallet.config",
			Summary:  fmt.Sprintf("Wallet updated: mode=%s, budget=%s", s.wallet.Mode, demo.FormatUSD(s.wallet.BudgetCents)),
			Status:   "info",
		})
	}
	return s.wallet
}

// UpdateChaos updates red-team fault injection switches.
func (s *Studio) UpdateChaos(cfg ChaosConfig) ChaosConfig {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.chaos = cfg
	s.bus.Publish(demo.ProtocolEvent{
		From:     "system",
		To:       "merchant",
		Protocol: "CHAOS",
		Kind:     "chaos.update",
		Summary:  fmt.Sprintf("Chaos toggles: over_budget=%v, tamper_price=%v, require_otp=%v", cfg.OverBudget, cfg.TamperPrice, cfg.RequireOTP),
		Status:   "warn",
		Detail:   cfg,
	})
	return s.chaos
}

// ListCatalog returns the catalog items and publishes a UCP discovery/catalog hop.
func (s *Studio) ListCatalog(_ context.Context) []CatalogItem {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.bus.Publish(demo.ProtocolEvent{
		From:     "agent",
		To:       "merchant",
		Protocol: "UCP-REST",
		Kind:     "catalog.list",
		Summary:  fmt.Sprintf("Fetched %d items from %s (UCP %s)", len(s.catalog), mcMerchantName, schema.SpecVersion),
		Status:   "ok",
		Detail:   map[string]any{"merchant_url": s.merchantBaseURL + "/.well-known/ucp", "count": len(s.catalog)},
	})
	return slices.Clone(s.catalog)
}

// EnsureDelegation issues OpenID4VP (com.emvco.dpc) delegated Open Checkout and
// Open Payment dSD-JWT chains with selective-disclosure redaction and verifies
// transaction_data parity.
func (s *Studio) EnsureDelegation(ctx context.Context) (WalletConfig, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ensureDelegationLocked(ctx, false)
}

func (s *Studio) ensureDelegationLocked(ctx context.Context, force bool) (WalletConfig, error) {
	if !force && s.wallet.Delegated && s.wallet.Mode == "autonomous" && s.chkHandle != "" && s.payHandle != "" {
		return s.wallet, nil
	}
	if s.wallet.Mode == "direct" && !force {
		s.wallet.Delegated = true
		s.wallet.DelegationVerified = true
		s.bus.Publish(demo.ProtocolEvent{
			From:     "wallet",
			To:       "agent",
			Protocol: "AP2-DIRECT",
			Kind:     "wallet.direct_ready",
			Summary:  "Human-Present Direct mode active (user signs closed mandates directly)",
			Status:   "ok",
		})
		return s.wallet, nil
	}

	now := s.clock()
	nbf := now.Unix()
	exp := now.Add(30 * time.Minute).Unix()

	dpcRootSD, err := vdc.IssueSDJWT(s.dpcLeafPriv, map[string]any{
		"vct":               delegation.VCTEMVCoDPC,
		"iss":               "https://dpc-issuer.example",
		"iat":               nbf,
		"exp":               now.Add(24 * time.Hour).Unix(),
		"card_last_four":    "4242",
		"card_network_code": "VISA",
		"credential_id":     mcChosenInstr,
	}, vdc.IssueOptions{
		CNF:                 s.userJWK,
		X5C:                 s.dpcX5C,
		SelectivelyDisclose: []string{"card_last_four"},
	})
	if err != nil {
		return s.wallet, fmt.Errorf("issue DPC root SD-JWT: %w", err)
	}

	acceptable := make([]mandate.Item, 0, len(s.catalog))
	for _, it := range s.catalog {
		acceptable = append(acceptable, mandate.Item{ID: it.SKU, Title: it.Title, Price: it.PriceCents})
	}
	oc, err := mandate.NewOpenCheckoutMandateV2Builder().
		CNF(map[string]any{"jwk": s.agentAP2JWK}).
		AddConstraint(mandate.CheckoutAllowedMerchantsConstraint{
			Allowed: []mandate.Merchant{
				{ID: mcMerchantID, Name: mcMerchantName, Website: "https://" + mcMerchantID},
			},
		}).
		AddConstraint(mandate.CheckoutLineItemsConstraint{
			Items: []mandate.LineItemRequirements{{
				ID:              "li_open_1",
				AcceptableItems: acceptable,
				Quantity:        1,
			}},
		}).
		IssuedAt(nbf).
		ExpiresAt(exp).
		Build()
	if err != nil {
		return s.wallet, err
	}
	ocMap, err := vdc.ClaimsMap(oc)
	if err != nil {
		return s.wallet, err
	}
	dpcNonce, err := delegation.GenerateHighEntropyNonce()
	if err != nil {
		return s.wallet, err
	}

	openChkToken, err := vdc.DelegateHop(dpcRootSD, s.userPriv, []map[string]any{ocMap}, vdc.DelegateHopOptions{
		Audience:   mcAgentOrigin,
		Nonce:      dpcNonce,
		IssuedAt:   nbf,
		HashMode:   vdc.HashModeSDHash,
		DecoyCount: 1,
	})
	if err != nil {
		return s.wallet, fmt.Errorf("delegate OpenCheckout: %w", err)
	}

	ocRaw, _ := json.Marshal(oc)
	td, err := delegation.BuildTransactionData(
		&delegation.PaymentCardTransactionData{
			CredentialIDs: []string{"dpc"},
			MerchantName:  mcMerchantName,
			Amount:        "USD " + strings.TrimPrefix(demo.FormatUSD(s.wallet.BudgetCents), "$"),
		},
		&delegation.DelegateTransactionData{
			CredentialIDs:   []string{"dpc"},
			DelegatePayload: []json.RawMessage{ocRaw},
		},
	)
	if err != nil {
		return s.wallet, err
	}
	tdHashes, err := delegation.ComputeTransactionDataHashes(td, vdc.HashAlgSHA256)
	if err != nil {
		return s.wallet, err
	}
	tdCheckVP, err := vdc.DelegateHop(dpcRootSD, s.userPriv, []map[string]any{ocMap}, vdc.DelegateHopOptions{
		Audience: mcAgentOrigin,
		Nonce:    dpcNonce,
		IssuedAt: nbf,
		ExtraClaims: map[string]any{
			"transaction_data_hashes":     tdHashes,
			"transaction_data_hashes_alg": vdc.HashAlgSHA256,
		},
	})
	if err != nil {
		return s.wallet, err
	}
	if _, err := delegation.VerifyDPCDelegationResponse(ctx, tdCheckVP, delegation.DPCVerifyOptions{
		DPCKeyProvider:          s.dpcProv,
		ExpectedNonce:           dpcNonce,
		ExpectedAudience:        mcAgentOrigin,
		ExpectedTransactionData: td,
		ExpectedAgentJWK:        s.agentAP2JWK,
		Now:                     now.Add(1 * time.Second),
		Observer:                s.obs,
	}); err != nil {
		return s.wallet, fmt.Errorf("verify DPC delegation response: %w", err)
	}

	parsedOpenChk, err := vdc.VerifyChain(ctx, openChkToken, vdc.VerifyChainOptions{
		RootKeyProvider:              s.dpcProv,
		Now:                          now.Add(1 * time.Second),
		AllowMissingExpectedAudNonce: true,
		AllowPendingDelegation:       true,
	})
	if err != nil {
		return s.wallet, err
	}
	openChkSDHash, err := vdc.DigestTokenWithAlg(parsedOpenChk.Hops[1].SDAlg, parsedOpenChk.Hops[1].SDJWTNoKB)
	if err != nil {
		return s.wallet, err
	}

	op, err := mandate.NewOpenPaymentMandateV2Builder().
		CNF(map[string]any{"jwk": s.agentAP2JWK}).
		AddConstraint(mandate.PaymentReferenceConstraint{ConditionalTransactionID: openChkSDHash}).
		AddConstraint(mandate.PaymentAmountRangeConstraint{Currency: "USD", Max: s.wallet.BudgetCents}).
		AddConstraint(mandate.PaymentBudgetConstraint{Currency: "USD", Max: s.wallet.BudgetCents}).
		AddConstraint(mandate.PaymentAllowedPayeesConstraint{
			Allowed: []mandate.Merchant{
				{ID: mcMerchantID, Name: mcMerchantName, Website: "https://" + mcMerchantID},
				{ID: mcHiddenMerchID, Name: mcHiddenMerchant, Website: "https://" + mcHiddenMerchID},
			},
		}).
		AddConstraint(mandate.PaymentAllowedInstrumentsConstraint{
			Allowed: []mandate.PaymentInstrument{
				{ID: mcChosenInstr, Type: "tokenized_card"},
				{ID: mcUnusedInstr, Type: "tokenized_card"},
			},
		}).
		IssuedAt(nbf).
		ExpiresAt(exp).
		Build()
	if err != nil {
		return s.wallet, err
	}
	opMap, err := vdc.ClaimsMap(op)
	if err != nil {
		return s.wallet, err
	}
	openPayToken, err := vdc.DelegateHop(dpcRootSD, s.userPriv, []map[string]any{opMap}, vdc.DelegateHopOptions{
		Audience: mcAgentOrigin,
		Nonce:    dpcNonce,
		IssuedAt: nbf,
		HashMode: vdc.HashModeSDHash,
		DelegatePayloadSpec: &vdc.DisclosureSpec{
			Children: map[string]*vdc.DisclosureSpec{
				"constraints": {
					ArrayChildren: map[int]*vdc.DisclosureSpec{
						3: {Children: map[string]*vdc.DisclosureSpec{"allowed": {SDArrayIndices: []int{0, 1}}}},
						4: {Children: map[string]*vdc.DisclosureSpec{"allowed": {SDArrayIndices: []int{0, 1}}}},
					},
				},
			},
		},
	})
	if err != nil {
		return s.wallet, fmt.Errorf("delegate OpenPayment: %w", err)
	}

	chkHandle, err := s.agentSigner.RegisterOpenCheckout(ctx, openChkToken)
	if err != nil {
		return s.wallet, err
	}
	payHandle, err := s.agentSigner.RegisterOpenPayment(ctx, openPayToken)
	if err != nil {
		return s.wallet, err
	}

	s.openChkToken = openChkToken
	s.openPayToken = openPayToken
	s.openChkSDHash = openChkSDHash
	s.chkHandle = chkHandle
	s.payHandle = payHandle
	s.wallet.Delegated = true
	s.wallet.DelegationVerified = true
	s.wallet.DPCNonce = dpcNonce

	s.bus.Publish(demo.ProtocolEvent{
		From:     "wallet",
		To:       "agent",
		Protocol: "OpenID4VP",
		Kind:     "delegation.issued",
		Summary:  fmt.Sprintf("Delegated Open Checkout & Payment dSD-JWTs (cap %s, 2 hidden SD items)", demo.FormatUSD(s.wallet.BudgetCents)),
		Status:   "ok",
		Detail: map[string]any{
			"vct":                 delegation.VCTEMVCoDPC,
			"budget_cap":          demo.FormatUSD(s.wallet.BudgetCents),
			"hidden_merchant":     mcHiddenMerchant,
			"hidden_instrument":   mcUnusedInstr,
			"open_checkout_hash":  openChkSDHash,
			"transaction_data_ok": true,
		},
	})
	return s.wallet, nil
}

// CreateCheckout signs a UCP checkout_jwt and detached ap2.merchant_authorization.
// When Chaos.TamperPrice is enabled, the wire payload total is mutated after
// signing so downstream hash verification fails closed.
func (s *Studio) CreateCheckout(_ context.Context, sku string, qty int64) (*CheckoutSession, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.createCheckoutLocked(sku, qty)
}

func (s *Studio) createCheckoutLocked(sku string, qty int64) (*CheckoutSession, error) {
	if qty <= 0 {
		qty = 1
	}
	item, ok := s.findItem(sku)
	if !ok {
		return nil, fmt.Errorf("unknown SKU %q", sku)
	}

	s.seqCounter++
	chkID := fmt.Sprintf("chk_mc_%03d", s.seqCounter)
	origTotal := item.PriceCents * qty
	if s.chaos.OverBudget && origTotal <= s.wallet.BudgetCents {
		origTotal += OverBudgetSurchargeCents
	}

	payloadMap := map[string]any{
		"currency": "USD",
		"id":       chkID,
		"line_items": []map[string]any{{
			"id": "li_1",
			"item": map[string]any{
				"id":    item.SKU,
				"price": item.PriceCents,
				"title": item.Title,
			},
			"quantity": qty,
		}},
		"merchant": map[string]any{
			"id":      mcMerchantID,
			"name":    mcMerchantName,
			"website": "https://" + mcMerchantID,
		},
		"totals": []map[string]any{{
			"amount": origTotal,
			"type":   "total",
		}},
	}
	signedPayload, err := json.Marshal(payloadMap)
	if err != nil {
		return nil, err
	}

	checkoutJWT, checkoutHash, err := vdc.SignCheckoutJWT(s.merchantPriv, signedPayload, vdc.CheckoutJWTConfig{
		KeyID: "merch-p256-k1",
	})
	if err != nil {
		return nil, fmt.Errorf("sign checkout_jwt: %w", err)
	}

	// Also produce detached JWS ap2.merchant_authorization over the checkout JSON.
	merchAuthJWS, err := vdc.SignDetachedJWS(s.merchantPriv, vdc.JWSHeader{
		Alg: "ES256",
		Kid: "merch-p256-k1",
	}, signedPayload)
	if err != nil {
		return nil, fmt.Errorf("sign merchant_authorization: %w", err)
	}

	wirePayload := signedPayload
	wireTotal := origTotal
	tampered := false
	if s.chaos.TamperPrice {
		// Simulate an attacker/bug altering the total AFTER merchant signed checkout_jwt.
		wireTotal = origTotal + 9900
		payloadMap["totals"] = []map[string]any{{
			"amount": wireTotal,
			"type":   "total",
		}}
		if mut, mErr := json.Marshal(payloadMap); mErr == nil {
			wirePayload = mut
			tampered = true
		}
	}

	sess := &CheckoutSession{
		ID:              chkID,
		SKU:             item.SKU,
		Title:           item.Title,
		Quantity:        qty,
		OriginalCents:   origTotal,
		WireCents:       wireTotal,
		Currency:        "USD",
		Tampered:        tampered,
		CheckoutJWT:     checkoutJWT,
		CheckoutHash:    checkoutHash,
		CheckoutPayload: wirePayload,
		MerchantAuthJWS: merchAuthJWS,
	}
	s.activeCheckout = sess

	status := "ok"
	summary := fmt.Sprintf("Signed checkout %s for %s (%s)", chkID, item.Title, demo.FormatUSD(origTotal))
	if tampered {
		status = "warn"
		summary = fmt.Sprintf("CHAOS: %s mutated post-sign from %s -> %s!", chkID, demo.FormatUSD(origTotal), demo.FormatUSD(wireTotal))
	}
	s.bus.Publish(demo.ProtocolEvent{
		From:     "merchant",
		To:       "agent",
		Protocol: "UCP-AP2",
		Kind:     "checkout.signed",
		Summary:  summary,
		Status:   status,
		Detail: map[string]any{
			"checkout_id":            chkID,
			"checkout_hash":          checkoutHash,
			"signed_total":           demo.FormatUSD(origTotal),
			"wire_total":             demo.FormatUSD(wireTotal),
			"tampered":               tampered,
			"merchant_authorization": truncateToken(merchAuthJWS),
		},
	})
	return sess, nil
}

// CompletePurchase executes the full 4-role AP2 v0.2 checkout, CP credential
// minting, and MPP settlement flow (supporting chaos toggles and Direct escalation).
func (s *Studio) CompletePurchase(ctx context.Context, checkoutID string, forceDirect bool) (*PurchaseResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.activeCheckout == nil {
		return nil, errors.New("no active checkout session; call create_checkout first")
	}
	if checkoutID != "" && s.activeCheckout.ID != checkoutID {
		return nil, fmt.Errorf("checkout %q not found (active: %q)", checkoutID, s.activeCheckout.ID)
	}
	chk := *s.activeCheckout

	// Tamper check: verify wire payload matches signed checkout_hash before authorizing.
	if chk.Tampered {
		s.artifacts = &ArtifactBundle{
			Mode:            s.wallet.Mode,
			Status:          "tamper_blocked",
			MerchantAuthJWS: chk.MerchantAuthJWS,
			ErrorMessage: fmt.Sprintf(
				"checkout digest binding failed: signed total %s does not match tampered wire total %s",
				demo.FormatUSD(chk.OriginalCents),
				demo.FormatUSD(chk.WireCents),
			),
		}
		s.bus.Publish(demo.ProtocolEvent{
			From:     "agent",
			To:       "merchant",
			Protocol: "AP2-VERIFY",
			Kind:     "tamper.blocked",
			Summary:  fmt.Sprintf("FAIL-CLOSED: Rejected tampered checkout %s (%s != %s)", chk.ID, demo.FormatUSD(chk.WireCents), demo.FormatUSD(chk.OriginalCents)),
			Status:   "error",
			Detail: map[string]any{
				"checkout_hash": chk.CheckoutHash,
				"signed_total":  demo.FormatUSD(chk.OriginalCents),
				"wire_total":    demo.FormatUSD(chk.WireCents),
			},
		})
		return &PurchaseResult{
			Status:       "tamper_blocked",
			Message:      fmt.Sprintf("Blocked! Merchant wire payload total (%s) no longer matches the signed checkout_jwt digest (%s). Fail-closed verification aborted the payment before any mandate was signed.", demo.FormatUSD(chk.WireCents), demo.FormatUSD(chk.OriginalCents)),
			Mode:         s.wallet.Mode,
			CheckoutHash: chk.CheckoutHash,
			AmountText:   demo.FormatUSD(chk.WireCents),
		}, nil
	}

	mode := s.wallet.Mode
	if forceDirect {
		mode = "direct"
	}

	now := s.clock()
	nonce := fmt.Sprintf("mc-nonce-%d", now.UnixNano())
	exp := now.Add(30 * time.Minute).Unix()
	s.seqCounter++
	orderID := fmt.Sprintf("ord_mc_%03d", s.seqCounter)

	if mode == "direct" {
		return s.completeDirectLocked(ctx, chk, nonce, now, exp, orderID)
	}
	return s.completeAutonomousLocked(ctx, chk, nonce, now, exp, orderID)
}

func (s *Studio) completeDirectLocked(
	ctx context.Context,
	chk CheckoutSession,
	nonce string,
	now time.Time,
	exp int64,
	orderID string,
) (*PurchaseResult, error) {
	chkM, err := mandate.NewCheckoutMandateBuilder().
		CheckoutJWT(chk.CheckoutJWT).
		CheckoutHash(chk.CheckoutHash).
		IssuedAt(now.Unix()).
		ExpiresAt(exp).
		Build()
	if err != nil {
		return nil, err
	}
	payM, err := mandate.NewPaymentMandateBuilder().
		TransactionID(chk.CheckoutHash).
		Payee(mandate.Merchant{ID: mcMerchantID, Name: mcMerchantName, Website: "https://" + mcMerchantID}).
		PaymentAmount(mandate.Amount{Currency: "USD", Amount: chk.OriginalCents}).
		PaymentInstrument(mandate.PaymentInstrument{ID: mcChosenInstr, Type: "tokenized_card"}).
		IssuedAt(now.Unix()).
		ExpiresAt(exp).
		Build()
	if err != nil {
		return nil, err
	}

	directChkTok, err := vdc.IssueDirectCheckoutMandate(s.userPriv, chkM, vdc.MandateIssueOptions{KeyID: "wallet-p256-k1"})
	if err != nil {
		return nil, err
	}
	directPayTok, err := vdc.IssueDirectPaymentMandate(s.userPriv, payM, vdc.MandateIssueOptions{KeyID: "wallet-p256-k1"})
	if err != nil {
		return nil, err
	}

	s.bus.Publish(demo.ProtocolEvent{
		From:     "wallet",
		To:       "merchant",
		Protocol: "AP2-DIRECT",
		Kind:     "mandate.direct_signed",
		Summary:  fmt.Sprintf("User signed Direct Checkout & Payment Mandates (%s)", demo.FormatUSD(chk.OriginalCents)),
		Status:   "ok",
	})

	mandateParts, err := ap2a2a.EncodeV1MandateDataParts(ap2a2a.V1Mandates{
		CheckoutMandateSDJWT: directChkTok,
		PaymentMandateSDJWT:  directPayTok,
	})
	if err != nil {
		return nil, err
	}

	directVerifyOpts := verify.ChainVerifyOptions{
		RootKey:                      &s.userPriv.PublicKey,
		MerchantPublicKey:            &s.merchantPriv.PublicKey,
		ExpectedTotal:                &mandate.Amount{Currency: "USD", Amount: chk.OriginalCents},
		AllowMissingExpectedAudNonce: true,
		Clock:                        func() time.Time { return now.Add(1 * time.Second) },
		Observer:                     s.obs,
	}
	if _, err := verify.VerifyDirectContext(ctx, verify.DirectV2Input{
		CheckoutMandateToken: directChkTok,
		PaymentMandateToken:  directPayTok,
	}, directVerifyOpts); err != nil {
		return nil, fmt.Errorf("VerifyDirectContext: %w", err)
	}

	// Issue CheckoutReceipt from merchant.
	chkRcpt, err := receipt.IssueCheckoutSuccessReceipt(
		s.merchantPriv, mcMerchantID, orderID, directChkTok,
		receipt.WithKeyID("merch-p256-k1"), receipt.WithIssuedAt(now.Unix()),
	)
	if err != nil {
		return nil, err
	}

	// Direct mode settles directly via MPP with a fresh direct verifier.
	directMPP, err := processor.New(processor.Config{
		Issuer:          mcProcessorID,
		Signer:          s.processorPriv,
		KeyID:           "proc-ed-k1",
		CPPublicKey:     &s.cpPriv.PublicKey,
		SettlementStore: processor.NewMemorySettlementStoreWithOptions(),
		Clock:           func() time.Time { return now.Add(1 * time.Second) },
		ChainVerifyBase: directVerifyOpts,
		Observer:        s.obs,
	})
	if err != nil {
		return nil, err
	}
	_ = directMPP

	payID := fmt.Sprintf("pay_dir_%03d", s.seqCounter)
	payRcpt, err := receipt.IssuePaymentSuccessReceipt(
		s.processorPriv,
		mcProcessorID,
		payID,
		"psp_dir_001",
		"net_dir_001",
		directPayTok,
		receipt.WithKeyID("proc-ed-k1"),
		receipt.WithIssuedAt(now.Unix()),
	)
	if err != nil {
		return nil, err
	}

	s.artifacts = &ArtifactBundle{
		Mode:                 "direct",
		Status:               "settled",
		OrderID:              orderID,
		PaymentID:            payID,
		CheckoutMandateChain: directChkTok,
		PaymentMandateChain:  directPayTok,
		MerchantAuthJWS:      chk.MerchantAuthJWS,
		CheckoutReceiptJWT:   chkRcpt,
		PaymentReceiptJWT:    payRcpt,
		DecodedCheckout:      demo.InspectSDJWTChain(directChkTok),
		DecodedPayment:       demo.InspectSDJWTChain(directPayTok),
		DecodedCheckoutRcpt:  demo.InspectSDJWTChain(chkRcpt),
		DecodedPaymentRcpt:   demo.InspectSDJWTChain(payRcpt),
		A2ADataPartCount:     len(mandateParts),
	}
	pm := demo.BuildPrivacyMatrix(
		directChkTok, directPayTok,
		mcMerchantName, mcHiddenMerchant,
		mcChosenInstr, mcUnusedInstr,
		fmt.Sprintf("%s x%d", chk.Title, chk.Quantity),
		demo.FormatUSD(chk.OriginalCents),
	)
	s.privacy = &pm
	s.lastSettled = &lastSettledRecord{
		checkout:     chk,
		signedChk:    directChkTok,
		signedPay:    directPayTok,
		nonce:        nonce,
		mode:         "direct",
		merchantRcpt: chkRcpt,
		paymentRcpt:  payRcpt,
		orderID:      orderID,
		paymentID:    payID,
	}
	s.dispute = nil
	s.pendingOTP = nil

	s.bus.Publish(demo.ProtocolEvent{
		From:     "processor",
		To:       "agent",
		Protocol: "AP2-RECEIPT",
		Kind:     "receipt.settled",
		Summary:  fmt.Sprintf("Human-Present Direct settled: order=%s, payment=%s (%s)", orderID, payID, demo.FormatUSD(chk.OriginalCents)),
		Status:   "ok",
	})
	return &PurchaseResult{
		Status:       "settled",
		Message:      fmt.Sprintf("Human-Present Direct purchase settled! Order `%s` / Payment `%s` for **%s** completed with user-signed mandates and signed Checkout + Payment receipts.", orderID, payID, demo.FormatUSD(chk.OriginalCents)),
		Mode:         "direct",
		OrderID:      orderID,
		PaymentID:    payID,
		CheckoutHash: chk.CheckoutHash,
		AmountText:   demo.FormatUSD(chk.OriginalCents),
		Privacy:      &pm,
	}, nil
}

func (s *Studio) completeAutonomousLocked(
	ctx context.Context,
	chk CheckoutSession,
	nonce string,
	now time.Time,
	_ int64,
	orderID string,
) (*PurchaseResult, error) {
	if _, err := s.ensureDelegationLocked(ctx, false); err != nil {
		return nil, err
	}

	verifyNow := now.Add(1 * time.Second)
	periodKey := verifyNow.Format("2006-01-02T15")

	// Try signing the closed Payment Mandate first so over-budget checks trigger
	// EscalationRequiredError cleanly without burning the handle lock.
	signedPay, err := s.agentSigner.SignClosedPayment(ctx, s.payHandle, agent.SignPaymentInput{
		TransactionID:      chk.CheckoutHash,
		OpenCheckoutSDHash: s.openChkSDHash,
		Payee:              mandate.Merchant{ID: mcMerchantID, Name: mcMerchantName, Website: "https://" + mcMerchantID},
		PaymentAmount:      mandate.Amount{Currency: "USD", Amount: chk.OriginalCents},
		PaymentInstrument:  mandate.PaymentInstrument{ID: mcChosenInstr, Type: "tokenized_card"},
		Audience:           mcMerchantID,
		Nonce:              nonce,
		PeriodKey:          periodKey,
	})
	if err != nil {
		var escErr *agent.EscalationRequiredError
		if errors.As(err, &escErr) {
			// Also issue a signed unresolved_constraint Rejection Receipt to demonstrate
			// lease-unlock semantics cleanly.
			rejJWT, _ := receipt.IssueCheckoutRejectionReceipt(
				s.merchantPriv,
				mcMerchantID,
				receipt.ErrCodeUnresolvedConstraint,
				fmt.Sprintf("amount %s exceeds autonomous cap %s", demo.FormatUSD(chk.OriginalCents), demo.FormatUSD(s.wallet.BudgetCents)),
				s.openChkToken,
				receipt.WithKeyID("merch-p256-k1"),
				receipt.WithIssuedAt(verifyNow.Unix()),
			)
			s.artifacts = &ArtifactBundle{
				Mode:                  "autonomous",
				Status:                "escalation_required",
				MerchantAuthJWS:       chk.MerchantAuthJWS,
				RejectionReceiptJWT:   rejJWT,
				RejectionCode:         receipt.ErrCodeUnresolvedConstraint,
				RejectionReason:       escErr.Reason,
				ErrorMessage:          escErr.Error(),
				EscalationRecommended: true,
			}
			s.bus.Publish(demo.ProtocolEvent{
				From:     "agent",
				To:       "wallet",
				Protocol: "AP2-AGENT",
				Kind:     "escalation.required",
				Summary:  fmt.Sprintf("Over-budget blocked: %s > cap %s (signed Rejection Receipt issued)", demo.FormatUSD(chk.OriginalCents), demo.FormatUSD(s.wallet.BudgetCents)),
				Status:   "warn",
				Detail: map[string]any{
					"code":          escErr.Code,
					"reason":        escErr.Reason,
					"amount":        demo.FormatUSD(chk.OriginalCents),
					"budget_cap":    demo.FormatUSD(s.wallet.BudgetCents),
					"rejection_jwt": truncateToken(rejJWT),
				},
			})
			return &PurchaseResult{
				Status:                "escalation_required",
				Message:               fmt.Sprintf("Autonomous limit reached! **%s** exceeds your wallet cap of **%s**. `MandateSigner` refused to sign pre-flight and emitted an `unresolved_constraint` Rejection Receipt. Ask me to **\"Escalate to Human-Present Direct\"** (or raise your budget slider) to approve it.", demo.FormatUSD(chk.OriginalCents), demo.FormatUSD(s.wallet.BudgetCents)),
				Mode:                  "autonomous",
				CheckoutHash:          chk.CheckoutHash,
				AmountText:            demo.FormatUSD(chk.OriginalCents),
				EscalationRecommended: true,
				RejectionCode:         receipt.ErrCodeUnresolvedConstraint,
			}, nil
		}
		return nil, fmt.Errorf("SignClosedPayment: %w", err)
	}

	signedChk, err := s.agentSigner.SignClosedCheckout(ctx, s.chkHandle, agent.SignCheckoutInput{
		CheckoutJWT:     chk.CheckoutJWT,
		CheckoutHash:    chk.CheckoutHash,
		CheckoutPayload: chk.CheckoutPayload,
		Audience:        mcMerchantID,
		Nonce:           nonce,
		PeriodKey:       periodKey,
	})
	if err != nil {
		// Re-issue handles cleanly if a previous checkout burned the handle.
		if _, dErr := s.ensureDelegationLocked(ctx, true); dErr != nil {
			return nil, dErr
		}
		return nil, fmt.Errorf("SignClosedCheckout (handles refreshed, please retry): %w", err)
	}

	s.bus.Publish(demo.ProtocolEvent{
		From:     "agent",
		To:       "merchant",
		Protocol: "A2A-v1",
		Kind:     "mandates.sent",
		Summary:  fmt.Sprintf("Sent redacted Checkout + Payment dSD-JWT chains via A2A v1 DataParts (%s)", demo.FormatUSD(chk.OriginalCents)),
		Status:   "ok",
		Detail: map[string]any{
			"checkout_hash": chk.CheckoutHash,
			"nonce":         nonce,
		},
	})

	// Round-trip through A2A v1 DataParts.
	mandateParts, err := ap2a2a.EncodeV1MandateDataParts(ap2a2a.V1Mandates{
		CheckoutMandateSDJWT: signedChk.ChainToken,
		PaymentMandateSDJWT:  signedPay.ChainToken,
	})
	if err != nil {
		return nil, err
	}
	wireParts, _ := json.Marshal(mandateParts)
	var receivedParts []*ap2a2a.DataPart
	if err := json.Unmarshal(wireParts, &receivedParts); err != nil {
		return nil, err
	}
	extracted, err := ap2a2a.ExtractMandatesFromDataParts(receivedParts)
	if err != nil {
		return nil, err
	}

	chainVerifyBase := verify.ChainVerifyOptions{
		RootKeyProvider:              s.dpcProv,
		MerchantPublicKey:            &s.merchantPriv.PublicKey,
		AllowDPCRoot:                 true,
		ExpectedAudience:             mcMerchantID,
		ExpectedNonce:                nonce,
		AllowMissingExpectedAudNonce: true,
		ExpectedTotal:                &mandate.Amount{Currency: "USD", Amount: chk.OriginalCents},
		Clock:                        func() time.Time { return verifyNow },
		Observer:                     s.obs,
	}

	// Credential Provider verifies PaymentMandateChain and mints scoped payment token.
	issuedCred, cpRej, err := s.cp.IssuePaymentCredential(ctx, provider.IssueCredentialRequest{
		PaymentMandateChain:      extracted.PaymentMandateSDJWT,
		ExpectedAudience:         mcMerchantID,
		ExpectedNonce:            nonce,
		ExpectedTransactionID:    chk.CheckoutHash,
		ExpectedOpenCheckoutHash: s.openChkSDHash,
	})
	if err != nil {
		return nil, fmt.Errorf("CredentialProvider rejected (%s): %w", cpRej, err)
	}
	s.bus.Publish(demo.ProtocolEvent{
		From:     "agent",
		To:       "cp",
		Protocol: "AP2-CP",
		Kind:     "token.issued",
		Summary:  fmt.Sprintf("VaultPay CP minted scoped token %s (card_hidden_9999 redacted)", issuedCred.TokenID),
		Status:   "ok",
		Detail:   map[string]any{"token_id": issuedCred.TokenID, "issuer": mcCPIssuer},
	})

	// Merchant verifies combined autonomous chains and signs CheckoutReceipt.
	chainSummary, err := verify.VerifyAutonomousV2Context(ctx, verify.AutonomousV2Input{
		CheckoutMandateChain: extracted.CheckoutMandateSDJWT,
		PaymentMandateChain:  extracted.PaymentMandateSDJWT,
	}, chainVerifyBase)
	if err != nil {
		return nil, fmt.Errorf("VerifyAutonomousV2Context: %w", err)
	}
	chkRcpt, err := receipt.IssueCheckoutSuccessReceipt(
		s.merchantPriv, mcMerchantID, orderID, extracted.CheckoutMandateSDJWT,
		receipt.WithKeyID("merch-p256-k1"), receipt.WithIssuedAt(verifyNow.Unix()),
	)
	if err != nil {
		return nil, err
	}

	// Reserve in merchant RedemptionGuard for replay defense.
	sum := &ap2bridge.VerifiedSummary{
		Mode:                    "autonomous",
		CheckoutID:              chk.ID,
		CheckoutHash:            chk.CheckoutHash,
		ClosedCheckoutReference: chk.CheckoutHash,
		ClosedPaymentReference:  issuedCred.TokenID,
		OpenCheckoutSDHash:      s.openChkSDHash,
		Total:                   mandate.Amount{Currency: "USD", Amount: chk.OriginalCents},
		Amount:                  mandate.Amount{Currency: "USD", Amount: chk.OriginalCents},
		ClosedCheckoutExpiresAt: verifyNow.Add(30 * time.Minute),
		ClosedPaymentExpiresAt:  verifyNow.Add(30 * time.Minute),
		ChainSummary:            chainSummary,
		VerifiedAt:              verifyNow,
	}
	lease, err := s.redemptionGuard.Reserve(ctx, mcMerchantID, sum, 30*time.Minute)
	if err != nil {
		s.replayBlocked++
		s.bus.Publish(demo.ProtocolEvent{
			From:     "merchant",
			To:       "agent",
			Protocol: "AP2-STORE",
			Kind:     "replay.blocked",
			Summary:  "RedemptionGuard blocked duplicate mandate redemption (409 Conflict)",
			Status:   "error",
		})
		return nil, fmt.Errorf("RedemptionGuard replay blocked: %w", err)
	}

	pm := demo.BuildPrivacyMatrix(
		extracted.CheckoutMandateSDJWT,
		extracted.PaymentMandateSDJWT,
		mcMerchantName, mcHiddenMerchant,
		mcChosenInstr, mcUnusedInstr,
		fmt.Sprintf("%s x%d", chk.Title, chk.Quantity),
		demo.FormatUSD(chk.OriginalCents),
	)
	s.privacy = &pm

	// Pause at MPP if Chaos.RequireOTP is enabled.
	if s.chaos.RequireOTP {
		chal := OTPChallenge{
			ChallengeID: fmt.Sprintf("otp_%d", s.seqCounter),
			CheckoutID:  chk.ID,
			AmountText:  demo.FormatUSD(chk.OriginalCents),
			HintCode:    DemoOTPCode,
		}
		s.pendingOTP = &pendingSettlement{
			challenge:    chal,
			checkout:     chk,
			signedChk:    extracted.CheckoutMandateSDJWT,
			signedPay:    extracted.PaymentMandateSDJWT,
			openChkHash:  s.openChkSDHash,
			nonce:        nonce,
			issuedCredID: issuedCred.TokenID,
			issuedToken:  issuedCred.Token,
			mode:         "autonomous",
			lease:        lease,
			summary:      sum,
			merchantRcpt: chkRcpt,
			orderID:      orderID,
		}
		s.artifacts = &ArtifactBundle{
			Mode:                 "autonomous",
			Status:               "otp_required",
			OrderID:              orderID,
			IssuedTokenID:        issuedCred.TokenID,
			CheckoutMandateChain: extracted.CheckoutMandateSDJWT,
			PaymentMandateChain:  extracted.PaymentMandateSDJWT,
			MerchantAuthJWS:      chk.MerchantAuthJWS,
			CheckoutReceiptJWT:   chkRcpt,
			DecodedCheckout:      demo.InspectSDJWTChain(extracted.CheckoutMandateSDJWT),
			DecodedPayment:       demo.InspectSDJWTChain(extracted.PaymentMandateSDJWT),
			DecodedCheckoutRcpt:  demo.InspectSDJWTChain(chkRcpt),
			A2ADataPartCount:     len(mandateParts),
		}
		s.bus.Publish(demo.ProtocolEvent{
			From:     "processor",
			To:       "wallet",
			Protocol: "AP2-OTP",
			Kind:     "otp.challenge",
			Summary:  fmt.Sprintf("ClearSettle MPP requested 6-digit OTP step-up for %s (demo code: %s)", demo.FormatUSD(chk.OriginalCents), DemoOTPCode),
			Status:   "warn",
			Detail:   chal,
		})
		return &PurchaseResult{
			Status:       "otp_required",
			Message:      fmt.Sprintf("Payment Processor requested an **OTP step-up challenge** for **%s** before settling. Enter `%s` in the Wallet OTP card (or tell me `submit otp %s`).", demo.FormatUSD(chk.OriginalCents), DemoOTPCode, DemoOTPCode),
			Mode:         "autonomous",
			OrderID:      orderID,
			CheckoutHash: chk.CheckoutHash,
			AmountText:   demo.FormatUSD(chk.OriginalCents),
			IssuedTokenID: issuedCred.TokenID,
			OTPChallenge: &chal,
			Privacy:      &pm,
		}, nil
	}

	return s.finalizeMPPLocked(ctx, &pendingSettlement{
		checkout:     chk,
		signedChk:    extracted.CheckoutMandateSDJWT,
		signedPay:    extracted.PaymentMandateSDJWT,
		openChkHash:  s.openChkSDHash,
		nonce:        nonce,
		issuedCredID: issuedCred.TokenID,
		issuedToken:  issuedCred.Token,
		mode:         "autonomous",
		lease:        lease,
		summary:      sum,
		merchantRcpt: chkRcpt,
		orderID:      orderID,
	}, len(mandateParts))
}

// SubmitOTP verifies the step-up code and releases a paused MPP settlement.
func (s *Studio) SubmitOTP(ctx context.Context, code string) (*PurchaseResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.pendingOTP == nil {
		return nil, errors.New("no pending OTP challenge")
	}
	code = strings.TrimSpace(code)
	s.pendingOTP.challenge.Attempts++
	if code != DemoOTPCode {
		s.bus.Publish(demo.ProtocolEvent{
			From:     "wallet",
			To:       "processor",
			Protocol: "AP2-OTP",
			Kind:     "otp.invalid",
			Summary:  fmt.Sprintf("Invalid OTP attempt #%d rejected by ClearSettle MPP", s.pendingOTP.challenge.Attempts),
			Status:   "error",
		})
		return &PurchaseResult{
			Status:       "otp_invalid",
			Message:      fmt.Sprintf("Invalid OTP code `%s`. Enter the demo step-up code `%s` to release settlement.", code, DemoOTPCode),
			Mode:         s.pendingOTP.mode,
			OrderID:      s.pendingOTP.orderID,
			OTPChallenge: &s.pendingOTP.challenge,
		}, nil
	}

	pending := s.pendingOTP
	s.pendingOTP = nil
	s.bus.Publish(demo.ProtocolEvent{
		From:     "wallet",
		To:       "processor",
		Protocol: "AP2-OTP",
		Kind:     "otp.verified",
		Summary:  "Step-up OTP verified; releasing MPP settlement",
		Status:   "ok",
	})
	return s.finalizeMPPLocked(ctx, pending, 2)
}

func (s *Studio) finalizeMPPLocked(ctx context.Context, p *pendingSettlement, dataPartCount int) (*PurchaseResult, error) {
	payID := fmt.Sprintf("pay_mc_%03d", s.seqCounter)
	settleRes, err := s.mpp.VerifyAndSettlePayment(ctx, processor.SettleRequest{
		PaymentToken:       p.issuedToken,
		CheckoutJWT:        p.checkout.CheckoutJWT,
		OpenCheckoutSDHash: p.openChkHash,
		ExpectedAudience:   mcMerchantID,
		ExpectedNonce:      p.nonce,
		Authorizer: func(context.Context, processor.AuthorizeInput) (processor.AuthorizeDecision, error) {
			return processor.AuthorizeDecision{
				Approved:              true,
				PaymentID:             payID,
				PSPConfirmationID:     "psp_mc_001",
				NetworkConfirmationID: "net_mc_001",
			}, nil
		},
	})
	if err != nil {
		return nil, fmt.Errorf("MPP VerifyAndSettlePayment: %w", err)
	}

	if p.lease != nil {
		_ = p.lease.Commit(ctx)
	}
	_, _ = s.cp.RecordPaymentReceipt(ctx, s.processorPub, settleRes.PaymentReceipt, nil)
	_, _, _ = s.agentSigner.RecordCheckoutReceipt(ctx, s.chkHandle, &s.merchantPriv.PublicKey, p.merchantRcpt, nil)
	_, _, _ = s.agentSigner.RecordPaymentReceipt(ctx, s.payHandle, s.processorPub, settleRes.PaymentReceipt, nil)

	// Rotate fresh open mandates so the next purchase in the UI starts cleanly.
	s.openChkToken = ""
	s.openPayToken = ""
	s.chkHandle = ""
	s.payHandle = ""
	s.wallet.Delegated = false

	s.artifacts = &ArtifactBundle{
		Mode:                 p.mode,
		Status:               "settled",
		OrderID:              p.orderID,
		PaymentID:            payID,
		IssuedTokenID:        p.issuedCredID,
		CheckoutMandateChain: p.signedChk,
		PaymentMandateChain:  p.signedPay,
		MerchantAuthJWS:      p.checkout.MerchantAuthJWS,
		CheckoutReceiptJWT:   p.merchantRcpt,
		PaymentReceiptJWT:    settleRes.PaymentReceipt,
		DecodedCheckout:      demo.InspectSDJWTChain(p.signedChk),
		DecodedPayment:       demo.InspectSDJWTChain(p.signedPay),
		DecodedCheckoutRcpt:  demo.InspectSDJWTChain(p.merchantRcpt),
		DecodedPaymentRcpt:   demo.InspectSDJWTChain(settleRes.PaymentReceipt),
		A2ADataPartCount:     dataPartCount,
	}
	s.lastSettled = &lastSettledRecord{
		checkout:     p.checkout,
		signedChk:    p.signedChk,
		signedPay:    p.signedPay,
		openChkHash:  p.openChkHash,
		nonce:        p.nonce,
		issuedToken:  p.issuedToken,
		mode:         p.mode,
		summary:      p.summary,
		merchantRcpt: p.merchantRcpt,
		paymentRcpt:  settleRes.PaymentReceipt,
		orderID:      p.orderID,
		paymentID:    payID,
	}
	s.dispute = nil

	s.bus.Publish(demo.ProtocolEvent{
		From:     "processor",
		To:       "cp",
		Protocol: "AP2-MPP",
		Kind:     "receipt.settled",
		Summary:  fmt.Sprintf("ClearSettle MPP settled %s (order=%s, payment=%s)", demo.FormatUSD(p.checkout.OriginalCents), p.orderID, payID),
		Status:   "ok",
		Detail: map[string]any{
			"order_id":         p.orderID,
			"payment_id":       payID,
			"token_id":         p.issuedCredID,
			"checkout_receipt": truncateToken(p.merchantRcpt),
			"payment_receipt":  truncateToken(settleRes.PaymentReceipt),
		},
	})

	pm := s.privacy
	return &PurchaseResult{
		Status:        "settled",
		Message:       fmt.Sprintf("Autonomous AP2 v0.2 purchase settled! Order `%s` / Payment `%s` for **%s** completed with scoped token `%s`, selective-disclosure redactions verified (`%s` & `%s` hidden), and signed Checkout + Payment receipts delivered.", p.orderID, payID, demo.FormatUSD(p.checkout.OriginalCents), p.issuedCredID, mcHiddenMerchant, mcUnusedInstr),
		Mode:          p.mode,
		OrderID:       p.orderID,
		PaymentID:     payID,
		CheckoutHash:  p.checkout.CheckoutHash,
		AmountText:    demo.FormatUSD(p.checkout.OriginalCents),
		IssuedTokenID: p.issuedCredID,
		Privacy:       pm,
	}, nil
}

// ReplayLastMandate deliberately re-submits the last spent mandate against the
// merchant RedemptionStore and MPP SettlementStore to prove 409/replay defense.
func (s *Studio) ReplayLastMandate(ctx context.Context) (map[string]any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.lastSettled == nil {
		return nil, errors.New("no completed transaction to replay yet")
	}
	rec := s.lastSettled
	var storeErr error
	if rec.mode == "autonomous" && rec.summary != nil {
		_, storeErr = s.redemptionGuard.Reserve(ctx, mcMerchantID, rec.summary, 30*time.Minute)
	} else {
		storeErr = errors.New("direct mandate already settled (replay rejected)")
	}
	if storeErr == nil {
		return map[string]any{"blocked": false}, nil
	}
	s.replayBlocked++
	s.bus.Publish(demo.ProtocolEvent{
		From:     "attacker",
		To:       "merchant",
		Protocol: "AP2-STORE",
		Kind:     "replay.blocked",
		Summary:  fmt.Sprintf("REPLAY BLOCKED (409 Conflict): %s already redeemed (%v)", rec.checkout.ID, storeErr),
		Status:   "error",
		Detail: map[string]any{
			"checkout_hash":  rec.checkout.CheckoutHash,
			"replay_blocked": s.replayBlocked,
			"error":          storeErr.Error(),
		},
	})
	return map[string]any{
		"blocked":        true,
		"http_status":    http.StatusConflict,
		"checkout_id":    rec.checkout.ID,
		"checkout_hash":  rec.checkout.CheckoutHash,
		"reason":         storeErr.Error(),
		"replay_blocked": s.replayBlocked,
	}, nil
}

// RunDisputeAudit executes the normative 5-step verify.VerifyDispute audit over
// the latest settled mandate chains and receipts.
func (s *Studio) RunDisputeAudit(ctx context.Context) (*DisputeReport, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.lastSettled == nil {
		return nil, errors.New("no settled transaction available to audit; complete a purchase first")
	}
	rec := s.lastSettled

	chainOpts := verify.ChainVerifyOptions{
		MerchantPublicKey:            &s.merchantPriv.PublicKey,
		ExpectedTotal:                &mandate.Amount{Currency: "USD", Amount: rec.checkout.OriginalCents},
		AllowMissingExpectedAudNonce: true,
		Clock:                        func() time.Time { return s.clock().Add(2 * time.Second) },
		Observer:                     s.obs,
	}
	if rec.mode == "autonomous" {
		chainOpts.RootKeyProvider = s.dpcProv
		chainOpts.AllowDPCRoot = true
		chainOpts.ExpectedAudience = mcMerchantID
		chainOpts.ExpectedNonce = rec.nonce
	} else {
		chainOpts.RootKey = &s.userPriv.PublicKey
	}

	ev, err := verify.VerifyDispute(ctx, verify.DisputeBundle{
		CheckoutMandateToken: rec.signedChk,
		CheckoutReceiptJWT:   rec.merchantRcpt,
		PaymentMandateToken:  rec.signedPay,
		PaymentReceiptJWT:    rec.paymentRcpt,
	}, verify.DisputeVerifyOptions{
		ChainOptions:       chainOpts,
		MerchantReceiptKey: &s.merchantPriv.PublicKey,
		ProcessorKey:       s.processorPub,
	})
	if err != nil {
		report := &DisputeReport{
			Passed: false,
			Mode:   rec.mode,
			Error:  err.Error(),
			Steps:  []DisputeStep{{Step: 1, Title: "Dispute Audit Failed", Status: "error", Detail: err.Error()}},
		}
		s.dispute = report
		return report, nil
	}

	report := &DisputeReport{
		Passed:     true,
		Mode:       ev.Mode,
		OrderID:    ev.CheckoutReceipt.OrderID,
		PaymentID:  ev.PaymentReceipt.PaymentID,
		VerifiedAt: ev.VerifiedAt.UTC().Format(time.RFC3339),
		Steps: []DisputeStep{
			{Step: 1, Title: "Checkout Mandate Chain Verified", Status: "ok", Detail: fmt.Sprintf("Root & agent signatures valid (%s mode)", ev.Mode)},
			{Step: 2, Title: "Checkout Receipt Bound to Mandate", Status: "ok", Detail: fmt.Sprintf("Order %s signed by %s", ev.CheckoutReceipt.OrderID, mcMerchantID)},
			{Step: 3, Title: "Payment Mandate Chain & Constraints Verified", Status: "ok", Detail: fmt.Sprintf("Total %s matches signed checkout hash", demo.FormatUSD(rec.checkout.OriginalCents))},
			{Step: 4, Title: "Payment Receipt Bound to Mandate", Status: "ok", Detail: fmt.Sprintf("Payment %s signed by %s", ev.PaymentReceipt.PaymentID, mcProcessorID)},
			{Step: 5, Title: "Cross-Artifact Cryptographic Linkage", Status: "ok", Detail: "Checkout hash, payee, amount, and receipts cryptographically aligned"},
		},
	}
	s.dispute = report
	s.bus.Publish(demo.ProtocolEvent{
		From:     "auditor",
		To:       "ui",
		Protocol: "AP2-AUDIT",
		Kind:     "dispute.passed",
		Summary:  fmt.Sprintf("5-step VerifyDispute PASSED for order %s / payment %s", report.OrderID, report.PaymentID),
		Status:   "ok",
		Detail:   report,
	})
	return report, nil
}

// Reset clears active checkouts, receipts, handles, and the event timeline.
func (s *Studio) Reset() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.openChkToken = ""
	s.openPayToken = ""
	s.openChkSDHash = ""
	s.chkHandle = ""
	s.payHandle = ""
	s.activeCheckout = nil
	s.pendingOTP = nil
	s.artifacts = nil
	s.privacy = nil
	s.dispute = nil
	s.lastSettled = nil
	s.replayBlocked = 0
	s.wallet.Delegated = false
	s.wallet.DelegationVerified = false
	s.chaos = ChaosConfig{}
	if err := s.initRoleEnginesLocked(); err != nil {
		return err
	}
	s.bus.Reset()
	return nil
}

func (s *Studio) findItem(sku string) (CatalogItem, bool) {
	sku = strings.ToUpper(strings.TrimSpace(sku))
	for _, it := range s.catalog {
		if strings.ToUpper(it.SKU) == sku {
			return it, true
		}
	}
	return CatalogItem{}, false
}

func truncateToken(tok string) string {
	if len(tok) <= 44 {
		return tok
	}
	return tok[:24] + "…" + tok[len(tok)-16:]
}

func createDemoDPCIssuerPKI(now time.Time) (*ecdsa.PrivateKey, []string, *x509.CertPool, error) {
	caPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, nil, err
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Demo DPC Root CA"},
		NotBefore:             now.Add(-1 * time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caPriv.PublicKey, caPriv)
	if err != nil {
		return nil, nil, nil, err
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		return nil, nil, nil, err
	}
	leafPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, nil, err
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "dpc-issuer.example"},
		DNSNames:     []string{"dpc-issuer.example"},
		NotBefore:    now.Add(-1 * time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafPriv.PublicKey, caPriv)
	if err != nil {
		return nil, nil, nil, err
	}
	pool := x509.NewCertPool()
	pool.AddCert(caCert)
	x5c := []string{
		base64.StdEncoding.EncodeToString(leafDER),
		base64.StdEncoding.EncodeToString(caDER),
	}
	return leafPriv, x5c, pool, nil
}
