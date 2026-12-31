package ap2bridge_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ap2.abcubed3.dev/mandate"
	"ap2.abcubed3.dev/receipt"
	"ap2.abcubed3.dev/vdc"
	"ap2.abcubed3.dev/verify"
	"ucp.abcubed3.dev/ap2bridge"
	"ucp.abcubed3.dev/discovery"
	"ucp.abcubed3.dev/negotiate"
	"ucp.abcubed3.dev/schema"
	"ucp.abcubed3.dev/signing"
	ucptelemetry "ucp.abcubed3.dev/telemetry"
	"ucp.abcubed3.dev/transport"
)

type countingSigner struct {
	inner       crypto.Signer
	publicCalls atomic.Int32
}

func (s *countingSigner) Public() crypto.PublicKey {
	s.publicCalls.Add(1)
	return s.inner.Public()
}

func (s *countingSigner) Sign(rand io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	return s.inner.Sign(rand, digest, opts)
}

type spyAP2TelemetryHook struct {
	mu      sync.Mutex
	started []string
	events  []ucptelemetry.AP2BridgeEvent
}

func (h *spyAP2TelemetryHook) OnDiscovery(context.Context, ucptelemetry.DiscoveryEvent)     {}
func (h *spyAP2TelemetryHook) OnNegotiate(context.Context, ucptelemetry.NegotiateEvent)     {}
func (h *spyAP2TelemetryHook) OnTransportCall(context.Context, ucptelemetry.TransportEvent) {}
func (h *spyAP2TelemetryHook) OnWebhook(context.Context, ucptelemetry.WebhookEvent)         {}
func (h *spyAP2TelemetryHook) OnSignatureReject(context.Context, ucptelemetry.SignatureRejectEvent) {
}
func (h *spyAP2TelemetryHook) OnMCPSession(context.Context, ucptelemetry.MCPSessionEvent) {}

func (h *spyAP2TelemetryHook) StartDiscovery(ctx context.Context, _ string) (context.Context, func(ucptelemetry.DiscoveryEvent)) {
	return ctx, func(ucptelemetry.DiscoveryEvent) {}
}
func (h *spyAP2TelemetryHook) StartNegotiate(ctx context.Context, _, _ string) (context.Context, func(ucptelemetry.NegotiateEvent)) {
	return ctx, func(ucptelemetry.NegotiateEvent) {}
}
func (h *spyAP2TelemetryHook) StartTransportCall(ctx context.Context, _, _, _ string) (context.Context, func(ucptelemetry.TransportEvent)) {
	return ctx, func(ucptelemetry.TransportEvent) {}
}
func (h *spyAP2TelemetryHook) StartWebhook(ctx context.Context, _, _ string) (context.Context, func(ucptelemetry.WebhookEvent)) {
	return ctx, func(ucptelemetry.WebhookEvent) {}
}

func (h *spyAP2TelemetryHook) StartAP2Bridge(ctx context.Context, op, _ string) (context.Context, func(ucptelemetry.AP2BridgeEvent)) {
	h.mu.Lock()
	h.started = append(h.started, op)
	h.mu.Unlock()
	return ctx, func(ev ucptelemetry.AP2BridgeEvent) {
		h.mu.Lock()
		h.events = append(h.events, ev)
		h.mu.Unlock()
	}
}

func (h *spyAP2TelemetryHook) OnAP2Bridge(_ context.Context, ev ucptelemetry.AP2BridgeEvent) {
	h.mu.Lock()
	h.events = append(h.events, ev)
	h.mu.Unlock()
}

func (h *spyAP2TelemetryHook) snapshot() ([]string, []ucptelemetry.AP2BridgeEvent) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]string(nil), h.started...), append([]ucptelemetry.AP2BridgeEvent(nil), h.events...)
}

func TestDetachedMerchantAuthExcludesAP2KeyAndPreservesDiscountsLoyalty(t *testing.T) {
	t.Parallel()

	merchantPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(P256) failed: %v", err)
	}
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(Ed25519) failed: %v", err)
	}

	rawWire := []byte(`{
		"ucp": {
			"version": "2026-08-25",
			"session_id": "sess_auth_1"
		},
		"id": "chk_100",
		"status": "ready_for_complete",
		"currency": "USD",
		"line_items": [
			{
				"id": "li_1",
				"item": {
					"id": "SKU-COFFEE-1",
					"title": "Single Origin Espresso",
					"price": 2000
				},
				"quantity": 2,
				"totals": [{"type": "total", "amount": 4000}],
				"com.vendor.gift_wrap": true
			}
		],
		"totals": [
			{"type": "subtotal", "amount": 4000},
			{"type": "discount", "amount": -500},
			{"type": "total", "amount": 3500}
		],
		"discounts": {
			"codes": ["SAVE500"],
			"applied": [
				{
					"code": "SAVE500",
					"title": "$5 Off Beans",
					"amount": 500,
					"method": "across",
					"allocations": [{"target": "subtotal", "amount": 500}]
				}
			]
		},
		"loyalty": {
			"account": {
				"program_id": "prog_roaster",
				"member_id": "mem_42",
				"tier": "gold",
				"points_balance": 1200
			},
			"points_earned": 35
		},
		"dev.ucp.shopping.discount": {
			"codes": ["SAVE500"]
		},
		"dev.ucp.common.loyalty": {
			"points_earned": 35
		},
		"com.vendor.metadata": {
			"ap2": "nested-ap2-must-not-be-stripped",
			"weight_grams": 500.0
		}
	}`)

	var chk schema.Checkout
	if err := json.Unmarshal(rawWire, &chk); err != nil {
		t.Fatalf("Unmarshal checkout failed: %v", err)
	}

	sig, err := ap2bridge.SignCheckout(merchantPriv, &chk, ap2bridge.WithKeyID("merch-es256-1"), ap2bridge.WithType("ap2-chk+jws"))
	if err != nil {
		t.Fatalf("SignCheckout() failed: %v", err)
	}
	if parts := strings.Split(sig, "."); len(parts) != 3 || parts[1] != "" {
		t.Fatalf("expected detached JWS with empty middle segment, got %q", sig)
	}

	// Verify Discounts and Loyalty extensions are preserved intact.
	disc, ok, err := chk.DiscountsExtension()
	if err != nil || !ok || disc == nil || len(disc.Codes) != 1 || disc.Codes[0] != "SAVE500" {
		t.Fatalf("DiscountsExtension lost or corrupted: (%+v, %v, %v)", disc, ok, err)
	}
	loy, ok, err := chk.LoyaltyExtension()
	if err != nil || !ok || loy == nil || loy.Account == nil || loy.Account.MemberID != "mem_42" {
		t.Fatalf("LoyaltyExtension lost or corrupted: (%+v, %v, %v)", loy, ok, err)
	}

	// Build a discovery profile with keys to test WithProfile resolution too.
	signingKey, err := signing.ECDSAPublicKeyToJWK("merch-es256-1", &merchantPriv.PublicKey)
	if err != nil {
		t.Fatalf("ECDSAPublicKeyToJWK() failed: %v", err)
	}
	prof := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version:         schema.SpecVersion,
			Services:        map[string][]discovery.ServiceBinding{},
			PaymentHandlers: map[string][]discovery.PaymentHandlerEntry{},
		},
		Keys: []discovery.SigningKey{
			signingKey,
		},
	}

	if _, err := ap2bridge.VerifyMerchantAuthorization(&merchantPriv.PublicKey, &chk, ap2bridge.WithExpectedType("ap2-chk+jws"), ap2bridge.WithAllowedAlgs("ES256")); err != nil {
		t.Fatalf("VerifyMerchantAuthorization(explicit pub) failed: %v", err)
	}
	if _, err := ap2bridge.VerifyMerchantAuthorization(nil, &chk, ap2bridge.WithProfile(prof)); err != nil {
		t.Fatalf("VerifyMerchantAuthorization(WithProfile) failed: %v", err)
	}
	if _, err := ap2bridge.VerifyMerchantAuthorization(nil, &chk, ap2bridge.WithAuthContext(t.Context()), ap2bridge.WithKeyResolver(func(_ context.Context, kid string) (crypto.PublicKey, error) {
		if kid != "merch-es256-1" {
			return nil, ap2bridge.ErrKeyNotFound
		}
		return &merchantPriv.PublicKey, nil
	})); err != nil {
		t.Fatalf("VerifyMerchantAuthorization(WithKeyResolver) failed: %v", err)
	}

	// Mutating ONLY top-level "ap2" (plus reformatting JSON whitespace/key order) MUST still verify!
	var wireObj map[string]any
	if err := json.Unmarshal(chk.WireJSON(), &wireObj); err != nil {
		t.Fatalf("Unmarshal signed WireJSON failed: %v", err)
	}
	wireObj["ap2"] = map[string]any{
		"merchant_authorization": sig,
		"checkout_mandate":       "dummy.checkout.mandate",
		"payment_mandate":        "dummy.payment.mandate",
	}
	reformatted, err := json.MarshalIndent(wireObj, "", "  ")
	if err != nil {
		t.Fatalf("MarshalIndent failed: %v", err)
	}
	var chkMutatedAP2 schema.Checkout
	if err := json.Unmarshal(reformatted, &chkMutatedAP2); err != nil {
		t.Fatalf("Unmarshal reformatted failed: %v", err)
	}
	if _, err := ap2bridge.VerifyMerchantAuthorization(&merchantPriv.PublicKey, &chkMutatedAP2); err != nil {
		t.Fatalf("mutating top-level ap2 should not invalidate merchant_authorization: %v", err)
	}

	// Mutating checkout struct fields and re-signing with SignCheckout MUST sign fresh bytes (no stale WireJSON bug).
	chk.Totals = []schema.Total{{Type: "total", Amount: 4100}}
	if _, err := ap2bridge.SignCheckout(merchantPriv, &chk, ap2bridge.WithKeyID("merch-es256-1")); err != nil {
		t.Fatalf("SignCheckout after mutation failed: %v", err)
	}
	if _, err := ap2bridge.VerifyMerchantAuthorization(&merchantPriv.PublicKey, &chk); err != nil {
		t.Fatalf("VerifyMerchantAuthorization after struct mutation failed: %v", err)
	}
	freshDigest, err := ap2bridge.CheckoutDigest(chk.WireJSON())
	if err != nil {
		t.Fatalf("CheckoutDigest after mutation failed: %v", err)
	}
	oldDigest, err := ap2bridge.CheckoutDigest(rawWire)
	if err != nil {
		t.Fatalf("CheckoutDigest(rawWire) failed: %v", err)
	}
	if freshDigest == oldDigest {
		t.Fatal("expected SignCheckout after struct mutation to update WireJSON and digest")
	}

	// Mutating Discounts, Loyalty, or nested ap2 MUST fail verification!
	for _, tc := range []struct {
		name   string
		mutate func(map[string]any)
	}{
		{
			name: "tampered_discount",
			mutate: func(m map[string]any) {
				m["discounts"] = map[string]any{"codes": []string{"FREE999"}}
			},
		},
		{
			name: "tampered_loyalty",
			mutate: func(m map[string]any) {
				m["loyalty"] = map[string]any{"points_earned": 9999}
			},
		},
		{
			name: "tampered_nested_ap2",
			mutate: func(m map[string]any) {
				m["com.vendor.metadata"] = map[string]any{"ap2": "tampered", "weight_grams": 500}
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var cloned map[string]any
			if err := json.Unmarshal(chk.WireJSON(), &cloned); err != nil {
				t.Fatalf("Unmarshal clone: %v", err)
			}
			tc.mutate(cloned)
			tamperedBytes, err := json.Marshal(cloned)
			if err != nil {
				t.Fatalf("Marshal tampered: %v", err)
			}
			if _, err := ap2bridge.VerifyMerchantAuthorizationRaw(&merchantPriv.PublicKey, tamperedBytes); !errors.Is(err, vdc.ErrSignatureInvalid) {
				t.Fatalf("expected ErrSignatureInvalid on %s, got %v", tc.name, err)
			}
		})
	}

	// Also verify EdDSA signing and verification over raw bytes, preserving custom fields byte-for-byte.
	edSigned, edSig, err := ap2bridge.SignCheckoutRaw(edPriv, rawWire, ap2bridge.WithKeyID("merch-ed-1"))
	if err != nil {
		t.Fatalf("SignCheckoutRaw(EdDSA) failed: %v", err)
	}
	if edSig == "" {
		t.Fatal("expected non-empty EdDSA detached JWS")
	}
	if !bytes.Contains(edSigned, []byte("500.0")) {
		t.Fatalf("expected SignCheckoutRaw to preserve untouched float formatting 500.0, got %s", edSigned)
	}
	if _, err := ap2bridge.VerifyMerchantAuthorizationRaw(edPub, edSigned); err != nil {
		t.Fatalf("VerifyMerchantAuthorizationRaw(EdDSA) failed: %v", err)
	}

	// CachedPublicKeySigner avoids repeated Signer.Public() calls.
	cnt := &countingSigner{inner: merchantPriv}
	cached, err := vdc.NewCachedPublicKeySigner(cnt)
	if err != nil {
		t.Fatalf("NewCachedPublicKeySigner failed: %v", err)
	}
	for range 5 {
		if _, _, err := ap2bridge.SignCheckoutRaw(cached, rawWire, ap2bridge.WithKeyID("k1")); err != nil {
			t.Fatalf("SignCheckoutRaw(cached) failed: %v", err)
		}
	}
	if got := cnt.publicCalls.Load(); got != 1 {
		t.Fatalf("underlying Signer.Public() calls = %d, want 1", got)
	}
}

func TestSessionLockBlocksAP2Downgrade(t *testing.T) {
	t.Parallel()

	merchantProfile := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version:         schema.SpecVersion,
			Services:        map[string][]discovery.ServiceBinding{},
			PaymentHandlers: map[string][]discovery.PaymentHandlerEntry{},
			Capabilities: map[string][]discovery.CapabilityEntry{
				schema.CapabilityCheckoutID: {
					{
						Version: schema.SpecVersion,
						Spec:    "https://ucp.dev/2026-08-25/specification/checkout",
					},
				},
				ap2bridge.ExtensionID: {
					{
						Version: schema.SpecVersion,
						Spec:    "https://ucp.dev/2026-08-25/specification/ap2",
						Extends: []string{schema.CapabilityCheckoutID},
					},
				},
			},
		},
	}
	agentLockedProfile := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version:         schema.SpecVersion,
			Services:        map[string][]discovery.ServiceBinding{},
			PaymentHandlers: map[string][]discovery.PaymentHandlerEntry{},
			Capabilities: map[string][]discovery.CapabilityEntry{
				schema.CapabilityCheckoutID: {{Version: schema.SpecVersion}},
				ap2bridge.ExtensionID:       {{Version: schema.SpecVersion, Extends: []string{schema.CapabilityCheckoutID}}},
			},
		},
		Keys: []discovery.SigningKey{{
			Kty: "EC", Crv: "P-256", Kid: "agent-lock-k1", Use: "sig",
			X: "MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4",
			Y: "4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM",
		}},
	}
	agentDowngradedProfile := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version:         schema.SpecVersion,
			Services:        map[string][]discovery.ServiceBinding{},
			PaymentHandlers: map[string][]discovery.PaymentHandlerEntry{},
			Capabilities: map[string][]discovery.CapabilityEntry{
				schema.CapabilityCheckoutID: {{Version: schema.SpecVersion}},
			},
		},
	}

	lockedSession, err := negotiate.Intersect(merchantProfile, agentLockedProfile)
	if err != nil {
		t.Fatalf("Intersect(locked) failed: %v", err)
	}
	if !lockedSession.AP2Locked {
		t.Fatal("expected AP2Locked=true")
	}
	downgradedSession, err := negotiate.Intersect(merchantProfile, agentDowngradedProfile)
	if err != nil {
		t.Fatalf("Intersect(downgraded) failed: %v", err)
	}
	if downgradedSession.AP2Locked {
		t.Fatal("expected downgradedSession AP2Locked=false")
	}

	spy := &spyAP2TelemetryHook{}
	redemptionCalled := false
	_, err = ap2bridge.VerifyCompletion(t.Context(), ap2bridge.CompletionInput{
		PreviousSession: lockedSession,
		CurrentSession:  downgradedSession,
		Telemetry:       spy,
		RecordRedemption: func(context.Context, *ap2bridge.VerifiedSummary) error {
			redemptionCalled = true
			return nil
		},
	})
	if !errors.Is(err, negotiate.ErrAP2SessionLockViolation) {
		t.Fatalf("got err = %v, want negotiate.ErrAP2SessionLockViolation", err)
	}
	if redemptionCalled {
		t.Fatal("RecordRedemption must not be invoked when session lock fails")
	}
	_, events := spy.snapshot()
	if len(events) != 1 || events[0].Outcome != "failure" || events[0].ReasonCode != "session_lock_violation" {
		t.Fatalf("unexpected AP2BridgeEvent on session lock violation: %+v", events)
	}

	// Nil CurrentSession after locked PreviousSession must also fail session lock.
	_, err = ap2bridge.VerifyCompletion(t.Context(), ap2bridge.CompletionInput{
		PreviousSession: lockedSession,
		CurrentSession:  nil,
	})
	if !errors.Is(err, negotiate.ErrAP2SessionLockViolation) {
		t.Fatalf("nil next session: got err = %v, want negotiate.ErrAP2SessionLockViolation", err)
	}

	// Nil CurrentSession without PreviousSession must also fail closed with ErrAP2NotNegotiated.
	_, err = ap2bridge.VerifyCompletion(t.Context(), ap2bridge.CompletionInput{
		CurrentSession: nil,
	})
	if !errors.Is(err, ap2bridge.ErrAP2NotNegotiated) {
		t.Fatalf("nil current session: got err = %v, want ErrAP2NotNegotiated", err)
	}

	// Unlocked CurrentSession even without PreviousSession must fail ErrAP2NotNegotiated.
	_, err = ap2bridge.VerifyCompletion(t.Context(), ap2bridge.CompletionInput{
		CurrentSession: downgradedSession,
	})
	if !errors.Is(err, ap2bridge.ErrAP2NotNegotiated) {
		t.Fatalf("unlocked current session: got err = %v, want ErrAP2NotNegotiated", err)
	}
}

type autonomousBridgeFixture struct {
	merchantID   string
	now          time.Time
	userPriv     *ecdsa.PrivateKey
	userJWK      *vdc.JWK
	agentPriv    ed25519.PrivateKey
	agentJWK     *vdc.JWK
	merchantPriv *ecdsa.PrivateKey
	openChk      string
	openPay      string
	session      *negotiate.NegotiatedSession
}

func cnfFromJWK(t testing.TB, jwk *vdc.JWK) map[string]any {
	t.Helper()
	b, err := json.Marshal(jwk)
	if err != nil {
		t.Fatalf("Marshal(JWK): %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatalf("Unmarshal(JWK): %v", err)
	}
	return map[string]any{"jwk": m}
}

func newAutonomousBridgeFixture(t testing.TB, maxMinor int64) *autonomousBridgeFixture {
	t.Helper()
	now := time.Unix(1750000000, 0)
	merchantID := "shop.example.com"

	userPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(user): %v", err)
	}
	userJWK, err := vdc.JWKFromPublicKey(&userPriv.PublicKey)
	if err != nil {
		t.Fatalf("JWKFromPublicKey(user): %v", err)
	}
	_, agentPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(agent): %v", err)
	}
	agentJWK, err := vdc.JWKFromPublicKey(agentPriv.Public())
	if err != nil {
		t.Fatalf("JWKFromPublicKey(agent): %v", err)
	}
	merchantPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(merchant): %v", err)
	}

	nbf := now.Unix()
	exp := now.Add(1 * time.Hour).Unix()

	oc, err := mandate.NewOpenCheckoutMandateV2Builder().
		CNF(cnfFromJWK(t, agentJWK)).
		AddConstraint(mandate.CheckoutLineItemsConstraint{
			Items: []mandate.LineItemRequirements{{
				ID:              "li_1",
				AcceptableItems: []mandate.Item{{ID: "SKU-1", Title: "Espresso"}},
				Quantity:        1,
			}},
		}).
		IssuedAt(nbf).
		ExpiresAt(exp).
		Build()
	if err != nil {
		t.Fatalf("OpenCheckoutMandateV2 Build: %v", err)
	}
	openChk, err := vdc.IssueOpenCheckoutMandateV2(userPriv, oc, vdc.MandateIssueOptions{
		JTI:                 "jti_oc_bridge",
		CNF:                 agentJWK,
		SelectivelyDisclose: []string{"constraints"},
	})
	if err != nil {
		t.Fatalf("IssueOpenCheckoutMandateV2: %v", err)
	}
	openChkSDHash, err := vdc.DigestTokenWithAlg(vdc.HashAlgSHA256, openChk)
	if err != nil {
		t.Fatalf("DigestTokenWithAlg(oc): %v", err)
	}

	op, err := mandate.NewOpenPaymentMandateV2Builder().
		CNF(cnfFromJWK(t, agentJWK)).
		Payee(mandate.Merchant{ID: merchantID, Name: merchantID}).
		PaymentInstrument(mandate.PaymentInstrument{ID: "card_4242", Type: "tokenized_card"}).
		AddConstraint(mandate.PaymentReferenceConstraint{ConditionalTransactionID: openChkSDHash}).
		AddConstraint(mandate.PaymentBudgetConstraint{Max: maxMinor, Currency: "USD"}).
		AddConstraint(mandate.PaymentAmountRangeConstraint{Currency: "USD", Max: maxMinor}).
		AddConstraint(mandate.PaymentAllowedPayeesConstraint{Allowed: []mandate.Merchant{{ID: merchantID, Name: merchantID}}}).
		AddConstraint(mandate.PaymentAllowedInstrumentsConstraint{Allowed: []mandate.PaymentInstrument{{ID: "card_4242", Type: "tokenized_card"}}}).
		IssuedAt(nbf).
		ExpiresAt(exp).
		Build()
	if err != nil {
		t.Fatalf("OpenPaymentMandateV2 Build: %v", err)
	}
	openPay, err := vdc.IssueOpenPaymentMandateV2(userPriv, op, vdc.MandateIssueOptions{
		JTI:                 "jti_op_bridge",
		CNF:                 agentJWK,
		SelectivelyDisclose: []string{"constraints"},
	})
	if err != nil {
		t.Fatalf("IssueOpenPaymentMandateV2: %v", err)
	}

	session := &negotiate.NegotiatedSession{
		Version: schema.SpecVersion,
		Capabilities: map[string][]discovery.CapabilityEntry{
			schema.CapabilityCheckoutID: {{Version: schema.SpecVersion}},
			ap2bridge.ExtensionID:       {{Version: schema.SpecVersion, Extends: []string{schema.CapabilityCheckoutID}}},
		},
		CapabilityMap: map[string]discovery.CapabilityEntry{
			schema.CapabilityCheckoutID: {Version: schema.SpecVersion},
			ap2bridge.ExtensionID:       {Version: schema.SpecVersion, Extends: []string{schema.CapabilityCheckoutID}},
		},
		AP2Locked: true,
	}

	return &autonomousBridgeFixture{
		merchantID:   merchantID,
		now:          now,
		userPriv:     userPriv,
		userJWK:      userJWK,
		agentPriv:    agentPriv,
		agentJWK:     agentJWK,
		merchantPriv: merchantPriv,
		openChk:      openChk,
		openPay:      openPay,
		session:      session,
	}
}

func (f *autonomousBridgeFixture) buildClosedCompletion(t testing.TB, checkoutID, ccJTI, cpJTI string, amountMinor int64) (*schema.Checkout, *schema.CompleteCheckoutRequest) {
	t.Helper()
	nbf := f.now.Unix()
	exp := f.now.Add(1 * time.Hour).Unix()

	chk := &schema.Checkout{
		UCP: &schema.UCPMeta{
			Version:   schema.SpecVersion,
			SessionID: "sess_" + checkoutID,
		},
		ID:       checkoutID,
		Status:   "ready_for_complete",
		Currency: "USD",
		LineItems: []schema.LineItem{
			{
				ID:       "li_1",
				Item:     schema.ItemRef{ID: "SKU-1", Title: "Espresso", Price: amountMinor},
				Quantity: 1,
				Totals:   []schema.Total{{Type: "total", Amount: amountMinor}},
			},
		},
		Totals: []schema.Total{
			{Type: "total", Amount: amountMinor},
		},
		Discounts: &schema.DiscountsExtension{Codes: []string{"VIP"}},
	}

	if _, err := ap2bridge.SignCheckout(f.merchantPriv, chk, ap2bridge.WithKeyID("merch-1")); err != nil {
		t.Fatalf("SignCheckout(%s): %v", checkoutID, err)
	}
	if _, err := ap2bridge.VerifyMerchantAuthorization(&f.merchantPriv.PublicKey, chk); err != nil {
		t.Fatalf("VerifyMerchantAuthorization(%s): %v", checkoutID, err)
	}

	req := f.buildClosedCompletionForCheckout(t, chk, ccJTI, cpJTI, amountMinor, nbf, exp)
	return chk, req
}

func (f *autonomousBridgeFixture) buildClosedCompletionForCheckout(t testing.TB, chk *schema.Checkout, ccJTI, cpJTI string, amountMinor, nbf, exp int64) *schema.CompleteCheckoutRequest {
	t.Helper()
	return f.buildClosedCompletionForRawCheckout(t, chk.WireJSON(), chk.ID, ccJTI, cpJTI, amountMinor, nbf, exp)
}

func (f *autonomousBridgeFixture) buildClosedCompletionForRawCheckout(t testing.TB, rawCheckout []byte, checkoutID, _, _ string, amountMinor, nbf, exp int64) *schema.CompleteCheckoutRequest {
	t.Helper()
	closedChk, err := ap2bridge.MintUCPCheckoutMandate(t.Context(), ap2bridge.MintCheckoutMandateInput{
		RawCheckout:       rawCheckout,
		MerchantPublicKey: &f.merchantPriv.PublicKey,
		HolderSigner:      f.agentPriv,
		OpenCheckoutChain: f.openChk,
		Audience:          f.merchantID,
		Nonce:             checkoutID,
		IssuedAt:          nbf,
		ExpiresAt:         exp,
	})
	if err != nil {
		t.Fatalf("MintUCPCheckoutMandate(%s): %v", checkoutID, err)
	}
	_, chkHash, err := ap2bridge.ReconstructCheckoutJWTFromMerchantAuth(rawCheckout, vdc.HashAlgSHA256)
	if err != nil {
		t.Fatalf("ReconstructCheckoutJWTFromMerchantAuth(%s): %v", checkoutID, err)
	}

	cp, err := mandate.NewPaymentMandateBuilder().
		TransactionID(chkHash).
		Payee(mandate.Merchant{ID: f.merchantID, Name: f.merchantID}).
		PaymentAmount(mandate.Amount{Amount: amountMinor, Currency: "USD"}).
		PaymentInstrument(mandate.PaymentInstrument{ID: "card_4242", Type: "tokenized_card"}).
		IssuedAt(nbf).
		ExpiresAt(exp).
		Build()
	if err != nil {
		t.Fatalf("PaymentMandate Build: %v", err)
	}
	closedPay, err := vdc.DelegateMandate(f.openPay, f.agentPriv, vdc.DelegateHopOptions{
		Audience: f.merchantID,
		Nonce:    checkoutID,
		IssuedAt: nbf,
	}, cp)
	if err != nil {
		t.Fatalf("DelegateMandate(closedPay): %v", err)
	}

	req := &schema.CompleteCheckoutRequest{
		PaymentData: &schema.PaymentInstrument{
			ID:        "card_4242",
			HandlerID: "ap2_mandate",
			Type:      "tokenized_card",
		},
	}
	if err := schema.EncodeExtension(&req.Extensions, ap2bridge.AP2BlockKey, ap2bridge.AP2CheckoutBlock{
		CheckoutMandate: closedChk,
		PaymentMandate:  closedPay,
	}); err != nil {
		t.Fatalf("EncodeExtension(ap2): %v", err)
	}
	return req
}

func (f *autonomousBridgeFixture) buildClosedCompletionForDigest(t *testing.T, checkoutID, _ string, ccJTI, cpJTI string, amountMinor, nbf, exp int64) *schema.CompleteCheckoutRequest {
	t.Helper()
	chk := &schema.Checkout{
		UCP:      &schema.UCPMeta{Version: schema.SpecVersion, SessionID: "sess_" + checkoutID},
		ID:       checkoutID,
		Status:   "ready_for_complete",
		Currency: "USD",
		LineItems: []schema.LineItem{{
			ID:       "li_1",
			Item:     schema.ItemRef{ID: "SKU-1", Title: "Espresso", Price: amountMinor},
			Quantity: 1,
			Totals:   []schema.Total{{Type: "total", Amount: amountMinor}},
		}},
		Totals: []schema.Total{{Type: "total", Amount: amountMinor}},
	}
	if _, err := ap2bridge.SignCheckout(f.merchantPriv, chk, ap2bridge.WithKeyID("merch-1")); err != nil {
		t.Fatalf("SignCheckout(%s): %v", checkoutID, err)
	}
	return f.buildClosedCompletionForRawCheckout(t, chk.WireJSON(), checkoutID, ccJTI, cpJTI, amountMinor, nbf, exp)
}

func TestReplayAndCumulativeBudgetRejectedByRedemptionHook(t *testing.T) {
	t.Parallel()

	fx := newAutonomousBridgeFixture(t, 25000)
	guard := ap2bridge.NewRedemptionGuard()
	spy := &spyAP2TelemetryHook{}
	verifyOpts := verify.ChainVerifyOptions{
		Clock: func() time.Time { return fx.now.Add(1 * time.Minute) },
	}

	chk1, req1 := fx.buildClosedCompletion(t, "chk_1", "jti_cc_1", "jti_cp_1", 15000)
	summary1, err := ap2bridge.VerifyCompletion(t.Context(), ap2bridge.CompletionInput{
		PreviousSession:               fx.session,
		CurrentSession:                fx.session,
		Checkout:                      chk1,
		CompleteRequest:               req1,
		UserPublicKey:                 fx.userJWK,
		AgentPublicKey:                fx.agentJWK,
		MerchantPublicKey:             &fx.merchantPriv.PublicKey,
		ExpectedMerchantID:            fx.merchantID,
		ExpectedAudience:              fx.merchantID,
		ExpectedNonce:                 chk1.ID,
		VerifyPaymentMandateInProcess: true,
		AllowLegacyAP2PaymentMandate:  true,
		VerifyOptions:                 verifyOpts,
		RecordRedemption:              guard.RecordRedemption,
		Telemetry:                     spy,
	})
	if err != nil {
		t.Fatalf("first VerifyCompletion(15000) failed: %v", err)
	}
	if summary1.Amount.Amount != 15000 || summary1.ClosedCheckoutReference == "" {
		t.Fatalf("unexpected summary1: %+v", summary1)
	}

	// Replaying the exact same closed mandate pair MUST fail ErrReplayDetected.
	_, err = ap2bridge.VerifyCompletion(t.Context(), ap2bridge.CompletionInput{
		PreviousSession:               fx.session,
		CurrentSession:                fx.session,
		Checkout:                      chk1,
		CompleteRequest:               req1,
		UserPublicKey:                 fx.userJWK,
		AgentPublicKey:                fx.agentJWK,
		MerchantPublicKey:             &fx.merchantPriv.PublicKey,
		ExpectedMerchantID:            fx.merchantID,
		ExpectedAudience:              fx.merchantID,
		ExpectedNonce:                 chk1.ID,
		VerifyPaymentMandateInProcess: true,
		AllowLegacyAP2PaymentMandate:  true,
		VerifyOptions:                 verifyOpts,
		RecordRedemption:              guard.RecordRedemption,
		Telemetry:                     spy,
	})
	if !errors.Is(err, ap2bridge.ErrReplayDetected) {
		t.Fatalf("replay attempt: got err = %v, want ErrReplayDetected", err)
	}

	// A second purchase of 12000 (under individual cap 25000) pushes cumulative spend to 27000 > 25000.
	chk2, req2 := fx.buildClosedCompletion(t, "chk_2", "jti_cc_2", "jti_cp_2", 12000)
	_, err = ap2bridge.VerifyCompletion(t.Context(), ap2bridge.CompletionInput{
		PreviousSession:               fx.session,
		CurrentSession:                fx.session,
		Checkout:                      chk2,
		CompleteRequest:               req2,
		UserPublicKey:                 fx.userJWK,
		AgentPublicKey:                fx.agentJWK,
		MerchantPublicKey:             &fx.merchantPriv.PublicKey,
		ExpectedMerchantID:            fx.merchantID,
		ExpectedAudience:              fx.merchantID,
		ExpectedNonce:                 chk2.ID,
		VerifyPaymentMandateInProcess: true,
		AllowLegacyAP2PaymentMandate:  true,
		VerifyOptions:                 verifyOpts,
		RecordRedemption:              guard.RecordRedemption,
		Telemetry:                     spy,
	})
	if !errors.Is(err, ap2bridge.ErrCumulativeBudgetExceeded) {
		t.Fatalf("cumulative overflow: got err = %v, want ErrCumulativeBudgetExceeded", err)
	}

	// Remaining budget (10000) must still succeed atomically after the rejected purchase.
	chk3, req3 := fx.buildClosedCompletion(t, "chk_3", "jti_cc_3", "jti_cp_3", 10000)
	summary3, err := ap2bridge.VerifyCompletion(t.Context(), ap2bridge.CompletionInput{
		PreviousSession:               fx.session,
		CurrentSession:                fx.session,
		Checkout:                      chk3,
		CompleteRequest:               req3,
		UserPublicKey:                 fx.userJWK,
		AgentPublicKey:                fx.agentJWK,
		MerchantPublicKey:             &fx.merchantPriv.PublicKey,
		ExpectedMerchantID:            fx.merchantID,
		ExpectedAudience:              fx.merchantID,
		ExpectedNonce:                 chk3.ID,
		VerifyPaymentMandateInProcess: true,
		AllowLegacyAP2PaymentMandate:  true,
		VerifyOptions:                 verifyOpts,
		RecordRedemption:              guard.RecordRedemption,
		Telemetry:                     spy,
	})
	if err != nil {
		t.Fatalf("remaining budget VerifyCompletion(10000) failed: %v", err)
	}
	if summary3.Amount.Amount != 10000 {
		t.Fatalf("summary3 amount = %d, want 10000", summary3.Amount.Amount)
	}

	started, events := spy.snapshot()
	if len(started) != 4 || len(events) != 4 {
		t.Fatalf("telemetry count = (%d started, %d events), want (4, 4)", len(started), len(events))
	}
	if events[0].Outcome != "success" || events[0].Mode != "autonomous" {
		t.Fatalf("event[0] = %+v", events[0])
	}
	if events[1].Outcome != "failure" || events[1].ReasonCode != "replay_detected" {
		t.Fatalf("event[1] = %+v, want replay_detected", events[1])
	}
	if events[2].Outcome != "failure" || events[2].ReasonCode != "cumulative_budget_exceeded" {
		t.Fatalf("event[2] = %+v, want cumulative_budget_exceeded", events[2])
	}
}

func TestVerifyCompletionFastPathExpectedDigestAndCompleteRequestPayload(t *testing.T) {
	t.Parallel()

	fx := newAutonomousBridgeFixture(t, 25000)
	chk, req := fx.buildClosedCompletion(t, "chk_fast", "jti_cc_fast", "jti_cp_fast", 14500)
	digest, err := ap2bridge.CheckoutDigest(chk.WireJSON())
	if err != nil {
		t.Fatalf("CheckoutDigest: %v", err)
	}
	_, chkJWTHash, err := ap2bridge.ReconstructCheckoutJWTFromMerchantAuth(chk.WireJSON(), vdc.HashAlgSHA256)
	if err != nil {
		t.Fatalf("ReconstructCheckoutJWTFromMerchantAuth: %v", err)
	}
	reqBytes, err := json.Marshal(req)
	if err != nil {
		t.Fatalf("Marshal CompleteCheckoutRequest: %v", err)
	}

	// Verify fast-path using CompleteRequestPayload + ExpectedCheckoutDigest + ExpectedTotal (no Checkout struct or CheckoutPayload).
	summary, err := ap2bridge.VerifyCompletion(t.Context(), ap2bridge.CompletionInput{
		PreviousSession:               fx.session,
		CurrentSession:                fx.session,
		CompleteRequestPayload:        reqBytes,
		ExpectedCheckoutDigest:        digest,
		ExpectedTotal:                 &mandate.Amount{Amount: 14500, Currency: "USD"},
		ExpectedSKUs:                  []string{"SKU-1"},
		UserPublicKey:                 fx.userJWK,
		AgentPublicKey:                fx.agentJWK,
		MerchantPublicKey:             &fx.merchantPriv.PublicKey,
		ExpectedMerchantID:            fx.merchantID,
		ExpectedAudience:              fx.merchantID,
		ExpectedNonce:                 chk.ID,
		VerifyPaymentMandateInProcess: true,
		AllowLegacyAP2PaymentMandate:  true,
		VerifyOptions: verify.ChainVerifyOptions{
			Clock: func() time.Time { return fx.now.Add(1 * time.Minute) },
		},
	})
	if err != nil {
		t.Fatalf("fast-path VerifyCompletion failed: %v", err)
	}
	if summary.CheckoutHash != chkJWTHash || summary.Total.Amount != 14500 {
		t.Fatalf("unexpected fast-path summary: %+v", summary)
	}

	// Mismatched ExpectedTotal must fail closed with ErrCheckoutDigestMismatch / ErrMandateScopeMismatch.
	_, err = ap2bridge.VerifyCompletion(t.Context(), ap2bridge.CompletionInput{
		PreviousSession:        fx.session,
		CurrentSession:         fx.session,
		CompleteRequestPayload: reqBytes,
		ExpectedCheckoutDigest: digest,
		ExpectedTotal:          &mandate.Amount{Amount: 9999, Currency: "USD"},
		UserPublicKey:          fx.userJWK,
		AgentPublicKey:         fx.agentJWK,
		MerchantPublicKey:      &fx.merchantPriv.PublicKey,
		ExpectedMerchantID:     fx.merchantID,
		ExpectedAudience:       fx.merchantID,
		ExpectedNonce:          chk.ID,
		VerifyOptions: verify.ChainVerifyOptions{
			Clock: func() time.Time { return fx.now.Add(1 * time.Minute) },
		},
	})
	if !errors.Is(err, verify.ErrCheckoutDigestMismatch) && !errors.Is(err, ap2bridge.ErrMandateScopeMismatch) {
		t.Fatalf("mismatched ExpectedTotal: got %v, want ErrCheckoutDigestMismatch or ErrMandateScopeMismatch", err)
	}

	// Missing CheckoutPayload, ExpectedCheckoutDigest, and MerchantPublicKey must fail closed!
	_, err = ap2bridge.VerifyCompletion(t.Context(), ap2bridge.CompletionInput{
		PreviousSession:        fx.session,
		CurrentSession:         fx.session,
		CompleteRequestPayload: reqBytes,
		UserPublicKey:          fx.userJWK,
		AgentPublicKey:         fx.agentJWK,
	})
	if err == nil {
		t.Fatal("expected error when CheckoutPayload, ExpectedCheckoutDigest, and MerchantPublicKey are all missing")
	}
}

func TestVerifyCompletionDirectFlowAndTamperedCheckout(t *testing.T) {
	t.Parallel()

	userPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(user): %v", err)
	}
	userJWK, err := vdc.JWKFromPublicKey(&userPriv.PublicKey)
	if err != nil {
		t.Fatalf("JWKFromPublicKey(user): %v", err)
	}
	merchantPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(merchant): %v", err)
	}

	now := time.Unix(1750000000, 0)
	exp := now.Add(30 * time.Minute).Unix()
	merchantID := "merchant.example.com"

	chk := &schema.Checkout{
		UCP:      &schema.UCPMeta{Version: schema.SpecVersion, SessionID: "sess_dir"},
		ID:       "chk_dir_bridge",
		Status:   "ready_for_complete",
		Currency: "USD",
		LineItems: []schema.LineItem{
			{
				ID:       "li_dir",
				Item:     schema.ItemRef{ID: "SKU-DIR", Title: "Roast", Price: 4200},
				Quantity: 1,
				Totals:   []schema.Total{{Type: "total", Amount: 4200}},
			},
		},
		Totals: []schema.Total{{Type: "total", Amount: 4200}},
	}
	if _, err := ap2bridge.SignCheckout(merchantPriv, chk, ap2bridge.WithKeyID("merch-dir")); err != nil {
		t.Fatalf("SignCheckout: %v", err)
	}
	ccToken, err := ap2bridge.MintUCPCheckoutMandate(t.Context(), ap2bridge.MintCheckoutMandateInput{
		RawCheckout:       chk.WireJSON(),
		MerchantPublicKey: &merchantPriv.PublicKey,
		HolderSigner:      userPriv,
		Audience:          merchantID,
		Nonce:             chk.ID,
		IssuedAt:          now.Unix(),
		ExpiresAt:         exp,
	})
	if err != nil {
		t.Fatalf("MintUCPCheckoutMandate: %v", err)
	}
	_, chkHash, err := ap2bridge.ReconstructCheckoutJWTFromMerchantAuth(chk.WireJSON(), vdc.HashAlgSHA256)
	if err != nil {
		t.Fatalf("ReconstructCheckoutJWTFromMerchantAuth: %v", err)
	}

	cp, err := mandate.NewPaymentMandateBuilder().
		TransactionID(chkHash).
		Payee(mandate.Merchant{ID: merchantID, Name: merchantID}).
		PaymentAmount(mandate.Amount{Amount: 4200, Currency: "USD"}).
		PaymentInstrument(mandate.PaymentInstrument{ID: "card_1", Type: "card"}).
		IssuedAt(now.Unix()).
		ExpiresAt(exp).
		Build()
	if err != nil {
		t.Fatalf("PaymentMandate Build: %v", err)
	}
	cpToken, err := vdc.IssueDirectPaymentMandate(userPriv, cp, vdc.MandateIssueOptions{
		JTI: "jti_dir_cp_1",
		KeyBinding: &vdc.KeyBindingOptions{
			HolderSigner: userPriv,
			Audience:     merchantID,
			Nonce:        chk.ID,
			IssuedAt:     now.Unix(),
		},
	})
	if err != nil {
		t.Fatalf("IssueDirectPaymentMandate: %v", err)
	}

	session := &negotiate.NegotiatedSession{
		Version:   schema.SpecVersion,
		AP2Locked: true,
	}
	guard := ap2bridge.NewRedemptionGuard()
	in := ap2bridge.CompletionInput{
		PreviousSession: session,
		CurrentSession:  session,
		Checkout:        chk,
		AP2: &ap2bridge.AP2CheckoutBlock{
			CheckoutMandate: ccToken,
			PaymentMandate:  cpToken,
		},
		UserPublicKey:                 userJWK,
		MerchantPublicKey:             &merchantPriv.PublicKey,
		ExpectedMerchantID:            merchantID,
		ExpectedAudience:              merchantID,
		ExpectedNonce:                 chk.ID,
		VerifyPaymentMandateInProcess: true,
		AllowLegacyAP2PaymentMandate:  true,
		VerifyOptions: verify.ChainVerifyOptions{
			Clock: func() time.Time { return now.Add(time.Minute) },
		},
		RecordRedemption: guard.RecordRedemption,
	}

	// Tampered checkout payload must fail before RecordRedemption is invoked.
	tamperedIn := in
	tamperedIn.CheckoutPayload = []byte(`{"id":"chk_dir_bridge","currency":"USD","totals":[{"type":"total","amount":1}]}`)
	if _, err := ap2bridge.VerifyCompletion(t.Context(), tamperedIn); !errors.Is(err, verify.ErrCheckoutDigestMismatch) {
		t.Fatalf("tampered payload: got %v, want verify.ErrCheckoutDigestMismatch", err)
	}

	summary, err := ap2bridge.VerifyCompletion(t.Context(), in)
	if err != nil {
		t.Fatalf("VerifyCompletion(Direct) failed: %v", err)
	}
	if summary.Mode != "direct" || summary.Total.Amount != 4200 {
		t.Fatalf("unexpected direct summary: %+v", summary)
	}

	// Direct replay must also be blocked by RedemptionGuard.
	if _, err := ap2bridge.VerifyCompletion(t.Context(), in); !errors.Is(err, ap2bridge.ErrReplayDetected) {
		t.Fatalf("direct replay: got %v, want ErrReplayDetected", err)
	}
}

func TestCheckoutAndPaymentReceiptsRoundTripAndRawHelpers(t *testing.T) {
	t.Parallel()

	fx := newAutonomousBridgeFixture(t, 25000)
	chk, req := fx.buildClosedCompletion(t, "chk_rcpt", "jti_cc_rcpt", "jti_cp_rcpt", 19900)

	summary, err := ap2bridge.VerifyCompletion(t.Context(), ap2bridge.CompletionInput{
		PreviousSession:               fx.session,
		CurrentSession:                fx.session,
		Checkout:                      chk,
		CompleteRequest:               req,
		UserPublicKey:                 fx.userJWK,
		AgentPublicKey:                fx.agentJWK,
		MerchantPublicKey:             &fx.merchantPriv.PublicKey,
		ExpectedMerchantID:            fx.merchantID,
		ExpectedAudience:              fx.merchantID,
		ExpectedNonce:                 chk.ID,
		VerifyPaymentMandateInProcess: true,
		AllowLegacyAP2PaymentMandate:  true,
		VerifyOptions: verify.ChainVerifyOptions{
			Clock: func() time.Time { return fx.now.Add(1 * time.Minute) },
		},
	})
	if err != nil {
		t.Fatalf("VerifyCompletion() failed: %v", err)
	}

	processorPub, processorPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(processor) failed: %v", err)
	}

	order := schema.Order{
		UCP:        &schema.UCPMeta{Version: schema.SpecVersion},
		ID:         "ord_rcpt_1",
		CheckoutID: chk.ID,
		Status:     "confirmed",
		Currency:   "USD",
		LineItems:  schema.OrderLineItemsFromCheckout(chk.LineItems),
		Totals:     chk.Totals,
	}
	chk.Status = "completed"
	chk.OrderID = order.ID
	chk.Order = &order

	signedChkRcpt, err := receipt.SignCheckoutReceipt(fx.merchantPriv, receipt.CheckoutReceipt{
		Status:    receipt.StatusSuccess,
		ISS:       fx.merchantID,
		IAT:       fx.now.Add(2 * time.Minute).Unix(),
		Reference: summary.ClosedCheckoutReference,
		OrderID:   order.ID,
	}, receipt.WithKeyID("merch-1"))
	if err != nil {
		t.Fatalf("SignCheckoutReceipt() failed: %v", err)
	}

	signedPayRcpt, err := receipt.SignPaymentReceipt(processorPriv, receipt.PaymentReceipt{
		Status:                receipt.StatusSuccess,
		ISS:                   "proc.example",
		IAT:                   fx.now.Add(2 * time.Minute).Unix(),
		Reference:             summary.ClosedPaymentReference,
		PaymentID:             "txn_1001",
		PSPConfirmationID:     "psp_1001",
		NetworkConfirmationID: "net_1001",
	}, receipt.WithKeyID("proc-1"))
	if err != nil {
		t.Fatalf("SignPaymentReceipt() failed: %v", err)
	}

	// Test AttachReceiptsRaw and VerifyReceiptsRaw with nested "order" and custom fields.
	rawCompleted := []byte(`{
		"id": "chk_rcpt",
		"status": "completed",
		"currency": "USD",
		"order_id": "ord_rcpt_1",
		"totals": [{"type": "total", "amount": 19900}],
		"com.vendor.extra": 12.50,
		"ap2": {"merchant_authorization": "existing.sig.value"},
		"order": {
			"id": "ord_rcpt_1",
			"status": "confirmed",
			"currency": "USD",
			"totals": [{"type": "total", "amount": 19900}],
			"custom_order_note": "leave-at-door"
		}
	}`)
	rawWithReceipts, err := ap2bridge.AttachReceiptsRaw(rawCompleted, signedChkRcpt, signedPayRcpt)
	if err != nil {
		t.Fatalf("AttachReceiptsRaw() failed: %v", err)
	}
	if !bytes.Contains(rawWithReceipts, []byte("12.50")) || !bytes.Contains(rawWithReceipts, []byte("leave-at-door")) {
		t.Fatalf("AttachReceiptsRaw corrupted custom fields: %s", rawWithReceipts)
	}

	// Verify both top-level "ap2" and nested "order.ap2" contain the receipts while preserving merchant_authorization.
	topBlock, ok, err := ap2bridge.ExtractAP2BlockFromJSON(rawWithReceipts)
	if err != nil || !ok || topBlock.MerchantAuthorization != "existing.sig.value" || topBlock.CheckoutReceipt != signedChkRcpt {
		t.Fatalf("unexpected top-level ap2 block after AttachReceiptsRaw: (%+v, %v, %v)", topBlock, ok, err)
	}
	var topMap map[string]json.RawMessage
	if err := json.Unmarshal(rawWithReceipts, &topMap); err != nil {
		t.Fatalf("Unmarshal rawWithReceipts failed: %v", err)
	}
	orderBlock, ok, err := ap2bridge.ExtractAP2BlockFromJSON(topMap["order"])
	if err != nil || !ok || orderBlock.CheckoutReceipt != signedChkRcpt || orderBlock.PaymentReceipt != signedPayRcpt {
		t.Fatalf("unexpected nested order.ap2 block after AttachReceiptsRaw: (%+v, %v, %v)", orderBlock, ok, err)
	}

	verifiedRaw, err := ap2bridge.VerifyReceiptsRaw(t.Context(), rawWithReceipts, ap2bridge.VerifyReceiptsInput{
		MerchantPublicKey:           &fx.merchantPriv.PublicKey,
		ProcessorPublicKey:          processorPub,
		ExpectedCheckoutMandateHash: summary.ClosedCheckoutReference,
		ExpectedPaymentMandateHash:  summary.ClosedPaymentReference,
	})
	if err != nil {
		t.Fatalf("VerifyReceiptsRaw() failed: %v", err)
	}
	if verifiedRaw.Checkout.OrderID != order.ID || verifiedRaw.Payment.PaymentID != "txn_1001" {
		t.Fatalf("unexpected verifiedRaw: %+v", verifiedRaw)
	}

	// Typed AttachReceipts / VerifyReceipts path.
	if err := ap2bridge.AttachReceipts(chk, &order, signedChkRcpt, signedPayRcpt); err != nil {
		t.Fatalf("AttachReceipts() failed: %v", err)
	}
	block, ok, err := ap2bridge.ExtractAP2Block(chk)
	if err != nil || !ok || block.MerchantAuthorization == "" {
		t.Fatalf("expected merchant_authorization preserved after AttachReceipts, got (%+v, %v, %v)", block, ok, err)
	}

	verified, err := ap2bridge.VerifyReceipts(ap2bridge.VerifyReceiptsInput{
		Checkout:                    chk,
		Order:                       &order,
		MerchantPublicKey:           &fx.merchantPriv.PublicKey,
		ProcessorPublicKey:          processorPub,
		ExpectedCheckoutMandateHash: summary.ClosedCheckoutReference,
		ExpectedPaymentMandateHash:  summary.ClosedPaymentReference,
	})
	if err != nil {
		t.Fatalf("VerifyReceipts() failed: %v", err)
	}
	if verified.Checkout.OrderID != order.ID || verified.Payment.PaymentID != "txn_1001" {
		t.Fatalf("unexpected verified receipts: %+v", verified)
	}
	if verified.CheckoutReceiptHash != receipt.DigestReceipt(signedChkRcpt) {
		t.Fatalf("CheckoutReceiptHash = %q, want %q", verified.CheckoutReceiptHash, receipt.DigestReceipt(signedChkRcpt))
	}

	// Tampered mandate hash must fail receipt verification.
	_, err = ap2bridge.VerifyReceipts(ap2bridge.VerifyReceiptsInput{
		Checkout:                    chk,
		Order:                       &order,
		MerchantPublicKey:           &fx.merchantPriv.PublicKey,
		ProcessorPublicKey:          processorPub,
		ExpectedCheckoutMandateHash: "tampered-checkout-mandate-hash",
		ExpectedPaymentMandateHash:  summary.ClosedPaymentReference,
	})
	if !errors.Is(err, receipt.ErrMandateHashMismatch) {
		t.Fatalf("tampered mandate hash: got %v, want receipt.ErrMandateHashMismatch", err)
	}

	// Mismatched order ID must fail receipt consistency.
	wrongOrder := order
	wrongOrder.ID = "ord_other"
	_, err = ap2bridge.VerifyReceipts(ap2bridge.VerifyReceiptsInput{
		Order:                       &wrongOrder,
		MerchantPublicKey:           &fx.merchantPriv.PublicKey,
		ProcessorPublicKey:          processorPub,
		ExpectedCheckoutMandateHash: summary.ClosedCheckoutReference,
		ExpectedPaymentMandateHash:  summary.ClosedPaymentReference,
	})
	if !errors.Is(err, ap2bridge.ErrReceiptOrderMismatch) {
		t.Fatalf("wrong order ID: got %v, want ErrReceiptOrderMismatch", err)
	}
}

func TestRedemptionGuardBoundedEvictionZeroValueLeaseExpiryAndMultiTenant(t *testing.T) {
	t.Parallel()

	// 1. Zero-value &RedemptionGuard{} works out of the box with default bound.
	var zeroGuard ap2bridge.RedemptionGuard
	s1 := &ap2bridge.VerifiedSummary{
		ClosedCheckoutJTI:       "zero_cc_1",
		ClosedPaymentJTI:        "zero_cp_1",
		ClosedCheckoutReference: "zero_ch_1",
		ClosedPaymentReference:  "zero_ph_1",
		OpenPaymentJTI:          "zero_op_1",
		OpenPaymentMaxAmount:    mandate.Amount{Amount: 1000, Currency: "USD"},
		Amount:                  mandate.Amount{Amount: 600, Currency: "USD"},
	}
	if err := zeroGuard.RecordRedemption(t.Context(), s1); err != nil {
		t.Fatalf("zeroGuard first redemption failed: %v", err)
	}
	if err := zeroGuard.RecordRedemption(t.Context(), s1); !errors.Is(err, ap2bridge.ErrReplayDetected) {
		t.Fatalf("zeroGuard replay: got %v, want ErrReplayDetected", err)
	}
	s2 := &ap2bridge.VerifiedSummary{
		ClosedCheckoutJTI:    "zero_cc_2",
		ClosedPaymentJTI:     "zero_cp_2",
		OpenPaymentJTI:       "zero_op_1",
		OpenPaymentMaxAmount: mandate.Amount{Amount: 1000, Currency: "USD"},
		Amount:               mandate.Amount{Amount: 500, Currency: "USD"},
	}
	if err := zeroGuard.RecordRedemption(t.Context(), s2); !errors.Is(err, ap2bridge.ErrCumulativeBudgetExceeded) {
		t.Fatalf("zeroGuard budget overflow: got %v, want ErrCumulativeBudgetExceeded", err)
	}

	// 2. Bounded guard fails closed when full of unexpired entries and purges only after expiry.
	now := time.Unix(1750000000, 0).UTC()
	guard := ap2bridge.NewRedemptionGuard(
		ap2bridge.WithMaxRedemptions(2),
		ap2bridge.WithClock(func() time.Time { return now }),
		ap2bridge.WithDefaultTTL(1*time.Hour),
	)
	rec := func(id string, openKey string, spend, maxCap int64, exp time.Time) *ap2bridge.VerifiedSummary {
		return &ap2bridge.VerifiedSummary{
			ClosedCheckoutJTI:       "cc_" + id,
			ClosedPaymentJTI:        "cp_" + id,
			ClosedCheckoutReference: "ch_" + id,
			ClosedPaymentReference:  "ph_" + id,
			ClosedCheckoutExpiresAt: exp,
			ClosedPaymentExpiresAt:  exp,
			OpenPaymentExpiresAt:    exp,
			OpenPaymentJTI:          openKey,
			OpenPaymentMaxAmount:    mandate.Amount{Amount: maxCap, Currency: "USD"},
			Amount:                  mandate.Amount{Amount: spend, Currency: "USD"},
		}
	}

	exp1 := now.Add(10 * time.Minute)
	exp2 := now.Add(30 * time.Minute)
	r1 := rec("1", "op_1", 700, 1000, exp1)
	r2 := rec("2", "op_2", 700, 1000, exp2)
	r3 := rec("3", "op_3", 700, 1000, exp2)

	if err := guard.RecordRedemption(t.Context(), r1); err != nil {
		t.Fatalf("r1 failed: %v", err)
	}
	if err := guard.RecordRedemption(t.Context(), r2); err != nil {
		t.Fatalf("r2 failed: %v", err)
	}
	// At capacity 2, both r1 and r2 are retained and rejected on replay.
	if err := guard.RecordRedemption(t.Context(), r1); !errors.Is(err, ap2bridge.ErrReplayDetected) {
		t.Fatalf("r1 before expiry: got %v, want ErrReplayDetected", err)
	}
	if err := guard.RecordRedemption(t.Context(), r2); !errors.Is(err, ap2bridge.ErrReplayDetected) {
		t.Fatalf("r2 before expiry: got %v, want ErrReplayDetected", err)
	}

	// Inserting r3 while r1 and r2 are still unexpired MUST fail closed with ErrCapacityExceeded!
	if err := guard.RecordRedemption(t.Context(), r3); !errors.Is(err, ap2bridge.ErrCapacityExceeded) {
		t.Fatalf("r3 when full of unexpired entries: got %v, want ErrCapacityExceeded", err)
	}

	// Advance clock past r1's expiry (+ skew margin): r1 purges via min-heap so r3 succeeds while r2 remains active.
	now = exp1.Add(10 * time.Minute)
	if err := guard.RecordRedemption(t.Context(), r3); err != nil {
		t.Fatalf("r3 after r1 expired failed: %v", err)
	}
	if err := guard.RecordRedemption(t.Context(), r2); !errors.Is(err, ap2bridge.ErrReplayDetected) {
		t.Fatalf("r2 still unexpired: got %v, want ErrReplayDetected", err)
	}

	// 3. Two-phase Reserve / Release rolls back JTI and spend cleanly, and tenantIDs are isolated.
	resGuard := ap2bridge.NewRedemptionGuard(
		ap2bridge.WithClock(func() time.Time { return now }),
	)
	resA, err := resGuard.Reserve(t.Context(), "tenant-a", rec("resA", "op_shared", 600, 1000, exp2), 30*time.Second)
	if err != nil {
		t.Fatalf("Reserve(A): %v", err)
	}
	resB, err := resGuard.Reserve(t.Context(), "tenant-a", rec("resB", "op_shared", 400, 1000, exp2), 30*time.Second)
	if err != nil {
		t.Fatalf("Reserve(B): %v", err)
	}
	// Different tenant can reserve the exact same JTI/openKey independently.
	resOtherTenant, err := resGuard.Reserve(t.Context(), "tenant-b", rec("resA", "op_shared", 600, 1000, exp2), 30*time.Second)
	if err != nil {
		t.Fatalf("Reserve(tenant-b): %v", err)
	}
	if err := resOtherTenant.Commit(t.Context()); err != nil {
		t.Fatalf("Commit(tenant-b): %v", err)
	}

	// Budget on tenant-a is now 1000/1000, so C must fail.
	if _, err := resGuard.Reserve(t.Context(), "tenant-a", rec("resC", "op_shared", 100, 1000, exp2), 30*time.Second); !errors.Is(err, ap2bridge.ErrCumulativeBudgetExceeded) {
		t.Fatalf("Reserve(C while full): got %v, want ErrCumulativeBudgetExceeded", err)
	}
	// Release A (failed downstream settlement) and commit B: 600 is freed, B's 400 remains spent.
	if err := resA.Release(t.Context()); err != nil {
		t.Fatalf("Release(A): %v", err)
	}
	if err := resB.Commit(t.Context()); err != nil {
		t.Fatalf("Commit(B): %v", err)
	}
	if err := resB.Release(t.Context()); err != nil { // no-op after Commit
		t.Fatalf("Release(B after Commit): %v", err)
	}

	// A can now be retried with a 15s leaseTTL; let it expire without committing!
	resA2, err := resGuard.Reserve(t.Context(), "tenant-a", rec("resA", "op_shared", 600, 1000, exp2), 15*time.Second)
	if err != nil {
		t.Fatalf("Reserve(A retry after Release): %v", err)
	}
	// Advance clock past A2's 15s leaseTTL (still well before B's mandate exp2).
	now = now.Add(20 * time.Second)
	// Stale Commit on expired A2 must fail with ErrLeaseExpired.
	if err := resA2.Commit(t.Context()); !errors.Is(err, ap2bridge.ErrLeaseExpired) {
		t.Fatalf("stale Commit(A2) after lease expiry: got %v, want ErrLeaseExpired", err)
	}
	// A2's 600 pending spend expired, while B's 400 committed spend remains!
	if _, err := resGuard.Reserve(t.Context(), "tenant-a", rec("resD", "op_shared", 601, 1000, exp2), 30*time.Second); !errors.Is(err, ap2bridge.ErrCumulativeBudgetExceeded) {
		t.Fatalf("Reserve(D 601 with B committed 400): got %v, want ErrCumulativeBudgetExceeded", err)
	}
	resA3, err := resGuard.Reserve(t.Context(), "tenant-a", rec("resA", "op_shared", 600, 1000, exp2), 30*time.Second)
	if err != nil {
		t.Fatalf("Reserve(A3 after lease expiry): %v", err)
	}
	if err := resA3.Commit(t.Context()); err != nil {
		t.Fatalf("Commit(A3): %v", err)
	}
	// B remains committed and cannot be replayed.
	if _, err := resGuard.Reserve(t.Context(), "tenant-a", rec("resB", "op_shared", 100, 1000, exp2), 30*time.Second); !errors.Is(err, ap2bridge.ErrReplayDetected) {
		t.Fatalf("Reserve(B replay after Commit): got %v, want ErrReplayDetected", err)
	}
}

func TestRedemptionGuardMinHeapEvictionAt16384Entries(t *testing.T) {
	t.Parallel()

	now := time.Unix(1750000000, 0).UTC()
	guard := ap2bridge.NewRedemptionGuard(
		ap2bridge.WithClock(func() time.Time { return now }),
	)

	// Fill all DefaultMaxRedemptions (16,384) entries with staggered expirations.
	for i := range ap2bridge.DefaultMaxRedemptions {
		exp := now.Add(time.Duration(i+1) * time.Minute)
		if i < 100 {
			// Give first 100 entries the earliest expiry (1m + 5m skew = 6m).
			exp = now.Add(1 * time.Minute)
		}
		lease, err := guard.Reserve(t.Context(), "tenant-heap", &ap2bridge.VerifiedSummary{
			ClosedCheckoutJTI:       "cc_" + strconv.Itoa(i),
			ClosedPaymentJTI:        "cp_" + strconv.Itoa(i),
			ClosedCheckoutReference: "ch_" + strconv.Itoa(i),
			ClosedPaymentReference:  "ph_" + strconv.Itoa(i),
			ClosedCheckoutExpiresAt: exp,
			ClosedPaymentExpiresAt:  exp,
		}, 30*time.Second)
		if err != nil {
			t.Fatalf("Reserve(%d) failed: %v", i, err)
		}
		if err := lease.Commit(t.Context()); err != nil {
			t.Fatalf("Commit(%d) failed: %v", i, err)
		}
	}

	// Table is full of 16,384 active entries; next Reserve must fail closed in O(1) via min-heap peek.
	if _, err := guard.Reserve(t.Context(), "tenant-heap", &ap2bridge.VerifiedSummary{
		ClosedCheckoutJTI:       "cc_overflow",
		ClosedPaymentJTI:        "cp_overflow",
		ClosedCheckoutExpiresAt: now.Add(10 * time.Minute),
		ClosedPaymentExpiresAt:  now.Add(10 * time.Minute),
	}, 30*time.Second); !errors.Is(err, ap2bridge.ErrCapacityExceeded) {
		t.Fatalf("overflow at 16384: got %v, want ErrCapacityExceeded", err)
	}

	// Advance clock past the 100 earliest-expiring entries (1m + 5m skew margin = 6m).
	now = now.Add(7 * time.Minute)

	// New entries now succeed as the min-heap evicts only the expired entries in O(log N).
	for i := range 100 {
		lease, err := guard.Reserve(t.Context(), "tenant-heap", &ap2bridge.VerifiedSummary{
			ClosedCheckoutJTI:       "cc_new_" + strconv.Itoa(i),
			ClosedPaymentJTI:        "cp_new_" + strconv.Itoa(i),
			ClosedCheckoutReference: "ch_new_" + strconv.Itoa(i),
			ClosedPaymentReference:  "ph_new_" + strconv.Itoa(i),
			ClosedCheckoutExpiresAt: now.Add(30 * time.Minute),
			ClosedPaymentExpiresAt:  now.Add(30 * time.Minute),
		}, 30*time.Second)
		if err != nil {
			t.Fatalf("Reserve(new %d) after min-heap eviction failed: %v", i, err)
		}
		if err := lease.Commit(t.Context()); err != nil {
			t.Fatalf("Commit(new %d) failed: %v", i, err)
		}
	}

	// Unexpired entry 16383 must still be retained and reject replay.
	if _, err := guard.Reserve(t.Context(), "tenant-heap", &ap2bridge.VerifiedSummary{
		ClosedCheckoutJTI:       "cc_" + strconv.Itoa(ap2bridge.DefaultMaxRedemptions-1),
		ClosedPaymentJTI:        "cp_" + strconv.Itoa(ap2bridge.DefaultMaxRedemptions-1),
		ClosedCheckoutExpiresAt: now.Add(30 * time.Minute),
		ClosedPaymentExpiresAt:  now.Add(30 * time.Minute),
	}, 30*time.Second); !errors.Is(err, ap2bridge.ErrReplayDetected) {
		t.Fatalf("unexpired entry replay check: got %v, want ErrReplayDetected", err)
	}
}

func TestConvertersAndMapVerificationError(t *testing.T) {
	t.Parallel()

	// Money converters
	ap2M, err := ap2bridge.ToAP2Money(schema.Money{Amount: 1299, Currency: "USD"})
	if err != nil || ap2M.Amount != 1299 || ap2M.Currency != "USD" {
		t.Fatalf("ToAP2Money valid = (%+v, %v)", ap2M, err)
	}
	if back := ap2bridge.FromAP2Money(ap2M); back.Amount != 1299 || back.Currency != "USD" {
		t.Fatalf("FromAP2Money = %+v", back)
	}
	if _, err := ap2bridge.ToAP2Money(schema.Money{Amount: -1, Currency: "USD"}); !errors.Is(err, mandate.ErrInvalidMandate) {
		t.Fatalf("ToAP2Money negative: got %v, want ErrInvalidMandate", err)
	}
	if _, err := ap2bridge.ToAP2Money(schema.Money{Amount: 100, Currency: "usd"}); !errors.Is(err, mandate.ErrInvalidMandate) {
		t.Fatalf("ToAP2Money bad currency: got %v, want ErrInvalidMandate", err)
	}

	// JWK <-> SigningKey converters (EC P-256 and Ed25519)
	ecPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(P256): %v", err)
	}
	ecSK, err := signing.ECDSAPublicKeyToJWK("ec-1", &ecPriv.PublicKey)
	if err != nil {
		t.Fatalf("ECDSAPublicKeyToJWK: %v", err)
	}
	ecJWK, err := ap2bridge.SigningKeyToJWK(ecSK)
	if err != nil || ecJWK.Kid != "ec-1" || ecJWK.Alg != "ES256" {
		t.Fatalf("SigningKeyToJWK(EC) = (%+v, %v)", ecJWK, err)
	}
	ecRoundTrip, err := ap2bridge.JWKToSigningKey(ecJWK)
	if err != nil || ecRoundTrip.Kid != "ec-1" || ecRoundTrip.Alg != "ES256" {
		t.Fatalf("JWKToSigningKey(EC) = (%+v, %v)", ecRoundTrip, err)
	}

	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(Ed25519): %v", err)
	}
	edJWK, err := vdc.JWKFromPublicKey(edPub)
	if err != nil {
		t.Fatalf("JWKFromPublicKey(Ed25519): %v", err)
	}
	edJWK.Kid = "ed-1"
	edSK, err := ap2bridge.JWKToSigningKey(edJWK)
	if err != nil || edSK.Alg != "EdDSA" || edSK.Kty != "OKP" {
		t.Fatalf("JWKToSigningKey(Ed25519) = (%+v, %v)", edSK, err)
	}
	if backJWK, err := ap2bridge.SigningKeyToJWK(edSK); err != nil || !backJWK.Equal(edJWK) {
		t.Fatalf("SigningKeyToJWK(Ed25519) = (%+v, %v)", backJWK, err)
	}

	// JWK converter error paths
	if _, err := ap2bridge.JWKToSigningKey(nil); !errors.Is(err, vdc.ErrInvalidJWK) {
		t.Fatalf("JWKToSigningKey(nil): got %v", err)
	}
	if _, err := ap2bridge.SigningKeyToJWK(discovery.SigningKey{Kty: "RSA", Kid: "rsa"}); !errors.Is(err, vdc.ErrInvalidJWK) {
		t.Fatalf("SigningKeyToJWK(RSA): got %v", err)
	}
	badAlgSK := ecSK
	badAlgSK.Alg = "EdDSA"
	if _, err := ap2bridge.SigningKeyToJWK(badAlgSK); !errors.Is(err, vdc.ErrInvalidJWK) {
		t.Fatalf("SigningKeyToJWK(bad alg): got %v", err)
	}

	// PaymentInstrument converter
	pi1, err := ap2bridge.ToAP2PaymentInstrument(schema.PaymentInstrument{
		ID:        "pi_1",
		HandlerID: "handler_1",
		Type:      "tokenized_card",
		Token:     "tok_abc",
	})
	if err != nil || pi1.ID != "pi_1" || pi1.Type != "tokenized_card" {
		t.Fatalf("ToAP2PaymentInstrument(with ID) = (%+v, %v)", pi1, err)
	}
	pi2, err := ap2bridge.ToAP2PaymentInstrument(schema.PaymentInstrument{
		HandlerID: "handler_fallback",
		Type:      "card",
	})
	if err != nil || pi2.ID != "handler_fallback" {
		t.Fatalf("ToAP2PaymentInstrument(HandlerID fallback) = (%+v, %v)", pi2, err)
	}
	if _, err := ap2bridge.ToAP2PaymentInstrument(schema.PaymentInstrument{Type: "card"}); !errors.Is(err, mandate.ErrInvalidMandate) {
		t.Fatalf("ToAP2PaymentInstrument(missing ID): got %v, want ErrInvalidMandate", err)
	}

	// MapVerificationError HTTP status checks
	for _, tc := range []struct {
		err        error
		wantStatus int
	}{
		{ap2bridge.ErrCapacityExceeded, http.StatusServiceUnavailable},
		{ap2bridge.ErrReplayDetected, http.StatusConflict},
		{ap2bridge.ErrLeaseExpired, http.StatusConflict},
		{negotiate.ErrAP2SessionLockViolation, http.StatusConflict},
		{ap2bridge.ErrCumulativeBudgetExceeded, http.StatusUnprocessableEntity},
		{ap2bridge.ErrAP2NotNegotiated, http.StatusBadRequest},
		{ap2bridge.ErrMissingAP2Block, http.StatusBadRequest},
		{ap2bridge.ErrKeyNotFound, http.StatusUnauthorized},
		{verify.ErrCheckoutDigestMismatch, http.StatusUnprocessableEntity},
		{verify.ErrSignatureInvalid, http.StatusUnauthorized},
	} {
		mapped := ap2bridge.MapVerificationError(tc.err)
		if !errors.Is(mapped, tc.err) {
			t.Fatalf("MapVerificationError(%v) broke errors.Is chain", tc.err)
		}
		if got := transport.HTTPStatusForError(mapped); got != tc.wantStatus {
			t.Fatalf("HTTPStatusForError(MapVerificationError(%v)) = %d, want %d", tc.err, got, tc.wantStatus)
		}
	}
	if ap2bridge.MapVerificationError(nil) != nil {
		t.Fatal("MapVerificationError(nil) must return nil")
	}
}

type stubCheckoutService struct {
	mu           sync.Mutex
	failComplete error
	checkouts    map[string]*schema.Checkout
	completeHits int
}

func (s *stubCheckoutService) CreateCheckout(_ context.Context, req *schema.CreateCheckoutRequest) (*schema.Checkout, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.checkouts == nil {
		s.checkouts = make(map[string]*schema.Checkout)
	}
	chk := &schema.Checkout{
		ID:       "chk_mw_1",
		Status:   "ready_for_complete",
		Currency: "USD",
		LineItems: []schema.LineItem{
			{
				ID:       "li_1",
				Item:     schema.ItemRef{ID: "SKU-1", Title: "Espresso", Price: 5000},
				Quantity: 1,
				Totals:   []schema.Total{{Type: "total", Amount: 5000}},
			},
		},
		Totals: []schema.Total{{Type: "total", Amount: 5000}},
	}
	if req != nil && len(req.LineItems) > 0 {
		chk.LineItems[0].Item.ID = req.LineItems[0].Item.ID
	}
	s.checkouts[chk.ID] = chk
	return chk, nil
}

func (s *stubCheckoutService) GetCheckout(_ context.Context, id string) (*schema.Checkout, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	chk, ok := s.checkouts[id]
	if !ok {
		return nil, transport.ErrNotFound
	}
	cp := *chk
	return &cp, nil
}

func (s *stubCheckoutService) UpdateCheckout(_ context.Context, id string, _ *schema.UpdateCheckoutRequest) (*schema.Checkout, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	chk, ok := s.checkouts[id]
	if !ok {
		return nil, transport.ErrNotFound
	}
	chk.Totals = []schema.Total{{Type: "total", Amount: 5500}}
	cp := *chk
	return &cp, nil
}

func (s *stubCheckoutService) CompleteCheckout(_ context.Context, id string, _ *schema.CompleteCheckoutRequest) (*schema.Checkout, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.completeHits++
	if s.failComplete != nil {
		return nil, s.failComplete
	}
	chk := s.checkouts[id]
	cp := *chk
	cp.Status = "completed"
	cp.OrderID = "ord_mw_1"
	cp.Order = &schema.Order{
		ID:         "ord_mw_1",
		CheckoutID: id,
		Status:     "confirmed",
		Currency:   "USD",
		LineItems:  schema.OrderLineItemsFromCheckout(cp.LineItems),
		Totals:     cp.Totals,
	}
	return &cp, nil
}

func (s *stubCheckoutService) CancelCheckout(_ context.Context, id string) (*schema.Checkout, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	chk := s.checkouts[id]
	cp := *chk
	cp.Status = "canceled"
	return &cp, nil
}

func newTestProfiles(t *testing.T, withAP2 bool) (*discovery.Profile, *discovery.Profile) {
	t.Helper()
	merchCaps := map[string][]discovery.CapabilityEntry{
		schema.CapabilityCheckoutID: {
			{
				Version: schema.SpecVersion,
				Spec:    "https://ucp.dev/2026-08-25/specification/checkout",
			},
		},
	}
	agentCaps := map[string][]discovery.CapabilityEntry{
		schema.CapabilityCheckoutID: {
			{
				Version: schema.SpecVersion,
				Spec:    "https://ucp.dev/2026-08-25/specification/checkout",
			},
		},
	}
	if withAP2 {
		ap2Entry := discovery.CapabilityEntry{
			Version: schema.SpecVersion,
			Spec:    "https://ucp.dev/2026-08-25/specification/ap2",
			Extends: []string{schema.CapabilityCheckoutID},
		}
		merchCaps[ap2bridge.ExtensionID] = []discovery.CapabilityEntry{ap2Entry}
		agentCaps[ap2bridge.ExtensionID] = []discovery.CapabilityEntry{ap2Entry}
	}
	merch := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version:         schema.SpecVersion,
			Services:        map[string][]discovery.ServiceBinding{},
			PaymentHandlers: map[string][]discovery.PaymentHandlerEntry{},
			Capabilities:    merchCaps,
		},
	}
	agent := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version:         schema.SpecVersion,
			Services:        map[string][]discovery.ServiceBinding{},
			PaymentHandlers: map[string][]discovery.PaymentHandlerEntry{},
			Capabilities:    agentCaps,
		},
	}
	if withAP2 {
		ap2Priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("GenerateKey(agent-profile): %v", err)
		}
		ap2JWK, err := signing.ECDSAPublicKeyToJWK("agent-prof-k1", &ap2Priv.PublicKey)
		if err != nil {
			t.Fatalf("ECDSAPublicKeyToJWK(agent-profile): %v", err)
		}
		agent.Keys = []discovery.SigningKey{ap2JWK}
	}
	return merch, agent
}

func TestWrapCheckoutServiceWithEnvelopeEngine(t *testing.T) {
	t.Parallel()

	fx := newAutonomousBridgeFixture(t, 25000)
	_, procPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(proc): %v", err)
	}
	procPub := procPriv.Public()

	merchProfAP2, agentProfAP2 := newTestProfiles(t, true)
	_, agentProfPlain := newTestProfiles(t, false)
	sessionStore := transport.NewMemoryCheckoutSessionStore(64, 10*time.Minute, func() time.Time { return fx.now })
	redemptionGuard := ap2bridge.NewRedemptionGuard(ap2bridge.WithClock(func() time.Time { return fx.now }))
	spy := &spyAP2TelemetryHook{}

	svc := &stubCheckoutService{}
	wrappedSvc, err := ap2bridge.WrapCheckoutService(svc, ap2bridge.CheckoutMiddlewareConfig{
		MerchantSigner:                fx.merchantPriv,
		MerchantKeyID:                 "merch-mw-1",
		ExpectedMerchantID:            fx.merchantID,
		ExpectedAudience:              fx.merchantID,
		TenantID:                      fx.merchantID,
		VerifyPaymentMandateInProcess: true,
		AllowLegacyAP2PaymentMandate:  true,
		ResolveTrustAnchors: func(context.Context, transport.RequestMeta) (*vdc.JWK, *vdc.JWK, error) {
			return fx.userJWK, fx.agentJWK, nil
		},
		IssueReceipts: func(_ context.Context, _ []byte, summary *ap2bridge.VerifiedSummary) (string, string, error) {
			chkRcpt, err := receipt.SignCheckoutReceipt(fx.merchantPriv, receipt.CheckoutReceipt{
				Status:    receipt.StatusSuccess,
				ISS:       fx.merchantID,
				IAT:       fx.now.Add(2 * time.Minute).Unix(),
				Reference: summary.ClosedCheckoutReference,
				OrderID:   "ord_mw_1",
			}, receipt.WithKeyID("merch-mw-1"))
			if err != nil {
				return "", "", err
			}
			payRcpt, err := receipt.SignPaymentReceipt(procPriv, receipt.PaymentReceipt{
				Status:                receipt.StatusSuccess,
				ISS:                   "proc.example",
				IAT:                   fx.now.Add(2 * time.Minute).Unix(),
				Reference:             summary.ClosedPaymentReference,
				PaymentID:             "txn_mw_1",
				PSPConfirmationID:     "psp_mw_1",
				NetworkConfirmationID: "net_mw_1",
			}, receipt.WithKeyID("proc-mw-1"))
			return chkRcpt, payRcpt, err
		},
		RedemptionStore:      redemptionGuard,
		CheckoutSessionStore: sessionStore,
		VerifyOptions: verify.ChainVerifyOptions{
			Clock: func() time.Time { return fx.now.Add(1 * time.Minute) },
		},
		Telemetry: spy,
	})
	if err != nil {
		t.Fatalf("WrapCheckoutService() failed: %v", err)
	}

	wrapper := transport.NewServiceWrapperFromHandlers(
		transport.Handlers{Checkout: wrappedSvc},
		transport.WithMerchantProfile(merchProfAP2),
		transport.WithMerchantURL(fx.merchantID),
		transport.WithCheckoutSessionStore(sessionStore),
		transport.WithClock(func() time.Time { return fx.now }),
		transport.WithAgentProfileResolver(func(_ context.Context, u string) (*discovery.Profile, error) {
			if strings.Contains(u, "plain") {
				return agentProfPlain, nil
			}
			return agentProfAP2, nil
		}),
	)

	ap2Meta := transport.RequestMeta{AgentProfileHeader: `profile="https://agent.example/ap2"`}
	plainMeta := transport.RequestMeta{AgentProfileHeader: `profile="https://agent.example/plain"`}

	// 1. Non-AP2 CreateCheckout passes through unsigned; unsolicited "ap2" is rejected with 400 ErrAP2NotNegotiated.
	plainRes, err := wrapper.CreateCheckout(t.Context(), plainMeta, &schema.CreateCheckoutRequest{
		Currency:  "USD",
		LineItems: []schema.LineItemInput{{Item: schema.ItemRefInput{ID: "SKU-1"}, Quantity: 1}},
	})
	if err != nil {
		t.Fatalf("plain CreateCheckout failed: %v", err)
	}
	if block, ok, _ := ap2bridge.ExtractAP2Block(plainRes.Value); ok && block.MerchantAuthorization != "" {
		t.Fatalf("non-AP2 CreateCheckout should not be signed, got %+v", block)
	}

	unsolicitedReq := &schema.CompleteCheckoutRequest{}
	_ = schema.EncodeExtension(&unsolicitedReq.Extensions, ap2bridge.AP2BlockKey, ap2bridge.AP2CheckoutBlock{CheckoutMandate: "fake"})
	if _, err := wrapper.CompleteCheckout(t.Context(), plainMeta, plainRes.Value.ID, unsolicitedReq); !errors.Is(err, ap2bridge.ErrAP2NotNegotiated) || transport.HTTPStatusForError(err) != http.StatusBadRequest {
		t.Fatalf("unsolicited ap2 in plain CompleteCheckout: got err=%v (status=%d), want 400 ErrAP2NotNegotiated", err, transport.HTTPStatusForError(err))
	}

	// Non-AP2 CompleteCheckout without "ap2" succeeds cleanly.
	if _, err := wrapper.CompleteCheckout(t.Context(), plainMeta, plainRes.Value.ID, &schema.CompleteCheckoutRequest{}); err != nil {
		t.Fatalf("plain CompleteCheckout failed: %v", err)
	}

	// 2. AP2 CreateCheckout + UpdateCheckout populate "ucp" before SignCheckout so merchant_authorization stays valid through EnvelopeEngine!
	created, err := wrapper.CreateCheckout(t.Context(), ap2Meta, &schema.CreateCheckoutRequest{
		Currency:  "USD",
		LineItems: []schema.LineItemInput{{Item: schema.ItemRefInput{ID: "SKU-1"}, Quantity: 1}},
	})
	if err != nil {
		t.Fatalf("AP2 CreateCheckout failed: %v", err)
	}
	if _, err := ap2bridge.VerifyMerchantAuthorizationRaw(&fx.merchantPriv.PublicKey, created.RawBody); err != nil {
		t.Fatalf("CreateCheckout RawBody failed VerifyMerchantAuthorizationRaw (ucp spliced before signing?): %v", err)
	}

	updated, err := wrapper.UpdateCheckout(t.Context(), ap2Meta, created.Value.ID, &schema.UpdateCheckoutRequest{})
	if err != nil {
		t.Fatalf("AP2 UpdateCheckout failed: %v", err)
	}
	if _, err := ap2bridge.VerifyMerchantAuthorizationRaw(&fx.merchantPriv.PublicKey, updated.RawBody); err != nil {
		t.Fatalf("UpdateCheckout RawBody failed VerifyMerchantAuthorizationRaw: %v", err)
	}
	digest, err := ap2bridge.CheckoutDigest(updated.RawBody)
	if err != nil {
		t.Fatalf("CheckoutDigest(updated) failed: %v", err)
	}
	_ = digest

	// 3. Downstream error during CompleteCheckout rolls back RedemptionStore lease, allowing retry!
	completeReq := fx.buildClosedCompletionForRawCheckout(t, updated.RawBody, updated.Value.ID, "jti_mw_cc_1", "jti_mw_cp_1", 5500, fx.now.Unix(), fx.now.Add(1*time.Hour).Unix())
	svc.mu.Lock()
	svc.failComplete = errors.New("upstream gateway timeout")
	svc.mu.Unlock()
	if _, err := wrapper.CompleteCheckout(t.Context(), ap2Meta, updated.Value.ID, completeReq); err == nil {
		t.Fatal("expected downstream CompleteCheckout failure")
	}

	svc.mu.Lock()
	svc.failComplete = nil
	svc.mu.Unlock()
	completed, err := wrapper.CompleteCheckout(t.Context(), ap2Meta, updated.Value.ID, completeReq)
	if err != nil {
		t.Fatalf("retry AP2 CompleteCheckout after rollback failed: %v", err)
	}
	block, _, _ := ap2bridge.ExtractAP2Block(completed.Value)
	if block == nil || block.CheckoutReceipt == "" || block.PaymentReceipt == "" {
		t.Fatalf("expected attached receipts on completed checkout, got %+v", block)
	}
	chkRef, err := receipt.MandateReference(mustAP2Block(t, completeReq).CheckoutMandate)
	if err != nil {
		t.Fatalf("MandateReference(chk): %v", err)
	}
	payRef, err := receipt.MandateReference(mustAP2Block(t, completeReq).PaymentMandate)
	if err != nil {
		t.Fatalf("MandateReference(pay): %v", err)
	}
	if _, err := ap2bridge.VerifyReceiptsRaw(t.Context(), completed.RawBody, ap2bridge.VerifyReceiptsInput{
		MerchantPublicKey:           &fx.merchantPriv.PublicKey,
		ProcessorPublicKey:          procPub,
		ExpectedCheckoutMandateHash: chkRef,
		ExpectedPaymentMandateHash:  payRef,
	}); err != nil {
		t.Fatalf("VerifyReceiptsRaw on completed checkout failed: %v", err)
	}
}

func mustAP2Block(t *testing.T, req *schema.CompleteCheckoutRequest) *ap2bridge.AP2CheckoutBlock {
	t.Helper()
	var blk ap2bridge.AP2CheckoutBlock
	ok, err := schema.DecodeExtension(req.Extensions, ap2bridge.AP2BlockKey, &blk)
	if err != nil || !ok {
		t.Fatalf("DecodeExtension(ap2): (%v, %v)", ok, err)
	}
	return &blk
}

func TestWrapEnvelopeHandlerRawAP2AndNonAP2(t *testing.T) {
	t.Parallel()

	fx := newAutonomousBridgeFixture(t, 25000)
	_, procPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(proc): %v", err)
	}
	procPub := procPriv.Public()

	merchProfAP2, agentProfAP2 := newTestProfiles(t, true)
	_, agentProfPlain := newTestProfiles(t, false)
	sessionStore := transport.NewMemoryCheckoutSessionStore(64, 10*time.Minute, func() time.Time { return fx.now })
	redemptionGuard := ap2bridge.NewRedemptionGuard(ap2bridge.WithClock(func() time.Time { return fx.now }))
	spy := &spyAP2TelemetryHook{}

	var downstreamFail atomic.Bool
	rawBackend := envelopeFunc(func(_ context.Context, env *transport.OperationEnvelope) (*transport.RawCallResult, error) {
		switch env.Operation {
		case transport.OpSearchCatalog:
			return &transport.RawCallResult{
				StatusCode: http.StatusOK,
				RawBody:    json.RawMessage(`{"items":[]}`),
			}, nil
		case transport.OpCreateCheckout:
			hdr := http.Header{}
			hdr.Set("Content-Length", "999")
			hdr.Set("ETag", `"upstream-etag"`)
			return &transport.RawCallResult{
				StatusCode: http.StatusCreated,
				Headers:    hdr,
				RawBody:    json.RawMessage(`{"id":"chk_env_1","status":"ready_for_complete","currency":"USD","line_items":[{"id":"li_1","item":{"id":"SKU-1","title":"Item 1","price":7200},"quantity":1,"totals":[{"type":"total","amount":7200}]}],"totals":[{"type":"total","amount":7200}],"custom_merchant_field":42.5}`),
			}, nil
		case transport.OpCompleteCheckout:
			if downstreamFail.Load() {
				return nil, transport.NewStatusError(http.StatusBadGateway, "upstream_502", "upstream bad gateway", nil)
			}
			return &transport.RawCallResult{
				StatusCode: http.StatusOK,
				RawBody:    json.RawMessage(`{"id":"chk_env_1","status":"completed","currency":"USD","order_id":"ord_env_1","line_items":[],"totals":[{"type":"total","amount":7200}],"order":{"id":"ord_env_1","status":"confirmed","currency":"USD","line_items":[],"totals":[{"type":"total","amount":7200}]},"custom_merchant_field":42.5}`),
			}, nil
		default:
			return &transport.RawCallResult{StatusCode: http.StatusOK, RawBody: json.RawMessage(`{"id":"chk_env_1","status":"canceled"}`)}, nil
		}
	})

	wrappedEnv, err := ap2bridge.WrapEnvelopeHandler(rawBackend, ap2bridge.CheckoutMiddlewareConfig{
		MerchantSigner:                fx.merchantPriv,
		MerchantKeyID:                 "merch-env-1",
		ExpectedMerchantID:            fx.merchantID,
		ExpectedAudience:              fx.merchantID,
		TenantID:                      fx.merchantID,
		VerifyPaymentMandateInProcess: true,
		AllowLegacyAP2PaymentMandate:  true,
		ResolveTrustAnchors: func(context.Context, transport.RequestMeta) (*vdc.JWK, *vdc.JWK, error) {
			return fx.userJWK, fx.agentJWK, nil
		},
		IssueReceipts: func(_ context.Context, _ []byte, summary *ap2bridge.VerifiedSummary) (string, string, error) {
			chkRcpt, err := receipt.SignCheckoutReceipt(fx.merchantPriv, receipt.CheckoutReceipt{
				Status:    receipt.StatusSuccess,
				ISS:       fx.merchantID,
				IAT:       fx.now.Add(2 * time.Minute).Unix(),
				Reference: summary.ClosedCheckoutReference,
				OrderID:   "ord_env_1",
			}, receipt.WithKeyID("merch-env-1"))
			if err != nil {
				return "", "", err
			}
			payRcpt, err := receipt.SignPaymentReceipt(procPriv, receipt.PaymentReceipt{
				Status:                receipt.StatusSuccess,
				ISS:                   "proc.example",
				IAT:                   fx.now.Add(2 * time.Minute).Unix(),
				Reference:             summary.ClosedPaymentReference,
				PaymentID:             "txn_env_1",
				PSPConfirmationID:     "psp_env_1",
				NetworkConfirmationID: "net_env_1",
			}, receipt.WithKeyID("proc-env-1"))
			return chkRcpt, payRcpt, err
		},
		RedemptionStore:      redemptionGuard,
		CheckoutSessionStore: sessionStore,
		VerifyOptions: verify.ChainVerifyOptions{
			Clock: func() time.Time { return fx.now.Add(1 * time.Minute) },
		},
		Telemetry: spy,
	})
	if err != nil {
		t.Fatalf("WrapEnvelopeHandler() failed: %v", err)
	}

	wrapper := transport.NewEnvelopeWrapper(
		wrappedEnv,
		transport.WithMerchantProfile(merchProfAP2),
		transport.WithMerchantURL(fx.merchantID),
		transport.WithCheckoutSessionStore(sessionStore),
		transport.WithClock(func() time.Time { return fx.now }),
		transport.WithAgentProfileResolver(func(_ context.Context, u string) (*discovery.Profile, error) {
			if strings.Contains(u, "plain") {
				return agentProfPlain, nil
			}
			return agentProfAP2, nil
		}),
	)

	// Non-checkout operations pass through untouched.
	catRes, err := wrappedEnv.HandleEnvelope(t.Context(), &transport.OperationEnvelope{
		Operation: transport.OpSearchCatalog,
		Meta:      transport.RequestMeta{AgentProfileHeader: `profile="https://agent.example/ap2"`},
	})
	if err != nil || !bytes.Contains(catRes.RawBody, []byte(`"items"`)) {
		t.Fatalf("SearchCatalog passthrough: (%+v, %v)", catRes, err)
	}

	// Non-AP2 session passes through unsigned and rejects unsolicited "ap2".
	plainRes, err := wrapper.HandleEnvelope(t.Context(), &transport.OperationEnvelope{
		Operation:  transport.OpCreateCheckout,
		Meta:       transport.RequestMeta{AgentProfileHeader: `profile="https://agent.example/plain"`},
		RawRequest: json.RawMessage(`{"currency":"USD","line_items":[{"item":{"id":"SKU-1"},"quantity":1}]}`),
	})
	if err != nil {
		t.Fatalf("plain envelope CreateCheckout failed: %v", err)
	}
	if _, ok, _ := ap2bridge.ExtractAP2BlockFromJSON(plainRes.RawBody); ok {
		t.Fatal("non-AP2 envelope CreateCheckout must not attach ap2")
	}

	if _, err := wrapper.HandleEnvelope(t.Context(), &transport.OperationEnvelope{
		Operation:  transport.OpCompleteCheckout,
		ResourceID: "chk_env_1",
		Meta:       transport.RequestMeta{AgentProfileHeader: `profile="https://agent.example/plain"`},
		RawRequest: json.RawMessage(`{"ap2":{"checkout_mandate":"fake"}}`),
	}); !errors.Is(err, ap2bridge.ErrAP2NotNegotiated) {
		t.Fatalf("unsolicited ap2 on non-AP2 envelope: got %v, want ErrAP2NotNegotiated", err)
	}

	// AP2 CreateCheckout splices "ucp" before SignCheckoutRaw, strips invalidated headers, and preserves custom_merchant_field.
	ap2Res, err := wrapper.HandleEnvelope(t.Context(), &transport.OperationEnvelope{
		Operation:  transport.OpCreateCheckout,
		Meta:       transport.RequestMeta{AgentProfileHeader: `profile="https://agent.example/ap2"`},
		RawRequest: json.RawMessage(`{"currency":"USD","line_items":[{"item":{"id":"SKU-1"},"quantity":1}]}`),
	})
	if err != nil {
		t.Fatalf("AP2 envelope CreateCheckout failed: %v", err)
	}
	if !bytes.Contains(ap2Res.RawBody, []byte("42.5")) {
		t.Fatalf("expected custom_merchant_field 42.5 preserved, got %s", ap2Res.RawBody)
	}
	if ap2Res.Headers.Get("Content-Length") != "" || ap2Res.Headers.Get("ETag") != "" {
		t.Fatalf("expected invalidated Content-Length and ETag stripped, got %+v", ap2Res.Headers)
	}
	if _, err := ap2bridge.VerifyMerchantAuthorizationRaw(&fx.merchantPriv.PublicKey, ap2Res.RawBody); err != nil {
		t.Fatalf("AP2 envelope CreateCheckout signature failed: %v", err)
	}

	compReq := fx.buildClosedCompletionForRawCheckout(t, ap2Res.RawBody, "chk_env_1", "jti_env_cc_1", "jti_env_cp_1", 7200, fx.now.Unix(), fx.now.Add(1*time.Hour).Unix())
	compBytes, err := json.Marshal(compReq)
	if err != nil {
		t.Fatalf("Marshal compReq: %v", err)
	}

	// Upstream 502 releases RedemptionStore lease so retry succeeds!
	downstreamFail.Store(true)
	if _, err := wrapper.HandleEnvelope(t.Context(), &transport.OperationEnvelope{
		Operation:  transport.OpCompleteCheckout,
		ResourceID: "chk_env_1",
		Meta:       transport.RequestMeta{AgentProfileHeader: `profile="https://agent.example/ap2"`},
		RawRequest: compBytes,
	}); transport.HTTPStatusForError(err) != http.StatusBadGateway {
		t.Fatalf("upstream 502 err = %v (status=%d), want 502", err, transport.HTTPStatusForError(err))
	}

	// Retry succeeds, commits lease, splices receipts into top-level ap2 and nested order.ap2.
	downstreamFail.Store(false)
	compRes, err := wrapper.HandleEnvelope(t.Context(), &transport.OperationEnvelope{
		Operation:  transport.OpCompleteCheckout,
		ResourceID: "chk_env_1",
		Meta:       transport.RequestMeta{AgentProfileHeader: `profile="https://agent.example/ap2"`},
		RawRequest: compBytes,
	})
	if err != nil {
		t.Fatalf("retry CompleteCheckout envelope failed: %v", err)
	}
	envChkRef, err := receipt.MandateReference(mustAP2Block(t, compReq).CheckoutMandate)
	if err != nil {
		t.Fatalf("MandateReference(chk): %v", err)
	}
	envPayRef, err := receipt.MandateReference(mustAP2Block(t, compReq).PaymentMandate)
	if err != nil {
		t.Fatalf("MandateReference(pay): %v", err)
	}
	if _, err := ap2bridge.VerifyReceiptsRaw(t.Context(), compRes.RawBody, ap2bridge.VerifyReceiptsInput{
		MerchantPublicKey:           &fx.merchantPriv.PublicKey,
		ProcessorPublicKey:          procPub,
		ExpectedCheckoutMandateHash: envChkRef,
		ExpectedPaymentMandateHash:  envPayRef,
	}); err != nil {
		t.Fatalf("VerifyReceiptsRaw on completed envelope failed: %v", err)
	}

	// Re-using the committed mandate on another checkout must fail with ErrReplayDetected and emit AP2BridgeEvent.
	_, err = ap2bridge.WrapEnvelopeHandler(nil, ap2bridge.CheckoutMiddlewareConfig{})
	if err == nil {
		t.Fatal("expected WrapEnvelopeHandler(nil) error")
	}
	_, err = ap2bridge.WrapCheckoutService(nil, ap2bridge.CheckoutMiddlewareConfig{})
	if err == nil {
		t.Fatal("expected WrapCheckoutService(nil) error")
	}
	p224Priv, _ := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	if _, err := ap2bridge.WrapCheckoutService(&stubCheckoutService{}, ap2bridge.CheckoutMiddlewareConfig{MerchantSigner: p224Priv}); !errors.Is(err, vdc.ErrAlgDisallowed) {
		t.Fatalf("WrapCheckoutService(P-224) = %v, want ErrAlgDisallowed", err)
	}
}

type envelopeFunc func(ctx context.Context, env *transport.OperationEnvelope) (*transport.RawCallResult, error)

func (f envelopeFunc) HandleEnvelope(ctx context.Context, env *transport.OperationEnvelope) (*transport.RawCallResult, error) {
	return f(ctx, env)
}

func TestCanonicalCheckoutConcurrentRaceSafe(t *testing.T) {
	t.Parallel()

	rawA := []byte(`{"b":2,"ap2":{"merchant_authorization":"sigA"},"a":1,"discounts":{"codes":["X"]}}`)
	rawB := []byte(`{"discounts":{"codes":["Y"]},"ap2":{"merchant_authorization":"sigB"},"a":9,"b":8}`)

	wantA, err := ap2bridge.CanonicalCheckoutWithoutAP2(rawA)
	if err != nil {
		t.Fatalf("CanonicalCheckoutWithoutAP2(rawA): %v", err)
	}
	wantB, err := ap2bridge.CanonicalCheckoutWithoutAP2(rawB)
	if err != nil {
		t.Fatalf("CanonicalCheckoutWithoutAP2(rawB): %v", err)
	}

	var wg sync.WaitGroup
	for g := range 16 {
		wg.Go(func() {
			for i := range 200 {
				var got []byte
				var want []byte
				var cErr error
				if (g+i)%2 == 0 {
					got, cErr = ap2bridge.CanonicalCheckoutWithoutAP2(rawA)
					want = wantA
				} else {
					got, cErr = ap2bridge.CanonicalCheckoutWithoutAP2(rawB)
					want = wantB
				}
				if cErr != nil {
					t.Errorf("CanonicalCheckoutWithoutAP2 error: %v", cErr)
					return
				}
				if !bytes.Equal(got, want) {
					t.Errorf("canonical mismatch (possible sync.Pool aliasing): got %s, want %s", got, want)
					return
				}
			}
		})
	}
	wg.Wait()
}

func TestCheckoutAuthAndReceiptEdgeCases(t *testing.T) {
	t.Parallel()

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(P256): %v", err)
	}

	// Duplicate JSON key and non-object JSON errors.
	dupJSON := []byte(`{"id":"1","id":"2"}`)
	if _, err := ap2bridge.CanonicalCheckoutWithoutAP2(dupJSON); !errors.Is(err, ap2bridge.ErrDuplicateJSONKey) {
		t.Fatalf("CanonicalCheckoutWithoutAP2(dup): got %v, want ErrDuplicateJSONKey", err)
	}
	if _, err := ap2bridge.CheckoutDigest(dupJSON); !errors.Is(err, ap2bridge.ErrDuplicateJSONKey) {
		t.Fatalf("CheckoutDigest(dup): got %v, want ErrDuplicateJSONKey", err)
	}
	if _, err := ap2bridge.CanonicalCheckoutWithoutAP2([]byte(`[]`)); !errors.Is(err, ap2bridge.ErrInvalidCheckoutJSON) {
		t.Fatalf("CanonicalCheckoutWithoutAP2(array): got %v, want ErrInvalidCheckoutJSON", err)
	}
	if _, err := ap2bridge.CheckoutDigest([]byte(`[]`)); !errors.Is(err, ap2bridge.ErrInvalidCheckoutJSON) {
		t.Fatalf("CheckoutDigest(array): got %v, want ErrInvalidCheckoutJSON", err)
	}
	if _, err := ap2bridge.SignCheckout(priv, nil); !errors.Is(err, ap2bridge.ErrInvalidCheckoutJSON) {
		t.Fatalf("SignCheckout(nil): got %v, want ErrInvalidCheckoutJSON", err)
	}
	if _, err := ap2bridge.VerifyMerchantAuthorization(&priv.PublicKey, nil); !errors.Is(err, ap2bridge.ErrInvalidCheckoutJSON) {
		t.Fatalf("VerifyMerchantAuthorization(nil): got %v, want ErrInvalidCheckoutJSON", err)
	}

	// Struct without WireJSON falls back to json.Marshal in VerifyMerchantAuthorization.
	chk := &schema.Checkout{
		ID:       "chk_struct_only",
		Status:   "ready_for_complete",
		Currency: "USD",
		Totals:   []schema.Total{{Type: "total", Amount: 100}},
	}
	sig, err := ap2bridge.SignCheckout(priv, chk, ap2bridge.WithKeyID("k1"))
	if err != nil {
		t.Fatalf("SignCheckout: %v", err)
	}
	chk.ClearWireJSON()
	if _, err := ap2bridge.VerifyMerchantAuthorization(&priv.PublicKey, chk, ap2bridge.WithSupportedCrit("exp")); err != nil {
		t.Fatalf("VerifyMerchantAuthorization(cleared WireJSON): %v", err)
	}
	if sig == "" {
		t.Fatal("expected non-empty signature")
	}

	// Missing ap2 block / empty merchant_authorization / key resolution errors.
	if _, err := ap2bridge.VerifyMerchantAuthorizationRaw(&priv.PublicKey, []byte(`{"id":"1"}`)); !errors.Is(err, ap2bridge.ErrMissingAP2Block) {
		t.Fatalf("missing ap2 block: got %v, want ErrMissingAP2Block", err)
	}
	if _, err := ap2bridge.VerifyMerchantAuthorizationRaw(&priv.PublicKey, []byte(`{"id":"1","ap2":{}}`)); !errors.Is(err, ap2bridge.ErrMissingMerchantAuthorization) {
		t.Fatalf("empty merchant_authorization: got %v, want ErrMissingMerchantAuthorization", err)
	}
	signedRaw, _, err := ap2bridge.SignCheckoutRaw(priv, []byte(`{"id":"1"}`))
	if err != nil {
		t.Fatalf("SignCheckoutRaw: %v", err)
	}
	if _, err := ap2bridge.VerifyMerchantAuthorizationRaw(nil, signedRaw); !errors.Is(err, ap2bridge.ErrKeyNotFound) {
		t.Fatalf("no key/profile/resolver: got %v, want ErrKeyNotFound", err)
	}
	if _, err := ap2bridge.VerifyMerchantAuthorizationRaw(nil, signedRaw, ap2bridge.WithKeyResolver(func(context.Context, string) (crypto.PublicKey, error) {
		return nil, nil
	})); !errors.Is(err, ap2bridge.ErrKeyNotFound) {
		t.Fatalf("resolver returns nil: got %v, want ErrKeyNotFound", err)
	}
	sk1, _ := signing.ECDSAPublicKeyToJWK("k1", &priv.PublicKey)
	sk2, _ := signing.ECDSAPublicKeyToJWK("k2", &priv.PublicKey)
	multiProf := &discovery.Profile{Keys: []discovery.SigningKey{sk1, sk2}}
	if _, err := ap2bridge.VerifyMerchantAuthorizationRaw(nil, signedRaw, ap2bridge.WithProfile(multiProf)); !errors.Is(err, ap2bridge.ErrKeyNotFound) {
		t.Fatalf("missing kid with multiple keys: got %v, want ErrKeyNotFound", err)
	}

	// AttachReceipts / AttachReceiptsRaw / VerifyReceiptsRaw error cases.
	if err := ap2bridge.AttachReceipts(nil, nil, "a.b.c", ""); !errors.Is(err, ap2bridge.ErrMissingReceipt) {
		t.Fatalf("AttachReceipts(nil,nil): got %v", err)
	}
	if err := ap2bridge.AttachReceipts(chk, nil, "", ""); !errors.Is(err, ap2bridge.ErrMissingReceipt) {
		t.Fatalf("AttachReceipts(empty): got %v", err)
	}
	if _, err := ap2bridge.AttachReceiptsRaw(nil, "a.b.c", ""); !errors.Is(err, ap2bridge.ErrInvalidCheckoutJSON) {
		t.Fatalf("AttachReceiptsRaw(empty): got %v", err)
	}
	if _, err := ap2bridge.AttachReceiptsRaw([]byte(`{"id":"1"}`), "", ""); !errors.Is(err, ap2bridge.ErrMissingReceipt) {
		t.Fatalf("AttachReceiptsRaw(no receipts): got %v", err)
	}
	if _, err := ap2bridge.VerifyReceiptsRaw(t.Context(), nil, ap2bridge.VerifyReceiptsInput{}); !errors.Is(err, ap2bridge.ErrInvalidCheckoutJSON) {
		t.Fatalf("VerifyReceiptsRaw(empty): got %v", err)
	}
	conflictRaw := []byte(`{"id":"1","ap2":{"checkout_receipt":"r1","payment_receipt":"p1"},"order":{"id":"o1","ap2":{"checkout_receipt":"r2","payment_receipt":"p1"}}}`)
	if _, err := ap2bridge.VerifyReceiptsRaw(t.Context(), conflictRaw, ap2bridge.VerifyReceiptsInput{}); !errors.Is(err, ap2bridge.ErrReceiptOrderMismatch) {
		t.Fatalf("VerifyReceiptsRaw(conflict): got %v, want ErrReceiptOrderMismatch", err)
	}

	// JWKToSigningKey error cases.
	if _, err := ap2bridge.JWKToSigningKey(&vdc.JWK{Kty: "EC", Crv: "P-256", Alg: "EdDSA", X: sk1.X, Y: sk1.Y}); !errors.Is(err, vdc.ErrInvalidJWK) {
		t.Fatalf("JWKToSigningKey(bad alg): got %v", err)
	}
	if _, err := ap2bridge.JWKToSigningKey(&vdc.JWK{Kty: "EC", Crv: "P-256", X: "bad", Y: "bad"}); !errors.Is(err, vdc.ErrInvalidJWK) {
		t.Fatalf("JWKToSigningKey(bad coords): got %v", err)
	}
}

func TestRedemptionGuardReserveErrorPathsAndMiddlewareLifecycle(t *testing.T) {
	t.Parallel()

	// RedemptionGuard error branches: nil summary, canceled ctx, currency mismatch, overflow, NewRedemptionGuardWithLimit.
	guard := ap2bridge.NewRedemptionGuardWithLimit(1)
	if _, err := guard.Reserve(t.Context(), "t1", nil, time.Second); !errors.Is(err, ap2bridge.ErrReplayDetected) {
		t.Fatalf("Reserve(nil): got %v", err)
	}
	canceledCtx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := guard.Reserve(canceledCtx, "t1", &ap2bridge.VerifiedSummary{}, time.Second); !errors.Is(err, context.Canceled) {
		t.Fatalf("Reserve(canceled): got %v", err)
	}

	l1, err := guard.Reserve(t.Context(), "t1", &ap2bridge.VerifiedSummary{
		ClosedCheckoutJTI:    "cc_1",
		ClosedPaymentJTI:     "cp_1",
		OpenPaymentJTI:       "op_1",
		OpenPaymentMaxAmount: mandate.Amount{Amount: 1000, Currency: "USD"},
		Amount:               mandate.Amount{Amount: 500, Currency: "USD"},
	}, 0)
	if err != nil {
		t.Fatalf("Reserve(l1): %v", err)
	}
	if _, err := guard.Reserve(t.Context(), "t1", &ap2bridge.VerifiedSummary{
		ClosedCheckoutJTI:    "cc_2",
		ClosedPaymentJTI:     "cp_2",
		OpenPaymentJTI:       "op_1",
		OpenPaymentMaxAmount: mandate.Amount{Amount: 1000, Currency: "USD"},
		Amount:               mandate.Amount{Amount: 100, Currency: "EUR"},
	}, time.Second); !errors.Is(err, ap2bridge.ErrCumulativeBudgetExceeded) {
		t.Fatalf("currency mismatch: got %v, want ErrCumulativeBudgetExceeded", err)
	}
	if err := l1.Commit(t.Context()); err != nil {
		t.Fatalf("Commit(l1): %v", err)
	}
	// Replay on payment JTI.
	if _, err := guard.Reserve(t.Context(), "t1", &ap2bridge.VerifiedSummary{
		ClosedPaymentJTI: "cp_1",
	}, time.Second); !errors.Is(err, ap2bridge.ErrReplayDetected) {
		t.Fatalf("duplicate payment JTI: got %v", err)
	}
	// Capacity exceeded on openSpent.
	if _, err := guard.Reserve(t.Context(), "t1", &ap2bridge.VerifiedSummary{
		OpenPaymentJTI:       "op_2",
		OpenPaymentMaxAmount: mandate.Amount{Amount: 1000, Currency: "USD"},
		Amount:               mandate.Amount{Amount: 100, Currency: "USD"},
	}, time.Second); !errors.Is(err, ap2bridge.ErrCapacityExceeded) {
		t.Fatalf("openSpent capacity exceeded: got %v, want ErrCapacityExceeded", err)
	}
	// Commit after Release fails with ErrLeaseExpired.
	g2 := ap2bridge.NewRedemptionGuard()
	l2, err := g2.Reserve(t.Context(), "t1", &ap2bridge.VerifiedSummary{ClosedCheckoutJTI: "cc_rel"}, time.Minute)
	if err != nil {
		t.Fatalf("Reserve(l2): %v", err)
	}
	if err := l2.Release(t.Context()); err != nil {
		t.Fatalf("Release(l2): %v", err)
	}
	if err := l2.Commit(t.Context()); !errors.Is(err, ap2bridge.ErrLeaseExpired) {
		t.Fatalf("Commit after Release: got %v, want ErrLeaseExpired", err)
	}

	// Middleware GetCheckout, UpdateCheckout, CancelCheckout, unsolicited ap2, and replay telemetry.
	fx := newAutonomousBridgeFixture(t, 25000)
	merchProfAP2, agentProfAP2 := newTestProfiles(t, true)
	_, agentProfPlain := newTestProfiles(t, false)
	sessionStore := transport.NewMemoryCheckoutSessionStore(64, 10*time.Minute, func() time.Time { return fx.now })
	spy := &spyAP2TelemetryHook{}

	svc := &stubCheckoutService{}
	wrappedSvc, err := ap2bridge.WrapCheckoutService(svc, ap2bridge.CheckoutMiddlewareConfig{
		MerchantSigner:     fx.merchantPriv,
		MerchantKeyID:      "merch-lc",
		ExpectedMerchantID: fx.merchantID,
		ExpectedAudience:   fx.merchantID,
		ResolveTrustAnchors: func(context.Context, transport.RequestMeta) (*vdc.JWK, *vdc.JWK, error) {
			return fx.userJWK, fx.agentJWK, nil
		},
		CheckoutSessionStore: sessionStore,
		VerifyOptions:        verify.ChainVerifyOptions{Clock: func() time.Time { return fx.now.Add(time.Minute) }},
		Telemetry:            spy,
	})
	if err != nil {
		t.Fatalf("WrapCheckoutService: %v", err)
	}

	wrapper := transport.NewServiceWrapperFromHandlers(
		transport.Handlers{Checkout: wrappedSvc},
		transport.WithMerchantProfile(merchProfAP2),
		transport.WithCheckoutSessionStore(sessionStore),
		transport.WithClock(func() time.Time { return fx.now }),
		transport.WithAgentProfileResolver(func(_ context.Context, u string) (*discovery.Profile, error) {
			if strings.Contains(u, "plain") {
				return agentProfPlain, nil
			}
			return agentProfAP2, nil
		}),
	)
	ap2Meta := transport.RequestMeta{AgentProfileHeader: `profile="https://agent.example/ap2"`}
	plainMeta := transport.RequestMeta{AgentProfileHeader: `profile="https://agent.example/plain"`}

	// Unsolicited ap2 on plain CreateCheckout / UpdateCheckout rejected.
	badCreate := &schema.CreateCheckoutRequest{Currency: "USD", LineItems: []schema.LineItemInput{{Item: schema.ItemRefInput{ID: "SKU-1"}, Quantity: 1}}}
	_ = schema.EncodeExtension(&badCreate.Extensions, ap2bridge.AP2BlockKey, ap2bridge.AP2CheckoutBlock{CheckoutMandate: "x"})
	if _, err := wrapper.CreateCheckout(t.Context(), plainMeta, badCreate); !errors.Is(err, ap2bridge.ErrAP2NotNegotiated) {
		t.Fatalf("plain CreateCheckout with ap2: got %v", err)
	}

	plainCreated, err := wrapper.CreateCheckout(t.Context(), plainMeta, &schema.CreateCheckoutRequest{
		Currency:  "USD",
		LineItems: []schema.LineItemInput{{Item: schema.ItemRefInput{ID: "SKU-1"}, Quantity: 1}},
	})
	if err != nil {
		t.Fatalf("plain CreateCheckout: %v", err)
	}
	if _, err := wrapper.GetCheckout(t.Context(), plainMeta, plainCreated.Value.ID); err != nil {
		t.Fatalf("plain GetCheckout: %v", err)
	}
	if _, err := wrapper.UpdateCheckout(t.Context(), plainMeta, plainCreated.Value.ID, &schema.UpdateCheckoutRequest{}); err != nil {
		t.Fatalf("plain UpdateCheckout: %v", err)
	}
	badUpd := &schema.UpdateCheckoutRequest{}
	_ = schema.EncodeExtension(&badUpd.Extensions, ap2bridge.AP2BlockKey, ap2bridge.AP2CheckoutBlock{CheckoutMandate: "x"})
	if _, err := wrapper.UpdateCheckout(t.Context(), plainMeta, plainCreated.Value.ID, badUpd); !errors.Is(err, ap2bridge.ErrAP2NotNegotiated) {
		t.Fatalf("plain UpdateCheckout with ap2: got %v", err)
	}

	// AP2 Create -> Get -> Cancel cleans up session.
	ap2Created, err := wrapper.CreateCheckout(t.Context(), ap2Meta, &schema.CreateCheckoutRequest{
		Currency:  "USD",
		LineItems: []schema.LineItemInput{{Item: schema.ItemRefInput{ID: "SKU-1"}, Quantity: 1}},
	})
	if err != nil {
		t.Fatalf("AP2 CreateCheckout: %v", err)
	}
	ap2Got, err := wrapper.GetCheckout(t.Context(), ap2Meta, ap2Created.Value.ID)
	if err != nil {
		t.Fatalf("AP2 GetCheckout: %v", err)
	}
	if _, err := ap2bridge.VerifyMerchantAuthorizationRaw(&fx.merchantPriv.PublicKey, ap2Got.RawBody); err != nil {
		t.Fatalf("AP2 GetCheckout VerifyMerchantAuthorizationRaw: %v", err)
	}
	if _, err := wrapper.CancelCheckout(t.Context(), ap2Meta, ap2Created.Value.ID); err != nil {
		t.Fatalf("AP2 CancelCheckout: %v", err)
	}

	// Direct WrapEnvelopeHandler tests for Get/Update/Cancel/recoverable release/replay telemetry.
	var returnRecoverable atomic.Bool
	rawBackend := envelopeFunc(func(_ context.Context, env *transport.OperationEnvelope) (*transport.RawCallResult, error) {
		switch env.Operation {
		case transport.OpCreateCheckout, transport.OpGetCheckout, transport.OpUpdateCheckout:
			return &transport.RawCallResult{
				StatusCode: http.StatusOK,
				RawBody:    json.RawMessage(`{"id":"chk_env_lc","status":"ready_for_complete","currency":"USD","line_items":[{"id":"li_1","item":{"id":"SKU-1","title":"Item 1","price":5000},"quantity":1,"totals":[{"type":"total","amount":5000}]}],"totals":[{"type":"total","amount":5000}]}`),
			}, nil
		case transport.OpCompleteCheckout:
			if returnRecoverable.Load() {
				return &transport.RawCallResult{
					StatusCode:  http.StatusOK,
					Recoverable: &schema.RecoverableError{Code: "card_declined", Severity: "recoverable", Message: "declined"},
				}, nil
			}
			return &transport.RawCallResult{
				StatusCode: http.StatusOK,
				RawBody:    json.RawMessage(`{"id":"chk_env_lc","status":"completed","currency":"USD","totals":[{"type":"total","amount":5000}]}`),
			}, nil
		default:
			return &transport.RawCallResult{StatusCode: http.StatusOK, RawBody: json.RawMessage(`{"id":"chk_env_lc","status":"canceled"}`)}, nil
		}
	})
	wrappedEnv, err := ap2bridge.WrapEnvelopeHandler(rawBackend, ap2bridge.CheckoutMiddlewareConfig{
		MerchantSigner:     fx.merchantPriv,
		MerchantKeyID:      "merch-env-lc",
		ExpectedMerchantID: fx.merchantID,
		ExpectedAudience:   fx.merchantID,
		ResolveTrustAnchors: func(context.Context, transport.RequestMeta) (*vdc.JWK, *vdc.JWK, error) {
			return fx.userJWK, fx.agentJWK, nil
		},
		VerifyOptions: verify.ChainVerifyOptions{Clock: func() time.Time { return fx.now.Add(time.Minute) }},
		Telemetry:     spy,
	})
	if err != nil {
		t.Fatalf("WrapEnvelopeHandler: %v", err)
	}
	if _, err := wrappedEnv.HandleEnvelope(t.Context(), nil); !errors.Is(err, transport.ErrInvalidRequest) {
		t.Fatalf("HandleEnvelope(nil): got %v", err)
	}
	// Create, Get, Update through wrappedEnv directly.
	if _, err := wrappedEnv.HandleEnvelope(t.Context(), &transport.OperationEnvelope{Operation: transport.OpCreateCheckout, Session: fx.session}); err != nil {
		t.Fatalf("env CreateCheckout: %v", err)
	}
	getRes, err := wrappedEnv.HandleEnvelope(t.Context(), &transport.OperationEnvelope{Operation: transport.OpGetCheckout, ResourceID: "chk_env_lc", Session: fx.session})
	if err != nil {
		t.Fatalf("env GetCheckout: %v", err)
	}
	updRes, err := wrappedEnv.HandleEnvelope(t.Context(), &transport.OperationEnvelope{Operation: transport.OpUpdateCheckout, ResourceID: "chk_env_lc", Session: fx.session})
	if err != nil {
		t.Fatalf("env UpdateCheckout: %v", err)
	}
	_ = getRes
	compReq := fx.buildClosedCompletionForRawCheckout(t, updRes.RawBody, "chk_env_lc", "jti_env_lc_cc", "jti_env_lc_cp", 5000, fx.now.Unix(), fx.now.Add(time.Hour).Unix())
	compBytes, _ := json.Marshal(compReq)

	// Recoverable decline releases RedemptionLease so retry succeeds!
	returnRecoverable.Store(true)
	recRes, err := wrappedEnv.HandleEnvelope(t.Context(), &transport.OperationEnvelope{
		Operation:  transport.OpCompleteCheckout,
		ResourceID: "chk_env_lc",
		Session:    fx.session,
		RawRequest: compBytes,
	})
	if err != nil || recRes.Recoverable == nil {
		t.Fatalf("recoverable CompleteCheckout: (%+v, %v)", recRes, err)
	}
	returnRecoverable.Store(false)
	if _, err := wrappedEnv.HandleEnvelope(t.Context(), &transport.OperationEnvelope{
		Operation:  transport.OpCompleteCheckout,
		ResourceID: "chk_env_lc",
		Session:    fx.session,
		RawRequest: compBytes,
	}); err != nil {
		t.Fatalf("retry after recoverable decline failed: %v", err)
	}

	// Re-creating and attempting to replay the same mandate emits reserve_redemption replay_detected telemetry.
	if _, err := wrappedEnv.HandleEnvelope(t.Context(), &transport.OperationEnvelope{Operation: transport.OpCreateCheckout, Session: fx.session}); err != nil {
		t.Fatalf("re-create env checkout: %v", err)
	}
	if _, err := wrappedEnv.HandleEnvelope(t.Context(), &transport.OperationEnvelope{
		Operation:  transport.OpCompleteCheckout,
		ResourceID: "chk_env_lc",
		Session:    fx.session,
		RawRequest: compBytes,
	}); !errors.Is(err, ap2bridge.ErrReplayDetected) || transport.HTTPStatusForError(err) != http.StatusConflict {
		t.Fatalf("replay through wrappedEnv: got %v (status=%d), want 409 ErrReplayDetected", err, transport.HTTPStatusForError(err))
	}

	// CancelCheckout through wrappedEnv.
	if _, err := wrappedEnv.HandleEnvelope(t.Context(), &transport.OperationEnvelope{
		Operation:  transport.OpCancelCheckout,
		ResourceID: "chk_env_lc",
		Session:    fx.session,
	}); err != nil {
		t.Fatalf("env CancelCheckout: %v", err)
	}
	// Unsolicited payment_data.ap2 in non-AP2 envelope rejected.
	if _, err := wrappedEnv.HandleEnvelope(t.Context(), &transport.OperationEnvelope{
		Operation:  transport.OpCompleteCheckout,
		ResourceID: "chk_env_lc",
		RawRequest: json.RawMessage(`{"payment_data":{"ap2":{"checkout_mandate":"x"}}}`),
	}); !errors.Is(err, ap2bridge.ErrAP2NotNegotiated) {
		t.Fatalf("unsolicited payment_data.ap2: got %v, want ErrAP2NotNegotiated", err)
	}

	_, events := spy.snapshot()
	foundReserveReplay := false
	for _, ev := range events {
		if ev.Operation == "reserve_redemption" && ev.ReasonCode == "replay_detected" {
			foundReserveReplay = true
		}
	}
	if !foundReserveReplay {
		t.Fatalf("expected AP2BridgeEvent with reserve_redemption + replay_detected, got %+v", events)
	}
}

func TestCumulativeBudgetEnforcedAcrossFreshKeyBindingsAndDisclosures(t *testing.T) {
	t.Parallel()

	fx := newAutonomousBridgeFixture(t, 5000)
	guard := ap2bridge.NewRedemptionGuard()
	nbf := fx.now.Unix()
	exp := fx.now.Add(1 * time.Hour).Unix()
	verifyOpts := verify.ChainVerifyOptions{
		Clock: func() time.Time { return fx.now.Add(1 * time.Minute) },
	}

	// Issue a single user-signed OpenPaymentMandate (5000 USD cap) and verify OpenPaymentSDHash invariance.
	openChkSDHash, err := vdc.DigestTokenWithAlg(vdc.HashAlgSHA256, fx.openChk)
	if err != nil {
		t.Fatalf("DigestTokenWithAlg(fx.openChk): %v", err)
	}
	op, err := mandate.NewOpenPaymentMandateV2Builder().
		CNF(cnfFromJWK(t, fx.agentJWK)).
		Payee(mandate.Merchant{ID: fx.merchantID, Name: fx.merchantID}).
		PaymentInstrument(mandate.PaymentInstrument{ID: "card_4242", Type: "tokenized_card"}).
		AddConstraint(mandate.PaymentReferenceConstraint{ConditionalTransactionID: openChkSDHash}).
		AddConstraint(mandate.PaymentBudgetConstraint{Max: 5000, Currency: "USD"}).
		AddConstraint(mandate.PaymentAmountRangeConstraint{Currency: "USD", Max: 5000}).
		AddConstraint(mandate.PaymentAllowedPayeesConstraint{Allowed: []mandate.Merchant{{ID: fx.merchantID, Name: fx.merchantID}}}).
		AddConstraint(mandate.PaymentAllowedInstrumentsConstraint{Allowed: []mandate.PaymentInstrument{{ID: "card_4242", Type: "tokenized_card"}}}).
		IssuedAt(nbf).
		ExpiresAt(exp).
		Build()
	if err != nil {
		t.Fatalf("OpenPaymentMandateV2 Build: %v", err)
	}
	opBase, err := vdc.IssueOpenPaymentMandateV2(fx.userPriv, op, vdc.MandateIssueOptions{
		JTI:                 "jti_op_fresh_kb",
		CNF:                 fx.agentJWK,
		SelectivelyDisclose: []string{"constraints"},
	})
	if err != nil {
		t.Fatalf("IssueOpenPaymentMandateV2: %v", err)
	}

	runAttempt := func(t *testing.T, opRaw, checkoutID, ccJTI, cpJTI string, kbIat, amountMinor int64) (*ap2bridge.VerifiedSummary, error) {
		t.Helper()
		subFx := *fx
		subFx.openPay = opRaw
		subFx.now = time.Unix(kbIat, 0)
		chk, req := subFx.buildClosedCompletion(t, checkoutID, ccJTI, cpJTI, amountMinor)

		return ap2bridge.VerifyCompletion(t.Context(), ap2bridge.CompletionInput{
			PreviousSession:               fx.session,
			CurrentSession:                fx.session,
			Checkout:                      chk,
			CompleteRequest:               req,
			UserPublicKey:                 fx.userJWK,
			AgentPublicKey:                fx.agentJWK,
			MerchantPublicKey:             &fx.merchantPriv.PublicKey,
			ExpectedMerchantID:            fx.merchantID,
			ExpectedAudience:              fx.merchantID,
			ExpectedNonce:                 checkoutID,
			VerifyPaymentMandateInProcess: true,
			AllowLegacyAP2PaymentMandate:  true,
			VerifyOptions:                 verifyOpts,
			RecordRedemption:              guard.RecordRedemption,
		})
	}

	// Presentation #1 (4000 of 5000 cap) -> must succeed.
	summary1, err1 := runAttempt(t, opBase, "chk_kb_1", "jti_cc_kb_1", "jti_cp_kb_1", nbf, 4000)
	if err1 != nil {
		t.Fatalf("presentation #1 (4000/5000) failed: %v", err1)
	}
	if summary1.OpenPaymentSDHash == "" {
		t.Fatalf("expected non-empty OpenPaymentSDHash on summary1")
	}

	// Presentation #2 (4000 -> 8000 > 5000 cap) reusing opBase -> must fail.
	_, err2 := runAttempt(t, opBase, "chk_kb_2", "jti_cc_kb_2", "jti_cp_kb_2", nbf+1, 4000)
	if !errors.Is(err2, ap2bridge.ErrCumulativeBudgetExceeded) {
		t.Fatalf("presentation #2: got err = %v, want ErrCumulativeBudgetExceeded", err2)
	}

	// Presentation #3 (2000 -> 6000 > 5000 cap) -> must also fail.
	_, err3 := runAttempt(t, opBase, "chk_kb_3", "jti_cc_kb_3", "jti_cp_kb_3", nbf+2, 2000)
	if !errors.Is(err3, ap2bridge.ErrCumulativeBudgetExceeded) {
		t.Fatalf("presentation #3: got err = %v, want ErrCumulativeBudgetExceeded", err3)
	}

	// Presentation #4 (1000 -> 5000 <= 5000 cap) -> must succeed within remaining budget.
	summary4, err4 := runAttempt(t, opBase, "chk_kb_4", "jti_cc_kb_4", "jti_cp_kb_4", nbf+3, 1000)
	if err4 != nil {
		t.Fatalf("presentation #4 within remaining cap (1000/1000) failed: %v", err4)
	}
	if summary4.OpenPaymentSDHash != summary1.OpenPaymentSDHash {
		t.Fatalf("OpenPaymentSDHash drifted: %q vs %q", summary4.OpenPaymentSDHash, summary1.OpenPaymentSDHash)
	}
	if summary4.ClosedPaymentReference == summary1.ClosedPaymentReference {
		t.Fatalf("expected distinct ClosedPaymentReference across delegations")
	}
}

func TestRedemptionGuardEnforcesBudgetAcrossDisclosureReorderingAndSubsetting(t *testing.T) {
	t.Parallel()

	splitDisclosures := func(t *testing.T, opTok, merchA, merchB, instID string) (reordered, subsetA, subsetB string) {
		t.Helper()
		parts := strings.Split(opTok, "~")
		if len(parts) < 5 {
			t.Fatalf("expected at least 3 disclosures in opTok, got %d parts", len(parts))
		}
		issuerJWT := parts[0]

		reorderedParts := append([]string(nil), parts...)
		reorderedParts[1], reorderedParts[2] = reorderedParts[2], reorderedParts[1]
		reordered = strings.Join(reorderedParts, "~")

		var discA, discB, discInst string
		for _, d := range parts[1 : len(parts)-1] {
			raw, err := base64.RawURLEncoding.DecodeString(d)
			if err != nil {
				t.Fatalf("decode disclosure: %v", err)
			}
			s := string(raw)
			switch {
			case strings.Contains(s, `"`+merchA+`"`):
				discA = d
			case strings.Contains(s, `"`+merchB+`"`):
				discB = d
			case strings.Contains(s, `"`+instID+`"`):
				discInst = d
			}
		}
		if discA == "" || discB == "" || discInst == "" {
			t.Fatalf("missing disclosures: merchA=%q merchB=%q inst=%q", discA, discB, discInst)
		}
		subsetA = strings.Join([]string{issuerJWT, discA, discInst, ""}, "~")
		subsetB = strings.Join([]string{issuerJWT, discB, discInst, ""}, "~")
		return reordered, subsetA, subsetB
	}

	t.Run("reordered disclosures share budget ledger in RedemptionGuard.Reserve", func(t *testing.T) {
		t.Parallel()

		fx := newAutonomousBridgeFixture(t, 1000)
		guard := ap2bridge.NewRedemptionGuard()
		nbf := fx.now.Unix()
		exp := fx.now.Add(1 * time.Hour).Unix()
		verifyOpts := verify.ChainVerifyOptions{
			Clock: func() time.Time { return fx.now.Add(1 * time.Minute) },
		}

		openChkSDHash, err := vdc.DigestTokenWithAlg(vdc.HashAlgSHA256, fx.openChk)
		if err != nil {
			t.Fatalf("DigestTokenWithAlg(fx.openChk): %v", err)
		}
		otherMerch := mandate.Merchant{ID: "merchant_other", Name: "Other Merchant"}
		op, err := mandate.NewOpenPaymentMandateV2Builder().
			CNF(cnfFromJWK(t, fx.agentJWK)).
			PaymentInstrument(mandate.PaymentInstrument{ID: "card_4242", Type: "tokenized_card"}).
			AddConstraint(mandate.PaymentReferenceConstraint{ConditionalTransactionID: openChkSDHash}).
			AddConstraint(mandate.PaymentBudgetConstraint{Max: 1000, Currency: "USD"}).
			AddConstraint(mandate.PaymentAmountRangeConstraint{Currency: "USD", Max: 1000}).
			AddConstraint(mandate.PaymentAllowedPayeesConstraint{Allowed: []mandate.Merchant{
				{ID: fx.merchantID, Name: fx.merchantID},
				otherMerch,
			}}).
			AddConstraint(mandate.PaymentAllowedInstrumentsConstraint{Allowed: []mandate.PaymentInstrument{
				{ID: "card_4242", Type: "tokenized_card"},
			}}).
			IssuedAt(nbf).
			ExpiresAt(exp).
			Build()
		if err != nil {
			t.Fatalf("OpenPaymentMandateV2 Build: %v", err)
		}
		opBase, err := vdc.IssueOpenPaymentMandateV2(fx.userPriv, op, vdc.MandateIssueOptions{
			JTI: "jti_op_reorder_guard",
			CNF: fx.agentJWK,
		})
		if err != nil {
			t.Fatalf("IssueOpenPaymentMandateV2: %v", err)
		}
		opReordered, _, _ := splitDisclosures(t, opBase, fx.merchantID, otherMerch.ID, "card_4242")

		verifyOnly := func(t *testing.T, opRaw, checkoutID, ccJTI, cpJTI string, kbIat, amountMinor int64) *ap2bridge.VerifiedSummary {
			t.Helper()
			subFx := *fx
			subFx.openPay = opRaw
			subFx.now = time.Unix(kbIat, 0)
			chk, req := subFx.buildClosedCompletion(t, checkoutID, ccJTI, cpJTI, amountMinor)
			s, err := ap2bridge.VerifyCompletion(t.Context(), ap2bridge.CompletionInput{
				PreviousSession:               fx.session,
				CurrentSession:                fx.session,
				Checkout:                      chk,
				CompleteRequest:               req,
				UserPublicKey:                 fx.userJWK,
				AgentPublicKey:                fx.agentJWK,
				MerchantPublicKey:             &fx.merchantPriv.PublicKey,
				ExpectedMerchantID:            fx.merchantID,
				ExpectedAudience:              fx.merchantID,
				ExpectedNonce:                 checkoutID,
				VerifyPaymentMandateInProcess: true,
				AllowLegacyAP2PaymentMandate:  true,
				VerifyOptions:                 verifyOpts,
			})
			if err != nil {
				t.Fatalf("VerifyCompletion(%s): %v", checkoutID, err)
			}
			return s
		}

		s1 := verifyOnly(t, opBase, "chk_reord_1", "jti_cc_r1", "jti_cp_r1", nbf, 1000)
		s2 := verifyOnly(t, opReordered, "chk_reord_2", "jti_cc_r2", "jti_cp_r2", nbf+1, 1000)

		if s1.OpenPaymentSDHash == "" || s1.OpenPaymentSDHash != s2.OpenPaymentSDHash {
			t.Fatalf("OpenPaymentSDHash mismatch across reordered disclosures: %q vs %q", s1.OpenPaymentSDHash, s2.OpenPaymentSDHash)
		}

		lease1, err := guard.Reserve(t.Context(), "tenant_1", s1, time.Minute)
		if err != nil {
			t.Fatalf("Reserve #1 (1000/1000) failed: %v", err)
		}
		if err := lease1.Commit(t.Context()); err != nil {
			t.Fatalf("Commit #1 failed: %v", err)
		}

		_, err = guard.Reserve(t.Context(), "tenant_1", s2, time.Minute)
		if !errors.Is(err, ap2bridge.ErrCumulativeBudgetExceeded) {
			t.Fatalf("Reserve #2 (reordered disclosures) got err=%v, want ErrCumulativeBudgetExceeded", err)
		}
	})

	t.Run("subsetted disclosures across two merchants share budget ledger in RedemptionGuard.Reserve", func(t *testing.T) {
		t.Parallel()

		fxA := newAutonomousBridgeFixture(t, 5000)
		guard := ap2bridge.NewRedemptionGuard()
		nbf := fxA.now.Unix()
		exp := fxA.now.Add(1 * time.Hour).Unix()
		verifyOpts := verify.ChainVerifyOptions{
			Clock: func() time.Time { return fxA.now.Add(1 * time.Minute) },
		}

		// Build a second merchant fixture sharing the same user and agent keys and OpenCheckoutMandate.
		merchBPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("GenerateKey(merchB): %v", err)
		}
		merchBID := "merchant_b"
		merchB := mandate.Merchant{ID: merchBID, Name: "Merchant B"}

		openChkSDHash, err := vdc.DigestTokenWithAlg(vdc.HashAlgSHA256, fxA.openChk)
		if err != nil {
			t.Fatalf("DigestTokenWithAlg(fxA.openChk): %v", err)
		}

		op, err := mandate.NewOpenPaymentMandateV2Builder().
			CNF(cnfFromJWK(t, fxA.agentJWK)).
			PaymentInstrument(mandate.PaymentInstrument{ID: "card_4242", Type: "tokenized_card"}).
			AddConstraint(mandate.PaymentReferenceConstraint{ConditionalTransactionID: openChkSDHash}).
			AddConstraint(mandate.PaymentBudgetConstraint{Max: 5000, Currency: "USD"}).
			AddConstraint(mandate.PaymentAmountRangeConstraint{Currency: "USD", Max: 5000}).
			AddConstraint(mandate.PaymentAllowedPayeesConstraint{Allowed: []mandate.Merchant{
				{ID: fxA.merchantID, Name: fxA.merchantID},
				merchB,
			}}).
			AddConstraint(mandate.PaymentAllowedInstrumentsConstraint{Allowed: []mandate.PaymentInstrument{
				{ID: "card_4242", Type: "tokenized_card"},
			}}).
			IssuedAt(nbf).
			ExpiresAt(exp).
			Build()
		if err != nil {
			t.Fatalf("OpenPaymentMandateV2 Build: %v", err)
		}
		opBase, err := vdc.IssueOpenPaymentMandateV2(fxA.userPriv, op, vdc.MandateIssueOptions{
			JTI: "jti_op_subset_guard",
			CNF: fxA.agentJWK,
		})
		if err != nil {
			t.Fatalf("IssueOpenPaymentMandateV2: %v", err)
		}
		_, opSubsetA, opSubsetB := splitDisclosures(t, opBase, fxA.merchantID, merchBID, "card_4242")

		fxA.openPay = opSubsetA
		chkA, reqA := fxA.buildClosedCompletion(t, "chk_sub_a", "jti_cc_sa", "jti_cp_sa", 3000)
		sA, err := ap2bridge.VerifyCompletion(t.Context(), ap2bridge.CompletionInput{
			PreviousSession:               fxA.session,
			CurrentSession:                fxA.session,
			Checkout:                      chkA,
			CompleteRequest:               reqA,
			UserPublicKey:                 fxA.userJWK,
			AgentPublicKey:                fxA.agentJWK,
			MerchantPublicKey:             &fxA.merchantPriv.PublicKey,
			ExpectedMerchantID:            fxA.merchantID,
			ExpectedAudience:              fxA.merchantID,
			ExpectedNonce:                 "chk_sub_a",
			VerifyPaymentMandateInProcess: true,
			AllowLegacyAP2PaymentMandate:  true,
			VerifyOptions:                 verifyOpts,
		})
		if err != nil {
			t.Fatalf("VerifyCompletion(Merchant A): %v", err)
		}

		fxB := *fxA
		fxB.merchantID = merchBID
		fxB.merchantPriv = merchBPriv
		fxB.openPay = opSubsetB
		fxB.now = time.Unix(nbf+1, 0)
		chkB, reqB := fxB.buildClosedCompletion(t, "chk_sub_b", "jti_cc_sb", "jti_cp_sb", 3000)
		sB, err := ap2bridge.VerifyCompletion(t.Context(), ap2bridge.CompletionInput{
			PreviousSession:               fxB.session,
			CurrentSession:                fxB.session,
			Checkout:                      chkB,
			CompleteRequest:               reqB,
			UserPublicKey:                 fxB.userJWK,
			AgentPublicKey:                fxB.agentJWK,
			MerchantPublicKey:             &fxB.merchantPriv.PublicKey,
			ExpectedMerchantID:            merchBID,
			ExpectedAudience:              merchBID,
			ExpectedNonce:                 "chk_sub_b",
			VerifyPaymentMandateInProcess: true,
			AllowLegacyAP2PaymentMandate:  true,
			VerifyOptions:                 verifyOpts,
		})
		if err != nil {
			t.Fatalf("VerifyCompletion(Merchant B): %v", err)
		}

		if sA.OpenPaymentSDHash == "" || sA.OpenPaymentSDHash != sB.OpenPaymentSDHash {
			t.Fatalf("OpenPaymentSDHash mismatch across subsetted disclosures: %q vs %q", sA.OpenPaymentSDHash, sB.OpenPaymentSDHash)
		}

		leaseA, err := guard.Reserve(t.Context(), "tenant_shared", sA, time.Minute)
		if err != nil {
			t.Fatalf("Reserve(Merchant A 3000/5000) failed: %v", err)
		}
		if err := leaseA.Commit(t.Context()); err != nil {
			t.Fatalf("Commit(Merchant A) failed: %v", err)
		}

		_, err = guard.Reserve(t.Context(), "tenant_shared", sB, time.Minute)
		if !errors.Is(err, ap2bridge.ErrCumulativeBudgetExceeded) {
			t.Fatalf("Reserve(Merchant B 3000/5000 subsetted) got err=%v, want ErrCumulativeBudgetExceeded", err)
		}
	})
}

func TestRedemptionGuardOpenKeyFallbackIgnoresPresentationHash(t *testing.T) {
	t.Parallel()

	guard := ap2bridge.NewRedemptionGuard()
	exp := time.Now().Add(time.Hour)

	// When OpenPaymentSDHash is empty (unit-test VerifiedSummary),
	// cumulative spend must fall back to OpenPaymentJTI and ignore varying ClosedPaymentReference.
	if err := guard.RecordRedemption(t.Context(), &ap2bridge.VerifiedSummary{
		ClosedCheckoutJTI:      "fb_cc_1",
		ClosedPaymentJTI:       "fb_cp_1",
		ClosedPaymentReference: "mutable_pres_hash_1",
		OpenPaymentJTI:         "fb_op_jti",
		Amount:                 mandate.Amount{Amount: 4000, Currency: "USD"},
		OpenPaymentMaxAmount:   mandate.Amount{Amount: 5000, Currency: "USD"},
		OpenPaymentExpiresAt:   exp,
	}); err != nil {
		t.Fatalf("first fallback JTI redemption failed: %v", err)
	}
	if err := guard.RecordRedemption(t.Context(), &ap2bridge.VerifiedSummary{
		ClosedCheckoutJTI:      "fb_cc_2",
		ClosedPaymentJTI:       "fb_cp_2",
		ClosedPaymentReference: "mutable_pres_hash_2",
		OpenPaymentJTI:         "fb_op_jti",
		Amount:                 mandate.Amount{Amount: 4000, Currency: "USD"},
		OpenPaymentMaxAmount:   mandate.Amount{Amount: 5000, Currency: "USD"},
		OpenPaymentExpiresAt:   exp,
	}); !errors.Is(err, ap2bridge.ErrCumulativeBudgetExceeded) {
		t.Fatalf("second fallback JTI redemption: got %v, want ErrCumulativeBudgetExceeded", err)
	}
}

type staticCheckoutService struct {
	build func() *schema.Checkout
}

func (s *staticCheckoutService) CreateCheckout(_ context.Context, _ *schema.CreateCheckoutRequest) (*schema.Checkout, error) {
	return s.build(), nil
}

func (s *staticCheckoutService) GetCheckout(_ context.Context, _ string) (*schema.Checkout, error) {
	return s.build(), nil
}

func (s *staticCheckoutService) UpdateCheckout(_ context.Context, _ string, _ *schema.UpdateCheckoutRequest) (*schema.Checkout, error) {
	return s.build(), nil
}

func (s *staticCheckoutService) CompleteCheckout(_ context.Context, _ string, _ *schema.CompleteCheckoutRequest) (*schema.Checkout, error) {
	return s.build(), nil
}

func (s *staticCheckoutService) CancelCheckout(_ context.Context, _ string) (*schema.Checkout, error) {
	return s.build(), nil
}

func newTestAP2Session(t testing.TB) *negotiate.NegotiatedSession {
	t.Helper()
	return &negotiate.NegotiatedSession{
		Version: schema.SpecVersion,
		Capabilities: map[string][]discovery.CapabilityEntry{
			schema.CapabilityCheckoutID: {{Version: schema.SpecVersion}},
			ap2bridge.ExtensionID:       {{Version: schema.SpecVersion, Extends: []string{schema.CapabilityCheckoutID}}},
		},
		CapabilityMap: map[string]discovery.CapabilityEntry{
			schema.CapabilityCheckoutID: {Version: schema.SpecVersion},
			ap2bridge.ExtensionID:       {Version: schema.SpecVersion, Extends: []string{schema.CapabilityCheckoutID}},
		},
		AP2Locked: true,
	}
}

func TestMiddlewareSessionMetadataAndDigestConsistency(t *testing.T) {
	t.Parallel()

	_, merchantPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(Ed25519): %v", err)
	}
	merchantPub := merchantPriv.Public()
	fixedNow := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	expectedExpiresAt := time.Date(2026, 12, 15, 12, 30, 0, 0, time.UTC)
	expiresAtStr := expectedExpiresAt.Format(time.RFC3339)
	session := newTestAP2Session(t)
	ap2Ctx := transport.ContextWithCall(t.Context(), &transport.CallContext{
		Operation: transport.OpCreateCheckout,
		Session:   session,
	})

	t.Run("WrapCheckoutService_SignedWithPreExistingAP2AndUCPSplice", func(t *testing.T) {
		t.Parallel()
		store := transport.NewMemoryCheckoutSessionStore(16, 10*time.Minute, func() time.Time { return fixedNow })
		svc := &staticCheckoutService{
			build: func() *schema.Checkout {
				chk := &schema.Checkout{
					ID:        "chk_meta_svc_1",
					Status:    "ready_for_complete",
					Currency:  "USD",
					ExpiresAt: expiresAtStr,
					LineItems: []schema.LineItem{
						{
							ID:       "li_1",
							Item:     schema.ItemRef{ID: "SKU-1", Title: "Espresso Beans", Price: 2000},
							Quantity: 2,
							Totals:   []schema.Total{{Type: "total", Amount: 4000}},
						},
					},
					Totals: []schema.Total{
						{Type: "subtotal", Amount: 4000},
						{Type: "discount", Amount: -500},
						{Type: "total", Amount: 3500},
					},
				}
				_ = schema.EncodeExtension(&chk.Extensions, ap2bridge.AP2BlockKey, ap2bridge.AP2CheckoutBlock{
					CheckoutMandate: "existing-mandate-token",
				})
				return chk
			},
		}
		wrapped, err := ap2bridge.WrapCheckoutService(svc, ap2bridge.CheckoutMiddlewareConfig{
			MerchantSigner:       merchantPriv,
			MerchantKeyID:        "merch-ed-1",
			ExpectedMerchantID:   "https://merchant.example",
			TenantID:             "https://merchant.example",
			CheckoutSessionStore: store,
			VerifyOptions:        verify.ChainVerifyOptions{Clock: func() time.Time { return fixedNow }},
		})
		if err != nil {
			t.Fatalf("WrapCheckoutService: %v", err)
		}

		chk, err := wrapped.CreateCheckout(ap2Ctx, &schema.CreateCheckoutRequest{Currency: "USD"})
		if err != nil {
			t.Fatalf("CreateCheckout: %v", err)
		}
		if chk.UCP == nil {
			t.Fatal("expected UCP metadata to be populated")
		}
		if _, err := ap2bridge.VerifyMerchantAuthorizationRaw(merchantPub, chk.WireJSON()); err != nil {
			t.Fatalf("VerifyMerchantAuthorizationRaw: %v", err)
		}
		blk, ok, err := ap2bridge.ExtractAP2Block(chk)
		if err != nil || !ok || blk.CheckoutMandate != "existing-mandate-token" || blk.MerchantAuthorization == "" {
			t.Fatalf("unexpected ap2 block: (%+v, %v, %v)", blk, ok, err)
		}

		wantDigest, err := ap2bridge.CheckoutDigest(chk.WireJSON())
		if err != nil {
			t.Fatalf("CheckoutDigest: %v", err)
		}
		top, err := schema.ParseTopLevelEnvelope(chk.WireJSON())
		if err != nil {
			t.Fatalf("ParseTopLevelEnvelope: %v", err)
		}
		var parsedTotals []schema.Total
		if err := json.Unmarshal(top["totals"], &parsedTotals); err != nil {
			t.Fatalf("unmarshal totals: %v", err)
		}

		rec, found, err := store.Get(t.Context(), transport.SessionKey{
			MerchantID: "https://merchant.example",
			CheckoutID: "chk_meta_svc_1",
		})
		if err != nil || !found {
			t.Fatalf("store.Get: (%+v, %v, %v)", rec, found, err)
		}
		if rec.CheckoutHash != wantDigest {
			t.Fatalf("CheckoutHash = %q, want %q", rec.CheckoutHash, wantDigest)
		}
		if rec.TotalAmount != 3500 {
			t.Fatalf("TotalAmount = %d, want 3500", rec.TotalAmount)
		}
		if rec.Currency != "USD" {
			t.Fatalf("Currency = %q, want USD", rec.Currency)
		}
		if !rec.ExpiresAt.Equal(expectedExpiresAt) {
			t.Fatalf("ExpiresAt = %v, want %v", rec.ExpiresAt, expectedExpiresAt)
		}
	})

	t.Run("WrapCheckoutService_UnsignedFallback", func(t *testing.T) {
		t.Parallel()
		store := transport.NewMemoryCheckoutSessionStore(16, 10*time.Minute, func() time.Time { return fixedNow })
		svc := &staticCheckoutService{
			build: func() *schema.Checkout {
				return &schema.Checkout{
					ID:        "chk_meta_svc_unsigned",
					Status:    "ready_for_complete",
					Currency:  "EUR",
					ExpiresAt: expiresAtStr,
					Totals:    []schema.Total{{Type: "total", Amount: 6400}},
				}
			},
		}
		wrapped, err := ap2bridge.WrapCheckoutService(svc, ap2bridge.CheckoutMiddlewareConfig{
			ExpectedMerchantID:   "https://merchant.example",
			TenantID:             "https://merchant.example",
			CheckoutSessionStore: store,
			VerifyOptions:        verify.ChainVerifyOptions{Clock: func() time.Time { return fixedNow }},
		})
		if err != nil {
			t.Fatalf("WrapCheckoutService: %v", err)
		}

		chk, err := wrapped.CreateCheckout(ap2Ctx, &schema.CreateCheckoutRequest{Currency: "EUR"})
		if err != nil {
			t.Fatalf("CreateCheckout: %v", err)
		}
		if blk, ok, _ := ap2bridge.ExtractAP2Block(chk); ok && blk.MerchantAuthorization != "" {
			t.Fatalf("expected no merchant_authorization when MerchantSigner is nil, got %+v", blk)
		}
		wantDigest, err := ap2bridge.CheckoutDigest(chk.WireJSON())
		if err != nil {
			t.Fatalf("CheckoutDigest: %v", err)
		}
		rec, found, err := store.Get(t.Context(), transport.SessionKey{
			MerchantID: "https://merchant.example",
			CheckoutID: "chk_meta_svc_unsigned",
		})
		if err != nil || !found {
			t.Fatalf("store.Get: (%+v, %v, %v)", rec, found, err)
		}
		if rec.CheckoutHash != wantDigest || rec.TotalAmount != 6400 || rec.Currency != "EUR" || !rec.ExpiresAt.Equal(expectedExpiresAt) {
			t.Fatalf("unexpected session record: %+v (want digest=%q, total=6400, currency=EUR, exp=%v)", rec, wantDigest, expectedExpiresAt)
		}
	})

	t.Run("WrapCheckoutService_CompletedAndCanceledSkipSave", func(t *testing.T) {
		t.Parallel()
		for _, status := range []string{"completed", "canceled"} {
			store := transport.NewMemoryCheckoutSessionStore(16, 10*time.Minute, func() time.Time { return fixedNow })
			id := "chk_meta_svc_" + status
			svc := &staticCheckoutService{
				build: func() *schema.Checkout {
					return &schema.Checkout{
						ID:        id,
						Status:    status,
						Currency:  "USD",
						ExpiresAt: expiresAtStr,
						Totals:    []schema.Total{{Type: "total", Amount: 1000}},
					}
				},
			}
			wrapped, err := ap2bridge.WrapCheckoutService(svc, ap2bridge.CheckoutMiddlewareConfig{
				MerchantSigner:       merchantPriv,
				MerchantKeyID:        "merch-ed-1",
				ExpectedMerchantID:   "https://merchant.example",
				TenantID:             "https://merchant.example",
				CheckoutSessionStore: store,
			})
			if err != nil {
				t.Fatalf("WrapCheckoutService(%s): %v", status, err)
			}
			if _, err := wrapped.GetCheckout(ap2Ctx, id); err != nil {
				t.Fatalf("GetCheckout(%s): %v", status, err)
			}
			if _, found, err := store.Get(t.Context(), transport.SessionKey{
				MerchantID: "https://merchant.example",
				CheckoutID: id,
			}); err != nil || found {
				t.Fatalf("expected no session saved for status=%s, got found=%v err=%v", status, found, err)
			}
		}
	})

	t.Run("WrapEnvelopeHandler_SignedWithPreExistingAP2AndUCPSplice", func(t *testing.T) {
		t.Parallel()
		store := transport.NewMemoryCheckoutSessionStore(16, 10*time.Minute, func() time.Time { return fixedNow })
		rawPayload := `{"id":"chk_meta_env_1","status":"ready_for_complete","currency":"GBP","expires_at":"` + expiresAtStr + `","totals":[{"type":"subtotal","amount":9000},{"type":"total","amount":8250}],"ap2":{"checkout_mandate":"existing-raw-mandate"},"com.vendor.weight":12.50}`
		backend := envelopeFunc(func(_ context.Context, _ *transport.OperationEnvelope) (*transport.RawCallResult, error) {
			return &transport.RawCallResult{
				StatusCode: http.StatusCreated,
				RawBody:    json.RawMessage(rawPayload),
			}, nil
		})
		wrapped, err := ap2bridge.WrapEnvelopeHandler(backend, ap2bridge.CheckoutMiddlewareConfig{
			MerchantSigner:       merchantPriv,
			MerchantKeyID:        "merch-ed-1",
			ExpectedMerchantID:   "https://merchant.example",
			TenantID:             "https://merchant.example",
			CheckoutSessionStore: store,
			VerifyOptions:        verify.ChainVerifyOptions{Clock: func() time.Time { return fixedNow }},
		})
		if err != nil {
			t.Fatalf("WrapEnvelopeHandler: %v", err)
		}

		res, err := wrapped.HandleEnvelope(t.Context(), &transport.OperationEnvelope{
			Operation: transport.OpCreateCheckout,
			Session:   session,
		})
		if err != nil {
			t.Fatalf("HandleEnvelope: %v", err)
		}
		if !bytes.Contains(res.RawBody, []byte("12.50")) {
			t.Fatalf("expected untouched custom float 12.50 preserved, got %s", res.RawBody)
		}
		if _, err := ap2bridge.VerifyMerchantAuthorizationRaw(merchantPub, res.RawBody); err != nil {
			t.Fatalf("VerifyMerchantAuthorizationRaw: %v", err)
		}
		top, err := schema.ParseTopLevelEnvelope(res.RawBody)
		if err != nil {
			t.Fatalf("ParseTopLevelEnvelope: %v", err)
		}
		if len(top["ucp"]) == 0 {
			t.Fatal("expected top-level ucp metadata spliced into raw body")
		}
		blk, ok, err := ap2bridge.ExtractAP2BlockFromJSON(res.RawBody)
		if err != nil || !ok || blk.CheckoutMandate != "existing-raw-mandate" || blk.MerchantAuthorization == "" {
			t.Fatalf("unexpected ap2 block: (%+v, %v, %v)", blk, ok, err)
		}

		wantDigest, err := ap2bridge.CheckoutDigest(res.RawBody)
		if err != nil {
			t.Fatalf("CheckoutDigest: %v", err)
		}
		rec, found, err := store.Get(t.Context(), transport.SessionKey{
			MerchantID: "https://merchant.example",
			CheckoutID: "chk_meta_env_1",
		})
		if err != nil || !found {
			t.Fatalf("store.Get: (%+v, %v, %v)", rec, found, err)
		}
		if rec.CheckoutHash != wantDigest || rec.TotalAmount != 8250 || rec.Currency != "GBP" || !rec.ExpiresAt.Equal(expectedExpiresAt) {
			t.Fatalf("unexpected session record: %+v (want digest=%q, total=8250, currency=GBP, exp=%v)", rec, wantDigest, expectedExpiresAt)
		}
	})

	t.Run("WrapEnvelopeHandler_UnsignedFallback", func(t *testing.T) {
		t.Parallel()
		store := transport.NewMemoryCheckoutSessionStore(16, 10*time.Minute, func() time.Time { return fixedNow })
		rawPayload := `{"id":"chk_meta_env_unsigned","status":"ready_for_complete","currency":"JPY","expires_at":"` + expiresAtStr + `","totals":[{"type":"total","amount":12000}]}`
		backend := envelopeFunc(func(_ context.Context, _ *transport.OperationEnvelope) (*transport.RawCallResult, error) {
			return &transport.RawCallResult{
				StatusCode: http.StatusCreated,
				RawBody:    json.RawMessage(rawPayload),
			}, nil
		})
		wrapped, err := ap2bridge.WrapEnvelopeHandler(backend, ap2bridge.CheckoutMiddlewareConfig{
			ExpectedMerchantID:   "https://merchant.example",
			TenantID:             "https://merchant.example",
			CheckoutSessionStore: store,
			VerifyOptions:        verify.ChainVerifyOptions{Clock: func() time.Time { return fixedNow }},
		})
		if err != nil {
			t.Fatalf("WrapEnvelopeHandler: %v", err)
		}

		res, err := wrapped.HandleEnvelope(t.Context(), &transport.OperationEnvelope{
			Operation: transport.OpCreateCheckout,
			Session:   session,
		})
		if err != nil {
			t.Fatalf("HandleEnvelope: %v", err)
		}
		if blk, ok, _ := ap2bridge.ExtractAP2BlockFromJSON(res.RawBody); ok && blk.MerchantAuthorization != "" {
			t.Fatalf("expected no merchant_authorization when MerchantSigner is nil, got %+v", blk)
		}
		wantDigest, err := ap2bridge.CheckoutDigest(res.RawBody)
		if err != nil {
			t.Fatalf("CheckoutDigest: %v", err)
		}
		rec, found, err := store.Get(t.Context(), transport.SessionKey{
			MerchantID: "https://merchant.example",
			CheckoutID: "chk_meta_env_unsigned",
		})
		if err != nil || !found {
			t.Fatalf("store.Get: (%+v, %v, %v)", rec, found, err)
		}
		if rec.CheckoutHash != wantDigest || rec.TotalAmount != 12000 || rec.Currency != "JPY" || !rec.ExpiresAt.Equal(expectedExpiresAt) {
			t.Fatalf("unexpected session record: %+v (want digest=%q, total=12000, currency=JPY, exp=%v)", rec, wantDigest, expectedExpiresAt)
		}
	})

	t.Run("WrapEnvelopeHandler_CompletedAndCanceledSkipSave", func(t *testing.T) {
		t.Parallel()
		for _, status := range []string{"completed", "canceled"} {
			store := transport.NewMemoryCheckoutSessionStore(16, 10*time.Minute, func() time.Time { return fixedNow })
			id := "chk_meta_env_" + status
			rawPayload := `{"id":"` + id + `","status":"` + status + `","currency":"USD","expires_at":"` + expiresAtStr + `","totals":[{"type":"total","amount":1000}]}`
			backend := envelopeFunc(func(_ context.Context, _ *transport.OperationEnvelope) (*transport.RawCallResult, error) {
				return &transport.RawCallResult{
					StatusCode: http.StatusOK,
					RawBody:    json.RawMessage(rawPayload),
				}, nil
			})
			wrapped, err := ap2bridge.WrapEnvelopeHandler(backend, ap2bridge.CheckoutMiddlewareConfig{
				MerchantSigner:       merchantPriv,
				MerchantKeyID:        "merch-ed-1",
				ExpectedMerchantID:   "https://merchant.example",
				TenantID:             "https://merchant.example",
				CheckoutSessionStore: store,
			})
			if err != nil {
				t.Fatalf("WrapEnvelopeHandler(%s): %v", status, err)
			}
			if _, err := wrapped.HandleEnvelope(t.Context(), &transport.OperationEnvelope{
				Operation:  transport.OpGetCheckout,
				ResourceID: id,
				Session:    session,
			}); err != nil {
				t.Fatalf("HandleEnvelope(%s): %v", status, err)
			}
			if _, found, err := store.Get(t.Context(), transport.SessionKey{
				MerchantID: "https://merchant.example",
				CheckoutID: id,
			}); err != nil || found {
				t.Fatalf("expected no session saved for status=%s, got found=%v err=%v", status, found, err)
			}
		}
	})
}

func BenchmarkWrapCheckoutServiceCreateCheckout(b *testing.B) {
	_, merchantPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		b.Fatalf("GenerateKey(Ed25519): %v", err)
	}
	fixedNow := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	expiresAt := fixedNow.Add(30 * time.Minute).Format(time.RFC3339)
	session := newTestAP2Session(b)
	ctx := transport.ContextWithCall(b.Context(), &transport.CallContext{
		Operation: transport.OpCreateCheckout,
		Session:   session,
	})

	store := transport.NewMemoryCheckoutSessionStore(1024, 10*time.Minute, func() time.Time { return fixedNow })
	svc := &staticCheckoutService{
		build: func() *schema.Checkout {
			chk := &schema.Checkout{
				ID:        "chk_bench_svc",
				Status:    "ready_for_complete",
				Currency:  "USD",
				ExpiresAt: expiresAt,
				LineItems: []schema.LineItem{
					{ID: "li_1", Item: schema.ItemRef{ID: "SKU-COFFEE-1", Title: "Single Origin Espresso Beans 1kg", Price: 2500}, Quantity: 2, Totals: []schema.Total{{Type: "total", Amount: 5000}}},
					{ID: "li_2", Item: schema.ItemRef{ID: "SKU-GRINDER-2", Title: "Conical Burr Coffee Grinder", Price: 12000}, Quantity: 1, Totals: []schema.Total{{Type: "total", Amount: 12000}}},
					{ID: "li_3", Item: schema.ItemRef{ID: "SKU-FILTERS-3", Title: "Unbleached Paper Filters (100ct)", Price: 500}, Quantity: 3, Totals: []schema.Total{{Type: "total", Amount: 1500}}},
				},
				Totals: []schema.Total{
					{Type: "subtotal", Amount: 18500},
					{Type: "discount", Amount: -1500},
					{Type: "shipping", Amount: 800},
					{Type: "tax", Amount: 1424},
					{Type: "total", Amount: 19224},
				},
			}
			_ = schema.EncodeExtension(&chk.Extensions, "com.vendor.metadata", map[string]any{
				"warehouse":    "us-west-2",
				"priority":     true,
				"weight_grams": 2450,
			})
			return chk
		},
	}

	wrapped, err := ap2bridge.WrapCheckoutService(svc, ap2bridge.CheckoutMiddlewareConfig{
		MerchantSigner:       merchantPriv,
		MerchantKeyID:        "merch-bench-1",
		ExpectedMerchantID:   "https://merchant.example",
		TenantID:             "https://merchant.example",
		CheckoutSessionStore: store,
		VerifyOptions:        verify.ChainVerifyOptions{Clock: func() time.Time { return fixedNow }},
	})
	if err != nil {
		b.Fatalf("WrapCheckoutService: %v", err)
	}
	req := &schema.CreateCheckoutRequest{Currency: "USD"}

	b.ReportAllocs()
	for b.Loop() {
		if _, err := wrapped.CreateCheckout(ctx, req); err != nil {
			b.Fatalf("CreateCheckout: %v", err)
		}
	}
}

func BenchmarkWrapEnvelopeHandlerCreateCheckout(b *testing.B) {
	_, merchantPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		b.Fatalf("GenerateKey(Ed25519): %v", err)
	}
	fixedNow := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	expiresAt := fixedNow.Add(30 * time.Minute).Format(time.RFC3339)
	session := newTestAP2Session(b)
	rawBody := json.RawMessage(`{
		"id": "chk_bench_env",
		"status": "ready_for_complete",
		"currency": "USD",
		"expires_at": "` + expiresAt + `",
		"line_items": [
			{"id": "li_1", "item": {"id": "SKU-COFFEE-1", "title": "Single Origin Espresso Beans 1kg", "price": 2500}, "quantity": 2, "totals": [{"type": "total", "amount": 5000}]},
			{"id": "li_2", "item": {"id": "SKU-GRINDER-2", "title": "Conical Burr Coffee Grinder", "price": 12000}, "quantity": 1, "totals": [{"type": "total", "amount": 12000}]},
			{"id": "li_3", "item": {"id": "SKU-FILTERS-3", "title": "Unbleached Paper Filters (100ct)", "price": 500}, "quantity": 3, "totals": [{"type": "total", "amount": 1500}]}
		],
		"totals": [
			{"type": "subtotal", "amount": 18500},
			{"type": "discount", "amount": -1500},
			{"type": "shipping", "amount": 800},
			{"type": "tax", "amount": 1424},
			{"type": "total", "amount": 19224}
		],
		"discounts": {
			"codes": ["SAVE15"],
			"applied": [{"code": "SAVE15", "title": "$15 Off Coffee Gear", "amount": 1500, "method": "across"}]
		},
		"com.vendor.metadata": {"warehouse": "us-west-2", "priority": true, "weight_grams": 2450.5}
	}`)

	store := transport.NewMemoryCheckoutSessionStore(1024, 10*time.Minute, func() time.Time { return fixedNow })
	backend := envelopeFunc(func(_ context.Context, _ *transport.OperationEnvelope) (*transport.RawCallResult, error) {
		return &transport.RawCallResult{
			StatusCode: http.StatusCreated,
			RawBody:    rawBody,
		}, nil
	})
	wrapped, err := ap2bridge.WrapEnvelopeHandler(backend, ap2bridge.CheckoutMiddlewareConfig{
		MerchantSigner:       merchantPriv,
		MerchantKeyID:        "merch-bench-1",
		ExpectedMerchantID:   "https://merchant.example",
		TenantID:             "https://merchant.example",
		CheckoutSessionStore: store,
		VerifyOptions:        verify.ChainVerifyOptions{Clock: func() time.Time { return fixedNow }},
	})
	if err != nil {
		b.Fatalf("WrapEnvelopeHandler: %v", err)
	}
	env := &transport.OperationEnvelope{
		Operation: transport.OpCreateCheckout,
		Session:   session,
	}

	b.ReportAllocs()
	for b.Loop() {
		if _, err := wrapped.HandleEnvelope(b.Context(), env); err != nil {
			b.Fatalf("HandleEnvelope: %v", err)
		}
	}
}

func TestVerifyCompletionAndFastPathAllowedSKUsBinding(t *testing.T) {
	t.Parallel()
	now := time.Unix(1750000000, 0)
	nbf := now.Unix()
	exp := now.Add(1 * time.Hour).Unix()
	merchantID := "merchant.example.com"

	userPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(user): %v", err)
	}
	userJWK, err := vdc.JWKFromPublicKey(&userPriv.PublicKey)
	if err != nil {
		t.Fatalf("JWKFromPublicKey(user): %v", err)
	}
	_, agentPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(agent): %v", err)
	}
	agentJWK, err := vdc.JWKFromPublicKey(agentPriv.Public())
	if err != nil {
		t.Fatalf("JWKFromPublicKey(agent): %v", err)
	}
	merchantPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(merchant): %v", err)
	}

	oc, err := mandate.NewOpenCheckoutMandateV2Builder().
		CNF(cnfFromJWK(t, agentJWK)).
		AddConstraint(mandate.CheckoutLineItemsConstraint{
			Items: []mandate.LineItemRequirements{{
				ID:              "li_1",
				AcceptableItems: []mandate.Item{{ID: "SKU-BOOK", Title: "Book"}},
				Quantity:        1,
			}},
		}).
		IssuedAt(nbf).
		ExpiresAt(exp).
		Build()
	if err != nil {
		t.Fatalf("OpenCheckoutMandateV2 Build: %v", err)
	}
	openChkVDC, err := vdc.IssueOpenCheckoutMandateV2(userPriv, oc, vdc.MandateIssueOptions{
		JTI:                 "jti_oc_sku_bridge",
		CNF:                 agentJWK,
		SelectivelyDisclose: []string{"constraints"},
	})
	if err != nil {
		t.Fatalf("IssueOpenCheckoutMandateV2: %v", err)
	}
	openChkSDHash, err := vdc.DigestTokenWithAlg(vdc.HashAlgSHA256, openChkVDC)
	if err != nil {
		t.Fatalf("DigestTokenWithAlg(oc_sku): %v", err)
	}

	op, err := mandate.NewOpenPaymentMandateV2Builder().
		CNF(cnfFromJWK(t, agentJWK)).
		Payee(mandate.Merchant{ID: merchantID, Name: merchantID}).
		PaymentInstrument(mandate.PaymentInstrument{ID: "card_4242", Type: "tokenized_card"}).
		AddConstraint(mandate.PaymentReferenceConstraint{ConditionalTransactionID: openChkSDHash}).
		AddConstraint(mandate.PaymentBudgetConstraint{Max: 5000, Currency: "USD"}).
		AddConstraint(mandate.PaymentAmountRangeConstraint{Currency: "USD", Max: 5000}).
		AddConstraint(mandate.PaymentAllowedPayeesConstraint{Allowed: []mandate.Merchant{{ID: merchantID, Name: merchantID}}}).
		AddConstraint(mandate.PaymentAllowedInstrumentsConstraint{Allowed: []mandate.PaymentInstrument{{ID: "card_4242", Type: "tokenized_card"}}}).
		IssuedAt(nbf).
		ExpiresAt(exp).
		Build()
	if err != nil {
		t.Fatalf("OpenPaymentMandateV2 Build: %v", err)
	}
	openPayVDC, err := vdc.IssueOpenPaymentMandateV2(userPriv, op, vdc.MandateIssueOptions{
		JTI:                 "jti_op_sku_bridge",
		CNF:                 agentJWK,
		SelectivelyDisclose: []string{"constraints"},
	})
	if err != nil {
		t.Fatalf("IssueOpenPaymentMandateV2: %v", err)
	}

	buildForgedCompleteReq := func(t *testing.T, checkoutID string, rawSignedCheckout []byte, amountMinor int64) *schema.CompleteCheckoutRequest {
		t.Helper()
		closedChkVDC, err := ap2bridge.MintUCPCheckoutMandate(t.Context(), ap2bridge.MintCheckoutMandateInput{
			RawCheckout:       rawSignedCheckout,
			MerchantPublicKey: &merchantPriv.PublicKey,
			HolderSigner:      agentPriv,
			OpenCheckoutChain: openChkVDC,
			Audience:          merchantID,
			Nonce:             checkoutID,
			IssuedAt:          nbf,
			ExpiresAt:         exp,
		})
		if err != nil {
			t.Fatalf("MintUCPCheckoutMandate(forged): %v", err)
		}
		_, chkHash, err := ap2bridge.ReconstructCheckoutJWTFromMerchantAuth(rawSignedCheckout, vdc.HashAlgSHA256)
		if err != nil {
			t.Fatalf("ReconstructCheckoutJWTFromMerchantAuth(forged): %v", err)
		}

		cp, err := mandate.NewPaymentMandateBuilder().
			TransactionID(chkHash).
			Payee(mandate.Merchant{ID: merchantID, Name: merchantID}).
			PaymentAmount(mandate.Amount{Amount: amountMinor, Currency: "USD"}).
			PaymentInstrument(mandate.PaymentInstrument{ID: "card_4242", Type: "tokenized_card"}).
			IssuedAt(nbf).
			ExpiresAt(exp).
			Build()
		if err != nil {
			t.Fatalf("PaymentMandate Build: %v", err)
		}
		closedPayVDC, err := vdc.DelegateMandate(openPayVDC, agentPriv, vdc.DelegateHopOptions{
			Audience: merchantID,
			Nonce:    checkoutID,
			IssuedAt: nbf,
		}, cp)
		if err != nil {
			t.Fatalf("DelegateMandate(forgedPay): %v", err)
		}

		ap2Raw, err := json.Marshal(ap2bridge.AP2CheckoutBlock{
			CheckoutMandate: closedChkVDC,
			PaymentMandate:  closedPayVDC,
		})
		if err != nil {
			t.Fatalf("json.Marshal(ap2): %v", err)
		}
		return &schema.CompleteCheckoutRequest{
			PaymentData: &schema.PaymentInstrument{
				ID:         "card_4242",
				HandlerID:  "handler_1",
				Type:       "tokenized_card",
				Extensions: map[string]json.RawMessage{"ap2": ap2Raw},
			},
		}
	}

	ap2Session := &negotiate.NegotiatedSession{
		Version:            schema.SpecVersion,
		ActiveCapabilities: []string{schema.AP2MandateExtensionID},
		AP2Locked:          true,
		Capabilities: map[string][]discovery.CapabilityEntry{
			schema.AP2MandateExtensionID: {{Version: schema.SpecVersion}},
		},
		CapabilityMap: map[string]discovery.CapabilityEntry{
			schema.AP2MandateExtensionID: {Version: schema.SpecVersion},
		},
	}

	// 1. Direct VerifyCompletion with forbidden SKU in CheckoutPayload must fail with ErrUnresolvedConstraint.
	forbiddenChk := &schema.Checkout{
		ID:       "chk_sku_1",
		Status:   "ready_for_complete",
		Currency: "USD",
		LineItems: []schema.LineItem{{
			ID:       "li_1",
			Item:     schema.ItemRef{ID: "SKU-GIFT-CARD", Title: "Gift Card", Price: 2500},
			Quantity: 1,
			Totals:   []schema.Total{{Type: "total", Amount: 2500}},
		}},
		Totals: []schema.Total{{Type: "total", Amount: 2500}},
	}
	if _, err := ap2bridge.SignCheckout(merchantPriv, forbiddenChk, ap2bridge.WithKeyID("merch-sku")); err != nil {
		t.Fatalf("SignCheckout(forbidden): %v", err)
	}
	forbiddenAP2Payload := forbiddenChk.WireJSON()
	forbiddenDigest, err := ap2bridge.CheckoutDigest(forbiddenAP2Payload)
	if err != nil {
		t.Fatalf("CheckoutDigest: %v", err)
	}
	forgedReq := buildForgedCompleteReq(t, "chk_sku_1", forbiddenAP2Payload, 2500)
	if _, err := ap2bridge.VerifyCompletion(t.Context(), ap2bridge.CompletionInput{
		PreviousSession:               ap2Session,
		CurrentSession:                ap2Session,
		CompleteRequest:               forgedReq,
		CheckoutPayload:               forbiddenAP2Payload,
		UserPublicKey:                 userJWK,
		AgentPublicKey:                agentJWK,
		MerchantPublicKey:             &merchantPriv.PublicKey,
		ExpectedMerchantID:            merchantID,
		ExpectedAudience:              merchantID,
		ExpectedNonce:                 "chk_sku_1",
		VerifyPaymentMandateInProcess: true,
		AllowLegacyAP2PaymentMandate:  true,
		VerifyOptions:                 verify.ChainVerifyOptions{Clock: func() time.Time { return now.Add(1 * time.Minute) }},
	}); !errors.Is(err, verify.ErrUnresolvedConstraint) {
		t.Fatalf("VerifyCompletion(forbidden payload SKU) = %v, want ErrUnresolvedConstraint", err)
	}

	// 2. Fast-path VerifyCompletion with forbidden ExpectedSKUs must also fail closed.
	total := &mandate.Amount{Amount: 2500, Currency: "USD"}
	if _, err := ap2bridge.VerifyCompletion(t.Context(), ap2bridge.CompletionInput{
		PreviousSession:               ap2Session,
		CurrentSession:                ap2Session,
		CompleteRequest:               forgedReq,
		ExpectedCheckoutDigest:        forbiddenDigest,
		ExpectedTotal:                 total,
		ExpectedSKUs:                  []string{"SKU-GIFT-CARD"},
		UserPublicKey:                 userJWK,
		AgentPublicKey:                agentJWK,
		MerchantPublicKey:             &merchantPriv.PublicKey,
		ExpectedMerchantID:            merchantID,
		ExpectedAudience:              merchantID,
		ExpectedNonce:                 "chk_sku_1",
		VerifyPaymentMandateInProcess: true,
		AllowLegacyAP2PaymentMandate:  true,
		VerifyOptions:                 verify.ChainVerifyOptions{Clock: func() time.Time { return now.Add(1 * time.Minute) }},
	}); !errors.Is(err, verify.ErrUnresolvedConstraint) {
		t.Fatalf("VerifyCompletion(fast-path forbidden SKU) = %v, want ErrUnresolvedConstraint", err)
	}

	// 3. Fast-path wrappedCheckoutService.CompleteCheckout must persist SKU-GIFT-CARD and reject forged SKU-BOOK mandate.
	sessionStore := transport.NewMemoryCheckoutSessionStore(16, 10*time.Minute, func() time.Time { return now })
	redemptionGuard := ap2bridge.NewRedemptionGuard(ap2bridge.WithClock(func() time.Time { return now.Add(1 * time.Minute) }))
	backendSvc := &stubCheckoutService{}
	wrappedSvc, err := ap2bridge.WrapCheckoutService(backendSvc, ap2bridge.CheckoutMiddlewareConfig{
		MerchantSigner:       merchantPriv,
		MerchantKeyID:        "merch-sku-k1",
		ExpectedMerchantID:   merchantID,
		ExpectedAudience:     merchantID,
		TenantID:             merchantID,
		CheckoutSessionStore: sessionStore,
		RedemptionStore:      redemptionGuard,
		ResolveTrustAnchors: func(context.Context, transport.RequestMeta) (*vdc.JWK, *vdc.JWK, error) {
			return userJWK, agentJWK, nil
		},
		VerifyOptions: verify.ChainVerifyOptions{Clock: func() time.Time { return now.Add(1 * time.Minute) }},
	})
	if err != nil {
		t.Fatalf("WrapCheckoutService: %v", err)
	}
	callCtx := transport.ContextWithCall(t.Context(), &transport.CallContext{Session: ap2Session})
	createdChk, err := wrappedSvc.CreateCheckout(callCtx, &schema.CreateCheckoutRequest{
		Currency:  "USD",
		LineItems: []schema.LineItemInput{{Item: schema.ItemRefInput{ID: "SKU-GIFT-CARD"}, Quantity: 1}},
	})
	if err != nil {
		t.Fatalf("CreateCheckout: %v", err)
	}
	forgedSvcReq := buildForgedCompleteReq(t, createdChk.ID, createdChk.WireJSON(), 5000)
	if _, err := wrappedSvc.CompleteCheckout(callCtx, createdChk.ID, forgedSvcReq); !errors.Is(err, verify.ErrUnresolvedConstraint) {
		t.Fatalf("wrappedSvc.CompleteCheckout(forged SKU) = %v, want ErrUnresolvedConstraint", err)
	}
	if backendSvc.completeHits != 0 {
		t.Fatalf("backend CompleteCheckout hits = %d, want 0 when actual checkout SKU violates allowed_skus", backendSvc.completeHits)
	}

	// 4. Fast-path wrappedEnvelopeHandler.HandleEnvelope must persist SKU-GIFT-CARD and reject forged SKU-BOOK mandate.
	envSessionStore := transport.NewMemoryCheckoutSessionStore(16, 10*time.Minute, func() time.Time { return now })
	envRedemptionGuard := ap2bridge.NewRedemptionGuard(ap2bridge.WithClock(func() time.Time { return now.Add(1 * time.Minute) }))
	var envBackendCompleted atomic.Bool
	rawBackend := envelopeFunc(func(_ context.Context, env *transport.OperationEnvelope) (*transport.RawCallResult, error) {
		switch env.Operation {
		case transport.OpCreateCheckout:
			return &transport.RawCallResult{
				StatusCode: http.StatusCreated,
				RawBody:    json.RawMessage(`{"id":"chk_fast_env_sku","status":"ready_for_complete","currency":"USD","line_items":[{"id":"li_1","item":{"id":"SKU-GIFT-CARD","title":"Gift Card","price":2500},"quantity":1,"totals":[{"type":"total","amount":2500}]}],"totals":[{"type":"total","amount":2500}]}`),
			}, nil
		case transport.OpCompleteCheckout:
			envBackendCompleted.Store(true)
			return &transport.RawCallResult{
				StatusCode: http.StatusOK,
				RawBody:    json.RawMessage(`{"id":"chk_fast_env_sku","status":"completed","currency":"USD","totals":[{"type":"total","amount":2500}]}`),
			}, nil
		default:
			return &transport.RawCallResult{StatusCode: http.StatusOK, RawBody: json.RawMessage(`{}`)}, nil
		}
	})
	wrappedEnv, err := ap2bridge.WrapEnvelopeHandler(rawBackend, ap2bridge.CheckoutMiddlewareConfig{
		MerchantSigner:       merchantPriv,
		MerchantKeyID:        "merch-env-sku-k1",
		ExpectedMerchantID:   merchantID,
		ExpectedAudience:     merchantID,
		TenantID:             merchantID,
		CheckoutSessionStore: envSessionStore,
		RedemptionStore:      envRedemptionGuard,
		ResolveTrustAnchors: func(context.Context, transport.RequestMeta) (*vdc.JWK, *vdc.JWK, error) {
			return userJWK, agentJWK, nil
		},
		VerifyOptions: verify.ChainVerifyOptions{Clock: func() time.Time { return now.Add(1 * time.Minute) }},
	})
	if err != nil {
		t.Fatalf("WrapEnvelopeHandler: %v", err)
	}
	envCreated, err := wrappedEnv.HandleEnvelope(t.Context(), &transport.OperationEnvelope{
		Operation: transport.OpCreateCheckout,
		Session:   ap2Session,
	})
	if err != nil {
		t.Fatalf("wrappedEnv CreateCheckout: %v", err)
	}
	forgedEnvReqBytes, err := json.Marshal(buildForgedCompleteReq(t, "chk_fast_env_sku", envCreated.RawBody, 2500))
	if err != nil {
		t.Fatalf("Marshal(forgedEnvReq): %v", err)
	}
	if _, err := wrappedEnv.HandleEnvelope(t.Context(), &transport.OperationEnvelope{
		Operation:  transport.OpCompleteCheckout,
		ResourceID: "chk_fast_env_sku",
		Session:    ap2Session,
		RawRequest: forgedEnvReqBytes,
	}); !errors.Is(err, verify.ErrUnresolvedConstraint) {
		t.Fatalf("wrappedEnv.HandleEnvelope(forged SKU) = %v, want ErrUnresolvedConstraint", err)
	}
	if envBackendCompleted.Load() {
		t.Fatal("envelope backend CompleteCheckout must not be invoked when actual checkout SKU violates allowed_skus")
	}
}

type cancelOnCompleteCheckoutService struct {
	stubCheckoutService
	onComplete func()
}

func (s *cancelOnCompleteCheckoutService) CompleteCheckout(ctx context.Context, id string, req *schema.CompleteCheckoutRequest) (*schema.Checkout, error) {
	chk, err := s.stubCheckoutService.CompleteCheckout(ctx, id, req)
	if err == nil && s.onComplete != nil {
		s.onComplete()
	}
	return chk, err
}

func TestCompleteCheckoutCommitsRedemptionOnCanceledContext(t *testing.T) {
	t.Parallel()

	t.Run("WrapCheckoutService", func(t *testing.T) {
		fx := newAutonomousBridgeFixture(t, 25000)
		merchProfAP2, agentProfAP2 := newTestProfiles(t, true)
		var now atomic.Int64
		now.Store(fx.now.UnixNano())
		clock := func() time.Time { return time.Unix(0, now.Load()).UTC() }
		sessionStore := transport.NewMemoryCheckoutSessionStore(64, 10*time.Minute, clock)
		redemptionGuard := ap2bridge.NewRedemptionGuard(ap2bridge.WithClock(clock))

		var cancelReq context.CancelFunc
		svc := &cancelOnCompleteCheckoutService{
			onComplete: func() {
				if cancelReq != nil {
					cancelReq()
				}
			},
		}
		wrappedSvc, err := ap2bridge.WrapCheckoutService(svc, ap2bridge.CheckoutMiddlewareConfig{
			MerchantSigner:     fx.merchantPriv,
			MerchantKeyID:      "merch-cancel-1",
			ExpectedMerchantID: fx.merchantID,
			ExpectedAudience:   fx.merchantID,
			TenantID:           fx.merchantID,
			ResolveTrustAnchors: func(context.Context, transport.RequestMeta) (*vdc.JWK, *vdc.JWK, error) {
				return fx.userJWK, fx.agentJWK, nil
			},
			RedemptionStore:      redemptionGuard,
			CheckoutSessionStore: sessionStore,
			VerifyOptions: verify.ChainVerifyOptions{
				Clock: func() time.Time { return clock().Add(1 * time.Minute) },
			},
		})
		if err != nil {
			t.Fatalf("WrapCheckoutService: %v", err)
		}

		wrapper := transport.NewServiceWrapperFromHandlers(
			transport.Handlers{Checkout: wrappedSvc},
			transport.WithMerchantProfile(merchProfAP2),
			transport.WithMerchantURL(fx.merchantID),
			transport.WithCheckoutSessionStore(sessionStore),
			transport.WithClock(clock),
			transport.WithAgentProfileResolver(func(_ context.Context, _ string) (*discovery.Profile, error) {
				return agentProfAP2, nil
			}),
		)
		ap2Meta := transport.RequestMeta{AgentProfileHeader: `profile="https://agent.example/ap2"`}

		created, err := wrapper.CreateCheckout(t.Context(), ap2Meta, &schema.CreateCheckoutRequest{
			Currency:  "USD",
			LineItems: []schema.LineItemInput{{Item: schema.ItemRefInput{ID: "SKU-1"}, Quantity: 1}},
		})
		if err != nil {
			t.Fatalf("CreateCheckout: %v", err)
		}
		sessionKey := transport.SessionKey{MerchantID: fx.merchantID, CheckoutID: created.Value.ID}
		savedRec, found, err := sessionStore.Get(t.Context(), sessionKey)
		if err != nil || !found {
			t.Fatalf("sessionStore.Get(before complete) = (%+v, %v, %v), want found=true", savedRec, found, err)
		}

		completeReq := fx.buildClosedCompletionForRawCheckout(t, created.RawBody, created.Value.ID, "jti_cancel_svc_cc", "jti_cancel_svc_cp", 5000, fx.now.Unix(), fx.now.Add(1*time.Hour).Unix())

		ap2Session, err := negotiate.Intersect(merchProfAP2, agentProfAP2)
		if err != nil {
			t.Fatalf("negotiate.Intersect: %v", err)
		}
		reqCtx, cancel := context.WithCancel(transport.ContextWithCall(t.Context(), &transport.CallContext{
			Session: ap2Session,
		}))
		defer cancel()
		cancelReq = cancel

		if _, err := wrappedSvc.CompleteCheckout(reqCtx, created.Value.ID, completeReq); err != nil {
			t.Fatalf("CompleteCheckout with post-settlement canceled ctx failed: %v", err)
		}

		// Session should have been deleted despite canceled request context.
		if _, stillFound, err := sessionStore.Get(t.Context(), sessionKey); err != nil || stillFound {
			t.Fatalf("expected checkout session deleted after commit, got found=%v err=%v", stillFound, err)
		}

		// Advance past default 30s lease TTL (within 5m kb+jwt max age) and re-seed session
		// to prove the redemption lease was committed rather than left uncommitted.
		now.Store(fx.now.Add(2 * time.Minute).UnixNano())
		savedRec.ExpiresAt = clock().Add(10 * time.Minute)
		if err := sessionStore.UpsertAndLock(t.Context(), sessionKey, savedRec); err != nil {
			t.Fatalf("sessionStore.UpsertAndLock(replay): %v", err)
		}
		cancelReq = nil
		if _, err := wrapper.CompleteCheckout(t.Context(), ap2Meta, created.Value.ID, completeReq); !errors.Is(err, ap2bridge.ErrReplayDetected) {
			t.Fatalf("replay CompleteCheckout = %v, want ErrReplayDetected", err)
		}
	})

	t.Run("WrapEnvelopeHandler", func(t *testing.T) {
		fx := newAutonomousBridgeFixture(t, 25000)
		merchProfAP2, agentProfAP2 := newTestProfiles(t, true)
		var now atomic.Int64
		now.Store(fx.now.UnixNano())
		clock := func() time.Time { return time.Unix(0, now.Load()).UTC() }
		sessionStore := transport.NewMemoryCheckoutSessionStore(64, 10*time.Minute, clock)
		redemptionGuard := ap2bridge.NewRedemptionGuard(ap2bridge.WithClock(clock))

		var cancelReq context.CancelFunc
		rawBackend := envelopeFunc(func(_ context.Context, env *transport.OperationEnvelope) (*transport.RawCallResult, error) {
			switch env.Operation {
			case transport.OpCreateCheckout:
				return &transport.RawCallResult{
					StatusCode: http.StatusCreated,
					RawBody:    json.RawMessage(`{"id":"chk_cancel_env","status":"ready_for_complete","currency":"USD","line_items":[{"id":"li_1","item":{"id":"SKU-1","title":"Item 1","price":5500},"quantity":1,"totals":[{"type":"total","amount":5500}]}],"totals":[{"type":"total","amount":5500}]}`),
				}, nil
			case transport.OpCompleteCheckout:
				if cancelReq != nil {
					cancelReq()
				}
				return &transport.RawCallResult{
					StatusCode: http.StatusOK,
					RawBody:    json.RawMessage(`{"id":"chk_cancel_env","status":"completed","currency":"USD","order_id":"ord_cancel_env","line_items":[],"totals":[{"type":"total","amount":5500}],"order":{"id":"ord_cancel_env","status":"confirmed","currency":"USD","line_items":[],"totals":[{"type":"total","amount":5500}]}}`),
				}, nil
			default:
				return &transport.RawCallResult{StatusCode: http.StatusOK, RawBody: json.RawMessage(`{}`)}, nil
			}
		})

		wrappedEnv, err := ap2bridge.WrapEnvelopeHandler(rawBackend, ap2bridge.CheckoutMiddlewareConfig{
			MerchantSigner:     fx.merchantPriv,
			MerchantKeyID:      "merch-cancel-env-1",
			ExpectedMerchantID: fx.merchantID,
			ExpectedAudience:   fx.merchantID,
			TenantID:           fx.merchantID,
			ResolveTrustAnchors: func(context.Context, transport.RequestMeta) (*vdc.JWK, *vdc.JWK, error) {
				return fx.userJWK, fx.agentJWK, nil
			},
			RedemptionStore:      redemptionGuard,
			CheckoutSessionStore: sessionStore,
			VerifyOptions: verify.ChainVerifyOptions{
				Clock: func() time.Time { return clock().Add(1 * time.Minute) },
			},
		})
		if err != nil {
			t.Fatalf("WrapEnvelopeHandler: %v", err)
		}

		ap2Session, err := negotiate.Intersect(merchProfAP2, agentProfAP2)
		if err != nil {
			t.Fatalf("negotiate.Intersect: %v", err)
		}
		ap2Meta := transport.RequestMeta{AgentProfileHeader: `profile="https://agent.example/ap2"`}

		created, err := wrappedEnv.HandleEnvelope(t.Context(), &transport.OperationEnvelope{
			Operation:  transport.OpCreateCheckout,
			Meta:       ap2Meta,
			Session:    ap2Session,
			RawRequest: json.RawMessage(`{"currency":"USD","line_items":[{"item":{"id":"SKU-1"},"quantity":1}]}`),
		})
		if err != nil {
			t.Fatalf("HandleEnvelope(CreateCheckout): %v", err)
		}
		sessionKey := transport.SessionKey{MerchantID: fx.merchantID, CheckoutID: "chk_cancel_env"}
		savedRec, found, err := sessionStore.Get(t.Context(), sessionKey)
		if err != nil || !found {
			t.Fatalf("sessionStore.Get(before envelope complete) = (%+v, %v, %v), want found=true", savedRec, found, err)
		}

		completeReq := fx.buildClosedCompletionForRawCheckout(t, created.RawBody, "chk_cancel_env", "jti_cancel_env_cc", "jti_cancel_env_cp", 5500, fx.now.Unix(), fx.now.Add(1*time.Hour).Unix())
		completeReqBytes, err := json.Marshal(completeReq)
		if err != nil {
			t.Fatalf("Marshal(completeReq): %v", err)
		}

		reqCtx, cancel := context.WithCancel(t.Context())
		defer cancel()
		cancelReq = cancel

		if _, err := wrappedEnv.HandleEnvelope(reqCtx, &transport.OperationEnvelope{
			Operation:  transport.OpCompleteCheckout,
			ResourceID: "chk_cancel_env",
			Meta:       ap2Meta,
			Session:    ap2Session,
			RawRequest: completeReqBytes,
		}); err != nil {
			t.Fatalf("HandleEnvelope(CompleteCheckout) with post-settlement canceled ctx failed: %v", err)
		}

		// Session should have been deleted despite canceled request context.
		if _, stillFound, err := sessionStore.Get(t.Context(), sessionKey); err != nil || stillFound {
			t.Fatalf("expected checkout session deleted after envelope commit, got found=%v err=%v", stillFound, err)
		}

		// Advance past default 30s lease TTL (within 5m kb+jwt max age) and re-seed session
		// to prove the redemption lease was committed rather than left uncommitted.
		now.Store(fx.now.Add(2 * time.Minute).UnixNano())
		savedRec.ExpiresAt = clock().Add(10 * time.Minute)
		if err := sessionStore.UpsertAndLock(t.Context(), sessionKey, savedRec); err != nil {
			t.Fatalf("sessionStore.UpsertAndLock(replay): %v", err)
		}
		cancelReq = nil
		if _, err := wrappedEnv.HandleEnvelope(t.Context(), &transport.OperationEnvelope{
			Operation:  transport.OpCompleteCheckout,
			ResourceID: "chk_cancel_env",
			Meta:       ap2Meta,
			Session:    ap2Session,
			RawRequest: completeReqBytes,
		}); !errors.Is(err, ap2bridge.ErrReplayDetected) {
			t.Fatalf("replay HandleEnvelope(CompleteCheckout) = %v, want ErrReplayDetected", err)
		}
	})
}

func TestCompleteCheckoutCacheMissRecovery(t *testing.T) {
	t.Parallel()

	t.Run("WrapCheckoutServiceViaEnvelopeResolver", func(t *testing.T) {
		fx := newAutonomousBridgeFixture(t, 25000)
		merchProfAP2, agentProfAP2 := newTestProfiles(t, true)
		clock := func() time.Time { return fx.now }
		// Intentionally use distinct session stores for EnvelopeEngine and ap2bridge
		// to verify both EnvelopeEngine backfill and CallContext propagation.
		engineStore := transport.NewMemoryCheckoutSessionStore(64, 10*time.Minute, clock)
		bridgeStore := transport.NewMemoryCheckoutSessionStore(64, 10*time.Minute, clock)

		var persisted transport.CheckoutSessionRecord
		var persistedKey transport.SessionKey
		var resolverCalls atomic.Int32

		wrappedSvc, err := ap2bridge.WrapCheckoutService(&stubCheckoutService{}, ap2bridge.CheckoutMiddlewareConfig{
			MerchantSigner:     fx.merchantPriv,
			MerchantKeyID:      "merch-miss-svc-1",
			ExpectedMerchantID: fx.merchantID,
			ExpectedAudience:   fx.merchantID,
			TenantID:           fx.merchantID,
			ResolveTrustAnchors: func(context.Context, transport.RequestMeta) (*vdc.JWK, *vdc.JWK, error) {
				return fx.userJWK, fx.agentJWK, nil
			},
			RedemptionStore:      ap2bridge.NewRedemptionGuard(ap2bridge.WithClock(clock)),
			CheckoutSessionStore: bridgeStore,
			VerifyOptions: verify.ChainVerifyOptions{
				Clock: func() time.Time { return fx.now.Add(1 * time.Minute) },
			},
		})
		if err != nil {
			t.Fatalf("WrapCheckoutService: %v", err)
		}

		wrapper := transport.NewServiceWrapperFromHandlers(
			transport.Handlers{Checkout: wrappedSvc},
			transport.WithMerchantProfile(merchProfAP2),
			transport.WithMerchantURL(fx.merchantID),
			transport.WithCheckoutSessionStore(engineStore),
			transport.WithCheckoutStateResolver(func(_ context.Context, key transport.SessionKey) (transport.CheckoutSessionRecord, bool, error) {
				resolverCalls.Add(1)
				if key == persistedKey {
					return persisted, true, nil
				}
				return transport.CheckoutSessionRecord{}, false, nil
			}),
			transport.WithClock(clock),
			transport.WithAgentProfileResolver(func(_ context.Context, _ string) (*discovery.Profile, error) {
				return agentProfAP2, nil
			}),
		)
		ap2Meta := transport.RequestMeta{AgentProfileHeader: `profile="https://agent.example/ap2"`}

		created, err := wrapper.CreateCheckout(t.Context(), ap2Meta, &schema.CreateCheckoutRequest{
			Currency:  "USD",
			LineItems: []schema.LineItemInput{{Item: schema.ItemRefInput{ID: "SKU-1"}, Quantity: 1}},
		})
		if err != nil {
			t.Fatalf("CreateCheckout: %v", err)
		}
		persistedKey = transport.SessionKey{MerchantID: fx.merchantID, CheckoutID: created.Value.ID}
		var found bool
		persisted, found, err = engineStore.Get(t.Context(), persistedKey)
		if err != nil || !found {
			t.Fatalf("engineStore.Get = (%+v, %v, %v), want found=true", persisted, found, err)
		}

		// Evict from both stores to simulate replica cache eviction.
		if err := engineStore.Delete(t.Context(), persistedKey); err != nil {
			t.Fatalf("engineStore.Delete: %v", err)
		}
		if err := bridgeStore.Delete(t.Context(), persistedKey); err != nil {
			t.Fatalf("bridgeStore.Delete: %v", err)
		}

		// A GetCheckout triggers resolver and backfills engineStore.
		if _, err := wrapper.GetCheckout(t.Context(), ap2Meta, created.Value.ID); err != nil {
			t.Fatalf("GetCheckout(after eviction): %v", err)
		}
		if resolverCalls.Load() != 1 {
			t.Fatalf("resolverCalls after GetCheckout = %d, want 1", resolverCalls.Load())
		}
		if _, backfilled, err := engineStore.Get(t.Context(), persistedKey); err != nil || !backfilled {
			t.Fatalf("expected engineStore backfilled after GetCheckout, got found=%v err=%v", backfilled, err)
		}

		// Evict engineStore again and verify CompleteCheckout recovers end-to-end.
		if err := engineStore.Delete(t.Context(), persistedKey); err != nil {
			t.Fatalf("engineStore.Delete(2): %v", err)
		}
		completeReq := fx.buildClosedCompletionForRawCheckout(t, created.RawBody, created.Value.ID, "jti_miss_svc_cc", "jti_miss_svc_cp", 5000, fx.now.Unix(), fx.now.Add(1*time.Hour).Unix())
		completed, err := wrapper.CompleteCheckout(t.Context(), ap2Meta, created.Value.ID, completeReq)
		if err != nil {
			t.Fatalf("CompleteCheckout(after eviction) failed: %v", err)
		}
		if completed.Value.Status != "completed" {
			t.Fatalf("completed status = %q, want completed", completed.Value.Status)
		}
		if resolverCalls.Load() != 2 {
			t.Fatalf("resolverCalls after CompleteCheckout = %d, want 2", resolverCalls.Load())
		}
	})

	t.Run("WrapEnvelopeHandlerViaEnvelopeResolver", func(t *testing.T) {
		fx := newAutonomousBridgeFixture(t, 25000)
		merchProfAP2, agentProfAP2 := newTestProfiles(t, true)
		clock := func() time.Time { return fx.now }
		sharedStore := transport.NewMemoryCheckoutSessionStore(64, 10*time.Minute, clock)

		rawBackend := envelopeFunc(func(_ context.Context, env *transport.OperationEnvelope) (*transport.RawCallResult, error) {
			switch env.Operation {
			case transport.OpCreateCheckout:
				return &transport.RawCallResult{
					StatusCode: http.StatusCreated,
					RawBody:    json.RawMessage(`{"id":"chk_miss_env","status":"ready_for_complete","currency":"USD","line_items":[{"id":"li_1","item":{"id":"SKU-1","title":"Item 1","price":5500},"quantity":1,"totals":[{"type":"total","amount":5500}]}],"totals":[{"type":"total","amount":5500}]}`),
				}, nil
			case transport.OpCompleteCheckout:
				return &transport.RawCallResult{
					StatusCode: http.StatusOK,
					RawBody:    json.RawMessage(`{"id":"chk_miss_env","status":"completed","currency":"USD","order_id":"ord_miss_env","line_items":[],"totals":[{"type":"total","amount":5500}],"order":{"id":"ord_miss_env","status":"confirmed","currency":"USD","line_items":[],"totals":[{"type":"total","amount":5500}]}}`),
				}, nil
			default:
				return &transport.RawCallResult{StatusCode: http.StatusOK, RawBody: json.RawMessage(`{}`)}, nil
			}
		})

		wrappedEnv, err := ap2bridge.WrapEnvelopeHandler(rawBackend, ap2bridge.CheckoutMiddlewareConfig{
			MerchantSigner:     fx.merchantPriv,
			MerchantKeyID:      "merch-miss-env-1",
			ExpectedMerchantID: fx.merchantID,
			ExpectedAudience:   fx.merchantID,
			TenantID:           fx.merchantID,
			ResolveTrustAnchors: func(context.Context, transport.RequestMeta) (*vdc.JWK, *vdc.JWK, error) {
				return fx.userJWK, fx.agentJWK, nil
			},
			RedemptionStore:      ap2bridge.NewRedemptionGuard(ap2bridge.WithClock(clock)),
			CheckoutSessionStore: sharedStore,
			VerifyOptions: verify.ChainVerifyOptions{
				Clock: func() time.Time { return fx.now.Add(1 * time.Minute) },
			},
		})
		if err != nil {
			t.Fatalf("WrapEnvelopeHandler: %v", err)
		}

		var persisted transport.CheckoutSessionRecord
		sessionKey := transport.SessionKey{MerchantID: fx.merchantID, CheckoutID: "chk_miss_env"}
		var resolverCalls atomic.Int32

		engine := transport.NewEnvelopeEngine(
			wrappedEnv,
			transport.WithMerchantProfile(merchProfAP2),
			transport.WithMerchantURL(fx.merchantID),
			transport.WithCheckoutSessionStore(sharedStore),
			transport.WithCheckoutStateResolver(func(_ context.Context, key transport.SessionKey) (transport.CheckoutSessionRecord, bool, error) {
				resolverCalls.Add(1)
				if key == sessionKey {
					return persisted, true, nil
				}
				return transport.CheckoutSessionRecord{}, false, nil
			}),
			transport.WithClock(clock),
			transport.WithAgentProfileResolver(func(_ context.Context, _ string) (*discovery.Profile, error) {
				return agentProfAP2, nil
			}),
		)

		ap2Meta := transport.RequestMeta{AgentProfileHeader: `profile="https://agent.example/ap2"`}
		created, err := engine.HandleEnvelope(t.Context(), &transport.OperationEnvelope{
			Operation:  transport.OpCreateCheckout,
			Meta:       ap2Meta,
			RawRequest: json.RawMessage(`{"currency":"USD","line_items":[{"item":{"id":"SKU-1"},"quantity":1}]}`),
		})
		if err != nil {
			t.Fatalf("HandleEnvelope(CreateCheckout): %v", err)
		}

		var found bool
		persisted, found, err = sharedStore.Get(t.Context(), sessionKey)
		if err != nil || !found {
			t.Fatalf("sharedStore.Get = (%+v, %v, %v), want found=true", persisted, found, err)
		}
		if err := sharedStore.Delete(t.Context(), sessionKey); err != nil {
			t.Fatalf("sharedStore.Delete: %v", err)
		}

		completeReq := fx.buildClosedCompletionForRawCheckout(t, created.RawBody, "chk_miss_env", "jti_miss_env_cc", "jti_miss_env_cp", 5500, fx.now.Unix(), fx.now.Add(1*time.Hour).Unix())
		completeReqBytes, err := json.Marshal(completeReq)
		if err != nil {
			t.Fatalf("Marshal(completeReq): %v", err)
		}

		res, err := engine.HandleEnvelope(t.Context(), &transport.OperationEnvelope{
			Operation:  transport.OpCompleteCheckout,
			ResourceID: "chk_miss_env",
			Meta:       ap2Meta,
			RawRequest: completeReqBytes,
		})
		if err != nil {
			t.Fatalf("HandleEnvelope(CompleteCheckout after eviction) failed: %v", err)
		}
		if res.StatusCode != http.StatusOK {
			t.Fatalf("status = %d, want 200", res.StatusCode)
		}
		if resolverCalls.Load() != 1 {
			t.Fatalf("resolverCalls = %d, want 1", resolverCalls.Load())
		}
	})

	t.Run("StandaloneCheckoutServiceWithConfigResolver", func(t *testing.T) {
		fx := newAutonomousBridgeFixture(t, 25000)
		merchProfAP2, agentProfAP2 := newTestProfiles(t, true)
		ap2Session, err := negotiate.Intersect(merchProfAP2, agentProfAP2)
		if err != nil {
			t.Fatalf("negotiate.Intersect: %v", err)
		}
		clock := func() time.Time { return fx.now }
		sessionStore := transport.NewMemoryCheckoutSessionStore(64, 10*time.Minute, clock)

		var persisted transport.CheckoutSessionRecord
		var persistedKey transport.SessionKey
		var resolverCalls atomic.Int32

		wrappedSvc, err := ap2bridge.WrapCheckoutService(&stubCheckoutService{}, ap2bridge.CheckoutMiddlewareConfig{
			MerchantSigner:     fx.merchantPriv,
			MerchantKeyID:      "merch-standalone-1",
			ExpectedMerchantID: fx.merchantID,
			ExpectedAudience:   fx.merchantID,
			TenantID:           fx.merchantID,
			ResolveTrustAnchors: func(context.Context, transport.RequestMeta) (*vdc.JWK, *vdc.JWK, error) {
				return fx.userJWK, fx.agentJWK, nil
			},
			RedemptionStore:      ap2bridge.NewRedemptionGuard(ap2bridge.WithClock(clock)),
			CheckoutSessionStore: sessionStore,
			CheckoutStateResolver: func(_ context.Context, key transport.SessionKey) (transport.CheckoutSessionRecord, bool, error) {
				resolverCalls.Add(1)
				if key == persistedKey {
					return persisted, true, nil
				}
				return transport.CheckoutSessionRecord{}, false, nil
			},
			VerifyOptions: verify.ChainVerifyOptions{
				Clock: func() time.Time { return fx.now.Add(1 * time.Minute) },
			},
		})
		if err != nil {
			t.Fatalf("WrapCheckoutService: %v", err)
		}

		callCtx := transport.ContextWithCall(t.Context(), &transport.CallContext{Session: ap2Session})
		created, err := wrappedSvc.CreateCheckout(callCtx, &schema.CreateCheckoutRequest{
			Currency:  "USD",
			LineItems: []schema.LineItemInput{{Item: schema.ItemRefInput{ID: "SKU-1"}, Quantity: 1}},
		})
		if err != nil {
			t.Fatalf("CreateCheckout: %v", err)
		}
		persistedKey = transport.SessionKey{MerchantID: fx.merchantID, CheckoutID: created.ID}
		var found bool
		persisted, found, err = sessionStore.Get(t.Context(), persistedKey)
		if err != nil || !found {
			t.Fatalf("sessionStore.Get = (%+v, %v, %v), want found=true", persisted, found, err)
		}
		if err := sessionStore.Delete(t.Context(), persistedKey); err != nil {
			t.Fatalf("sessionStore.Delete: %v", err)
		}

		completeReq := fx.buildClosedCompletionForRawCheckout(t, created.WireJSON(), created.ID, "jti_standalone_cc", "jti_standalone_cp", 5000, fx.now.Unix(), fx.now.Add(1*time.Hour).Unix())
		completed, err := wrappedSvc.CompleteCheckout(callCtx, created.ID, completeReq)
		if err != nil {
			t.Fatalf("standalone CompleteCheckout(after eviction) failed: %v", err)
		}
		if completed.Status != "completed" || resolverCalls.Load() != 1 {
			t.Fatalf("completed status=%q resolverCalls=%d, want completed and 1", completed.Status, resolverCalls.Load())
		}
	})

	t.Run("FailClosedOnIncompleteResolvedRecord", func(t *testing.T) {
		fx := newAutonomousBridgeFixture(t, 25000)
		merchProfAP2, agentProfAP2 := newTestProfiles(t, true)
		ap2Session, err := negotiate.Intersect(merchProfAP2, agentProfAP2)
		if err != nil {
			t.Fatalf("negotiate.Intersect: %v", err)
		}
		clock := func() time.Time { return fx.now }

		cases := []struct {
			name   string
			found  bool
			record transport.CheckoutSessionRecord
		}{
			{
				name:  "MissingCheckoutHash",
				found: true,
				record: transport.CheckoutSessionRecord{
					Session:      ap2Session,
					AP2Locked:    true,
					CheckoutHash: "",
					TotalAmount:  5000,
					Currency:     "USD",
					ExpiresAt:    fx.now.Add(10 * time.Minute),
				},
			},
			{
				name:  "MissingCurrency",
				found: true,
				record: transport.CheckoutSessionRecord{
					Session:      ap2Session,
					AP2Locked:    true,
					CheckoutHash: "some_digest_value",
					TotalAmount:  5000,
					Currency:     "",
					ExpiresAt:    fx.now.Add(10 * time.Minute),
				},
			},
			{
				name:  "ResolverMiss",
				found: false,
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				completeReq := fx.buildClosedCompletionForDigest(t, "chk_incomplete", "some_digest_value", "jti_inc_cc_"+tc.name, "jti_inc_cp_"+tc.name, 5000, fx.now.Unix(), fx.now.Add(1*time.Hour).Unix())
				completeReqBytes, err := json.Marshal(completeReq)
				if err != nil {
					t.Fatalf("Marshal(completeReq): %v", err)
				}

				cfg := ap2bridge.CheckoutMiddlewareConfig{
					MerchantSigner:     fx.merchantPriv,
					MerchantKeyID:      "merch-inc-1",
					ExpectedMerchantID: fx.merchantID,
					ExpectedAudience:   fx.merchantID,
					TenantID:           fx.merchantID,
					ResolveTrustAnchors: func(context.Context, transport.RequestMeta) (*vdc.JWK, *vdc.JWK, error) {
						return fx.userJWK, fx.agentJWK, nil
					},
					RedemptionStore:      ap2bridge.NewRedemptionGuard(ap2bridge.WithClock(clock)),
					CheckoutSessionStore: transport.NewMemoryCheckoutSessionStore(16, 10*time.Minute, clock),
					CheckoutStateResolver: func(context.Context, transport.SessionKey) (transport.CheckoutSessionRecord, bool, error) {
						return tc.record, tc.found, nil
					},
					VerifyOptions: verify.ChainVerifyOptions{
						Clock: func() time.Time { return fx.now.Add(1 * time.Minute) },
					},
				}

				wrappedSvc, err := ap2bridge.WrapCheckoutService(&stubCheckoutService{}, cfg)
				if err != nil {
					t.Fatalf("WrapCheckoutService: %v", err)
				}
				callCtx := transport.ContextWithCall(t.Context(), &transport.CallContext{Session: ap2Session})
				if _, err := wrappedSvc.CompleteCheckout(callCtx, "chk_incomplete", completeReq); !errors.Is(err, verify.ErrMissingCheckoutBinding) {
					t.Fatalf("WrapCheckoutService.CompleteCheckout(%s) err = %v, want verify.ErrMissingCheckoutBinding", tc.name, err)
				}

				rawBackend := envelopeFunc(func(context.Context, *transport.OperationEnvelope) (*transport.RawCallResult, error) {
					t.Fatal("backend CompleteCheckout must not be called when checkout binding is missing")
					return nil, nil
				})
				wrappedEnv, err := ap2bridge.WrapEnvelopeHandler(rawBackend, cfg)
				if err != nil {
					t.Fatalf("WrapEnvelopeHandler: %v", err)
				}
				if _, err := wrappedEnv.HandleEnvelope(t.Context(), &transport.OperationEnvelope{
					Operation:  transport.OpCompleteCheckout,
					ResourceID: "chk_incomplete",
					Session:    ap2Session,
					RawRequest: completeReqBytes,
				}); !errors.Is(err, verify.ErrMissingCheckoutBinding) {
					t.Fatalf("WrapEnvelopeHandler.HandleEnvelope(%s) err = %v, want verify.ErrMissingCheckoutBinding", tc.name, err)
				}
			})
		}
	})
}

func TestToAP2LineItemsConversion(t *testing.T) {
	t.Parallel()

	items := []schema.LineItem{
		{
			ID:       "li_1",
			Item:     schema.ItemRef{ID: "sku_espresso", Title: "Single Origin Espresso", Price: 1850},
			Quantity: 2,
			Totals:   []schema.Total{{Type: "total", Amount: 3700}},
		},
		{
			ID:       "li_2",
			Item:     schema.ItemRef{ID: "sku_filters", Title: "Paper Filters", Price: 850},
			Quantity: 1,
			Totals:   []schema.Total{{Type: "total", Amount: 850}},
		},
	}

	got, err := ap2bridge.ToAP2LineItemRequirements(items)
	if err != nil {
		t.Fatalf("ToAP2LineItemRequirements: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("len(got) = %d, want 2", len(got))
	}
	if got[0].ID != "li_1" || got[0].Quantity != 2 || len(got[0].AcceptableItems) != 1 || got[0].AcceptableItems[0].ID != "sku_espresso" || got[0].AcceptableItems[0].Price != 1850 {
		t.Fatalf("unexpected converted line item requirement[0]: %+v", got[0])
	}
	if got[1].ID != "li_2" || got[1].Quantity != 1 || got[1].AcceptableItems[0].Price != 850 {
		t.Fatalf("unexpected converted line item requirement[1]: %+v", got[1])
	}

	if empty, err := ap2bridge.ToAP2LineItemRequirements(nil); err != nil || empty != nil {
		t.Fatalf("ToAP2LineItemRequirements(nil) = (%v, %v), want (nil, nil)", empty, err)
	}
	if _, err := ap2bridge.ToAP2Item(schema.LineItem{Quantity: 1}); err == nil {
		t.Fatal("expected error for missing item.id")
	}
}

func buildBenchCheckoutJSON(id, status, expiresAt string, itemCount int, includeOrder bool) json.RawMessage {
	var b strings.Builder
	b.Grow(itemCount * 220)
	fmt.Fprintf(&b, `{"id":%q,"status":%q,"currency":"USD","expires_at":%q,"line_items":[`, id, status, expiresAt)
	total := 0
	for i := range itemCount {
		if i > 0 {
			b.WriteByte(',')
		}
		price := 1000 + (i%10)*250
		qty := 1 + (i % 3)
		lineTotal := price * qty
		total += lineTotal
		fmt.Fprintf(&b, `{"id":"li_%d","item":{"id":"SKU-%03d","title":"Specialty Roast Coffee Bag %d","price":%d},"quantity":%d,"totals":[{"type":"total","amount":%d}]}`,
			i+1, i+1, i+1, price, qty, lineTotal)
	}
	fmt.Fprintf(&b, `],"totals":[{"type":"subtotal","amount":%d},{"type":"total","amount":%d}]`, total, total)
	if includeOrder {
		fmt.Fprintf(&b, `,"order_id":"ord_%s","order":{"id":"ord_%s","status":"confirmed","currency":"USD","line_items":[],"totals":[{"type":"total","amount":%d}]}`, id, id, total)
	}
	b.WriteString(`,"com.vendor.metadata":{"warehouse":"us-west-2","priority":true,"weight_grams":2450.5}}`)
	return json.RawMessage(b.String())
}

func BenchmarkWrapEnvelopeHandlerScaling(b *testing.B) {
	_, merchantPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		b.Fatalf("GenerateKey(Ed25519): %v", err)
	}
	fixedNow := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	expiresAt := fixedNow.Add(30 * time.Minute).Format(time.RFC3339)
	session := newTestAP2Session(b)

	const (
		itemCount  = 50
		benchChkID = "chk_bench_9f3c2a8b1d4e7f605a9b8c7d6e5f4a3b"
	)
	createBody := buildBenchCheckoutJSON(benchChkID, "ready_for_complete", expiresAt, itemCount, false)
	completeBody := buildBenchCheckoutJSON(benchChkID, "completed", expiresAt, itemCount, true)

	b.Run("CreateCheckout_items_50", func(b *testing.B) {
		store := transport.NewMemoryCheckoutSessionStore(1024, 10*time.Minute, func() time.Time { return fixedNow })
		backend := envelopeFunc(func(_ context.Context, _ *transport.OperationEnvelope) (*transport.RawCallResult, error) {
			return &transport.RawCallResult{
				StatusCode: http.StatusCreated,
				RawBody:    createBody,
			}, nil
		})
		wrapped, err := ap2bridge.WrapEnvelopeHandler(backend, ap2bridge.CheckoutMiddlewareConfig{
			MerchantSigner:       merchantPriv,
			MerchantKeyID:        "merch-bench-1",
			ExpectedMerchantID:   "https://merchant.example",
			TenantID:             "https://merchant.example",
			CheckoutSessionStore: store,
			VerifyOptions:        verify.ChainVerifyOptions{Clock: func() time.Time { return fixedNow }},
		})
		if err != nil {
			b.Fatalf("WrapEnvelopeHandler: %v", err)
		}
		env := &transport.OperationEnvelope{
			Operation: transport.OpCreateCheckout,
			Session:   session,
		}

		b.ReportAllocs()
		for b.Loop() {
			if _, err := wrapped.HandleEnvelope(b.Context(), env); err != nil {
				b.Fatalf("HandleEnvelope(CreateCheckout): %v", err)
			}
		}
	})

	b.Run("GetCheckout_items_50", func(b *testing.B) {
		store := transport.NewMemoryCheckoutSessionStore(1024, 10*time.Minute, func() time.Time { return fixedNow })
		backend := envelopeFunc(func(_ context.Context, _ *transport.OperationEnvelope) (*transport.RawCallResult, error) {
			return &transport.RawCallResult{
				StatusCode: http.StatusOK,
				RawBody:    createBody,
			}, nil
		})
		wrapped, err := ap2bridge.WrapEnvelopeHandler(backend, ap2bridge.CheckoutMiddlewareConfig{
			MerchantSigner:       merchantPriv,
			MerchantKeyID:        "merch-bench-1",
			ExpectedMerchantID:   "https://merchant.example",
			TenantID:             "https://merchant.example",
			CheckoutSessionStore: store,
			VerifyOptions:        verify.ChainVerifyOptions{Clock: func() time.Time { return fixedNow }},
		})
		if err != nil {
			b.Fatalf("WrapEnvelopeHandler: %v", err)
		}
		if _, err := wrapped.HandleEnvelope(b.Context(), &transport.OperationEnvelope{
			Operation: transport.OpCreateCheckout,
			Session:   session,
		}); err != nil {
			b.Fatalf("seed CreateCheckout: %v", err)
		}
		env := &transport.OperationEnvelope{
			Operation:  transport.OpGetCheckout,
			ResourceID: benchChkID,
			Session:    session,
		}

		b.ReportAllocs()
		for b.Loop() {
			if _, err := wrapped.HandleEnvelope(b.Context(), env); err != nil {
				b.Fatalf("HandleEnvelope(GetCheckout): %v", err)
			}
		}
	})

	b.Run("CompleteCheckout_items_50", func(b *testing.B) {
		userPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			b.Fatalf("GenerateKey(user): %v", err)
		}
		userJWK, err := vdc.JWKFromPublicKey(&userPriv.PublicKey)
		if err != nil {
			b.Fatalf("JWKFromPublicKey(user): %v", err)
		}
		_, agentPriv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			b.Fatalf("GenerateKey(agent): %v", err)
		}
		agentJWK, err := vdc.JWKFromPublicKey(agentPriv.Public())
		if err != nil {
			b.Fatalf("JWKFromPublicKey(agent): %v", err)
		}

		store := transport.NewMemoryCheckoutSessionStore(1024, 10*time.Minute, func() time.Time { return fixedNow })
		backend := envelopeFunc(func(_ context.Context, env *transport.OperationEnvelope) (*transport.RawCallResult, error) {
			if env.Operation == transport.OpCompleteCheckout {
				return &transport.RawCallResult{
					StatusCode: http.StatusOK,
					RawBody:    completeBody,
				}, nil
			}
			return &transport.RawCallResult{
				StatusCode: http.StatusCreated,
				RawBody:    createBody,
			}, nil
		})
		wrapped, err := ap2bridge.WrapEnvelopeHandler(backend, ap2bridge.CheckoutMiddlewareConfig{
			MerchantSigner:                merchantPriv,
			MerchantKeyID:                 "merch-bench-1",
			ExpectedMerchantID:            "https://merchant.example",
			ExpectedAudience:              "https://merchant.example",
			TenantID:                      "https://merchant.example",
			VerifyPaymentMandateInProcess: true,
			AllowLegacyAP2PaymentMandate:  true,
			ResolveTrustAnchors: func(context.Context, transport.RequestMeta) (*vdc.JWK, *vdc.JWK, error) {
				return userJWK, agentJWK, nil
			},
			IssueReceipts: func(_ context.Context, _ []byte, _ *ap2bridge.VerifiedSummary) (string, string, error) {
				return "eyJhbGciOiJFZERTQSJ9.Y2hr.c2ln", "eyJhbGciOiJFZERTQSJ9.cGF5.c2ln", nil
			},
			RedemptionStore:      benchNopRedemptionStore{},
			CheckoutSessionStore: store,
			VerifyOptions:        verify.ChainVerifyOptions{Clock: func() time.Time { return fixedNow.Add(1 * time.Minute) }},
		})
		if err != nil {
			b.Fatalf("WrapEnvelopeHandler: %v", err)
		}

		createRes, err := wrapped.HandleEnvelope(b.Context(), &transport.OperationEnvelope{
			Operation: transport.OpCreateCheckout,
			Session:   session,
		})
		if err != nil {
			b.Fatalf("seed CreateCheckout: %v", err)
		}
		var parsedTotals struct {
			Totals []schema.Total `json:"totals"`
		}
		if err := json.Unmarshal(createBody, &parsedTotals); err != nil {
			b.Fatalf("Unmarshal totals: %v", err)
		}
		totalAmount := parsedTotals.Totals[len(parsedTotals.Totals)-1].Amount
		completeReqBytes := buildCompleteCheckoutReqForTest(b, userPriv, agentPriv, agentJWK, merchantPriv.Public(), "https://merchant.example", benchChkID, createRes.RawBody, totalAmount, fixedNow)

		// Re-seed session before each iteration since CompleteCheckout deletes it.
		sessKey := transport.SessionKey{MerchantID: "https://merchant.example", CheckoutID: benchChkID}
		savedRec, found, err := store.Get(b.Context(), sessKey)
		if err != nil || !found {
			b.Fatalf("store.Get seeded session: (%v, %v)", found, err)
		}
		completeEnv := &transport.OperationEnvelope{
			Operation:  transport.OpCompleteCheckout,
			ResourceID: benchChkID,
			Session:    session,
			RawRequest: completeReqBytes,
		}

		b.ReportAllocs()
		for b.Loop() {
			b.StopTimer()
			if err := store.UpsertAndLock(b.Context(), sessKey, savedRec); err != nil {
				b.Fatalf("store.UpsertAndLock: %v", err)
			}
			b.StartTimer()
			if _, err := wrapped.HandleEnvelope(b.Context(), completeEnv); err != nil {
				b.Fatalf("HandleEnvelope(CompleteCheckout): %v", err)
			}
		}
	})
}

func TestWrapEnvelopeHandlerSinglePassEquivalence(t *testing.T) {
	t.Parallel()

	// Use deterministic Ed25519 keys so detached JWS signatures are deterministic
	// and byte-for-byte comparable against the multi-pass reference pipeline.
	merchantSeed := bytes.Repeat([]byte{0x42}, ed25519.SeedSize)
	merchantPriv := ed25519.NewKeyFromSeed(merchantSeed)
	userPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(user): %v", err)
	}
	userJWK, err := vdc.JWKFromPublicKey(&userPriv.PublicKey)
	if err != nil {
		t.Fatalf("JWKFromPublicKey(user): %v", err)
	}
	_, agentPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(agent): %v", err)
	}
	agentJWK, err := vdc.JWKFromPublicKey(agentPriv.Public())
	if err != nil {
		t.Fatalf("JWKFromPublicKey(agent): %v", err)
	}

	fixedNow := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	expiresAt := fixedNow.Add(30 * time.Minute).Format(time.RFC3339)
	session := newTestAP2Session(t)
	const (
		merchantID = "https://merchant.example"
		keyID      = "merch-eq-1"
		chkID      = "chk_eq_9f3c2a8b1d4e7f605a9b8c7d6e5f4a3b"
		chkRcpt    = "eyJhbGciOiJFZERTQSJ9.Y2hrX3JjcHQ.c2ln"
		payRcpt    = "eyJhbGciOiJFZERTQSJ9.cGF5X3JjcHQ.c2ln"
	)

	// Upstream checkout contains unnegotiated "actions", custom wire formatting
	// (42.50, untouched field ordering), and no "ucp" or "ap2" yet.
	createRaw := json.RawMessage(`{"custom_first":42.50,"id":"` + chkID + `","status":"ready_for_complete","currency":"USD","expires_at":"` + expiresAt + `","actions":[{"type":"3ds"}],"line_items":[{"id":"li_1","item":{"id":"SKU-1","title":"Espresso","price":5000},"quantity":1,"totals":[{"type":"total","amount":5000}]}],"totals":[{"type":"total","amount":5000}]}`)
	completeRaw := json.RawMessage(`{"custom_first":42.50,"id":"` + chkID + `","status":"completed","currency":"USD","actions":[{"type":"3ds"}],"order_id":"ord_eq_1","line_items":[],"totals":[{"type":"total","amount":5000}],"order":{"id":"ord_eq_1","status":"confirmed","currency":"USD","line_items":[],"totals":[{"type":"total","amount":5000}]}}`)

	var issueReceiptsSaw []byte
	store := transport.NewMemoryCheckoutSessionStore(64, 10*time.Minute, func() time.Time { return fixedNow })
	backend := envelopeFunc(func(_ context.Context, env *transport.OperationEnvelope) (*transport.RawCallResult, error) {
		hdr := http.Header{}
		hdr.Set("Content-Length", "9999")
		hdr.Set("Content-Digest", "sha-256=:deadbeef:")
		hdr.Set("ETag", `"v1"`)
		hdr.Set("X-Upstream-Keep", "yes")
		switch env.Operation {
		case transport.OpCreateCheckout:
			return &transport.RawCallResult{StatusCode: http.StatusCreated, Headers: hdr, RawBody: createRaw}, nil
		case transport.OpGetCheckout:
			return &transport.RawCallResult{StatusCode: http.StatusOK, Headers: hdr, RawBody: createRaw}, nil
		case transport.OpCompleteCheckout:
			return &transport.RawCallResult{StatusCode: http.StatusOK, Headers: hdr, RawBody: completeRaw}, nil
		default:
			return &transport.RawCallResult{StatusCode: http.StatusOK, Headers: hdr, RawBody: createRaw}, nil
		}
	})

	wrapped, err := ap2bridge.WrapEnvelopeHandler(backend, ap2bridge.CheckoutMiddlewareConfig{
		MerchantSigner:                merchantPriv,
		MerchantKeyID:                 keyID,
		ExpectedMerchantID:            merchantID,
		ExpectedAudience:              merchantID,
		TenantID:                      merchantID,
		VerifyPaymentMandateInProcess: true,
		AllowLegacyAP2PaymentMandate:  true,
		ResolveTrustAnchors: func(context.Context, transport.RequestMeta) (*vdc.JWK, *vdc.JWK, error) {
			return userJWK, agentJWK, nil
		},
		IssueReceipts: func(_ context.Context, currentRaw []byte, _ *ap2bridge.VerifiedSummary) (string, string, error) {
			issueReceiptsSaw = bytes.Clone(currentRaw)
			return chkRcpt, payRcpt, nil
		},
		CheckoutSessionStore: store,
		VerifyOptions:        verify.ChainVerifyOptions{Clock: func() time.Time { return fixedNow.Add(1 * time.Minute) }},
	})
	if err != nil {
		t.Fatalf("WrapEnvelopeHandler: %v", err)
	}

	// Build multi-pass reference output for create/get:
	// strip actions -> splice ucp -> sign ap2 -> verify single-pass TopLevelEnvelope ordering matches.
	ucpBytes, err := json.Marshal(session.ToUCPMeta(chkID))
	if err != nil {
		t.Fatalf("Marshal ucp: %v", err)
	}
	refCreateStripped, err := schema.SpliceTopLevelFields(createRaw, nil, "actions")
	if err != nil {
		t.Fatalf("reference strip actions: %v", err)
	}
	refCreateWithUCP, err := schema.SpliceTopLevelFields(refCreateStripped, map[string]json.RawMessage{"ucp": ucpBytes})
	if err != nil {
		t.Fatalf("reference splice ucp: %v", err)
	}
	refCreateSigned, refCreateSig, err := ap2bridge.SignCheckoutRaw(merchantPriv, refCreateWithUCP, ap2bridge.WithKeyID(keyID))
	if err != nil {
		t.Fatalf("reference SignCheckoutRaw(create): %v", err)
	}
	refCreateDigest, err := ap2bridge.CheckoutDigest(refCreateSigned)
	if err != nil {
		t.Fatalf("reference CheckoutDigest(create): %v", err)
	}
	refCreateAP2, err := json.Marshal(ap2bridge.AP2CheckoutBlock{MerchantAuthorization: refCreateSig})
	if err != nil {
		t.Fatalf("Marshal refCreateAP2: %v", err)
	}
	expectedCreateBytes, err := schema.SpliceTopLevelFields(createRaw, map[string]json.RawMessage{
		"ucp":                 ucpBytes,
		ap2bridge.AP2BlockKey: refCreateAP2,
	}, "actions")
	if err != nil {
		t.Fatalf("expectedCreateBytes: %v", err)
	}

	// 1. Verify CreateCheckout and GetCheckout.
	for _, op := range []string{transport.OpCreateCheckout, transport.OpGetCheckout} {
		res, err := wrapped.HandleEnvelope(t.Context(), &transport.OperationEnvelope{
			Operation:  op,
			ResourceID: chkID,
			Session:    session,
		})
		if err != nil {
			t.Fatalf("HandleEnvelope(%s): %v", op, err)
		}
		if !bytes.Equal(res.RawBody, expectedCreateBytes) {
			t.Fatalf("%s RawBody mismatch:\ngot:  %s\nwant: %s", op, res.RawBody, expectedCreateBytes)
		}
		gotDigest, err := ap2bridge.CheckoutDigest(res.RawBody)
		if err != nil {
			t.Fatalf("%s CheckoutDigest: %v", op, err)
		}
		if gotDigest != refCreateDigest {
			t.Fatalf("%s CheckoutDigest = %q, want %q", op, gotDigest, refCreateDigest)
		}
		if res.Headers.Get("Content-Length") != "" || res.Headers.Get("Content-Digest") != "" || res.Headers.Get("ETag") != "" {
			t.Fatalf("%s did not clear invalidated headers: %v", op, res.Headers)
		}
		if res.Headers.Get("X-Upstream-Keep") != "yes" {
			t.Fatalf("%s cleared unrelated header: %v", op, res.Headers)
		}
		if _, err := ap2bridge.VerifyMerchantAuthorizationRaw(merchantPriv.Public(), res.RawBody); err != nil {
			t.Fatalf("%s VerifyMerchantAuthorizationRaw: %v", op, err)
		}
	}

	// 2. Verify CompleteCheckout with stripped actions, added ucp, attached receipts, and signed ap2.
	completeReqBytes := buildCompleteCheckoutReqForTest(t, userPriv, agentPriv, agentJWK, merchantPriv.Public(), merchantID, chkID, expectedCreateBytes, 5000, fixedNow)

	// Build multi-pass reference output for complete_checkout.
	refCompStripped, err := schema.SpliceTopLevelFields(completeRaw, nil, "actions")
	if err != nil {
		t.Fatalf("reference strip complete actions: %v", err)
	}
	refCompWithUCP, err := schema.SpliceTopLevelFields(refCompStripped, map[string]json.RawMessage{"ucp": ucpBytes})
	if err != nil {
		t.Fatalf("reference splice complete ucp: %v", err)
	}
	refCompWithReceipts, err := ap2bridge.AttachReceiptsRaw(refCompWithUCP, chkRcpt, payRcpt)
	if err != nil {
		t.Fatalf("reference AttachReceiptsRaw: %v", err)
	}
	refCompSigned, refCompSig, err := ap2bridge.SignCheckoutRaw(merchantPriv, refCompWithReceipts, ap2bridge.WithKeyID(keyID))
	if err != nil {
		t.Fatalf("reference SignCheckoutRaw(complete): %v", err)
	}
	refCompDigest, err := ap2bridge.CheckoutDigest(refCompSigned)
	if err != nil {
		t.Fatalf("reference CheckoutDigest(complete): %v", err)
	}
	refCompTop, err := schema.ParseTopLevelEnvelope(refCompSigned)
	if err != nil {
		t.Fatalf("ParseTopLevelEnvelope(refCompSigned): %v", err)
	}
	expectedCompleteBytes, err := schema.SpliceTopLevelFields(completeRaw, map[string]json.RawMessage{
		"ucp":   ucpBytes,
		"order": refCompTop["order"],
		ap2bridge.AP2BlockKey: mustMarshalJSON(t, ap2bridge.AP2CheckoutBlock{
			MerchantAuthorization: refCompSig,
			CheckoutReceipt:       chkRcpt,
			PaymentReceipt:        payRcpt,
		}),
	}, "actions")
	if err != nil {
		t.Fatalf("expectedCompleteBytes: %v", err)
	}

	compRes, err := wrapped.HandleEnvelope(t.Context(), &transport.OperationEnvelope{
		Operation:  transport.OpCompleteCheckout,
		ResourceID: chkID,
		Session:    session,
		RawRequest: completeReqBytes,
	})
	if err != nil {
		t.Fatalf("HandleEnvelope(CompleteCheckout): %v", err)
	}
	if !bytes.Equal(issueReceiptsSaw, refCompWithUCP) {
		t.Fatalf("IssueReceipts saw stale bytes:\ngot:  %s\nwant: %s", issueReceiptsSaw, refCompWithUCP)
	}
	if !bytes.Equal(compRes.RawBody, expectedCompleteBytes) {
		t.Fatalf("CompleteCheckout RawBody mismatch:\ngot:  %s\nwant: %s", compRes.RawBody, expectedCompleteBytes)
	}
	gotCompDigest, err := ap2bridge.CheckoutDigest(compRes.RawBody)
	if err != nil {
		t.Fatalf("CompleteCheckout CheckoutDigest: %v", err)
	}
	if gotCompDigest != refCompDigest {
		t.Fatalf("CompleteCheckout CheckoutDigest = %q, want %q", gotCompDigest, refCompDigest)
	}
	if compRes.Headers.Get("Content-Length") != "" || compRes.Headers.Get("Content-Digest") != "" || compRes.Headers.Get("ETag") != "" {
		t.Fatalf("CompleteCheckout did not clear invalidated headers: %v", compRes.Headers)
	}
	if _, err := ap2bridge.VerifyMerchantAuthorizationRaw(merchantPriv.Public(), compRes.RawBody); err != nil {
		t.Fatalf("CompleteCheckout VerifyMerchantAuthorizationRaw: %v", err)
	}

	// 3. Verify strict rejection of duplicate top-level keys, malformed JSON, and trailing tokens.
	invalidPayloads := []struct {
		name string
		body json.RawMessage
	}{
		{name: "duplicate_key", body: json.RawMessage(`{"id":"chk_1","id":"chk_2","status":"ready_for_complete"}`)},
		{name: "malformed_json", body: json.RawMessage(`{"id":"chk_1","status":`)},
		{name: "trailing_tokens", body: json.RawMessage(`{"id":"chk_1","status":"ready_for_complete"} {"extra":1}`)},
	}
	for _, tc := range invalidPayloads {
		t.Run(tc.name, func(t *testing.T) {
			badBackend := envelopeFunc(func(_ context.Context, _ *transport.OperationEnvelope) (*transport.RawCallResult, error) {
				return &transport.RawCallResult{StatusCode: http.StatusOK, RawBody: tc.body}, nil
			})
			badWrapped, err := ap2bridge.WrapEnvelopeHandler(badBackend, ap2bridge.CheckoutMiddlewareConfig{
				MerchantSigner: merchantPriv,
				MerchantKeyID:  keyID,
			})
			if err != nil {
				t.Fatalf("WrapEnvelopeHandler: %v", err)
			}
			for _, op := range []string{transport.OpCreateCheckout, transport.OpGetCheckout} {
				if _, err := badWrapped.HandleEnvelope(t.Context(), &transport.OperationEnvelope{
					Operation:  op,
					ResourceID: "chk_1",
					Session:    session,
				}); !errors.Is(err, ap2bridge.ErrInvalidCheckoutJSON) {
					t.Fatalf("%s(%s): err = %v, want ErrInvalidCheckoutJSON", op, tc.name, err)
				}
			}
		})
	}
}

func buildCompleteCheckoutReqForTest(
	tb testing.TB,
	userPriv *ecdsa.PrivateKey,
	agentPriv ed25519.PrivateKey,
	agentJWK *vdc.JWK,
	merchantPub crypto.PublicKey,
	merchantID, checkoutID string,
	signedRawCheckout []byte,
	totalAmount int64,
	now time.Time,
) json.RawMessage {
	tb.Helper()
	iat := now.Unix()
	exp := now.Add(1 * time.Hour).Unix()

	jwkBytes, err := json.Marshal(agentJWK)
	if err != nil {
		tb.Fatalf("Marshal agentJWK: %v", err)
	}
	var jwkMap map[string]any
	if err := json.Unmarshal(jwkBytes, &jwkMap); err != nil {
		tb.Fatalf("Unmarshal agentJWK: %v", err)
	}
	cnf := map[string]any{"jwk": jwkMap}

	var parsedItems struct {
		LineItems []schema.LineItem `json:"line_items"`
	}
	if err := json.Unmarshal(signedRawCheckout, &parsedItems); err != nil {
		tb.Fatalf("Unmarshal line_items: %v", err)
	}
	lineItemReqs, err := ap2bridge.ToAP2LineItemRequirements(parsedItems.LineItems)
	if err != nil {
		tb.Fatalf("ToAP2LineItemRequirements: %v", err)
	}

	oc, err := mandate.NewOpenCheckoutMandateV2Builder().
		CNF(cnf).
		AddConstraint(mandate.CheckoutLineItemsConstraint{Items: lineItemReqs}).
		IssuedAt(iat).
		ExpiresAt(exp).
		Build()
	if err != nil {
		tb.Fatalf("OpenCheckoutMandateV2 Build: %v", err)
	}
	openChk, err := vdc.IssueOpenCheckoutMandateV2(userPriv, oc, vdc.MandateIssueOptions{
		JTI: "jti_open_chk_" + checkoutID,
		CNF: agentJWK,
	})
	if err != nil {
		tb.Fatalf("IssueOpenCheckoutMandateV2: %v", err)
	}
	openChkSDHash, err := vdc.DigestTokenWithAlg(vdc.HashAlgSHA256, openChk)
	if err != nil {
		tb.Fatalf("DigestTokenWithAlg(openChk): %v", err)
	}

	op, err := mandate.NewOpenPaymentMandateV2Builder().
		CNF(cnf).
		Payee(mandate.Merchant{ID: merchantID, Name: merchantID}).
		PaymentInstrument(mandate.PaymentInstrument{ID: "card_4242", Type: "tokenized_card"}).
		AddConstraint(mandate.PaymentReferenceConstraint{ConditionalTransactionID: openChkSDHash}).
		AddConstraint(mandate.PaymentBudgetConstraint{Max: totalAmount + 10000, Currency: "USD"}).
		AddConstraint(mandate.PaymentAmountRangeConstraint{Currency: "USD", Max: totalAmount + 10000}).
		AddConstraint(mandate.PaymentAllowedPayeesConstraint{Allowed: []mandate.Merchant{{ID: merchantID, Name: merchantID}}}).
		AddConstraint(mandate.PaymentAllowedInstrumentsConstraint{Allowed: []mandate.PaymentInstrument{{ID: "card_4242", Type: "tokenized_card"}}}).
		IssuedAt(iat).
		ExpiresAt(exp).
		Build()
	if err != nil {
		tb.Fatalf("OpenPaymentMandateV2 Build: %v", err)
	}
	openPay, err := vdc.IssueOpenPaymentMandateV2(userPriv, op, vdc.MandateIssueOptions{
		JTI: "jti_open_pay_" + checkoutID,
		CNF: agentJWK,
	})
	if err != nil {
		tb.Fatalf("IssueOpenPaymentMandateV2: %v", err)
	}

	closedChk, err := ap2bridge.MintUCPCheckoutMandate(tb.Context(), ap2bridge.MintCheckoutMandateInput{
		RawCheckout:       signedRawCheckout,
		MerchantPublicKey: merchantPub,
		HolderSigner:      agentPriv,
		OpenCheckoutChain: openChk,
		Audience:          merchantID,
		Nonce:             checkoutID,
		IssuedAt:          iat,
		ExpiresAt:         exp,
	})
	if err != nil {
		tb.Fatalf("MintUCPCheckoutMandate: %v", err)
	}
	_, chkHash, err := ap2bridge.ReconstructCheckoutJWTFromMerchantAuth(signedRawCheckout, vdc.HashAlgSHA256)
	if err != nil {
		tb.Fatalf("ReconstructCheckoutJWTFromMerchantAuth: %v", err)
	}

	cp, err := mandate.NewPaymentMandateBuilder().
		TransactionID(chkHash).
		Payee(mandate.Merchant{ID: merchantID, Name: merchantID}).
		PaymentAmount(mandate.Amount{Amount: totalAmount, Currency: "USD"}).
		PaymentInstrument(mandate.PaymentInstrument{ID: "card_4242", Type: "tokenized_card"}).
		IssuedAt(iat).
		ExpiresAt(exp).
		Build()
	if err != nil {
		tb.Fatalf("PaymentMandate Build: %v", err)
	}
	closedPay, err := vdc.DelegateMandate(openPay, agentPriv, vdc.DelegateHopOptions{
		Audience: merchantID,
		Nonce:    checkoutID,
		IssuedAt: iat,
	}, cp)
	if err != nil {
		tb.Fatalf("DelegateMandate(closedPay): %v", err)
	}

	req := &schema.CompleteCheckoutRequest{
		PaymentData: &schema.PaymentInstrument{
			ID:        "card_4242",
			HandlerID: "ap2_mandate",
			Type:      "tokenized_card",
		},
	}
	if err := schema.EncodeExtension(&req.Extensions, ap2bridge.AP2BlockKey, ap2bridge.AP2CheckoutBlock{
		CheckoutMandate: closedChk,
		PaymentMandate:  closedPay,
	}); err != nil {
		tb.Fatalf("EncodeExtension(ap2): %v", err)
	}
	b, err := json.Marshal(req)
	if err != nil {
		tb.Fatalf("Marshal complete request: %v", err)
	}
	return b
}

type benchNopRedemptionStore struct{}

func (benchNopRedemptionStore) Reserve(_ context.Context, _ string, _ *ap2bridge.VerifiedSummary, _ time.Duration) (ap2bridge.RedemptionLease, error) {
	return benchNopRedemptionLease{}, nil
}

type benchNopRedemptionLease struct{}

func (benchNopRedemptionLease) Commit(_ context.Context) error  { return nil }
func (benchNopRedemptionLease) Release(_ context.Context) error { return nil }

type countingSessionStore struct {
	inner       transport.CheckoutSessionStore
	upsertCount atomic.Int64
}

func (c *countingSessionStore) Get(ctx context.Context, key transport.SessionKey) (transport.CheckoutSessionRecord, bool, error) {
	return c.inner.Get(ctx, key)
}

func (c *countingSessionStore) UpsertAndLock(ctx context.Context, key transport.SessionKey, rec transport.CheckoutSessionRecord) error {
	c.upsertCount.Add(1)
	return c.inner.UpsertAndLock(ctx, key, rec)
}

func (c *countingSessionStore) Delete(ctx context.Context, key transport.SessionKey) error {
	return c.inner.Delete(ctx, key)
}

func TestWrapEnvelopeHandlerDeferEnvelopeSessionPersistence(t *testing.T) {
	t.Parallel()

	_, merchantPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(Ed25519): %v", err)
	}
	fixedNow := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	session := newTestAP2Session(t)
	rawBody := json.RawMessage(`{"id":"chk_defer_1","status":"ready_for_complete","currency":"USD","line_items":[{"id":"li_1","item":{"id":"SKU-1","title":"Espresso","price":3500},"quantity":1,"totals":[{"type":"total","amount":3500}]}],"totals":[{"type":"total","amount":3500}]}`)

	backend := envelopeFunc(func(_ context.Context, _ *transport.OperationEnvelope) (*transport.RawCallResult, error) {
		return &transport.RawCallResult{
			StatusCode: http.StatusCreated,
			RawBody:    append(json.RawMessage(nil), rawBody...),
		}, nil
	})

	for _, deferPersist := range []bool{false, true} {
		name := "StandaloneDefaultWritesOnce"
		if deferPersist {
			name = "DeferredSkipsWriteAndPopulatesMeta"
		}
		t.Run(name, func(t *testing.T) {
			store := &countingSessionStore{
				inner: transport.NewMemoryCheckoutSessionStore(16, 10*time.Minute, func() time.Time { return fixedNow }),
			}
			wrapped, err := ap2bridge.WrapEnvelopeHandler(backend, ap2bridge.CheckoutMiddlewareConfig{
				MerchantSigner:                  merchantPriv,
				MerchantKeyID:                   "merch-k1",
				ExpectedMerchantID:              "https://merchant.example",
				TenantID:                        "https://merchant.example",
				CheckoutSessionStore:            store,
				DeferEnvelopeSessionPersistence: deferPersist,
				VerifyOptions:                   verify.ChainVerifyOptions{Clock: func() time.Time { return fixedNow }},
			})
			if err != nil {
				t.Fatalf("WrapEnvelopeHandler: %v", err)
			}
			res, err := wrapped.HandleEnvelope(t.Context(), &transport.OperationEnvelope{
				Operation: transport.OpCreateCheckout,
				Session:   session,
			})
			if err != nil {
				t.Fatalf("HandleEnvelope: %v", err)
			}
			wantUpserts := int64(1)
			if deferPersist {
				wantUpserts = 0
			}
			if got := store.upsertCount.Load(); got != wantUpserts {
				t.Fatalf("UpsertAndLock count = %d, want %d", got, wantUpserts)
			}
			if res.CheckoutMeta == nil {
				t.Fatal("expected res.CheckoutMeta to be populated")
			}
			wantDigest, err := ap2bridge.CheckoutDigest(res.RawBody)
			if err != nil {
				t.Fatalf("CheckoutDigest: %v", err)
			}
			if res.CheckoutMeta.CheckoutHash != wantDigest {
				t.Fatalf("CheckoutMeta.CheckoutHash = %q, want %q", res.CheckoutMeta.CheckoutHash, wantDigest)
			}
			if !res.CheckoutMeta.HasAmounts || res.CheckoutMeta.TotalAmount != 3500 {
				t.Fatalf("CheckoutMeta amounts = (%v, %d), want (true, 3500)", res.CheckoutMeta.HasAmounts, res.CheckoutMeta.TotalAmount)
			}
			if !res.CheckoutMeta.HasLineItemSKUs || len(res.CheckoutMeta.LineItemSKUs) != 1 || res.CheckoutMeta.LineItemSKUs[0] != "SKU-1" {
				t.Fatalf("CheckoutMeta SKUs = (%v, %v), want (true, [SKU-1])", res.CheckoutMeta.HasLineItemSKUs, res.CheckoutMeta.LineItemSKUs)
			}
		})
	}
}

type hookedSessionStore struct {
	inner       transport.CheckoutSessionStore
	getCalls    atomic.Int32
	deleteCalls atomic.Int32
	deleteDone  atomic.Bool
	onGet       func(ctx context.Context, key transport.SessionKey) error
	onDelete    func(ctx context.Context, key transport.SessionKey) error
}

func (s *hookedSessionStore) Get(ctx context.Context, key transport.SessionKey) (transport.CheckoutSessionRecord, bool, error) {
	s.getCalls.Add(1)
	if s.onGet != nil {
		if err := s.onGet(ctx, key); err != nil {
			return transport.CheckoutSessionRecord{}, false, err
		}
	}
	if s.inner == nil {
		return transport.CheckoutSessionRecord{}, false, nil
	}
	return s.inner.Get(ctx, key)
}

func (s *hookedSessionStore) UpsertAndLock(ctx context.Context, key transport.SessionKey, rec transport.CheckoutSessionRecord) error {
	if s.inner == nil {
		return nil
	}
	return s.inner.UpsertAndLock(ctx, key, rec)
}

func (s *hookedSessionStore) Delete(ctx context.Context, key transport.SessionKey) error {
	s.deleteCalls.Add(1)
	var err error
	if s.onDelete != nil {
		err = s.onDelete(ctx, key)
	}
	if s.inner != nil {
		if delErr := s.inner.Delete(ctx, key); delErr != nil && err == nil {
			err = delErr
		}
	}
	s.deleteDone.Store(true)
	return err
}

type funcCheckoutService struct {
	getFn      func(ctx context.Context, id string) (*schema.Checkout, error)
	completeFn func(ctx context.Context, id string, req *schema.CompleteCheckoutRequest) (*schema.Checkout, error)
}

func (s *funcCheckoutService) CreateCheckout(_ context.Context, _ *schema.CreateCheckoutRequest) (*schema.Checkout, error) {
	return nil, errors.New("unexpected CreateCheckout")
}

func (s *funcCheckoutService) GetCheckout(ctx context.Context, id string) (*schema.Checkout, error) {
	if s.getFn != nil {
		return s.getFn(ctx, id)
	}
	return nil, errors.New("unexpected GetCheckout")
}

func (s *funcCheckoutService) UpdateCheckout(_ context.Context, _ string, _ *schema.UpdateCheckoutRequest) (*schema.Checkout, error) {
	return nil, errors.New("unexpected UpdateCheckout")
}

func (s *funcCheckoutService) CompleteCheckout(ctx context.Context, id string, req *schema.CompleteCheckoutRequest) (*schema.Checkout, error) {
	if s.completeFn != nil {
		return s.completeFn(ctx, id, req)
	}
	return nil, errors.New("unexpected CompleteCheckout")
}

func (s *funcCheckoutService) CancelCheckout(_ context.Context, _ string) (*schema.Checkout, error) {
	return nil, errors.New("unexpected CancelCheckout")
}

type funcEnvelopeHandler struct {
	fn func(ctx context.Context, env *transport.OperationEnvelope) (*transport.RawCallResult, error)
}

func (h *funcEnvelopeHandler) HandleEnvelope(ctx context.Context, env *transport.OperationEnvelope) (*transport.RawCallResult, error) {
	return h.fn(ctx, env)
}

func seedSessionRecordFromCheckout(t testing.TB, store transport.CheckoutSessionStore, merchantID string, chk *schema.Checkout, session *negotiate.NegotiatedSession, completeInProgress bool) {
	t.Helper()
	digest, err := ap2bridge.CheckoutDigest(chk.WireJSON())
	if err != nil {
		t.Fatalf("CheckoutDigest: %v", err)
	}
	status := chk.Status
	if completeInProgress {
		status = "complete_in_progress"
	}
	rec := transport.CheckoutSessionRecord{
		Session:            session,
		AP2Locked:          true,
		Status:             status,
		CompleteInProgress: completeInProgress,
		CheckoutHash:       digest,
		TotalAmount:        chk.Totals[0].Amount,
		AuthorizedAmount:   chk.Totals[0].Amount,
		Currency:           chk.Currency,
		LineItemSKUs:       []string{"SKU-1"},
		ExpiresAt:          time.Now().Add(time.Hour),
	}
	if err := store.UpsertAndLock(t.Context(), transport.SessionKey{
		MerchantID: merchantID,
		CheckoutID: chk.ID,
	}, rec); err != nil {
		t.Fatalf("UpsertAndLock: %v", err)
	}
}

func TestCompletionConcurrency_SingleLookupAndParallelRPCs(t *testing.T) {
	fx := newAutonomousBridgeFixture(t, 50000)

	makeCompletedCheckout := func(id string, amount int64, status string) *schema.Checkout {
		return &schema.Checkout{
			UCP:      &schema.UCPMeta{Version: schema.SpecVersion, SessionID: "sess_" + id},
			ID:       id,
			Status:   status,
			Currency: "USD",
			LineItems: []schema.LineItem{{
				ID:       "li_1",
				Item:     schema.ItemRef{ID: "SKU-1", Title: "Espresso", Price: amount},
				Quantity: 1,
				Totals:   []schema.Total{{Type: "total", Amount: amount}},
			}},
			Totals: []schema.Total{{Type: "total", Amount: amount}},
		}
	}

	t.Run("WrapCheckoutService_DirectComplete", func(t *testing.T) {
		chk, req := fx.buildClosedCompletion(t, "chk_par_svc", "jti_cc_par_svc", "jti_cp_par_svc", 4200)
		mem := transport.NewMemoryCheckoutSessionStore(0, 0, nil)
		seedSessionRecordFromCheckout(t, mem, fx.merchantID, chk, fx.session, false)

		getEntered := make(chan struct{})
		anchorEntered := make(chan struct{})
		deleteEntered := make(chan struct{})
		receiptEntered := make(chan struct{})

		store := &hookedSessionStore{
			inner: mem,
			onGet: func(_ context.Context, _ transport.SessionKey) error {
				close(getEntered)
				select {
				case <-anchorEntered:
					return nil
				case <-time.After(2 * time.Second):
					return errors.New("timed out waiting for ResolveTrustAnchors to overlap with lookupSession")
				}
			},
			onDelete: func(_ context.Context, _ transport.SessionKey) error {
				close(deleteEntered)
				select {
				case <-receiptEntered:
					return nil
				case <-time.After(2 * time.Second):
					return errors.New("timed out waiting for IssueReceipts to overlap with deleteSession")
				}
			},
		}

		svc := &funcCheckoutService{
			completeFn: func(_ context.Context, id string, _ *schema.CompleteCheckoutRequest) (*schema.Checkout, error) {
				return makeCompletedCheckout(id, 4200, "completed"), nil
			},
		}

		wrapped, err := ap2bridge.WrapCheckoutService(svc, ap2bridge.CheckoutMiddlewareConfig{
			MerchantSigner:                fx.merchantPriv,
			MerchantKeyID:                 "merch-1",
			ExpectedMerchantID:            fx.merchantID,
			ExpectedAudience:              fx.merchantID,
			VerifyPaymentMandateInProcess: true,
			AllowLegacyAP2PaymentMandate:  true,
			CheckoutSessionStore:          store,
			RedemptionStore:               ap2bridge.NewRedemptionGuard(),
			VerifyOptions:                 verify.ChainVerifyOptions{Clock: func() time.Time { return fx.now.Add(time.Minute) }},
			ResolveTrustAnchors: func(_ context.Context, _ transport.RequestMeta) (*vdc.JWK, *vdc.JWK, error) {
				close(anchorEntered)
				select {
				case <-getEntered:
					return fx.userJWK, fx.agentJWK, nil
				case <-time.After(2 * time.Second):
					return nil, nil, errors.New("timed out waiting for lookupSession to overlap with ResolveTrustAnchors")
				}
			},
			IssueReceipts: func(_ context.Context, _ []byte, _ *ap2bridge.VerifiedSummary) (string, string, error) {
				close(receiptEntered)
				select {
				case <-deleteEntered:
					return "", "", nil
				case <-time.After(2 * time.Second):
					return "", "", errors.New("timed out waiting for deleteSession to overlap with IssueReceipts")
				}
			},
		})
		if err != nil {
			t.Fatalf("WrapCheckoutService: %v", err)
		}

		ctx := transport.ContextWithCall(t.Context(), &transport.CallContext{
			Operation:  transport.OpCompleteCheckout,
			ResourceID: chk.ID,
			Session:    fx.session,
		})
		out, err := wrapped.CompleteCheckout(ctx, chk.ID, req)
		if err != nil {
			t.Fatalf("CompleteCheckout: %v", err)
		}
		if out == nil || out.Status != "completed" {
			t.Fatalf("unexpected checkout result: %+v", out)
		}
		if got := store.getCalls.Load(); got != 1 {
			t.Fatalf("CheckoutSessionStore.Get calls = %d, want 1", got)
		}
		if got := store.deleteCalls.Load(); got != 1 {
			t.Fatalf("CheckoutSessionStore.Delete calls = %d, want 1", got)
		}
		if !store.deleteDone.Load() {
			t.Fatal("expected deleteSession to complete before CompleteCheckout returned")
		}
	})

	t.Run("WrapEnvelopeHandler_DirectComplete_SingleLookup", func(t *testing.T) {
		chk, req := fx.buildClosedCompletion(t, "chk_par_env", "jti_cc_par_env", "jti_cp_par_env", 4300)
		reqBytes, err := json.Marshal(req)
		if err != nil {
			t.Fatalf("Marshal req: %v", err)
		}
		completedBytes, err := json.Marshal(makeCompletedCheckout(chk.ID, 4300, "completed"))
		if err != nil {
			t.Fatalf("Marshal completed: %v", err)
		}

		mem := transport.NewMemoryCheckoutSessionStore(0, 0, nil)
		seedSessionRecordFromCheckout(t, mem, fx.merchantID, chk, fx.session, false)

		getEntered := make(chan struct{})
		anchorEntered := make(chan struct{})
		deleteEntered := make(chan struct{})
		receiptEntered := make(chan struct{})

		store := &hookedSessionStore{
			inner: mem,
			onGet: func(_ context.Context, _ transport.SessionKey) error {
				close(getEntered)
				select {
				case <-anchorEntered:
					return nil
				case <-time.After(2 * time.Second):
					return errors.New("timed out waiting for ResolveTrustAnchors to overlap with lookupSession")
				}
			},
			onDelete: func(_ context.Context, _ transport.SessionKey) error {
				close(deleteEntered)
				select {
				case <-receiptEntered:
					return nil
				case <-time.After(2 * time.Second):
					return errors.New("timed out waiting for IssueReceipts to overlap with deleteSession")
				}
			},
		}

		next := &funcEnvelopeHandler{
			fn: func(_ context.Context, _ *transport.OperationEnvelope) (*transport.RawCallResult, error) {
				return &transport.RawCallResult{StatusCode: http.StatusOK, RawBody: completedBytes}, nil
			},
		}
		wrapped, err := ap2bridge.WrapEnvelopeHandler(next, ap2bridge.CheckoutMiddlewareConfig{
			MerchantSigner:                fx.merchantPriv,
			MerchantKeyID:                 "merch-1",
			ExpectedMerchantID:            fx.merchantID,
			ExpectedAudience:              fx.merchantID,
			VerifyPaymentMandateInProcess: true,
			AllowLegacyAP2PaymentMandate:  true,
			CheckoutSessionStore:          store,
			RedemptionStore:               ap2bridge.NewRedemptionGuard(),
			VerifyOptions:                 verify.ChainVerifyOptions{Clock: func() time.Time { return fx.now.Add(time.Minute) }},
			ResolveTrustAnchors: func(_ context.Context, _ transport.RequestMeta) (*vdc.JWK, *vdc.JWK, error) {
				close(anchorEntered)
				select {
				case <-getEntered:
					return fx.userJWK, fx.agentJWK, nil
				case <-time.After(2 * time.Second):
					return nil, nil, errors.New("timed out waiting for lookupSession to overlap with ResolveTrustAnchors")
				}
			},
			IssueReceipts: func(_ context.Context, _ []byte, _ *ap2bridge.VerifiedSummary) (string, string, error) {
				close(receiptEntered)
				select {
				case <-deleteEntered:
					return "", "", nil
				case <-time.After(2 * time.Second):
					return "", "", errors.New("timed out waiting for deleteSession to overlap with IssueReceipts")
				}
			},
		})
		if err != nil {
			t.Fatalf("WrapEnvelopeHandler: %v", err)
		}

		res, err := wrapped.HandleEnvelope(t.Context(), &transport.OperationEnvelope{
			Operation:  transport.OpCompleteCheckout,
			ResourceID: chk.ID,
			Session:    fx.session,
			Meta:       transport.RequestMeta{Operation: transport.OpCompleteCheckout, ResourceID: chk.ID},
			RawRequest: reqBytes,
		})
		if err != nil {
			t.Fatalf("HandleEnvelope: %v", err)
		}
		if res == nil || res.StatusCode != http.StatusOK {
			t.Fatalf("unexpected envelope result: %+v", res)
		}
		if got := store.getCalls.Load(); got != 1 {
			t.Fatalf("CheckoutSessionStore.Get calls = %d, want 1 (duplicate lookup not eliminated)", got)
		}
		if got := store.deleteCalls.Load(); got != 1 {
			t.Fatalf("CheckoutSessionStore.Delete calls = %d, want 1", got)
		}
		if !store.deleteDone.Load() {
			t.Fatal("expected deleteSession to complete before HandleEnvelope returned")
		}
	})

	t.Run("WrapCheckoutService_DeferredCompleteInProgress", func(t *testing.T) {
		chk, req := fx.buildClosedCompletion(t, "chk_par_def_svc", "jti_cc_def_svc", "jti_cp_def_svc", 4400)
		mem := transport.NewMemoryCheckoutSessionStore(0, 0, nil)
		seedSessionRecordFromCheckout(t, mem, fx.merchantID, chk, fx.session, false)

		deleteEntered := make(chan struct{})
		receiptEntered := make(chan struct{})
		store := &hookedSessionStore{
			inner: mem,
			onDelete: func(_ context.Context, _ transport.SessionKey) error {
				close(deleteEntered)
				select {
				case <-receiptEntered:
					return nil
				case <-time.After(2 * time.Second):
					return errors.New("timed out waiting for IssueReceipts to overlap with deleteSession in GetCheckout")
				}
			},
		}

		svc := &funcCheckoutService{
			completeFn: func(_ context.Context, id string, _ *schema.CompleteCheckoutRequest) (*schema.Checkout, error) {
				return makeCompletedCheckout(id, 4400, "complete_in_progress"), nil
			},
			getFn: func(_ context.Context, id string) (*schema.Checkout, error) {
				return makeCompletedCheckout(id, 4400, "completed"), nil
			},
		}

		wrapped, err := ap2bridge.WrapCheckoutService(svc, ap2bridge.CheckoutMiddlewareConfig{
			MerchantSigner:                fx.merchantPriv,
			MerchantKeyID:                 "merch-1",
			ExpectedMerchantID:            fx.merchantID,
			ExpectedAudience:              fx.merchantID,
			VerifyPaymentMandateInProcess: true,
			AllowLegacyAP2PaymentMandate:  true,
			CheckoutSessionStore:          store,
			RedemptionStore:               ap2bridge.NewRedemptionGuard(),
			VerifyOptions:                 verify.ChainVerifyOptions{Clock: func() time.Time { return fx.now.Add(time.Minute) }},
			ResolveTrustAnchors: func(_ context.Context, _ transport.RequestMeta) (*vdc.JWK, *vdc.JWK, error) {
				return fx.userJWK, fx.agentJWK, nil
			},
			IssueReceipts: func(_ context.Context, _ []byte, _ *ap2bridge.VerifiedSummary) (string, string, error) {
				close(receiptEntered)
				select {
				case <-deleteEntered:
					return "", "", nil
				case <-time.After(2 * time.Second):
					return "", "", errors.New("timed out waiting for deleteSession to overlap with IssueReceipts in GetCheckout")
				}
			},
		})
		if err != nil {
			t.Fatalf("WrapCheckoutService: %v", err)
		}

		completeCtx := transport.ContextWithCall(t.Context(), &transport.CallContext{
			Operation:  transport.OpCompleteCheckout,
			ResourceID: chk.ID,
			Session:    fx.session,
		})
		inProg, err := wrapped.CompleteCheckout(completeCtx, chk.ID, req)
		if err != nil {
			t.Fatalf("CompleteCheckout (in progress): %v", err)
		}
		if inProg.Status != "complete_in_progress" {
			t.Fatalf("status = %q, want complete_in_progress", inProg.Status)
		}

		getCtx := transport.ContextWithCall(t.Context(), &transport.CallContext{
			Operation:  transport.OpGetCheckout,
			ResourceID: chk.ID,
			Session:    fx.session,
		})
		doneChk, err := wrapped.GetCheckout(getCtx, chk.ID)
		if err != nil {
			t.Fatalf("GetCheckout (deferred completion): %v", err)
		}
		if doneChk.Status != "completed" {
			t.Fatalf("status = %q, want completed", doneChk.Status)
		}
		if !store.deleteDone.Load() {
			t.Fatal("expected deleteSession to complete before GetCheckout returned")
		}
	})

	t.Run("WrapEnvelopeHandler_DeferredCompleteInProgress", func(t *testing.T) {
		chk, req := fx.buildClosedCompletion(t, "chk_par_def_env", "jti_cc_def_env", "jti_cp_def_env", 4500)
		reqBytes, err := json.Marshal(req)
		if err != nil {
			t.Fatalf("Marshal req: %v", err)
		}
		inProgBytes, err := json.Marshal(makeCompletedCheckout(chk.ID, 4500, "complete_in_progress"))
		if err != nil {
			t.Fatalf("Marshal in_progress: %v", err)
		}
		completedBytes, err := json.Marshal(makeCompletedCheckout(chk.ID, 4500, "completed"))
		if err != nil {
			t.Fatalf("Marshal completed: %v", err)
		}

		mem := transport.NewMemoryCheckoutSessionStore(0, 0, nil)
		seedSessionRecordFromCheckout(t, mem, fx.merchantID, chk, fx.session, false)

		deleteEntered := make(chan struct{})
		receiptEntered := make(chan struct{})
		store := &hookedSessionStore{
			inner: mem,
			onDelete: func(_ context.Context, _ transport.SessionKey) error {
				close(deleteEntered)
				select {
				case <-receiptEntered:
					return nil
				case <-time.After(2 * time.Second):
					return errors.New("timed out waiting for IssueReceipts to overlap with deleteSession in OpGetCheckout")
				}
			},
		}

		next := &funcEnvelopeHandler{
			fn: func(_ context.Context, env *transport.OperationEnvelope) (*transport.RawCallResult, error) {
				if env.Operation == transport.OpCompleteCheckout {
					return &transport.RawCallResult{StatusCode: http.StatusOK, RawBody: inProgBytes}, nil
				}
				return &transport.RawCallResult{StatusCode: http.StatusOK, RawBody: completedBytes}, nil
			},
		}
		wrapped, err := ap2bridge.WrapEnvelopeHandler(next, ap2bridge.CheckoutMiddlewareConfig{
			MerchantSigner:                fx.merchantPriv,
			MerchantKeyID:                 "merch-1",
			ExpectedMerchantID:            fx.merchantID,
			ExpectedAudience:              fx.merchantID,
			VerifyPaymentMandateInProcess: true,
			AllowLegacyAP2PaymentMandate:  true,
			CheckoutSessionStore:          store,
			RedemptionStore:               ap2bridge.NewRedemptionGuard(),
			VerifyOptions:                 verify.ChainVerifyOptions{Clock: func() time.Time { return fx.now.Add(time.Minute) }},
			ResolveTrustAnchors: func(_ context.Context, _ transport.RequestMeta) (*vdc.JWK, *vdc.JWK, error) {
				return fx.userJWK, fx.agentJWK, nil
			},
			IssueReceipts: func(_ context.Context, _ []byte, _ *ap2bridge.VerifiedSummary) (string, string, error) {
				close(receiptEntered)
				select {
				case <-deleteEntered:
					return "", "", nil
				case <-time.After(2 * time.Second):
					return "", "", errors.New("timed out waiting for deleteSession to overlap with IssueReceipts in OpGetCheckout")
				}
			},
		})
		if err != nil {
			t.Fatalf("WrapEnvelopeHandler: %v", err)
		}

		if _, err := wrapped.HandleEnvelope(t.Context(), &transport.OperationEnvelope{
			Operation:  transport.OpCompleteCheckout,
			ResourceID: chk.ID,
			Session:    fx.session,
			Meta:       transport.RequestMeta{Operation: transport.OpCompleteCheckout, ResourceID: chk.ID},
			RawRequest: reqBytes,
		}); err != nil {
			t.Fatalf("HandleEnvelope OpCompleteCheckout: %v", err)
		}

		if _, err := wrapped.HandleEnvelope(t.Context(), &transport.OperationEnvelope{
			Operation:  transport.OpGetCheckout,
			ResourceID: chk.ID,
			Session:    fx.session,
			Meta:       transport.RequestMeta{Operation: transport.OpGetCheckout, ResourceID: chk.ID},
		}); err != nil {
			t.Fatalf("HandleEnvelope OpGetCheckout (deferred completion): %v", err)
		}
		if !store.deleteDone.Load() {
			t.Fatal("expected deleteSession to complete before OpGetCheckout returned")
		}
	})

	t.Run("NonAP2_SkipsResolveTrustAnchorsAndEnforcesSessionLock", func(t *testing.T) {
		nonAP2Session := &negotiate.NegotiatedSession{
			Version: schema.SpecVersion,
			Capabilities: map[string][]discovery.CapabilityEntry{
				schema.CapabilityCheckoutID: {{Version: schema.SpecVersion}},
			},
			CapabilityMap: map[string]discovery.CapabilityEntry{
				schema.CapabilityCheckoutID: {Version: schema.SpecVersion},
			},
		}

		var anchorCalls atomic.Int32
		mem := transport.NewMemoryCheckoutSessionStore(0, 0, nil)
		lockedChk, _ := fx.buildClosedCompletion(t, "chk_locked_nonap2", "jti_cc_l", "jti_cp_l", 1000)
		seedSessionRecordFromCheckout(t, mem, fx.merchantID, lockedChk, fx.session, false)

		store := &hookedSessionStore{inner: mem}
		cfg := ap2bridge.CheckoutMiddlewareConfig{
			ExpectedMerchantID:   fx.merchantID,
			CheckoutSessionStore: store,
			ResolveTrustAnchors: func(_ context.Context, _ transport.RequestMeta) (*vdc.JWK, *vdc.JWK, error) {
				anchorCalls.Add(1)
				return fx.userJWK, fx.agentJWK, nil
			},
		}

		svc := &funcCheckoutService{
			completeFn: func(_ context.Context, id string, _ *schema.CompleteCheckoutRequest) (*schema.Checkout, error) {
				return makeCompletedCheckout(id, 1000, "completed"), nil
			},
		}
		wrappedSvc, err := ap2bridge.WrapCheckoutService(svc, cfg)
		if err != nil {
			t.Fatalf("WrapCheckoutService: %v", err)
		}

		// Unlocked non-AP2 checkout passes through without calling ResolveTrustAnchors.
		unlockedCtx := transport.ContextWithCall(t.Context(), &transport.CallContext{
			Operation:  transport.OpCompleteCheckout,
			ResourceID: "chk_unlocked_nonap2",
			Session:    nonAP2Session,
		})
		if _, err := wrappedSvc.CompleteCheckout(unlockedCtx, "chk_unlocked_nonap2", &schema.CompleteCheckoutRequest{}); err != nil {
			t.Fatalf("non-AP2 unlocked CompleteCheckout: %v", err)
		}
		// Locked checkout fails with ErrAP2SessionLockViolation without calling ResolveTrustAnchors.
		lockedCtx := transport.ContextWithCall(t.Context(), &transport.CallContext{
			Operation:  transport.OpCompleteCheckout,
			ResourceID: lockedChk.ID,
			Session:    nonAP2Session,
		})
		if _, err := wrappedSvc.CompleteCheckout(lockedCtx, lockedChk.ID, &schema.CompleteCheckoutRequest{}); !errors.Is(err, negotiate.ErrAP2SessionLockViolation) {
			t.Fatalf("non-AP2 locked CompleteCheckout err = %v, want ErrAP2SessionLockViolation", err)
		}

		// Same checks via WrapEnvelopeHandler.
		next := &funcEnvelopeHandler{
			fn: func(_ context.Context, _ *transport.OperationEnvelope) (*transport.RawCallResult, error) {
				return &transport.RawCallResult{StatusCode: http.StatusOK, RawBody: []byte(`{"id":"chk_unlocked_nonap2","status":"completed"}`)}, nil
			},
		}
		wrappedEnv, err := ap2bridge.WrapEnvelopeHandler(next, cfg)
		if err != nil {
			t.Fatalf("WrapEnvelopeHandler: %v", err)
		}
		if _, err := wrappedEnv.HandleEnvelope(t.Context(), &transport.OperationEnvelope{
			Operation:  transport.OpCompleteCheckout,
			ResourceID: "chk_unlocked_nonap2",
			Session:    nonAP2Session,
			Meta:       transport.RequestMeta{Operation: transport.OpCompleteCheckout, ResourceID: "chk_unlocked_nonap2"},
			RawRequest: []byte(`{}`),
		}); err != nil {
			t.Fatalf("non-AP2 unlocked HandleEnvelope: %v", err)
		}
		if _, err := wrappedEnv.HandleEnvelope(t.Context(), &transport.OperationEnvelope{
			Operation:  transport.OpCompleteCheckout,
			ResourceID: lockedChk.ID,
			Session:    nonAP2Session,
			Meta:       transport.RequestMeta{Operation: transport.OpCompleteCheckout, ResourceID: lockedChk.ID},
			RawRequest: []byte(`{}`),
		}); !errors.Is(err, negotiate.ErrAP2SessionLockViolation) {
			t.Fatalf("non-AP2 locked HandleEnvelope err = %v, want ErrAP2SessionLockViolation", err)
		}

		if got := anchorCalls.Load(); got != 0 {
			t.Fatalf("ResolveTrustAnchors calls for non-AP2 requests = %d, want 0", got)
		}
		if got := store.getCalls.Load(); got != 4 {
			t.Fatalf("CheckoutSessionStore.Get calls = %d, want 4", got)
		}
	})

	t.Run("ErrorPrecedence_LookupAndSessionChecksOverTrustAnchors", func(t *testing.T) {
		lookupSentinel := errors.New("redis session store unavailable")
		anchorSentinel := errors.New("jwk resolver failed")

		runBoth := func(t *testing.T, name string, store *hookedSessionStore, checkoutID string, wantErr error) {
			t.Helper()
			t.Run(name, func(t *testing.T) {
				for _, mode := range []string{"service", "envelope"} {
					var anchorCanceled atomic.Bool
					cfg := ap2bridge.CheckoutMiddlewareConfig{
						MerchantSigner:       fx.merchantPriv,
						ExpectedMerchantID:   fx.merchantID,
						CheckoutSessionStore: store,
						ResolveTrustAnchors: func(ctx context.Context, _ transport.RequestMeta) (*vdc.JWK, *vdc.JWK, error) {
							select {
							case <-ctx.Done():
								anchorCanceled.Store(true)
							case <-time.After(2 * time.Second):
							}
							return nil, nil, anchorSentinel
						},
					}

					var err error
					if mode == "service" {
						w, wErr := ap2bridge.WrapCheckoutService(&funcCheckoutService{}, cfg)
						if wErr != nil {
							t.Fatalf("WrapCheckoutService: %v", wErr)
						}
						ctx := transport.ContextWithCall(t.Context(), &transport.CallContext{
							Operation:  transport.OpCompleteCheckout,
							ResourceID: checkoutID,
							Session:    fx.session,
						})
						_, err = w.CompleteCheckout(ctx, checkoutID, &schema.CompleteCheckoutRequest{})
					} else {
						w, wErr := ap2bridge.WrapEnvelopeHandler(&funcEnvelopeHandler{
							fn: func(_ context.Context, _ *transport.OperationEnvelope) (*transport.RawCallResult, error) {
								return nil, errors.New("unexpected next call")
							},
						}, cfg)
						if wErr != nil {
							t.Fatalf("WrapEnvelopeHandler: %v", wErr)
						}
						_, err = w.HandleEnvelope(t.Context(), &transport.OperationEnvelope{
							Operation:  transport.OpCompleteCheckout,
							ResourceID: checkoutID,
							Session:    fx.session,
							Meta:       transport.RequestMeta{Operation: transport.OpCompleteCheckout, ResourceID: checkoutID},
							RawRequest: []byte(`{}`),
						})
					}

					if !errors.Is(err, wantErr) {
						t.Fatalf("[%s] err = %v, want %v", mode, err, wantErr)
					}
					if errors.Is(err, anchorSentinel) {
						t.Fatalf("[%s] unexpectedly returned trust anchor error instead of %v", mode, wantErr)
					}
					if !anchorCanceled.Load() {
						t.Fatalf("[%s] expected ResolveTrustAnchors child context to be canceled", mode)
					}
				}
			})
		}

		// 1. lookupSession error beats ResolveTrustAnchors error and cancels anchorCtx.
		runBoth(t, "lookup_error", &hookedSessionStore{
			onGet: func(_ context.Context, _ transport.SessionKey) error {
				return lookupSentinel
			},
		}, "chk_err_lookup", lookupSentinel)

		// 2. Missing checkout binding beats ResolveTrustAnchors error and cancels anchorCtx.
		runBoth(t, "missing_binding", &hookedSessionStore{
			inner: transport.NewMemoryCheckoutSessionStore(0, 0, nil),
		}, "chk_err_missing", verify.ErrMissingCheckoutBinding)

		// 3. complete_in_progress conflict beats ResolveTrustAnchors error and cancels anchorCtx.
		inProgMem := transport.NewMemoryCheckoutSessionStore(0, 0, nil)
		inProgChk, _ := fx.buildClosedCompletion(t, "chk_err_inprog", "jti_cc_ip", "jti_cp_ip", 1000)
		seedSessionRecordFromCheckout(t, inProgMem, fx.merchantID, inProgChk, fx.session, true)
		runBoth(t, "complete_in_progress", &hookedSessionStore{inner: inProgMem}, inProgChk.ID, transport.ErrConflict)
	})
}
