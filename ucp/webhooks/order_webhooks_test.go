package webhooks_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/signing"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport"
	"github.com/abcubed3/ucp-ap2-go/ucp/webhooks"
)

func TestResolveOrderWebhookURL(t *testing.T) {
	t.Parallel()

	// Nil profile or missing capability returns ("", false, nil).
	if u, ok, err := webhooks.ResolveOrderWebhookURL(nil); u != "" || ok || err != nil {
		t.Fatalf("ResolveOrderWebhookURL(nil) = (%q, %v, %v)", u, ok, err)
	}
	emptyProf := &discovery.Profile{}
	if u, ok, err := webhooks.ResolveOrderWebhookURL(emptyProf); u != "" || ok || err != nil {
		t.Fatalf("ResolveOrderWebhookURL(empty) = (%q, %v, %v)", u, ok, err)
	}

	// Valid HTTPS webhook_url in dev.ucp.shopping.order config.
	validProf := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version: schema.SpecVersion,
			Capabilities: map[string][]discovery.CapabilityEntry{
				schema.CapabilityOrderID: {{
					Version: schema.SpecVersion,
					Config:  json.RawMessage(`{"webhook_url":"https://platform.example/ucp/webhooks/orders"}`),
				}},
			},
		},
	}
	gotURL, found, err := webhooks.ResolveOrderWebhookURL(validProf)
	if err != nil || !found || gotURL != "https://platform.example/ucp/webhooks/orders" {
		t.Fatalf("ResolveOrderWebhookURL(valid) = (%q, %v, %v)", gotURL, found, err)
	}

	// Invalid HTTP (non-HTTPS) webhook_url rejected by strict resolver, permitted with loopback option.
	loopbackProf := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version: schema.SpecVersion,
			Capabilities: map[string][]discovery.CapabilityEntry{
				schema.CapabilityOrderID: {{
					Version: schema.SpecVersion,
					Config:  json.RawMessage(`{"webhook_url":"http://127.0.0.1:8080/webhooks/orders"}`),
				}},
			},
		},
	}
	if _, _, err := webhooks.ResolveOrderWebhookURL(loopbackProf); err == nil {
		t.Fatal("expected strict ResolveOrderWebhookURL to reject plain HTTP loopback URL")
	}
	gotLoop, foundLoop, err := webhooks.ResolveOrderWebhookURLWithOptions(loopbackProf, discovery.URLValidationOptions{
		AllowInsecureLoopback: true,
	})
	if err != nil || !foundLoop || gotLoop != "http://127.0.0.1:8080/webhooks/orders" {
		t.Fatalf("ResolveOrderWebhookURLWithOptions(loopback) = (%q, %v, %v)", gotLoop, foundLoop, err)
	}

	// Userinfo and malformed JSON config must fail.
	userinfoProf := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version: schema.SpecVersion,
			Capabilities: map[string][]discovery.CapabilityEntry{
				schema.CapabilityOrderID: {{
					Version: schema.SpecVersion,
					Config:  json.RawMessage(`{"webhook_url":"https://user:pass@platform.example/webhooks"}`),
				}},
			},
		},
	}
	if _, _, err := webhooks.ResolveOrderWebhookURL(userinfoProf); err == nil {
		t.Fatal("expected userinfo webhook_url to fail")
	}
	badJSONProf := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version: schema.SpecVersion,
			Capabilities: map[string][]discovery.CapabilityEntry{
				schema.CapabilityOrderID: {{
					Version: schema.SpecVersion,
					Config:  json.RawMessage(`"not-an-object"`),
				}},
			},
		},
	}
	if _, _, err := webhooks.ResolveOrderWebhookURL(badJSONProf); err == nil {
		t.Fatal("expected malformed config JSON to fail")
	}
}

func TestWebhookUCPAgentDynamicDiscoveryAndFullOrderSnapshot(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	now := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)

	merchantKey := generateWebhookKey(t)
	merchantJWK, err := signing.ECDSAPublicKeyToJWK("merch-dyn-k1", &merchantKey.PublicKey)
	if err != nil {
		t.Fatalf("ECDSAPublicKeyToJWK: %v", err)
	}
	merchantProfileURL := "https://merchant.example/.well-known/ucp"
	merchantProf := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version:  schema.SpecVersion,
			Services: map[string][]discovery.ServiceBinding{},
			Capabilities: map[string][]discovery.CapabilityEntry{
				schema.CapabilityOrderID: {{
					Version: schema.SpecVersion,
					Spec:    "https://ucp.dev/2026-08-25/specification/order",
					Schema:  "https://ucp.dev/2026-08-25/schemas/order.schema.json",
				}},
			},
			PaymentHandlers: map[string][]discovery.PaymentHandlerEntry{},
		},
		Keys: []discovery.SigningKey{merchantJWK},
	}

	// Host the merchant's /.well-known/ucp profile.
	merchantMux := http.NewServeMux()
	merchantMux.HandleFunc("GET /.well-known/ucp", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(merchantProf)
	})
	merchantSrv := httptest.NewTestServer(t, merchantMux)

	fetcher := discovery.NewFetcher(
		discovery.WithHTTPClient(merchantSrv.Client()),
		discovery.WithClock(func() time.Time { return now }),
	)

	var (
		gotEvents          []webhooks.Event
		gotVerifiedURL     string
		gotVerifiedKeyID   string
		gotVerifiedProf    *discovery.Profile
		gotSigInput        string
		gotUCPAgentHeader  string
		snapshotHandlerHit atomic.Int32
	)

	dedup := webhooks.NewMemoryDeduplicationStore(64, func() time.Time { return now })
	recvHandler := webhooks.NewReceiverHandler(
		func(hCtx context.Context, ev webhooks.Event) error {
			gotEvents = append(gotEvents, ev)
			if u, prof, kid, _, ok := transport.VerifiedAgentFromContext(hCtx); ok {
				gotVerifiedURL = u
				gotVerifiedProf = prof
				gotVerifiedKeyID = kid
			}
			return nil
		},
		webhooks.WithProfileFetcher(fetcher),
		webhooks.WithRequireUCPAgent(true),
		webhooks.WithDeduplicationStore(dedup),
		webhooks.WithReceiverClock(func() time.Time { return now }),
	)

	snapshotHandler := webhooks.NewOrderSnapshotReceiverHandler(
		func(hCtx context.Context, ord *schema.Order, eventID string) error {
			snapshotHandlerHit.Add(1)
			if ord == nil || ord.ID != "ord_snap_1" || eventID != "evt_snap_2" {
				return errors.New("unexpected snapshot payload")
			}
			if u, _, _, _, ok := transport.VerifiedAgentFromContext(hCtx); !ok || u != merchantProfileURL {
				return errors.New("missing verified merchant profile in context")
			}
			return nil
		},
		webhooks.WithProfileFetcher(fetcher),
		webhooks.WithRequireUCPAgent(true),
		webhooks.WithReceiverClock(func() time.Time { return now }),
	)

	platformMux := http.NewServeMux()
	platformMux.HandleFunc("POST /webhooks/orders", func(w http.ResponseWriter, r *http.Request) {
		gotUCPAgentHeader = r.Header.Get("UCP-Agent")
		gotSigInput = r.Header.Get("Signature-Input")
		recvHandler.ServeHTTP(w, r)
	})
	platformMux.Handle("POST /webhooks/snapshots", snapshotHandler)
	platformSrv := httptest.NewTestServer(t, platformMux)

	// Invalid merchant profile URL is rejected eagerly by NewSender.
	if _, err := webhooks.NewSender(
		webhooks.WithSigningKey("merch-dyn-k1", merchantKey),
		webhooks.WithMerchantProfileURL("http://merchant.example/.well-known/ucp"),
	); err == nil {
		t.Fatal("expected NewSender to reject non-HTTPS merchant profile URL")
	}

	sender := mustNewSender(t,
		webhooks.WithSigningKey("merch-dyn-k1", merchantKey),
		webhooks.WithMerchantProfileURL(merchantProfileURL),
		webhooks.WithHTTPClient(platformSrv.Client()),
		webhooks.WithClock(func() time.Time { return now }),
	)

	order := &schema.Order{
		ID:           "ord_snap_1",
		CheckoutID:   "chk_snap_1",
		PermalinkURL: "https://merchant.example/orders/ord_snap_1",
		Status:       "processing",
		Currency:     "USD",
		LineItems: []schema.OrderLineItem{{
			ID:       "li_1",
			Item:     schema.ItemRef{ID: "sku_espresso", Title: "Espresso", Price: 1850},
			Quantity: schema.OrderLineItemQuantity{Total: 2, Fulfilled: 1},
			Totals:   []schema.Total{{Type: "total", Amount: 3700}},
			Status:   schema.OrderLineItemStatusPartial,
		}},
		Totals: []schema.Total{{Type: "total", Amount: 3700}},
		Fulfillment: &schema.OrderFulfillment{
			Expectations: []schema.FulfillmentExpectation{{
				ID:            "exp_1",
				LineItems:     []schema.OrderLineItemRef{{ID: "li_1", Quantity: 2}},
				MethodType:    "shipping",
				FulfillableOn: "now",
			}},
			Events: []schema.FulfillmentEvent{{
				ID:             "fevt_1",
				OccurredAt:     now.Format(time.RFC3339),
				Type:           schema.FulfillmentEventShipped,
				LineItems:      []schema.OrderLineItemRef{{ID: "li_1", Quantity: 1}},
				TrackingNumber: "TRACK-99",
				Carrier:        "UPS",
			}},
		},
		Adjustments: []schema.OrderAdjustment{{
			ID:         "adj_1",
			Type:       schema.OrderAdjustmentTypeRefund,
			Status:     schema.OrderAdjustmentStatusCompleted,
			OccurredAt: now.Format(time.RFC3339),
			Amount:     &schema.Money{Amount: 250, Currency: "USD"},
		}},
		CreatedAt: now.Format(time.RFC3339),
		UpdatedAt: now.Add(time.Minute).Format(time.RFC3339),
	}

	// 1. Deliver full-order snapshot to NewReceiverHandler with dynamic UCP-Agent key discovery.
	ack1, err := sender.DeliverOrderSnapshot(ctx, "https://platform.example/webhooks/orders", order, "evt_snap_1")
	if err != nil {
		t.Fatalf("DeliverOrderSnapshot: %v", err)
	}
	if ack1.Status != "accepted" || ack1.EventID != "evt_snap_1" || ack1.Duplicate {
		t.Fatalf("unexpected ack1: %+v", ack1)
	}
	if gotUCPAgentHeader != `profile="https://merchant.example/.well-known/ucp"` {
		t.Fatalf("UCP-Agent header = %q", gotUCPAgentHeader)
	}
	if !strings.Contains(gotSigInput, `"ucp-agent"`) {
		t.Fatalf("Signature-Input did not cover ucp-agent: %q", gotSigInput)
	}
	if gotVerifiedURL != merchantProfileURL || gotVerifiedKeyID != "merch-dyn-k1" || gotVerifiedProf == nil {
		t.Fatalf("VerifiedAgentFromContext = (%q, %q, %v)", gotVerifiedURL, gotVerifiedKeyID, gotVerifiedProf != nil)
	}
	if len(gotEvents) != 1 || gotEvents[0].Order == nil || gotEvents[0].Order.ID != "ord_snap_1" ||
		gotEvents[0].EventType != webhooks.EventOrderUpdated || gotEvents[0].MerchantID != merchantProfileURL {
		t.Fatalf("unexpected decoded snapshot event: %+v", gotEvents)
	}

	// 2. Redelivering the same snapshot eventID hits DeduplicationStore and returns Duplicate: true.
	ackDup, err := sender.DeliverOrderSnapshot(ctx, "https://platform.example/webhooks/orders", order, "evt_snap_1")
	if err != nil || !ackDup.Duplicate {
		t.Fatalf("duplicate snapshot ack = (%+v, %v), want Duplicate=true", ackDup, err)
	}
	if len(gotEvents) != 1 {
		t.Fatalf("handler invoked %d times, want 1", len(gotEvents))
	}

	// 3. Deliver full-order snapshot to typed NewOrderSnapshotReceiverHandler.
	ackSnap, err := sender.DeliverOrderSnapshot(ctx, "https://platform.example/webhooks/snapshots", order, "evt_snap_2")
	if err != nil || ackSnap.EventID != "evt_snap_2" || snapshotHandlerHit.Load() != 1 {
		t.Fatalf("NewOrderSnapshotReceiverHandler = (%+v, %v, hits=%d)", ackSnap, err, snapshotHandlerHit.Load())
	}

	// 4. Sender without UCP-Agent is rejected by receiver with WithRequireUCPAgent(true).
	senderNoAgent := mustNewSender(t,
		webhooks.WithSigningKey("merch-dyn-k1", merchantKey),
		webhooks.WithHTTPClient(platformSrv.Client()),
		webhooks.WithClock(func() time.Time { return now }),
	)
	_, err = senderNoAgent.DeliverOrderSnapshot(ctx, "https://platform.example/webhooks/orders", order, "evt_no_agent")
	var delivErr *webhooks.DeliveryError
	if !errors.As(err, &delivErr) || delivErr.StatusCode != http.StatusBadRequest {
		t.Fatalf("missing UCP-Agent err = %v, want 400 DeliveryError", err)
	}

	// 5. Request carrying UCP-Agent NOT covered by RFC 9421 signature is rejected (400).
	rawSnap, _ := json.Marshal(order)
	unsignedAgentReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, "https://platform.example/webhooks/orders", bytes.NewReader(rawSnap))
	unsignedAgentReq.Host = "platform.example"
	unsignedAgentReq.Header.Set("Content-Type", "application/json")
	unsignedAgentReq.Header.Set(webhooks.HeaderIdempotencyKey, "evt_unsigned_agent")
	unsignedAgentReq.Header.Set("UCP-Agent", `profile="https://merchant.example/.well-known/ucp"`)
	if err := signing.SignRequest(unsignedAgentReq, signing.SignOptions{
		KeyID:             "merch-dyn-k1",
		PrivateKey:        merchantKey,
		Clock:             func() time.Time { return now },
		CoveredComponents: []string{"@method", "@authority", "@path", "content-digest", "idempotency-key"}, // omits ucp-agent
	}); err != nil {
		t.Fatalf("SignRequest: %v", err)
	}
	rec := httptest.NewRecorder()
	recvHandler.ServeHTTP(rec, unsignedAgentReq)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("unsigned UCP-Agent status = %d, want 400 (body=%s)", rec.Code, rec.Body.String())
	}
}
