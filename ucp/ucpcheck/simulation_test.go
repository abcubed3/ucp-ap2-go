package ucpcheck_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport/rest"
	"github.com/abcubed3/ucp-ap2-go/ucp/ucpcheck"
	"github.com/abcubed3/ucp-ap2-go/ucp/webhooks"
)

type simulationRoundTripFunc func(*http.Request) (*http.Response, error)

func (f simulationRoundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func inMemoryHandlerClient(h http.Handler) *http.Client {
	return &http.Client{
		Transport: simulationRoundTripFunc(func(r *http.Request) (*http.Response, error) {
			rec := httptest.NewRecorder()
			req := r.Clone(r.Context())
			if req.Host == "" && req.URL != nil {
				req.Host = req.URL.Host
			}
			h.ServeHTTP(rec, req)
			resp := rec.Result()
			resp.Request = r
			return resp, nil
		}),
	}
}

func TestConformanceSimulationDisabledByDefault(t *testing.T) {
	t.Parallel()

	srv, err := ucpcheck.NewServer(
		ucpcheck.WithBaseURL("https://merchant.example"),
		ucpcheck.WithRequireUCPAgent(false),
	)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/testing/simulate-shipping/ord_1", nil)
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)

	if rec.Code != http.StatusNotFound {
		t.Fatalf("default simulate-shipping status = %d, want 404 (body=%s)", rec.Code, rec.Body.String())
	}
}

func TestConformanceSimulationAndOrderWebhooks(t *testing.T) {
	t.Parallel()

	const (
		simSecret    = "conformance-sim-secret-test"
		merchantBase = "https://merchant.example"
		webhookURL   = "https://platform.example/webhooks/partners/test_partner/events/order"
	)

	var (
		mu       sync.Mutex
		received []*schema.Order
	)

	var merchantHandler http.Handler
	merchantClient := inMemoryHandlerClient(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		merchantHandler.ServeHTTP(w, r)
	}))

	fetcher := discovery.NewFetcher(discovery.WithHTTPClient(merchantClient))
	receiverHandler := webhooks.NewOrderSnapshotReceiverHandler(
		func(_ context.Context, ord *schema.Order, _ string) error {
			mu.Lock()
			received = append(received, ord)
			mu.Unlock()
			return nil
		},
		webhooks.WithProfileFetcher(fetcher),
		webhooks.WithRequireUCPAgent(true),
	)
	webhookClient := inMemoryHandlerClient(receiverHandler)

	orderCfgRaw, err := json.Marshal(map[string]string{
		"webhook_url": webhookURL,
	})
	if err != nil {
		t.Fatalf("marshal order config: %v", err)
	}
	agentProfile := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version: schema.SpecVersion,
			Capabilities: map[string][]discovery.CapabilityEntry{
				schema.CapabilityCheckoutID: {{
					Version: schema.SpecVersion,
					Spec:    "https://ucp.dev/" + schema.SpecVersion + "/specification/checkout",
				}},
				schema.CapabilityOrderID: {{
					Version: schema.SpecVersion,
					Spec:    "https://ucp.dev/" + schema.SpecVersion + "/specification/order",
					Config:  orderCfgRaw,
				}},
			},
		},
	}

	srv, err := ucpcheck.NewServer(
		ucpcheck.WithBaseURL(merchantBase),
		ucpcheck.WithRequireSignatures(false),
		ucpcheck.WithAgentProfileResolver(func(context.Context, string) (*discovery.Profile, error) {
			return agentProfile, nil
		}),
		ucpcheck.WithConformanceSimulationSecret(simSecret),
		ucpcheck.WithWebhookHTTPClient(webhookClient),
	)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	merchantHandler = srv

	client, err := rest.NewClient(
		srv.RESTEndpoint(),
		rest.WithHTTPClient(merchantClient),
		rest.WithAgentProfileURL("https://agent.example/profile.json"),
	)
	if err != nil {
		t.Fatalf("rest.NewClient: %v", err)
	}

	// Out-of-stock item rejected with 409 Conflict.
	_, err = client.CreateCheckout(t.Context(), &schema.CreateCheckoutRequest{
		Currency: "USD",
		LineItems: []schema.LineItemInput{
			{Item: schema.ItemRefInput{ID: ucpcheck.OutOfStockItemID}, Quantity: 1},
		},
	})
	if !errors.Is(err, transport.ErrConflict) {
		t.Fatalf("CreateCheckout(out_of_stock) err = %v, want ErrConflict", err)
	}

	// Valid checkout creation + excessive quantity rejection on update.
	chk, err := client.CreateCheckout(t.Context(), &schema.CreateCheckoutRequest{
		Currency: "USD",
		LineItems: []schema.LineItemInput{
			{Item: schema.ItemRefInput{ID: "sku_espresso"}, Quantity: 1},
		},
		Fulfillment: &schema.Fulfillment{Methods: []string{"shipping"}},
	})
	if err != nil {
		t.Fatalf("CreateCheckout: %v", err)
	}
	_, err = client.UpdateCheckout(t.Context(), chk.ID, &schema.UpdateCheckoutRequest{
		LineItems: []schema.LineItemInput{
			{Item: schema.ItemRefInput{ID: "sku_espresso"}, Quantity: 10001},
		},
	})
	if !errors.Is(err, transport.ErrConflict) {
		t.Fatalf("UpdateCheckout(excessive qty) err = %v, want ErrConflict", err)
	}

	// Complete checkout -> triggers signed "Order created" full-order webhook snapshot.
	completed, err := client.CompleteCheckout(t.Context(), chk.ID, &schema.CompleteCheckoutRequest{})
	if err != nil {
		t.Fatalf("CompleteCheckout: %v", err)
	}
	if completed.Order == nil || completed.Order.ID == "" {
		t.Fatalf("expected completed checkout order, got %+v", completed)
	}
	orderID := completed.Order.ID

	mu.Lock()
	createdCount := len(received)
	mu.Unlock()
	if createdCount != 1 {
		t.Fatalf("expected 1 order-created webhook delivery, got %d", createdCount)
	}

	simURL := merchantBase + "/testing/simulate-shipping/" + orderID

	// Missing Simulation-Secret header -> 401.
	reqMissing, err := http.NewRequestWithContext(t.Context(), http.MethodPost, simURL, nil)
	if err != nil {
		t.Fatalf("NewRequest(missing): %v", err)
	}
	respMissing, err := merchantClient.Do(reqMissing)
	if err != nil {
		t.Fatalf("Do(missing): %v", err)
	}
	_ = respMissing.Body.Close()
	if respMissing.StatusCode != http.StatusUnauthorized {
		t.Fatalf("missing secret status = %d, want 401", respMissing.StatusCode)
	}

	// Wrong Simulation-Secret header -> 401.
	reqWrong, err := http.NewRequestWithContext(t.Context(), http.MethodPost, simURL, nil)
	if err != nil {
		t.Fatalf("NewRequest(wrong): %v", err)
	}
	reqWrong.Header.Set(ucpcheck.HeaderSimulationSecret, "wrong-secret")
	respWrong, err := merchantClient.Do(reqWrong)
	if err != nil {
		t.Fatalf("Do(wrong): %v", err)
	}
	_ = respWrong.Body.Close()
	if respWrong.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong secret status = %d, want 401", respWrong.StatusCode)
	}

	// Correct Simulation-Secret header -> 200 + second signed webhook delivery + updated order state.
	reqOK, err := http.NewRequestWithContext(t.Context(), http.MethodPost, simURL, nil)
	if err != nil {
		t.Fatalf("NewRequest(ok): %v", err)
	}
	reqOK.Header.Set(ucpcheck.HeaderSimulationSecret, simSecret)
	respOK, err := merchantClient.Do(reqOK)
	if err != nil {
		t.Fatalf("Do(ok): %v", err)
	}
	_ = respOK.Body.Close()
	if respOK.StatusCode != http.StatusOK {
		t.Fatalf("correct secret status = %d, want 200", respOK.StatusCode)
	}

	mu.Lock()
	totalDeliveries := len(received)
	var latest *schema.Order
	if totalDeliveries > 0 {
		latest = received[totalDeliveries-1]
	}
	mu.Unlock()
	if totalDeliveries != 2 {
		t.Fatalf("expected 2 webhook deliveries (created + shipped), got %d", totalDeliveries)
	}
	if latest.ID != orderID || latest.Status != "fulfilled" {
		t.Fatalf("latest webhook order = (id=%q status=%q), want (%q, fulfilled)", latest.ID, latest.Status, orderID)
	}
	if err := latest.Validate(); err != nil {
		t.Fatalf("latest webhook order.Validate(): %v", err)
	}
	if latest.Fulfillment == nil || len(latest.Fulfillment.Events) == 0 || latest.Fulfillment.Events[0].Type != schema.FulfillmentEventShipped {
		t.Fatalf("expected shipped fulfillment event in webhook snapshot, got %+v", latest.Fulfillment)
	}

	gotOrd, err := client.GetOrder(t.Context(), orderID)
	if err != nil {
		t.Fatalf("GetOrder: %v", err)
	}
	if gotOrd.Status != "fulfilled" {
		t.Fatalf("GetOrder status = %q, want fulfilled", gotOrd.Status)
	}
	if err := gotOrd.Validate(); err != nil {
		t.Fatalf("GetOrder.Validate(): %v", err)
	}

	// Simulation server opts into explicit {"type":"card"} credentials on complete and strips them from responses.
	cardChk, err := client.CreateCheckout(t.Context(), &schema.CreateCheckoutRequest{
		Currency: "USD",
		LineItems: []schema.LineItemInput{
			{Item: schema.ItemRefInput{ID: "sku_espresso"}, Quantity: 1},
		},
		Fulfillment: &schema.Fulfillment{Methods: []string{"shipping"}},
	})
	if err != nil {
		t.Fatalf("CreateCheckout(card): %v", err)
	}
	status, rawResp := doRawREST(
		t,
		merchantClient,
		http.MethodPost,
		srv.RESTEndpoint()+"/checkout-sessions/"+cardChk.ID+"/complete",
		`profile="https://agent.example/profile.json"`,
		`{"payment":{"instruments":[{"id":"instr_card","handler_id":"mock_payment_handler","type":"card","display":{"brand":"Visa","last_digits":"1111"},"credential":{"type":"card","card_number_type":"fpan","number":"4242424242424242","expiry_month":12,"expiry_year":2030,"cvc":"123","name":"John Doe"}}]}}`,
	)
	if status != http.StatusOK {
		t.Fatalf("simulation card credential complete status=%d want 200 body=%s", status, rawResp)
	}
	var cardDone schema.Checkout
	if err := json.Unmarshal(rawResp, &cardDone); err != nil {
		t.Fatalf("unmarshal cardDone: %v", err)
	}
	if cardDone.Status != "completed" || cardDone.Payment == nil || len(cardDone.Payment.Instruments) != 1 {
		t.Fatalf("unexpected cardDone: %s", rawResp)
	}
	if len(cardDone.Payment.Instruments[0].Credential) > 0 || cardDone.Payment.Instruments[0].Token != "" {
		t.Fatalf("expected card credential stripped from response: %s", rawResp)
	}
}
