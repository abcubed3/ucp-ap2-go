package google

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/signing"
)

func validTestOrder() *schema.Order {
	return &schema.Order{
		ID:         "ord_100",
		CheckoutID: "chk_100",
		Status:     "confirmed",
		Currency:   "USD",
		LineItems: []schema.OrderLineItem{
			{
				ID:       "li_1",
				Item:     schema.ItemRef{ID: "sku_1", Title: "Espresso Beans", Price: 1850},
				Quantity: schema.OrderLineItemQuantity{Total: 2, Fulfilled: 2},
				Totals:   []schema.Total{{Type: "total", Amount: 3700}},
				Status:   schema.OrderLineItemStatusFulfilled,
			},
		},
		Totals: []schema.Total{
			{Type: "subtotal", Amount: 3700},
			{Type: "tax", Amount: 300},
			{Type: "total", Amount: 4000},
		},
		Fulfillment: &schema.OrderFulfillment{
			Expectations: []schema.FulfillmentExpectation{
				{
					ID:          "exp_1",
					LineItems:   []schema.OrderLineItemRef{{ID: "li_1", Quantity: 2}},
					MethodType:  "shipping",
					Description: "Standard Ground Shipping",
				},
			},
			Events: []schema.FulfillmentEvent{
				{
					ID:             "ev_ship_1",
					OccurredAt:     "2026-04-10T10:00:00Z",
					Type:           schema.FulfillmentEventShipped,
					LineItems:      []schema.OrderLineItemRef{{ID: "li_1", Quantity: 2}},
					TrackingNumber: "1Z999AA10123456784",
					TrackingURL:    "https://track.example.com/1Z999AA10123456784",
					Carrier:        "UPS",
				},
				{
					ID:         "ev_deliv_1",
					OccurredAt: "2026-04-12T14:30:00Z",
					Type:       schema.FulfillmentEventDelivered,
					LineItems:  []schema.OrderLineItemRef{{ID: "li_1", Quantity: 2}},
				},
			},
		},
		Adjustments: []schema.OrderAdjustment{
			{
				ID:         "adj_1",
				Type:       "credit",
				Status:     "completed",
				OccurredAt: "2026-04-13T09:00:00Z",
			},
			{
				ID:         "adj_2",
				Type:       "price_adjustment",
				Status:     "completed",
				OccurredAt: "2026-04-13T09:05:00Z",
			},
		},
	}
}

func TestValidateOrderWebhook(t *testing.T) {
	if issues := ValidateOrderWebhook(validTestOrder()); len(issues) != 0 {
		t.Fatalf("expected zero issues for valid order, got %v", issues)
	}

	// Nil order.
	if issues := ValidateOrderWebhook(nil); len(issues) != 1 {
		t.Fatalf("expected 1 issue for nil order, got %v", issues)
	}

	// Invalid ID (>2048), missing checkout_id, status mismatch, missing tracking, delivered before shipped, bad adjustment, long description.
	bad := &schema.Order{
		ID:         strings.Repeat("x", 2049),
		CheckoutID: "",
		Status:     "confirmed",
		Currency:   "USD",
		LineItems: []schema.OrderLineItem{
			{
				ID:       "li_1",
				Item:     schema.ItemRef{ID: "sku_1", Title: "Coffee", Price: 1000},
				Quantity: schema.OrderLineItemQuantity{Total: 2, Fulfilled: 1},
				Totals:   []schema.Total{{Type: "total", Amount: 2000}},
				Status:   schema.OrderLineItemStatusProcessing, // should be partial
			},
		},
		Totals: []schema.Total{{Type: "total", Amount: 2000}},
		Fulfillment: &schema.OrderFulfillment{
			Expectations: []schema.FulfillmentExpectation{
				{
					ID:          "exp_1",
					LineItems:   []schema.OrderLineItemRef{{ID: "li_1", Quantity: 2}},
					MethodType:  "shipping",
					Description: strings.Repeat("a", 201),
				},
			},
			Events: []schema.FulfillmentEvent{
				{
					ID:         "ev_deliv_early",
					OccurredAt: "2026-04-10T09:00:00Z",
					Type:       schema.FulfillmentEventDelivered,
					LineItems:  []schema.OrderLineItemRef{{ID: "li_1", Quantity: 1}},
				},
				{
					ID:             "ev_ship_missing_tracking",
					OccurredAt:     "2026-04-10T10:00:00Z",
					Type:           schema.FulfillmentEventShipped,
					LineItems:      []schema.OrderLineItemRef{{ID: "li_1", Quantity: 1}},
					TrackingNumber: "",
					TrackingURL:    "http://insecure.example.com/track",
				},
			},
		},
		Adjustments: []schema.OrderAdjustment{
			{ID: "adj_bad", Type: "loyalty_bonus", Status: "completed", OccurredAt: "2026-04-10T11:00:00Z"},
		},
	}

	issues := ValidateOrderWebhook(bad)
	codes := make(map[string]bool)
	for _, iss := range issues {
		codes[iss.Field+":"+iss.Code] = true
	}
	for _, want := range []string{
		"id:max_length",
		"checkout_id:required",
		"line_items[0].status:status_mismatch",
		"fulfillment.expectations[0].description:max_length",
		"fulfillment.events[0].occurred_at:invalid_sequence",
		"fulfillment.events[1].tracking_number:required",
		"fulfillment.events[1].tracking_url:invalid_url",
		"adjustments[0].type:invalid_enum",
	} {
		if !codes[want] {
			t.Errorf("missing expected validation issue %q in %v", want, issues)
		}
	}
}

func TestTaxInclusiveTotalsValidationAndHelper(t *testing.T) {
	ord := validTestOrder()
	// With separate tax total, tax-inclusive validation must flag issues.
	issues := ValidateOrderWebhook(ord, WithTaxInclusivePricing(true))
	if len(issues) == 0 {
		t.Fatal("expected tax-inclusive validation issues on order with separate tax entry")
	}

	// Applying ApplyTaxInclusiveTotals resolves all issues cleanly.
	ord.Totals = ApplyTaxInclusiveTotals(ord.Totals)
	if issues := ValidateOrderWebhook(ord, WithTaxInclusivePricing(true)); len(issues) != 0 {
		t.Fatalf("expected zero issues after ApplyTaxInclusiveTotals, got %v", issues)
	}
	if ord.Totals[0].Type != "subtotal" || ord.Totals[0].Amount != 4000 || ord.Totals[0].DisplayText != "Subtotal (including taxes)" {
		t.Fatalf("unexpected tax-inclusive subtotal: %+v", ord.Totals[0])
	}
}

func TestOrderWebhookClientSigningAndValidation(t *testing.T) {
	// Ed25519 must be rejected (RFC 9421 requires ECDSA P-256).
	_, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	if _, err := NewOrderWebhookClient(OrderWebhookConfig{
		PartnerID: "partner_1",
		APIKey:    "test-api-key",
		KeyID:     "k1",
		Signer:    edPriv,
	}); !errors.Is(err, signing.ErrUnsupportedAlgorithm) {
		t.Fatalf("expected ErrUnsupportedAlgorithm for Ed25519, got %v", err)
	}

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}

	fixedNow := time.Date(2026, 4, 15, 12, 0, 0, 0, time.UTC)
	client, err := NewOrderWebhookClient(OrderWebhookConfig{
		PartnerID:          "partner_1",
		APIKey:             "goog-secret-key",
		KeyID:              "merchant-p256-1",
		PrivateKey:         priv,
		MerchantProfileURL: "https://shop.example.com/.well-known/ucp",
		Clock:              func() time.Time { return fixedNow },
	})
	if err != nil {
		t.Fatalf("NewOrderWebhookClient: %v", err)
	}

	req, payload, err := client.BuildSignedRequest(t.Context(), validTestOrder(), "evt-fixed-1")
	if err != nil {
		t.Fatalf("BuildSignedRequest: %v", err)
	}
	if len(payload) == 0 {
		t.Fatal("expected non-empty payload")
	}
	if got := req.Header.Get(HeaderGoogAPIKey); got != "goog-secret-key" {
		t.Fatalf("X-Goog-Api-Key = %q, want goog-secret-key", got)
	}
	if got := req.Header.Get(HeaderWebhookID); got != "evt-fixed-1" {
		t.Fatalf("Webhook-Id = %q, want evt-fixed-1", got)
	}
	if got := req.Header.Get(HeaderIdempotencyKey); got != "evt-fixed-1" {
		t.Fatalf("Idempotency-Key = %q, want evt-fixed-1", got)
	}
	if got := req.Header.Get(HeaderWebhookTimestamp); got != "2026-04-15T12:00:00Z" {
		t.Fatalf("Webhook-Timestamp = %q, want 2026-04-15T12:00:00Z", got)
	}

	// Verify RFC 9421 signature using ucp/signing.
	res, err := signing.VerifyRequest(req, signing.VerifyOptions{
		PublicKey:            &priv.PublicKey,
		Clock:                func() time.Time { return fixedNow },
		RequireContentDigest: true,
		RequiredComponents:   []string{"@method", "@authority", "@path", "content-digest", "webhook-id", "webhook-timestamp", "idempotency-key", "ucp-agent"},
	})
	if err != nil {
		t.Fatalf("VerifyRequest failed: %v", err)
	}
	if res.KeyID != "merchant-p256-1" {
		t.Fatalf("verified KeyID = %q, want merchant-p256-1", res.KeyID)
	}

	// APIKeyInQuery mode puts key in ?key= instead of X-Goog-Api-Key header.
	queryClient, err := NewOrderWebhookClient(OrderWebhookConfig{
		PartnerID:     "partner_1",
		APIKey:        "query-key",
		APIKeyInQuery: true,
		KeyID:         "merchant-p256-1",
		PrivateKey:    priv,
		Clock:         func() time.Time { return fixedNow },
	})
	if err != nil {
		t.Fatalf("NewOrderWebhookClient(query): %v", err)
	}
	qReq, _, err := queryClient.BuildSignedRequest(t.Context(), validTestOrder(), "evt-query-1")
	if err != nil {
		t.Fatalf("BuildSignedRequest(query): %v", err)
	}
	if qReq.Header.Get(HeaderGoogAPIKey) != "" {
		t.Fatal("expected empty X-Goog-Api-Key when APIKeyInQuery is true")
	}
	if got := qReq.URL.Query().Get("key"); got != "query-key" {
		t.Fatalf("query key = %q, want query-key", got)
	}
}

func handlerHTTPClient(h http.Handler) *http.Client {
	return &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, r)
			return rec.Result(), nil
		}),
	}
}

func TestOrderWebhookClientRetryPolicy(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}

	// 1. Retries on 503 then succeeds, reusing identical Idempotency-Key and Webhook-Id.
	var attempts atomic.Int32
	var seenIDs []string
	srvClient := handlerHTTPClient(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := attempts.Add(1)
		seenIDs = append(seenIDs, r.Header.Get(HeaderIdempotencyKey)+"|"+r.Header.Get(HeaderWebhookID))
		if n < 3 {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"error":"temporary"}`))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	}))

	client, err := NewOrderWebhookClient(OrderWebhookConfig{
		PartnerID:            "p1",
		APIKey:               "api-key",
		KeyID:                "k1",
		PrivateKey:           priv,
		MaxAttempts:          4,
		BackoffSchedule:      []time.Duration{time.Millisecond, 2 * time.Millisecond},
		HTTPClient:           srvClient,
		AllowPrivateNetworks: true,
	})
	if err != nil {
		t.Fatalf("NewOrderWebhookClient: %v", err)
	}

	resp, err := client.SendOrder(t.Context(), validTestOrder(), "")
	if err != nil {
		t.Fatalf("SendOrder: %v", err)
	}
	if resp.Attempts != 3 || resp.StatusCode != http.StatusOK {
		t.Fatalf("unexpected response: %+v", resp)
	}
	if len(seenIDs) != 3 || seenIDs[0] != seenIDs[1] || seenIDs[1] != seenIDs[2] {
		t.Fatalf("Idempotency-Key / Webhook-Id changed across retries: %v", seenIDs)
	}

	// 2. NEVER retries ANY 4xx status (including 400, 401, 403, 429).
	for _, status := range []int{http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusTooManyRequests} {
		var count atomic.Int32
		c4xx, err := NewOrderWebhookClient(OrderWebhookConfig{
			PartnerID:       "p1",
			APIKey:          "api-key",
			KeyID:           "k1",
			PrivateKey:      priv,
			MaxAttempts:     4,
			BackoffSchedule: []time.Duration{time.Millisecond},
			HTTPClient: handlerHTTPClient(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				count.Add(1)
				w.WriteHeader(status)
				_, _ = w.Write([]byte(`{"error":"rejected"}`))
			})),
			AllowPrivateNetworks: true,
		})
		if err != nil {
			t.Fatalf("NewOrderWebhookClient(%d): %v", status, err)
		}
		_, sendErr := c4xx.SendOrder(t.Context(), validTestOrder(), "evt-4xx")
		if !errors.Is(sendErr, ErrOrderWebhookRejected) {
			t.Fatalf("status %d: err = %v, want ErrOrderWebhookRejected", status, sendErr)
		}
		if got := count.Load(); got != 1 {
			t.Fatalf("status %d: attempts = %d, want 1 (must NEVER retry 4xx)", status, got)
		}
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestOrderWebhookClientBackoffWithSynctest(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}

	synctest.Test(t, func(t *testing.T) {
		var calls int
		fakeClient := &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				calls++
				if calls == 1 {
					// Simulate per-attempt timeout.
					<-r.Context().Done()
					return nil, r.Context().Err()
				}
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     make(http.Header),
					Body:       http.NoBody,
				}, nil
			}),
		}

		client, err := NewOrderWebhookClient(OrderWebhookConfig{
			EndpointURL:           "https://shoppingdataintegration.googleapis.com/v1/webhooks/partners/p1/events/order",
			APIKey:                "key",
			KeyID:                 "k1",
			PrivateKey:            priv,
			Timeout:               2 * time.Second,
			MaxAttempts:           3,
			BackoffSchedule:       []time.Duration{5 * time.Second, 10 * time.Second},
			HTTPClient:            fakeClient,
			AllowPrivateNetworks:  true,
		})
		if err != nil {
			t.Fatalf("NewOrderWebhookClient: %v", err)
		}

		start := time.Now()
		resp, err := client.SendOrder(t.Context(), validTestOrder(), "evt-sync-1")
		if err != nil {
			t.Fatalf("SendOrder: %v", err)
		}
		elapsed := time.Since(start)
		if resp.Attempts != 2 {
			t.Fatalf("Attempts = %d, want 2", resp.Attempts)
		}
		// 2s timeout + 5s backoff = 7s in fake synctest clock.
		if elapsed != 7*time.Second {
			t.Fatalf("elapsed = %v, want 7s", elapsed)
		}
	})
}

func TestOrderWebhookClientNeverLeaksQueryAPIKeyOrLargeErrorBody(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}

	const secretKey = "SUPER_SECRET_GOOG_API_KEY_999"

	// 1. Network failure with APIKeyInQuery: true must never leak ?key=<secret> in error text.
	netClient, err := NewOrderWebhookClient(OrderWebhookConfig{
		PartnerID:     "p1",
		APIKey:        secretKey,
		APIKeyInQuery: true,
		KeyID:         "k1",
		PrivateKey:    priv,
		MaxAttempts:   1,
		HTTPClient: &http.Client{
			Transport: roundTripFunc(func(_ *http.Request) (*http.Response, error) {
				return nil, errors.New("dial tcp: connection refused")
			}),
		},
		AllowPrivateNetworks: true,
	})
	if err != nil {
		t.Fatalf("NewOrderWebhookClient: %v", err)
	}
	_, sendErr := netClient.SendOrder(t.Context(), validTestOrder(), "evt-leak-1")
	if sendErr == nil {
		t.Fatal("expected error on network failure")
	}
	if strings.Contains(sendErr.Error(), secretKey) || strings.Contains(sendErr.Error(), "key=") {
		t.Fatalf("API key leaked in error: %q", sendErr.Error())
	}

	// 2. Large 400 error body is truncated to maxOrderWebhookErrBodyBytes (1024 bytes).
	hugeBody := strings.Repeat("E", 4096)
	errClient, err := NewOrderWebhookClient(OrderWebhookConfig{
		PartnerID:   "p1",
		APIKey:      secretKey,
		KeyID:       "k1",
		PrivateKey:  priv,
		MaxAttempts: 1,
		HTTPClient: handlerHTTPClient(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(hugeBody))
		})),
		AllowPrivateNetworks: true,
	})
	if err != nil {
		t.Fatalf("NewOrderWebhookClient(400): %v", err)
	}
	_, err400 := errClient.SendOrder(t.Context(), validTestOrder(), "evt-big-400")
	var whErr *OrderWebhookError
	if !errors.As(err400, &whErr) {
		t.Fatalf("expected *OrderWebhookError, got %v", err400)
	}
	if len(whErr.Body) > maxOrderWebhookErrBodyBytes {
		t.Fatalf("error body length = %d, want <= %d", len(whErr.Body), maxOrderWebhookErrBodyBytes)
	}
}

func TestOrderWebhookStrictRulesAndRetryEdges(t *testing.T) {
	// 1. Omitted line-item status and "removed" with total=0 are valid.
	ord := validTestOrder()
	ord.LineItems[0].Status = ""
	ord.LineItems = append(ord.LineItems, schema.OrderLineItem{
		ID:       "li_removed",
		Item:     schema.ItemRef{ID: "sku_rem", Title: "Removed Item", Price: 0},
		Quantity: schema.OrderLineItemQuantity{Total: 0, Fulfilled: 0},
		Status:   "removed",
	})
	if issues := ValidateOrderWebhook(ord); len(issues) != 0 {
		t.Fatalf("expected omitted & removed line-item statuses valid, got %v", issues)
	}

	// 2. Missing status/currency/totals, duplicate line item IDs, invalid timestamps, bad adjustment fields.
	bad := &schema.Order{
		ID:         "ord_strict",
		CheckoutID: "chk_1",
		Status:     "bogus",
		Currency:   "us",
		LineItems: []schema.OrderLineItem{
			{ID: "li_1", Item: schema.ItemRef{ID: "s1", Title: "A", Price: 100}, Quantity: schema.OrderLineItemQuantity{Total: 1}},
			{ID: "li_1", Item: schema.ItemRef{ID: "s2", Title: "B", Price: 100}, Quantity: schema.OrderLineItemQuantity{Total: 1}},
		},
		Totals: []schema.Total{{Type: "subtotal", Amount: 200}},
		Fulfillment: &schema.OrderFulfillment{
			Options: []schema.FulfillmentOption{{ID: "o1", Title: "Ship", Description: strings.Repeat("d", 201)}},
			Events: []schema.FulfillmentEvent{
				{ID: "e1", Type: schema.FulfillmentEventShipped, TrackingNumber: "T1", TrackingURL: "https://track.example/1", OccurredAt: "not-a-time", LineItems: []schema.OrderLineItemRef{{ID: "li_1", Quantity: 1}}},
			},
		},
		Adjustments: []schema.OrderAdjustment{
			{ID: "", Type: "refund", Status: "weird", OccurredAt: ""},
		},
	}
	issues := ValidateOrderWebhook(bad)
	seen := make(map[string]bool)
	for _, iss := range issues {
		seen[iss.Field+":"+iss.Code] = true
	}
	for _, want := range []string{
		"status:invalid_enum",
		"currency:invalid_format",
		"totals:missing_total",
		"line_items[1].id:duplicate_id",
		"fulfillment.options[0].description:max_length",
		"fulfillment.events[0].occurred_at:invalid_format",
		"adjustments[0].id:required",
		"adjustments[0].status:invalid_enum",
		"adjustments[0].occurred_at:required",
	} {
		if !seen[want] {
			t.Errorf("missing expected issue %q in %v", want, issues)
		}
	}

	// 3. ApplyTaxInclusiveTotals edge cases.
	if got := ApplyTaxInclusiveTotals(nil); got != nil {
		t.Fatalf("expected nil for nil totals, got %v", got)
	}
	noSub := ApplyTaxInclusiveTotals([]schema.Total{{Type: "tax", Amount: 100}, {Type: "total", Amount: 1100}})
	if len(noSub) != 2 || noSub[0].Type != "subtotal" || noSub[0].Amount != 100 || !strings.Contains(noSub[0].DisplayText, "including taxes") || noSub[1].Type != "total" {
		t.Fatalf("unexpected ApplyTaxInclusiveTotals(no subtotal): %+v", noSub)
	}

	// 4. Exhausted 5xx retries return ErrOrderWebhookFailed (with Retry-After respected), and 3xx returns ErrRedirectBlocked.
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	var attempts503 int
	c503, err := NewOrderWebhookClient(OrderWebhookConfig{
		PartnerID:            "p1",
		APIKey:               "k",
		KeyID:                "k1",
		PrivateKey:           priv,
		MaxAttempts:          2,
		BackoffSchedule:      []time.Duration{0},
		AllowPrivateNetworks: true,
		HTTPClient: handlerHTTPClient(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			attempts503++
			w.Header().Set("Retry-After", "0")
			w.WriteHeader(http.StatusServiceUnavailable)
		})),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c503.SendOrder(t.Context(), validTestOrder(), "evt-503"); !errors.Is(err, ErrOrderWebhookFailed) {
		t.Fatalf("expected ErrOrderWebhookFailed, got %v", err)
	}
	if attempts503 != 2 {
		t.Fatalf("expected 2 attempts, got %d", attempts503)
	}

	c302, err := NewOrderWebhookClient(OrderWebhookConfig{
		PartnerID:            "p1",
		APIKey:               "k",
		KeyID:                "k1",
		PrivateKey:           priv,
		MaxAttempts:          2,
		BackoffSchedule:      []time.Duration{0},
		AllowPrivateNetworks: true,
		HTTPClient: handlerHTTPClient(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "https://evil.example/hook", http.StatusFound)
		})),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c302.SendOrder(t.Context(), validTestOrder(), "evt-302"); err == nil || !strings.Contains(err.Error(), "redirect") {
		t.Fatalf("expected redirect error, got %v", err)
	}
}
