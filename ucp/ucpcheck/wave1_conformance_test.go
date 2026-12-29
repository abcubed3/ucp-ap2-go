package ucpcheck_test

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/ucpcheck"
)

func doRawREST(t *testing.T, httpClient *http.Client, method, url, ucpAgent, body string) (int, []byte) {
	t.Helper()
	var rdr io.Reader
	if body != "" {
		rdr = bytes.NewBufferString(body)
	}
	req, err := http.NewRequestWithContext(t.Context(), method, url, rdr)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("UCP-Agent", ucpAgent)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		t.Fatalf("Do(%s %s): %v", method, url, err)
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	return resp.StatusCode, data
}

func TestWave1ConformanceAlignments(t *testing.T) {
	t.Parallel()

	agentProfile := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version:  schema.SpecVersion,
			Services:        map[string][]discovery.ServiceBinding{},
			PaymentHandlers: map[string][]discovery.PaymentHandlerEntry{},
			Capabilities: map[string][]discovery.CapabilityEntry{
				schema.CapabilityCheckoutID:      {{Version: schema.SpecVersion, Spec: "https://ucp.dev/" + schema.SpecVersion + "/specification/checkout", Schema: "https://ucp.dev/" + schema.SpecVersion + "/schemas/checkout.schema.json"}},
				schema.CapabilityCartID:          {{Version: schema.SpecVersion, Spec: "https://ucp.dev/" + schema.SpecVersion + "/specification/cart", Schema: "https://ucp.dev/" + schema.SpecVersion + "/schemas/cart.schema.json"}},
				schema.CapabilityCatalogSearchID: {{Version: schema.SpecVersion, Spec: "https://ucp.dev/" + schema.SpecVersion + "/specification/catalog", Schema: "https://ucp.dev/" + schema.SpecVersion + "/schemas/catalog.schema.json"}},
				schema.CapabilityCatalogLookupID: {{Version: schema.SpecVersion, Spec: "https://ucp.dev/" + schema.SpecVersion + "/specification/catalog", Schema: "https://ucp.dev/" + schema.SpecVersion + "/schemas/catalog.schema.json"}},
				schema.FulfillmentExtensionID:    {{Version: schema.SpecVersion, Spec: "https://ucp.dev/" + schema.SpecVersion + "/specification/fulfillment", Schema: "https://ucp.dev/" + schema.SpecVersion + "/schemas/fulfillment.schema.json", Extends: []string{schema.CapabilityCheckoutID}}},
				schema.DiscountExtensionID:       {{Version: schema.SpecVersion, Spec: "https://ucp.dev/" + schema.SpecVersion + "/specification/discount", Schema: "https://ucp.dev/" + schema.SpecVersion + "/schemas/discount.schema.json", Extends: []string{schema.CapabilityCheckoutID}}},
				schema.CapabilityOrderID:         {{Version: schema.SpecVersion, Spec: "https://ucp.dev/" + schema.SpecVersion + "/specification/order", Schema: "https://ucp.dev/" + schema.SpecVersion + "/schemas/order.schema.json"}},
			},
		},
	}

	rootMux := http.NewServeMux()
	rootMux.HandleFunc("GET /agent/.well-known/ucp", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(agentProfile)
	})

	testSrv := httptest.NewTestServer(t, rootMux)
	fetcher := discovery.NewFetcher(
		discovery.WithHTTPClient(testSrv.Client()),
	)
	merchantSrv, err := ucpcheck.NewServer(
		ucpcheck.WithBaseURL("https://merchant.example"),
		ucpcheck.WithProfileFetcher(fetcher),
	)
	if err != nil {
		t.Fatalf("ucpcheck.NewServer: %v", err)
	}
	rootMux.Handle("/", merchantSrv)

	httpClient := testSrv.Client()
	base := "https://merchant.example/ucp"
	ucpAgent := `profile="https://agent.example/agent/.well-known/ucp"`

	t.Run("create cart and checkout without currency", func(t *testing.T) {
		status, data := doRawREST(t, httpClient, http.MethodPost, base+"/carts", ucpAgent, `{
			"line_items": [{"item": {"id": "sku_espresso"}, "quantity": 2}],
			"buyer": {"first_name": "Cart", "last_name": "Buyer", "email": "cart-buyer@example.com"}
		}`)
		if status != http.StatusCreated {
			t.Fatalf("POST /carts status=%d body=%s", status, data)
		}
		var cart schema.Cart
		if err := json.Unmarshal(data, &cart); err != nil {
			t.Fatalf("unmarshal cart: %v", err)
		}
		if cart.Currency != "USD" {
			t.Fatalf("cart.Currency = %q, want USD", cart.Currency)
		}

		// Convert cart with conflicting line_items and buyer; cart contents must win.
		chkBody := `{"cart_id":"` + cart.ID + `","line_items":[{"item":{"id":"sku_espresso"},"quantity":9}],"buyer":{"first_name":"Payload","email":"payload@example.com"}}`
		status, data = doRawREST(t, httpClient, http.MethodPost, base+"/checkout-sessions", ucpAgent, chkBody)
		if status != http.StatusCreated {
			t.Fatalf("POST /checkout-sessions status=%d body=%s", status, data)
		}
		var chk1 schema.Checkout
		if err := json.Unmarshal(data, &chk1); err != nil {
			t.Fatalf("unmarshal chk1: %v", err)
		}
		if chk1.Currency != "USD" || len(chk1.LineItems) != 1 || chk1.LineItems[0].Quantity != 2 {
			t.Fatalf("cart line_items did not win: %+v", chk1.LineItems)
		}
		if chk1.Buyer == nil || chk1.Buyer.Email != "cart-buyer@example.com" {
			t.Fatalf("cart buyer did not win: %+v", chk1.Buyer)
		}

		// Second conversion must return the existing incomplete checkout.
		status, data = doRawREST(t, httpClient, http.MethodPost, base+"/checkout-sessions", ucpAgent, `{"cart_id":"`+cart.ID+`"}`)
		if status != http.StatusCreated {
			t.Fatalf("second conversion status=%d body=%s", status, data)
		}
		var chk2 schema.Checkout
		if err := json.Unmarshal(data, &chk2); err != nil {
			t.Fatalf("unmarshal chk2: %v", err)
		}
		if chk2.ID != chk1.ID {
			t.Fatalf("second conversion ID = %q, want %q", chk2.ID, chk1.ID)
		}

		// Direct checkout create without currency also defaults to USD.
		status, data = doRawREST(t, httpClient, http.MethodPost, base+"/checkout-sessions", ucpAgent, `{
			"line_items": [{"item": {"id": "sku_grinder"}, "quantity": 1}]
		}`)
		if status != http.StatusCreated {
			t.Fatalf("direct POST /checkout-sessions status=%d body=%s", status, data)
		}
		var chkDirect schema.Checkout
		if err := json.Unmarshal(data, &chkDirect); err != nil {
			t.Fatalf("unmarshal chkDirect: %v", err)
		}
		if chkDirect.Currency != "USD" {
			t.Fatalf("chkDirect.Currency = %q, want USD", chkDirect.Currency)
		}
	})

	t.Run("catalog search pagination and empty rejection", func(t *testing.T) {
		for _, emptyBody := range []string{`{}`, `{"context":{"address_country":"US"}}`} {
			status, data := doRawREST(t, httpClient, http.MethodPost, base+"/catalog/search", ucpAgent, emptyBody)
			if status != http.StatusBadRequest {
				t.Fatalf("POST /catalog/search %s status=%d want 400 body=%s", emptyBody, status, data)
			}
		}

		status, data := doRawREST(t, httpClient, http.MethodPost, base+"/catalog/search", ucpAgent, `{"query":"e","pagination":{"limit":1}}`)
		if status != http.StatusOK {
			t.Fatalf("POST /catalog/search status=%d body=%s", status, data)
		}
		var resp schema.CatalogSearchResponse
		if err := json.Unmarshal(data, &resp); err != nil {
			t.Fatalf("unmarshal search resp: %v", err)
		}
		if len(resp.Products) != 1 || resp.Pagination == nil || !resp.Pagination.HasNextPage || resp.Pagination.Cursor == "" {
			t.Fatalf("unexpected search pagination: products=%d pagination=%+v", len(resp.Products), resp.Pagination)
		}
		for _, p := range resp.Products {
			if len(p.Variants) == 0 || p.Variants[0].Price.Currency != "USD" {
				t.Fatalf("product %s missing variant price: %+v", p.ID, p.Variants)
			}
		}

		status, data = doRawREST(t, httpClient, http.MethodPost, base+"/catalog/search", ucpAgent, `{"query":"e","pagination":{"limit":1,"cursor":"`+resp.Pagination.Cursor+`"}}`)
		if status != http.StatusOK {
			t.Fatalf("POST /catalog/search page 2 status=%d body=%s", status, data)
		}
		var page2 schema.CatalogSearchResponse
		if err := json.Unmarshal(data, &page2); err != nil {
			t.Fatalf("unmarshal page2: %v", err)
		}
		if len(page2.Products) != 1 || page2.Products[0].ID == resp.Products[0].ID {
			t.Fatalf("page2 did not advance: page1=%s page2=%+v", resp.Products[0].ID, page2.Products)
		}
	})

	t.Run("catalog lookup dedupe inputs and batch limit", func(t *testing.T) {
		status, data := doRawREST(t, httpClient, http.MethodPost, base+"/catalog/lookup", ucpAgent, `{"ids":["sku_unknown"]}`)
		if status != http.StatusOK {
			t.Fatalf("lookup unknown status=%d body=%s", status, data)
		}
		var unknownResp schema.CatalogLookupResponse
		if err := json.Unmarshal(data, &unknownResp); err != nil {
			t.Fatalf("unmarshal unknown lookup: %v", err)
		}
		if unknownResp.Products == nil || len(unknownResp.Products) != 0 {
			t.Fatalf("expected non-nil empty products, got %+v", unknownResp.Products)
		}

		status, data = doRawREST(t, httpClient, http.MethodPost, base+"/catalog/lookup", ucpAgent, `{"ids":["sku_espresso","sku_espresso","var_espresso_24oz","sku_unknown"]}`)
		if status != http.StatusOK {
			t.Fatalf("lookup dedupe status=%d body=%s", status, data)
		}
		var dedupeResp schema.CatalogLookupResponse
		if err := json.Unmarshal(data, &dedupeResp); err != nil {
			t.Fatalf("unmarshal dedupe lookup: %v", err)
		}
		if len(dedupeResp.Products) != 1 || dedupeResp.Products[0].ID != "sku_espresso" {
			t.Fatalf("expected 1 deduplicated product, got %+v", dedupeResp.Products)
		}
		foundVar24 := false
		for _, v := range dedupeResp.Products[0].Variants {
			if len(v.Inputs) == 0 {
				t.Fatalf("variant %s missing inputs", v.ID)
			}
			if v.ID == "var_espresso_24oz" {
				foundVar24 = true
			}
		}
		if !foundVar24 {
			t.Fatalf("expected var_espresso_24oz in variants: %+v", dedupeResp.Products[0].Variants)
		}

		ids := make([]string, 101)
		for i := range ids {
			ids[i] = "sku_unknown"
		}
		rawIDs, _ := json.Marshal(map[string]any{"ids": ids})
		status, data = doRawREST(t, httpClient, http.MethodPost, base+"/catalog/lookup", ucpAgent, string(rawIDs))
		if status != http.StatusBadRequest {
			t.Fatalf("over-limit lookup status=%d want 400 body=%s", status, data)
		}
		var errBody struct {
			Code string `json:"code"`
		}
		if err := json.Unmarshal(data, &errBody); err != nil || errBody.Code != "request_too_large" {
			t.Fatalf("over-limit lookup body=%s want code=request_too_large", data)
		}
	})

	t.Run("POST catalog product features requested variant", func(t *testing.T) {
		status, data := doRawREST(t, httpClient, http.MethodPost, base+"/catalog/product", ucpAgent, `{"id":"var_espresso_24oz"}`)
		if status != http.StatusOK {
			t.Fatalf("POST /catalog/product status=%d body=%s", status, data)
		}
		var resp struct {
			UCP     *schema.UCPMeta    `json:"ucp"`
			Product schema.CatalogItem `json:"product"`
		}
		if err := json.Unmarshal(data, &resp); err != nil {
			t.Fatalf("unmarshal product resp: %v", err)
		}
		if resp.UCP == nil || resp.Product.ID != "sku_espresso" {
			t.Fatalf("unexpected product response: %s", data)
		}
		if len(resp.Product.Variants) == 0 || resp.Product.Variants[0].ID != "var_espresso_24oz" {
			t.Fatalf("requested variant not featured first: %+v", resp.Product.Variants)
		}
		if resp.Product.Selected["size"] != "24oz" {
			t.Fatalf("product.selected = %+v, want size=24oz", resp.Product.Selected)
		}

		// Legacy GET /catalog/products/{id} must continue returning raw CatalogItem.
		status, data = doRawREST(t, httpClient, http.MethodGet, base+"/catalog/products/sku_espresso", ucpAgent, "")
		if status != http.StatusOK {
			t.Fatalf("GET /catalog/products/sku_espresso status=%d body=%s", status, data)
		}
		var prod schema.CatalogItem
		if err := json.Unmarshal(data, &prod); err != nil || prod.ID != "sku_espresso" {
			t.Fatalf("GET /catalog/products/sku_espresso body=%s err=%v", data, err)
		}
	})

	t.Run("structured fulfillment methods update flow", func(t *testing.T) {
		status, data := doRawREST(t, httpClient, http.MethodPost, base+"/checkout-sessions", ucpAgent, `{
			"line_items": [{"item": {"id": "sku_espresso"}, "quantity": 1}]
		}`)
		if status != http.StatusCreated {
			t.Fatalf("create checkout status=%d body=%s", status, data)
		}
		var chk schema.Checkout
		if err := json.Unmarshal(data, &chk); err != nil {
			t.Fatalf("unmarshal chk: %v", err)
		}
		liID := chk.LineItems[0].ID
		updBody := `{
			"fulfillment": {
				"methods": [{
					"type": "shipping",
					"id": "method_1",
					"line_item_ids": ["` + liID + `"],
					"destinations": [{"id": "dest_1", "street_address": "123 Market St", "address_locality": "San Francisco", "address_region": "CA", "postal_code": "94105", "address_country": "US"}],
					"selected_destination_id": "dest_1"
				}]
			}
		}`
		status, data = doRawREST(t, httpClient, http.MethodPut, base+"/checkout-sessions/"+chk.ID, ucpAgent, updBody)
		if status != http.StatusOK {
			t.Fatalf("update fulfillment status=%d body=%s", status, data)
		}
		var chkWithOpts schema.Checkout
		if err := json.Unmarshal(data, &chkWithOpts); err != nil {
			t.Fatalf("unmarshal chkWithOpts: %v", err)
		}
		methods, ok, err := chkWithOpts.Fulfillment.StructuredMethods()
		if err != nil || !ok || len(methods) != 1 || len(methods[0].Groups) != 1 || len(methods[0].Groups[0].Options) == 0 {
			t.Fatalf("expected structured fulfillment options, got ok=%v err=%v body=%s", ok, err, data)
		}
		var fulTotal int64
		for _, tot := range chkWithOpts.Totals {
			if tot.Type == "fulfillment" {
				fulTotal += tot.Amount
			}
		}
		if fulTotal != 500 {
			t.Fatalf("expected fulfillment total 500, got %d (totals=%+v)", fulTotal, chkWithOpts.Totals)
		}
	})

	t.Run("checkout accepts payment handler schemas, extensible buyer, and returns links", func(t *testing.T) {
		status, data := doRawREST(t, httpClient, http.MethodPost, base+"/checkout-sessions", ucpAgent, `{
			"line_items": [{"item": {"id": "sku_espresso"}, "quantity": 1}],
			"buyer": {
				"email": "conformance-buyer@example.com",
				"name": "Conformance Buyer",
				"fullName": "Conformance Buyer"
			},
			"payment": {
				"instruments": [],
				"handlers": [{
					"id": "google_pay",
					"name": "google.pay",
					"version": "2026-08-25",
					"spec": "https://example.com/spec",
					"config": {},
					"config_schema": "https://example.com/schema",
					"instrument_schemas": ["https://example.com/instrument_schema"]
				}]
			}
		}`)
		if status != http.StatusCreated {
			t.Fatalf("POST /checkout-sessions status=%d body=%s", status, data)
		}
		var chk schema.Checkout
		if err := json.Unmarshal(data, &chk); err != nil {
			t.Fatalf("unmarshal chk: %v", err)
		}
		if len(chk.Links) < 2 {
			t.Fatalf("expected privacy_policy and terms_of_service links, got %+v", chk.Links)
		}
		var hasPrivacy, hasTerms bool
		for _, lnk := range chk.Links {
			switch lnk.Type {
			case "privacy_policy":
				hasPrivacy = lnk.URL != ""
			case "terms_of_service":
				hasTerms = lnk.URL != ""
			}
		}
		if !hasPrivacy || !hasTerms {
			t.Fatalf("missing required link types in %+v", chk.Links)
		}
	})

	t.Run("discounts carry path and accept path-only allocations", func(t *testing.T) {
		status, data := doRawREST(t, httpClient, http.MethodPost, base+"/checkout-sessions", ucpAgent, `{
			"line_items": [{"item": {"id": "sku_espresso"}, "quantity": 1}],
			"discounts": {"codes": ["SAVE10"]}
		}`)
		if status != http.StatusCreated {
			t.Fatalf("POST /checkout-sessions discount status=%d body=%s", status, data)
		}
		var chk schema.Checkout
		if err := json.Unmarshal(data, &chk); err != nil {
			t.Fatalf("unmarshal chk: %v", err)
		}
		if chk.Discounts == nil || len(chk.Discounts.Applied) != 1 || len(chk.Discounts.Applied[0].Allocations) != 1 {
			t.Fatalf("unexpected discounts: %+v", chk.Discounts)
		}
		if chk.Discounts.Applied[0].Allocations[0].Path != "$.line_items[0]" {
			t.Fatalf("allocation path = %q, want $.line_items[0]", chk.Discounts.Applied[0].Allocations[0].Path)
		}
		// Client-supplied applied allocation with path only must pass validation.
		status, data = doRawREST(t, httpClient, http.MethodPut, base+"/checkout-sessions/"+chk.ID, ucpAgent, `{
			"discounts": {
				"codes": ["SAVE10"],
				"applied": [{"title": "Client Claim", "amount": 999, "allocations": [{"path": "$.line_items[0]", "amount": 999}]}]
			}
		}`)
		if status != http.StatusOK {
			t.Fatalf("PUT discount path-only status=%d body=%s", status, data)
		}
	})

	t.Run("complete idempotency, credential stripping, order expectation destination, and cancel completed", func(t *testing.T) {
		status, data := doRawREST(t, httpClient, http.MethodPost, base+"/checkout-sessions", ucpAgent, `{
			"line_items": [{"item": {"id": "sku_espresso"}, "quantity": 1}]
		}`)
		if status != http.StatusCreated {
			t.Fatalf("create status=%d body=%s", status, data)
		}
		var chk schema.Checkout
		if err := json.Unmarshal(data, &chk); err != nil {
			t.Fatalf("unmarshal chk: %v", err)
		}
		completeBody := `{"payment":{"instruments":[{"id":"instr_1","handler_id":"card","type":"card","credential":{"type":"token","token":"tok_ok_visa"}}]}}`
		status, data = doRawREST(t, httpClient, http.MethodPost, base+"/checkout-sessions/"+chk.ID+"/complete", ucpAgent, completeBody)
		if status != http.StatusOK {
			t.Fatalf("complete status=%d body=%s", status, data)
		}
		var done1 schema.Checkout
		if err := json.Unmarshal(data, &done1); err != nil {
			t.Fatalf("unmarshal done1: %v", err)
		}
		if done1.Status != "completed" || done1.Order == nil {
			t.Fatalf("unexpected completed checkout: %s", data)
		}
		if len(done1.Payment.Instruments) > 0 && (len(done1.Payment.Instruments[0].Credential) > 0 || done1.Payment.Instruments[0].Token != "") {
			t.Fatalf("credential echoed in CompleteCheckout response: %s", data)
		}
		if done1.Order.Fulfillment == nil || len(done1.Order.Fulfillment.Expectations) == 0 || done1.Order.Fulfillment.Expectations[0].Destination == nil {
			t.Fatalf("order fulfillment expectation missing destination: %+v", done1.Order.Fulfillment)
		}

		// Second completion must be idempotent and return the same order ID.
		status, data = doRawREST(t, httpClient, http.MethodPost, base+"/checkout-sessions/"+chk.ID+"/complete", ucpAgent, completeBody)
		if status != http.StatusOK {
			t.Fatalf("second complete status=%d body=%s", status, data)
		}
		var done2 schema.Checkout
		if err := json.Unmarshal(data, &done2); err != nil {
			t.Fatalf("unmarshal done2: %v", err)
		}
		if done2.OrderID != done1.OrderID {
			t.Fatalf("second completion placed new order %q, want %q", done2.OrderID, done1.OrderID)
		}

		// Canceling completed checkout must return 409 checkout_completed.
		status, data = doRawREST(t, httpClient, http.MethodPost, base+"/checkout-sessions/"+chk.ID+"/cancel", ucpAgent, "")
		if status != http.StatusConflict {
			t.Fatalf("cancel completed status=%d want 409 body=%s", status, data)
		}
	})

	t.Run("unsupported version returns 422 version_unsupported", func(t *testing.T) {
		rootMux.HandleFunc("GET /agent-future/.well-known/ucp", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ucp":{"version":"2099-01-01","services":{},"capabilities":{},"payment_handlers":{}}}`))
		})
		status, data := doRawREST(t, httpClient, http.MethodPost, base+"/checkout-sessions", `profile="https://agent.example/agent-future/.well-known/ucp"`, `{
			"line_items": [{"item": {"id": "sku_espresso"}, "quantity": 1}]
		}`)
		if status != http.StatusUnprocessableEntity {
			t.Fatalf("unsupported version status=%d want 422 body=%s", status, data)
		}
		var errBody struct {
			Code    string `json:"code"`
			Message string `json:"message"`
			Content string `json:"content"`
		}
		if err := json.Unmarshal(data, &errBody); err != nil || errBody.Code != "version_unsupported" {
			t.Fatalf("unsupported version body=%s want code=version_unsupported", data)
		}
		if errBody.Content == "" || errBody.Content != errBody.Message {
			t.Fatalf("unsupported version content=%q message=%q, want non-empty content == message", errBody.Content, errBody.Message)
		}
	})

	t.Run("default server still rejects explicit raw PAN card credential with 400", func(t *testing.T) {
		status, data := doRawREST(t, httpClient, http.MethodPost, base+"/checkout-sessions", ucpAgent, `{
			"line_items": [{"item": {"id": "sku_espresso"}, "quantity": 1}]
		}`)
		if status != http.StatusCreated {
			t.Fatalf("create status=%d body=%s", status, data)
		}
		var chk schema.Checkout
		if err := json.Unmarshal(data, &chk); err != nil {
			t.Fatalf("unmarshal chk: %v", err)
		}
		status, data = doRawREST(t, httpClient, http.MethodPost, base+"/checkout-sessions/"+chk.ID+"/complete", ucpAgent, `{
			"payment": {
				"instruments": [{
					"id": "instr_card",
					"handler_id": "mock_payment_handler",
					"type": "card",
					"credential": {
						"type": "card",
						"card_number_type": "fpan",
						"number": "4242424242424242",
						"expiry_month": 12,
						"expiry_year": 2030,
						"cvc": "123",
						"name": "John Doe"
					}
				}]
			}
		}`)
		if status != http.StatusBadRequest {
			t.Fatalf("default server card credential status=%d want 400 body=%s", status, data)
		}
	})

	t.Run("structured fulfillment persists selected option title in order expectation", func(t *testing.T) {
		status, data := doRawREST(t, httpClient, http.MethodPost, base+"/checkout-sessions", ucpAgent, `{
			"line_items": [{"item": {"id": "sku_espresso"}, "quantity": 1}],
			"fulfillment": {
				"methods": [{
					"type": "shipping",
					"destinations": [{"id": "addr_1", "street_address": "100 Mercer St", "address_locality": "New York", "address_region": "NY", "postal_code": "10012", "address_country": "US"}],
					"selected_destination_id": "addr_1"
				}]
			}
		}`)
		if status != http.StatusCreated {
			t.Fatalf("create status=%d body=%s", status, data)
		}
		var chk schema.Checkout
		if err := json.Unmarshal(data, &chk); err != nil {
			t.Fatalf("unmarshal chk: %v", err)
		}
		status, data = doRawREST(t, httpClient, http.MethodPost, base+"/checkout-sessions/"+chk.ID+"/complete", ucpAgent, `{
			"payment": {"instruments": [{"id": "instr_1", "handler_id": "card", "type": "card", "credential": {"type": "token", "token": "tok_ok_visa"}}]}
		}`)
		if status != http.StatusOK {
			t.Fatalf("complete status=%d body=%s", status, data)
		}
		var done schema.Checkout
		if err := json.Unmarshal(data, &done); err != nil {
			t.Fatalf("unmarshal done: %v", err)
		}
		if done.Order == nil || done.Order.Fulfillment == nil || len(done.Order.Fulfillment.Expectations) == 0 {
			t.Fatalf("missing order fulfillment expectations: %s", data)
		}
		if got := done.Order.Fulfillment.Expectations[0].Description; got != "Standard Ground" {
			t.Fatalf("expectation description = %q, want %q", got, "Standard Ground")
		}
	})

	t.Run("invalid and malformed order adjustments return 422", func(t *testing.T) {
		status, data := doRawREST(t, httpClient, http.MethodPost, base+"/checkout-sessions", ucpAgent, `{
			"line_items": [{"item": {"id": "sku_espresso"}, "quantity": 1}]
		}`)
		if status != http.StatusCreated {
			t.Fatalf("create status=%d body=%s", status, data)
		}
		var chk schema.Checkout
		if err := json.Unmarshal(data, &chk); err != nil {
			t.Fatalf("unmarshal chk: %v", err)
		}
		status, data = doRawREST(t, httpClient, http.MethodPost, base+"/checkout-sessions/"+chk.ID+"/complete", ucpAgent, `{
			"payment": {"instruments": [{"id": "instr_1", "handler_id": "card", "type": "card", "credential": {"type": "token", "token": "tok_ok_visa"}}]}
		}`)
		if status != http.StatusOK {
			t.Fatalf("complete status=%d body=%s", status, data)
		}
		var done schema.Checkout
		if err := json.Unmarshal(data, &done); err != nil {
			t.Fatalf("unmarshal done: %v", err)
		}
		if done.Order == nil || done.Order.ID == "" {
			t.Fatalf("missing order id: %s", data)
		}

		// Invalid adjustment status + integer amount.
		badAdj := *done.Order
		badAdj.UCP = nil
		rawBad, err := json.Marshal(&badAdj)
		if err != nil {
			t.Fatalf("marshal badAdj: %v", err)
		}
		var badMap map[string]any
		if err := json.Unmarshal(rawBad, &badMap); err != nil {
			t.Fatalf("unmarshal badMap: %v", err)
		}
		badMap["adjustments"] = []map[string]any{{
			"id":          "adj_bad_1",
			"type":        "refund",
			"status":      "bogus_status",
			"occurred_at": "2026-12-28T00:00:00Z",
			"amount":      500,
		}}
		payload1, _ := json.Marshal(badMap)
		status, data = doRawREST(t, httpClient, http.MethodPut, base+"/orders/"+done.Order.ID, ucpAgent, string(payload1))
		if status != http.StatusUnprocessableEntity {
			t.Fatalf("invalid adjustment status=%d want 422 body=%s", status, data)
		}

		// Malformed non-array adjustments payload.
		badMap["adjustments"] = map[string]any{"not": "an array"}
		payload2, _ := json.Marshal(badMap)
		status, data = doRawREST(t, httpClient, http.MethodPut, base+"/orders/"+done.Order.ID, ucpAgent, string(payload2))
		if status != http.StatusUnprocessableEntity {
			t.Fatalf("malformed adjustment status=%d want 422 body=%s", status, data)
		}
	})
}
