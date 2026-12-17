package spec_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/abcubed3/ucp-ap2-go/ucp/spec"
)

func TestDefaultRegistryEmbeddedIntegrityAndVersions(t *testing.T) {
	reg := spec.DefaultRegistry()
	if reg == nil {
		t.Fatal("DefaultRegistry() returned nil")
	}
	versions := reg.SupportedVersions()
	if !slices.Equal(versions, []string{"2026-08-25"}) {
		t.Fatalf("DefaultRegistry().SupportedVersions() = %v, want [2026-08-25]", versions)
	}
	if !slices.Equal(spec.SupportedVersions(), []string{"2026-08-25"}) {
		t.Fatalf("spec.SupportedVersions() = %v, want [2026-08-25]", spec.SupportedVersions())
	}

	// Verify embedded 2026-08-25 lock.json matches on-disk files and SHA-256 digests.
	lockPath := filepath.Join("2026-08-25", "lock.json")
	lockBytes, err := os.ReadFile(lockPath)
	if err != nil {
		t.Fatalf("ReadFile(%s): %v", lockPath, err)
	}
	var parsed struct {
		Spec    string `json:"spec"`
		Version string `json:"version"`
		Files   map[string]struct {
			SHA256 string `json:"sha256"`
		} `json:"files"`
	}
	if err := json.Unmarshal(lockBytes, &parsed); err != nil {
		t.Fatalf("Unmarshal(%s): %v", lockPath, err)
	}
	if parsed.Spec != "UCP" || parsed.Version != "2026-08-25" {
		t.Fatalf("unexpected lock metadata: %+v", parsed)
	}
	if len(parsed.Files) != 16 {
		t.Fatalf("expected 16 locked entries (14 schemas + 2 OpenRPC service manifests) in lock.json, got %d", len(parsed.Files))
	}

	schemas := make(map[string][]byte, len(parsed.Files))
	services := make(map[string][]byte)
	for rel, entry := range parsed.Files {
		raw, err := os.ReadFile(filepath.Join("2026-08-25", rel))
		if err != nil {
			t.Fatalf("ReadFile(%s): %v", rel, err)
		}
		sum := sha256.Sum256(raw)
		if got := hex.EncodeToString(sum[:]); got != entry.SHA256 {
			t.Fatalf("SHA-256 mismatch for %s: got %s, want %s", rel, got, entry.SHA256)
		}
		if svcRel, isSvc := strings.CutPrefix(rel, "services/"); isSvc {
			services[svcRel] = raw
			continue
		}
		stem := strings.TrimSuffix(filepath.Base(rel), ".schema.json")
		schemas[stem] = raw
	}

	// Verify Register rejects a tampered schema checksum.
	tamperedLock := strings.Replace(string(lockBytes), parsed.Files["schemas/checkout.schema.json"].SHA256, strings.Repeat("0", 64), 1)
	r := spec.NewRegistry()
	if err := r.Register(spec.Bundle{
		Version:  "2026-08-25",
		LockJSON: []byte(tamperedLock),
		Schemas:  schemas,
		Services: services,
	}); err == nil {
		t.Fatal("expected Register with tampered schema SHA-256 to fail")
	}

	// Verify Register rejects a tampered service OpenRPC checksum or missing service file.
	tamperedSvcLock := strings.Replace(string(lockBytes), parsed.Files["services/shopping/mcp.openrpc.json"].SHA256, strings.Repeat("1", 64), 1)
	if err := r.Register(spec.Bundle{
		Version:  "2026-08-25",
		LockJSON: []byte(tamperedSvcLock),
		Schemas:  schemas,
		Services: services,
	}); err == nil {
		t.Fatal("expected Register with tampered service SHA-256 to fail")
	}
	if err := r.Register(spec.Bundle{
		Version:  "2026-08-25",
		LockJSON: lockBytes,
		Schemas:  schemas,
	}); err == nil {
		t.Fatal("expected Register missing locked service manifest to fail")
	}

	// Verify Register succeeds with valid lockfile, schemas, and services.
	if err := r.Register(spec.Bundle{
		Version:  "2026-08-25",
		LockJSON: lockBytes,
		Schemas:  schemas,
		Services: services,
	}); err != nil {
		t.Fatalf("Register(valid 2026-08-25) failed: %v", err)
	}
}

func TestValidateWirePayloadAllTenRootStems(t *testing.T) {
	reg := spec.DefaultRegistry()

	cases := []struct {
		stem    string
		valid   string
		invalid string
	}{
		{
			stem:    "cart",
			valid:   `{"id":"cart_1","status":"active","currency":"USD","line_items":[],"totals":[]}`,
			invalid: `{"id":"cart_1","status":"bogus","currency":"usd","line_items":[],"totals":[]}`,
		},
		{
			stem:    "catalog",
			valid:   `{"id":"item_1","title":"Espresso","price":{"amount":1500,"currency":"USD"}}`,
			invalid: `{"id":"","title":"Espresso","price":{"amount":-1,"currency":"USD"}}`,
		},
		{
			stem:    "checkout",
			valid:   `{"id":"chk_1","status":"ready_for_complete","currency":"USD","line_items":[],"totals":[]}`,
			invalid: `{"id":"chk_1","status":"invalid_status","currency":"USD","line_items":[],"totals":[]}`,
		},
		{
			stem:    "discount",
			valid:   `{"codes":["SAVE10"],"applied":[{"title":"10% Off","amount":100}]}`,
			invalid: `{"codes":[""]}`,
		},
		{
			stem:    "error",
			valid:   `{"code":"payment_declined","severity":"recoverable","message":"Card declined"}`,
			invalid: `{"code":"payment_declined","severity":"fatal","message":"Card declined"}`,
		},
		{
			stem:    "fulfillment",
			valid:   `{"methods":["shipping"],"options":[{"id":"std","title":"Standard","cost":{"amount":500,"currency":"USD"}}]}`,
			invalid: `{"methods":["teleport"]}`,
		},
		{
			stem:    "location",
			valid:   `{"id":"loc_1","name":"Flagship","address":{"country":"US"}}`,
			invalid: `{"id":"loc_1","name":"Flagship","address":{"country":"USA"}}`,
		},
		{
			stem:    "loyalty",
			valid:   `{"account":{"program_id":"vip","member_id":"m_1","points_balance":100}}`,
			invalid: `{"account":{"program_id":"vip"}}`,
		},
		{
			stem:    "order",
			valid:   `{"id":"ord_1","status":"confirmed","currency":"USD","line_items":[],"totals":[]}`,
			invalid: `{"id":"ord_1","status":"unknown","currency":"USD","line_items":[],"totals":[]}`,
		},
		{
			stem:    "profile",
			valid:   `{"ucp":{"version":"2026-08-25","services":{},"payment_handlers":{}}}`,
			invalid: `{"ucp":{"version":"2026-08-25","services":{}}}`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.stem, func(t *testing.T) {
			if err := reg.ValidateWirePayload("2026-08-25", tc.stem, []byte(tc.valid)); err != nil {
				t.Fatalf("ValidateWirePayload(%q, valid) unexpected error: %v", tc.stem, err)
			}
			if err := reg.ValidateWirePayload("2026-08-25", tc.stem, []byte(tc.invalid)); err == nil {
				t.Fatalf("ValidateWirePayload(%q, invalid) expected error, got nil", tc.stem)
			}
		})
	}

	// Additional canonical 2026-08-25 profile checks: reject missing services,
	// missing payment_handlers, and legacy root signing_keys/payment.
	for _, badProfile := range []struct {
		name string
		raw  string
	}{
		{"empty_ucp", `{"ucp":{}}`},
		{"missing_services", `{"ucp":{"version":"2026-08-25","payment_handlers":{}}}`},
		{"missing_payment_handlers", `{"ucp":{"version":"2026-08-25","services":{}}}`},
		{"legacy_signing_keys", `{"ucp":{"version":"2026-08-25","services":{},"payment_handlers":{}},"signing_keys":[]}`},
		{"legacy_payment", `{"ucp":{"version":"2026-08-25","services":{},"payment_handlers":{}},"payment":{"handlers":[]}}`},
	} {
		t.Run("profile_"+badProfile.name, func(t *testing.T) {
			if err := reg.ValidateWirePayload("2026-08-25", "profile", []byte(badProfile.raw)); err == nil {
				t.Fatalf("expected profile validation failure for %s", badProfile.name)
			}
		})
	}
}

func TestValidateAllThirteenOperationMappings(t *testing.T) {
	reg := spec.DefaultRegistry()
	const ver = "2026-08-25"

	validCart := `{"id":"cart_1","status":"active","currency":"USD","line_items":[],"totals":[]}`
	validCheckout := `{"id":"chk_1","status":"ready_for_complete","currency":"USD","line_items":[],"totals":[]}`
	validDecline := `{"code":"payment_declined","severity":"recoverable","message":"Card declined"}`
	validCatalogItem := `{"id":"item_1","title":"Espresso","price":{"amount":1500,"currency":"USD"}}`
	validLocation := `{"id":"loc_1","name":"Flagship","address":{"country":"US"}}`

	cases := []struct {
		op          string
		validReqs   []string
		invalidReqs []string
		validResps  []string
		invalidResp []string
	}{
		{
			op:          "search_catalog",
			validReqs:   []string{``, `{}`, `{"query":"coffee","limit":10}`},
			invalidReqs: []string{`{"limit":0}`, `not-json`},
			validResps:  []string{fmt.Sprintf(`{"items":[%s],"total":1}`, validCatalogItem)},
			invalidResp: []string{`{"total":1}`},
		},
		{
			op:          "lookup_catalog_item",
			validReqs:   []string{``, `{}`, `{"id":"item_1"}`},
			invalidReqs: []string{`{"id":""}`, `{"extra":1}`, `[]`},
			validResps:  []string{validCatalogItem},
			invalidResp: []string{`{"id":"item_1"}`},
		},
		{
			op:          "search_locations",
			validReqs:   []string{``, `{}`, `{"country":"US","limit":5}`},
			invalidReqs: []string{`{"country":"USA"}`},
			validResps:  []string{fmt.Sprintf(`{"locations":[%s]}`, validLocation)},
			invalidResp: []string{`{"next_cursor":"abc"}`},
		},
		{
			op:          "lookup_location",
			validReqs:   []string{``, `{}`, `{"id":"loc_1"}`},
			invalidReqs: []string{`{"id":123}`, `{"bad":true}`},
			validResps:  []string{validLocation},
			invalidResp: []string{`{"id":"loc_1"}`},
		},
		{
			op:          "create_cart",
			validReqs:   []string{`{"currency":"USD","line_items":[{"item":{"id":"item_1"},"quantity":1}]}`},
			invalidReqs: []string{`{}`, `{"currency":"USD","line_items":[]}`},
			validResps:  []string{validCart},
			invalidResp: []string{`{"id":"cart_1"}`},
		},
		{
			op:          "get_cart",
			validReqs:   []string{``, `{}`, `{"id":"cart_1"}`},
			invalidReqs: []string{`{"id":""}`},
			validResps:  []string{validCart},
			invalidResp: []string{`{}`},
		},
		{
			op:          "update_cart",
			validReqs:   []string{`{"line_items":[{"item":{"id":"item_1"},"quantity":2}]}`},
			invalidReqs: []string{`{"line_items":[{"item":{"id":"item_1"},"quantity":0}]}`, `not-json`},
			validResps:  []string{validCart},
			invalidResp: []string{`{"id":"cart_1"}`},
		},
		{
			op:          "cancel_cart",
			validReqs:   []string{``, `{}`, `{"id":"cart_1"}`},
			invalidReqs: []string{`{"id":""}`},
			validResps:  []string{``, validCart},
			invalidResp: []string{`{"id":"cart_1"}`},
		},
		{
			op:          "create_checkout",
			validReqs:   []string{`{"currency":"USD"}`},
			invalidReqs: []string{`{}`, `{"currency":"us"}`},
			validResps:  []string{validCheckout, validDecline},
			invalidResp: []string{`{"id":"chk_1"}`, `{"code":"bad","severity":"unknown","message":"x"}`},
		},
		{
			op:          "get_checkout",
			validReqs:   []string{``, `{}`, `{"id":"chk_1"}`},
			invalidReqs: []string{`{"id":""}`},
			validResps:  []string{validCheckout},
			invalidResp: []string{validDecline},
		},
		{
			op:          "update_checkout",
			validReqs:   []string{`{}`, `{"id":"chk_1","buyer":{"email":"ada@example.com"}}`},
			invalidReqs: []string{`{"buyer":{"email":"not-an-email"}}`},
			validResps:  []string{validCheckout, validDecline},
			invalidResp: []string{`{"id":"chk_1"}`},
		},
		{
			op:          "complete_checkout",
			validReqs:   []string{``, `{}`, `{"payment_data":{"handler_id":"ap2","type":"ap2_mandate"}}`},
			invalidReqs: []string{`{"payment_data":{"handler_id":""}}`, `not-json`},
			validResps:  []string{validCheckout, validDecline},
			invalidResp: []string{`{"id":"chk_1"}`},
		},
		{
			op:          "cancel_checkout",
			validReqs:   []string{``, `{}`, `{"id":"chk_1"}`},
			invalidReqs: []string{`{"id":""}`},
			validResps:  []string{validCheckout},
			invalidResp: []string{validDecline},
		},
	}

	for _, tc := range cases {
		t.Run(tc.op, func(t *testing.T) {
			for _, req := range tc.validReqs {
				if err := reg.ValidateOperationRequest(ver, tc.op, []byte(req)); err != nil {
					t.Fatalf("ValidateOperationRequest(%q, %s) unexpected error: %v", tc.op, req, err)
				}
			}
			for _, req := range tc.invalidReqs {
				if err := reg.ValidateOperationRequest(ver, tc.op, []byte(req)); err == nil {
					t.Fatalf("ValidateOperationRequest(%q, %s) expected error, got nil", tc.op, req)
				}
			}
			for _, resp := range tc.validResps {
				if err := reg.ValidateOperationResponse(ver, tc.op, []byte(resp)); err != nil {
					t.Fatalf("ValidateOperationResponse(%q, %s) unexpected error: %v", tc.op, resp, err)
				}
			}
			for _, resp := range tc.invalidResp {
				if err := reg.ValidateOperationResponse(ver, tc.op, []byte(resp)); err == nil {
					t.Fatalf("ValidateOperationResponse(%q, %s) expected error, got nil", tc.op, resp)
				}
			}
		})
	}
}

func TestRegistryConcurrentMultiVersionAndRejections(t *testing.T) {
	reg := spec.NewRegistry()

	// Pre-register 2026-08-25 from disk.
	baseRaw, err := os.ReadFile(filepath.Join("2026-08-25", "schemas", "checkout.schema.json"))
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if err := reg.Register(spec.Bundle{
		Version: "2026-08-25",
		Schemas: map[string][]byte{"checkout": baseRaw},
	}); err != nil {
		t.Fatalf("Register(2026-08-25): %v", err)
	}

	// Synthetic second UCP version (2026-11-15) adding an optional "channel" field and new status.
	v2Checkout := []byte(`{
		"$schema": "https://json-schema.org/draft/2020-12/schema",
		"type": "object",
		"required": ["id", "status", "currency", "channel"],
		"properties": {
			"id": { "type": "string", "minLength": 1 },
			"status": { "type": "string", "enum": ["ready_for_complete", "completed", "pending_review"] },
			"currency": { "type": "string", "pattern": "^[A-Z]{3}$" },
			"channel": { "type": "string", "minLength": 1 }
		}
	}`)
	v2Sum := sha256.Sum256(v2Checkout)
	v2Lock := fmt.Sprintf(`{"spec":"UCP","version":"2026-11-15","files":{"schemas/checkout.schema.json":{"sha256":%q}}}`, hex.EncodeToString(v2Sum[:]))

	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			if id%2 == 0 {
				if err := reg.Register(spec.Bundle{
					Version:  "2026-11-15",
					LockJSON: []byte(v2Lock),
					Schemas:  map[string][]byte{"checkout": v2Checkout},
				}); err != nil {
					t.Errorf("concurrent Register(2026-11-15): %v", err)
				}
			}
			_ = reg.SupportedVersions()
			if err := reg.ValidateWirePayload("2026-08-25", "checkout", []byte(`{"id":"c1","status":"ready_for_complete","currency":"USD","line_items":[],"totals":[]}`)); err != nil {
				t.Errorf("concurrent ValidateWirePayload(2026-08-25): %v", err)
			}
		}(i)
	}
	wg.Wait()

	if !slices.Equal(reg.SupportedVersions(), []string{"2026-08-25", "2026-11-15"}) {
		t.Fatalf("SupportedVersions() = %v, want [2026-08-25 2026-11-15]", reg.SupportedVersions())
	}

	if err := reg.ValidateWirePayload("2026-11-15", "checkout", []byte(`{"id":"c2","status":"pending_review","currency":"USD","channel":"voice"}`)); err != nil {
		t.Fatalf("ValidateWirePayload(2026-11-15, valid): %v", err)
	}
	if err := reg.ValidateWirePayload("2026-11-15", "checkout", []byte(`{"id":"c2","status":"pending_review","currency":"USD"}`)); err == nil {
		t.Fatal("expected 2026-11-15 to reject missing required channel")
	}

	// Reject unknown versions, schemas, pointers, operations, and malformed JSON.
	if err := reg.ValidateWirePayload("2099-01-01", "checkout", []byte(`{}`)); err == nil {
		t.Fatal("expected unknown version error")
	}
	if err := reg.ValidateOperationRequest("2099-01-01", "search_catalog", nil); err == nil {
		t.Fatal("expected unknown version error on ValidateOperationRequest")
	}
	if err := reg.ValidateOperationResponse("2099-01-01", "cancel_cart", nil); err == nil {
		t.Fatal("expected unknown version error on ValidateOperationResponse")
	}
	if err := reg.ValidateWirePayload("2026-08-25", "nonexistent", []byte(`{}`)); err == nil {
		t.Fatal("expected unknown schema stem error")
	}
	if err := reg.ValidateWirePayload("2026-08-25", "checkout#/$defs/MissingDef", []byte(`{}`)); err == nil {
		t.Fatal("expected missing $defs error")
	}
	if err := reg.ValidateOperationRequest("2026-08-25", "unknown_op", []byte(`{}`)); err == nil {
		t.Fatal("expected unknown operation error on request")
	}
	if err := reg.ValidateOperationResponse("2026-08-25", "unknown_op", []byte(`{}`)); err == nil {
		t.Fatal("expected unknown operation error on response")
	}
	if err := reg.ValidateWirePayload("2026-08-25", "checkout", []byte(`{not-json`)); err == nil {
		t.Fatal("expected invalid JSON error")
	}
}

func TestValidateOrderOperationsAndCustomDeclarativeBundle(t *testing.T) {
	reg := spec.DefaultRegistry()
	const ver = "2026-08-25"

	validOrder := `{"id":"ord_1","status":"confirmed","currency":"USD","line_items":[],"totals":[]}`
	validDecline := `{"code":"order_not_cancelable","severity":"recoverable","message":"Order already shipped"}`
	invalidOrder := `{"id":"ord_1","status":"bogus","currency":"USD","line_items":[],"totals":[]}`

	// get_order
	for _, req := range []string{``, `{}`, `{"id":"ord_1"}`} {
		if err := reg.ValidateOperationRequest(ver, "get_order", []byte(req)); err != nil {
			t.Fatalf("get_order valid request %s failed: %v", req, err)
		}
	}
	if err := reg.ValidateOperationRequest(ver, "get_order", []byte(`{"id":""}`)); err == nil {
		t.Fatal("get_order empty id should fail")
	}
	if err := reg.ValidateOperationResponse(ver, "get_order", []byte(validOrder)); err != nil {
		t.Fatalf("get_order valid response failed: %v", err)
	}
	if err := reg.ValidateOperationResponse(ver, "get_order", []byte(invalidOrder)); err == nil {
		t.Fatal("get_order invalid response should fail")
	}

	// cancel_order accepts either order or recoverable error
	if err := reg.ValidateOperationRequest(ver, "cancel_order", []byte(`{"id":"ord_1"}`)); err != nil {
		t.Fatalf("cancel_order valid request failed: %v", err)
	}
	if err := reg.ValidateOperationResponse(ver, "cancel_order", []byte(validOrder)); err != nil {
		t.Fatalf("cancel_order valid order response failed: %v", err)
	}
	if err := reg.ValidateOperationResponse(ver, "cancel_order", []byte(validDecline)); err != nil {
		t.Fatalf("cancel_order valid decline response failed: %v", err)
	}
	if err := reg.ValidateOperationResponse(ver, "cancel_order", []byte(invalidOrder)); err == nil {
		t.Fatal("cancel_order invalid response should fail")
	}

	// Register a synthetic multi-file 2026-10-01 bundle with cross-document $ref and custom operations.json
	customReg := spec.NewRegistry()
	err := customReg.Register(spec.Bundle{
		Version: "2026-10-01",
		OperationsJSON: []byte(`{
			"version": "2026-10-01",
			"operations": {
				"create_subscription": {
					"request": { "schema": "subscription#/$defs/CreateRequest" },
					"response": { "schema": "subscription" }
				}
			}
		}`),
		Schemas: map[string][]byte{
			"money": []byte(`{
				"$schema": "https://json-schema.org/draft/2020-12/schema",
				"$id": "https://ucp.dev/2026-10-01/schemas/money.schema.json",
				"type": "object",
				"required": ["amount", "currency"],
				"properties": {
					"amount": { "type": "integer", "minimum": 0 },
					"currency": { "type": "string", "pattern": "^[A-Z]{3}$" }
				},
				"additionalProperties": false
			}`),
			"subscription": []byte(`{
				"$schema": "https://json-schema.org/draft/2020-12/schema",
				"$id": "https://ucp.dev/2026-10-01/schemas/subscription.schema.json",
				"type": "object",
				"required": ["id", "price"],
				"properties": {
					"id": { "type": "string", "minLength": 1 },
					"price": { "$ref": "money.schema.json" }
				},
				"$defs": {
					"CreateRequest": {
						"type": "object",
						"required": ["plan_id", "price"],
						"properties": {
							"plan_id": { "type": "string", "minLength": 1 },
							"price": { "$ref": "https://ucp.dev/2026-10-01/schemas/money.schema.json" }
						}
					}
				}
			}`),
		},
	})
	if err != nil {
		t.Fatalf("Register(2026-10-01): %v", err)
	}
	if err := customReg.ValidateOperationRequest("2026-10-01", "create_subscription", []byte(`{"plan_id":"pro","price":{"amount":999,"currency":"USD"}}`)); err != nil {
		t.Fatalf("custom create_subscription valid request failed: %v", err)
	}
	if err := customReg.ValidateOperationRequest("2026-10-01", "create_subscription", []byte(`{"plan_id":"pro","price":{"amount":-1,"currency":"USD"}}`)); err == nil {
		t.Fatal("custom create_subscription invalid request should fail")
	}
	if err := customReg.ValidateOperationResponse("2026-10-01", "create_subscription", []byte(`{"id":"sub_1","price":{"amount":999,"currency":"USD"}}`)); err != nil {
		t.Fatalf("custom create_subscription valid response failed: %v", err)
	}
}

func TestSignalsArbitraryReverseDNSKeysAndActionsValidation(t *testing.T) {
	reg := spec.DefaultRegistry()
	const ver = spec.BuiltinVersion20260825

	createReq := []byte(`{
		"currency": "USD",
		"line_items": [{"item": {"id": "sku_espresso"}, "quantity": 2}],
		"signals": {
			"dev.ucp.buyer_ip": "203.0.113.10",
			"dev.ucp.device_type": "mobile",
			"com.vendor.custom_risk": {"score": 9, "tier": "low"},
			"org.example.flags": ["fast_checkout", "trusted"]
		}
	}`)
	if err := reg.ValidateOperationRequest(ver, "create_checkout", createReq); err != nil {
		t.Fatalf("create_checkout with arbitrary reverse-DNS signals failed: %v", err)
	}

	updateReq := []byte(`{
		"signals": {
			"com.vendor.custom_risk": {"score": 15}
		}
	}`)
	if err := reg.ValidateOperationRequest(ver, "update_checkout", updateReq); err != nil {
		t.Fatalf("update_checkout with arbitrary reverse-DNS signals failed: %v", err)
	}

	completeReq := []byte(`{
		"payment_data": {"handler_id": "card", "type": "card", "token": "tok_ok"},
		"signals": {
			"dev.ucp.buyer_ip": "2001:db8::1",
			"com.vendor.custom_risk": true
		}
	}`)
	if err := reg.ValidateOperationRequest(ver, "complete_checkout", completeReq); err != nil {
		t.Fatalf("complete_checkout with arbitrary reverse-DNS signals failed: %v", err)
	}

	// Non-object signals must still be rejected.
	if err := reg.ValidateOperationRequest(ver, "create_checkout", []byte(`{"currency":"USD","signals":["not-an-object"]}`)); err == nil {
		t.Fatal("expected create_checkout with array signals to fail validation")
	}

	// Checkout response with nested line_items[].item, actions[], and messages[].presentation.
	checkoutResp := []byte(`{
		"id": "chk_1",
		"status": "requires_escalation",
		"currency": "USD",
		"line_items": [{
			"id": "li_1",
			"item": {"id": "sku_espresso", "title": "Single Origin Espresso", "price": 1850, "image_url": "https://merchant.example/images/espresso.jpg"},
			"quantity": 2,
			"totals": [{"type": "subtotal", "amount": 3700}, {"type": "total", "amount": 3700}]
		}],
		"totals": [{"type": "total", "amount": 3700}],
		"messages": [{
			"type": "info",
			"code": "fee_disclosure",
			"presentation": "disclosure",
			"message": "Includes local delivery fee.",
			"path": "$.line_items[0]"
		}],
		"actions": {
			"dev.ucp.common.payment.three_ds_challenge": [{
				"id": "act_1",
				"config": {
					"payment_instrument_id": "pm_1",
					"url": "https://merchant.example/3ds/act_1"
				}
			}]
		}
	}`)
	if err := reg.ValidateOperationResponse(ver, "create_checkout", checkoutResp); err != nil {
		t.Fatalf("create_checkout response with nested item, messages, actions failed: %v", err)
	}

	// Malformed RFC 9535 messages[].path must be rejected by raw-wire validation
	// (format "jsonpath"), matching typed CheckoutMessage.Validate().
	badPathResp := bytes.Replace(checkoutResp, []byte(`"path": "$.line_items[0]"`), []byte(`"path": "not-jsonpath"`), 1)
	if bytes.Equal(badPathResp, checkoutResp) {
		t.Fatal("test setup: failed to substitute messages[].path")
	}
	if err := reg.ValidateOperationResponse(ver, "create_checkout", badPathResp); err == nil {
		t.Fatal("expected malformed messages[].path to fail raw-wire jsonpath format validation")
	}
	if err := reg.ValidateWirePayload(ver, "checkout", badPathResp); err == nil {
		t.Fatal("expected malformed messages[].path to fail ValidateWirePayload(checkout)")
	}

	// Legacy flat item_id without nested item must be rejected on 2026-08-25 requests.
	if err := reg.ValidateOperationRequest(ver, "create_cart", []byte(`{"currency":"USD","line_items":[{"item_id":"sku_espresso","quantity":1}]}`)); err == nil {
		t.Fatal("expected flat line_items[].item_id request to fail 2026-08-25 schema validation")
	}
}

func TestPaymentAuthenticationAndAP2DirectionalSchemas(t *testing.T) {
	reg := spec.DefaultRegistry()
	const ver = spec.BuiltinVersion20260825

	badActionsReq := []byte(`{
		"currency": "USD",
		"actions": {
			"dev.ucp.common.payment.three_ds_challenge": [{
				"id": "act_1",
				"config": {"payment_instrument_id": "pm_1", "url": "https://merchant.example/3ds"}
			}]
		}
	}`)
	for _, op := range []string{"create_checkout", "update_checkout", "complete_checkout"} {
		if err := reg.ValidateOperationRequest(ver, op, badActionsReq); err == nil {
			t.Fatalf("expected %s request with client-supplied actions to fail validation", op)
		}
		if err := reg.ValidateSessionOperationRequest(ver, op, []string{"dev.ucp.common.payment.authentication"}, badActionsReq); err == nil {
			t.Fatalf("expected session %s (payment.authentication) with client-supplied actions to fail validation", op)
		}
		if err := reg.ValidateSessionOperationRequest(ver, op, []string{"dev.ucp.common.payment.authentication", "dev.ucp.lodging.booking"}, badActionsReq); err == nil {
			t.Fatalf("expected lodging session %s with client-supplied actions to fail validation", op)
		}
		if err := reg.ValidateSessionOperationRequest(spec.BuiltinVersionDraft, op, []string{"dev.ucp.food.checkout", "dev.ucp.common.payment.authentication"}, badActionsReq); err == nil {
			t.Fatalf("expected food draft session %s with client-supplied actions to fail validation", op)
		}
	}

	// Response with payment_authentication actions map (both DDC and 3DS challenge) validates cleanly.
	ddcResp := []byte(`{
		"id": "chk_ddc",
		"status": "incomplete",
		"currency": "USD",
		"line_items": [{"id": "li_1", "item": {"id": "sku_1", "title": "Item", "price": 1000}, "quantity": 1, "totals": [{"type": "total", "amount": 1000}]}],
		"totals": [{"type": "total", "amount": 1000}],
		"actions": {
			"dev.ucp.common.payment.device_data_collection": [{
				"id": "act_ddc_1",
				"config": {"payment_instrument_id": "pm_1", "url": "https://merchant.example/ddc"}
			}]
		}
	}`)
	if err := reg.ValidateSessionOperationResponse(ver, "create_checkout", []string{"dev.ucp.common.payment.authentication"}, ddcResp); err != nil {
		t.Fatalf("create_checkout DDC response failed: %v", err)
	}

	// AP2 create/update reject client ap2 envelope; complete requires ap2.checkout_mandate and rejects ap2.merchant_authorization.
	ap2Exts := []string{"dev.ucp.common.payment.ap2_mandate"}
	for _, op := range []string{"create_checkout", "update_checkout"} {
		badAP2 := []byte(`{"currency":"USD","ap2":{"checkout_mandate":"eyJhbGciOiJFUzI1NiJ9.e30.c2ln~disp~hdr.pay.sig"}}`)
		if err := reg.ValidateSessionOperationRequest(ver, op, ap2Exts, badAP2); err == nil {
			t.Fatalf("expected %s with ap2 envelope to fail validation", op)
		}
	}
	ap2Req := []byte(`{
		"payment_data": {"handler_id": "card", "type": "card", "token": "tok_1"},
		"ap2": {"checkout_mandate": "eyJhbGciOiJFUzI1NiJ9.e30.c2ln~disp~hdr.pay.sig"}
	}`)
	if err := reg.ValidateSessionOperationRequest(ver, "complete_checkout", ap2Exts, ap2Req); err != nil {
		t.Fatalf("complete_checkout AP2 request failed: %v", err)
	}
	missingMandateReq := []byte(`{"payment_data": {"handler_id": "card", "type": "card", "token": "tok_1"}}`)
	if err := reg.ValidateSessionOperationRequest(ver, "complete_checkout", ap2Exts, missingMandateReq); err == nil {
		t.Fatal("expected complete_checkout AP2 request without ap2.checkout_mandate to fail validation")
	}
	badAP2Req := []byte(`{
		"payment_data": {"handler_id": "card", "type": "card", "token": "tok_1"},
		"ap2": {"merchant_authorization": "eyJhbGciOiJFUzI1NiJ9..c2ln"}
	}`)
	if err := reg.ValidateSessionOperationRequest(ver, "complete_checkout", ap2Exts, badAP2Req); err == nil {
		t.Fatal("expected complete_checkout request with merchant_authorization to fail validation")
	}

	// AP2 checkout response accepts merchant_authorization and rejects checkout_mandate.
	ap2Resp := []byte(`{
		"id": "chk_ap2",
		"status": "completed",
		"currency": "USD",
		"line_items": [{"id": "li_1", "item": {"id": "sku_1", "title": "Item", "price": 1000}, "quantity": 1, "totals": [{"type": "total", "amount": 1000}]}],
		"totals": [{"type": "total", "amount": 1000}],
		"ap2": {"merchant_authorization": "eyJhbGciOiJFUzI1NiJ9..c2ln"}
	}`)
	if err := reg.ValidateSessionOperationResponse(ver, "complete_checkout", ap2Exts, ap2Resp); err != nil {
		t.Fatalf("complete_checkout AP2 response failed: %v", err)
	}
	badAP2Resp := []byte(`{
		"id": "chk_ap2",
		"status": "completed",
		"currency": "USD",
		"line_items": [{"id": "li_1", "item": {"id": "sku_1", "title": "Item", "price": 1000}, "quantity": 1, "totals": [{"type": "total", "amount": 1000}]}],
		"totals": [{"type": "total", "amount": 1000}],
		"ap2": {"checkout_mandate": "eyJhbGciOiJFUzI1NiJ9.e30.c2ln~disp~hdr.pay.sig"}
	}`)
	if err := reg.ValidateSessionOperationResponse(ver, "complete_checkout", ap2Exts, badAP2Resp); err == nil {
		t.Fatal("expected complete_checkout response with checkout_mandate to fail validation")
	}
}
