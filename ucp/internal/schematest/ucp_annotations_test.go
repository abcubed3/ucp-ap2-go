package schematest

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestResolveDirectionalSchemaVisibilityAndOperations(t *testing.T) {
	bundle, err := CompileBundle(map[string][]byte{
		"shopping/checkout": []byte(`{
			"$schema": "https://json-schema.org/draft/2020-12/schema",
			"$id": "https://ucp.dev/2026-08-25/schemas/shopping/checkout.json",
			"type": "object",
			"additionalProperties": false,
			"required": ["id", "currency", "status"],
			"dependentRequired": {
				"id": ["status"],
				"currency": ["id"]
			},
			"properties": {
				"id": {
					"type": "string",
					"minLength": 1,
					"ucp_request": "omit",
					"ucp_response": "required"
				},
				"status": {
					"type": "string",
					"enum": ["incomplete", "ready_for_complete", "completed"],
					"ucp_request": "omit",
					"ucp_response": "required"
				},
				"currency": {
					"type": "string",
					"pattern": "^[A-Z]{3}$",
					"ucp_request": {
						"create_checkout": "required",
						"update_checkout": "optional",
						"*": "omit"
					},
					"ucp_response": "required"
				},
				"buyer_note": {
					"type": "string",
					"ucp_request": {
						"create": "optional",
						"update": "required",
						"default": "omit"
					},
					"ucp_response": "optional"
				},
				"server_token": {
					"type": "string",
					"ucp_request": "omit",
					"ucp_response": "optional"
				},
				"ucp_custom": {
					"type": "string",
					"ucp_request": "optional",
					"ucp_response": "optional"
				}
			}
		}`),
	})
	if err != nil {
		t.Fatalf("CompileBundle: %v", err)
	}

	// 1. create_checkout request: id/status/server_token omitted, currency required, buyer_note optional.
	createReq, err := ResolveDirectionalSchema(bundle, "shopping/checkout", DirectionRequest, "create_checkout")
	if err != nil {
		t.Fatalf("ResolveDirectionalSchema(create_checkout request): %v", err)
	}
	if err := createReq.ValidateJSON([]byte(`{"currency":"USD"}`)); err != nil {
		t.Fatalf("create_checkout valid payload failed: %v", err)
	}
	if err := createReq.ValidateJSON([]byte(`{"currency":"USD","buyer_note":"leave at door","ucp_custom":"ok"}`)); err != nil {
		t.Fatalf("create_checkout valid payload with optional fields failed: %v", err)
	}
	for _, tc := range []struct {
		name string
		body string
	}{
		{"missing required currency", `{}`},
		{"omitted id rejected by additionalProperties:false", `{"id":"chk_1","currency":"USD"}`},
		{"omitted status rejected", `{"status":"completed","currency":"USD"}`},
		{"omitted server_token rejected", `{"currency":"USD","server_token":"tok"}`},
		{"bad currency pattern still enforced", `{"currency":"usd"}`},
	} {
		t.Run("create_req/"+tc.name, func(t *testing.T) {
			if err := createReq.ValidateJSON([]byte(tc.body)); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.body)
			}
		})
	}

	// Verify ucp_* schema keywords were stripped while literal property "ucp_custom" was preserved.
	resolvedJSON, err := createReq.MarshalRootJSON()
	if err != nil {
		t.Fatalf("MarshalRootJSON: %v", err)
	}
	if strings.Contains(string(resolvedJSON), `"ucp_request"`) || strings.Contains(string(resolvedJSON), `"ucp_response"`) {
		t.Fatalf("resolved schema still contains ucp_* metadata keywords: %s", resolvedJSON)
	}
	if !strings.Contains(string(resolvedJSON), `"ucp_custom"`) {
		t.Fatalf("resolved schema stripped literal property ucp_custom: %s", resolvedJSON)
	}

	// 2. update_checkout request: currency optional (overrides base required!), buyer_note required via verb "update".
	updateReq, err := ResolveDirectionalSchema(bundle, "shopping/checkout", DirectionRequest, "update_checkout")
	if err != nil {
		t.Fatalf("ResolveDirectionalSchema(update_checkout request): %v", err)
	}
	if err := updateReq.ValidateJSON([]byte(`{"buyer_note":"updated note"}`)); err != nil {
		t.Fatalf("update_checkout valid payload without currency failed: %v", err)
	}
	if err := updateReq.ValidateJSON([]byte(`{"currency":"USD"}`)); err == nil {
		t.Fatal("update_checkout should require buyer_note via verb map entry")
	}
	if err := updateReq.ValidateJSON([]byte(`{"id":"chk_1","buyer_note":"x"}`)); err == nil {
		t.Fatal("update_checkout should reject omitted id")
	}

	// 3. complete_checkout request: currency falls back to "*" -> omit, buyer_note falls back to "default" -> omit.
	completeReq, err := ResolveDirectionalSchema(bundle, "shopping/checkout", DirectionRequest, "complete_checkout")
	if err != nil {
		t.Fatalf("ResolveDirectionalSchema(complete_checkout request): %v", err)
	}
	if err := completeReq.ValidateJSON([]byte(`{}`)); err != nil {
		t.Fatalf("complete_checkout empty payload failed: %v", err)
	}
	if err := completeReq.ValidateJSON([]byte(`{"currency":"USD"}`)); err == nil {
		t.Fatal("complete_checkout should omit currency via '*' fallback")
	}
	if err := completeReq.ValidateJSON([]byte(`{"buyer_note":"hi"}`)); err == nil {
		t.Fatal("complete_checkout should omit buyer_note via 'default' fallback")
	}

	// 4. Response direction: id, status, currency required; server_token & buyer_note optional.
	respSchema, err := ResolveDirectionalSchema(bundle, "shopping/checkout", DirectionResponse, "create_checkout")
	if err != nil {
		t.Fatalf("ResolveDirectionalSchema(response): %v", err)
	}
	if err := respSchema.ValidateJSON([]byte(`{"id":"chk_1","status":"ready_for_complete","currency":"USD","server_token":"srv_1"}`)); err != nil {
		t.Fatalf("response valid payload failed: %v", err)
	}
	if err := respSchema.ValidateJSON([]byte(`{"status":"ready_for_complete","currency":"USD"}`)); err == nil {
		t.Fatal("response should require id")
	}

	// 5. Verify original bundle was NOT mutated (source still contains ucp_request).
	orig, ok := bundle.Schema("shopping/checkout")
	if !ok {
		t.Fatal("original schema missing from bundle")
	}
	origBytes, err := json.Marshal(orig.root)
	if err != nil {
		t.Fatalf("json.Marshal(orig): %v", err)
	}
	if !strings.Contains(string(origBytes), `"ucp_request"`) {
		t.Fatal("ResolveDirectionalSchema mutated original compiled bundle")
	}
}

func TestResolveDirectionalSchemaNestedRelativeRefsAndCycles(t *testing.T) {
	bundle, err := CompileBundle(map[string][]byte{
		"common/money": []byte(`{
			"$schema": "https://json-schema.org/draft/2020-12/schema",
			"type": "object",
			"additionalProperties": false,
			"required": ["amount", "currency"],
			"properties": {
				"amount": { "type": "integer", "minimum": 0 },
				"currency": { "type": "string", "pattern": "^[A-Z]{3}$" }
			}
		}`),
		"shopping/types/total": []byte(`{
			"$schema": "https://json-schema.org/draft/2020-12/schema",
			"ucp_request": "omit",
			"type": "object",
			"additionalProperties": false,
			"required": ["type", "price"],
			"properties": {
				"type": { "type": "string" },
				"price": { "$ref": "../../common/money.json" }
			}
		}`),
		"shopping/types/category": []byte(`{
			"$schema": "https://json-schema.org/draft/2020-12/schema",
			"type": "object",
			"additionalProperties": false,
			"required": ["id", "name"],
			"properties": {
				"id": { "type": "string", "ucp_request": "omit", "ucp_response": "required" },
				"name": { "type": "string", "ucp_request": "required", "ucp_response": "required" },
				"children": {
					"type": "array",
					"items": { "$ref": "#" }
				}
			}
		}`),
		"shopping/item": []byte(`{
			"$schema": "https://json-schema.org/draft/2020-12/schema",
			"type": "object",
			"additionalProperties": false,
			"required": ["id", "price", "category"],
			"properties": {
				"id": { "type": "string", "ucp_request": "omit", "ucp_response": "required" },
				"price": { "$ref": "../common/money.json" },
				"computed_total": { "$ref": "./types/total.json" },
				"override_total": { "$ref": "./types/total.json", "ucp_request": "optional" },
				"category": { "$ref": "./types/category.json" }
			}
		}`),
	})
	if err != nil {
		t.Fatalf("CompileBundle: %v", err)
	}

	reqSchema, err := ResolveDirectionalSchema(bundle, "shopping/item", DirectionRequest, "create_item")
	if err != nil {
		t.Fatalf("ResolveDirectionalSchema(request): %v", err)
	}

	// Recursive category children must omit id at every level, computed_total omitted via target root ucp_request,
	// override_total allowed via property-level override.
	validReq := `{
		"price": {"amount": 500, "currency": "USD"},
		"override_total": {"type": "subtotal", "price": {"amount": 500, "currency": "USD"}},
		"category": {
			"name": "Drinks",
			"children": [
				{"name": "Coffee", "children": [{"name": "Espresso"}]}
			]
		}
	}`
	if err := reqSchema.ValidateJSON([]byte(validReq)); err != nil {
		t.Fatalf("valid nested/cyclic request failed: %v", err)
	}

	for _, tc := range []struct {
		name string
		body string
	}{
		{"target-annotated computed_total omitted", `{"price":{"amount":500,"currency":"USD"},"computed_total":{"type":"t","price":{"amount":500,"currency":"USD"}},"category":{"name":"Drinks"}}`},
		{"nested cyclic category id omitted", `{"price":{"amount":500,"currency":"USD"},"category":{"name":"Drinks","children":[{"id":"cat_2","name":"Coffee"}]}}`},
		{"nested money pattern enforced", `{"price":{"amount":500,"currency":"usd"},"category":{"name":"Drinks"}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := reqSchema.ValidateJSON([]byte(tc.body)); err == nil {
				t.Fatalf("expected validation error for %s", tc.name)
			}
		})
	}

	respSchema, err := ResolveDirectionalSchema(bundle, "shopping/item", DirectionResponse, "create_item")
	if err != nil {
		t.Fatalf("ResolveDirectionalSchema(response): %v", err)
	}
	validResp := `{
		"id": "item_1",
		"price": {"amount": 500, "currency": "USD"},
		"computed_total": {"type": "subtotal", "price": {"amount": 500, "currency": "USD"}},
		"category": {"id": "cat_1", "name": "Drinks", "children": [{"id": "cat_2", "name": "Coffee"}]}
	}`
	if err := respSchema.ValidateJSON([]byte(validResp)); err != nil {
		t.Fatalf("valid nested/cyclic response failed: %v", err)
	}
	if err := respSchema.ValidateJSON([]byte(`{"id":"item_1","price":{"amount":500,"currency":"USD"},"category":{"id":"cat_1","name":"Drinks","children":[{"name":"Coffee"}]}}`)); err == nil {
		t.Fatal("expected response validation error when nested cyclic category misses required id")
	}
}

func TestResolveDirectionalSchemaCrossFileCycle(t *testing.T) {
	bundle, err := CompileBundle(map[string][]byte{
		"a": []byte(`{
			"$id": "https://example.com/schemas/a.json",
			"type": "object",
			"additionalProperties": false,
			"properties": {
				"name": { "type": "string", "ucp_request": "required" },
				"server_id": { "type": "string", "ucp_request": "omit" },
				"b": { "$ref": "b.json" }
			}
		}`),
		"b": []byte(`{
			"$id": "https://example.com/schemas/b.json",
			"type": "object",
			"additionalProperties": false,
			"properties": {
				"label": { "type": "string", "ucp_request": "required" },
				"a": { "$ref": "a.json" }
			}
		}`),
	})
	if err != nil {
		t.Fatalf("CompileBundle: %v", err)
	}
	s, err := ResolveDirectionalSchema(bundle, "a", DirectionRequest, "")
	if err != nil {
		t.Fatalf("ResolveDirectionalSchema(cross-file cycle): %v", err)
	}
	if err := s.ValidateJSON([]byte(`{"name":"root","b":{"label":"child","a":{"name":"grandchild"}}}`)); err != nil {
		t.Fatalf("valid cross-file cycle failed: %v", err)
	}
	if err := s.ValidateJSON([]byte(`{"name":"root","b":{"label":"child","a":{"name":"grandchild","server_id":"nope"}}}`)); err == nil {
		t.Fatal("expected omitted server_id inside cross-file cycle to be rejected")
	}
}

func TestComposeDirectionalSchemaAllOfWithUnevaluatedProperties(t *testing.T) {
	bundle, err := CompileBundle(map[string][]byte{
		"base": []byte(`{
			"type": "object",
			"properties": {
				"id": { "type": "string", "ucp_request": "omit", "ucp_response": "required" },
				"currency": { "type": "string", "ucp_request": "required", "ucp_response": "required" }
			}
		}`),
		"discount_ext": []byte(`{
			"type": "object",
			"properties": {
				"discounts": {
					"type": "object",
					"additionalProperties": false,
					"properties": {
						"codes": { "type": "array", "items": { "type": "string", "minLength": 1 } },
						"applied": { "type": "array", "ucp_request": "omit" }
					}
				}
			}
		}`),
	})
	if err != nil {
		t.Fatalf("CompileBundle: %v", err)
	}

	strictRoot := map[string]any{
		"allOf": []any{
			map[string]any{"$ref": "base"},
			map[string]any{"$ref": "discount_ext"},
		},
		"unevaluatedProperties": false,
	}
	composed, err := ResolveDirectionalRoot(bundle, strictRoot, DirectionRequest, "create_checkout")
	if err != nil {
		t.Fatalf("ResolveDirectionalRoot: %v", err)
	}

	if err := composed.ValidateJSON([]byte(`{"currency":"USD","discounts":{"codes":["SAVE10"]}}`)); err != nil {
		t.Fatalf("composed valid payload failed: %v", err)
	}
	for _, tc := range []struct {
		name string
		body string
	}{
		{"omitted base id rejected by unevaluatedProperties", `{"id":"chk_1","currency":"USD"}`},
		{"unknown rogue field rejected by unevaluatedProperties", `{"currency":"USD","rogue":true}`},
		{"omitted extension applied rejected", `{"currency":"USD","discounts":{"codes":["SAVE10"],"applied":[]}}`},
		{"invalid extension code rejected", `{"currency":"USD","discounts":{"codes":[""]}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := composed.ValidateJSON([]byte(tc.body)); err == nil {
				t.Fatalf("expected composed validation error for %s", tc.name)
			}
		})
	}
}

func TestResolveDirectionalSchemaErrors(t *testing.T) {
	if _, err := ResolveDirectionalSchema(nil, "a", DirectionRequest, ""); err == nil {
		t.Fatal("expected error for nil bundle")
	}
	bundle, err := CompileBundle(map[string][]byte{
		"bad_vis": []byte(`{"type":"object","properties":{"x":{"type":"string","ucp_request":"bogus"}}}`),
		"bad_map": []byte(`{"type":"object","properties":{"x":{"type":"string","ucp_request":{"create":123}}}}`),
		"bad_typ": []byte(`{"type":"object","properties":{"x":{"type":"string","ucp_request":true}}}`),
		"bad_ref": []byte(`{"type":"object","properties":{"x":{"$ref":"missing.json"}}}`),
	})
	if err != nil {
		t.Fatalf("CompileBundle: %v", err)
	}
	for _, tc := range []struct {
		name string
		ref  string
		dir  Direction
	}{
		{"bad direction", "bad_vis", Direction("sideways")},
		{"empty ref", "", DirectionRequest},
		{"unknown ref", "nonexistent", DirectionRequest},
		{"invalid visibility string", "bad_vis", DirectionRequest},
		{"invalid visibility map value", "bad_map", DirectionRequest},
		{"invalid visibility type", "bad_typ", DirectionRequest},
		{"unresolved external ref", "bad_ref", DirectionRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ResolveDirectionalSchema(bundle, tc.ref, tc.dir, "create"); err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}
}
