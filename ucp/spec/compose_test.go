package spec

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sync"
	"testing"

	"ucp.abcubed3.dev/internal/schematest"
)

func TestValidateSessionOperationBuiltinExtensions(t *testing.T) {
	reg := DefaultRegistry()
	const ver = BuiltinVersion20260825

	// Invalid dev.ucp.shopping.discount payload: empty code string.
	badDiscountReq := []byte(`{
		"currency": "USD",
		"dev.ucp.shopping.discount": {"codes": [""]}
	}`)
	// Without dev.ucp.shopping.discount active, unknown top-level key is allowed by additionalProperties: true.
	if err := reg.ValidateSessionOperationRequest(ver, "create_checkout", nil, badDiscountReq); err != nil {
		t.Fatalf("expected inactive discount extension key to pass, got: %v", err)
	}
	// With dev.ucp.shopping.discount active, dynamic allOf enforces discount schema.
	if err := reg.ValidateSessionOperationRequest(ver, "create_checkout", []string{"dev.ucp.shopping.discount"}, badDiscountReq); err == nil {
		t.Fatal("expected active dev.ucp.shopping.discount to reject empty discount code")
	}
	goodDiscountReq := []byte(`{
		"currency": "USD",
		"dev.ucp.shopping.discount": {"codes": ["SAVE10"]}
	}`)
	if err := reg.ValidateSessionOperationRequest(ver, "create_checkout", []string{"dev.ucp.shopping.discount"}, goodDiscountReq); err != nil {
		t.Fatalf("expected valid active discount extension to pass, got: %v", err)
	}

	// Loyalty extension on response.
	badLoyaltyResp := []byte(`{
		"id": "chk_1",
		"status": "ready_for_complete",
		"currency": "USD",
		"line_items": [],
		"totals": [],
		"dev.ucp.common.loyalty": {"account": {"program_id": "vip"}}
	}`)
	if err := reg.ValidateSessionOperationResponse(ver, "get_checkout", nil, badLoyaltyResp); err != nil {
		t.Fatalf("expected inactive loyalty extension key to pass, got: %v", err)
	}
	if err := reg.ValidateSessionOperationResponse(ver, "get_checkout", []string{"dev.ucp.common.loyalty"}, badLoyaltyResp); err == nil {
		t.Fatal("expected active dev.ucp.common.loyalty to reject missing member_id")
	}

	// Fulfillment extension + unknown custom extension (skipped safely).
	badFulfillmentResp := []byte(`{
		"id": "chk_1",
		"status": "ready_for_complete",
		"currency": "USD",
		"line_items": [],
		"totals": [],
		"dev.ucp.shopping.fulfillment": {"methods": ["teleport"]}
	}`)
	if err := reg.ValidateSessionOperationResponse(
		ver,
		"get_checkout",
		[]string{"dev.ucp.shopping.fulfillment", "com.vendor.unbundled_ext", "dev.ucp.common.payment.ap2_mandate"},
		badFulfillmentResp,
	); err == nil {
		t.Fatal("expected active dev.ucp.shopping.fulfillment to reject invalid method")
	}
}

func TestValidateSessionOperationDynamicCompositionAndNestedLock(t *testing.T) {
	moneySchema := []byte(`{
		"$schema": "https://json-schema.org/draft/2020-12/schema",
		"type": "object",
		"additionalProperties": false,
		"required": ["amount", "currency"],
		"properties": {
			"amount": { "type": "integer", "minimum": 0 },
			"currency": { "type": "string", "pattern": "^[A-Z]{3}$" }
		}
	}`)
	checkoutSchema := []byte(`{
		"$schema": "https://json-schema.org/draft/2020-12/schema",
		"type": "object",
		"additionalProperties": true,
		"required": ["id", "currency"],
		"properties": {
			"id": { "type": "string", "minLength": 1, "ucp_request": "omit", "ucp_response": "required" },
			"currency": {
				"type": "string",
				"pattern": "^[A-Z]{3}$",
				"ucp_request": { "create_checkout": "required", "update_checkout": "optional" },
				"ucp_response": "required"
			},
			"subtotal": { "$ref": "../common/money.json", "ucp_request": "omit", "ucp_response": "optional" }
		}
	}`)
	discountSchema := []byte(`{
		"$schema": "https://json-schema.org/draft/2020-12/schema",
		"type": "object",
		"properties": {
			"discounts": {
				"type": "object",
				"additionalProperties": false,
				"required": ["codes"],
				"properties": {
					"codes": { "type": "array", "items": { "type": "string", "minLength": 1 } },
					"applied_total": { "$ref": "../common/money.json", "ucp_request": "omit", "ucp_response": "required" }
				}
			}
		}
	}`)
	loyaltySchema := []byte(`{
		"$schema": "https://json-schema.org/draft/2020-12/schema",
		"type": "object",
		"properties": {
			"loyalty": {
				"type": "object",
				"additionalProperties": false,
				"required": ["member_id"],
				"properties": {
					"member_id": { "type": "string", "minLength": 2 }
				}
			}
		}
	}`)
	buyerConsentSchema := []byte(`{
		"$schema": "https://json-schema.org/draft/2020-12/schema",
		"type": "object",
		"properties": {
			"buyer_consent": {
				"type": "object",
				"additionalProperties": false,
				"required": ["marketing_opt_in"],
				"properties": {
					"marketing_opt_in": { "type": "boolean" },
					"recorded_at": { "type": "string", "format": "date-time", "ucp_request": "omit", "ucp_response": "required" }
				}
			}
		}
	}`)

	shaHex := func(b []byte) string {
		s := sha256.Sum256(b)
		return hex.EncodeToString(s[:])
	}
	lockJSON := fmt.Sprintf(`{
		"spec": "UCP",
		"version": "2026-10-01",
		"files": {
			"schemas/common/money.json": { "sha256": %q },
			"schemas/shopping/checkout.json": { "sha256": %q },
			"schemas/shopping/discount.json": { "sha256": %q },
			"schemas/common/loyalty.json": { "sha256": %q },
			"schemas/shopping/buyer_consent.json": { "sha256": %q }
		}
	}`, shaHex(moneySchema), shaHex(checkoutSchema), shaHex(discountSchema), shaHex(loyaltySchema), shaHex(buyerConsentSchema))

	opsJSON := []byte(`{
		"version": "2026-10-01",
		"operations": {
			"create_checkout": {
				"request": { "schema": "shopping/checkout" },
				"response": { "schema": "shopping/checkout" }
			},
			"update_checkout": {
				"request": { "schema": "shopping/checkout" },
				"response": { "schema": "shopping/checkout" }
			}
		},
		"extensions": {
			"dev.ucp.shopping.discount": { "schema": "shopping/discount" },
			"dev.ucp.common.loyalty": { "schema": "common/loyalty" }
		}
	}`)

	schemas := map[string][]byte{
		"common/money":           moneySchema,
		"shopping/checkout":      checkoutSchema,
		"shopping/discount":      discountSchema,
		"common/loyalty":         loyaltySchema,
		"shopping/buyer_consent": buyerConsentSchema,
	}

	reg := NewRegistry()
	if err := reg.Register(Bundle{
		Version:        "2026-10-01",
		LockJSON:       []byte(lockJSON),
		OperationsJSON: opsJSON,
		Schemas:        schemas,
	}); err != nil {
		t.Fatalf("Register(nested bundle): %v", err)
	}

	// Base directional rules: create_checkout requires currency, update_checkout makes currency optional.
	if err := reg.ValidateSessionOperationRequest("2026-10-01", "create_checkout", nil, []byte(`{}`)); err == nil {
		t.Fatal("create_checkout must require currency")
	}
	if err := reg.ValidateSessionOperationRequest("2026-10-01", "update_checkout", nil, []byte(`{}`)); err != nil {
		t.Fatalf("update_checkout should allow optional currency: %v", err)
	}

	// Extension rules apply ONLY when extension is active in activeExtensions.
	payloadWithBadDiscounts := []byte(`{"currency":"USD","discounts":{"codes":[""]}}`)
	if err := reg.ValidateSessionOperationRequest("2026-10-01", "create_checkout", nil, payloadWithBadDiscounts); err != nil {
		t.Fatalf("expected inactive discounts extension to be unchecked, got: %v", err)
	}
	if err := reg.ValidateSessionOperationRequest("2026-10-01", "create_checkout", []string{"dev.ucp.shopping.discount"}, payloadWithBadDiscounts); err == nil {
		t.Fatal("expected active discounts extension to reject invalid code")
	}

	// Directional annotations INSIDE extension schemas: applied_total omitted on request, required on response.
	reqWithServerOnlyDiscountField := []byte(`{"currency":"USD","discounts":{"codes":["SAVE10"],"applied_total":{"amount":100,"currency":"USD"}}}`)
	if err := reg.ValidateSessionOperationRequest("2026-10-01", "create_checkout", []string{"dev.ucp.shopping.discount"}, reqWithServerOnlyDiscountField); err == nil {
		t.Fatal("expected request to reject ucp_request:omit field inside discounts extension")
	}
	respMissingAppliedTotal := []byte(`{"id":"chk_1","currency":"USD","discounts":{"codes":["SAVE10"]}}`)
	if err := reg.ValidateSessionOperationResponse("2026-10-01", "create_checkout", []string{"dev.ucp.shopping.discount"}, respMissingAppliedTotal); err == nil {
		t.Fatal("expected response to require ucp_response:required applied_total inside discounts extension")
	}
	respValidDiscount := []byte(`{"id":"chk_1","currency":"USD","discounts":{"codes":["SAVE10"],"applied_total":{"amount":100,"currency":"USD"}}}`)
	if err := reg.ValidateSessionOperationResponse("2026-10-01", "create_checkout", []string{"dev.ucp.shopping.discount"}, respValidDiscount); err != nil {
		t.Fatalf("expected valid discount response to pass: %v", err)
	}

	// Convention-based extension resolution (buyer_consent NOT listed in operations.json extensions,
	// resolved automatically via dev.ucp.shopping.buyer_consent -> shopping/buyer_consent) + multi-extension allOf!
	activeAll := []string{"dev.ucp.common.loyalty", "dev.ucp.shopping.buyer_consent", "dev.ucp.shopping.discount"}
	validCombined := []byte(`{
		"currency": "USD",
		"discounts": {"codes": ["VIP"]},
		"loyalty": {"member_id": "m_42"},
		"buyer_consent": {"marketing_opt_in": true}
	}`)
	if err := reg.ValidateSessionOperationRequest("2026-10-01", "create_checkout", activeAll, validCombined); err != nil {
		t.Fatalf("valid combined multi-extension request failed: %v", err)
	}
	// Invalid loyalty member_id (minLength 2) caught while buyer_consent & discount are valid.
	badLoyaltyCombined := []byte(`{
		"currency": "USD",
		"discounts": {"codes": ["VIP"]},
		"loyalty": {"member_id": "x"},
		"buyer_consent": {"marketing_opt_in": true}
	}`)
	if err := reg.ValidateSessionOperationRequest("2026-10-01", "create_checkout", activeAll, badLoyaltyCombined); err == nil {
		t.Fatal("expected combined allOf to reject invalid loyalty member_id")
	}
	// Server-only recorded_at rejected on request via buyer_consent convention extension.
	badConsentCombined := []byte(`{
		"currency": "USD",
		"buyer_consent": {"marketing_opt_in": true, "recorded_at": "2026-10-01T00:00:00Z"}
	}`)
	if err := reg.ValidateSessionOperationRequest("2026-10-01", "create_checkout", []string{"dev.ucp.shopping.buyer_consent"}, badConsentCombined); err == nil {
		t.Fatal("expected buyer_consent request to reject omitted recorded_at")
	}

	// Order independence & deduplication: same cache entry reused regardless of extension slice order.
	beforeLen := reg.compositionCache().len()
	if err := reg.ValidateSessionOperationRequest(
		"2026-10-01",
		"create_checkout",
		[]string{"dev.ucp.shopping.discount", "dev.ucp.shopping.buyer_consent", "dev.ucp.common.loyalty", "dev.ucp.common.loyalty"},
		validCombined,
	); err != nil {
		t.Fatalf("reordered duplicate extensions failed: %v", err)
	}
	if gotLen := reg.compositionCache().len(); gotLen != beforeLen {
		t.Fatalf("cache grew from %d to %d for equivalent reordered extension set", beforeLen, gotLen)
	}

	// Tampered nested lockfile entry must fail Register.
	tamperedLock := fmt.Sprintf(`{"spec":"UCP","version":"2026-10-01","files":{"schemas/common/money.json":{"sha256":"%064x"}}}`, 0)
	if err := NewRegistry().Register(Bundle{
		Version:  "2026-10-01",
		LockJSON: []byte(tamperedLock),
		Schemas:  schemas,
	}); err == nil {
		t.Fatal("expected Register to reject tampered nested schema SHA-256")
	}
}

func TestCompositionCacheBoundsPurgeAndConcurrency(t *testing.T) {
	reg := DefaultRegistry()
	const ver = BuiltinVersion20260825
	validReq := []byte(`{"currency":"USD"}`)

	// Create a dedicated registry to test bounded LRU eviction without polluting DefaultRegistry cache metrics.
	localReg := NewRegistry()
	b, err := reg.lookupBundle(ver)
	if err != nil {
		t.Fatalf("lookupBundle: %v", err)
	}
	localReg.bundles[ver] = b

	// Unknown extensions must not thrash or inflate the composition cache.
	for i := range defaultCompositionCacheCapacity + 100 {
		ext := fmt.Sprintf("com.example.ext_%d", i)
		if err := localReg.ValidateSessionOperationRequest(ver, "create_checkout", []string{ext}, validReq); err != nil {
			t.Fatalf("ValidateSessionOperationRequest(%d): %v", i, err)
		}
	}
	if got := localReg.compositionCache().len(); got != 1 {
		t.Fatalf("compositionCache len with unknown extensions = %d, want 1", got)
	}

	// Directly verify bounded LRU eviction at defaultCompositionCacheCapacity.
	dummy, err := schematest.Compile([]byte(`{"type":"object"}`))
	if err != nil {
		t.Fatalf("Compile dummy: %v", err)
	}
	cache := localReg.compositionCache()
	for i := range defaultCompositionCacheCapacity + 100 {
		cache.put(compositionCacheKey{
			version: ver,
			op:      fmt.Sprintf("synthetic_op_%d", i),
		}, dummy)
	}
	if got := cache.len(); got != defaultCompositionCacheCapacity {
		t.Fatalf("compositionCache len = %d, want bounded capacity %d", got, defaultCompositionCacheCapacity)
	}

	// Concurrent reads and cache fills must be race-free.
	var wg sync.WaitGroup
	for i := range 16 {
		wg.Go(func() {
			exts := []string{"dev.ucp.shopping.discount", fmt.Sprintf("com.example.worker_%d", i%4)}
			for range 25 {
				if err := localReg.ValidateSessionOperationRequest(ver, "create_checkout", exts, validReq); err != nil {
					t.Errorf("concurrent ValidateSessionOperationRequest: %v", err)
				}
			}
		})
	}
	wg.Wait()

	// Re-registering version purges cached entries for that version.
	localReg.compositionCache().purgeVersion(ver)
	if got := localReg.compositionCache().len(); got != 0 {
		t.Fatalf("compositionCache len after purgeVersion = %d, want 0", got)
	}
}

func TestCompositionCacheClockEvictionAndPurge(t *testing.T) {
	s1, err := schematest.Compile([]byte(`{"type":"object"}`))
	if err != nil {
		t.Fatalf("Compile s1: %v", err)
	}
	s2, err := schematest.Compile([]byte(`{"type":"object","additionalProperties":true}`))
	if err != nil {
		t.Fatalf("Compile s2: %v", err)
	}

	cache := newCompositionCache(3)
	k1 := compositionCacheKey{version: "v1", op: "op1"}
	k2 := compositionCacheKey{version: "v1", op: "op2"}
	k3 := compositionCacheKey{version: "v2", op: "op3"}
	k4 := compositionCacheKey{version: "v2", op: "op4"}

	cache.put(k1, s1)
	cache.put(k2, s1)
	cache.put(k3, s1)

	// Clear visited bits by triggering one eviction (k1 evicted after full sweep,
	// leaving k2 and k3 with visited=false and k4 with visited=true).
	cache.put(k4, s1)
	if got := cache.len(); got != 3 {
		t.Fatalf("len after first eviction = %d, want 3", got)
	}
	if _, ok := cache.get(k1); ok {
		t.Fatal("expected k1 to be evicted")
	}

	// Access k2 so its visited bit is set to true (second chance), while k3 remains unvisited.
	if got, ok := cache.get(k2); !ok || got != s1 {
		t.Fatalf("expected k2 hit with s1, got ok=%v", ok)
	}

	// Inserting k5 should skip k2 (clearing its visited bit) and evict k3.
	k5 := compositionCacheKey{version: "v2", op: "op5"}
	cache.put(k5, s1)
	if _, ok := cache.get(k2); !ok {
		t.Fatal("expected k2 to survive via Clock second chance")
	}
	if _, ok := cache.get(k3); ok {
		t.Fatal("expected unvisited k3 to be evicted")
	}

	// Updating an existing key must replace its schema without growing length.
	cache.put(k2, s2)
	if got := cache.len(); got != 3 {
		t.Fatalf("len after overwrite = %d, want 3", got)
	}
	if got, ok := cache.get(k2); !ok || got != s2 {
		t.Fatalf("expected k2 overwrite to return s2, got ok=%v", ok)
	}

	// Purging v1 removes only v1 entries (k2) while retaining v2 entries (k4, k5).
	cache.purgeVersion("v1")
	if got := cache.len(); got != 2 {
		t.Fatalf("len after purgeVersion(v1) = %d, want 2", got)
	}
	if _, ok := cache.get(k2); ok {
		t.Fatal("expected v1 entry k2 to be purged")
	}
	if _, ok := cache.get(k4); !ok {
		t.Fatal("expected v2 entry k4 to remain after purgeVersion(v1)")
	}
	if _, ok := cache.get(k5); !ok {
		t.Fatal("expected v2 entry k5 to remain after purgeVersion(v1)")
	}

	// Concurrent gets, overwrites, evictions, and purges must be race-free and never livelock.
	small := newCompositionCache(2)
	var wg sync.WaitGroup
	for g := range 8 {
		wg.Go(func() {
			for i := range 200 {
				k := compositionCacheKey{
					version: fmt.Sprintf("v%d", i%2),
					op:      fmt.Sprintf("op_%d", (g+i)%4),
				}
				switch {
				case i%3 == 0:
					small.put(k, s1)
				case i%17 == 0:
					small.purgeVersion("v0")
				default:
					small.get(k)
				}
			}
		})
	}
	wg.Wait()
	if got := small.len(); got > 2 {
		t.Fatalf("small cache len = %d, exceeds capacity 2", got)
	}
}

func BenchmarkValidateSessionOperation(b *testing.B) {
	reg := DefaultRegistry()
	exts := []string{"dev.ucp.shopping.discount", "dev.ucp.common.loyalty"}
	payload := []byte(`{
		"currency": "USD",
		"line_items": [{"item": {"id": "sku_1"}, "quantity": 1}],
		"discounts": {"codes": ["SAVE10"]},
		"dev.ucp.shopping.discount": {"codes": ["SAVE10"]},
		"loyalty": {"account": {"program_id": "vip", "member_id": "mem_1"}}
	}`)

	// Warm the bounded composition cache once before timing.
	if err := reg.ValidateSessionOperationRequest(BuiltinVersion20260825, "create_checkout", exts, payload); err != nil {
		b.Fatalf("warmup ValidateSessionOperationRequest: %v", err)
	}

	b.ReportAllocs()
	for b.Loop() {
		if err := reg.ValidateSessionOperationRequest(BuiltinVersion20260825, "create_checkout", exts, payload); err != nil {
			b.Fatalf("ValidateSessionOperationRequest: %v", err)
		}
	}
}
