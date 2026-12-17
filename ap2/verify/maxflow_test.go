package verify_test

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/abcubed3/ucp-ap2-go/ap2/mandate"
	"github.com/abcubed3/ucp-ap2-go/ap2/verify"
)

func TestDinicMaxFlowLineItems(t *testing.T) {
	t.Parallel()

	t.Run("BipartiteContentionAugmentingPathPasses", func(t *testing.T) {
		t.Parallel()
		// Requirement A accepts {SKU1, SKU2} qty 1; Requirement B accepts {SKU1} qty 1.
		// Greedy sees SKU1 has degree 2 and SKU2 has degree 1 (assigned to A -> A capacity becomes 0? No:
		// SKU2 is assigned to A (A cap 1 -> 0), then Dinic/complex assigns SKU1 to B (B cap 1 -> 0)!).
		// Also test pure complex contention where BOTH SKUs have degree 2!
		reqs := []mandate.LineItemRequirements{
			{
				ID: "req_a",
				AcceptableItems: []mandate.Item{
					{ID: "SKU1", Title: "One"},
					{ID: "SKU2", Title: "Two"},
				},
				Quantity: 1,
			},
			{
				ID: "req_b",
				AcceptableItems: []mandate.Item{
					{ID: "SKU1", Title: "One"},
				},
				Quantity: 1,
			},
		}
		if err := verify.EvaluateLineItemsMaxFlow([]verify.CartLineItem{
			{ID: "SKU1", Quantity: 1},
			{ID: "SKU2", Quantity: 1},
		}, reqs); err != nil {
			t.Fatalf("expected contention cart to pass: %v", err)
		}

		// Cart {SKU1: 2} must fail because B only has capacity 1 and A only has capacity 1,
		// wait: {SKU1: 2} CAN fill A(1) + B(1) = 2! Wait: what if B accepts {SKU1} qty 1 and C accepts {SKU2, SKU3} qty 1?
		// Let's test {SKU1: 2} when Requirement B requires {SKU2} (not SKU1), or total cap < 2!
		reqsCap := []mandate.LineItemRequirements{
			{
				ID: "req_a",
				AcceptableItems: []mandate.Item{
					{ID: "SKU1", Title: "One"},
					{ID: "SKU2", Title: "Two"},
				},
				Quantity: 1,
			},
			{
				ID: "req_b",
				AcceptableItems: []mandate.Item{
					{ID: "SKU2", Title: "Two"},
				},
				Quantity: 1,
			},
		}
		if err := verify.EvaluateLineItemsMaxFlow([]verify.CartLineItem{
			{ID: "SKU1", Quantity: 2},
		}, reqsCap); !errors.Is(err, verify.ErrUnresolvedConstraint) {
			t.Fatalf("expected ErrUnresolvedConstraint for SKU1 qty 2, got %v", err)
		}
	})

	t.Run("AllComplexAugmentingPath", func(t *testing.T) {
		t.Parallel()
		// Every SKU has degree 2 so no greedy elimination happens:
		// R1: {A, B} qty 1; R2: {A, C} qty 1; R3: {B} qty 1 (Wait: make {B, D} qty 1)
		reqs := []mandate.LineItemRequirements{
			{ID: "r1", AcceptableItems: []mandate.Item{{ID: "A", Title: "A"}, {ID: "B", Title: "B"}}, Quantity: 1},
			{ID: "r2", AcceptableItems: []mandate.Item{{ID: "A", Title: "A"}, {ID: "C", Title: "C"}}, Quantity: 1},
			{ID: "r3", AcceptableItems: []mandate.Item{{ID: "B", Title: "B"}, {ID: "C", Title: "C"}}, Quantity: 1},
		}
		if err := verify.EvaluateLineItemsMaxFlow([]verify.CartLineItem{
			{ID: "A", Quantity: 1},
			{ID: "B", Quantity: 1},
			{ID: "C", Quantity: 1},
		}, reqs); err != nil {
			t.Fatalf("3-way complex matching failed: %v", err)
		}

		// Exceeding aggregate capacity fails.
		if err := verify.EvaluateLineItemsMaxFlow([]verify.CartLineItem{
			{ID: "A", Quantity: 2},
			{ID: "B", Quantity: 1},
			{ID: "C", Quantity: 1},
		}, reqs); !errors.Is(err, verify.ErrUnresolvedConstraint) {
			t.Fatalf("expected ErrUnresolvedConstraint on excess unit, got %v", err)
		}
	})

	t.Run("WildcardAndDuplicateSKUQuantities", func(t *testing.T) {
		t.Parallel()
		reqs := []mandate.LineItemRequirements{
			{ID: "r_specific", AcceptableItems: []mandate.Item{{ID: "SKU1", Title: "One"}}, Quantity: 1},
			{ID: "r_wild", AcceptableItems: []mandate.Item{}, Quantity: 2},
		}
		if err := verify.EvaluateLineItemsMaxFlow([]verify.CartLineItem{
			{ID: "SKU1", Quantity: 1},
			{ID: "SKU_ANY", Quantity: 1},
			{ID: "SKU_ANY", Quantity: 1},
		}, reqs); err != nil {
			t.Fatalf("wildcard matching failed: %v", err)
		}
		if err := verify.EvaluateLineItemsMaxFlow([]verify.CartLineItem{
			{ID: "SKU1", Quantity: 1},
			{ID: "SKU_ANY", Quantity: 3},
		}, reqs); !errors.Is(err, verify.ErrUnresolvedConstraint) {
			t.Fatalf("expected ErrUnresolvedConstraint on wildcard cap overflow, got %v", err)
		}
	})
}

func TestConstraintRegistryAndMerchantMatching(t *testing.T) {
	t.Parallel()

	// MerchantMatches rules:
	if !verify.MerchantMatches(
		mandate.Merchant{ID: "m1", Name: "Different", Website: "https://a.example"},
		mandate.Merchant{ID: "m1", Name: "Acme", Website: "https://b.example"},
	) {
		t.Fatal("matching IDs must match")
	}
	if verify.MerchantMatches(
		mandate.Merchant{ID: "m1", Name: "Acme", Website: "https://a.example"},
		mandate.Merchant{ID: "m2", Name: "Acme", Website: "https://a.example"},
	) {
		t.Fatal("distinct non-empty IDs must NOT match")
	}
	if !verify.MerchantMatches(
		mandate.Merchant{Name: "Acme", Website: "HTTPS://ACME.EXAMPLE/"},
		mandate.Merchant{Name: "Acme", Website: "https://acme.example"},
	) {
		t.Fatal("missing IDs with matching Name + normalized Website must match")
	}
	if verify.MerchantMatches(
		mandate.Merchant{Name: "Acme", Website: ""},
		mandate.Merchant{Name: "Acme", Website: ""},
	) {
		t.Fatal("missing IDs and empty Website must NOT match")
	}

	// Empty revealed allowed_merchants fails closed.
	reg := verify.DefaultConstraintRegistry()
	openEmpty := &mandate.OpenCheckoutMandate{
		VCT: mandate.VCTOpenCheckoutMandate,
		CNF: map[string]any{"jwk": map[string]any{}},
		TypedConstraints: mandate.ConstraintList{
			mandate.CheckoutAllowedMerchantsConstraint{Allowed: []mandate.Merchant{}},
			mandate.CheckoutLineItemsConstraint{Items: []mandate.LineItemRequirements{{ID: "r1", AcceptableItems: []mandate.Item{}, Quantity: 1}}},
		},
	}
	chkCtx := &verify.CheckoutContext{
		Merchant:  &mandate.Merchant{ID: "m1", Name: "Acme"},
		LineItems: []verify.CartLineItem{{ID: "sku1", Quantity: 1}},
	}
	if err := reg.EvaluateCheckout(openEmpty, chkCtx); !errors.Is(err, verify.ErrUnresolvedConstraint) {
		t.Fatalf("empty allowed_merchants: got %v, want ErrUnresolvedConstraint", err)
	}

	// Unknown constraint fails closed unless registered in custom registry.
	openUnknown := &mandate.OpenCheckoutMandate{
		VCT: mandate.VCTOpenCheckoutMandate,
		CNF: map[string]any{"jwk": map[string]any{}},
		TypedConstraints: mandate.ConstraintList{
			mandate.CheckoutLineItemsConstraint{Items: []mandate.LineItemRequirements{{ID: "r1", AcceptableItems: []mandate.Item{}, Quantity: 1}}},
			mandate.RawConstraint{Type: "com.example.max_weight", Raw: json.RawMessage(`{"type":"com.example.max_weight","grams":500}`)},
		},
	}
	if err := reg.EvaluateCheckout(openUnknown, chkCtx); !errors.Is(err, verify.ErrUnresolvedConstraint) {
		t.Fatalf("unknown constraint: got %v, want ErrUnresolvedConstraint", err)
	}

	customReg := verify.DefaultConstraintRegistry()
	customReg.RegisterCheckoutEvaluator("com.example.max_weight", func(c mandate.Constraint, _ *verify.CheckoutContext) error {
		if c.ConstraintType() == "com.example.max_weight" {
			return nil
		}
		return verify.ErrUnresolvedConstraint
	})
	if err := customReg.EvaluateCheckout(openUnknown, chkCtx); err != nil {
		t.Fatalf("custom registered constraint evaluator failed: %v", err)
	}
}
