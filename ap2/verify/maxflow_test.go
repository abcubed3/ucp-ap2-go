package verify_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"testing"

	"ap2.abcubed3.dev/mandate"
	"ap2.abcubed3.dev/verify"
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

	t.Run("EmptyAcceptableItemsFailsClosedAndDuplicateSKUsAggregate", func(t *testing.T) {
		t.Parallel()
		// Empty acceptable_items MUST fail closed (never act as a wildcard).
		reqsEmpty := []mandate.LineItemRequirements{
			{ID: "r_specific", AcceptableItems: []mandate.Item{{ID: "SKU1", Title: "One"}}, Quantity: 1},
			{ID: "r_empty", AcceptableItems: []mandate.Item{}, Quantity: 2},
		}
		if err := verify.EvaluateLineItemsMaxFlow([]verify.CartLineItem{
			{ID: "SKU1", Quantity: 1},
			{ID: "SKU_ANY", Quantity: 2},
		}, reqsEmpty); !errors.Is(err, verify.ErrUnresolvedConstraint) {
			t.Fatalf("expected ErrUnresolvedConstraint on empty acceptable_items, got %v", err)
		}

		// Duplicate cart entries for the same explicit acceptable SKU aggregate cleanly.
		reqsExplicit := []mandate.LineItemRequirements{
			{ID: "r_specific", AcceptableItems: []mandate.Item{{ID: "SKU1", Title: "One"}}, Quantity: 1},
			{ID: "r_pair", AcceptableItems: []mandate.Item{{ID: "SKU2", Title: "Two"}}, Quantity: 2},
		}
		if err := verify.EvaluateLineItemsMaxFlow([]verify.CartLineItem{
			{ID: "SKU1", Quantity: 1},
			{ID: "SKU2", Quantity: 1},
			{ID: "SKU2", Quantity: 1},
		}, reqsExplicit); err != nil {
			t.Fatalf("duplicate cart SKU aggregation failed: %v", err)
		}
	})

	t.Run("RejectsSplitSKUAndUnderFulfilledOrMissingRequirements", func(t *testing.T) {
		t.Parallel()
		// Single requirement with quantity 2 cannot be split across SKU1 (1) + SKU2 (1).
		splitReq := []mandate.LineItemRequirements{
			{
				ID: "r_single",
				AcceptableItems: []mandate.Item{
					{ID: "SKU1", Title: "One"},
					{ID: "SKU2", Title: "Two"},
				},
				Quantity: 2,
			},
		}
		if err := verify.EvaluateLineItemsMaxFlow([]verify.CartLineItem{
			{ID: "SKU1", Quantity: 1},
			{ID: "SKU2", Quantity: 1},
		}, splitReq); !errors.Is(err, verify.ErrUnresolvedConstraint) {
			t.Fatalf("expected ErrUnresolvedConstraint for split SKU fulfillment, got %v", err)
		}

		// Multi-slot split: {A: 4, B: 4} cannot satisfy [3, 3, 2] atomically without splitting slot 3.
		multiSplitReqs := []mandate.LineItemRequirements{
			{ID: "r1", AcceptableItems: []mandate.Item{{ID: "A", Title: "A"}, {ID: "B", Title: "B"}}, Quantity: 3},
			{ID: "r2", AcceptableItems: []mandate.Item{{ID: "A", Title: "A"}, {ID: "B", Title: "B"}}, Quantity: 3},
			{ID: "r3", AcceptableItems: []mandate.Item{{ID: "A", Title: "A"}, {ID: "B", Title: "B"}}, Quantity: 2},
		}
		if err := verify.EvaluateLineItemsMaxFlow([]verify.CartLineItem{
			{ID: "A", Quantity: 4},
			{ID: "B", Quantity: 4},
		}, multiSplitReqs); !errors.Is(err, verify.ErrUnresolvedConstraint) {
			t.Fatalf("expected ErrUnresolvedConstraint for multi-slot split SKU fulfillment, got %v", err)
		}

		// Under-fulfilled and missing required line items must fail closed.
		missingReqs := []mandate.LineItemRequirements{
			{ID: "r1", AcceptableItems: []mandate.Item{{ID: "SKU1", Title: "One"}}, Quantity: 2},
			{ID: "r2", AcceptableItems: []mandate.Item{{ID: "SKU2", Title: "Two"}}, Quantity: 1},
		}
		if err := verify.EvaluateLineItemsMaxFlow([]verify.CartLineItem{
			{ID: "SKU1", Quantity: 1},
		}, missingReqs); !errors.Is(err, verify.ErrUnresolvedConstraint) {
			t.Fatalf("expected ErrUnresolvedConstraint for under-fulfilled/missing requirements, got %v", err)
		}
	})

	t.Run("ValidOverlappingMultiSlotAtomicAssignment", func(t *testing.T) {
		t.Parallel()
		reqs := []mandate.LineItemRequirements{
			{ID: "r1", AcceptableItems: []mandate.Item{{ID: "A", Title: "A"}, {ID: "B", Title: "B"}}, Quantity: 3},
			{ID: "r2", AcceptableItems: []mandate.Item{{ID: "A", Title: "A"}, {ID: "B", Title: "B"}}, Quantity: 3},
			{ID: "r3", AcceptableItems: []mandate.Item{{ID: "A", Title: "A"}, {ID: "B", Title: "B"}}, Quantity: 2},
			{ID: "r4", AcceptableItems: []mandate.Item{{ID: "A", Title: "A"}, {ID: "B", Title: "B"}}, Quantity: 2},
		}
		// Duplicate cart entries for A and B totaling {A: 5, B: 5}: r1+r3 -> A (5), r2+r4 -> B (5).
		if err := verify.EvaluateLineItemsMaxFlow([]verify.CartLineItem{
			{ID: "A", Quantity: 3},
			{ID: "A", Quantity: 2},
			{ID: "B", Quantity: 5},
		}, reqs); err != nil {
			t.Fatalf("expected valid overlapping atomic assignment to pass, got %v", err)
		}
	})

	t.Run("AdversarialOverlappingSlotsFailClosedWithinStepCap", func(t *testing.T) {
		t.Parallel()
		// 24 identical overlapping slots of size 2 and 1 slot of size 1 (sum=49) across
		// 3 SKUs of capacity 17, 17, 15 (sum=49): impossible because 17 and 15 are all
		// odd while only a single odd slot (qty 1) exists; bounded backtracking fails closed quickly.
		items := []mandate.Item{
			{ID: "S1", Title: "S1"},
			{ID: "S2", Title: "S2"},
			{ID: "S3", Title: "S3"},
		}
		reqs := make([]mandate.LineItemRequirements, 0, 25)
		for i := range 24 {
			reqs = append(reqs, mandate.LineItemRequirements{
				ID:              "r_even_" + string(rune('a'+i)),
				AcceptableItems: items,
				Quantity:        2,
			})
		}
		reqs = append(reqs, mandate.LineItemRequirements{
			ID:              "r_odd",
			AcceptableItems: items,
			Quantity:        1,
		})
		if err := verify.EvaluateLineItemsMaxFlow([]verify.CartLineItem{
			{ID: "S1", Quantity: 17},
			{ID: "S2", Quantity: 17},
			{ID: "S3", Quantity: 15},
		}, reqs); !errors.Is(err, verify.ErrUnresolvedConstraint) {
			t.Fatalf("expected ErrUnresolvedConstraint for adversarial unsolvable partition, got %v", err)
		}
	})

	t.Run("LargeDegreeTwoCycle", func(t *testing.T) {
		t.Parallel()
		const n = 250
		cart := make([]verify.CartLineItem, n)
		reqs := make([]mandate.LineItemRequirements, n)
		for i := range n {
			sku := fmt.Sprintf("SKU_%03d", i)
			alt := fmt.Sprintf("SKU_%03d", (i+1)%n)
			cart[i] = verify.CartLineItem{ID: sku, Quantity: 1}
			reqs[i] = mandate.LineItemRequirements{
				ID: fmt.Sprintf("req_%03d", i),
				AcceptableItems: []mandate.Item{
					{ID: sku, Title: sku},
					{ID: alt, Title: alt},
				},
				Quantity: 1,
			}
		}
		if err := verify.EvaluateLineItemsMaxFlow(cart, reqs); err != nil {
			t.Fatalf("expected %d-item degree-2 cycle to pass, got %v", n, err)
		}

		// Shifting 2 units onto SKU_000 (qty 3, while only req_000 and req_249 accept it)
		// keeps total qty equal but makes the cycle unsolvable.
		badCart := append([]verify.CartLineItem(nil), cart...)
		badCart[0].Quantity = 3
		badCart[1].Quantity = 0
		badCart[2].Quantity = 0
		if err := verify.EvaluateLineItemsMaxFlow(badCart, reqs); !errors.Is(err, verify.ErrUnresolvedConstraint) {
			t.Fatalf("expected ErrUnresolvedConstraint for imbalanced cycle, got %v", err)
		}
	})

	t.Run("ReverseOrderedChainAndExactSumCascade", func(t *testing.T) {
		t.Parallel()
		const n = 250
		cart := make([]verify.CartLineItem, n)
		reqs := make([]mandate.LineItemRequirements, n)
		for i := range n {
			sku := fmt.Sprintf("CHAIN_%03d", i)
			cart[i] = verify.CartLineItem{ID: sku, Quantity: 1}
		}
		for i := range n - 1 {
			sku := fmt.Sprintf("CHAIN_%03d", i)
			next := fmt.Sprintf("CHAIN_%03d", i+1)
			reqs[i] = mandate.LineItemRequirements{
				ID: fmt.Sprintf("chain_req_%03d", i),
				AcceptableItems: []mandate.Item{
					{ID: sku, Title: sku},
					{ID: next, Title: next},
				},
				Quantity: 1,
			}
		}
		// Place the sole degree-1 anchor at the end to exercise reverse propagation.
		lastSKU := fmt.Sprintf("CHAIN_%03d", n-1)
		reqs[n-1] = mandate.LineItemRequirements{
			ID:              fmt.Sprintf("chain_req_%03d", n-1),
			AcceptableItems: []mandate.Item{{ID: lastSKU, Title: lastSKU}},
			Quantity:        1,
		}
		if err := verify.EvaluateLineItemsMaxFlow(cart, reqs); err != nil {
			t.Fatalf("expected reverse-ordered %d-item chain to pass, got %v", n, err)
		}

		// Exact-sum SKU cascade: S0 (5) == r0 (2) + r1 (3) forces both onto S0,
		// leaving S1 (4) == r2 (4), which then leaves S2 (3) == r3 (3).
		cascadeReqs := []mandate.LineItemRequirements{
			{ID: "r0", AcceptableItems: []mandate.Item{{ID: "S0", Title: "S0"}, {ID: "S1", Title: "S1"}}, Quantity: 2},
			{ID: "r1", AcceptableItems: []mandate.Item{{ID: "S0", Title: "S0"}, {ID: "S2", Title: "S2"}}, Quantity: 3},
			{ID: "r2", AcceptableItems: []mandate.Item{{ID: "S1", Title: "S1"}, {ID: "S2", Title: "S2"}}, Quantity: 4},
			{ID: "r3", AcceptableItems: []mandate.Item{{ID: "S2", Title: "S2"}, {ID: "S1", Title: "S1"}}, Quantity: 3},
		}
		if err := verify.EvaluateLineItemsMaxFlow([]verify.CartLineItem{
			{ID: "S0", Quantity: 5},
			{ID: "S1", Quantity: 4},
			{ID: "S2", Quantity: 3},
		}, cascadeReqs); err != nil {
			t.Fatalf("expected exact-sum SKU cascade to pass, got %v", err)
		}
	})

	t.Run("MultiSlotBacktrackingWithPropagatedRollback", func(t *testing.T) {
		t.Parallel()
		// All requirements start with degree 2 and every SKU has surplus potential supply,
		// so pre-DFS fixpoint does nothing. MRV picks r0 (qty 4). Branch r0 -> S0 triggers
		// forced propagations (r1 -> S2, r2 -> S3, r3 -> S1) that collide on r4 (feasCount == 0),
		// requiring exact undo-trail rollback before branch r0 -> S1 succeeds.
		reqs := []mandate.LineItemRequirements{
			{ID: "r0", AcceptableItems: []mandate.Item{{ID: "S0", Title: "S0"}, {ID: "S1", Title: "S1"}}, Quantity: 4},
			{ID: "r1", AcceptableItems: []mandate.Item{{ID: "S0", Title: "S0"}, {ID: "S2", Title: "S2"}}, Quantity: 2},
			{ID: "r2", AcceptableItems: []mandate.Item{{ID: "S0", Title: "S0"}, {ID: "S3", Title: "S3"}}, Quantity: 2},
			{ID: "r3", AcceptableItems: []mandate.Item{{ID: "S1", Title: "S1"}, {ID: "S2", Title: "S2"}}, Quantity: 2},
			{ID: "r4", AcceptableItems: []mandate.Item{{ID: "S1", Title: "S1"}, {ID: "S3", Title: "S3"}}, Quantity: 3},
		}
		cart := []verify.CartLineItem{
			{ID: "S0", Quantity: 4},
			{ID: "S1", Quantity: 4},
			{ID: "S2", Quantity: 2},
			{ID: "S3", Quantity: 3},
		}
		if err := verify.EvaluateLineItemsMaxFlow(cart, reqs); err != nil {
			t.Fatalf("expected backtracking with propagated rollback to succeed, got %v", err)
		}
	})

	t.Run("DuplicateCartSKUsZeroQtyAndDuplicateAcceptableItems", func(t *testing.T) {
		t.Parallel()
		reqs := []mandate.LineItemRequirements{
			{
				ID: "r1",
				AcceptableItems: []mandate.Item{
					{ID: ""},
					{ID: "SKU_B", Title: "B"},
					{ID: "SKU_A", Title: "A"},
					{ID: "SKU_B", Title: "B dup"},
				},
				Quantity: 3,
			},
			{
				ID: "r2",
				AcceptableItems: []mandate.Item{
					{ID: "SKU_A", Title: "A"},
					{ID: "SKU_A", Title: "A dup"},
					{ID: "SKU_B", Title: "B"},
				},
				Quantity: 2,
			},
		}
		cart := []verify.CartLineItem{
			{ID: "UNUSED_ZERO", Quantity: 0},
			{ID: "SKU_B", Quantity: 1},
			{ID: "SKU_A", Quantity: 2},
			{ID: "SKU_B", Quantity: 2},
			{ID: "SKU_A", Quantity: 0},
		}
		if err := verify.EvaluateLineItemsMaxFlow(cart, reqs); err != nil {
			t.Fatalf("expected duplicate SKUs, zero-qty items, and duplicate acceptable_items to pass, got %v", err)
		}

		if err := verify.EvaluateLineItemsMaxFlow([]verify.CartLineItem{
			{ID: "SKU_A", Quantity: 0},
		}, reqs); !errors.Is(err, verify.ErrUnresolvedConstraint) {
			t.Fatalf("expected ErrUnresolvedConstraint for zero-only cart, got %v", err)
		}
	})

	t.Run("UnsolvablePartitionAndRepeatedDeterministicRuns", func(t *testing.T) {
		t.Parallel()
		unsolvableReqs := []mandate.LineItemRequirements{
			{ID: "r0", AcceptableItems: []mandate.Item{{ID: "S0", Title: "S0"}, {ID: "S1", Title: "S1"}}, Quantity: 3},
			{ID: "r1", AcceptableItems: []mandate.Item{{ID: "S0", Title: "S0"}, {ID: "S1", Title: "S1"}}, Quantity: 3},
			{ID: "r2", AcceptableItems: []mandate.Item{{ID: "S1", Title: "S1"}, {ID: "S2", Title: "S2"}}, Quantity: 3},
			{ID: "r3", AcceptableItems: []mandate.Item{{ID: "S0", Title: "S0"}, {ID: "S2", Title: "S2"}}, Quantity: 3},
		}
		unsolvableCart := []verify.CartLineItem{
			{ID: "S0", Quantity: 4},
			{ID: "S1", Quantity: 4},
			{ID: "S2", Quantity: 4},
		}

		solvableReqs := []mandate.LineItemRequirements{
			{ID: "r0", AcceptableItems: []mandate.Item{{ID: "S0", Title: "S0"}, {ID: "S1", Title: "S1"}}, Quantity: 4},
			{ID: "r1", AcceptableItems: []mandate.Item{{ID: "S0", Title: "S0"}, {ID: "S2", Title: "S2"}}, Quantity: 2},
			{ID: "r2", AcceptableItems: []mandate.Item{{ID: "S0", Title: "S0"}, {ID: "S3", Title: "S3"}}, Quantity: 2},
			{ID: "r3", AcceptableItems: []mandate.Item{{ID: "S1", Title: "S1"}, {ID: "S2", Title: "S2"}}, Quantity: 2},
			{ID: "r4", AcceptableItems: []mandate.Item{{ID: "S1", Title: "S1"}, {ID: "S3", Title: "S3"}}, Quantity: 3},
		}
		solvableCart := []verify.CartLineItem{
			{ID: "S0", Quantity: 4},
			{ID: "S1", Quantity: 4},
			{ID: "S2", Quantity: 2},
			{ID: "S3", Quantity: 3},
		}

		for i := range 20 {
			if err := verify.EvaluateLineItemsMaxFlow(unsolvableCart, unsolvableReqs); !errors.Is(err, verify.ErrUnresolvedConstraint) {
				t.Fatalf("run %d: expected ErrUnresolvedConstraint for unsolvable partition, got %v", i, err)
			}
			if err := verify.EvaluateLineItemsMaxFlow(solvableCart, solvableReqs); err != nil {
				t.Fatalf("run %d: expected solvable partition to pass, got %v", i, err)
			}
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
			mandate.CheckoutLineItemsConstraint{Items: []mandate.LineItemRequirements{{ID: "r1", AcceptableItems: []mandate.Item{{ID: "sku1", Title: "Item 1"}}, Quantity: 1}}},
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
			mandate.CheckoutLineItemsConstraint{Items: []mandate.LineItemRequirements{{ID: "r1", AcceptableItems: []mandate.Item{{ID: "sku1", Title: "Item 1"}}, Quantity: 1}}},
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
