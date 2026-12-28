package verify

import (
	"fmt"
	"maps"
	"math"
	"slices"

	"github.com/abcubed3/ucp-ap2-go/ap2/mandate"
)

// MaxLineItemNodes bounds total bipartite graph nodes (source + SKUs +
// requirements + sink) to prevent adversarial memory/CPU exhaustion.
const MaxLineItemNodes = 1024

// maxLineItemSolverSteps bounds backtracking search steps for pathological
// overlapping requirement slots so adversarial inputs fail closed cleanly.
const maxLineItemSolverSteps = 50000

// CartLineItem represents an aggregated checkout line item evaluated against
// `checkout.line_items` constraints.
type CartLineItem struct {
	ID       string `json:"id"`
	Quantity int64  `json:"quantity"`
	Title    string `json:"title,omitzero"`
	Price    int64  `json:"price,omitzero"`
}

// EvaluateLineItemsMaxFlow verifies that cartItems exactly satisfy requirements
// per AP2 v0.2 `checkout.line_items` rules: every requirement slot must have at
// least one revealed acceptable item, total cart quantity must equal the sum of
// all required quantities, and every requirement slot must map atomically to a
// single SKU in its `acceptable_items` for its full `Quantity`. It applies
// deterministic degree-1 and exact-quantity pruning followed by bounded
// backtracking.
func EvaluateLineItemsMaxFlow(cartItems []CartLineItem, requirements []mandate.LineItemRequirements) error {
	if len(requirements) == 0 {
		return fmt.Errorf("%w: checkout.line_items requires at least one requirement", ErrUnresolvedConstraint)
	}
	if len(cartItems) == 0 {
		return fmt.Errorf("%w: empty cart does not satisfy checkout.line_items constraint", ErrUnresolvedConstraint)
	}

	cartQty := make(map[string]int64, len(cartItems))
	var totalCartQty int64
	hasPositive := false
	for _, li := range cartItems {
		if li.ID == "" {
			return fmt.Errorf("%w: cart line item missing id", ErrUnresolvedConstraint)
		}
		if li.Quantity < 0 {
			return fmt.Errorf("%w: cart line item %q has negative quantity %d", ErrUnresolvedConstraint, li.ID, li.Quantity)
		}
		if li.Quantity == 0 {
			continue
		}
		hasPositive = true
		if cartQty[li.ID] > math.MaxInt64-li.Quantity {
			return fmt.Errorf("%w: cart quantity overflow for SKU %q", ErrUnresolvedConstraint, li.ID)
		}
		if totalCartQty > math.MaxInt64-li.Quantity {
			return fmt.Errorf("%w: total cart quantity overflow", ErrUnresolvedConstraint)
		}
		cartQty[li.ID] += li.Quantity
		totalCartQty += li.Quantity
	}
	if !hasPositive {
		return fmt.Errorf("%w: cart contains no positive-quantity line items", ErrUnresolvedConstraint)
	}

	skuList := slices.Sorted(maps.Keys(cartQty))
	nodeCount := 1 + len(skuList) + len(requirements) + 1
	if nodeCount > MaxLineItemNodes {
		return fmt.Errorf("%w: line_items bipartite graph size %d exceeds max %d", ErrUnresolvedConstraint, nodeCount, MaxLineItemNodes)
	}

	skuIndex := make(map[string]int, len(skuList))
	remQty := make([]int64, len(skuList))
	for i, sku := range skuList {
		skuIndex[sku] = i
		remQty[i] = cartQty[sku]
	}

	reqCandidates := make([][]int, len(requirements))
	skuReqs := make([][]int, len(skuList))
	reqQty := make([]int64, len(requirements))
	skuSeen := make([]bool, len(skuList))
	seenStamp := make([]int, len(skuList))
	var totalReqQty int64

	for j, req := range requirements {
		if req.Quantity <= 0 {
			return fmt.Errorf("%w: line item requirement %q has non-positive quantity %d", ErrUnresolvedConstraint, req.ID, req.Quantity)
		}
		if totalReqQty > math.MaxInt64-req.Quantity {
			return fmt.Errorf("%w: total requirement quantity overflow", ErrUnresolvedConstraint)
		}
		totalReqQty += req.Quantity
		reqQty[j] = req.Quantity

		if len(req.AcceptableItems) == 0 {
			return fmt.Errorf("%w: line item requirement %q has no revealed acceptable_items", ErrUnresolvedConstraint, req.ID)
		}
		stamp := j + 1
		hasNonEmpty := false
		var cands []int
		for _, item := range req.AcceptableItems {
			if item.ID == "" {
				continue
			}
			hasNonEmpty = true
			if sIdx, ok := skuIndex[item.ID]; ok && seenStamp[sIdx] != stamp {
				seenStamp[sIdx] = stamp
				skuSeen[sIdx] = true
				cands = append(cands, sIdx)
			}
		}
		if !hasNonEmpty {
			return fmt.Errorf("%w: line item requirement %q has no revealed acceptable_items", ErrUnresolvedConstraint, req.ID)
		}
		if len(cands) > 1 {
			slices.Sort(cands)
		}
		reqCandidates[j] = cands
		for _, sIdx := range cands {
			skuReqs[sIdx] = append(skuReqs[sIdx], j)
		}
	}

	for sIdx, ok := range skuSeen {
		if !ok {
			return fmt.Errorf("%w: item %q not in any requirement's acceptable_items", ErrUnresolvedConstraint, skuList[sIdx])
		}
	}

	if totalCartQty != totalReqQty {
		return fmt.Errorf("%w: cart total quantity %d does not equal required quantity %d", ErrUnresolvedConstraint, totalCartQty, totalReqQty)
	}

	// Deterministic fixpoint propagation: degree-1 requirement elimination and
	// exact-quantity SKU elimination.
	assigned := make([]bool, len(requirements))
	assignedCount := 0
	var eligReqs []int

	for {
		progressed := false

		// 1. Prune infeasible candidates and force degree-1 requirements.
		for j := range requirements {
			if assigned[j] {
				continue
			}
			q := reqQty[j]
			feasibleIdx := -1
			feasibleCount := 0
			for _, s := range reqCandidates[j] {
				if remQty[s] >= q {
					feasibleIdx = s
					feasibleCount++
				}
			}
			if feasibleCount == 0 {
				return fmt.Errorf("%w: line item requirement %q (quantity %d) cannot be satisfied atomically by any acceptable SKU", ErrUnresolvedConstraint, requirements[j].ID, q)
			}
			if feasibleCount == 1 {
				assigned[j] = true
				assignedCount++
				remQty[feasibleIdx] -= q
				progressed = true
			}
		}

		// 2. Check SKU demand bounds and force exact-sum SKU assignments.
		for s := range skuList {
			if remQty[s] == 0 {
				continue
			}
			var maxSupply int64
			eligReqs = eligReqs[:0]
			for _, j := range skuReqs[s] {
				if assigned[j] || reqQty[j] > remQty[s] {
					continue
				}
				maxSupply += reqQty[j]
				eligReqs = append(eligReqs, j)
			}
			if maxSupply < remQty[s] {
				return fmt.Errorf("%w: cannot assign remaining %d units of SKU %q to acceptable requirements", ErrUnresolvedConstraint, remQty[s], skuList[s])
			}
			if maxSupply == remQty[s] {
				for _, j := range eligReqs {
					assigned[j] = true
					assignedCount++
					remQty[s] -= reqQty[j]
				}
				progressed = true
			}
		}

		if !progressed || assignedCount == len(requirements) {
			break
		}
	}

	if assignedCount == len(requirements) {
		for s, rem := range remQty {
			if rem != 0 {
				return fmt.Errorf("%w: unassigned %s (%d)", ErrUnresolvedConstraint, skuList[s], rem)
			}
		}
		return nil
	}

	// Compact remaining unassigned requirements and active SKUs for bounded backtracking.
	var remReqs []int
	for j := range requirements {
		if !assigned[j] {
			remReqs = append(remReqs, j)
		}
	}

	solved, exceeded := solveExactLineItemAssignment(remReqs, reqQty, reqCandidates, remQty, maxLineItemSolverSteps)
	if exceeded {
		return fmt.Errorf("%w: line_items constraint solver exceeded step limit %d", ErrUnresolvedConstraint, maxLineItemSolverSteps)
	}
	if !solved {
		return fmt.Errorf("%w: cannot satisfy line_items constraints with exact single-SKU slot assignments", ErrUnresolvedConstraint)
	}
	return nil
}

func solveExactLineItemAssignment(
	remReqs []int,
	reqQty []int64,
	reqCandidates [][]int,
	remQty []int64,
	stepLimit int,
) (solved bool, exceeded bool) {
	nReqs := len(remReqs)
	nSKUs := len(remQty)
	used := make([]bool, nReqs)
	skuSupply := make([]int64, nSKUs)
	steps := 0

	var dfs func(placed int) bool
	dfs = func(placed int) bool {
		if placed == nReqs {
			for _, rem := range remQty {
				if rem != 0 {
					return false
				}
			}
			return true
		}

		steps++
		if steps > stepLimit {
			exceeded = true
			return false
		}

		// Reset SKU supply bounds and select MRV unassigned requirement.
		clear(skuSupply)
		bestPos := -1
		bestCount := math.MaxInt
		var bestQty int64

		for pos, j := range remReqs {
			if used[pos] {
				continue
			}
			q := reqQty[j]
			feas := 0
			for _, s := range reqCandidates[j] {
				if remQty[s] >= q {
					feas++
					skuSupply[s] += q
				}
			}
			if feas == 0 {
				return false
			}
			if feas < bestCount || (feas == bestCount && q > bestQty) {
				bestPos = pos
				bestCount = feas
				bestQty = q
			}
		}

		for s := range nSKUs {
			if remQty[s] > 0 && skuSupply[s] < remQty[s] {
				return false
			}
		}

		j := remReqs[bestPos]
		q := reqQty[j]
		cands := reqCandidates[j]
		used[bestPos] = true

		// Try exact-fit SKUs first to resolve tight partitions quickly.
		for _, s := range cands {
			if remQty[s] == q {
				remQty[s] = 0
				if dfs(placed + 1) {
					return true
				}
				remQty[s] = q
				if exceeded {
					used[bestPos] = false
					return false
				}
			}
		}
		for _, s := range cands {
			if remQty[s] > q {
				remQty[s] -= q
				if dfs(placed + 1) {
					return true
				}
				remQty[s] += q
				if exceeded {
					used[bestPos] = false
					return false
				}
			}
		}

		used[bestPos] = false
		return false
	}

	return dfs(0), exceeded
}
