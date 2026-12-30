package verify

import (
	"fmt"
	"math"
	"slices"

	"ap2.abcubed3.dev/mandate"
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

	skuCap := min(len(cartItems), MaxLineItemNodes)
	skuIndex := make(map[string]int, skuCap)
	skuList := make([]string, 0, skuCap)
	remQty := make([]int64, 0, skuCap)
	var totalCartQty int64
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
		if idx, ok := skuIndex[li.ID]; ok {
			if remQty[idx] > math.MaxInt64-li.Quantity {
				return fmt.Errorf("%w: cart quantity overflow for SKU %q", ErrUnresolvedConstraint, li.ID)
			}
			if totalCartQty > math.MaxInt64-li.Quantity {
				return fmt.Errorf("%w: total cart quantity overflow", ErrUnresolvedConstraint)
			}
			remQty[idx] += li.Quantity
		} else {
			if totalCartQty > math.MaxInt64-li.Quantity {
				return fmt.Errorf("%w: total cart quantity overflow", ErrUnresolvedConstraint)
			}
			skuIndex[li.ID] = len(skuList)
			skuList = append(skuList, li.ID)
			remQty = append(remQty, li.Quantity)
		}
		totalCartQty += li.Quantity
	}
	if len(skuList) == 0 {
		return fmt.Errorf("%w: cart contains no positive-quantity line items", ErrUnresolvedConstraint)
	}

	nodeCount := 1 + len(skuList) + len(requirements) + 1
	if nodeCount > MaxLineItemNodes {
		return fmt.Errorf("%w: line_items bipartite graph size %d exceeds max %d", ErrUnresolvedConstraint, nodeCount, MaxLineItemNodes)
	}

	totalAcceptable := 0
	for _, req := range requirements {
		totalAcceptable += len(req.AcceptableItems)
	}
	candBuf := make([]int, 0, min(totalAcceptable, len(requirements)*len(skuList)))
	reqCandidates := make([][]int, len(requirements))
	reqQty := make([]int64, len(requirements))
	skuDegree := make([]int, len(skuList))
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
		start := len(candBuf)
		for _, item := range req.AcceptableItems {
			if item.ID == "" {
				continue
			}
			hasNonEmpty = true
			if sIdx, ok := skuIndex[item.ID]; ok && seenStamp[sIdx] != stamp {
				seenStamp[sIdx] = stamp
				skuDegree[sIdx]++
				candBuf = append(candBuf, sIdx)
			}
		}
		if !hasNonEmpty {
			return fmt.Errorf("%w: line item requirement %q has no revealed acceptable_items", ErrUnresolvedConstraint, req.ID)
		}
		cands := candBuf[start:len(candBuf):len(candBuf)]
		if len(cands) > 1 {
			slices.Sort(cands)
		}
		reqCandidates[j] = cands
	}

	for sIdx, deg := range skuDegree {
		if deg == 0 {
			return fmt.Errorf("%w: item %q not in any requirement's acceptable_items", ErrUnresolvedConstraint, skuList[sIdx])
		}
	}

	if totalCartQty != totalReqQty {
		return fmt.Errorf("%w: cart total quantity %d does not equal required quantity %d", ErrUnresolvedConstraint, totalCartQty, totalReqQty)
	}

	// Pack all per-SKU requirement lists into a single flat backing slice.
	skuReqBuf := make([]int, len(candBuf))
	skuReqs := make([][]int, len(skuList))
	offset := 0
	for sIdx, deg := range skuDegree {
		skuReqs[sIdx] = skuReqBuf[offset : offset : offset+deg]
		offset += deg
	}
	for j, cands := range reqCandidates {
		for _, sIdx := range cands {
			skuReqs[sIdx] = append(skuReqs[sIdx], j)
		}
	}

	// Deterministic incremental fixpoint propagation: degree-1 requirement
	// elimination and exact-quantity SKU elimination.
	assigned := make([]bool, len(requirements))
	feasCount := make([]int, len(requirements))
	skuSupply := make([]int64, len(skuList))
	reqQueue := make([]int, 0, len(requirements))
	skuQueue := make([]int, 0, len(skuList))
	inSKUQueue := make([]bool, len(skuList))

	for j := range requirements {
		q := reqQty[j]
		feas := 0
		for _, s := range reqCandidates[j] {
			if remQty[s] >= q {
				feas++
				skuSupply[s] += q
			}
		}
		if feas == 0 {
			return fmt.Errorf("%w: line item requirement %q (quantity %d) cannot be satisfied atomically by any acceptable SKU", ErrUnresolvedConstraint, requirements[j].ID, q)
		}
		feasCount[j] = feas
		if feas == 1 {
			reqQueue = append(reqQueue, j)
		}
	}
	for s := range skuList {
		if remQty[s] == 0 {
			continue
		}
		if skuSupply[s] < remQty[s] {
			return fmt.Errorf("%w: cannot assign remaining %d units of SKU %q to acceptable requirements", ErrUnresolvedConstraint, remQty[s], skuList[s])
		}
		if skuSupply[s] == remQty[s] {
			inSKUQueue[s] = true
			skuQueue = append(skuQueue, s)
		}
	}

	assignedCount := 0
	assignFixed := func(j, s int) error {
		q := reqQty[j]
		oldRem := remQty[s]
		newRem := oldRem - q
		assigned[j] = true
		assignedCount++
		remQty[s] = newRem

		for _, c := range reqCandidates[j] {
			if c == s || remQty[c] >= q {
				skuSupply[c] -= q
				if c != s && remQty[c] > 0 {
					if skuSupply[c] < remQty[c] {
						return fmt.Errorf("%w: cannot assign remaining %d units of SKU %q to acceptable requirements", ErrUnresolvedConstraint, remQty[c], skuList[c])
					}
					if skuSupply[c] == remQty[c] && !inSKUQueue[c] {
						inSKUQueue[c] = true
						skuQueue = append(skuQueue, c)
					}
				}
			}
		}

		for _, r := range skuReqs[s] {
			if assigned[r] {
				continue
			}
			rq := reqQty[r]
			if rq > newRem && rq <= oldRem {
				skuSupply[s] -= rq
				feasCount[r]--
				if feasCount[r] == 0 {
					return fmt.Errorf("%w: line item requirement %q (quantity %d) cannot be satisfied atomically by any acceptable SKU", ErrUnresolvedConstraint, requirements[r].ID, rq)
				}
				if feasCount[r] == 1 {
					reqQueue = append(reqQueue, r)
				}
			}
		}

		if newRem > 0 {
			if skuSupply[s] < newRem {
				return fmt.Errorf("%w: cannot assign remaining %d units of SKU %q to acceptable requirements", ErrUnresolvedConstraint, newRem, skuList[s])
			}
			if skuSupply[s] == newRem && !inSKUQueue[s] {
				inSKUQueue[s] = true
				skuQueue = append(skuQueue, s)
			}
		}
		return nil
	}

	var eligReqs []int
	reqHead := 0
	skuHead := 0
	for reqHead < len(reqQueue) || skuHead < len(skuQueue) {
		for reqHead < len(reqQueue) {
			j := reqQueue[reqHead]
			reqHead++
			if assigned[j] {
				continue
			}
			q := reqQty[j]
			if feasCount[j] == 0 {
				return fmt.Errorf("%w: line item requirement %q (quantity %d) cannot be satisfied atomically by any acceptable SKU", ErrUnresolvedConstraint, requirements[j].ID, q)
			}
			feasibleIdx := -1
			for _, s := range reqCandidates[j] {
				if remQty[s] >= q {
					feasibleIdx = s
					break
				}
			}
			if feasibleIdx < 0 {
				return fmt.Errorf("%w: line item requirement %q (quantity %d) cannot be satisfied atomically by any acceptable SKU", ErrUnresolvedConstraint, requirements[j].ID, q)
			}
			if err := assignFixed(j, feasibleIdx); err != nil {
				return err
			}
		}
		if skuHead < len(skuQueue) {
			s := skuQueue[skuHead]
			skuHead++
			if remQty[s] == 0 {
				continue
			}
			if skuSupply[s] < remQty[s] {
				return fmt.Errorf("%w: cannot assign remaining %d units of SKU %q to acceptable requirements", ErrUnresolvedConstraint, remQty[s], skuList[s])
			}
			if skuSupply[s] != remQty[s] {
				continue
			}
			eligReqs = eligReqs[:0]
			for _, j := range skuReqs[s] {
				if assigned[j] || reqQty[j] > remQty[s] {
					continue
				}
				eligReqs = append(eligReqs, j)
			}
			for _, j := range eligReqs {
				if err := assignFixed(j, s); err != nil {
					return err
				}
			}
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

	// Compact remaining unassigned requirements for bounded backtracking.
	remReqs := make([]int, 0, len(requirements)-assignedCount)
	for j := range requirements {
		if !assigned[j] {
			remReqs = append(remReqs, j)
		}
	}

	solved, exceeded := solveExactLineItemAssignment(
		remReqs, assigned, feasCount, skuSupply, reqQty, reqCandidates, skuReqs, remQty, maxLineItemSolverSteps,
	)
	if exceeded {
		return fmt.Errorf("%w: line_items constraint solver exceeded step limit %d", ErrUnresolvedConstraint, maxLineItemSolverSteps)
	}
	if !solved {
		return fmt.Errorf("%w: cannot satisfy line_items constraints with exact single-SKU slot assignments", ErrUnresolvedConstraint)
	}
	return nil
}

type assignTrailEntry struct {
	req int
	sku int
}

type supplyTrailEntry struct {
	sku   int
	delta int64
}

func solveExactLineItemAssignment(
	remReqs []int,
	assigned []bool,
	feasCount []int,
	skuSupply []int64,
	reqQty []int64,
	reqCandidates [][]int,
	skuReqs [][]int,
	remQty []int64,
	stepLimit int,
) (solved bool, exceeded bool) {
	nReqs := len(remReqs)
	remEdges := 0
	for _, j := range remReqs {
		remEdges += len(reqCandidates[j])
	}

	assignTrail := make([]assignTrailEntry, 0, nReqs)
	supplyTrail := make([]supplyTrailEntry, 0, remEdges)
	feasTrail := make([]int, 0, remEdges)
	forcedQueue := make([]int, 0, nReqs)

	placed := 0
	steps := 0

	rollback := func(assignMark, supplyMark, feasMark int) {
		for i := len(feasTrail) - 1; i >= feasMark; i-- {
			feasCount[feasTrail[i]]++
		}
		feasTrail = feasTrail[:feasMark]

		for i := len(supplyTrail) - 1; i >= supplyMark; i-- {
			d := supplyTrail[i]
			skuSupply[d.sku] += d.delta
		}
		supplyTrail = supplyTrail[:supplyMark]

		for i := len(assignTrail) - 1; i >= assignMark; i-- {
			a := assignTrail[i]
			assigned[a.req] = false
			remQty[a.sku] += reqQty[a.req]
			placed--
		}
		assignTrail = assignTrail[:assignMark]
	}

	applyAssign := func(j, s int) bool {
		q := reqQty[j]
		oldRem := remQty[s]
		newRem := oldRem - q

		assigned[j] = true
		remQty[s] = newRem
		placed++
		assignTrail = append(assignTrail, assignTrailEntry{req: j, sku: s})

		conflict := false
		for _, c := range reqCandidates[j] {
			if c == s || remQty[c] >= q {
				skuSupply[c] -= q
				supplyTrail = append(supplyTrail, supplyTrailEntry{sku: c, delta: q})
				if c != s && remQty[c] > 0 && skuSupply[c] < remQty[c] {
					conflict = true
				}
			}
		}
		if conflict {
			return false
		}

		for _, r := range skuReqs[s] {
			if assigned[r] {
				continue
			}
			rq := reqQty[r]
			if rq > newRem && rq <= oldRem {
				skuSupply[s] -= rq
				supplyTrail = append(supplyTrail, supplyTrailEntry{sku: s, delta: rq})
				feasCount[r]--
				feasTrail = append(feasTrail, r)
				switch feasCount[r] {
				case 0:
					conflict = true
				case 1:
					forcedQueue = append(forcedQueue, r)
				}
			}
		}

		if conflict || (newRem > 0 && skuSupply[s] < newRem) {
			return false
		}
		return true
	}

	assignAndPropagate := func(startReq, startSKU int) (ok bool, assignMark, supplyMark, feasMark int) {
		assignMark = len(assignTrail)
		supplyMark = len(supplyTrail)
		feasMark = len(feasTrail)
		forcedQueue = forcedQueue[:0]

		if !applyAssign(startReq, startSKU) {
			rollback(assignMark, supplyMark, feasMark)
			return false, assignMark, supplyMark, feasMark
		}

		for qHead := 0; qHead < len(forcedQueue); qHead++ {
			r := forcedQueue[qHead]
			if assigned[r] {
				continue
			}
			if feasCount[r] == 0 {
				rollback(assignMark, supplyMark, feasMark)
				return false, assignMark, supplyMark, feasMark
			}
			rq := reqQty[r]
			chosenSKU := -1
			for _, s := range reqCandidates[r] {
				if remQty[s] >= rq {
					chosenSKU = s
					break
				}
			}
			if chosenSKU < 0 || !applyAssign(r, chosenSKU) {
				rollback(assignMark, supplyMark, feasMark)
				return false, assignMark, supplyMark, feasMark
			}
		}
		return true, assignMark, supplyMark, feasMark
	}

	var dfs func() bool
	dfs = func() bool {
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

		// Select MRV unassigned requirement deterministically.
		bestReq := -1
		bestCount := math.MaxInt
		var bestQty int64
		for _, j := range remReqs {
			if assigned[j] {
				continue
			}
			feas := feasCount[j]
			if feas == 0 {
				return false
			}
			q := reqQty[j]
			if feas < bestCount || (feas == bestCount && q > bestQty) {
				bestReq = j
				bestCount = feas
				bestQty = q
			}
		}
		if bestReq < 0 {
			return false
		}

		q := reqQty[bestReq]
		cands := reqCandidates[bestReq]

		// Try exact-fit SKUs first to resolve tight partitions quickly.
		for _, s := range cands {
			if remQty[s] == q {
				ok, aMark, sMark, fMark := assignAndPropagate(bestReq, s)
				if !ok {
					steps++
					if steps > stepLimit {
						exceeded = true
						return false
					}
					continue
				}
				if dfs() {
					return true
				}
				rollback(aMark, sMark, fMark)
				if exceeded {
					return false
				}
			}
		}
		for _, s := range cands {
			if remQty[s] > q {
				ok, aMark, sMark, fMark := assignAndPropagate(bestReq, s)
				if !ok {
					steps++
					if steps > stepLimit {
						exceeded = true
						return false
					}
					continue
				}
				if dfs() {
					return true
				}
				rollback(aMark, sMark, fMark)
				if exceeded {
					return false
				}
			}
		}

		return false
	}

	return dfs(), exceeded
}
