package verify

import (
	"fmt"
	"maps"
	"math"
	"slices"
	"strings"

	"github.com/abcubed3/ucp-ap2-go/ap2/mandate"
)

// MaxLineItemNodes bounds total bipartite flow graph nodes (source + SKUs +
// requirements + sink) to prevent adversarial memory/CPU exhaustion.
const MaxLineItemNodes = 1024

// CartLineItem represents an aggregated checkout line item evaluated against
// `checkout.line_items` constraints.
type CartLineItem struct {
	ID       string `json:"id"`
	Quantity int64  `json:"quantity"`
	Title    string `json:"title,omitzero"`
	Price    int64  `json:"price,omitzero"`
}

// EvaluateLineItemsMaxFlow verifies that every unit of every item in cartItems
// can be assigned to an eligible [mandate.LineItemRequirements] slot without
// exceeding any requirement's quantity cap, using degree-1 greedy pre-elimination
// followed by a sparse Dinic bipartite maximal-flow solver.
func EvaluateLineItemsMaxFlow(cartItems []CartLineItem, requirements []mandate.LineItemRequirements) error {
	if len(requirements) == 0 {
		return fmt.Errorf("%w: checkout.line_items requires at least one requirement", ErrUnresolvedConstraint)
	}
	if len(cartItems) == 0 {
		return fmt.Errorf("%w: empty cart does not satisfy checkout.line_items constraint", ErrUnresolvedConstraint)
	}

	cartQty := make(map[string]int64, len(cartItems))
	hasPositive := false
	for _, li := range cartItems {
		if li.ID == "" {
			return fmt.Errorf("%w: cart line item missing id", ErrUnresolvedConstraint)
		}
		if li.Quantity <= 0 {
			continue
		}
		hasPositive = true
		if cartQty[li.ID] > math.MaxInt64-li.Quantity {
			return fmt.Errorf("%w: cart quantity overflow for SKU %q", ErrUnresolvedConstraint, li.ID)
		}
		cartQty[li.ID] += li.Quantity
	}
	if !hasPositive {
		return fmt.Errorf("%w: cart contains no positive-quantity line items", ErrUnresolvedConstraint)
	}

	skuList := slices.Sorted(maps.Keys(cartQty))
	nodeCount := 1 + len(skuList) + len(requirements) + 1
	if nodeCount > MaxLineItemNodes {
		return fmt.Errorf("%w: line_items bipartite graph size %d exceeds max %d", ErrUnresolvedConstraint, nodeCount, MaxLineItemNodes)
	}

	reqAcceptable := make([]map[string]bool, len(requirements))
	reqWildcard := make([]bool, len(requirements))
	allAcceptable := make(map[string]bool)
	hasWildcard := false

	for j, req := range requirements {
		if req.Quantity <= 0 {
			return fmt.Errorf("%w: line item requirement %q has non-positive quantity %d", ErrUnresolvedConstraint, req.ID, req.Quantity)
		}
		if len(req.AcceptableItems) == 0 {
			reqWildcard[j] = true
			hasWildcard = true
			continue
		}
		acc := make(map[string]bool, len(req.AcceptableItems))
		for _, item := range req.AcceptableItems {
			acc[item.ID] = true
			allAcceptable[item.ID] = true
		}
		reqAcceptable[j] = acc
	}

	if !hasWildcard {
		for _, sku := range skuList {
			if !allAcceptable[sku] {
				return fmt.Errorf("%w: item %q not in any requirement's acceptable_items", ErrUnresolvedConstraint, sku)
			}
		}
	}

	// Greedy elimination for degree-1 SKUs matching exactly one requirement.
	reqCap := make([]int64, len(requirements))
	for j, req := range requirements {
		reqCap[j] = req.Quantity
	}

	var complexSKUs []string
	var unassigned []string

	for _, sku := range skuList {
		qty := cartQty[sku]
		matchIdx := -1
		isComplex := false
		for j := range requirements {
			if reqWildcard[j] || reqAcceptable[j][sku] {
				if matchIdx == -1 {
					matchIdx = j
				} else {
					isComplex = true
					break
				}
			}
		}
		if matchIdx != -1 && !isComplex {
			assigned := min(qty, reqCap[matchIdx])
			reqCap[matchIdx] -= assigned
			if leftover := qty - assigned; leftover > 0 {
				unassigned = append(unassigned, fmt.Sprintf("%s (%d)", sku, leftover))
			}
		} else {
			complexSKUs = append(complexSKUs, sku)
		}
	}

	if len(complexSKUs) > 0 {
		maxFlow, srcResidual := solveDinicBipartite(complexSKUs, cartQty, reqAcceptable, reqWildcard, reqCap)
		var totalComplex int64
		for _, sku := range complexSKUs {
			totalComplex += cartQty[sku]
		}
		if maxFlow < totalComplex {
			for i, sku := range complexSKUs {
				if rem := srcResidual[i]; rem > 0 {
					unassigned = append(unassigned, fmt.Sprintf("%s (%d)", sku, rem))
				}
			}
		}
	}

	if len(unassigned) > 0 {
		return fmt.Errorf("%w: cannot satisfy line_items constraints: unassigned %s", ErrUnresolvedConstraint, strings.Join(unassigned, ", "))
	}
	return nil
}

type dinicEdge struct {
	to  int
	rev int
	cap int64
}

func solveDinicBipartite(
	complexSKUs []string,
	cartQty map[string]int64,
	reqAcceptable []map[string]bool,
	reqWildcard []bool,
	reqCap []int64,
) (int64, []int64) {
	sCount := len(complexSKUs)
	rCount := len(reqCap)
	n := 1 + sCount + rCount + 1
	source, sink := 0, n-1
	skuOffset := 1
	reqOffset := skuOffset + sCount

	adj := make([][]dinicEdge, n)
	addEdge := func(u, v int, capacity int64) int {
		fwdIdx := len(adj[u])
		revIdx := len(adj[v])
		adj[u] = append(adj[u], dinicEdge{to: v, rev: revIdx, cap: capacity})
		adj[v] = append(adj[v], dinicEdge{to: u, rev: fwdIdx, cap: 0})
		return fwdIdx
	}

	const infCap = int64(1e15)

	srcEdgeIdx := make([]int, sCount)
	for i, sku := range complexSKUs {
		srcEdgeIdx[i] = addEdge(source, skuOffset+i, cartQty[sku])
	}
	for i, sku := range complexSKUs {
		for j := range rCount {
			if reqWildcard[j] || reqAcceptable[j][sku] {
				addEdge(skuOffset+i, reqOffset+j, infCap)
			}
		}
	}
	for j := range rCount {
		if reqCap[j] > 0 {
			addEdge(reqOffset+j, sink, reqCap[j])
		}
	}

	level := make([]int, n)
	bfs := func() bool {
		for i := range level {
			level[i] = -1
		}
		level[source] = 0
		queue := make([]int, 0, n)
		queue = append(queue, source)
		for head := 0; head < len(queue); head++ {
			u := queue[head]
			for _, e := range adj[u] {
				if level[e.to] < 0 && e.cap > 0 {
					level[e.to] = level[u] + 1
					queue = append(queue, e.to)
				}
			}
		}
		return level[sink] >= 0
	}

	it := make([]int, n)
	var dfs func(u int, pushed int64) int64
	dfs = func(u int, pushed int64) int64 {
		if u == sink || pushed == 0 {
			return pushed
		}
		var total int64
		for ; it[u] < len(adj[u]); it[u]++ {
			e := &adj[u][it[u]]
			if level[e.to] == level[u]+1 && e.cap > 0 {
				d := dfs(e.to, min(pushed, e.cap))
				if d > 0 {
					e.cap -= d
					adj[e.to][e.rev].cap += d
					total += d
					pushed -= d
					if pushed == 0 {
						break
					}
				}
			}
		}
		return total
	}

	var maxFlow int64
	for bfs() {
		for i := range it {
			it[i] = 0
		}
		for {
			f := dfs(source, infCap)
			if f == 0 {
				break
			}
			maxFlow += f
		}
	}

	srcResidual := make([]int64, sCount)
	for i := range sCount {
		srcResidual[i] = adj[source][srcEdgeIdx[i]].cap
	}
	return maxFlow, srcResidual
}
