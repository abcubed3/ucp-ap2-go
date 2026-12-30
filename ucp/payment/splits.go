package payment

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"strings"

	"ucp.abcubed3.dev/schema"
)

// TermsResolution summarizes the validated full commitment total and immediate
// authorized charge amount derived from a checkout's totals and PaymentTerms.
type TermsResolution struct {
	Mode             string
	Currency         string
	FullTotal        int64
	AuthorizedAmount int64
	HasTotal         bool
}

// ResolvePaymentTerms validates terms against totals and currency and returns
// both the full order commitment (FullTotal) and the authorized charge amount
// due at completion (AuthorizedAmount).
//
// Policy by PaymentTerms.Mode:
//   - "" / "immediate": AuthorizedAmount == FullTotal.
//   - "deferred": AuthorizedAmount == DueNow (if explicitly set and > 0) or FullTotal
//     (binding the full deferred capture commitment).
//   - "deposit": Deposit (or DueNow / totals[type="deposit"|"due_now"]) must be
//     > 0 and <= FullTotal; AuthorizedAmount == Deposit, FullTotal == total commitment.
//   - "installments": Milestones must all be > 0 in matching currency and sum
//     exactly to FullTotal; AuthorizedAmount == DueNow (if set) or Deposit (if set)
//     or the first installment milestone amount.
func ResolvePaymentTerms(totals []schema.Total, terms *schema.PaymentTerms, currency string) (TermsResolution, error) {
	res := TermsResolution{
		Currency: currency,
	}
	var dueNowRow int64
	var hasDueNowRow bool
	var depositRow int64
	var hasDepositRow bool

	totalCount := 0
	for _, t := range totals {
		switch t.Type {
		case "total":
			if t.Amount < 0 {
				return TermsResolution{}, fmt.Errorf("%w: negative checkout total %d", ErrInvalidSplitAllocation, t.Amount)
			}
			totalCount++
			res.FullTotal = t.Amount
			res.HasTotal = true
		case "due_now":
			if t.Amount < 0 {
				return TermsResolution{}, fmt.Errorf("%w: negative due_now total %d", ErrInvalidSplitAllocation, t.Amount)
			}
			dueNowRow = t.Amount
			hasDueNowRow = true
		case "deposit":
			if t.Amount < 0 {
				return TermsResolution{}, fmt.Errorf("%w: negative deposit total %d", ErrInvalidSplitAllocation, t.Amount)
			}
			depositRow = t.Amount
			hasDepositRow = true
		}
	}
	if totalCount > 1 {
		return TermsResolution{}, fmt.Errorf("%w: multiple total lines (%d) are not permitted", ErrInvalidSplitAllocation, totalCount)
	}

	if terms == nil {
		res.Mode = "immediate"
		if hasDueNowRow && dueNowRow > 0 && (!res.HasTotal || dueNowRow <= res.FullTotal) {
			res.AuthorizedAmount = dueNowRow
		} else {
			res.AuthorizedAmount = res.FullTotal
		}
		return res, nil
	}

	if err := terms.Validate(); err != nil {
		return TermsResolution{}, fmt.Errorf("%w: %w", ErrInvalidSplitAllocation, err)
	}
	res.Mode = terms.Mode
	if res.HasTotal && res.FullTotal < 0 {
		return TermsResolution{}, fmt.Errorf("%w: negative checkout total %d", ErrInvalidSplitAllocation, res.FullTotal)
	}

	checkMoney := func(field string, m *schema.Money) error {
		if m == nil {
			return nil
		}
		if err := m.Validate(); err != nil {
			return fmt.Errorf("%w: %s: %w", ErrInvalidSplitAllocation, field, err)
		}
		if currency != "" && m.Currency != currency {
			return fmt.Errorf("%w: %s currency %q != checkout currency %q", ErrInvalidSplitAllocation, field, m.Currency, currency)
		}
		if res.HasTotal && m.Amount > res.FullTotal {
			return fmt.Errorf("%w: %s amount %d exceeds checkout total %d", ErrInvalidSplitAllocation, field, m.Amount, res.FullTotal)
		}
		return nil
	}

	if err := checkMoney("deposit", terms.Deposit); err != nil {
		return TermsResolution{}, err
	}
	if err := checkMoney("due_now", terms.DueNow); err != nil {
		return TermsResolution{}, err
	}

	switch terms.Mode {
	case "immediate":
		if terms.DueNow != nil && res.HasTotal && terms.DueNow.Amount != res.FullTotal {
			return TermsResolution{}, fmt.Errorf("%w: immediate mode due_now %d != total %d", ErrInvalidSplitAllocation, terms.DueNow.Amount, res.FullTotal)
		}
		res.AuthorizedAmount = res.FullTotal
		return res, nil

	case "deferred":
		if terms.DueNow != nil && terms.DueNow.Amount > 0 {
			res.AuthorizedAmount = terms.DueNow.Amount
		} else {
			res.AuthorizedAmount = res.FullTotal
		}
		return res, nil

	case "deposit":
		var dep int64
		switch {
		case terms.Deposit != nil:
			dep = terms.Deposit.Amount
		case terms.DueNow != nil:
			dep = terms.DueNow.Amount
		case hasDepositRow:
			dep = depositRow
		case hasDueNowRow:
			dep = dueNowRow
		default:
			return TermsResolution{}, fmt.Errorf("%w: deposit mode requires deposit or due_now amount", ErrInvalidSplitAllocation)
		}
		if dep <= 0 {
			return TermsResolution{}, fmt.Errorf("%w: deposit amount must be positive, got %d", ErrInvalidSplitAllocation, dep)
		}
		if res.HasTotal && dep > res.FullTotal {
			return TermsResolution{}, fmt.Errorf("%w: deposit amount %d exceeds checkout total %d", ErrInvalidSplitAllocation, dep, res.FullTotal)
		}
		if terms.Deposit != nil && terms.DueNow != nil && terms.Deposit.Amount != terms.DueNow.Amount {
			return TermsResolution{}, fmt.Errorf("%w: deposit %d does not match due_now %d", ErrInvalidSplitAllocation, terms.Deposit.Amount, terms.DueNow.Amount)
		}
		if terms.Deposit != nil && hasDepositRow && terms.Deposit.Amount != depositRow {
			return TermsResolution{}, fmt.Errorf("%w: deposit %d does not match totals[type=deposit] %d", ErrInvalidSplitAllocation, terms.Deposit.Amount, depositRow)
		}
		res.AuthorizedAmount = dep
		return res, nil

	case "installments":
		if len(terms.Installments) == 0 {
			return TermsResolution{}, fmt.Errorf("%w: installments mode requires at least one installment milestone", ErrInvalidSplitAllocation)
		}
		var sum int64
		for i, ms := range terms.Installments {
			if err := ms.Validate(); err != nil {
				return TermsResolution{}, fmt.Errorf("%w: installments[%d]: %w", ErrInvalidSplitAllocation, i, err)
			}
			if currency != "" && ms.Amount.Currency != currency {
				return TermsResolution{}, fmt.Errorf("%w: installments[%d] currency %q != checkout currency %q", ErrInvalidSplitAllocation, i, ms.Amount.Currency, currency)
			}
			if ms.Amount.Amount <= 0 {
				return TermsResolution{}, fmt.Errorf("%w: installments[%d] amount must be positive", ErrInvalidSplitAllocation, i)
			}
			if sum > math.MaxInt64-ms.Amount.Amount {
				return TermsResolution{}, fmt.Errorf("%w: installment schedule total overflow", ErrInvalidSplitAllocation)
			}
			sum += ms.Amount.Amount
		}
		if res.HasTotal && sum != res.FullTotal {
			return TermsResolution{}, fmt.Errorf("%w: installment milestones sum %d != checkout total %d", ErrInvalidSplitAllocation, sum, res.FullTotal)
		}
		if !res.HasTotal {
			res.FullTotal = sum
			res.HasTotal = true
		}
		if terms.Deposit != nil && terms.DueNow != nil && terms.Deposit.Amount != terms.DueNow.Amount {
			return TermsResolution{}, fmt.Errorf("%w: installments deposit %d does not match due_now %d", ErrInvalidSplitAllocation, terms.Deposit.Amount, terms.DueNow.Amount)
		}
		switch {
		case terms.DueNow != nil && terms.DueNow.Amount > 0:
			res.AuthorizedAmount = terms.DueNow.Amount
		case terms.Deposit != nil && terms.Deposit.Amount > 0:
			res.AuthorizedAmount = terms.Deposit.Amount
		default:
			res.AuthorizedAmount = terms.Installments[0].Amount.Amount
		}
		return res, nil

	default:
		return TermsResolution{}, fmt.Errorf("%w: unsupported payment terms mode %q", ErrInvalidSplitAllocation, terms.Mode)
	}
}

// ExtractCompletionInstruments collects all payment instruments submitted on a
// [schema.CompleteCheckoutRequest] across req.Instruments, req.Payment.Instruments,
// and req.PaymentData (preserving submission order without duplicating
// byte-identical instruments).
func ExtractCompletionInstruments(req *schema.CompleteCheckoutRequest) []schema.PaymentInstrument {
	if req == nil {
		return nil
	}
	var out []schema.PaymentInstrument
	var seen map[string]struct{}
	add := func(inst schema.PaymentInstrument) {
		raw, err := json.Marshal(&inst)
		if err == nil {
			key := string(bytes.TrimSpace(raw))
			if len(out) == 0 {
				out = append(out, inst)
				seen = map[string]struct{}{key: {}}
				return
			}
			if _, dup := seen[key]; dup {
				return
			}
			seen[key] = struct{}{}
		}
		out = append(out, inst)
	}
	for _, inst := range req.Instruments {
		add(inst)
	}
	if req.Payment != nil {
		for _, inst := range req.Payment.Instruments {
			add(inst)
		}
	}
	if req.PaymentData != nil {
		add(*req.PaymentData)
	}
	return out
}

// ValidateSplitInstruments validates PCI safety and monetary allocations across
// one or more payment instruments against expectedAuthorizedAmount and currency.
//
// Rules:
//   - Every instrument must pass [ValidateInstrument] (schema + raw PAN check).
//   - When len(instruments) > 1 (split payment), every instrument MUST declare a
//     positive Amount in currency and the exact sum MUST equal expectedAuthorizedAmount.
//   - When len(instruments) == 1 and Amount is specified, it MUST be positive,
//     match currency, and equal expectedAuthorizedAmount.
//   - When terms is non-nil and an instrument sets ScheduleID, it must match
//     terms.ScheduleID or one of terms.Installments[i].ID (if any IDs are declared).
func ValidateSplitInstruments(
	instruments []schema.PaymentInstrument,
	expectedAuthorizedAmount int64,
	currency string,
	terms *schema.PaymentTerms,
) error {
	if len(instruments) == 0 {
		return nil
	}
	isSplit := len(instruments) > 1
	var sum int64
	hasExplicitAmounts := false

	expectedCurrency := currency
	for i := range instruments {
		inst := &instruments[i]
		if err := ValidateInstrument(inst); err != nil {
			return fmt.Errorf("instruments[%d]: %w", i, err)
		}
		if err := validateInstrumentScheduleID(inst.ScheduleID, terms); err != nil {
			return fmt.Errorf("instruments[%d]: %w", i, err)
		}
		if inst.Amount == nil {
			if isSplit {
				return fmt.Errorf("%w: instruments[%d] requires explicit amount for split payment", ErrInvalidSplitAllocation, i)
			}
			continue
		}
		hasExplicitAmounts = true
		if inst.Amount.Amount <= 0 {
			return fmt.Errorf("%w: instruments[%d] amount must be positive, got %d", ErrInvalidSplitAllocation, i, inst.Amount.Amount)
		}
		if expectedCurrency == "" && inst.Amount.Currency != "" {
			expectedCurrency = inst.Amount.Currency
		}
		if expectedCurrency != "" && inst.Amount.Currency != "" && inst.Amount.Currency != expectedCurrency {
			return fmt.Errorf("%w: instruments[%d] currency %q != expected %q", ErrInvalidSplitAllocation, i, inst.Amount.Currency, expectedCurrency)
		}
		if sum > math.MaxInt64-inst.Amount.Amount {
			return fmt.Errorf("%w: split payment allocation overflow", ErrInvalidSplitAllocation)
		}
		sum += inst.Amount.Amount
	}

	if (isSplit || hasExplicitAmounts) && expectedAuthorizedAmount >= 0 && sum != expectedAuthorizedAmount {
		return fmt.Errorf(
			"%w: payment instrument allocations sum %d != expected authorized amount %d",
			ErrInvalidSplitAllocation, sum, expectedAuthorizedAmount,
		)
	}
	return nil
}

func validateInstrumentScheduleID(scheduleID string, terms *schema.PaymentTerms) error {
	trimmed := strings.TrimSpace(scheduleID)
	if trimmed == "" || terms == nil {
		return nil
	}
	declared := false
	if terms.ScheduleID != "" {
		declared = true
		if terms.ScheduleID == trimmed {
			return nil
		}
	}
	for _, ms := range terms.Installments {
		if ms.ID != "" {
			declared = true
			if ms.ID == trimmed {
				return nil
			}
		}
	}
	if declared {
		return fmt.Errorf("%w: schedule_id %q does not match checkout payment terms", ErrInvalidSplitAllocation, trimmed)
	}
	return nil
}

// ValidateSplitPaymentCombination verifies that instruments match at least one
// allowed combination declared in a business's [schema.BusinessSplitPaymentsConfig].
// Within each combination, every [schema.InstrumentGroup] must be satisfied (AND)
// and an instrument matches a group if its Type is listed in group.Types (OR).
// All submitted instruments must be accounted for by the matched combination.
func ValidateSplitPaymentCombination(instruments []schema.PaymentInstrument, cfg *schema.BusinessSplitPaymentsConfig) error {
	if len(instruments) == 0 || cfg == nil || len(cfg.AllowedCombinations) == 0 {
		return nil
	}
	if err := cfg.Validate(); err != nil {
		return fmt.Errorf("%w: invalid split payment config: %w", ErrInvalidSplitAllocation, err)
	}
	for _, combo := range cfg.AllowedCombinations {
		if matchInstrumentCombination(instruments, combo) {
			return nil
		}
	}
	return fmt.Errorf("%w: payment instrument types do not match any allowed split combination", ErrInvalidSplitAllocation)
}

const (
	maxSplitFlowNodes = 4096
	maxSplitFlowSteps = 1_000_000
)

type splitFlowEdge struct {
	to  int
	rev int
	cap int
}

type splitDinicSolver struct {
	adj   [][]splitFlowEdge
	level []int
	iter  []int
	queue []int
	steps int
}

func newSplitDinicSolver(n int) *splitDinicSolver {
	return &splitDinicSolver{
		adj:   make([][]splitFlowEdge, n),
		level: make([]int, n),
		iter:  make([]int, n),
		queue: make([]int, 0, n),
	}
}

func (d *splitDinicSolver) addEdge(from, to, capacity int) {
	if capacity <= 0 {
		return
	}
	fwd := splitFlowEdge{to: to, rev: len(d.adj[to]), cap: capacity}
	rev := splitFlowEdge{to: from, rev: len(d.adj[from]), cap: 0}
	d.adj[from] = append(d.adj[from], fwd)
	d.adj[to] = append(d.adj[to], rev)
}

func (d *splitDinicSolver) bfs(src, sink int) bool {
	for i := range d.level {
		d.level[i] = -1
	}
	d.level[src] = 0
	d.queue = append(d.queue[:0], src)
	for head := 0; head < len(d.queue); head++ {
		u := d.queue[head]
		for _, e := range d.adj[u] {
			if e.cap > 0 && d.level[e.to] < 0 {
				d.level[e.to] = d.level[u] + 1
				d.queue = append(d.queue, e.to)
			}
		}
	}
	return d.level[sink] >= 0
}

func (d *splitDinicSolver) dfs(u, sink, pushed int) int {
	if u == sink || pushed == 0 {
		return pushed
	}
	for ; d.iter[u] < len(d.adj[u]); d.iter[u]++ {
		d.steps++
		if d.steps > maxSplitFlowSteps {
			return 0
		}
		e := &d.adj[u][d.iter[u]]
		if e.cap <= 0 || d.level[e.to] != d.level[u]+1 {
			continue
		}
		tr := d.dfs(e.to, sink, min(pushed, e.cap))
		if tr > 0 {
			e.cap -= tr
			d.adj[e.to][e.rev].cap += tr
			return tr
		}
	}
	return 0
}

func (d *splitDinicSolver) maxFlow(src, sink, limit int) int {
	flow := 0
	maxPhases := len(d.adj)
	for phase := 0; phase < maxPhases && flow < limit && d.steps <= maxSplitFlowSteps; phase++ {
		if !d.bfs(src, sink) {
			break
		}
		clear(d.iter)
		for flow < limit && d.steps <= maxSplitFlowSteps {
			pushed := d.dfs(src, sink, limit-flow)
			if pushed == 0 {
				break
			}
			flow += pushed
		}
	}
	return flow
}

func matchInstrumentCombination(instruments []schema.PaymentInstrument, combo []schema.InstrumentGroup) bool {
	total := len(instruments)
	mins := make([]int, len(combo))
	maxs := make([]int, len(combo))
	sumMins := 0
	sumMaxs := 0
	for i, g := range combo {
		minVal := 0
		if g.Min != nil {
			minVal = *g.Min
		}
		maxVal := 1
		if g.Max != nil {
			maxVal = *g.Max
		}
		if minVal < 0 || maxVal < minVal {
			return false
		}
		if minVal > total-sumMins {
			return false
		}
		sumMins += minVal
		if sumMaxs < total {
			if maxVal >= total-sumMaxs {
				sumMaxs = total
			} else {
				sumMaxs += maxVal
			}
		}
		mins[i] = minVal
		if maxVal > total {
			maxVal = total
		}
		maxs[i] = maxVal
	}
	if total < sumMins || total > sumMaxs {
		return false
	}
	if total == 0 {
		return true
	}

	typeIndex := make(map[string]int, total)
	typeCounts := make([]int, 0, total)
	for i := range instruments {
		t := instruments[i].Type
		if idx, ok := typeIndex[t]; ok {
			typeCounts[idx]++
		} else {
			typeIndex[t] = len(typeCounts)
			typeCounts = append(typeCounts, 1)
		}
	}

	numTypes := len(typeCounts)
	numGroups := len(combo)
	// Graph nodes: src (0), types [1..numTypes], groups [1+numTypes..numTypes+numGroups], slack, sink.
	numNodes := 3 + numTypes + numGroups
	if numNodes > maxSplitFlowNodes {
		return false
	}

	src := 0
	typeBase := 1
	groupBase := typeBase + numTypes
	slack := groupBase + numGroups
	sink := slack + 1

	solver := newSplitDinicSolver(numNodes)
	for tIdx, count := range typeCounts {
		solver.addEdge(src, typeBase+tIdx, count)
	}

	lastSeenGroup := make([]int, numTypes)
	for i := range lastSeenGroup {
		lastSeenGroup[i] = -1
	}
	typeMatched := make([]bool, numTypes)

	for gIdx, g := range combo {
		groupNode := groupBase + gIdx
		groupSupply := 0
		for _, gt := range g.Types {
			tIdx, ok := typeIndex[gt]
			if !ok || lastSeenGroup[tIdx] == gIdx {
				continue
			}
			lastSeenGroup[tIdx] = gIdx
			typeMatched[tIdx] = true
			groupSupply += typeCounts[tIdx]
			solver.addEdge(typeBase+tIdx, groupNode, min(typeCounts[tIdx], maxs[gIdx]))
		}
		if groupSupply < mins[gIdx] {
			return false
		}
		if mins[gIdx] > 0 {
			solver.addEdge(groupNode, sink, mins[gIdx])
		}
		if maxs[gIdx] > mins[gIdx] {
			solver.addEdge(groupNode, slack, maxs[gIdx]-mins[gIdx])
		}
	}
	for _, matched := range typeMatched {
		if !matched {
			return false
		}
	}
	if total > sumMins {
		solver.addEdge(slack, sink, total-sumMins)
	}

	return solver.maxFlow(src, sink, total) == total
}

// ResolveSelectablePaymentTerm resolves canonical UCP 2026-08-25 selectable
// payment terms (payment.terms[] + payment.selected_term_id) against checkout
// totals and currency. Schedule amounts must sum exactly to the checkout total,
// and AuthorizedAmount equals the sum of schedules whose type is "immediate"
// (all other types are treated as not due at completion per spec).
func ResolveSelectablePaymentTerm(totals []schema.Total, payment *schema.PaymentBlock, currency string) (TermsResolution, error) {
	if payment == nil {
		return ResolvePaymentTerms(totals, nil, currency)
	}
	terms, hasSelectable, err := payment.SelectableTerms()
	if err != nil {
		return TermsResolution{}, fmt.Errorf("%w: %w", ErrInvalidSplitAllocation, err)
	}
	if !hasSelectable {
		return ResolvePaymentTerms(totals, payment.Terms, currency)
	}

	var res TermsResolution
	res.Currency = currency
	totalCount := 0
	for _, t := range totals {
		if t.Type == "total" {
			if t.Amount < 0 {
				return TermsResolution{}, fmt.Errorf("%w: negative checkout total %d", ErrInvalidSplitAllocation, t.Amount)
			}
			totalCount++
			res.FullTotal = t.Amount
			res.HasTotal = true
		}
	}
	if totalCount > 1 {
		return TermsResolution{}, fmt.Errorf("%w: multiple total lines (%d) are not permitted", ErrInvalidSplitAllocation, totalCount)
	}
	if len(terms) == 0 {
		return TermsResolution{}, fmt.Errorf("%w: selectable payment terms array is empty", ErrInvalidSplitAllocation)
	}
	if payment.SelectedTermID == "" {
		return TermsResolution{}, fmt.Errorf("%w: selected_term_id is required when selectable payment terms are present", ErrInvalidSplitAllocation)
	}
	var selected *schema.SelectablePaymentTerm
	for i := range terms {
		if terms[i].ID == payment.SelectedTermID {
			selected = &terms[i]
			break
		}
	}
	if selected == nil {
		return TermsResolution{}, fmt.Errorf("%w: selected_term_id %q does not match any payment term", ErrInvalidSplitAllocation, payment.SelectedTermID)
	}
	if err := selected.Validate(); err != nil {
		return TermsResolution{}, fmt.Errorf("%w: selected payment term %q: %w", ErrInvalidSplitAllocation, selected.ID, err)
	}

	var sum int64
	var dueNow int64
	for i, sched := range selected.Schedules {
		if sched.Amount < 0 {
			return TermsResolution{}, fmt.Errorf("%w: schedules[%d] negative amount %d", ErrInvalidSplitAllocation, i, sched.Amount)
		}
		if sum > math.MaxInt64-sched.Amount {
			return TermsResolution{}, fmt.Errorf("%w: payment schedule sum overflow", ErrInvalidSplitAllocation)
		}
		sum += sched.Amount
		if sched.Type == "immediate" {
			dueNow += sched.Amount
		}
	}
	if res.HasTotal && sum != res.FullTotal {
		return TermsResolution{}, fmt.Errorf("%w: payment term %q schedule sum %d != checkout total %d", ErrInvalidSplitAllocation, selected.ID, sum, res.FullTotal)
	}
	if !res.HasTotal {
		res.FullTotal = sum
		res.HasTotal = true
	}
	res.Mode = selected.ID
	res.AuthorizedAmount = dueNow
	return res, nil
}
