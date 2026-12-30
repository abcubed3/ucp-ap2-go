package main

import (
	"context"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// ToolTraceEntry records a single tool step executed during a chat turn.
type ToolTraceEntry struct {
	Name   string `json:"name"`
	Status string `json:"status"`
}

// ChatResponse is returned by both the native ADK HTTP endpoint and the
// in-browser WASM chat bridge.
type ChatResponse struct {
	Reply     string           `json:"reply"`
	ToolTrace []ToolTraceEntry `json:"tool_trace,omitempty"`
	State     HunterState      `json:"state"`
}

var localDollarCapRe = regexp.MustCompile(`\$(\d{2,4})`)

// RunLocalChat routes user prompts deterministically against DealHunter with
// zero ADK/LLM network dependencies so the lean js/wasm build exercises all 3
// UCP 2026-08-25 transports, discounts, shared budgets, and RFC 9421 webhooks.
func RunLocalChat(ctx context.Context, hunter *DealHunter, message string) (ChatResponse, error) {
	lower := strings.ToLower(strings.TrimSpace(message))
	var trace []ToolTraceEntry
	record := func(name string) {
		trace = append(trace, ToolTraceEntry{Name: name, Status: "done"})
	}

	switch {
	case strings.Contains(lower, "discover") && !strings.Contains(lower, "compare") && !strings.Contains(lower, "buy"):
		ms, err := hunter.DiscoverAll(ctx)
		if err != nil {
			return ChatResponse{}, err
		}
		record("discover_merchants")
		var b strings.Builder
		b.WriteString("Discovered and negotiated all **3 live UCP `2026-08-25` merchants**:\n")
		for _, m := range ms {
			fmt.Fprintf(&b, "- **%s** (`%s`) — UCP `%s`, %d capabilities negotiated\n", m.Name, strings.ToUpper(m.Transport), m.UCPVersion, len(m.NegotiatedCapabilities))
		}
		b.WriteString("\nNext, try **\"Compare Coffee Setup Deals\"** or **\"Execute Optimal Split Checkout\"**.")
		return ChatResponse{Reply: b.String(), ToolTrace: trace, State: hunter.Snapshot()}, nil

	case strings.Contains(lower, "tight budget") || (strings.Contains(lower, "budget") && localDollarCapRe.MatchString(lower)):
		capDollars := int64(100)
		if match := localDollarCapRe.FindStringSubmatch(lower); len(match) == 2 {
			if parsed, err := strconv.ParseInt(match[1], 10, 64); err == nil {
				capDollars = parsed
			}
		}
		hunter.UpdateBudget(capDollars*100, nil, nil)
		record("set_budget_and_delegate")

		if _, err := hunter.SearchAndCompare(ctx, nil); err != nil {
			return ChatResponse{}, err
		}
		record("search_and_compare")

		res, err := hunter.ExecuteSplitCheckout(ctx)
		if err != nil {
			return ChatResponse{}, err
		}
		record("execute_split_checkout")
		return ChatResponse{Reply: res.Message, ToolTrace: trace, State: hunter.Snapshot()}, nil

	case strings.Contains(lower, "buy") || strings.Contains(lower, "split") || strings.Contains(lower, "checkout") || strings.Contains(lower, "execute"):
		if _, err := hunter.SearchAndCompare(ctx, nil); err != nil {
			return ChatResponse{}, err
		}
		record("search_and_compare")

		res, err := hunter.ExecuteSplitCheckout(ctx)
		if err != nil {
			return ChatResponse{}, err
		}
		record("execute_split_checkout")
		return ChatResponse{Reply: res.Message, ToolTrace: trace, State: hunter.Snapshot()}, nil

	case strings.Contains(lower, "order") || strings.Contains(lower, "status") || strings.Contains(lower, "webhook"):
		snap := hunter.Snapshot()
		record("get_budget_and_orders")
		return ChatResponse{
			Reply:     fmt.Sprintf("Current status: **%d order leg(s)** recorded and **%d RFC 9421 verified webhook(s)** received. Open the **Orders & Webhooks** tab for receipt details.", len(snap.Orders), len(snap.Webhooks)),
			ToolTrace: trace,
			State:     snap,
		}, nil

	default:
		rep, err := hunter.SearchAndCompare(ctx, nil)
		if err != nil {
			return ChatResponse{}, err
		}
		record("search_and_compare")
		var b strings.Builder
		fmt.Fprintf(&b, "Compared all 3 merchants concurrently! Optimal split cart across **%d merchants**: **%s** (saving **%s** vs. %s at %s).\n",
			rep.MerchantLegCount, rep.SplitTotalText, rep.SavingsText, rep.SingleBestName, rep.SingleBestText)
		for _, it := range rep.Items {
			fmt.Fprintf(&b, "- **%s**: win at **%s** (`%s`) for **%s**\n", it.Title, it.WinnerName, strings.ToUpper(it.WinnerTx), it.BestText)
		}
		b.WriteString("\nSay **\"Execute Optimal Split Checkout\"** to purchase across all winning transports.")
		return ChatResponse{Reply: b.String(), ToolTrace: trace, State: hunter.Snapshot()}, nil
	}
}
