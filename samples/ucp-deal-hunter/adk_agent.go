//go:build !js

package main

import (
	"context"
	"fmt"
	"iter"
	"regexp"
	"strconv"
	"strings"

	"github.com/abcubed3/ucp-ap2-go/samples/internal/demo"
	adkagent "google.golang.org/adk/v2/agent"
	"google.golang.org/adk/v2/agent/llmagent"
	"google.golang.org/adk/v2/model"
	"google.golang.org/adk/v2/runner"
	"google.golang.org/adk/v2/tool"
	"google.golang.org/adk/v2/tool/functiontool"
)

type dhEmptyArgs struct{}

type discoverResult struct {
	Merchants []MerchantInfo `json:"merchants"`
}

type compareArgs struct {
	SKUs []string `json:"skus,omitempty" jsonschema:"Optional list of SKUs to compare (defaults to coffee setup: beans, grinder, kettle)"`
}

type budgetArgs struct {
	LimitDollars int64 `json:"limit_dollars" jsonschema:"Shared cumulative autonomous budget cap in whole USD dollars"`
}

type hunterAgent struct {
	hunter *DealHunter
	runner *runner.Runner
	mode   string
}

func newHunterAgent(ctx context.Context, hunter *DealHunter, modelName string, forceMock bool) (*hunterAgent, error) {
	discoverTool, err := functiontool.New(functiontool.Config{
		Name:        "discover_merchants",
		Description: "Discover /.well-known/ucp profiles and negotiate capabilities across Roast & Ritual (MCP), Apex Coffee Gear (A2A), and Heritage Roasters (Reverse-Proxy REST).",
	}, func(actx adkagent.Context, _ dhEmptyArgs) (discoverResult, error) {
		list, err := hunter.DiscoverAll(actx)
		if err != nil {
			return discoverResult{}, err
		}
		return discoverResult{Merchants: list}, nil
	})
	if err != nil {
		return nil, err
	}

	compareTool, err := functiontool.New(functiontool.Config{
		Name:        "search_and_compare",
		Description: "Query all 3 merchants concurrently using MCP, A2A, and Reverse-Proxy REST, apply BREW15/GOLD discounts where supported, and compute optimal split-cart savings.",
	}, func(actx adkagent.Context, args compareArgs) (ComparisonReport, error) {
		rep, err := hunter.SearchAndCompare(actx, args.SKUs)
		if err != nil {
			return ComparisonReport{}, err
		}
		return *rep, nil
	})
	if err != nil {
		return nil, err
	}

	budgetTool, err := functiontool.New(functiontool.Config{
		Name:        "set_budget_and_delegate",
		Description: "Set the shared cumulative autonomous budget cap across all 3 discovered merchants.",
	}, func(_ adkagent.Context, args budgetArgs) (BudgetState, error) {
		b := hunter.UpdateBudget(args.LimitDollars*100, nil, nil)
		return b, nil
	})
	if err != nil {
		return nil, err
	}

	checkoutTool, err := functiontool.New(functiontool.Config{
		Name:        "execute_split_checkout",
		Description: "Execute real UCP create_checkout and complete_checkout across each winning merchant in the deal plan over MCP, A2A, and Proxy REST, honoring the shared CP budget and RFC 9421 webhooks.",
	}, func(actx adkagent.Context, _ dhEmptyArgs) (SplitCheckoutResult, error) {
		res, err := hunter.ExecuteSplitCheckout(actx)
		if err != nil {
			return SplitCheckoutResult{}, err
		}
		return *res, nil
	})
	if err != nil {
		return nil, err
	}

	statusTool, err := functiontool.New(functiontool.Config{
		Name:        "get_budget_and_orders",
		Description: "Inspect remaining shared CP budget, settled orders, and verified RFC 9421 webhooks.",
	}, func(_ adkagent.Context, _ dhEmptyArgs) (HunterState, error) {
		return hunter.Snapshot(), nil
	})
	if err != nil {
		return nil, err
	}

	mock := &dealHunterMockLLM{}
	llm, mode, err := demo.NewGeminiOrMockModel(ctx, modelName, forceMock, mock)
	if err != nil {
		return nil, err
	}
	hunter.SetLLMMode(mode)

	ag, err := llmagent.New(llmagent.Config{
		Name:        "ucp_deal_hunter",
		Model:       llm,
		Description: "Multi-merchant UCP 2026-08-25 Deal Hunter shopping agent speaking MCP, A2A v1.0, and Reverse-Proxy REST.",
		Instruction: "You are the UCP Multi-Merchant Deal Hunter. Use the tools to discover all 3 merchants (/.well-known/ucp), compare prices concurrently across MCP, A2A, and Reverse-Proxy REST (highlighting BREW15/GOLD discounts), respect the shared cumulative autonomous budget, and execute optimal split checkouts with RFC 9421 order webhooks.",
		Tools: []tool.Tool{
			discoverTool,
			compareTool,
			budgetTool,
			checkoutTool,
			statusTool,
		},
	})
	if err != nil {
		return nil, err
	}

	r, err := runner.NewInMemory("ucp-deal-hunter", ag)
	if err != nil {
		return nil, err
	}
	return &hunterAgent{hunter: hunter, runner: r, mode: mode}, nil
}

type dealHunterMockLLM struct{}

func (m *dealHunterMockLLM) Name() string { return "ucp-deal-hunter-mock" }

func (m *dealHunterMockLLM) Capabilities() model.Capabilities { return model.Capabilities{} }

var dollarCapRe = regexp.MustCompile(`\$(\d{2,4})`)

func (m *dealHunterMockLLM) GenerateContent(_ context.Context, req *model.LLMRequest, _ bool) iter.Seq2[*model.LLMResponse, error] {
	return func(yield func(*model.LLMResponse, error) bool) {
		turn := demo.ExtractTurnInfo(req)
		lower := strings.ToLower(turn.UserText)

		switch {
		case strings.Contains(lower, "discover") && !strings.Contains(lower, "compare") && !strings.Contains(lower, "buy"):
			if !turn.HasTool("discover_merchants") {
				yield(demo.FunctionCallResponse("discover_merchants", nil), nil)
				return
			}
			res, _ := turn.LastTool("discover_merchants")
			var b strings.Builder
			b.WriteString("Discovered and negotiated all **3 live UCP `2026-08-25` merchants**:\n")
			if ms, ok := res["merchants"].([]any); ok {
				for _, raw := range ms {
					if m, ok := raw.(map[string]any); ok {
						caps := 0
						if list, ok := m["negotiated_capabilities"].([]any); ok {
							caps = len(list)
						}
						fmt.Fprintf(&b, "- **%v** (`%v`) — UCP `%v`, %d capabilities negotiated\n", m["name"], strings.ToUpper(fmt.Sprint(m["transport"])), m["ucp_version"], caps)
					}
				}
			}
			b.WriteString("\nNext, try **\"Compare Coffee Setup Deals\"** or **\"Execute Optimal Split Checkout\"**.")
			yield(demo.TextResponse(b.String()), nil)

		case strings.Contains(lower, "tight budget") || (strings.Contains(lower, "budget") && dollarCapRe.MatchString(lower)):
			capDollars := int64(100)
			if match := dollarCapRe.FindStringSubmatch(lower); len(match) == 2 {
				if parsed, err := strconv.ParseInt(match[1], 10, 64); err == nil {
					capDollars = parsed
				}
			}
			if !turn.HasTool("set_budget_and_delegate") {
				yield(demo.FunctionCallResponse("set_budget_and_delegate", map[string]any{"limit_dollars": capDollars}), nil)
				return
			}
			if !turn.HasTool("search_and_compare") {
				yield(demo.FunctionCallResponse("search_and_compare", nil), nil)
				return
			}
			if !turn.HasTool("execute_split_checkout") {
				yield(demo.FunctionCallResponse("execute_split_checkout", nil), nil)
				return
			}
			res, _ := turn.LastTool("execute_split_checkout")
			yield(demo.TextResponse(fmt.Sprint(res["message"])), nil)

		case strings.Contains(lower, "buy") || strings.Contains(lower, "split") || strings.Contains(lower, "checkout") || strings.Contains(lower, "execute"):
			if !turn.HasTool("search_and_compare") {
				yield(demo.FunctionCallResponse("search_and_compare", nil), nil)
				return
			}
			if !turn.HasTool("execute_split_checkout") {
				yield(demo.FunctionCallResponse("execute_split_checkout", nil), nil)
				return
			}
			res, _ := turn.LastTool("execute_split_checkout")
			yield(demo.TextResponse(fmt.Sprint(res["message"])), nil)

		case strings.Contains(lower, "order") || strings.Contains(lower, "status") || strings.Contains(lower, "webhook"):
			if !turn.HasTool("get_budget_and_orders") {
				yield(demo.FunctionCallResponse("get_budget_and_orders", nil), nil)
				return
			}
			res, _ := turn.LastTool("get_budget_and_orders")
			orders := 0
			if list, ok := res["orders"].([]any); ok {
				orders = len(list)
			}
			whs := 0
			if list, ok := res["webhooks"].([]any); ok {
				whs = len(list)
			}
			yield(demo.TextResponse(fmt.Sprintf("Current status: **%d order leg(s)** recorded and **%d RFC 9421 verified webhook(s)** received. Open the **Orders & Webhooks** tab for receipt details.", orders, whs)), nil)

		default:
			if !turn.HasTool("search_and_compare") {
				yield(demo.FunctionCallResponse("search_and_compare", nil), nil)
				return
			}
			res, _ := turn.LastTool("search_and_compare")
			var b strings.Builder
			fmt.Fprintf(&b, "Compared all 3 merchants concurrently! Optimal split cart across **%v merchants**: **%v** (saving **%v** vs. %v at %v).\n",
				res["merchant_leg_count"], res["split_total_text"], res["savings_text"], res["single_best_name"], res["single_best_text"])
			if items, ok := res["items"].([]any); ok {
				for _, raw := range items {
					if it, ok := raw.(map[string]any); ok {
						fmt.Fprintf(&b, "- **%v**: win at **%v** (`%v`) for **%v**\n", it["title"], it["winner_name"], strings.ToUpper(fmt.Sprint(it["winner_transport"])), it["best_text"])
					}
				}
			}
			b.WriteString("\nSay **\"Execute Optimal Split Checkout\"** to purchase across all winning transports.")
			yield(demo.TextResponse(b.String()), nil)
		}
	}
}
