//go:build !js

package main

import (
	"context"
	"fmt"
	"iter"
	"regexp"
	"strings"

	"github.com/abcubed3/ucp-ap2-go/samples/internal/demo"
	adkagent "google.golang.org/adk/v2/agent"
	"google.golang.org/adk/v2/agent/llmagent"
	"google.golang.org/adk/v2/model"
	"google.golang.org/adk/v2/runner"
	"google.golang.org/adk/v2/tool"
	"google.golang.org/adk/v2/tool/functiontool"
)

type emptyArgs struct{}

type browseCatalogResult struct {
	Merchant string        `json:"merchant"`
	Items    []CatalogItem `json:"items"`
}

type delegationResult struct {
	Mode               string `json:"mode"`
	BudgetText         string `json:"budget_text"`
	DelegationVerified bool   `json:"delegation_verified"`
	DPCNonce           string `json:"dpc_nonce,omitempty"`
}

type createCheckoutArgs struct {
	SKU      string `json:"sku" jsonschema:"Product SKU to buy (e.g. SKU-ESPRESSO-PRO, SKU-HEADPHONES-PRO, SKU-CAMERA-PRO, SKU-DESK-LAMP)"`
	Quantity int64  `json:"quantity,omitempty" jsonschema:"Quantity to buy (defaults to 1)"`
}

type createCheckoutResult struct {
	CheckoutID    string `json:"checkout_id"`
	SKU           string `json:"sku"`
	Title         string `json:"title"`
	SignedTotal   string `json:"signed_total"`
	WireTotal     string `json:"wire_total"`
	Tampered      bool   `json:"tampered"`
	CheckoutHash  string `json:"checkout_hash"`
	MerchantID    string `json:"merchant_id"`
}

type completePurchaseArgs struct {
	CheckoutID       string `json:"checkout_id,omitempty" jsonschema:"Checkout session ID returned by create_checkout"`
	EscalateToDirect bool   `json:"escalate_to_direct,omitempty" jsonschema:"Set true to override autonomous mode with Human-Present Direct wallet approval"`
}

type submitOTPArgs struct {
	Code string `json:"code" jsonschema:"6-digit OTP verification code"`
}

type missionAgent struct {
	studio *Studio
	runner *runner.Runner
	mode   string
}

func newMissionAgent(ctx context.Context, studio *Studio, modelName string, forceMock bool) (*missionAgent, error) {
	browseTool, err := functiontool.New(functiontool.Config{
		Name:        "browse_catalog",
		Description: "Browse the Atelier Lumen product catalog and prices.",
	}, func(actx adkagent.Context, _ emptyArgs) (browseCatalogResult, error) {
		items := studio.ListCatalog(actx)
		return browseCatalogResult{Merchant: mcMerchantName, Items: items}, nil
	})
	if err != nil {
		return nil, err
	}

	delegateTool, err := functiontool.New(functiontool.Config{
		Name:        "request_wallet_delegation",
		Description: "Request OpenID4VP (com.emvco.dpc) delegated Open Checkout and Open Payment dSD-JWT mandates from the user wallet.",
	}, func(actx adkagent.Context, _ emptyArgs) (delegationResult, error) {
		w, err := studio.EnsureDelegation(actx)
		if err != nil {
			return delegationResult{}, err
		}
		return delegationResult{
			Mode:               w.Mode,
			BudgetText:         demo.FormatUSD(w.BudgetCents),
			DelegationVerified: w.DelegationVerified,
			DPCNonce:           w.DPCNonce,
		}, nil
	})
	if err != nil {
		return nil, err
	}

	checkoutTool, err := functiontool.New(functiontool.Config{
		Name:        "create_checkout",
		Description: "Create a merchant-signed UCP checkout session with checkout_jwt and detached ap2.merchant_authorization.",
	}, func(actx adkagent.Context, args createCheckoutArgs) (createCheckoutResult, error) {
		if args.SKU == "" {
			args.SKU = "SKU-ESPRESSO-PRO"
		}
		chk, err := studio.CreateCheckout(actx, args.SKU, args.Quantity)
		if err != nil {
			return createCheckoutResult{}, err
		}
		return createCheckoutResult{
			CheckoutID:   chk.ID,
			SKU:          chk.SKU,
			Title:        chk.Title,
			SignedTotal:  demo.FormatUSD(chk.OriginalCents),
			WireTotal:    demo.FormatUSD(chk.WireCents),
			Tampered:     chk.Tampered,
			CheckoutHash: chk.CheckoutHash,
			MerchantID:   mcMerchantID,
		}, nil
	})
	if err != nil {
		return nil, err
	}

	purchaseTool, err := functiontool.New(functiontool.Config{
		Name:        "complete_purchase",
		Description: "Execute the 4-role AP2 v0.2 checkout, Credential Provider token minting, and Payment Processor settlement.",
	}, func(actx adkagent.Context, args completePurchaseArgs) (PurchaseResult, error) {
		res, err := studio.CompletePurchase(actx, args.CheckoutID, args.EscalateToDirect)
		if err != nil {
			return PurchaseResult{}, err
		}
		return *res, nil
	})
	if err != nil {
		return nil, err
	}

	otpTool, err := functiontool.New(functiontool.Config{
		Name:        "submit_otp_challenge",
		Description: "Submit the 6-digit OTP step-up verification code to release a held MPP settlement.",
	}, func(actx adkagent.Context, args submitOTPArgs) (PurchaseResult, error) {
		res, err := studio.SubmitOTP(actx, args.Code)
		if err != nil {
			return PurchaseResult{}, err
		}
		return *res, nil
	})
	if err != nil {
		return nil, err
	}

	disputeTool, err := functiontool.New(functiontool.Config{
		Name:        "run_dispute_audit",
		Description: "Run the normative 5-step verify.VerifyDispute cryptographic audit across checkout/payment mandates and receipts.",
	}, func(actx adkagent.Context, _ emptyArgs) (DisputeReport, error) {
		rep, err := studio.RunDisputeAudit(actx)
		if err != nil {
			return DisputeReport{}, err
		}
		return *rep, nil
	})
	if err != nil {
		return nil, err
	}

	mock := &missionMockLLM{}
	llm, mode, err := demo.NewGeminiOrMockModel(ctx, modelName, forceMock, mock)
	if err != nil {
		return nil, err
	}
	studio.SetLLMMode(mode)

	ag, err := llmagent.New(llmagent.Config{
		Name:        "ap2_shopping_agent",
		Model:       llm,
		Description: "Interactive AP2 v0.2 + UCP shopping agent interacting with Wallet, Merchant, Credential Provider, and Payment Processor.",
		Instruction: "You are the AP2 Mission Control Shopping Agent. Use the provided tools to browse the Atelier Lumen catalog, request OpenID4VP wallet delegation, create signed checkouts, complete purchases (including Human-Present Direct escalation when autonomous limits are exceeded), submit OTP challenges, and run the 5-step dispute audit. Always cite exact USD totals, order/payment IDs, and selective disclosure outcomes concisely.",
		Tools: []tool.Tool{
			browseTool,
			delegateTool,
			checkoutTool,
			purchaseTool,
			otpTool,
			disputeTool,
		},
	})
	if err != nil {
		return nil, err
	}

	r, err := runner.NewInMemory("ap2-mission-control", ag)
	if err != nil {
		return nil, err
	}
	return &missionAgent{studio: studio, runner: r, mode: mode}, nil
}

// missionMockLLM deterministically drives real ADK tool loops when no Gemini
// API key is configured (or -mock-llm is set).
type missionMockLLM struct{}

func (m *missionMockLLM) Name() string { return "ap2-mission-mock" }

func (m *missionMockLLM) Capabilities() model.Capabilities { return model.Capabilities{} }

var otpCodeRe = regexp.MustCompile(`\b(\d{6})\b`)

func (m *missionMockLLM) GenerateContent(_ context.Context, req *model.LLMRequest, _ bool) iter.Seq2[*model.LLMResponse, error] {
	return func(yield func(*model.LLMResponse, error) bool) {
		turn := demo.ExtractTurnInfo(req)
		lower := strings.ToLower(turn.UserText)

		switch {
		case strings.Contains(lower, "otp") || otpCodeRe.MatchString(lower):
			if !turn.HasTool("submit_otp_challenge") {
				code := DemoOTPCode
				if match := otpCodeRe.FindString(lower); match != "" {
					code = match
				}
				yield(demo.FunctionCallResponse("submit_otp_challenge", map[string]any{"code": code}), nil)
				return
			}
			res, _ := turn.LastTool("submit_otp_challenge")
			yield(demo.TextResponse(fmt.Sprint(res["message"])), nil)

		case strings.Contains(lower, "dispute") || strings.Contains(lower, "audit"):
			if !turn.HasTool("run_dispute_audit") {
				yield(demo.FunctionCallResponse("run_dispute_audit", nil), nil)
				return
			}
			res, _ := turn.LastTool("run_dispute_audit")
			if passed, _ := res["passed"].(bool); passed {
				yield(demo.TextResponse(fmt.Sprintf("**5-Step `VerifyDispute` PASSED** for order `%v` / payment `%v` (%v mode). Open the **Dispute Audit** tab to inspect every cryptographic check.", res["order_id"], res["payment_id"], res["mode"])), nil)
				return
			}
			yield(demo.TextResponse(fmt.Sprintf("Dispute audit could not pass: %v", res["error"])), nil)

		case strings.Contains(lower, "escalat") || strings.Contains(lower, "direct") || strings.Contains(lower, "approve anyway"):
			if !turn.HasTool("complete_purchase") {
				yield(demo.FunctionCallResponse("complete_purchase", map[string]any{"escalate_to_direct": true}), nil)
				return
			}
			res, _ := turn.LastTool("complete_purchase")
			yield(demo.TextResponse(fmt.Sprint(res["message"])), nil)

		case strings.Contains(lower, "catalog") || strings.Contains(lower, "browse") || strings.Contains(lower, "list"):
			if !turn.HasTool("browse_catalog") {
				yield(demo.FunctionCallResponse("browse_catalog", nil), nil)
				return
			}
			res, _ := turn.LastTool("browse_catalog")
			var b strings.Builder
			b.WriteString("Here is the live **Atelier Lumen** catalog (UCP `2026-08-25`):\n")
			if items, ok := res["items"].([]any); ok {
				for _, raw := range items {
					if it, ok := raw.(map[string]any); ok {
						fmt.Fprintf(&b, "- **%v** (`%v`) — **%v**\n", it["title"], it["sku"], it["price_text"])
					}
				}
			}
			b.WriteString("\nTell me which item to buy — e.g. *\"Buy the Pour-Over Set\"* or *\"Buy the Camera\"* to test autonomous budget limits.")
			yield(demo.TextResponse(b.String()), nil)

		default:
			sku := pickSKUFromPrompt(lower)
			if !turn.HasTool("request_wallet_delegation") {
				yield(demo.FunctionCallResponse("request_wallet_delegation", nil), nil)
				return
			}
			if !turn.HasTool("create_checkout") {
				yield(demo.FunctionCallResponse("create_checkout", map[string]any{"sku": sku, "quantity": 1}), nil)
				return
			}
			if !turn.HasTool("complete_purchase") {
				chk, _ := turn.LastTool("create_checkout")
				chkID := fmt.Sprint(chk["checkout_id"])
				yield(demo.FunctionCallResponse("complete_purchase", map[string]any{"checkout_id": chkID}), nil)
				return
			}
			res, _ := turn.LastTool("complete_purchase")
			msg := fmt.Sprint(res["message"])
			if res["status"] == "settled" {
				msg += "\n\nInspect the **Privacy Diff**, **Mandates & Receipts**, and click **Run 5-Step Dispute Audit** on the right."
			}
			yield(demo.TextResponse(msg), nil)
		}
	}
}

func pickSKUFromPrompt(lower string) string {
	switch {
	case strings.Contains(lower, "camera") || strings.Contains(lower, "260") || strings.Contains(lower, "over budget") || strings.Contains(lower, "rangefinder"):
		return "SKU-CAMERA-PRO"
	case strings.Contains(lower, "headphone") || strings.Contains(lower, "audio") || strings.Contains(lower, "199"):
		return "SKU-HEADPHONES-PRO"
	case strings.Contains(lower, "lamp") || strings.Contains(lower, "desk") || strings.Contains(lower, "85"):
		return "SKU-DESK-LAMP"
	default:
		return "SKU-ESPRESSO-PRO"
	}
}
