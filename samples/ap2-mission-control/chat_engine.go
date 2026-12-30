package main

import (
	"context"
	"fmt"
	"regexp"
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
	State     StudioState      `json:"state"`
}

var localOTPCodeRe = regexp.MustCompile(`\b(\d{6})\b`)

// RunLocalChat routes user messages deterministically against Studio with zero
// ADK/LLM network dependencies so the lean js/wasm build exercises the exact
// same AP2 v0.2 cryptography, selective disclosure, chaos, and audit flows.
func RunLocalChat(ctx context.Context, studio *Studio, message string) (ChatResponse, error) {
	lower := strings.ToLower(strings.TrimSpace(message))
	var trace []ToolTraceEntry
	record := func(name string) {
		trace = append(trace, ToolTraceEntry{Name: name, Status: "done"})
	}

	switch {
	case strings.Contains(lower, "otp") || localOTPCodeRe.MatchString(lower):
		code := DemoOTPCode
		if match := localOTPCodeRe.FindString(lower); match != "" {
			code = match
		}
		res, err := studio.SubmitOTP(ctx, code)
		record("submit_otp_challenge")
		if err != nil {
			return ChatResponse{Reply: fmt.Sprintf("OTP error: %v", err), ToolTrace: trace, State: studio.Snapshot()}, nil
		}
		return ChatResponse{Reply: res.Message, ToolTrace: trace, State: studio.Snapshot()}, nil

	case strings.Contains(lower, "dispute") || strings.Contains(lower, "audit"):
		rep, err := studio.RunDisputeAudit(ctx)
		record("run_dispute_audit")
		if err != nil {
			return ChatResponse{Reply: fmt.Sprintf("Dispute audit error: %v", err), ToolTrace: trace, State: studio.Snapshot()}, nil
		}
		if rep.Passed {
			return ChatResponse{
				Reply:     fmt.Sprintf("**5-Step `VerifyDispute` PASSED** for order `%s` / payment `%s` (%s mode). Open the **Dispute Audit** tab to inspect every cryptographic check.", rep.OrderID, rep.PaymentID, rep.Mode),
				ToolTrace: trace,
				State:     studio.Snapshot(),
			}, nil
		}
		return ChatResponse{
			Reply:     fmt.Sprintf("Dispute audit could not pass: %s", rep.Error),
			ToolTrace: trace,
			State:     studio.Snapshot(),
		}, nil

	case strings.Contains(lower, "escalat") || strings.Contains(lower, "direct") || strings.Contains(lower, "approve anyway"):
		res, err := studio.CompletePurchase(ctx, "", true)
		record("complete_purchase")
		if err != nil {
			return ChatResponse{Reply: fmt.Sprintf("Direct escalation error: %v", err), ToolTrace: trace, State: studio.Snapshot()}, nil
		}
		return ChatResponse{Reply: res.Message, ToolTrace: trace, State: studio.Snapshot()}, nil

	case strings.Contains(lower, "catalog") || strings.Contains(lower, "browse") || strings.Contains(lower, "list"):
		items := studio.ListCatalog(ctx)
		record("browse_catalog")
		var b strings.Builder
		b.WriteString("Here is the live **Atelier Lumen** catalog (UCP `2026-08-25`):\n")
		for _, it := range items {
			fmt.Fprintf(&b, "- **%s** (`%s`) — **%s**\n", it.Title, it.SKU, it.PriceText)
		}
		b.WriteString("\nTell me which item to buy — e.g. *\"Buy the Pour-Over Set\"* or *\"Buy the Camera\"* to test autonomous budget limits.")
		return ChatResponse{Reply: b.String(), ToolTrace: trace, State: studio.Snapshot()}, nil

	default:
		sku := pickLocalSKU(lower)
		if _, err := studio.EnsureDelegation(ctx); err != nil {
			return ChatResponse{}, err
		}
		record("request_wallet_delegation")

		chk, err := studio.CreateCheckout(ctx, sku, 1)
		if err != nil {
			return ChatResponse{}, err
		}
		record("create_checkout")

		res, err := studio.CompletePurchase(ctx, chk.ID, false)
		if err != nil {
			return ChatResponse{}, err
		}
		record("complete_purchase")

		msg := res.Message
		if res.Status == "settled" {
			msg += "\n\nInspect the **Privacy Diff**, **Mandates & Receipts**, and click **Run 5-Step Dispute Audit** on the right."
		}
		return ChatResponse{Reply: msg, ToolTrace: trace, State: studio.Snapshot()}, nil
	}
}

func pickLocalSKU(lower string) string {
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
