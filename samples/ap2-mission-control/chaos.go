package main

// ChaosConfig controls interactive red-team fault injection toggles that
// demonstrate AP2 v0.2 fail-closed cryptographic protections.
type ChaosConfig struct {
	OverBudget  bool `json:"over_budget"`
	TamperPrice bool `json:"tamper_price"`
	RequireOTP  bool `json:"require_otp"`
}

// DemoOTPCode is the deterministic 6-digit step-up code accepted when the
// RequireOTP chaos toggle triggers a processor challenge.
const DemoOTPCode = "482910"

// OverBudgetSurchargeCents is added when OverBudget chaos mode is active so
// even sub-budget items exceed the user's autonomous cap and trigger an
// unresolved_constraint rejection or escalation.
const OverBudgetSurchargeCents int64 = 7500
