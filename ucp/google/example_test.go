package google_test

import (
	"bytes"
	"fmt"

	"github.com/abcubed3/ucp-ap2-go/ucp/google"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
)

func ExampleNewGatewayGooglePayHandler() {
	h := google.NewGatewayGooglePayHandler(
		"gpay_primary",
		google.GooglePayEnvProduction,
		google.GooglePayMerchantInfo{
			MerchantID:     "BCR2DN4T12345678",
			MerchantName:   "Example Coffee Roasters",
			MerchantOrigin: "shop.example.com",
		},
		"stripe",
		"acct_12345",
		[]string{"VISA", "MASTERCARD"},
	)

	entry, err := h.ToSchemaHandler()
	if err != nil {
		panic(err)
	}
	parsed, err := google.ParseGooglePayHandler(entry)
	if err != nil {
		panic(err)
	}
	fmt.Println(parsed.ID, parsed.Version, parsed.Config.Environment)
	// Output:
	// gpay_primary 2026-01-23 PRODUCTION
}

func ExampleNewRecoverableError() {
	msg := google.NewRecoverableError(
		google.ErrCodePaymentDeclined,
		"Card declined for buyer alice@example.com",
		"$.payment",
	)
	fmt.Println(msg.Type, msg.Code, msg.Severity, msg.Message)
	// Output:
	// error payment_declined recoverable Card declined for buyer [REDACTED]
}

func ExampleParseRiskSignals() {
	signals := google.ParseRiskSignals(map[string]any{
		google.SignalGoogleIPAddress:   "203.0.113.10",
		google.SignalGoogleDeviceType:  "MOBILE",
		google.SignalGoogleUserCountry: "United States",
		"com.vendor.unknown_signal":    "ignored-safely",
	})
	fmt.Println(signals.IPAddress, signals.DeviceType, signals.UserCountry)
	// Output:
	// 203.0.113.10 MOBILE United States
}

func ExampleWriteNativeCommerceFeedTSV() {
	var buf bytes.Buffer
	err := google.WriteNativeCommerceFeedTSV(&buf, []google.FeedEligibilityRow{
		{
			ID:                  "sku_espresso",
			MerchantItemID:      "COFFEE-ESP-001",
			CheckoutEligibility: true,
			CartEligibility:     true,
		},
		{
			ID:                  "sku_subscription",
			MerchantItemID:      "SUB-MONTHLY-001",
			CheckoutEligibility: false,
			CartEligibility:     true,
		},
	})
	if err != nil {
		panic(err)
	}
	fmt.Print(buf.String())
	// Output:
	// id	merchant_item_id	native_commerce(checkout_eligibility:cart_eligibility)
	// sku_espresso	COFFEE-ESP-001	TRUE:TRUE
	// sku_subscription	SUB-MONTHLY-001	FALSE:TRUE
}

func ExampleApplyTaxInclusiveTotals() {
	totals := google.ApplyTaxInclusiveTotals([]schema.Total{
		{Type: "subtotal", Amount: 2000},
		{Type: "tax", Amount: 200},
		{Type: "fulfillment", Amount: 500},
		{Type: "total", Amount: 2700},
	})
	for _, t := range totals {
		fmt.Printf("%s=%d (%s)\n", t.Type, t.Amount, t.DisplayText)
	}
	// Output:
	// subtotal=2200 (Subtotal (including taxes))
	// fulfillment=500 ()
	// total=2700 ()
}
