package google

import (
	"bytes"
	"encoding/json"
	"fmt"
	"testing"

	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
)

func BenchmarkWriteNativeCommerceFeedTSV(b *testing.B) {
	rows := make([]FeedEligibilityRow, 100)
	for i := range rows {
		rows[i] = FeedEligibilityRow{
			ID:                  fmt.Sprintf("sku_%d", i),
			MerchantItemID:      fmt.Sprintf("m_%d", i),
			CheckoutEligibility: true,
			CartEligibility:     true,
		}
	}
	var buf bytes.Buffer
	b.ReportAllocs()
	for b.Loop() {
		buf.Reset()
		if err := WriteNativeCommerceFeedTSV(&buf, rows); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkParseRiskSignals(b *testing.B) {
	raw := map[string]any{
		SignalGoogleIPAddress:        "198.51.100.1",
		SignalGoogleDeviceType:       "mobile",
		SignalGoogleViewportWidthPx:  float64(390),
		SignalGoogleViewportHeightPx: float64(844),
		SignalUserAgent:              "Mozilla/5.0",
	}
	b.ReportAllocs()
	for b.Loop() {
		_ = ParseRiskSignals(raw)
	}
}

func BenchmarkExtractCheckoutRiskSignals(b *testing.B) {
	req := &schema.CompleteCheckoutRequest{
		Signals: map[string]json.RawMessage{
			SignalGoogleIPAddress: json.RawMessage(`"198.51.100.1"`),
			SignalGoogleLocale:    json.RawMessage(`"en-US"`),
		},
	}
	b.ReportAllocs()
	for b.Loop() {
		_ = ExtractCheckoutRiskSignals(req)
	}
}
