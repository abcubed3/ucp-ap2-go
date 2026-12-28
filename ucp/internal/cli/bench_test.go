package cli

import (
	"fmt"
	"strings"
	"testing"
)

func BenchmarkParseFeedCSV(b *testing.B) {
	var sb strings.Builder
	sb.WriteString("id,merchant_item_id,checkout_eligibility,cart_eligibility\n")
	for i := range 100 {
		fmt.Fprintf(&sb, "sku_%d,m_%d,true,true\n", i, i)
	}
	raw := []byte(sb.String())
	b.ReportAllocs()
	for b.Loop() {
		if _, err := parseFeedCSV(raw); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkParseFeedJSON(b *testing.B) {
	var sb strings.Builder
	sb.WriteByte('[')
	for i := range 100 {
		if i > 0 {
			sb.WriteByte(',')
		}
		fmt.Fprintf(&sb, `{"id":"sku_%d","merchant_item_id":"m_%d","checkout_eligibility":true,"cart_eligibility":true}`, i, i)
	}
	sb.WriteByte(']')
	raw := []byte(sb.String())
	b.ReportAllocs()
	for b.Loop() {
		if _, err := parseFeedJSON(raw); err != nil {
			b.Fatal(err)
		}
	}
}
