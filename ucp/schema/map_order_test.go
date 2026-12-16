package schema_test

import (
	"slices"
	"testing"

	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
)

func TestOrderedMapKeys(t *testing.T) {
	if got := schema.OrderedMapKeys[int](nil, []string{"a"}); got != nil {
		t.Fatalf("OrderedMapKeys(nil) = %v, want nil", got)
	}
	if got := schema.OrderedMapKeys(map[string]int{}, []string{"a"}); got != nil {
		t.Fatalf("OrderedMapKeys(empty) = %v, want nil", got)
	}

	m := map[string]int{"charlie": 3, "alpha": 1, "bravo": 2, "delta": 4}

	cases := []struct {
		name      string
		preferred []string
		want      []string
	}{
		{
			name:      "empty preferred",
			preferred: nil,
			want:      []string{"alpha", "bravo", "charlie", "delta"},
		},
		{
			name:      "full preferred",
			preferred: []string{"delta", "bravo", "alpha", "charlie"},
			want:      []string{"delta", "bravo", "alpha", "charlie"},
		},
		{
			name:      "partial with duplicates and unknowns",
			preferred: []string{"missing1", "charlie", "alpha", "charlie", "missing2"},
			want:      []string{"charlie", "alpha", "bravo", "delta"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := schema.OrderedMapKeys(m, tc.preferred)
			if !slices.Equal(got, tc.want) {
				t.Fatalf("OrderedMapKeys(%v) = %v, want %v", tc.preferred, got, tc.want)
			}
		})
	}
}

func TestUCPMetaOrderedNames(t *testing.T) {
	profMeta := schema.ProfileUCPMeta{
		Version: schema.SpecVersion,
		Services: map[string][]schema.ServiceBinding{
			"com.example.b": {{Version: schema.SpecVersion, Transport: "rest"}},
			"com.example.a": {{Version: schema.SpecVersion, Transport: "mcp"}},
		},
		Capabilities: map[string][]schema.CapabilityEntry{
			"dev.ucp.shopping.checkout": {{Version: schema.SpecVersion}},
			"dev.ucp.shopping.cart":     {{Version: schema.SpecVersion}},
		},
		PaymentHandlers: map[string][]schema.PaymentHandlerEntry{
			"com.example.wallet": {{ID: "w1", Version: "1.0"}},
			"com.example.card":   {{ID: "c1", Version: "1.0"}},
		},
		MapOrder: map[string][]string{
			"services":         {"com.example.b"},
			"capabilities":     {"dev.ucp.shopping.checkout", "nonexistent", "dev.ucp.shopping.checkout"},
			"payment_handlers": {"com.example.wallet"},
		},
	}
	if got := profMeta.OrderedServiceNames(); !slices.Equal(got, []string{"com.example.b", "com.example.a"}) {
		t.Fatalf("ProfileUCPMeta.OrderedServiceNames() = %v", got)
	}
	if got := profMeta.OrderedCapabilityNames(); !slices.Equal(got, []string{"dev.ucp.shopping.checkout", "dev.ucp.shopping.cart"}) {
		t.Fatalf("ProfileUCPMeta.OrderedCapabilityNames() = %v", got)
	}
	if got := profMeta.OrderedPaymentHandlerNames(); !slices.Equal(got, []string{"com.example.wallet", "com.example.card"}) {
		t.Fatalf("ProfileUCPMeta.OrderedPaymentHandlerNames() = %v", got)
	}

	ucpMeta := schema.UCPMeta{
		Version:         profMeta.Version,
		Services:        profMeta.Services,
		Capabilities:    profMeta.Capabilities,
		PaymentHandlers: profMeta.PaymentHandlers,
		MapOrder:        profMeta.MapOrder,
	}
	if got := ucpMeta.OrderedServiceNames(); !slices.Equal(got, []string{"com.example.b", "com.example.a"}) {
		t.Fatalf("UCPMeta.OrderedServiceNames() = %v", got)
	}
	if got := ucpMeta.OrderedCapabilityNames(); !slices.Equal(got, []string{"dev.ucp.shopping.checkout", "dev.ucp.shopping.cart"}) {
		t.Fatalf("UCPMeta.OrderedCapabilityNames() = %v", got)
	}
	if got := ucpMeta.OrderedPaymentHandlerNames(); !slices.Equal(got, []string{"com.example.wallet", "com.example.card"}) {
		t.Fatalf("UCPMeta.OrderedPaymentHandlerNames() = %v", got)
	}
}
