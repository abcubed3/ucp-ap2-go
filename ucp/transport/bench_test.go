package transport

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
	"time"

	"ucp.abcubed3.dev/discovery"
	"ucp.abcubed3.dev/schema"
)

func BenchmarkCloneAnyMap(b *testing.B) {
	m := map[string]any{
		"name":   "widget",
		"qty":    2,
		"nested": map[string]any{"a": "b", "c": []any{1, 2, 3}},
	}
	b.ReportAllocs()
	for b.Loop() {
		_ = cloneAnyMap(m)
	}
}

func BenchmarkValidateResourceID(b *testing.B) {
	b.ReportAllocs()
	for b.Loop() {
		if err := ValidateResourceID("chk_01J9XYZ1234567890"); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkReadLimitedWithHint(b *testing.B) {
	payload := bytes.Repeat([]byte("a"), 4096)
	b.ReportAllocs()
	for b.Loop() {
		r := bytes.NewReader(payload)
		if _, err := ReadLimitedWithHint(r, 1<<20, int64(len(payload))); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkMemoryIdempotencyStoreAcquireInFlightSaturated(b *testing.B) {
	ctx := b.Context()
	now := time.Unix(1_700_000_000, 0).UTC()
	clock := func() time.Time { return now }
	reqHash := sha256.Sum256([]byte(`{"currency":"USD"}`))
	resp := CachedResponse{StatusCode: http.StatusCreated, Body: []byte(`{"id":"chk_1"}`)}

	for _, n := range []int{256, 1024, 4096, 16384} {
		b.Run(fmt.Sprintf("N=%d", n), func(b *testing.B) {
			store := NewMemoryIdempotencyStore(n, clock)
			for i := range n - 1 {
				key := IdempotencyKey{
					MerchantID: "https://merchant.example",
					Operation:  OpCreateCheckout,
					Key:        fmt.Sprintf("inflight_%d", i),
				}
				if _, _, err := store.Acquire(ctx, key, reqHash, time.Hour); err != nil {
					b.Fatalf("seed inflight %d: %v", i, err)
				}
			}
			seedLease, _, err := store.Acquire(ctx, IdempotencyKey{
				MerchantID: "https://merchant.example",
				Operation:  OpCreateCheckout,
				Key:        "completed_seed",
			}, reqHash, time.Hour)
			if err != nil {
				b.Fatalf("seed completed: %v", err)
			}
			if err := store.Complete(ctx, seedLease, resp, time.Hour); err != nil {
				b.Fatalf("complete seed: %v", err)
			}

			b.ReportAllocs()
			b.ResetTimer()
			var seq int
			for b.Loop() {
				seq++
				key := IdempotencyKey{
					MerchantID: "https://merchant.example",
					Operation:  OpCreateCheckout,
					Key:        fmt.Sprintf("idem_%d", seq),
				}
				lease, _, err := store.Acquire(ctx, key, reqHash, time.Hour)
				if err != nil {
					b.Fatalf("Acquire(%d): %v", seq, err)
				}
				if err := store.Complete(ctx, lease, resp, time.Hour); err != nil {
					b.Fatalf("Complete(%d): %v", seq, err)
				}
			}
		})
	}
}

func buildBenchCheckoutPayload(nItems int) []byte {
	items := make([]map[string]any, nItems)
	subtotal := int64(0)
	for i := range nItems {
		price := int64(1000 + (i%5)*250)
		subtotal += price
		items[i] = map[string]any{
			"id":       fmt.Sprintf("li_%03d", i),
			"quantity": 1,
			"item": map[string]any{
				"id":    fmt.Sprintf("sku_%03d", i),
				"title": fmt.Sprintf("Menu Item %03d with description", i),
				"price": price,
			},
			"totals": []map[string]any{
				{"type": "subtotal", "amount": price},
				{"type": "total", "amount": price},
			},
		}
	}
	tip := int64(500)
	payload := map[string]any{
		"id":         "chk_bench_0123456789abcdef",
		"status":     "ready_for_complete",
		"currency":   "USD",
		"line_items": items,
		"totals": []map[string]any{
			{"type": "subtotal", "amount": subtotal},
			{"type": "tip", "amount": tip},
			{"type": "total", "amount": subtotal + tip},
		},
		"messages": []map[string]any{
			{"type": "info", "code": "note", "message": "Order prepared by chef@merchant.example"},
		},
		schema.FoodTipExtensionID: map[string]any{
			"mode":          "custom",
			"custom_amount": tip,
			"currency":      "USD",
		},
	}
	b, err := json.Marshal(payload)
	if err != nil {
		panic(err)
	}
	return b
}

type benchEnvelopeHandler struct {
	raw []byte
}

func (h benchEnvelopeHandler) HandleEnvelope(_ context.Context, _ *OperationEnvelope) (*RawCallResult, error) {
	return &RawCallResult{
		StatusCode: http.StatusOK,
		RawBody:    h.raw,
	}, nil
}

func BenchmarkEnvelopeEngineHandleEnvelopeCheckout(b *testing.B) {
	profile := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version: schema.SpecVersion,
			Capabilities: map[string][]discovery.CapabilityEntry{
				schema.CapabilityCheckoutID: {{Version: schema.SpecVersion}},
			},
		},
	}
	agentURL := "https://agent.example/.well-known/ucp"
	for _, n := range []int{10, 50, 100} {
		rawResp := buildBenchCheckoutPayload(n)
		b.Run(fmt.Sprintf("items=%d", n), func(b *testing.B) {
			engine := NewEnvelopeEngine(
				benchEnvelopeHandler{raw: rawResp},
				WithMerchantProfile(profile),
				WithMerchantURL("https://merchant.example"),
				WithRequireUCPAgent(true),
				WithWireValidationMode(WireValidationRequestOnly),
				WithAgentProfileResolver(func(_ context.Context, _ string) (*discovery.Profile, error) {
					return profile, nil
				}),
			)
			env := &OperationEnvelope{
				Operation:   OpGetCheckout,
				ResourceID:  "chk_bench_0123456789abcdef",
				SpecVersion: schema.SpecVersion,
				Meta: RequestMeta{
					Transport: "rest",
					AgentProfileHeader: `profile="` + agentURL + `"`,
				},
			}
			ctx := b.Context()
			b.ReportAllocs()
			for b.Loop() {
				if _, err := engine.HandleEnvelope(ctx, env); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
