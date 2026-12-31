package transport

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"slices"
	"testing"
	"time"

	"ap2.abcubed3.dev/jcs"
	"ucp.abcubed3.dev/discovery"
	"ucp.abcubed3.dev/schema"
	"ucp.abcubed3.dev/signing"
)

func TestEnvelopeEnginePrecomputedCheckoutMetaAndTTLSkew(t *testing.T) {
	t.Parallel()

	fixedNow := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	expTime := fixedNow.Add(30 * time.Minute)
	skew := 2 * time.Minute

	agentPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(P256): %v", err)
	}
	agentJWK, err := signing.ECDSAPublicKeyToJWK("agent-skew-k1", &agentPriv.PublicKey)
	if err != nil {
		t.Fatalf("ECDSAPublicKeyToJWK: %v", err)
	}

	merchProf := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version: schema.SpecVersion,
			Capabilities: map[string][]discovery.CapabilityEntry{
				schema.CapabilityCheckoutID: {{Version: schema.SpecVersion, Spec: "https://ucp.dev/" + schema.SpecVersion + "/specification/checkout"}},
				schema.AP2MandateExtensionID: {{
					Version: schema.SpecVersion,
					Spec:    "https://ucp.dev/" + schema.SpecVersion + "/specification/ap2",
					Extends: []string{schema.CapabilityCheckoutID},
					Config:  json.RawMessage(`{"vp_formats_supported":{"dc+sd-jwt":{}}}`),
				}},
			},
		},
		Keys: []discovery.SigningKey{agentJWK},
	}

	rawResp := json.RawMessage(`{"id":"chk_skew_1","status":"ready_for_complete","currency":"USD","expires_at":"` + expTime.Format(time.RFC3339) + `","ucp":{"version":"` + schema.SpecVersion + `","capabilities":{"` + schema.CapabilityCheckoutID + `":[{"version":"` + schema.SpecVersion + `"}],"` + schema.AP2MandateExtensionID + `":[{"version":"` + schema.SpecVersion + `"}]}},"line_items":[{"id":"li_1","item":{"id":"SKU-1"},"quantity":1}],"totals":[{"type":"total","amount":3500}]}`)
	sentinelHash := "precomputed-digest-sentinel"

	store := NewMemoryCheckoutSessionStore(16, 10*time.Minute, func() time.Time { return fixedNow })
	engine := NewEnvelopeEngine(
		rawEnvelopeFunc(func(_ context.Context, _ *OperationEnvelope) (*RawCallResult, error) {
			return &RawCallResult{
				StatusCode: http.StatusCreated,
				RawBody:    slices.Clone(rawResp),
				CheckoutMeta: &PrecomputedCheckoutMeta{
					CheckoutHash:     sentinelHash,
					TotalAmount:      3500,
					AuthorizedAmount: 3500,
					HasAmounts:       true,
					LineItemSKUs:     []string{"SKU-1"},
					HasLineItemSKUs:  true,
				},
			}, nil
		}),
		WithServerProfiles(merchProf),
		WithMerchantURL("https://merchant.example"),
		WithCheckoutSessionStore(store),
		WithClock(func() time.Time { return fixedNow }),
		WithAgentProfileResolver(func(_ context.Context, _ string) (*discovery.Profile, error) {
			return merchProf, nil
		}),
		WithWireValidationMode(WireValidationDisabled),
		func(c *wrapperConfig) {
			c.sessionTTLSkew = skew
		},
	)

	res, err := engine.HandleEnvelope(t.Context(), &OperationEnvelope{
		Operation: OpCreateCheckout,
		Meta: RequestMeta{
			AgentProfileURL: "https://agent.example/.well-known/ucp",
		},
	})
	if err != nil {
		t.Fatalf("HandleEnvelope: %v", err)
	}
	if res.CheckoutMeta == nil || res.CheckoutMeta.CheckoutHash != sentinelHash {
		t.Fatalf("expected unmodified res.CheckoutMeta to remain set, got %+v", res.CheckoutMeta)
	}

	rec, found, err := store.Get(t.Context(), SessionKey{MerchantID: "https://merchant.example", CheckoutID: "chk_skew_1"})
	if err != nil || !found {
		t.Fatalf("store.Get = (%+v, %v, %v), want found=true", rec, found, err)
	}
	if rec.CheckoutHash != sentinelHash {
		t.Fatalf("expected EnvelopeEngine to reuse precomputed CheckoutHash %q, got %q", sentinelHash, rec.CheckoutHash)
	}
	if !rec.AP2Locked {
		t.Fatal("expected AP2Locked=true")
	}
	if wantExp := expTime.Add(skew); !rec.ExpiresAt.Equal(wantExp) {
		t.Fatalf("ExpiresAt = %v, want %v (with sessionTTLSkew)", rec.ExpiresAt, wantExp)
	}

	// Verify that when SanitizeMessage mutates messages, stale CheckoutMeta is ignored and recomputed.
	rawWithPII := json.RawMessage(`{"id":"chk_skew_2","status":"ready_for_complete","currency":"USD","expires_at":"` + expTime.Format(time.RFC3339) + `","messages":[{"type":"info","code":"note","message":"Email buyer@example.com"}],"ucp":{"version":"` + schema.SpecVersion + `","capabilities":{"` + schema.CapabilityCheckoutID + `":[{"version":"` + schema.SpecVersion + `"}],"` + schema.AP2MandateExtensionID + `":[{"version":"` + schema.SpecVersion + `"}]}},"line_items":[{"id":"li_1","item":{"id":"SKU-1"},"quantity":1}],"totals":[{"type":"total","amount":3500}]}`)
	engineMut := NewEnvelopeEngine(
		rawEnvelopeFunc(func(_ context.Context, _ *OperationEnvelope) (*RawCallResult, error) {
			return &RawCallResult{
				StatusCode: http.StatusCreated,
				RawBody:    slices.Clone(rawWithPII),
				CheckoutMeta: &PrecomputedCheckoutMeta{
					CheckoutHash:     sentinelHash,
					TotalAmount:      3500,
					AuthorizedAmount: 3500,
					HasAmounts:       true,
					LineItemSKUs:     []string{"SKU-1"},
					HasLineItemSKUs:  true,
				},
			}, nil
		}),
		WithServerProfiles(merchProf),
		WithMerchantURL("https://merchant.example"),
		WithCheckoutSessionStore(store),
		WithClock(func() time.Time { return fixedNow }),
		WithAgentProfileResolver(func(_ context.Context, _ string) (*discovery.Profile, error) {
			return merchProf, nil
		}),
		WithWireValidationMode(WireValidationDisabled),
		func(c *wrapperConfig) {
			c.sessionTTLSkew = skew
		},
	)
	resMut, err := engineMut.HandleEnvelope(t.Context(), &OperationEnvelope{
		Operation: OpCreateCheckout,
		Meta: RequestMeta{
			AgentProfileURL: "https://agent.example/.well-known/ucp",
		},
	})
	if err != nil {
		t.Fatalf("HandleEnvelope(mutated): %v", err)
	}
	if resMut.CheckoutMeta != nil {
		t.Fatalf("expected stale CheckoutMeta cleared on body mutation, got %+v", resMut.CheckoutMeta)
	}
	wantHash, err := jcs.DigestSHA256Base64URLExcluding(resMut.RawBody, "ap2")
	if err != nil {
		t.Fatalf("DigestSHA256Base64URLExcluding: %v", err)
	}
	recMut, found, err := store.Get(t.Context(), SessionKey{MerchantID: "https://merchant.example", CheckoutID: "chk_skew_2"})
	if err != nil || !found {
		t.Fatalf("store.Get(chk_skew_2) = (%+v, %v, %v), want found=true", recMut, found, err)
	}
	if recMut.CheckoutHash != wantHash || recMut.CheckoutHash == sentinelHash {
		t.Fatalf("mutated CheckoutHash = %q, want recomputed %q", recMut.CheckoutHash, wantHash)
	}
}
