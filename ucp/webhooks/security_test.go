package webhooks

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"ucp.abcubed3.dev/discovery"
	"ucp.abcubed3.dev/schema"
	"ucp.abcubed3.dev/signing"
)

func TestSecurityUnsignedUCPAgentRejectedAndMultipleIdemKey(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_700_000_000, 0).UTC()
	var calls atomic.Int32
	h := NewReceiverHandler(
		func(_ context.Context, _ Event) error {
			calls.Add(1)
			return nil
		},
		WithPublicKey(&priv.PublicKey),
		WithReceiverClock(func() time.Time { return now }),
		WithDeduplicationStore(NewMemoryDeduplicationStore(16, func() time.Time { return now })),
	)

	body, _ := json.Marshal(Event{
		EventID:    "evt_1",
		EventType:  EventOrderCreated,
		OccurredAt: now,
		MerchantID: "https://merchant.example",
		OrderID:    "ord_1",
	})
	req := httptest.NewRequest(http.MethodPost, "https://platform.example/webhooks", bytes.NewReader(body))
	req.Header.Set(HeaderIdempotencyKey, "evt_1")
	req.Header.Set("Content-Type", "application/json")
	if err := signing.SignRequest(req, signing.SignOptions{
		Signer:            priv,
		KeyID:             "k1",
		Clock:             func() time.Time { return now },
		CoveredComponents: []string{"@method", "@authority", "@path", "content-digest", "idempotency-key"},
	}); err != nil {
		t.Fatal(err)
	}
	// Inject unsigned UCP-Agent header after signing.
	req.Header.Set("UCP-Agent", `profile="https://attacker.example/p"`)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code == http.StatusOK {
		t.Fatal("receiver accepted unsigned UCP-Agent header")
	}

	// Duplicate Idempotency-Key headers must be rejected.
	req2 := httptest.NewRequest(http.MethodPost, "https://platform.example/webhooks", bytes.NewReader(body))
	req2.Header.Add(HeaderIdempotencyKey, "evt_1")
	req2.Header.Add(HeaderIdempotencyKey, "evt_2")
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusBadRequest {
		t.Fatalf("duplicate Idempotency-Key status = %d, want 400", rec2.Code)
	}
	if calls.Load() != 0 {
		t.Fatalf("handler called %d times, want 0", calls.Load())
	}
}

func TestSecurityDynamicProfileSenderAuthorizationAndDedupIsolation(t *testing.T) {
	attackerPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	victimPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	attackerJWK, err := signing.ECDSAPublicKeyToJWK("att-k1", &attackerPriv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	victimJWK, err := signing.ECDSAPublicKeyToJWK("vic-k1", &victimPriv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_700_000_000, 0).UTC()

	makeProfile := func(key discovery.SigningKey) *discovery.Profile {
		return &discovery.Profile{
			UCP: discovery.ProfileUCPMeta{
				Version:  schema.SpecVersion,
				Services: map[string][]discovery.ServiceBinding{},
				Capabilities: map[string][]discovery.CapabilityEntry{
					schema.CapabilityOrderID: {{
						Version: schema.SpecVersion,
						Spec:    "https://ucp.dev/2026-08-25/specification/order",
						Schema:  "https://ucp.dev/2026-08-25/schemas/order.schema.json",
					}},
				},
				PaymentHandlers: map[string][]discovery.PaymentHandlerEntry{},
			},
			Keys: []discovery.SigningKey{key},
		}
	}

	var attackerFetches atomic.Int32
	profSrv := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.Host {
		case "attacker.example":
			attackerFetches.Add(1)
			_ = json.NewEncoder(w).Encode(makeProfile(attackerJWK))
		case "victim.example":
			_ = json.NewEncoder(w).Encode(makeProfile(victimJWK))
		default:
			http.NotFound(w, r)
		}
	}))
	fetcher := discovery.NewFetcher(
		discovery.WithHTTPClient(profSrv.Client()),
		discovery.WithClock(func() time.Time { return now }),
	)

	signWebhook := func(priv *ecdsa.PrivateKey, kid, profileURL, merchantID, eventID string) *http.Request {
		body, _ := json.Marshal(Event{
			EventID:    eventID,
			EventType:  EventOrderCreated,
			OccurredAt: now,
			MerchantID: merchantID,
			OrderID:    "ord_sec_1",
		})
		req := httptest.NewRequest(http.MethodPost, "https://platform.example/webhooks", bytes.NewReader(body))
		req.Header.Set(HeaderIdempotencyKey, eventID)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("UCP-Agent", `profile="`+profileURL+`"`)
		if err := signing.SignRequest(req, signing.SignOptions{
			Signer:            priv,
			KeyID:             kid,
			Clock:             func() time.Time { return now },
			CoveredComponents: []string{"@method", "@authority", "@path", "content-digest", "idempotency-key", "ucp-agent"},
		}); err != nil {
			t.Fatalf("SignRequest: %v", err)
		}
		return req
	}

	// 1. Without allowlist, attacker profile cannot forge victim merchant_id or poison dedup.
	var delivered atomic.Int32
	h := NewReceiverHandler(
		func(_ context.Context, _ Event) error {
			delivered.Add(1)
			return nil
		},
		WithProfileFetcher(fetcher),
		WithRequireUCPAgent(true),
		WithReceiverClock(func() time.Time { return now }),
		WithDeduplicationStore(NewMemoryDeduplicationStore(16, func() time.Time { return now })),
	)

	recForge := httptest.NewRecorder()
	h.ServeHTTP(recForge, signWebhook(attackerPriv, "att-k1", "https://attacker.example/.well-known/ucp", "https://victim.example", "evt_shared"))
	if recForge.Code != http.StatusForbidden {
		t.Fatalf("forged merchant_id status = %d, want 403 (body=%s)", recForge.Code, recForge.Body.String())
	}

	// Opaque merchant_id without allowlist/authorizer is also rejected.
	recOpaque := httptest.NewRecorder()
	h.ServeHTTP(recOpaque, signWebhook(attackerPriv, "att-k1", "https://attacker.example/.well-known/ucp", "merch_opaque", "evt_opaque"))
	if recOpaque.Code != http.StatusForbidden {
		t.Fatalf("opaque merchant_id status = %d, want 403 (body=%s)", recOpaque.Code, recOpaque.Body.String())
	}

	// Legitimate victim delivery with the same event_id succeeds (dedup was NOT poisoned).
	recLegit := httptest.NewRecorder()
	h.ServeHTTP(recLegit, signWebhook(victimPriv, "vic-k1", "https://victim.example/.well-known/ucp", "https://victim.example", "evt_shared"))
	if recLegit.Code != http.StatusOK || delivered.Load() != 1 {
		t.Fatalf("legit victim status = %d, delivered = %d (body=%s)", recLegit.Code, delivered.Load(), recLegit.Body.String())
	}

	// 2. WithAllowedSenderProfiles blocks untrusted profile BEFORE any outbound fetch.
	beforeFetches := attackerFetches.Load()
	hAllow := NewReceiverHandler(
		func(_ context.Context, _ Event) error { return nil },
		WithProfileFetcher(fetcher),
		WithAllowedSenderProfiles("https://victim.example/.well-known/ucp"),
		WithRequireUCPAgent(true),
		WithReceiverClock(func() time.Time { return now }),
	)
	recBlocked := httptest.NewRecorder()
	hAllow.ServeHTTP(recBlocked, signWebhook(attackerPriv, "att-k1", "https://attacker.example/.well-known/ucp", "https://attacker.example", "evt_blocked"))
	if recBlocked.Code != http.StatusForbidden {
		t.Fatalf("unallowlisted sender status = %d, want 403", recBlocked.Code)
	}
	if attackerFetches.Load() != beforeFetches {
		t.Fatalf("expected zero profile fetches for unallowlisted sender, got +%d", attackerFetches.Load()-beforeFetches)
	}

	// 3. WithSenderAuthorizer returning error rejects with 403 before fetch.
	var authCalled atomic.Int32
	hAuth := NewReceiverHandler(
		func(_ context.Context, _ Event) error { return nil },
		WithProfileFetcher(fetcher),
		WithSenderAuthorizer(func(_ context.Context, _ string) error {
			authCalled.Add(1)
			return errors.New("denied")
		}),
		WithRequireUCPAgent(true),
		WithReceiverClock(func() time.Time { return now }),
	)
	recAuth := httptest.NewRecorder()
	hAuth.ServeHTTP(recAuth, signWebhook(attackerPriv, "att-k1", "https://attacker.example/.well-known/ucp", "https://attacker.example", "evt_auth"))
	if recAuth.Code != http.StatusForbidden || authCalled.Load() != 1 || attackerFetches.Load() != beforeFetches {
		t.Fatalf("authorizer reject: status=%d authCalled=%d fetchesDelta=%d", recAuth.Code, authCalled.Load(), attackerFetches.Load()-beforeFetches)
	}
}
