package webhooks

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ucp/signing"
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
