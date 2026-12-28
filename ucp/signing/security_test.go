package signing

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestSecurityMultiUCPAgentHeaderAndLowercaseComponents(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_700_000_000, 0).UTC()
	req := httptest.NewRequest(http.MethodPost, "https://merchant.example/ucp/checkout-sessions", bytes.NewReader([]byte(`{}`)))
	if err := SignRequest(req, SignOptions{
		Signer:            priv,
		KeyID:             "k1",
		Clock:             func() time.Time { return now },
		CoveredComponents: []string{"@method", "@authority", "@path", "content-digest"},
	}); err != nil {
		t.Fatal(err)
	}
	// Smuggle empty first UCP-Agent header + attacker second UCP-Agent header.
	req.Header.Add("UCP-Agent", "")
	req.Header.Add("UCP-Agent", `profile="https://attacker.example/ucp"`)
	if _, err := VerifyRequest(req, VerifyOptions{
		PublicKey: &priv.PublicKey,
		Clock:     func() time.Time { return now },
	}); err == nil {
		t.Fatal("VerifyRequest allowed unsigned second UCP-Agent header")
	}
}

func TestSecurityExpiresBeforeCreatedRejected(t *testing.T) {
	now := time.Unix(1_700_000_000, 0).UTC()
	params := sigParams{
		hasCreated: true,
		created:    now.Unix(),
		hasExpires: true,
		expires:    now.Unix() - 10,
	}
	if _, err := validateSignatureTimestamps(params, VerifyOptions{
		Clock: func() time.Time { return now },
	}); err == nil {
		t.Fatal("expected error when expires < created")
	}
}

func TestSecurityResponseSigningMiddlewarePassthroughStripsStale(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	mw, err := NewResponseSigningMiddleware(SignOptions{
		Signer:       priv,
		KeyID:        "k1",
		MaxBodyBytes: 8,
	})
	if err != nil {
		t.Fatal(err)
	}
	h := mw(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Signature", "sig1=:stale:")
		w.Header().Set("Signature-Input", `sig1=("@status")`)
		w.Header().Set("Content-Digest", "sha-256=:stale:")
		_, _ = w.Write([]byte("0123456789abcdef"))
	}))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://merchant.example/x", nil))
	if rec.Header().Get("Signature") != "" || rec.Header().Get("Signature-Input") != "" || rec.Header().Get("Content-Digest") != "" {
		t.Fatalf("stale signature headers leaked on passthrough: %v", rec.Header())
	}
}

func TestSecurityP256OrderConstantMatchesCurve(t *testing.T) {
	var got [32]byte
	elliptic.P256().Params().N.FillBytes(got[:])
	if got != p256Order {
		t.Fatalf("p256Order mismatch: got %x, want %x", p256Order, got)
	}
}
