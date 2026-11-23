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

func FuzzVerifyHTTPSignature(f *testing.F) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		f.Fatalf("GenerateKey: %v", err)
	}
	now := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	seedBody := []byte(`{"currency":"USD","amount":100}`)
	seedReq := httptest.NewRequest(http.MethodPost, "https://merchant.example.com/ucp/carts", bytes.NewReader(seedBody))
	seedReq.Host = "merchant.example.com"
	_ = SignRequest(seedReq, SignOptions{KeyID: "seed-key", PrivateKey: priv, Clock: clock})

	f.Add(
		seedReq.Header.Get("Signature-Input"),
		seedReq.Header.Get("Signature"),
		seedReq.Header.Get("Content-Digest"),
		`profile="https://agent.example.com/ucp"`,
		seedBody,
	)
	f.Add("", "", "", "", []byte{})
	f.Add(`sig1=("@method");alg="none"`, `sig1=:AAAA:`, `sha-256=:AAAA:`, `profile=invalid`, []byte(`{}`))

	f.Fuzz(func(_ *testing.T, sigInput, sig, contentDigest, ucpAgent string, body []byte) {
		_, _ = ParseUCPAgent(ucpAgent)

		req := httptest.NewRequest(http.MethodPost, "https://merchant.example.com/ucp/carts", bytes.NewReader(body))
		req.Host = "merchant.example.com"
		if sigInput != "" {
			req.Header.Set("Signature-Input", sigInput)
		}
		if sig != "" {
			req.Header.Set("Signature", sig)
		}
		if contentDigest != "" {
			req.Header.Set("Content-Digest", contentDigest)
		}
		if ucpAgent != "" {
			req.Header.Set("UCP-Agent", ucpAgent)
		}
		_, _ = VerifyRequest(req, VerifyOptions{
			PublicKey: &priv.PublicKey,
			Clock:     clock,
		})
	})
}
