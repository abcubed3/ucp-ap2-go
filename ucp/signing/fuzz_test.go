package signing

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"io"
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

func FuzzVerifyHTTPResponseSignature(f *testing.F) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		f.Fatalf("GenerateKey: %v", err)
	}
	now := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	seedReq := httptest.NewRequest(http.MethodPost, "https://merchant.example.com/ucp/checkout-sessions", nil)
	seedReq.Host = "merchant.example.com"
	seedBody := []byte(`{"id":"chk_1","status":"incomplete"}`)
	seedResp := &http.Response{
		StatusCode: http.StatusCreated,
		Header:     make(http.Header),
		Body:       io.NopCloser(bytes.NewReader(seedBody)),
	}
	_ = SignResponse(seedResp, seedReq, SignOptions{
		KeyID:             "merchant-key",
		PrivateKey:        priv,
		Clock:             clock,
		CoveredComponents: []string{"@status", "content-digest", `"@method";req`, `"@authority";req`},
	})

	f.Add(
		http.StatusCreated,
		seedResp.Header.Get("Signature-Input"),
		seedResp.Header.Get("Signature"),
		seedResp.Header.Get("Content-Digest"),
		seedBody,
	)
	f.Add(http.StatusOK, "", "", "", []byte{})
	f.Add(http.StatusOK, `sig1=("@status");alg="ed25519"`, `sig1=:AAAA:`, `sha-256=:AAAA:`, []byte(`{}`))
	f.Add(999, `sig1=("@status";req);alg="none"`, `sig1=:AAAA:`, ``, []byte(`{}`))

	f.Fuzz(func(_ *testing.T, status int, sigInput, sig, contentDigest string, body []byte) {
		req := httptest.NewRequest(http.MethodPost, "https://merchant.example.com/ucp/checkout-sessions", nil)
		req.Host = "merchant.example.com"
		resp := &http.Response{
			StatusCode: status,
			Header:     make(http.Header),
			Body:       io.NopCloser(bytes.NewReader(body)),
		}
		if sigInput != "" {
			resp.Header.Set("Signature-Input", sigInput)
		}
		if sig != "" {
			resp.Header.Set("Signature", sig)
		}
		if contentDigest != "" {
			resp.Header.Set("Content-Digest", contentDigest)
		}
		_, _ = VerifyResponse(resp, req, VerifyOptions{
			PublicKey: &priv.PublicKey,
			Clock:     clock,
		})
	})
}
