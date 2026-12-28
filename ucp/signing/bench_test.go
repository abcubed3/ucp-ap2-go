package signing

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
)

func BenchmarkSignRequest(b *testing.B) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		b.Fatal(err)
	}
	body := []byte(`{"currency":"USD","line_items":[{"item":{"id":"sku_1"},"quantity":1}]}`)
	now := time.Unix(1_700_000_000, 0).UTC()
	opts := SignOptions{Signer: priv, KeyID: "k1", Clock: func() time.Time { return now }}
	b.ReportAllocs()
	for b.Loop() {
		req := httptest.NewRequest(http.MethodPost, "https://merchant.example/ucp/checkout-sessions", bytes.NewReader(body))
		if err := SignRequest(req, opts); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkVerifyRequest(b *testing.B) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		b.Fatal(err)
	}
	body := []byte(`{"currency":"USD","line_items":[{"item":{"id":"sku_1"},"quantity":1}]}`)
	now := time.Unix(1_700_000_000, 0).UTC()
	baseReq := httptest.NewRequest(http.MethodPost, "https://merchant.example/ucp/checkout-sessions", bytes.NewReader(body))
	if err := SignRequest(baseReq, SignOptions{Signer: priv, KeyID: "k1", Clock: func() time.Time { return now }}); err != nil {
		b.Fatal(err)
	}
	vOpts := VerifyOptions{PublicKey: &priv.PublicKey, Clock: func() time.Time { return now }}
	b.ReportAllocs()
	for b.Loop() {
		req := baseReq.Clone(b.Context())
		req.Body = http.NoBody
		req.Body = nopReadCloser{bytes.NewReader(body)}
		if _, err := VerifyRequest(req, vOpts); err != nil {
			b.Fatal(err)
		}
	}
}

type nopReadCloser struct{ *bytes.Reader }

func (nopReadCloser) Close() error { return nil }

func BenchmarkProfileKeyResolver(b *testing.B) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		b.Fatal(err)
	}
	var xb, yb [32]byte
	priv.X.FillBytes(xb[:])
	priv.Y.FillBytes(yb[:])
	prof := &discovery.Profile{
		Keys: []discovery.SigningKey{
			{Kty: "EC", Crv: "P-256", Kid: "k1", Use: "sig", Alg: "ES256", X: base64.RawURLEncoding.EncodeToString(xb[:]), Y: base64.RawURLEncoding.EncodeToString(yb[:])},
		},
	}
	resolver := ProfileKeyResolver(prof)
	b.ReportAllocs()
	for b.Loop() {
		if _, err := resolver(b.Context(), "k1"); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkParseDictionary(b *testing.B) {
	const hdr = `sig1=("@method" "@authority" "@path" "content-digest" "ucp-agent");created=1700000000;keyid="k1";alg="ecdsa-p256-sha256"`
	b.ReportAllocs()
	for b.Loop() {
		if _, err := ParseDictionary(hdr); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkVerifyContentDigest(b *testing.B) {
	body := bytes.Repeat([]byte(`{"id":"item_1","price":500},`), 64)
	cd := ComputeContentDigest(body)
	b.ReportAllocs()
	for b.Loop() {
		if err := VerifyContentDigest(cd, body); err != nil {
			b.Fatal(err)
		}
	}
}
