package transport

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ucp/signing"
	"github.com/abcubed3/ucp-ap2-go/ucp/telemetry"
)

type rejectTelemetrySpy struct {
	telemetry.NopHook
	events []telemetry.SignatureRejectEvent
}

func (s *rejectTelemetrySpy) OnSignatureReject(_ context.Context, ev telemetry.SignatureRejectEvent) {
	s.events = append(s.events, ev)
}

func TestVerifyInboundHTTPRequestWithTelemetryMultiLabelKeyID(t *testing.T) {
	proxyPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(proxy): %v", err)
	}
	agentPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(agent): %v", err)
	}
	now := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	body := []byte(`{"id":"chk_1"}`)
	req := httptest.NewRequest(http.MethodPost, "https://merchant.example/ucp/checkout-sessions", bytes.NewReader(body))
	req.Host = "merchant.example"

	if err := signing.SignRequest(req, signing.SignOptions{
		Label:      "proxy",
		KeyID:      "proxy-k1",
		PrivateKey: proxyPriv,
		Clock:      clock,
	}); err != nil {
		t.Fatalf("SignRequest(proxy): %v", err)
	}
	proxyIn := req.Header.Get("Signature-Input")
	proxySig := req.Header.Get("Signature")

	if err := signing.SignRequest(req, signing.SignOptions{
		Label:      "sig1",
		KeyID:      "agent-k1",
		PrivateKey: agentPriv,
		Clock:      clock,
	}); err != nil {
		t.Fatalf("SignRequest(sig1): %v", err)
	}
	agentIn := req.Header.Get("Signature-Input")
	// Corrupt agent signature so proxy fails with ErrKeyNotFound and sig1 fails with ErrInvalidSignature.
	corruptSig := "sig1=:" + base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x01}, 64)) + ":"

	req.Header.Set("Signature-Input", proxyIn+", "+agentIn)
	req.Header.Set("Signature", proxySig+", "+corruptSig)

	spy := &rejectTelemetrySpy{}
	_, verifyErr := VerifyInboundHTTPRequestWithTelemetry(
		req,
		&signing.VerifyOptions{
			Resolver: signing.StaticKeyResolver("agent-k1", &agentPriv.PublicKey),
			Clock:    clock,
		},
		nil,
		TransportREST,
		OpCreateCheckout,
		spy,
	)
	if !errors.Is(verifyErr, signing.ErrInvalidSignature) {
		t.Fatalf("VerifyInboundHTTPRequestWithTelemetry err = %v, want ErrInvalidSignature", verifyErr)
	}
	if len(spy.events) != 1 {
		t.Fatalf("reject telemetry events = %d, want 1", len(spy.events))
	}
	if spy.events[0].KeyID != "agent-k1" {
		t.Fatalf("telemetry KeyID = %q, want agent-k1", spy.events[0].KeyID)
	}
	if spy.events[0].ReasonCode != "invalid_signature" {
		t.Fatalf("telemetry ReasonCode = %q, want invalid_signature", spy.events[0].ReasonCode)
	}

	// Explicit VerifyOptions.Label should report that label's keyID on rejection.
	spy2 := &rejectTelemetrySpy{}
	_, verifyErr2 := VerifyInboundHTTPRequestWithTelemetry(
		req,
		&signing.VerifyOptions{
			Label:    "proxy",
			Resolver: signing.StaticKeyResolver("agent-k1", &agentPriv.PublicKey),
			Clock:    clock,
		},
		nil,
		TransportREST,
		OpCreateCheckout,
		spy2,
	)
	if !errors.Is(verifyErr2, signing.ErrKeyNotFound) {
		t.Fatalf("VerifyInboundHTTPRequestWithTelemetry(Label=proxy) err = %v, want ErrKeyNotFound", verifyErr2)
	}
	if len(spy2.events) != 1 || spy2.events[0].KeyID != "proxy-k1" {
		t.Fatalf("telemetry events = %+v, want KeyID=proxy-k1", spy2.events)
	}
}
