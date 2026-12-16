package webhooks_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ucp/telemetry"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport"
	"github.com/abcubed3/ucp-ap2-go/ucp/webhooks"
)

type webhookRTFunc func(*http.Request) (*http.Response, error)

func (f webhookRTFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type captureWebhookHook struct {
	telemetry.NopHook
	events []telemetry.WebhookEvent
}

func (h *captureWebhookHook) OnWebhook(_ context.Context, ev telemetry.WebhookEvent) {
	h.events = append(h.events, ev)
}

func TestWebhooksRequestIDPropagationAndEcho(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	now := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	var receiverSeenReqID string
	recvHook := &captureWebhookHook{}
	recvHandler := webhooks.NewReceiverHandler(
		func(ctx context.Context, _ webhooks.Event) error {
			receiverSeenReqID = transport.RequestIDFromContext(ctx)
			return nil
		},
		webhooks.WithPublicKey(&priv.PublicKey),
		webhooks.WithReceiverClock(clock),
		webhooks.WithReceiverTelemetryHook(recvHook),
	)

	var echoedRespReqID string
	sendHook := &captureWebhookHook{}
	sender, err := webhooks.NewSender(
		webhooks.WithSigningKey("wh-k1", priv),
		webhooks.WithClock(clock),
		webhooks.WithTelemetryHook(sendHook),
		webhooks.WithAllowPrivateNetworks(true),
		webhooks.WithHTTPClient(&http.Client{
			Transport: webhookRTFunc(func(r *http.Request) (*http.Response, error) {
				rec := httptest.NewRecorder()
				recvHandler.ServeHTTP(rec, r)
				resp := rec.Result()
				echoedRespReqID = resp.Header.Get(transport.HeaderRequestID)
				return resp, nil
			}),
		}),
	)
	if err != nil {
		t.Fatalf("NewSender: %v", err)
	}

	ctx := transport.ContextWithRequestID(t.Context(), "wh-corr-55")
	ack, err := sender.Deliver(ctx, "https://agent.example/webhooks/orders", webhooks.Event{
		EventID:    "evt_reqid_1",
		EventType:  webhooks.EventOrderCreated,
		OccurredAt: now,
		MerchantID: "merchant_1",
		OrderID:    "ord_1",
		CheckoutID: "chk_1",
	})
	if err != nil || ack == nil {
		t.Fatalf("Deliver: (%+v, %v)", ack, err)
	}
	if receiverSeenReqID != "wh-corr-55" {
		t.Fatalf("receiver ctx Request-Id = %q, want wh-corr-55", receiverSeenReqID)
	}
	if echoedRespReqID != "wh-corr-55" {
		t.Fatalf("receiver echoed Request-Id = %q, want wh-corr-55", echoedRespReqID)
	}
	if len(sendHook.events) != 1 || sendHook.events[0].RequestID != "wh-corr-55" {
		t.Fatalf("sender telemetry WebhookEvent = %+v, want RequestID=wh-corr-55", sendHook.events)
	}
	if len(recvHook.events) != 1 || recvHook.events[0].RequestID != "wh-corr-55" {
		t.Fatalf("receiver telemetry WebhookEvent = %+v, want RequestID=wh-corr-55", recvHook.events)
	}
}
