package webhooks_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"fmt"
	"net/http"
	"net/http/httptest"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ucp/webhooks"
)

type handlerRoundTripper struct {
	handler http.Handler
}

func (rt handlerRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	rec := httptest.NewRecorder()
	rt.handler.ServeHTTP(rec, req)
	return rec.Result(), nil
}

func ExampleNewReceiverHandler() {
	fixedTime := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)
	fixedClock := func() time.Time { return fixedTime }

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		fmt.Println("key error:", err)
		return
	}

	var received webhooks.Event
	receiver := webhooks.NewReceiverHandler(
		func(_ context.Context, ev webhooks.Event) error {
			received = ev
			return nil
		},
		webhooks.WithPublicKey(&priv.PublicKey),
		webhooks.WithReceiverClock(fixedClock),
	)

	sender, err := webhooks.NewSender(
		webhooks.WithSigningKey("merchant-k1", priv),
		webhooks.WithClock(fixedClock),
		webhooks.WithHTTPClient(&http.Client{Transport: handlerRoundTripper{handler: receiver}}),
	)
	if err != nil {
		fmt.Println("sender error:", err)
		return
	}

	ack, err := sender.Deliver(context.Background(), "https://agent.example/webhooks/ucp", webhooks.Event{
		EventID:    "evt_example_1",
		EventType:  webhooks.EventOrderCreated,
		OccurredAt: fixedTime,
		OrderID:    "ord_1",
	})
	if err != nil {
		fmt.Println("deliver error:", err)
		return
	}

	fmt.Printf("status=%s event_id=%s event_type=%s\n", ack.Status, received.EventID, received.EventType)
	// Output:
	// status=accepted event_id=evt_example_1 event_type=order.created
}
