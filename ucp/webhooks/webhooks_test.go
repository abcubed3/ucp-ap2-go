package webhooks_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/signing"
	"github.com/abcubed3/ucp-ap2-go/ucp/telemetry"
	"github.com/abcubed3/ucp-ap2-go/ucp/webhooks"
)

type webhookSpy struct {
	telemetry.NopHook
	mu     sync.Mutex
	events []telemetry.WebhookEvent
}

func (s *webhookSpy) OnWebhook(_ context.Context, ev telemetry.WebhookEvent) {
	s.mu.Lock()
	s.events = append(s.events, ev)
	s.mu.Unlock()
}

func generateWebhookKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(P256): %v", err)
	}
	return priv
}

func sampleOrderEvent(id string, at time.Time) webhooks.Event {
	return webhooks.Event{
		EventID:    id,
		EventType:  webhooks.EventOrderCreated,
		OccurredAt: at,
		MerchantID: "merch_1",
		OrderID:    "ord_1",
		CheckoutID: "chk_1",
		Order: &schema.Order{
			ID:         "ord_1",
			CheckoutID: "chk_1",
			Status:     "confirmed",
			Currency:   "USD",
			LineItems: []schema.LineItem{{
				ID: "li_1", ItemID: "sku_1", Title: "Espresso", Quantity: 1,
				UnitPrice:  schema.Money{Amount: 1850, Currency: "USD"},
				TotalPrice: schema.Money{Amount: 1850, Currency: "USD"},
			}},
			Totals: []schema.Total{{Type: "total", Amount: 1850}},
		},
	}
}

func TestWebhookDeliveryAndRetryPolicySynctest(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		priv := generateWebhookKey(t)
		hook := &webhookSpy{}

		var delivered atomic.Int32
		receiver := webhooks.NewReceiverHandler(
			func(_ context.Context, ev webhooks.Event) error {
				delivered.Add(1)
				if ev.Order == nil || ev.Order.ID != "ord_1" {
					return errors.New("unexpected order payload")
				}
				return nil
			},
			webhooks.WithKeyResolver(signing.StaticKeyResolver("merch-wh-k1", &priv.PublicKey)),
			webhooks.WithReceiverClock(time.Now),
			webhooks.WithReceiverTelemetryHook(hook),
		)

		// 1. Transient 429 -> 503 -> 502 -> verified 200 OK Ack.
		var mu sync.Mutex
		var attemptTimes []time.Time
		var attemptKeys []string
		transientStatuses := []int{
			http.StatusTooManyRequests,
			http.StatusServiceUnavailable,
			http.StatusBadGateway,
		}

		srvRetry := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			idx := len(attemptTimes)
			attemptTimes = append(attemptTimes, time.Now())
			attemptKeys = append(attemptKeys, r.Header.Get(webhooks.HeaderIdempotencyKey))
			mu.Unlock()

			if idx < len(transientStatuses) {
				w.WriteHeader(transientStatuses[idx])
				_, _ = w.Write([]byte(`{"error":"temporary overload"}`))
				return
			}
			receiver.ServeHTTP(w, r)
		}))

		sender := webhooks.NewSender(
			webhooks.WithSigningKey("merch-wh-k1", priv),
			webhooks.WithHTTPClient(srvRetry.Client()),
			webhooks.WithClock(time.Now),
			webhooks.WithTelemetryHook(hook),
		)

		ev := sampleOrderEvent("evt_retry_1", time.Now().UTC())
		start := time.Now()
		ack, err := sender.Deliver(t.Context(), "https://agent.example/webhooks/orders", ev)
		if err != nil {
			t.Fatalf("Deliver(retryable) err = %v", err)
		}
		if ack.Status != "accepted" || ack.EventID != "evt_retry_1" || ack.Duplicate {
			t.Fatalf("unexpected Ack: %+v", ack)
		}
		if elapsed := time.Since(start); elapsed != 700*time.Millisecond {
			t.Fatalf("elapsed = %v, want 700ms", elapsed)
		}
		if delivered.Load() != 1 {
			t.Fatalf("delivered = %d, want 1", delivered.Load())
		}

		mu.Lock()
		gotTimes := slices.Clone(attemptTimes)
		gotKeys := slices.Clone(attemptKeys)
		mu.Unlock()
		if len(gotTimes) != 4 {
			t.Fatalf("attempts = %d, want 4", len(gotTimes))
		}
		wantGaps := []time.Duration{100 * time.Millisecond, 200 * time.Millisecond, 400 * time.Millisecond}
		for i, want := range wantGaps {
			if gap := gotTimes[i+1].Sub(gotTimes[i]); gap != want {
				t.Fatalf("gap[%d] = %v, want %v", i, gap, want)
			}
		}
		for i, k := range gotKeys {
			if k != "evt_retry_1" {
				t.Fatalf("Idempotency-Key[%d] = %q, want evt_retry_1", i, k)
			}
		}

		// 2. Duplicate delivery of same EventID returns 200 OK Ack{Duplicate:true} without re-invoking handler.
		dupAck, err := sender.Deliver(t.Context(), "https://agent.example/webhooks/orders", ev)
		if err != nil {
			t.Fatalf("Deliver(duplicate) err = %v", err)
		}
		if !dupAck.Duplicate || delivered.Load() != 1 {
			t.Fatalf("expected deduplicated ack without re-delivery: ack=%+v delivered=%d", dupAck, delivered.Load())
		}

		// 3. Exhausting 4 attempts on persistent 500 fails with ErrDeliveryFailed after 700ms.
		var err500Count atomic.Int32
		srv500 := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			err500Count.Add(1)
			w.WriteHeader(http.StatusInternalServerError)
		}))
		sender500 := webhooks.NewSender(
			webhooks.WithSigningKey("merch-wh-k1", priv),
			webhooks.WithHTTPClient(srv500.Client()),
			webhooks.WithClock(time.Now),
		)
		start500 := time.Now()
		if _, err := sender500.Deliver(t.Context(), "https://agent.example/webhooks/orders", sampleOrderEvent("evt_500", time.Now().UTC())); !errors.Is(err, webhooks.ErrDeliveryFailed) {
			t.Fatalf("Deliver(500) err = %v, want ErrDeliveryFailed", err)
		}
		if err500Count.Load() != 4 || time.Since(start500) != 700*time.Millisecond {
			t.Fatalf("500 attempts=%d elapsed=%v, want 4 / 700ms", err500Count.Load(), time.Since(start500))
		}

		// 4. Non-retryable 400, 401, 403, 404, 422 must NEVER retry (exact 1 attempt, 0ms elapsed).
		for _, status := range []int{
			http.StatusBadRequest,
			http.StatusUnauthorized,
			http.StatusForbidden,
			http.StatusNotFound,
			http.StatusUnprocessableEntity,
		} {
			var count atomic.Int32
			srvNoRetry := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				count.Add(1)
				w.WriteHeader(status)
			}))
			sNoRetry := webhooks.NewSender(
				webhooks.WithSigningKey("merch-wh-k1", priv),
				webhooks.WithHTTPClient(srvNoRetry.Client()),
				webhooks.WithClock(time.Now),
			)
			t0 := time.Now()
			_, err := sNoRetry.Deliver(t.Context(), "https://agent.example/webhooks/orders", sampleOrderEvent("evt_noretry", time.Now().UTC()))
			if !errors.Is(err, webhooks.ErrDeliveryRejected) {
				t.Fatalf("status %d err = %v, want ErrDeliveryRejected", status, err)
			}
			if count.Load() != 1 || time.Since(t0) != 0 {
				t.Fatalf("status %d retried unexpectedly: count=%d elapsed=%v", status, count.Load(), time.Since(t0))
			}
		}

		// 5. Enforce 5m created window and Content-Digest tamper checks on NewReceiverHandler.
		staleClock := func() time.Time { return time.Now().Add(-6 * time.Minute) }
		srvDirect := httptest.NewTestServer(t, receiver)
		staleSender := webhooks.NewSender(
			webhooks.WithSigningKey("merch-wh-k1", priv),
			webhooks.WithHTTPClient(srvDirect.Client()),
			webhooks.WithClock(staleClock),
		)
		if _, err := staleSender.Deliver(t.Context(), "https://agent.example/webhooks/orders", sampleOrderEvent("evt_stale", time.Now().UTC())); !errors.Is(err, webhooks.ErrDeliveryRejected) {
			t.Fatalf("Deliver(stale >5m) err = %v, want ErrDeliveryRejected", err)
		}

		// Tampered body after signing must fail Content-Digest verification (400).
		payload, _ := json.Marshal(sampleOrderEvent("evt_tamper", time.Now().UTC()))
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://agent.example/webhooks/orders", bytes.NewReader(payload))
		req.Host = "agent.example"
		req.Header.Set(webhooks.HeaderIdempotencyKey, "evt_tamper")
		if err := signing.SignRequest(req, signing.SignOptions{
			KeyID:             "merch-wh-k1",
			PrivateKey:        priv,
			Clock:             time.Now,
			CoveredComponents: []string{"@method", "@authority", "@path", "content-digest", "idempotency-key"},
		}); err != nil {
			t.Fatalf("SignRequest: %v", err)
		}
		tamperedPayload := bytes.ReplaceAll(payload, []byte("evt_tamper"), []byte("evt_evil99"))
		req.Body = http.NoBody
		req2, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://agent.example/webhooks/orders", bytes.NewReader(tamperedPayload))
		req2.Header = req.Header.Clone()
		resp, err := srvDirect.Client().Do(req2)
		if err != nil {
			t.Fatalf("Do(tampered): %v", err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("tampered digest status = %d, want 400", resp.StatusCode)
		}

		// Verify OnWebhook telemetry emitted for both outbound retries and inbound deliveries.
		hook.mu.Lock()
		hasOutbound := slices.ContainsFunc(hook.events, func(e telemetry.WebhookEvent) bool {
			return e.Direction == "outbound" && e.Attempt == 4 && e.StatusCode == http.StatusOK
		})
		hasInbound := slices.ContainsFunc(hook.events, func(e telemetry.WebhookEvent) bool {
			return e.Direction == "inbound" && e.EventID == "evt_retry_1" && e.StatusCode == http.StatusOK
		})
		hook.mu.Unlock()
		if !hasOutbound || !hasInbound {
			t.Fatalf("missing expected webhook telemetry events: %+v", hook.events)
		}
	})
}

type webhookCustomSigner struct {
	priv *ecdsa.PrivateKey
}

func (s *webhookCustomSigner) Public() crypto.PublicKey { return &s.priv.PublicKey }
func (s *webhookCustomSigner) Sign(rand io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	return s.priv.Sign(rand, digest, opts)
}

func TestReceiverDefaultClockSkewAndExplicitZeroSkew(t *testing.T) {
	priv := generateWebhookKey(t)
	receiverNow := time.Date(2026, 8, 25, 12, 0, 0, 500_000_000, time.UTC)
	senderAhead5s := receiverNow.Add(5 * time.Second)

	defaultReceiver := webhooks.NewReceiverHandler(
		func(context.Context, webhooks.Event) error { return nil },
		webhooks.WithKeyResolver(signing.StaticKeyResolver("merch-wh-k1", &priv.PublicKey)),
		webhooks.WithReceiverClock(func() time.Time { return receiverNow }),
	)
	srvDefault := httptest.NewTestServer(t, defaultReceiver)

	senderDefault := webhooks.NewSender(
		webhooks.WithSigner("merch-wh-k1", &webhookCustomSigner{priv: priv}),
		webhooks.WithHTTPClient(srvDefault.Client()),
		webhooks.WithClock(func() time.Time { return senderAhead5s }),
	)
	ack, err := senderDefault.Deliver(t.Context(), "https://agent.example/webhooks/orders", sampleOrderEvent("evt_skew_ok", senderAhead5s))
	if err != nil {
		t.Fatalf("Deliver(+5s forward drift against default 30s skew) err = %v, want nil", err)
	}
	if ack.Status != "accepted" || ack.EventID != "evt_skew_ok" {
		t.Fatalf("unexpected Ack: %+v", ack)
	}

	strictReceiver := webhooks.NewReceiverHandler(
		func(context.Context, webhooks.Event) error { return nil },
		webhooks.WithKeyResolver(signing.StaticKeyResolver("merch-wh-k1", &priv.PublicKey)),
		webhooks.WithReceiverClock(func() time.Time { return receiverNow }),
		webhooks.WithClockSkew(0),
	)
	srvStrict := httptest.NewTestServer(t, strictReceiver)

	senderStrict := webhooks.NewSender(
		webhooks.WithSigner("merch-wh-k1", &webhookCustomSigner{priv: priv}),
		webhooks.WithHTTPClient(srvStrict.Client()),
		webhooks.WithClock(func() time.Time { return senderAhead5s }),
	)
	if _, err := senderStrict.Deliver(t.Context(), "https://agent.example/webhooks/orders", sampleOrderEvent("evt_skew_reject", senderAhead5s)); !errors.Is(err, webhooks.ErrDeliveryRejected) {
		t.Fatalf("Deliver(+5s forward drift against WithClockSkew(0)) err = %v, want ErrDeliveryRejected", err)
	}
}

func TestReceiverConcurrentDuplicateDeliveriesInvokeHandlerOnce(t *testing.T) {
	priv := generateWebhookKey(t)
	var handlerCalls atomic.Int32
	started := make(chan struct{})
	release := make(chan struct{})

	recv := webhooks.NewReceiverHandler(
		func(_ context.Context, _ webhooks.Event) error {
			if handlerCalls.Add(1) == 1 {
				close(started)
				<-release
			}
			return nil
		},
		webhooks.WithKeyResolver(signing.StaticKeyResolver("merch-wh-k1", &priv.PublicKey)),
	)
	srv := httptest.NewTestServer(t, recv)
	sender := webhooks.NewSender(
		webhooks.WithSigningKey("merch-wh-k1", priv),
		webhooks.WithHTTPClient(srv.Client()),
	)

	ev := sampleOrderEvent("evt_concurrent_dedup", time.Now().UTC())
	const workers = 4
	acks := make([]*webhooks.Ack, workers)
	errs := make([]error, workers)

	var wg sync.WaitGroup
	wg.Go(func() {
		acks[0], errs[0] = sender.Deliver(t.Context(), "https://agent.example/webhooks/orders", ev)
	})
	<-started
	for i := 1; i < workers; i++ {
		idx := i
		wg.Go(func() {
			acks[idx], errs[idx] = sender.Deliver(t.Context(), "https://agent.example/webhooks/orders", ev)
		})
	}
	time.Sleep(25 * time.Millisecond)
	close(release)
	wg.Wait()

	if handlerCalls.Load() != 1 {
		t.Fatalf("handler invocations = %d, want 1", handlerCalls.Load())
	}
	dupCount := 0
	for i := range workers {
		if errs[i] != nil {
			t.Fatalf("worker %d err = %v", i, errs[i])
		}
		if acks[i] != nil && acks[i].Duplicate {
			dupCount++
		}
	}
	if dupCount != workers-1 {
		t.Fatalf("duplicate ack count = %d, want %d", dupCount, workers-1)
	}
}
