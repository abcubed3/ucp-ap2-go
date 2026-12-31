package webhooks_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"ucp.abcubed3.dev/discovery"
	"ucp.abcubed3.dev/schema"
	"ucp.abcubed3.dev/signing"
	"ucp.abcubed3.dev/telemetry"
	"ucp.abcubed3.dev/transport"
	"ucp.abcubed3.dev/webhooks"
)

func mustNewSender(t *testing.T, opts ...webhooks.SenderOption) *webhooks.Sender {
	t.Helper()
	s, err := webhooks.NewSender(opts...)
	if err != nil {
		t.Fatalf("NewSender: %v", err)
	}
	return s
}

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
			LineItems: []schema.OrderLineItem{{
				ID:       "li_1",
				Item:     schema.ItemRef{ID: "sku_1", Title: "Espresso", Price: 1850},
				Quantity: schema.OrderLineItemQuantity{Total: 1, Fulfilled: 0},
				Totals:   []schema.Total{{Type: "total", Amount: 1850}},
				Status:   schema.OrderLineItemStatusProcessing,
			}},
			Totals: []schema.Total{{Type: "total", Amount: 1850}},
		},
	}
}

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

		sender := mustNewSender(t,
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
		sender500 := mustNewSender(t,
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
			sNoRetry := mustNewSender(t,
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
		staleSender := mustNewSender(t,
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

	senderDefault := mustNewSender(t,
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

	senderStrict := mustNewSender(t,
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
	sender := mustNewSender(t,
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

type mockDistEntry struct {
	inFlight  bool
	processed bool
	token     uint64
}

type mockDistributedDedupStore struct {
	mu        sync.Mutex
	nextToken uint64
	entries   map[string]*mockDistEntry
	releases  atomic.Int32
}

func newMockDistributedDedupStore() *mockDistributedDedupStore {
	return &mockDistributedDedupStore{
		entries: make(map[string]*mockDistEntry),
	}
}

func (s *mockDistributedDedupStore) TryAcquire(_ context.Context, scope, eventID string, _ time.Duration) (webhooks.EventLease, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	k := scope + ":" + eventID
	if ent, ok := s.entries[k]; ok {
		if ent.processed {
			return nil, false, nil
		}
		if ent.inFlight {
			return nil, false, webhooks.ErrDeduplicationInFlight
		}
	}
	s.nextToken++
	tok := s.nextToken
	s.entries[k] = &mockDistEntry{inFlight: true, token: tok}
	return &mockDistLease{store: s, key: k, token: tok}, true, nil
}

type mockDistLease struct {
	store *mockDistributedDedupStore
	key   string
	token uint64
}

func (l *mockDistLease) MarkProcessed(_ context.Context, _ time.Duration) error {
	l.store.mu.Lock()
	defer l.store.mu.Unlock()
	if ent, ok := l.store.entries[l.key]; ok && ent.token == l.token {
		ent.inFlight = false
		ent.processed = true
	}
	return nil
}

func (l *mockDistLease) Release(_ context.Context) error {
	l.store.releases.Add(1)
	l.store.mu.Lock()
	defer l.store.mu.Unlock()
	if ent, ok := l.store.entries[l.key]; ok && ent.token == l.token && ent.inFlight {
		delete(l.store.entries, l.key)
	}
	return nil
}

func TestCrossInstanceDeduplicationAndInFlight503RetryRecoverySynctest(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		priv := generateWebhookKey(t)
		store := newMockDistributedDedupStore()

		var handlerCalls atomic.Int32
		var failFirst atomic.Bool
		makeReplica := func() http.Handler {
			return webhooks.NewReceiverHandler(
				func(_ context.Context, _ webhooks.Event) error {
					if failFirst.CompareAndSwap(true, false) {
						return errors.New("transient handler failure")
					}
					handlerCalls.Add(1)
					return nil
				},
				webhooks.WithKeyResolver(signing.StaticKeyResolver("merch-wh-k1", &priv.PublicKey)),
				webhooks.WithReceiverClock(time.Now),
				webhooks.WithDeduplicationStore(store),
			)
		}

		srvA := httptest.NewTestServer(t, makeReplica())
		srvB := httptest.NewTestServer(t, makeReplica())

		senderA := mustNewSender(t,
			webhooks.WithSigningKey("merch-wh-k1", priv),
			webhooks.WithHTTPClient(srvA.Client()),
			webhooks.WithClock(time.Now),
		)
		senderB := mustNewSender(t,
			webhooks.WithSigningKey("merch-wh-k1", priv),
			webhooks.WithHTTPClient(srvB.Client()),
			webhooks.WithClock(time.Now),
		)

		// 1. Deliver to replica A, then duplicate to replica B -> 200 OK Duplicate:true without re-running handler.
		ev1 := sampleOrderEvent("evt_dist_1", time.Now().UTC())
		ack1, err := senderA.Deliver(t.Context(), "https://replica-a.example/wh", ev1)
		if err != nil {
			t.Fatalf("Deliver(replica A) err = %v", err)
		}
		if ack1.Duplicate || handlerCalls.Load() != 1 {
			t.Fatalf("replica A ack=%+v calls=%d", ack1, handlerCalls.Load())
		}

		ack2, err := senderB.Deliver(t.Context(), "https://replica-b.example/wh", ev1)
		if err != nil {
			t.Fatalf("Deliver(replica B duplicate) err = %v", err)
		}
		if !ack2.Duplicate || handlerCalls.Load() != 1 {
			t.Fatalf("replica B duplicate ack=%+v calls=%d, want Duplicate:true and calls=1", ack2, handlerCalls.Load())
		}

		// 2. Scope isolation by MerchantID: same EventID for merch_2 invokes handler again.
		evOtherMerchant := ev1
		evOtherMerchant.MerchantID = "merch_2"
		ackOther, err := senderB.Deliver(t.Context(), "https://replica-b.example/wh", evOtherMerchant)
		if err != nil {
			t.Fatalf("Deliver(merch_2) err = %v", err)
		}
		if ackOther.Duplicate || handlerCalls.Load() != 2 {
			t.Fatalf("merch_2 ack=%+v calls=%d, want Duplicate:false and calls=2", ackOther, handlerCalls.Load())
		}

		// 3. In-flight ErrDeduplicationInFlight -> 503 -> Sender retries with backoff -> 200 OK Duplicate:true once MarkProcessed completes.
		heldLease, acquired, err := store.TryAcquire(t.Context(), "merch_1", "evt_inflight_503", 30*time.Second)
		if err != nil || !acquired {
			t.Fatalf("TryAcquire(held) = (%v, %v)", acquired, err)
		}

		var srvBAttempts atomic.Int32
		var lastStatus atomic.Int32
		srvInFlight := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			srvBAttempts.Add(1)
			rec := httptest.NewRecorder()
			makeReplica().ServeHTTP(rec, r)
			lastStatus.Store(int32(rec.Code))
			for k, vs := range rec.Header() {
				for _, v := range vs {
					w.Header().Add(k, v)
				}
			}
			w.WriteHeader(rec.Code)
			_, _ = w.Write(rec.Body.Bytes())
		}))
		senderRetry := mustNewSender(t,
			webhooks.WithSigningKey("merch-wh-k1", priv),
			webhooks.WithHTTPClient(srvInFlight.Client()),
			webhooks.WithClock(time.Now),
		)

		go func() {
			// Wait past attempt 1 (0ms) and attempt 2 (100ms), before attempt 3 (100ms+200ms=300ms).
			time.Sleep(250 * time.Millisecond)
			_ = heldLease.MarkProcessed(t.Context(), time.Minute)
		}()

		start := time.Now()
		ackInFlight, err := senderRetry.Deliver(t.Context(), "https://replica-b.example/wh", sampleOrderEvent("evt_inflight_503", time.Now().UTC()))
		if err != nil {
			t.Fatalf("Deliver(in-flight 503 recovery) err = %v", err)
		}
		if !ackInFlight.Duplicate {
			t.Fatalf("expected Duplicate:true after in-flight MarkProcessed, got %+v", ackInFlight)
		}
		if srvBAttempts.Load() != 3 || time.Since(start) != 300*time.Millisecond {
			t.Fatalf("attempts=%d elapsed=%v, want 3 / 300ms (lastStatus=%d)", srvBAttempts.Load(), time.Since(start), lastStatus.Load())
		}

		// 4. Handler failure releases lease so retry re-acquires and succeeds.
		failFirst.Store(true)
		ackRel, err := senderB.Deliver(t.Context(), "https://replica-b.example/wh", sampleOrderEvent("evt_release_retry", time.Now().UTC()))
		if err != nil {
			t.Fatalf("Deliver(release+retry) err = %v", err)
		}
		if ackRel.Duplicate || store.releases.Load() < 1 || handlerCalls.Load() != 3 {
			t.Fatalf("ack=%+v releases=%d calls=%d", ackRel, store.releases.Load(), handlerCalls.Load())
		}
	})
}

type countingKMS struct {
	priv        *ecdsa.PrivateKey
	publicCalls atomic.Int32
}

func (k *countingKMS) Public() crypto.PublicKey {
	k.publicCalls.Add(1)
	return &k.priv.PublicKey
}

func (k *countingKMS) Sign(rand io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	return k.priv.Sign(rand, digest, opts)
}

func TestNewSenderEagerSignerValidationAndCaching(t *testing.T) {
	_, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	if _, err := webhooks.NewSender(webhooks.WithSigner("ed-1", edPriv)); !errors.Is(err, signing.ErrUnsupportedAlgorithm) {
		t.Fatalf("NewSender(Ed25519) err = %v, want ErrUnsupportedAlgorithm", err)
	}

	p384Priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(P384): %v", err)
	}
	if _, err := webhooks.NewSender(webhooks.WithSigningKey("p384-1", p384Priv)); !errors.Is(err, signing.ErrUnsupportedAlgorithm) {
		t.Fatalf("NewSender(WithSigningKey P384) err = %v, want ErrUnsupportedAlgorithm", err)
	}
	if _, err := webhooks.NewSender(webhooks.WithSigner("p384-2", p384Priv)); !errors.Is(err, signing.ErrUnsupportedAlgorithm) {
		t.Fatalf("NewSender(WithSigner P384) err = %v, want ErrUnsupportedAlgorithm", err)
	}
	var nilECDSA *ecdsa.PrivateKey
	if _, err := webhooks.NewSender(webhooks.WithSigner("nil-ec", nilECDSA)); !errors.Is(err, signing.ErrUnsupportedAlgorithm) {
		t.Fatalf("NewSender(typed nil *ecdsa.PrivateKey) err = %v, want ErrUnsupportedAlgorithm", err)
	}

	priv := generateWebhookKey(t)
	kms := &countingKMS{priv: priv}
	recv := webhooks.NewReceiverHandler(
		func(context.Context, webhooks.Event) error { return nil },
		webhooks.WithPublicKey(&priv.PublicKey),
	)
	srv := httptest.NewTestServer(t, recv)
	sender := mustNewSender(t,
		webhooks.WithSigner("kms-1", kms),
		webhooks.WithHTTPClient(srv.Client()),
	)
	if kms.publicCalls.Load() != 1 {
		t.Fatalf("Public() calls at NewSender = %d, want 1", kms.publicCalls.Load())
	}

	for _, id := range []string{"evt_kms_1", "evt_kms_2"} {
		if _, err := sender.Deliver(t.Context(), "https://agent.example/webhooks", sampleOrderEvent(id, time.Now().UTC())); err != nil {
			t.Fatalf("Deliver(%s) err = %v", id, err)
		}
	}
	if kms.publicCalls.Load() != 1 {
		t.Fatalf("Public() calls after Deliver = %d, want cached 1", kms.publicCalls.Load())
	}
}

func TestSenderAllowInsecureLoopback(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		priv := generateWebhookKey(t)
		var received atomic.Int32
		recv := webhooks.NewReceiverHandler(
			func(context.Context, webhooks.Event) error {
				received.Add(1)
				return nil
			},
			webhooks.WithKeyResolver(signing.StaticKeyResolver("merch-wh-k1", &priv.PublicKey)),
			webhooks.WithReceiverClock(time.Now),
		)
		srv := httptest.NewTestServer(t, recv)

		ev := sampleOrderEvent("evt_loopback_1", time.Now().UTC())

		strictSender := mustNewSender(t,
			webhooks.WithSigningKey("merch-wh-k1", priv),
			webhooks.WithHTTPClient(srv.Client()),
			webhooks.WithClock(time.Now),
		)
		if _, err := strictSender.Deliver(t.Context(), "http://127.0.0.1:8080/wh", ev); !errors.Is(err, discovery.ErrInsecureScheme) {
			t.Fatalf("strictSender.Deliver(http loopback) err = %v, want ErrInsecureScheme", err)
		}

		loopbackSender := mustNewSender(t,
			webhooks.WithSigningKey("merch-wh-k1", priv),
			webhooks.WithHTTPClient(srv.Client()),
			webhooks.WithClock(time.Now),
			webhooks.WithAllowInsecureLoopback(true),
		)
		ack, err := loopbackSender.Deliver(t.Context(), "http://127.0.0.1:8080/wh", ev)
		if err != nil {
			t.Fatalf("loopbackSender.Deliver(http://127.0.0.1) err = %v", err)
		}
		if ack.Status != "accepted" || received.Load() != 1 {
			t.Fatalf("unexpected ack=%+v received=%d", ack, received.Load())
		}

		ackLocalhost, err := loopbackSender.Deliver(t.Context(), "http://localhost:8080/wh", sampleOrderEvent("evt_loopback_2", time.Now().UTC()))
		if err != nil {
			t.Fatalf("loopbackSender.Deliver(http://localhost) err = %v", err)
		}
		if ackLocalhost.Status != "accepted" || received.Load() != 2 {
			t.Fatalf("unexpected localhost ack=%+v received=%d", ackLocalhost, received.Load())
		}

		if _, err := loopbackSender.Deliver(t.Context(), "http://10.0.0.1/wh", ev); !errors.Is(err, discovery.ErrInsecureScheme) {
			t.Fatalf("loopbackSender.Deliver(http RFC1918) err = %v, want ErrInsecureScheme", err)
		}
		if _, err := loopbackSender.Deliver(t.Context(), "http://agent.example/wh", ev); !errors.Is(err, discovery.ErrInsecureScheme) {
			t.Fatalf("loopbackSender.Deliver(http non-loopback) err = %v, want ErrInsecureScheme", err)
		}

		// WithAllowInsecureLoopback(true) without custom HTTPClient must still block RFC 1918 IPs via SSRF dial control.
		defaultLoopbackSender := mustNewSender(t,
			webhooks.WithSigningKey("merch-wh-k1", priv),
			webhooks.WithClock(time.Now),
			webhooks.WithAllowInsecureLoopback(true),
		)
		if _, err := defaultLoopbackSender.Deliver(t.Context(), "https://10.0.0.1/wh", ev); !errors.Is(err, discovery.ErrSSRFBlocked) {
			t.Fatalf("defaultLoopbackSender.Deliver(https://10.0.0.1) err = %v, want ErrSSRFBlocked", err)
		}
	})
}

type traceCtxKey struct{}

type webhookTraceSpy struct {
	telemetry.NopHook
	mu        sync.Mutex
	started   []string
	ended     []telemetry.WebhookEvent
	injected  bool
	extracted bool
}

func (s *webhookTraceSpy) StartDiscovery(ctx context.Context, _ string) (context.Context, func(telemetry.DiscoveryEvent)) {
	return ctx, func(telemetry.DiscoveryEvent) {}
}
func (s *webhookTraceSpy) StartNegotiate(ctx context.Context, _, _ string) (context.Context, func(telemetry.NegotiateEvent)) {
	return ctx, func(telemetry.NegotiateEvent) {}
}
func (s *webhookTraceSpy) StartTransportCall(ctx context.Context, _, _, _ string) (context.Context, func(telemetry.TransportEvent)) {
	return ctx, func(telemetry.TransportEvent) {}
}
func (s *webhookTraceSpy) StartAP2Bridge(ctx context.Context, _, _ string) (context.Context, func(telemetry.AP2BridgeEvent)) {
	return ctx, func(telemetry.AP2BridgeEvent) {}
}
func (s *webhookTraceSpy) StartWebhook(ctx context.Context, direction, eventType string) (context.Context, func(telemetry.WebhookEvent)) {
	s.mu.Lock()
	s.started = append(s.started, direction+":"+eventType)
	s.mu.Unlock()
	spanVal := direction + "-span"
	if prev, ok := ctx.Value(traceCtxKey{}).(string); ok && prev != "" {
		spanVal = prev + "->" + spanVal
	}
	return context.WithValue(ctx, traceCtxKey{}, spanVal), func(ev telemetry.WebhookEvent) {
		s.mu.Lock()
		s.ended = append(s.ended, ev)
		s.mu.Unlock()
	}
}
func (s *webhookTraceSpy) ExtractHTTP(ctx context.Context, h http.Header) context.Context {
	if tp := h.Get("traceparent"); tp != "" {
		s.mu.Lock()
		s.extracted = true
		s.mu.Unlock()
		return context.WithValue(ctx, traceCtxKey{}, tp+"|"+h.Get("tracestate"))
	}
	return ctx
}
func (s *webhookTraceSpy) InjectHTTP(ctx context.Context, h http.Header) {
	if v, ok := ctx.Value(traceCtxKey{}).(string); ok && v != "" {
		s.mu.Lock()
		s.injected = true
		s.mu.Unlock()
		h.Set("traceparent", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
		h.Set("tracestate", "ucp="+v)
	}
}
func (s *webhookTraceSpy) ExtractMeta(ctx context.Context, _ map[string]any) context.Context {
	return ctx
}
func (s *webhookTraceSpy) InjectMeta(context.Context, map[string]any) {}

func TestSenderToReceiverW3CTracePropagation(t *testing.T) {
	priv := generateWebhookKey(t)
	senderSpy := &webhookTraceSpy{}
	recvSpy := &webhookTraceSpy{}

	var handlerTrace string
	recv := webhooks.NewReceiverHandler(
		func(ctx context.Context, _ webhooks.Event) error {
			handlerTrace, _ = ctx.Value(traceCtxKey{}).(string)
			return nil
		},
		webhooks.WithKeyResolver(signing.StaticKeyResolver("merch-wh-k1", &priv.PublicKey)),
		webhooks.WithReceiverTelemetryHook(recvSpy),
	)
	srv := httptest.NewTestServer(t, recv)

	sender := mustNewSender(t,
		webhooks.WithSigningKey("merch-wh-k1", priv),
		webhooks.WithHTTPClient(srv.Client()),
		webhooks.WithTelemetryHook(senderSpy),
	)

	parentCtx := context.WithValue(t.Context(), traceCtxKey{}, "root")
	ack, err := sender.Deliver(parentCtx, "https://agent.example/webhooks/orders", sampleOrderEvent("evt_trace_1", time.Now().UTC()))
	if err != nil {
		t.Fatalf("Deliver err = %v", err)
	}
	if ack.Status != "accepted" {
		t.Fatalf("unexpected ack: %+v", ack)
	}

	if !senderSpy.injected || !recvSpy.extracted {
		t.Fatalf("expected W3C inject/extract: injected=%v extracted=%v", senderSpy.injected, recvSpy.extracted)
	}
	wantHandlerTrace := "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01|ucp=root->outbound-span->inbound-span"
	if handlerTrace != wantHandlerTrace {
		t.Fatalf("handler trace = %q, want %q", handlerTrace, wantHandlerTrace)
	}
	if len(senderSpy.ended) != 1 || senderSpy.ended[0].Direction != "outbound" || senderSpy.ended[0].StatusCode != http.StatusOK {
		t.Fatalf("unexpected sender span events: %+v", senderSpy.ended)
	}
	if len(recvSpy.ended) != 1 || recvSpy.ended[0].Direction != "inbound" || recvSpy.ended[0].EventType != webhooks.EventOrderCreated || recvSpy.ended[0].StatusCode != http.StatusOK {
		t.Fatalf("unexpected receiver span events: %+v", recvSpy.ended)
	}
}

func TestWebhooksEdgeCasesAndErrorPaths(t *testing.T) {
	// Event.Validate error cases
	var nilEv *webhooks.Event
	if err := nilEv.Validate(); !errors.Is(err, webhooks.ErrInvalidEvent) {
		t.Fatalf("nilEv.Validate = %v", err)
	}
	if err := (&webhooks.Event{}).Validate(); !errors.Is(err, webhooks.ErrInvalidEvent) {
		t.Fatalf("empty Event.Validate = %v", err)
	}
	if err := (&webhooks.Event{EventID: "e1"}).Validate(); !errors.Is(err, webhooks.ErrInvalidEvent) {
		t.Fatalf("missing EventType.Validate = %v", err)
	}
	if err := (&webhooks.Event{EventID: "e1", EventType: webhooks.EventOrderCreated}).Validate(); !errors.Is(err, webhooks.ErrInvalidEvent) {
		t.Fatalf("missing OccurredAt.Validate = %v", err)
	}
	if err := (&webhooks.Event{
		EventID:    "e1",
		EventType:  webhooks.EventOrderCreated,
		OccurredAt: time.Now(),
		Order:      &schema.Order{},
	}).Validate(); !errors.Is(err, webhooks.ErrInvalidEvent) {
		t.Fatalf("invalid Order.Validate = %v", err)
	}

	// DeliveryError Error & Unwrap
	var nilDE *webhooks.DeliveryError
	if nilDE.Error() != "<nil>" || nilDE.Unwrap() != nil {
		t.Fatalf("nil DeliveryError unexpected: %q / %v", nilDE.Error(), nilDE.Unwrap())
	}
	deNoBody := &webhooks.DeliveryError{StatusCode: 502, Err: webhooks.ErrDeliveryFailed}
	if deNoBody.Error() != "webhooks: HTTP 502" || !errors.Is(deNoBody, webhooks.ErrDeliveryFailed) {
		t.Fatalf("deNoBody unexpected: %q / %v", deNoBody.Error(), deNoBody.Unwrap())
	}
	deBody := &webhooks.DeliveryError{StatusCode: 400, Body: "bad", Err: webhooks.ErrDeliveryRejected}
	if !strings.Contains(deBody.Error(), "bad") || !errors.Is(deBody, webhooks.ErrDeliveryRejected) {
		t.Fatalf("deBody unexpected: %q", deBody.Error())
	}

	// Nil / unconfigured Sender errors
	var nilSender *webhooks.Sender
	if _, err := nilSender.Deliver(t.Context(), "https://agent.example/wh", sampleOrderEvent("e1", time.Now())); err == nil {
		t.Fatal("nilSender.Deliver should error")
	}
	unconfiguredSender := mustNewSender(t)
	if _, err := unconfiguredSender.Deliver(t.Context(), "https://agent.example/wh", sampleOrderEvent("e1", time.Now())); !errors.Is(err, webhooks.ErrInvalidWebhookSignature) {
		t.Fatalf("unconfiguredSender.Deliver err = %v, want ErrInvalidWebhookSignature", err)
	}

	priv := generateWebhookKey(t)
	recv := webhooks.NewReceiverHandler(
		func(context.Context, webhooks.Event) error { return nil },
		webhooks.WithPublicKey(&priv.PublicKey),
		webhooks.WithMaxSignatureAge(time.Minute),
		webhooks.WithMaxBodyBytes(4096),
	)
	srv := httptest.NewTestServer(t, recv)

	// Receiver HTTP error branches: 405, missing Idempotency-Key, bad sig, bad json, invalid event, mismatched key, oversized body
	getResp, err := srv.Client().Get("https://agent.example/wh")
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	_ = getResp.Body.Close()
	if getResp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("GET status = %d, want 405", getResp.StatusCode)
	}

	noKeyResp, err := srv.Client().Post("https://agent.example/wh", "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatalf("POST no key: %v", err)
	}
	_ = noKeyResp.Body.Close()
	if noKeyResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("noKey status = %d, want 400", noKeyResp.StatusCode)
	}

	badSigReq, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://agent.example/wh", strings.NewReader(`{}`))
	badSigReq.Header.Set(webhooks.HeaderIdempotencyKey, "evt_1")
	badSigResp, err := srv.Client().Do(badSigReq)
	if err != nil {
		t.Fatalf("POST bad sig: %v", err)
	}
	_ = badSigResp.Body.Close()
	if badSigResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("badSig status = %d, want 401", badSigResp.StatusCode)
	}

	signAndPost := func(keyID string, body []byte, idemKey string) int {
		t.Helper()
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://agent.example/wh", bytes.NewReader(body))
		req.Host = "agent.example"
		req.Header.Set(webhooks.HeaderIdempotencyKey, idemKey)
		if err := signing.SignRequest(req, signing.SignOptions{
			KeyID:             keyID,
			PrivateKey:        priv,
			CoveredComponents: []string{"@method", "@authority", "@path", "content-digest", "idempotency-key"},
		}); err != nil {
			t.Fatalf("SignRequest: %v", err)
		}
		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Fatalf("Do: %v", err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}

	if st := signAndPost("merch-wh-k1", []byte(`{bad`), "evt_badjson"); st != http.StatusBadRequest {
		t.Fatalf("bad JSON status = %d, want 400", st)
	}
	if st := signAndPost("merch-wh-k1", []byte(`{"event_id":"evt_inv"}`), "evt_inv"); st != http.StatusUnprocessableEntity {
		t.Fatalf("invalid event status = %d, want 422", st)
	}
	evBytes, _ := json.Marshal(sampleOrderEvent("evt_real", time.Now().UTC()))
	if st := signAndPost("merch-wh-k1", evBytes, "evt_mismatch"); st != http.StatusBadRequest {
		t.Fatalf("mismatched Idempotency-Key status = %d, want 400", st)
	}
	oversizedPayload := []byte(`{"event_id":"evt_big","event_type":"order.created","occurred_at":"2026-08-25T12:00:00Z","data":"` + strings.Repeat("x", 5000) + `"}`)
	if st := signAndPost("merch-wh-k1", oversizedPayload, "evt_big"); st != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized body status = %d, want 413", st)
	}

	// Sender Retry-After + WithMaxAttempts + WithBackoffSchedule + WithRequestTimeout + WithAllowPrivateNetworks
	synctest.Test(t, func(t *testing.T) {
		var attempts atomic.Int32
		srvRA := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if attempts.Add(1) == 1 {
				w.Header().Set("Retry-After", "1")
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			recv.ServeHTTP(w, r)
		}))
		s := mustNewSender(t,
			webhooks.WithSigningKey("merch-wh-k1", priv),
			webhooks.WithHTTPClient(srvRA.Client()),
			webhooks.WithClock(time.Now),
			webhooks.WithAllowPrivateNetworks(true),
			webhooks.WithMaxAttempts(2),
			webhooks.WithBackoffSchedule([]time.Duration{50 * time.Millisecond}),
			webhooks.WithRequestTimeout(2*time.Second),
		)
		start := time.Now()
		ack, err := s.Deliver(t.Context(), "https://agent.example/wh", sampleOrderEvent("evt_ra_1", time.Now().UTC()))
		if err != nil || ack.Status != "accepted" {
			t.Fatalf("Deliver(Retry-After) = (%+v, %v)", ack, err)
		}
		if elapsed := time.Since(start); elapsed < time.Second {
			t.Fatalf("expected Retry-After >= 1s, got %v", elapsed)
		}
	})

	// Dedup disabled (WithDeduplicationCap(0)) invokes handler on duplicate deliveries
	var noDedupCalls atomic.Int32
	recvNoDedup := webhooks.NewReceiverHandler(
		func(context.Context, webhooks.Event) error {
			noDedupCalls.Add(1)
			return nil
		},
		webhooks.WithPublicKey(&priv.PublicKey),
		webhooks.WithDeduplicationCap(0),
	)
	srvNoDedup := httptest.NewTestServer(t, recvNoDedup)
	sNoDedup := mustNewSender(t,
		webhooks.WithSigningKey("merch-wh-k1", priv),
		webhooks.WithHTTPClient(srvNoDedup.Client()),
	)
	evND := sampleOrderEvent("evt_nodedup", time.Now().UTC())
	for range 2 {
		ack, err := sNoDedup.Deliver(t.Context(), "https://agent.example/wh", evND)
		if err != nil || ack.Duplicate {
			t.Fatalf("Deliver(noDedup) = (%+v, %v)", ack, err)
		}
	}
	if noDedupCalls.Load() != 2 {
		t.Fatalf("noDedupCalls = %d, want 2", noDedupCalls.Load())
	}

	// Request cancellation while waiting on in-memory duplicate returns 408
	started := make(chan struct{})
	unblock := make(chan struct{})
	recvWait := webhooks.NewReceiverHandler(
		func(context.Context, webhooks.Event) error {
			close(started)
			<-unblock
			return nil
		},
		webhooks.WithPublicKey(&priv.PublicKey),
	)
	srvWait := httptest.NewTestServer(t, recvWait)
	sWait := mustNewSender(t,
		webhooks.WithSigningKey("merch-wh-k1", priv),
		webhooks.WithHTTPClient(srvWait.Client()),
		webhooks.WithMaxAttempts(1),
	)
	evWait := sampleOrderEvent("evt_cancel_wait", time.Now().UTC())
	var wg sync.WaitGroup
	wg.Go(func() {
		_, _ = sWait.Deliver(t.Context(), "https://agent.example/wh", evWait)
	})
	<-started
	cancelCtx, cancel := context.WithTimeout(t.Context(), 30*time.Millisecond)
	defer cancel()
	_, waitErr := sWait.Deliver(cancelCtx, "https://agent.example/wh", evWait)
	close(unblock)
	wg.Wait()
	if waitErr == nil {
		t.Fatal("expected canceled/timeout error on waiting duplicate")
	}

	// Default in-memory DeduplicationStore LRU eviction (WithDeduplicationCap(2)) & TTL expiry.
	now := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	curNow := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	var lruCalls atomic.Int32
	recvLRU := webhooks.NewReceiverHandler(
		func(context.Context, webhooks.Event) error {
			lruCalls.Add(1)
			return nil
		},
		webhooks.WithPublicKey(&priv.PublicKey),
		webhooks.WithReceiverClock(curNow),
		webhooks.WithDeduplicationCap(2),
	)
	srvLRU := httptest.NewTestServer(t, recvLRU)
	sLRU := mustNewSender(t,
		webhooks.WithSigningKey("merch-wh-k1", priv),
		webhooks.WithHTTPClient(srvLRU.Client()),
		webhooks.WithClock(curNow),
	)
	for _, id := range []string{"evt_lru_1", "evt_lru_2", "evt_lru_3"} {
		if _, err := sLRU.Deliver(t.Context(), "https://agent.example/wh", sampleOrderEvent(id, curNow())); err != nil {
			t.Fatalf("Deliver(%s) err = %v", id, err)
		}
	}
	// evt_lru_1 was evicted when evt_lru_3 was added (cap=2), so re-delivering invokes handler.
	ackEvicted, err := sLRU.Deliver(t.Context(), "https://agent.example/wh", sampleOrderEvent("evt_lru_1", curNow()))
	if err != nil || ackEvicted.Duplicate || lruCalls.Load() != 4 {
		t.Fatalf("expected evicted evt_lru_1 re-delivery: ack=%+v calls=%d err=%v", ackEvicted, lruCalls.Load(), err)
	}
	// Advance clock past 24h TTL so evt_lru_1 expires and invokes handler again.
	mu.Lock()
	now = now.Add(25 * time.Hour)
	mu.Unlock()
	ackExpired, err := sLRU.Deliver(t.Context(), "https://agent.example/wh", sampleOrderEvent("evt_lru_1", curNow()))
	if err != nil || ackExpired.Duplicate || lruCalls.Load() != 5 {
		t.Fatalf("expected expired evt_lru_1 re-delivery: ack=%+v calls=%d err=%v", ackExpired, lruCalls.Load(), err)
	}

	// Redirect blocked (302) and oversized response (> 1 MiB) in Sender.
	srvRedirect := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://evil.example/redirect", http.StatusFound)
	}))
	sRedir := mustNewSender(t,
		webhooks.WithSigningKey("merch-wh-k1", priv),
		webhooks.WithHTTPClient(srvRedirect.Client()),
	)
	if _, err := sRedir.Deliver(t.Context(), "https://agent.example/wh", sampleOrderEvent("evt_redir", time.Now().UTC())); !errors.Is(err, discovery.ErrRedirectBlocked) {
		t.Fatalf("Deliver(redirect) err = %v, want ErrRedirectBlocked", err)
	}

	srvBig := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(bytes.Repeat([]byte("a"), webhooks.DefaultMaxBodyBytes+64))
	}))
	sBig := mustNewSender(t,
		webhooks.WithSigningKey("merch-wh-k1", priv),
		webhooks.WithHTTPClient(srvBig.Client()),
	)
	if _, err := sBig.Deliver(t.Context(), "https://agent.example/wh", sampleOrderEvent("evt_big", time.Now().UTC())); err == nil {
		t.Fatal("Deliver(oversized response) should fail")
	}

	// Handler failure releases in-memory lease so subsequent delivery succeeds.
	var failMem atomic.Bool
	failMem.Store(true)
	recvRel := webhooks.NewReceiverHandler(
		func(context.Context, webhooks.Event) error {
			if failMem.CompareAndSwap(true, false) {
				return errors.New("boom")
			}
			return nil
		},
		webhooks.WithPublicKey(&priv.PublicKey),
	)
	srvRel := httptest.NewTestServer(t, recvRel)
	sRel := mustNewSender(t,
		webhooks.WithSigningKey("merch-wh-k1", priv),
		webhooks.WithHTTPClient(srvRel.Client()),
		webhooks.WithBackoffSchedule([]time.Duration{}),
	)
	ackRelMem, err := sRel.Deliver(t.Context(), "https://agent.example/wh", sampleOrderEvent("evt_mem_rel", time.Now().UTC()))
	if err != nil || ackRelMem.Duplicate {
		t.Fatalf("Deliver(mem release retry) = (%+v, %v)", ackRelMem, err)
	}
}

func TestWebhookDeliveryWithQueryStringCoversAndRequiresQuery(t *testing.T) {
	priv := generateWebhookKey(t)
	now := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	var gotSigInput string
	recv := webhooks.NewReceiverHandler(
		func(_ context.Context, _ webhooks.Event) error { return nil },
		webhooks.WithKeyResolver(signing.StaticKeyResolver("merch-wh-k1", &priv.PublicKey)),
		webhooks.WithReceiverClock(clock),
	)
	srv := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotSigInput = r.Header.Get("Signature-Input")
		recv.ServeHTTP(w, r)
	}))

	sender := mustNewSender(t,
		webhooks.WithSigningKey("merch-wh-k1", priv),
		webhooks.WithHTTPClient(srv.Client()),
		webhooks.WithClock(clock),
	)

	targetURL := "https://agent.example/webhooks/orders?tenant=acme&token=route_123"
	ack, err := sender.Deliver(t.Context(), targetURL, sampleOrderEvent("evt_query_ok", now))
	if err != nil {
		t.Fatalf("Deliver(with query) err = %v", err)
	}
	if ack.Status != "accepted" || ack.EventID != "evt_query_ok" {
		t.Fatalf("unexpected ack: %+v", ack)
	}
	if !strings.Contains(gotSigInput, `"@query"`) {
		t.Fatalf("Signature-Input %q missing @query coverage", gotSigInput)
	}

	// Tampering with query string after signing must fail verification (401).
	payload, _ := json.Marshal(sampleOrderEvent("evt_query_tamper", now))
	signedReq, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, targetURL, bytes.NewReader(payload))
	signedReq.Host = "agent.example"
	signedReq.Header.Set(webhooks.HeaderIdempotencyKey, "evt_query_tamper")
	if err := signing.SignRequest(signedReq, signing.SignOptions{
		KeyID:             "merch-wh-k1",
		PrivateKey:        priv,
		Clock:             clock,
		CoveredComponents: []string{"@method", "@authority", "@path", "@query", "content-digest", "idempotency-key"},
	}); err != nil {
		t.Fatalf("SignRequest: %v", err)
	}
	tamperedReq, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://agent.example/webhooks/orders?tenant=acme&token=evil_999", bytes.NewReader(payload))
	tamperedReq.Header = signedReq.Header.Clone()
	resp, err := srv.Client().Do(tamperedReq)
	if err != nil {
		t.Fatalf("Do(tampered query): %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("tampered query status = %d, want 401", resp.StatusCode)
	}

	// Signature omitting @query on a URL with a query string must fail closed (400).
	missingQueryReq, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, targetURL, bytes.NewReader(payload))
	missingQueryReq.Host = "agent.example"
	missingQueryReq.Header.Set(webhooks.HeaderIdempotencyKey, "evt_query_missing")
	if err := signing.SignRequest(missingQueryReq, signing.SignOptions{
		KeyID:             "merch-wh-k1",
		PrivateKey:        priv,
		Clock:             clock,
		CoveredComponents: []string{"@method", "@authority", "@path", "content-digest", "idempotency-key"},
	}); err != nil {
		t.Fatalf("SignRequest(missing @query): %v", err)
	}
	respMissing, err := srv.Client().Do(missingQueryReq)
	if err != nil {
		t.Fatalf("Do(missing @query): %v", err)
	}
	_ = respMissing.Body.Close()
	if respMissing.StatusCode != http.StatusBadRequest {
		t.Fatalf("missing @query status = %d, want 400", respMissing.StatusCode)
	}
}

func TestMemoryDeduplicationStoreDualLRUAndExpiryHeap(t *testing.T) {
	ctx := t.Context()
	now := time.Unix(1_700_000_000, 0).UTC()
	var clockMu sync.Mutex
	clock := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		clockMu.Lock()
		now = now.Add(d)
		clockMu.Unlock()
	}

	store := webhooks.NewMemoryDeduplicationStore(3, clock)
	const scope = "https://merchant.example"

	// Fill capacity=3 with in-flight leases.
	l1, ok, err := store.TryAcquire(ctx, scope, "e1", 20*time.Second)
	if err != nil || !ok {
		t.Fatalf("TryAcquire(e1) = (%v, %v)", ok, err)
	}
	l2, ok, err := store.TryAcquire(ctx, scope, "e2", 10*time.Second)
	if err != nil || !ok {
		t.Fatalf("TryAcquire(e2) = (%v, %v)", ok, err)
	}
	if _, ok, err := store.TryAcquire(ctx, scope, "e3", 30*time.Second); err != nil || !ok {
		t.Fatalf("TryAcquire(e3) = (%v, %v)", ok, err)
	}

	// All 3 in-flight non-expired -> ErrDeduplicationInFlight.
	if _, ok, err := store.TryAcquire(ctx, scope, "e4", 30*time.Second); !errors.Is(err, webhooks.ErrDeduplicationInFlight) || ok {
		t.Fatalf("TryAcquire(e4 saturated) = (%v, %v), want ErrDeduplicationInFlight", ok, err)
	}

	// Mark e1 and e2 processed; processedLRU is [e2 (front), e1 (back)].
	if err := l1.MarkProcessed(ctx, 60*time.Second); err != nil {
		t.Fatalf("MarkProcessed(e1): %v", err)
	}
	if err := l2.MarkProcessed(ctx, 60*time.Second); err != nil {
		t.Fatalf("MarkProcessed(e2): %v", err)
	}

	// Repeated MarkProcessed on already-processed e1 must touch processedLRU and fix heap cleanly.
	if err := l1.MarkProcessed(ctx, 120*time.Second); err != nil {
		t.Fatalf("MarkProcessed(e1 repeat): %v", err)
	}

	// Acquire e4 at capacity -> evicts oldest processed (e2), preserving e1 and in-flight e3.
	l4, ok, err := store.TryAcquire(ctx, scope, "e4", 30*time.Second)
	if err != nil || !ok {
		t.Fatalf("TryAcquire(e4) = (%v, %v)", ok, err)
	}
	// e1 must still be deduplicated (acquired=false, err=nil).
	if _, ok, err := store.TryAcquire(ctx, scope, "e1", 30*time.Second); err != nil || ok {
		t.Fatalf("TryAcquire(e1 duplicate) = (%v, %v), want (false, nil)", ok, err)
	}

	// Release e4 frees a slot so e5 succeeds without evicting e1.
	if err := l4.Release(ctx); err != nil {
		t.Fatalf("Release(e4): %v", err)
	}
	if _, ok, err := store.TryAcquire(ctx, scope, "e5", 15*time.Second); err != nil || !ok {
		t.Fatalf("TryAcquire(e5) = (%v, %v)", ok, err)
	}
	if _, ok, err := store.TryAcquire(ctx, scope, "e1", 30*time.Second); err != nil || ok {
		t.Fatalf("TryAcquire(e1 after e5) = (%v, %v), want (false, nil)", ok, err)
	}

	// Verify expired in-flight eviction via expiry heap closes ent.done and unblocks waiters.
	waiterStore := webhooks.NewMemoryDeduplicationStore(2, clock)
	if _, ok, err := waiterStore.TryAcquire(ctx, scope, "w1", 5*time.Second); err != nil || !ok {
		t.Fatalf("TryAcquire(w1) = (%v, %v)", ok, err)
	}
	lw2, ok, err := waiterStore.TryAcquire(ctx, scope, "w2", 60*time.Second)
	if err != nil || !ok {
		t.Fatalf("TryAcquire(w2) = (%v, %v)", ok, err)
	}
	if err := lw2.MarkProcessed(ctx, 60*time.Second); err != nil {
		t.Fatalf("MarkProcessed(w2): %v", err)
	}

	waiterDone := make(chan error, 1)
	go func() {
		lease, acquired, wErr := waiterStore.TryAcquire(ctx, scope, "w1", 30*time.Second)
		if wErr != nil {
			waiterDone <- wErr
			return
		}
		if !acquired || lease == nil {
			waiterDone <- errors.New("expected waiter to acquire w1 after expiry eviction")
			return
		}
		waiterDone <- lease.Release(ctx)
	}()

	// Give the waiter goroutine a moment to park on w1.done, then expire w1 and trigger heap eviction via w3.
	time.Sleep(10 * time.Millisecond)
	advance(6 * time.Second)
	if _, ok, err := waiterStore.TryAcquire(ctx, scope, "w3", 30*time.Second); err != nil || !ok {
		t.Fatalf("TryAcquire(w3 triggering w1 expiry eviction) = (%v, %v)", ok, err)
	}
	select {
	case wErr := <-waiterDone:
		if wErr != nil {
			t.Fatalf("waiter failed: %v", wErr)
		}
	case <-time.After(1 * time.Second):
		t.Fatal("timed out waiting for expired in-flight waiter to unblock via closed done channel")
	}
}

type receiverVariant struct {
	name string
	new  func(onEvent func(), opts ...webhooks.ReceiverOption) http.Handler
	send func(t *testing.T, s *webhooks.Sender, targetURL, eventID string) (*webhooks.Ack, error)
}

func webhookReceiverVariants(now time.Time) []receiverVariant {
	return []receiverVariant{
		{
			name: "NewReceiverHandler",
			new: func(onEvent func(), opts ...webhooks.ReceiverOption) http.Handler {
				return webhooks.NewReceiverHandler(func(context.Context, webhooks.Event) error {
					if onEvent != nil {
						onEvent()
					}
					return nil
				}, opts...)
			},
			send: func(t *testing.T, s *webhooks.Sender, targetURL, eventID string) (*webhooks.Ack, error) {
				ev := sampleOrderEvent(eventID, now)
				ev.MerchantID = "https://merchant.example/profiles/merchant.json"
				return s.Deliver(t.Context(), targetURL, ev)
			},
		},
		{
			name: "NewOrderSnapshotReceiverHandler",
			new: func(onEvent func(), opts ...webhooks.ReceiverOption) http.Handler {
				return webhooks.NewOrderSnapshotReceiverHandler(func(context.Context, *schema.Order, string) error {
					if onEvent != nil {
						onEvent()
					}
					return nil
				}, opts...)
			},
			send: func(t *testing.T, s *webhooks.Sender, targetURL, eventID string) (*webhooks.Ack, error) {
				ev := sampleOrderEvent(eventID, now)
				return s.DeliverOrderSnapshot(t.Context(), targetURL, ev.Order, eventID)
			},
		},
	}
}

func sampleSenderProfile(t *testing.T, keyID string, pub *ecdsa.PublicKey) *discovery.Profile {
	t.Helper()
	jwk, err := signing.ECDSAPublicKeyToJWK(keyID, pub)
	if err != nil {
		t.Fatalf("ECDSAPublicKeyToJWK: %v", err)
	}
	return &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version:         schema.SpecVersion,
			Services:        map[string][]discovery.ServiceBinding{},
			PaymentHandlers: map[string][]discovery.PaymentHandlerEntry{},
		},
		Keys: []discovery.SigningKey{jwk},
	}
}

func TestReceiverOversizedBodyReturns413(t *testing.T) {
	priv := generateWebhookKey(t)
	now := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	for _, variant := range webhookReceiverVariants(now) {
		t.Run(variant.name, func(t *testing.T) {
			spy := &webhookSpy{}
			recv := variant.new(nil,
				webhooks.WithPublicKey(&priv.PublicKey),
				webhooks.WithReceiverClock(clock),
				webhooks.WithMaxBodyBytes(128),
				webhooks.WithReceiverTelemetryHook(spy),
			)
			srv := httptest.NewTestServer(t, recv)

			body := bytes.Repeat([]byte("a"), 256)
			req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://agent.example/wh", bytes.NewReader(body))
			req.Host = "agent.example"
			req.Header.Set(webhooks.HeaderIdempotencyKey, "evt_oversized")
			if err := signing.SignRequest(req, signing.SignOptions{
				KeyID:             "merch-wh-k1",
				PrivateKey:        priv,
				Clock:             clock,
				CoveredComponents: []string{"@method", "@authority", "@path", "content-digest", "idempotency-key"},
			}); err != nil {
				t.Fatalf("SignRequest: %v", err)
			}

			resp, err := srv.Client().Do(req)
			if err != nil {
				t.Fatalf("Do: %v", err)
			}
			rawBody, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()

			if resp.StatusCode != http.StatusRequestEntityTooLarge {
				t.Fatalf("status = %d, want 413 (body=%s)", resp.StatusCode, rawBody)
			}
			var errResp struct {
				Code    string `json:"code"`
				Message string `json:"message"`
			}
			if err := json.Unmarshal(rawBody, &errResp); err != nil {
				t.Fatalf("decode error JSON: %v", err)
			}
			if errResp.Code != "payload_too_large" {
				t.Fatalf("code = %q, want payload_too_large", errResp.Code)
			}
			if len(spy.events) != 1 || spy.events[0].StatusCode != http.StatusRequestEntityTooLarge || !errors.Is(spy.events[0].Err, signing.ErrBodyTooLarge) {
				t.Fatalf("telemetry events = %+v, want status=413 err=ErrBodyTooLarge", spy.events)
			}
		})
	}
}

func TestReceiverKeyResolverErrorClassification(t *testing.T) {
	priv := generateWebhookKey(t)
	now := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	for _, variant := range webhookReceiverVariants(now) {
		t.Run(variant.name+"/transient_retry_succeeds", func(t *testing.T) {
			var resolveCalls atomic.Int32
			var handlerCalls atomic.Int32
			spy := &webhookSpy{}
			recv := variant.new(func() { handlerCalls.Add(1) },
				webhooks.WithReceiverClock(clock),
				webhooks.WithReceiverTelemetryHook(spy),
				webhooks.WithKeyResolver(func(_ context.Context, _ string) (*ecdsa.PublicKey, error) {
					if resolveCalls.Add(1) == 1 {
						return nil, errors.New("internal kms secret-token-xyz 503 unavailable")
					}
					return &priv.PublicKey, nil
				}),
			)
			var firstStatus int
			var firstBody string
			srv := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				rec := httptest.NewRecorder()
				recv.ServeHTTP(rec, r)
				if firstStatus == 0 {
					firstStatus = rec.Code
					firstBody = rec.Body.String()
				}
				for k, vals := range rec.Header() {
					w.Header()[k] = vals
				}
				w.WriteHeader(rec.Code)
				_, _ = w.Write(rec.Body.Bytes())
			}))

			sender := mustNewSender(t,
				webhooks.WithSigningKey("merch-wh-k1", priv),
				webhooks.WithHTTPClient(srv.Client()),
				webhooks.WithClock(clock),
				webhooks.WithMaxAttempts(3),
				webhooks.WithBackoffSchedule([]time.Duration{time.Millisecond}),
			)
			ack, err := variant.send(t, sender, "https://agent.example/wh", "evt_kr_retry")
			if err != nil || ack == nil || ack.Status != "accepted" {
				t.Fatalf("Deliver = (%+v, %v), want accepted after retry", ack, err)
			}
			if firstStatus != http.StatusServiceUnavailable {
				t.Fatalf("first attempt status = %d, want 503", firstStatus)
			}
			if !strings.Contains(firstBody, `"code":"key_resolution_unavailable"`) {
				t.Fatalf("first attempt body = %s, want code key_resolution_unavailable", firstBody)
			}
			if strings.Contains(firstBody, "secret-token-xyz") {
				t.Fatalf("first attempt body leaked internal error detail: %s", firstBody)
			}
			if handlerCalls.Load() != 1 || resolveCalls.Load() != 2 {
				t.Fatalf("handlerCalls=%d resolveCalls=%d, want 1 and 2", handlerCalls.Load(), resolveCalls.Load())
			}
		})

		for _, permCase := range []struct {
			name     string
			resolver signing.KeyResolver
		}{
			{"nil_key", func(context.Context, string) (*ecdsa.PublicKey, error) { return nil, nil }},
			{"err_key_not_found", func(context.Context, string) (*ecdsa.PublicKey, error) { return nil, signing.ErrKeyNotFound }},
		} {
			t.Run(variant.name+"/"+permCase.name, func(t *testing.T) {
				var attempts atomic.Int32
				recv := variant.new(nil,
					webhooks.WithReceiverClock(clock),
					webhooks.WithKeyResolver(permCase.resolver),
				)
				srv := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					attempts.Add(1)
					recv.ServeHTTP(w, r)
				}))
				sender := mustNewSender(t,
					webhooks.WithSigningKey("merch-wh-k1", priv),
					webhooks.WithHTTPClient(srv.Client()),
					webhooks.WithClock(clock),
					webhooks.WithMaxAttempts(3),
					webhooks.WithBackoffSchedule([]time.Duration{time.Millisecond}),
				)
				_, err := variant.send(t, sender, "https://agent.example/wh", "evt_kr_perm")
				if !errors.Is(err, webhooks.ErrDeliveryRejected) {
					t.Fatalf("err = %v, want ErrDeliveryRejected", err)
				}
				var de *webhooks.DeliveryError
				if !errors.As(err, &de) || de.StatusCode != http.StatusUnauthorized {
					t.Fatalf("DeliveryError = %+v, want status 401", de)
				}
				if attempts.Load() != 1 {
					t.Fatalf("attempts = %d, want 1 (no retries on 401)", attempts.Load())
				}
			})
		}
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestReceiverProfileFetchErrorClassification(t *testing.T) {
	priv := generateWebhookKey(t)
	now := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	validProfileJSON, err := json.Marshal(sampleSenderProfile(t, "merch-wh-k1", &priv.PublicKey))
	if err != nil {
		t.Fatalf("marshal profile: %v", err)
	}
	profileURL := "https://merchant.example/profiles/merchant.json"

	for _, variant := range webhookReceiverVariants(now) {
		// Transient profile fetch errors -> 503 profile_unavailable -> Sender retries and succeeds.
		transientCases := []struct {
			name string
			fail func() (*http.Response, error)
		}{
			{
				name: "http_503",
				fail: func() (*http.Response, error) {
					return &http.Response{
						StatusCode: http.StatusServiceUnavailable,
						Header:     make(http.Header),
						Body:       io.NopCloser(strings.NewReader("upstream down")),
					}, nil
				},
			},
			{
				name: "http_429",
				fail: func() (*http.Response, error) {
					return &http.Response{
						StatusCode: http.StatusTooManyRequests,
						Header:     make(http.Header),
						Body:       io.NopCloser(strings.NewReader("rate limited")),
					}, nil
				},
			},
			{
				name: "network_error",
				fail: func() (*http.Response, error) {
					return nil, errors.New("dial tcp 10.0.0.1:443: connection refused")
				},
			},
			{
				name: "timeout",
				fail: func() (*http.Response, error) {
					return nil, context.DeadlineExceeded
				},
			},
			{
				name: "context_canceled",
				fail: func() (*http.Response, error) {
					return nil, context.Canceled
				},
			},
		}

		for _, tc := range transientCases {
			t.Run(variant.name+"/transient/"+tc.name, func(t *testing.T) {
				var fetchCalls atomic.Int32
				var handlerCalls atomic.Int32
				profileClient := &http.Client{
					Transport: roundTripFunc(func(_ *http.Request) (*http.Response, error) {
						if fetchCalls.Add(1) == 1 {
							return tc.fail()
						}
						return &http.Response{
							StatusCode: http.StatusOK,
							Header:     http.Header{"Content-Type": {"application/json"}},
							Body:       io.NopCloser(bytes.NewReader(validProfileJSON)),
						}, nil
					}),
				}
				fetcher := discovery.NewFetcher(
					discovery.WithHTTPClient(profileClient),
					discovery.WithAllowPrivateNetworks(true),
					discovery.WithDisableCache(),
				)
				recv := variant.new(func() { handlerCalls.Add(1) },
					webhooks.WithReceiverClock(clock),
					webhooks.WithProfileFetcher(fetcher),
					webhooks.WithAllowedSenderProfiles(profileURL),
				)
				var firstStatus int
				var firstBody string
				srv := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					rec := httptest.NewRecorder()
					recv.ServeHTTP(rec, r)
					if firstStatus == 0 {
						firstStatus = rec.Code
						firstBody = rec.Body.String()
					}
					for k, vals := range rec.Header() {
						w.Header()[k] = vals
					}
					w.WriteHeader(rec.Code)
					_, _ = w.Write(rec.Body.Bytes())
				}))
				sender := mustNewSender(t,
					webhooks.WithSigningKey("merch-wh-k1", priv),
					webhooks.WithMerchantProfileURL(profileURL),
					webhooks.WithHTTPClient(srv.Client()),
					webhooks.WithClock(clock),
					webhooks.WithMaxAttempts(3),
					webhooks.WithBackoffSchedule([]time.Duration{time.Millisecond}),
				)
				ack, sendErr := variant.send(t, sender, "https://agent.example/wh", "evt_prof_transient_"+tc.name)
				if sendErr != nil || ack == nil || ack.Status != "accepted" {
					t.Fatalf("Deliver(%s) = (%+v, %v), want accepted after retry", tc.name, ack, sendErr)
				}
				if firstStatus != http.StatusServiceUnavailable {
					t.Fatalf("first status = %d, want 503", firstStatus)
				}
				if !strings.Contains(firstBody, `"code":"profile_unavailable"`) {
					t.Fatalf("first body = %s, want code profile_unavailable", firstBody)
				}
				if strings.Contains(firstBody, "merchant.example") || strings.Contains(firstBody, "10.0.0.1") {
					t.Fatalf("first body leaked upstream URL or internal IP: %s", firstBody)
				}
				if handlerCalls.Load() != 1 || fetchCalls.Load() != 2 {
					t.Fatalf("handlerCalls=%d fetchCalls=%d, want 1 and 2", handlerCalls.Load(), fetchCalls.Load())
				}
			})
		}

		// Permanent profile fetch errors -> 401 invalid_signature -> Sender aborts with ErrDeliveryRejected.
		permanentCases := []struct {
			name    string
			fetcher func(t *testing.T) *discovery.Fetcher
		}{
			{
				name: "http_404",
				fetcher: func(_ *testing.T) *discovery.Fetcher {
					return discovery.NewFetcher(
						discovery.WithHTTPClient(&http.Client{
							Transport: roundTripFunc(func(_ *http.Request) (*http.Response, error) {
								return &http.Response{
									StatusCode: http.StatusNotFound,
									Header:     make(http.Header),
									Body:       io.NopCloser(strings.NewReader("not found")),
								}, nil
							}),
						}),
						discovery.WithAllowPrivateNetworks(true),
						discovery.WithDisableCache(),
					)
				},
			},
			{
				name: "redirect_blocked",
				fetcher: func(_ *testing.T) *discovery.Fetcher {
					return discovery.NewFetcher(
						discovery.WithHTTPClient(&http.Client{
							Transport: roundTripFunc(func(_ *http.Request) (*http.Response, error) {
								return &http.Response{
									StatusCode: http.StatusFound,
									Header:     http.Header{"Location": {"https://evil.example/p.json"}},
									Body:       io.NopCloser(strings.NewReader("")),
								}, nil
							}),
						}),
						discovery.WithAllowPrivateNetworks(true),
						discovery.WithDisableCache(),
					)
				},
			},
			{
				name: "ssrf_blocked",
				fetcher: func(_ *testing.T) *discovery.Fetcher {
					return discovery.NewFetcher(
						discovery.WithHTTPClient(&http.Client{
							Transport: roundTripFunc(func(_ *http.Request) (*http.Response, error) {
								return nil, discovery.ErrSSRFBlocked
							}),
						}),
						discovery.WithAllowPrivateNetworks(true),
						discovery.WithDisableCache(),
					)
				},
			},
			{
				name: "invalid_schema",
				fetcher: func(_ *testing.T) *discovery.Fetcher {
					return discovery.NewFetcher(
						discovery.WithHTTPClient(&http.Client{
							Transport: roundTripFunc(func(_ *http.Request) (*http.Response, error) {
								return &http.Response{
									StatusCode: http.StatusOK,
									Header:     http.Header{"Content-Type": {"application/json"}},
									Body:       io.NopCloser(strings.NewReader(`{"ucp":{"version":"2026-08-25"}}`)),
								}, nil
							}),
						}),
						discovery.WithAllowPrivateNetworks(true),
						discovery.WithDisableCache(),
					)
				},
			},
		}

		for _, tc := range permanentCases {
			t.Run(variant.name+"/permanent/"+tc.name, func(t *testing.T) {
				var attempts atomic.Int32
				recv := variant.new(nil,
					webhooks.WithReceiverClock(clock),
					webhooks.WithProfileFetcher(tc.fetcher(t)),
					webhooks.WithAllowedSenderProfiles(profileURL),
				)
				srv := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					attempts.Add(1)
					recv.ServeHTTP(w, r)
				}))
				sender := mustNewSender(t,
					webhooks.WithSigningKey("merch-wh-k1", priv),
					webhooks.WithMerchantProfileURL(profileURL),
					webhooks.WithHTTPClient(srv.Client()),
					webhooks.WithClock(clock),
					webhooks.WithMaxAttempts(3),
					webhooks.WithBackoffSchedule([]time.Duration{time.Millisecond}),
				)
				_, sendErr := variant.send(t, sender, "https://agent.example/wh", "evt_prof_perm_"+tc.name)
				if !errors.Is(sendErr, webhooks.ErrDeliveryRejected) {
					t.Fatalf("Deliver(%s) err = %v, want ErrDeliveryRejected", tc.name, sendErr)
				}
				var de *webhooks.DeliveryError
				if !errors.As(sendErr, &de) || de.StatusCode != http.StatusUnauthorized {
					t.Fatalf("DeliveryError = %+v, want status 401", de)
				}
				if attempts.Load() != 1 {
					t.Fatalf("attempts = %d, want 1 (no retries on 401)", attempts.Load())
				}
			})
		}
	}
}

type failingMarkProcessedStore struct {
	markErr      error
	releaseCalls atomic.Int32
}

type failingMarkProcessedLease struct {
	store *failingMarkProcessedStore
}

func (l *failingMarkProcessedLease) MarkProcessed(context.Context, time.Duration) error {
	return l.store.markErr
}

func (l *failingMarkProcessedLease) Release(context.Context) error {
	l.store.releaseCalls.Add(1)
	return nil
}

func (s *failingMarkProcessedStore) TryAcquire(context.Context, string, string, time.Duration) (webhooks.EventLease, bool, error) {
	return &failingMarkProcessedLease{store: s}, true, nil
}

func TestReceiverMarkProcessedFailureFailsClosed(t *testing.T) {
	priv := generateWebhookKey(t)
	now := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	markErr := errors.New("redis write timeout")

	for _, variant := range webhookReceiverVariants(now) {
		t.Run(variant.name, func(t *testing.T) {
			store := &failingMarkProcessedStore{markErr: markErr}
			spy := &webhookSpy{}
			var handlerCalls atomic.Int32
			recv := variant.new(func() { handlerCalls.Add(1) },
				webhooks.WithPublicKey(&priv.PublicKey),
				webhooks.WithReceiverClock(clock),
				webhooks.WithDeduplicationStore(store),
				webhooks.WithReceiverTelemetryHook(spy),
			)
			var lastStatus int
			var lastBody string
			srv := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				rec := httptest.NewRecorder()
				recv.ServeHTTP(rec, r)
				lastStatus = rec.Code
				lastBody = rec.Body.String()
				for k, vals := range rec.Header() {
					w.Header()[k] = vals
				}
				w.WriteHeader(rec.Code)
				_, _ = w.Write(rec.Body.Bytes())
			}))
			sender := mustNewSender(t,
				webhooks.WithSigningKey("merch-wh-k1", priv),
				webhooks.WithHTTPClient(srv.Client()),
				webhooks.WithClock(clock),
				webhooks.WithMaxAttempts(1),
			)

			_, err := variant.send(t, sender, "https://agent.example/wh", "evt_mark_fail")
			if !errors.Is(err, webhooks.ErrDeliveryFailed) {
				t.Fatalf("Deliver err = %v, want ErrDeliveryFailed", err)
			}
			if lastStatus != http.StatusServiceUnavailable {
				t.Fatalf("status = %d, want 503", lastStatus)
			}
			if !strings.Contains(lastBody, `"code":"deduplication_unavailable"`) {
				t.Fatalf("body = %s, want code deduplication_unavailable", lastBody)
			}
			if strings.Contains(lastBody, "redis write timeout") {
				t.Fatalf("body leaked internal store error: %s", lastBody)
			}
			if handlerCalls.Load() != 1 {
				t.Fatalf("handlerCalls = %d, want 1", handlerCalls.Load())
			}
			if store.releaseCalls.Load() != 0 {
				t.Fatalf("lease.Release calls = %d, want 0 (lease must stay active until leaseTTL)", store.releaseCalls.Load())
			}
			if len(spy.events) != 1 {
				t.Fatalf("telemetry events = %d, want 1", len(spy.events))
			}
			if spy.events[0].StatusCode != http.StatusServiceUnavailable || !errors.Is(spy.events[0].Err, markErr) {
				t.Fatalf("telemetry event = %+v, want status=503 err=%v", spy.events[0], markErr)
			}
		})
	}
}
