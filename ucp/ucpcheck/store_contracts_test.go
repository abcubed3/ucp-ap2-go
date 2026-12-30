package ucpcheck_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ucp.abcubed3.dev/ap2bridge"
	"ucp.abcubed3.dev/transport"
	"ucp.abcubed3.dev/transport/a2a"
	"ucp.abcubed3.dev/transport/mcp"
	"ucp.abcubed3.dev/ucpcheck"
	"ucp.abcubed3.dev/webhooks"
)

type recordingCheckoutSessionStore struct {
	inner transport.CheckoutSessionStore
	mu    *sync.Mutex
	recs  *[]transport.CheckoutSessionRecord
}

func (s *recordingCheckoutSessionStore) Get(ctx context.Context, key transport.SessionKey) (transport.CheckoutSessionRecord, bool, error) {
	return s.inner.Get(ctx, key)
}

func (s *recordingCheckoutSessionStore) UpsertAndLock(ctx context.Context, key transport.SessionKey, rec transport.CheckoutSessionRecord) error {
	if err := s.inner.UpsertAndLock(ctx, key, rec); err != nil {
		return err
	}
	s.mu.Lock()
	*s.recs = append(*s.recs, rec)
	s.mu.Unlock()
	return nil
}

func (s *recordingCheckoutSessionStore) Delete(ctx context.Context, key transport.SessionKey) error {
	return s.inner.Delete(ctx, key)
}

func TestRunCheckoutSessionStoreSuiteCoversAllExportedRecordFields(t *testing.T) {
	t.Parallel()

	var (
		mu   sync.Mutex
		recs []transport.CheckoutSessionRecord
	)

	ucpcheck.RunCheckoutSessionStoreSuite(t, func(_ *testing.T, maxEntries int, defaultTTL time.Duration, clock func() time.Time) transport.CheckoutSessionStore {
		return &recordingCheckoutSessionStore{
			inner: transport.NewMemoryCheckoutSessionStore(maxEntries, defaultTTL, clock),
			mu:    &mu,
			recs:  &recs,
		}
	})

	mu.Lock()
	captured := append([]transport.CheckoutSessionRecord(nil), recs...)
	mu.Unlock()

	if len(captured) == 0 {
		t.Fatal("RunCheckoutSessionStoreSuite did not record any successful UpsertAndLock calls")
	}

	recType := reflect.TypeFor[transport.CheckoutSessionRecord]()
	bestMissing := make([]string, 0, recType.NumField())
	for _, rec := range captured {
		val := reflect.ValueOf(rec)
		var missing []string
		for i := range recType.NumField() {
			field := recType.Field(i)
			if !field.IsExported() {
				continue
			}
			if val.Field(i).IsZero() {
				missing = append(missing, field.Name)
			}
		}
		if len(missing) == 0 {
			return
		}
		if len(bestMissing) == 0 || len(missing) < len(bestMissing) {
			bestMissing = missing
		}
	}

	t.Fatalf("RunCheckoutSessionStoreSuite has no fixture populating all exported fields of transport.CheckoutSessionRecord; closest fixture left zero-valued fields: %v", bestMissing)
}

func TestBuiltinStoreContracts(t *testing.T) {
	t.Parallel()

	t.Run("CheckoutSessionStore", func(t *testing.T) {
		t.Parallel()
		ucpcheck.RunCheckoutSessionStoreSuite(t, func(_ *testing.T, maxEntries int, defaultTTL time.Duration, clock func() time.Time) transport.CheckoutSessionStore {
			return transport.NewMemoryCheckoutSessionStore(maxEntries, defaultTTL, clock)
		})
	})

	t.Run("IdempotencyStore", func(t *testing.T) {
		t.Parallel()
		ucpcheck.RunIdempotencyStoreSuite(t, func(_ *testing.T, maxEntries int, clock func() time.Time) transport.IdempotencyStore {
			return transport.NewMemoryIdempotencyStore(maxEntries, clock)
		})
	})

	t.Run("RedemptionStore", func(t *testing.T) {
		t.Parallel()
		ucpcheck.RunRedemptionStoreSuite(t, func(_ *testing.T, maxEntries int, defaultTTL time.Duration, clock func() time.Time) ap2bridge.RedemptionStore {
			return ap2bridge.NewRedemptionGuard(
				ap2bridge.WithMaxRedemptions(maxEntries),
				ap2bridge.WithDefaultTTL(defaultTTL),
				ap2bridge.WithClock(clock),
			)
		})
	})

	t.Run("DeduplicationStore", func(t *testing.T) {
		t.Parallel()
		ucpcheck.RunDeduplicationStoreSuite(t, func(_ *testing.T, maxEntries int, clock func() time.Time) webhooks.DeduplicationStore {
			return webhooks.NewMemoryDeduplicationStore(maxEntries, clock)
		})
	})

	t.Run("MCPSessionStore", func(t *testing.T) {
		t.Parallel()
		ucpcheck.RunMCPSessionStoreSuite(t, func(_ *testing.T, maxSessions int, clock func() time.Time) mcp.SessionStore {
			return mcp.NewMemorySessionStore(maxSessions, clock)
		})
	})

	t.Run("A2ATaskStore", func(t *testing.T) {
		t.Parallel()
		ucpcheck.RunA2ATaskStoreSuite(t, func(_ *testing.T, maxTasks int, clock func() time.Time) a2a.TaskStore {
			return a2a.NewMemoryTaskStore(maxTasks, clock)
		})
	})
}

func TestRealClockAndSkipCapacityStoreContracts(t *testing.T) {
	t.Parallel()

	const simulatedUnbounded = 10_000
	opts := []ucpcheck.SuiteOption{
		ucpcheck.WithRealClock(),
		ucpcheck.WithSkipCapacityCheck(),
		ucpcheck.WithClockSkewTolerance(25 * time.Millisecond),
	}

	t.Run("CheckoutSessionStore", func(t *testing.T) {
		t.Parallel()
		ucpcheck.RunCheckoutSessionStoreSuite(
			t,
			func(_ *testing.T, _ int, defaultTTL time.Duration, _ func() time.Time) transport.CheckoutSessionStore {
				return transport.NewMemoryCheckoutSessionStore(simulatedUnbounded, defaultTTL, time.Now)
			},
			opts...,
		)
	})

	t.Run("IdempotencyStore", func(t *testing.T) {
		t.Parallel()
		ucpcheck.RunIdempotencyStoreSuite(
			t,
			func(_ *testing.T, _ int, _ func() time.Time) transport.IdempotencyStore {
				return transport.NewMemoryIdempotencyStore(simulatedUnbounded, time.Now)
			},
			opts...,
		)
	})

	t.Run("RedemptionStore", func(t *testing.T) {
		t.Parallel()
		ucpcheck.RunRedemptionStoreSuite(
			t,
			func(_ *testing.T, _ int, defaultTTL time.Duration, _ func() time.Time) ap2bridge.RedemptionStore {
				return ap2bridge.NewRedemptionGuard(
					ap2bridge.WithMaxRedemptions(simulatedUnbounded),
					ap2bridge.WithDefaultTTL(defaultTTL),
					ap2bridge.WithClock(time.Now),
				)
			},
			opts...,
		)
	})

	t.Run("DeduplicationStoreOverRealTCP", func(t *testing.T) {
		t.Parallel()
		ucpcheck.RunDeduplicationStoreSuite(
			t,
			func(t *testing.T, _ int, _ func() time.Time) webhooks.DeduplicationStore {
				return newTCPDeduplicationStore(t, simulatedUnbounded)
			},
			opts...,
		)
	})

	t.Run("MCPSessionStore", func(t *testing.T) {
		t.Parallel()
		ucpcheck.RunMCPSessionStoreSuite(
			t,
			func(_ *testing.T, _ int, _ func() time.Time) mcp.SessionStore {
				return mcp.NewMemorySessionStore(simulatedUnbounded, time.Now)
			},
			opts...,
		)
	})

	t.Run("A2ATaskStore", func(t *testing.T) {
		t.Parallel()
		ucpcheck.RunA2ATaskStoreSuite(
			t,
			func(_ *testing.T, _ int, _ func() time.Time) a2a.TaskStore {
				return a2a.NewMemoryTaskStore(simulatedUnbounded, time.Now)
			},
			opts...,
		)
	})
}

// tcpDeduplicationStore proxies webhooks.DeduplicationStore calls over a real
// local TCP listener using a pooled keep-alive http.Client to verify that
// RunDeduplicationStoreSuite never hangs on real network sockets.
type tcpDeduplicationStore struct {
	baseURL string
	client  *http.Client
}

type tcpDeduplicationLease struct {
	store   *tcpDeduplicationStore
	leaseID string
}

type tcpTryAcquireReq struct {
	Scope    string        `json:"scope"`
	EventID  string        `json:"event_id"`
	LeaseTTL time.Duration `json:"lease_ttl"`
}

type tcpTryAcquireResp struct {
	LeaseID  string `json:"lease_id,omitempty"`
	Acquired bool   `json:"acquired"`
}

type tcpMarkProcessedReq struct {
	LeaseID string        `json:"lease_id"`
	TTL     time.Duration `json:"ttl"`
}

type tcpReleaseReq struct {
	LeaseID string `json:"lease_id"`
}

func newTCPDeduplicationStore(t *testing.T, maxEntries int) webhooks.DeduplicationStore {
	t.Helper()

	backend := webhooks.NewMemoryDeduplicationStore(maxEntries, time.Now)
	var mu sync.Mutex
	leases := make(map[string]webhooks.EventLease)
	var nextID atomic.Int64

	mux := http.NewServeMux()
	mux.HandleFunc("/try-acquire", func(w http.ResponseWriter, r *http.Request) {
		var req tcpTryAcquireReq
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		lease, acquired, err := backend.TryAcquire(r.Context(), req.Scope, req.EventID, req.LeaseTTL)
		if errors.Is(err, webhooks.ErrDeduplicationInFlight) {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		resp := tcpTryAcquireResp{Acquired: acquired}
		if acquired && lease != nil {
			id := fmt.Sprintf("lease-%d", nextID.Add(1))
			mu.Lock()
			leases[id] = lease
			mu.Unlock()
			resp.LeaseID = id
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	})
	mux.HandleFunc("/mark-processed", func(w http.ResponseWriter, r *http.Request) {
		var req tcpMarkProcessedReq
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		mu.Lock()
		lease := leases[req.LeaseID]
		mu.Unlock()
		if lease == nil {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if err := lease.MarkProcessed(r.Context(), req.TTL); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("/release", func(w http.ResponseWriter, r *http.Request) {
		var req tcpReleaseReq
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		mu.Lock()
		lease := leases[req.LeaseID]
		mu.Unlock()
		if lease == nil {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if err := lease.Release(r.Context()); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})

	srv := httptest.NewServer(mux)
	client := &http.Client{
		Transport: &http.Transport{
			MaxIdleConns:        16,
			MaxIdleConnsPerHost: 16,
			IdleConnTimeout:     30 * time.Second,
		},
	}
	t.Cleanup(func() {
		client.CloseIdleConnections()
		srv.Close()
	})

	return &tcpDeduplicationStore{
		baseURL: srv.URL,
		client:  client,
	}
}

func (s *tcpDeduplicationStore) TryAcquire(ctx context.Context, scope, eventID string, leaseTTL time.Duration) (webhooks.EventLease, bool, error) {
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}
	body, err := json.Marshal(tcpTryAcquireReq{
		Scope:    scope,
		EventID:  eventID,
		LeaseTTL: leaseTTL,
	})
	if err != nil {
		return nil, false, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.baseURL+"/try-acquire", bytes.NewReader(body))
	if err != nil {
		return nil, false, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, false, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusServiceUnavailable {
		return nil, false, webhooks.ErrDeduplicationInFlight
	}
	if resp.StatusCode != http.StatusOK {
		return nil, false, fmt.Errorf("unexpected status %d", resp.StatusCode)
	}
	var out tcpTryAcquireResp
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, false, err
	}
	if !out.Acquired {
		return nil, false, nil
	}
	return &tcpDeduplicationLease{store: s, leaseID: out.LeaseID}, true, nil
}

func (l *tcpDeduplicationLease) MarkProcessed(ctx context.Context, ttl time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	body, err := json.Marshal(tcpMarkProcessedReq{LeaseID: l.leaseID, TTL: ttl})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, l.store.baseURL+"/mark-processed", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := l.store.client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusNoContent {
		return fmt.Errorf("unexpected status %d", resp.StatusCode)
	}
	return nil
}

func (l *tcpDeduplicationLease) Release(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	body, err := json.Marshal(tcpReleaseReq{LeaseID: l.leaseID})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, l.store.baseURL+"/release", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := l.store.client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusNoContent {
		return fmt.Errorf("unexpected status %d", resp.StatusCode)
	}
	return nil
}
