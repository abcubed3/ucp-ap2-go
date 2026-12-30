package ucpcheck_test

import (
	"context"
	"reflect"
	"sync"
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
