package ucpcheck

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"ap2.abcubed3.dev/mandate"
	"ucp.abcubed3.dev/ap2bridge"
	"ucp.abcubed3.dev/discovery"
	"ucp.abcubed3.dev/negotiate"
	"ucp.abcubed3.dev/schema"
	"ucp.abcubed3.dev/transport"
	"ucp.abcubed3.dev/transport/a2a"
	"ucp.abcubed3.dev/transport/mcp"
	"ucp.abcubed3.dev/webhooks"
)

// CheckoutSessionStoreFactory constructs a fresh [transport.CheckoutSessionStore]
// bounded to maxEntries with defaultTTL and using clock for expiration checks.
type CheckoutSessionStoreFactory func(t *testing.T, maxEntries int, defaultTTL time.Duration, clock func() time.Time) transport.CheckoutSessionStore

// IdempotencyStoreFactory constructs a fresh [transport.IdempotencyStore]
// bounded to maxEntries and using clock for lease and record expiration checks.
type IdempotencyStoreFactory func(t *testing.T, maxEntries int, clock func() time.Time) transport.IdempotencyStore

// RedemptionStoreFactory constructs a fresh [ap2bridge.RedemptionStore]
// bounded to maxEntries with defaultTTL and using clock for lease and mandate
// retention expiration checks.
type RedemptionStoreFactory func(t *testing.T, maxEntries int, defaultTTL time.Duration, clock func() time.Time) ap2bridge.RedemptionStore

// DeduplicationStoreFactory constructs a fresh [webhooks.DeduplicationStore]
// bounded to maxEntries and using clock for lease and processed-record expiration checks.
type DeduplicationStoreFactory func(t *testing.T, maxEntries int, clock func() time.Time) webhooks.DeduplicationStore

// MCPSessionStoreFactory constructs a fresh [mcp.SessionStore] bounded to
// maxSessions and using clock for sliding idle-timeout expiration checks.
type MCPSessionStoreFactory func(t *testing.T, maxSessions int, clock func() time.Time) mcp.SessionStore

// A2ATaskStoreFactory constructs a fresh [a2a.TaskStore] bounded to maxTasks
// and using clock for task TTL expiration checks.
type A2ATaskStoreFactory func(t *testing.T, maxTasks int, clock func() time.Time) a2a.TaskStore

type controllableClock struct {
	nanos atomic.Int64
}

func newControllableClock(start time.Time) *controllableClock {
	c := &controllableClock{}
	c.nanos.Store(start.UTC().UnixNano())
	return c
}

func (c *controllableClock) Now() time.Time {
	return time.Unix(0, c.nanos.Load()).UTC()
}

func (c *controllableClock) Advance(d time.Duration) {
	c.nanos.Add(int64(d))
}

func checkoutSessionCRUDFixture(now time.Time) transport.CheckoutSessionRecord {
	return transport.CheckoutSessionRecord{
		Session: &negotiate.NegotiatedSession{
			Version:            schema.SpecVersion,
			Capabilities:       map[string][]discovery.CapabilityEntry{schema.CapabilityCheckoutID: {{Version: schema.SpecVersion}}},
			CapabilityMap:      map[string]discovery.CapabilityEntry{schema.CapabilityCheckoutID: {Version: schema.SpecVersion}},
			ActiveCapabilities: []string{schema.CapabilityCheckoutID},
			ActiveExtensions:   []string{schema.AP2MandateExtensionID},
			AP2Locked:          true,
			SessionID:          "chk_1",
		},
		AP2Locked:          true,
		Status:             "ready_for_complete",
		CompleteInProgress: true,
		CheckoutHash:       "digest_abc",
		TotalAmount:        4200,
		AuthorizedAmount:   1500,
		PaymentMode:        "deposit",
		PaymentTerms: &schema.PaymentTerms{
			Mode:    "deposit",
			Deposit: &schema.Money{Amount: 1500, Currency: "USD"},
		},
		Currency:     "USD",
		LineItemSKUs: []string{"sku_1", "sku_2"},
		ExpiresAt:    now.Add(2 * time.Minute),
	}
}

// RunCheckoutSessionStoreSuite verifies that a [transport.CheckoutSessionStore]
// implementation satisfies UCP session lock monotonicity, tenant scoping,
// deterministic TTL expiration, priority eviction, capacity enforcement,
// context cancellation, and concurrent access under -race.
func RunCheckoutSessionStoreSuite(t *testing.T, factory CheckoutSessionStoreFactory) {
	t.Helper()
	if factory == nil {
		t.Fatal("RunCheckoutSessionStoreSuite: factory is nil")
	}

	t.Run("ValidationAndCRUD", func(t *testing.T) {
		ctx := t.Context()
		clk := newControllableClock(time.Unix(1_700_000_000, 0))
		store := factory(t, 8, 30*time.Second, clk.Now)

		if err := store.UpsertAndLock(ctx, transport.SessionKey{MerchantID: "m1"}, transport.CheckoutSessionRecord{}); !errors.Is(err, transport.ErrInvalidRequest) {
			t.Fatalf("UpsertAndLock(empty CheckoutID) err = %v, want transport.ErrInvalidRequest", err)
		}

		key := transport.SessionKey{MerchantID: "m1", CheckoutID: "chk_1"}
		if _, found, err := store.Get(ctx, key); err != nil || found {
			t.Fatalf("Get(missing) = (found=%v, err=%v), want (false, nil)", found, err)
		}
		if err := store.Delete(ctx, key); err != nil {
			t.Fatalf("Delete(missing) err = %v, want nil", err)
		}

		rec := checkoutSessionCRUDFixture(clk.Now())
		if err := store.UpsertAndLock(ctx, key, rec); err != nil {
			t.Fatalf("UpsertAndLock(rec): %v", err)
		}
		got, found, err := store.Get(ctx, key)
		if err != nil || !found {
			t.Fatalf("Get(chk_1) = (found=%v, err=%v), want (true, nil)", found, err)
		}
		if !got.AP2Locked ||
			got.Status != rec.Status ||
			got.CompleteInProgress != rec.CompleteInProgress ||
			got.CheckoutHash != rec.CheckoutHash ||
			got.TotalAmount != rec.TotalAmount ||
			got.AuthorizedAmount != rec.AuthorizedAmount ||
			got.PaymentMode != rec.PaymentMode ||
			got.Currency != rec.Currency ||
			!slices.Equal(got.LineItemSKUs, rec.LineItemSKUs) ||
			!got.ExpiresAt.Equal(rec.ExpiresAt) {
			t.Fatalf("Get(chk_1) record mismatch: got %+v, want %+v", got, rec)
		}
		if got.PaymentTerms == nil ||
			got.PaymentTerms.Mode != rec.PaymentTerms.Mode ||
			got.PaymentTerms.Deposit == nil ||
			got.PaymentTerms.Deposit.Amount != rec.PaymentTerms.Deposit.Amount ||
			got.PaymentTerms.Deposit.Currency != rec.PaymentTerms.Deposit.Currency {
			t.Fatalf("Get(chk_1) payment terms mismatch: got %+v, want %+v", got.PaymentTerms, rec.PaymentTerms)
		}
		if got.Session == nil || got.Session.Version != schema.SpecVersion || !got.Session.AP2Locked {
			t.Fatalf("Get(chk_1) session mismatch: %+v", got.Session)
		}

		if err := store.Delete(ctx, key); err != nil {
			t.Fatalf("Delete(chk_1): %v", err)
		}
		if _, found, err := store.Get(ctx, key); err != nil || found {
			t.Fatalf("Get(after Delete) = (found=%v, err=%v), want (false, nil)", found, err)
		}
	})

	t.Run("TenantScopingAndLockMonotonicity", func(t *testing.T) {
		ctx := t.Context()
		clk := newControllableClock(time.Unix(1_700_000_000, 0))
		store := factory(t, 8, 30*time.Second, clk.Now)

		kA := transport.SessionKey{MerchantID: "merchant-a", CheckoutID: "chk_shared"}
		kB := transport.SessionKey{MerchantID: "merchant-b", CheckoutID: "chk_shared"}

		if err := store.UpsertAndLock(ctx, kA, transport.CheckoutSessionRecord{AP2Locked: false, CheckoutHash: "h1", Currency: "USD"}); err != nil {
			t.Fatalf("UpsertAndLock(kA unlocked): %v", err)
		}
		// Upgrade unlocked -> locked succeeds.
		if err := store.UpsertAndLock(ctx, kA, transport.CheckoutSessionRecord{AP2Locked: true, CheckoutHash: "h2", TotalAmount: 1500, Currency: "USD"}); err != nil {
			t.Fatalf("UpsertAndLock(kA upgrade): %v", err)
		}
		// Updating locked -> locked succeeds.
		if err := store.UpsertAndLock(ctx, kA, transport.CheckoutSessionRecord{AP2Locked: true, CheckoutHash: "h3", TotalAmount: 1800, Currency: "USD"}); err != nil {
			t.Fatalf("UpsertAndLock(kA update locked): %v", err)
		}
		// Downgrading locked -> unlocked must fail with ErrAP2SessionLockViolation.
		if err := store.UpsertAndLock(ctx, kA, transport.CheckoutSessionRecord{AP2Locked: false, CheckoutHash: "h4", Currency: "USD"}); !errors.Is(err, negotiate.ErrAP2SessionLockViolation) {
			t.Fatalf("UpsertAndLock(kA downgrade) err = %v, want negotiate.ErrAP2SessionLockViolation", err)
		}
		// Existing locked state must remain intact after rejected downgrade.
		gotA, found, err := store.Get(ctx, kA)
		if err != nil || !found || !gotA.AP2Locked || gotA.CheckoutHash != "h3" {
			t.Fatalf("Get(kA after rejected downgrade) = (%+v, %v, %v)", gotA, found, err)
		}
		// Different merchant with the same CheckoutID is completely isolated.
		if err := store.UpsertAndLock(ctx, kB, transport.CheckoutSessionRecord{AP2Locked: false, CheckoutHash: "hb", Currency: "EUR"}); err != nil {
			t.Fatalf("UpsertAndLock(kB unlocked): %v", err)
		}
		gotB, found, err := store.Get(ctx, kB)
		if err != nil || !found || gotB.AP2Locked || gotB.CheckoutHash != "hb" {
			t.Fatalf("Get(kB) = (%+v, %v, %v)", gotB, found, err)
		}
	})

	t.Run("TTLExpiryAndCapacityPriorityEviction", func(t *testing.T) {
		ctx := t.Context()
		clk := newControllableClock(time.Unix(1_700_000_000, 0))
		store := factory(t, 2, 30*time.Second, clk.Now)

		k1 := transport.SessionKey{MerchantID: "m1", CheckoutID: "c1"}
		k2 := transport.SessionKey{MerchantID: "m1", CheckoutID: "c2"}
		k3 := transport.SessionKey{MerchantID: "m1", CheckoutID: "c3"}

		// 1 unlocked + 1 locked: inserting a 3rd locked entry evicts the unlocked entry.
		if err := store.UpsertAndLock(ctx, k1, transport.CheckoutSessionRecord{AP2Locked: false}); err != nil {
			t.Fatalf("UpsertAndLock(k1 unlocked): %v", err)
		}
		if err := store.UpsertAndLock(ctx, k2, transport.CheckoutSessionRecord{AP2Locked: true, ExpiresAt: clk.Now().Add(10 * time.Second)}); err != nil {
			t.Fatalf("UpsertAndLock(k2 locked): %v", err)
		}
		if err := store.UpsertAndLock(ctx, k3, transport.CheckoutSessionRecord{AP2Locked: true}); err != nil {
			t.Fatalf("UpsertAndLock(k3 locked should evict unlocked k1): %v", err)
		}
		if _, found, err := store.Get(ctx, k1); err != nil || found {
			t.Fatalf("Get(evicted k1) = (found=%v, err=%v), want (false, nil)", found, err)
		}

		// Both slots now hold unexpired AP2-locked entries: 3rd insert must fail closed.
		k4 := transport.SessionKey{MerchantID: "m1", CheckoutID: "c4"}
		if err := store.UpsertAndLock(ctx, k4, transport.CheckoutSessionRecord{AP2Locked: true}); !errors.Is(err, transport.ErrCapacityExceeded) {
			t.Fatalf("UpsertAndLock(k4 full locked) err = %v, want transport.ErrCapacityExceeded", err)
		}

		// Advance clock past k2's explicit 10s TTL (k3 has default 30s TTL).
		clk.Advance(11 * time.Second)
		if _, found, err := store.Get(ctx, k2); err != nil || found {
			t.Fatalf("Get(expired k2) = (found=%v, err=%v), want (false, nil)", found, err)
		}
		// Expired lock does not prevent inserting k4 or re-creating k2 unlocked.
		if err := store.UpsertAndLock(ctx, k4, transport.CheckoutSessionRecord{AP2Locked: true}); err != nil {
			t.Fatalf("UpsertAndLock(k4 after k2 expiry): %v", err)
		}
		// Advance past defaultTTL so k3 expires as well.
		clk.Advance(25 * time.Second)
		if _, found, err := store.Get(ctx, k3); err != nil || found {
			t.Fatalf("Get(expired k3) = (found=%v, err=%v), want (false, nil)", found, err)
		}
	})

	t.Run("CallerMutationIsolation", func(t *testing.T) {
		ctx := t.Context()
		clk := newControllableClock(time.Unix(1_700_000_000, 0))
		store := factory(t, 4, 5*time.Minute, clk.Now)

		key := transport.SessionKey{MerchantID: "m-iso", CheckoutID: "chk-iso"}
		in := transport.CheckoutSessionRecord{
			AP2Locked:    true,
			CheckoutHash: "hash-orig",
			Currency:     "USD",
			LineItemSKUs: []string{"sku-1"},
			PaymentTerms: &schema.PaymentTerms{Mode: "deposit", Deposit: &schema.Money{Amount: 500, Currency: "USD"}},
		}
		if err := store.UpsertAndLock(ctx, key, in); err != nil {
			t.Fatalf("UpsertAndLock: %v", err)
		}
		in.LineItemSKUs[0] = "sku-mutated"
		in.PaymentTerms.Mode = "mutated"

		got, found, err := store.Get(ctx, key)
		if err != nil || !found {
			t.Fatalf("Get = (found=%v, err=%v), want (true, nil)", found, err)
		}
		if len(got.LineItemSKUs) != 1 || got.LineItemSKUs[0] != "sku-1" {
			t.Fatalf("stored LineItemSKUs mutated by caller: %v", got.LineItemSKUs)
		}
		if got.PaymentTerms == nil || got.PaymentTerms.Mode != "deposit" {
			t.Fatalf("stored PaymentTerms mutated by caller: %+v", got.PaymentTerms)
		}
		got.LineItemSKUs[0] = "sku-mutated-2"
		got2, _, err := store.Get(ctx, key)
		if err != nil {
			t.Fatalf("Get(2): %v", err)
		}
		if got2.LineItemSKUs[0] != "sku-1" {
			t.Fatalf("stored LineItemSKUs mutated via Get return value: %v", got2.LineItemSKUs)
		}
	})

	t.Run("ContextCancellation", func(t *testing.T) {
		clk := newControllableClock(time.Unix(1_700_000_000, 0))
		store := factory(t, 4, 30*time.Second, clk.Now)
		canceledCtx, cancel := context.WithCancel(t.Context())
		cancel()

		key := transport.SessionKey{MerchantID: "m1", CheckoutID: "c1"}
		if _, _, err := store.Get(canceledCtx, key); !errors.Is(err, context.Canceled) {
			t.Fatalf("Get(canceled) err = %v, want context.Canceled", err)
		}
		if err := store.UpsertAndLock(canceledCtx, key, transport.CheckoutSessionRecord{}); !errors.Is(err, context.Canceled) {
			t.Fatalf("UpsertAndLock(canceled) err = %v, want context.Canceled", err)
		}
		if err := store.Delete(canceledCtx, key); !errors.Is(err, context.Canceled) {
			t.Fatalf("Delete(canceled) err = %v, want context.Canceled", err)
		}
	})

	t.Run("Concurrency", func(t *testing.T) {
		ctx := t.Context()
		clk := newControllableClock(time.Unix(1_700_000_000, 0))
		store := factory(t, 64, 5*time.Minute, clk.Now)

		const workers = 16
		var wg sync.WaitGroup
		for i := range workers {
			wg.Add(1)
			go func(id int) {
				defer wg.Done()
				sharedKey := transport.SessionKey{MerchantID: "m-race", CheckoutID: "chk-shared"}
				ownKey := transport.SessionKey{MerchantID: "m-race", CheckoutID: fmt.Sprintf("chk-%d", id)}
				for range 20 {
					_ = store.UpsertAndLock(ctx, sharedKey, transport.CheckoutSessionRecord{AP2Locked: true, CheckoutHash: "h", Currency: "USD"})
					_, _, _ = store.Get(ctx, sharedKey)
					err := store.UpsertAndLock(ctx, sharedKey, transport.CheckoutSessionRecord{AP2Locked: false})
					if err != nil && !errors.Is(err, negotiate.ErrAP2SessionLockViolation) {
						t.Errorf("unexpected downgrade error: %v", err)
					}
					_ = store.UpsertAndLock(ctx, ownKey, transport.CheckoutSessionRecord{AP2Locked: false, CheckoutHash: "own", Currency: "USD"})
					_, _, _ = store.Get(ctx, ownKey)
					_ = store.Delete(ctx, ownKey)
				}
			}(i)
		}
		wg.Wait()
	})
}

// RunIdempotencyStoreSuite verifies that a [transport.IdempotencyStore]
// implementation satisfies atomic leasing, replay caching, JCS hash mismatch
// detection, 5-tuple key scoping, expired-lease takeover, lease-token fencing,
// capacity enforcement, and concurrent access under -race.
func RunIdempotencyStoreSuite(t *testing.T, factory IdempotencyStoreFactory) {
	t.Helper()
	if factory == nil {
		t.Fatal("RunIdempotencyStoreSuite: factory is nil")
	}

	hashA := sha256.Sum256([]byte(`{"amount":1000}`))
	hashB := sha256.Sum256([]byte(`{"amount":2000}`))

	t.Run("LifecycleConflictMismatchAndReplay", func(t *testing.T) {
		ctx := t.Context()
		clk := newControllableClock(time.Unix(1_700_000_000, 0))
		store := factory(t, 8, clk.Now)

		key := transport.IdempotencyKey{
			MerchantID: "m1",
			AgentScope: "https://agent.example/ucp",
			Operation:  transport.OpCreateCheckout,
			ResourceID: "res_1",
			Key:        "idem-1",
		}

		lease, cached, err := store.Acquire(ctx, key, hashA, 30*time.Second)
		if err != nil || lease == nil || cached != nil || lease.Token == "" {
			t.Fatalf("Acquire(initial) = (%+v, %+v, %v), want active lease with token", lease, cached, err)
		}
		// In-flight duplicate with same hash returns ErrConflict.
		if _, _, err := store.Acquire(ctx, key, hashA, 30*time.Second); !errors.Is(err, transport.ErrConflict) {
			t.Fatalf("Acquire(in-flight same hash) err = %v, want transport.ErrConflict", err)
		}
		// In-flight duplicate with different hash returns ErrIdempotencyMismatch.
		if _, _, err := store.Acquire(ctx, key, hashB, 30*time.Second); !errors.Is(err, transport.ErrIdempotencyMismatch) {
			t.Fatalf("Acquire(in-flight mismatch) err = %v, want transport.ErrIdempotencyMismatch", err)
		}

		resp := transport.CachedResponse{
			StatusCode: http.StatusCreated,
			Body:       json.RawMessage(`{"id":"chk_1"}`),
			Headers:    map[string]string{"X-Test": "ok"},
		}
		if err := store.Complete(ctx, lease, resp, time.Minute); err != nil {
			t.Fatalf("Complete: %v", err)
		}
		// Duplicate Complete on already-completed lease returns ErrConflict.
		if err := store.Complete(ctx, lease, resp, time.Minute); !errors.Is(err, transport.ErrConflict) {
			t.Fatalf("Complete(duplicate) err = %v, want transport.ErrConflict", err)
		}
		// Replay with matching hash returns cached response.
		lease2, cached2, err := store.Acquire(ctx, key, hashA, 30*time.Second)
		if err != nil || lease2 != nil || cached2 == nil || cached2.StatusCode != http.StatusCreated || string(cached2.Body) != `{"id":"chk_1"}` {
			t.Fatalf("Acquire(replay) = (%+v, %+v, %v), want cached 201", lease2, cached2, err)
		}
		// Replay with different hash returns ErrIdempotencyMismatch.
		if _, _, err := store.Acquire(ctx, key, hashB, 30*time.Second); !errors.Is(err, transport.ErrIdempotencyMismatch) {
			t.Fatalf("Acquire(completed mismatch) err = %v, want transport.ErrIdempotencyMismatch", err)
		}

		// After completed TTL expires, a fresh lease can be acquired.
		clk.Advance(61 * time.Second)
		lease3, cached3, err := store.Acquire(ctx, key, hashB, 30*time.Second)
		if err != nil || lease3 == nil || cached3 != nil {
			t.Fatalf("Acquire(after record expiry) = (%+v, %+v, %v), want fresh lease", lease3, cached3, err)
		}
	})

	t.Run("KeyScoping", func(t *testing.T) {
		ctx := t.Context()
		clk := newControllableClock(time.Unix(1_700_000_000, 0))
		store := factory(t, 16, clk.Now)

		base := transport.IdempotencyKey{
			MerchantID: "m1",
			AgentScope: "agent-1",
			Operation:  transport.OpCreateCheckout,
			ResourceID: "r1",
			Key:        "k1",
		}
		variants := []transport.IdempotencyKey{
			base,
			{MerchantID: "m2", AgentScope: base.AgentScope, Operation: base.Operation, ResourceID: base.ResourceID, Key: base.Key},
			{MerchantID: base.MerchantID, AgentScope: "agent-2", Operation: base.Operation, ResourceID: base.ResourceID, Key: base.Key},
			{MerchantID: base.MerchantID, AgentScope: base.AgentScope, Operation: transport.OpUpdateCheckout, ResourceID: base.ResourceID, Key: base.Key},
			{MerchantID: base.MerchantID, AgentScope: base.AgentScope, Operation: base.Operation, ResourceID: "r2", Key: base.Key},
			{MerchantID: base.MerchantID, AgentScope: base.AgentScope, Operation: base.Operation, ResourceID: base.ResourceID, Key: "k2"},
		}
		for i, k := range variants {
			lease, cached, err := store.Acquire(ctx, k, hashA, 30*time.Second)
			if err != nil || lease == nil || cached != nil {
				t.Fatalf("variant[%d] Acquire(%+v) = (%+v, %+v, %v), want independent lease", i, k, lease, cached, err)
			}
		}
	})

	t.Run("AbortExpiredTakeoverAndTokenFencing", func(t *testing.T) {
		ctx := t.Context()
		clk := newControllableClock(time.Unix(1_700_000_000, 0))
		store := factory(t, 4, clk.Now)

		key := transport.IdempotencyKey{MerchantID: "m1", Operation: transport.OpCreateCart, Key: "fence-1"}
		lease1, _, err := store.Acquire(ctx, key, hashA, 10*time.Second)
		if err != nil || lease1 == nil {
			t.Fatalf("Acquire(lease1): %v", err)
		}
		if err := store.Abort(ctx, lease1); err != nil {
			t.Fatalf("Abort(lease1): %v", err)
		}

		// Re-acquire after Abort, then let lease2 expire.
		lease2, _, err := store.Acquire(ctx, key, hashA, 10*time.Second)
		if err != nil || lease2 == nil {
			t.Fatalf("Acquire(lease2): %v", err)
		}
		clk.Advance(11 * time.Second)

		// Expired lease takeover returns a new lease with a distinct token.
		lease3, cached3, err := store.Acquire(ctx, key, hashA, 10*time.Second)
		if err != nil || lease3 == nil || cached3 != nil {
			t.Fatalf("Acquire(takeover lease3) = (%+v, %+v, %v)", lease3, cached3, err)
		}
		if lease3.Token == lease2.Token {
			t.Fatalf("takeover lease reused expired token %q", lease3.Token)
		}

		// Stale lease2 Complete must fail with ErrConflict.
		if err := store.Complete(ctx, lease2, transport.CachedResponse{StatusCode: http.StatusOK}, time.Minute); !errors.Is(err, transport.ErrConflict) {
			t.Fatalf("Complete(stale lease2) err = %v, want transport.ErrConflict", err)
		}
		// Stale lease2 Abort must not release lease3.
		if err := store.Abort(ctx, lease2); err != nil {
			t.Fatalf("Abort(stale lease2): %v", err)
		}
		// lease3 must still be active and able to Complete.
		if err := store.Complete(ctx, lease3, transport.CachedResponse{StatusCode: http.StatusCreated, Body: json.RawMessage(`{"winner":"lease3"}`)}, time.Minute); err != nil {
			t.Fatalf("Complete(lease3 after stale abort): %v", err)
		}
		// Verify lease3's response is cached.
		_, cached, err := store.Acquire(ctx, key, hashA, 10*time.Second)
		if err != nil || cached == nil || string(cached.Body) != `{"winner":"lease3"}` {
			t.Fatalf("Acquire(after lease3 complete) = (%+v, %v)", cached, err)
		}
	})

	t.Run("CapacityEnforcement", func(t *testing.T) {
		ctx := t.Context()
		clk := newControllableClock(time.Unix(1_700_000_000, 0))
		store := factory(t, 2, clk.Now)

		l1, _, err := store.Acquire(ctx, transport.IdempotencyKey{MerchantID: "m1", Key: "k1"}, hashA, time.Minute)
		if err != nil {
			t.Fatalf("Acquire(k1): %v", err)
		}
		if _, _, err := store.Acquire(ctx, transport.IdempotencyKey{MerchantID: "m1", Key: "k2"}, hashA, time.Minute); err != nil {
			t.Fatalf("Acquire(k2): %v", err)
		}
		// 2 active in-flight leases at capacity=2 -> 3rd key fails with ErrCapacityExceeded.
		if _, _, err := store.Acquire(ctx, transport.IdempotencyKey{MerchantID: "m1", Key: "k3"}, hashA, time.Minute); !errors.Is(err, transport.ErrCapacityExceeded) {
			t.Fatalf("Acquire(k3 full in-flight) err = %v, want transport.ErrCapacityExceeded", err)
		}
		// Completing k1 allows k3 to evict the completed entry.
		if err := store.Complete(ctx, l1, transport.CachedResponse{StatusCode: http.StatusOK}, time.Minute); err != nil {
			t.Fatalf("Complete(k1): %v", err)
		}
		if _, _, err := store.Acquire(ctx, transport.IdempotencyKey{MerchantID: "m1", Key: "k3"}, hashA, time.Minute); err != nil {
			t.Fatalf("Acquire(k3 after k1 complete): %v", err)
		}
	})

	t.Run("ContextCancellation", func(t *testing.T) {
		clk := newControllableClock(time.Unix(1_700_000_000, 0))
		store := factory(t, 4, clk.Now)
		canceledCtx, cancel := context.WithCancel(t.Context())
		cancel()

		key := transport.IdempotencyKey{MerchantID: "m1", Key: "k1"}
		if _, _, err := store.Acquire(canceledCtx, key, hashA, time.Second); !errors.Is(err, context.Canceled) {
			t.Fatalf("Acquire(canceled) err = %v, want context.Canceled", err)
		}
		if err := store.Complete(canceledCtx, &transport.IdempotencyLease{Key: key, Token: "t"}, transport.CachedResponse{}, time.Minute); !errors.Is(err, context.Canceled) {
			t.Fatalf("Complete(canceled) err = %v, want context.Canceled", err)
		}
		if err := store.Abort(canceledCtx, &transport.IdempotencyLease{Key: key, Token: "t"}); !errors.Is(err, context.Canceled) {
			t.Fatalf("Abort(canceled) err = %v, want context.Canceled", err)
		}
	})

	t.Run("ConcurrencySingleWinner", func(t *testing.T) {
		ctx := t.Context()
		clk := newControllableClock(time.Unix(1_700_000_000, 0))
		store := factory(t, 32, clk.Now)
		key := transport.IdempotencyKey{MerchantID: "m1", Operation: transport.OpCompleteCheckout, Key: "race-1"}

		const workers = 16
		var wins atomic.Int32
		var conflicts atomic.Int32
		start := make(chan struct{})
		var wg sync.WaitGroup
		for range workers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				lease, cached, err := store.Acquire(ctx, key, hashA, 30*time.Second)
				switch {
				case err == nil && lease != nil && cached == nil:
					wins.Add(1)
				case errors.Is(err, transport.ErrConflict):
					conflicts.Add(1)
				default:
					t.Errorf("unexpected concurrent Acquire result: (%+v, %+v, %v)", lease, cached, err)
				}
			}()
		}
		close(start)
		wg.Wait()

		if wins.Load() != 1 || conflicts.Load() != workers-1 {
			t.Fatalf("concurrent Acquire wins=%d conflicts=%d, want wins=1 conflicts=%d", wins.Load(), conflicts.Load(), workers-1)
		}
	})
}

// RunRedemptionStoreSuite verifies that an [ap2bridge.RedemptionStore]
// implementation satisfies two-phase Reserve/Commit/Release semantics, closed
// mandate anti-replay, cumulative Autonomous Open Mandate budgets, tenantID
// scoping, lease expiration, fail-closed capacity limits, and concurrency under -race.
func RunRedemptionStoreSuite(t *testing.T, factory RedemptionStoreFactory) {
	t.Helper()
	if factory == nil {
		t.Fatal("RunRedemptionStoreSuite: factory is nil")
	}

	t.Run("ReplayProtectionAndTwoPhaseRollback", func(t *testing.T) {
		ctx := t.Context()
		clk := newControllableClock(time.Unix(1_700_000_000, 0))
		store := factory(t, 16, 10*time.Minute, clk.Now)

		if _, err := store.Reserve(ctx, "tenant-a", nil, 30*time.Second); !errors.Is(err, ap2bridge.ErrReplayDetected) {
			t.Fatalf("Reserve(nil summary) err = %v, want ap2bridge.ErrReplayDetected", err)
		}

		sum := &ap2bridge.VerifiedSummary{
			ClosedCheckoutJTI:       "cc_jti_1",
			ClosedPaymentJTI:        "cp_jti_1",
			ClosedCheckoutReference: "chk_hash_1",
			ClosedPaymentReference:  "pay_hash_1",
		}

		// Reserve then Release rolls back cleanly.
		lease, err := store.Reserve(ctx, "tenant-a", sum, 30*time.Second)
		if err != nil {
			t.Fatalf("Reserve(initial): %v", err)
		}
		// While reserved (in-flight), duplicate Reserve fails with ErrReplayDetected.
		if _, err := store.Reserve(ctx, "tenant-a", sum, 30*time.Second); !errors.Is(err, ap2bridge.ErrReplayDetected) {
			t.Fatalf("Reserve(in-flight replay) err = %v, want ap2bridge.ErrReplayDetected", err)
		}
		if err := lease.Release(ctx); err != nil {
			t.Fatalf("Release: %v", err)
		}
		// Release is idempotent, and Commit after Release returns ErrLeaseExpired.
		if err := lease.Release(ctx); err != nil {
			t.Fatalf("Release(second): %v", err)
		}
		if err := lease.Commit(ctx); !errors.Is(err, ap2bridge.ErrLeaseExpired) {
			t.Fatalf("Commit(after Release) err = %v, want ap2bridge.ErrLeaseExpired", err)
		}

		// Re-reserve and Commit permanently blocks all 4 identifiers until TTL expiry.
		lease2, err := store.Reserve(ctx, "tenant-a", sum, 30*time.Second)
		if err != nil {
			t.Fatalf("Reserve(after Release): %v", err)
		}
		if err := lease2.Commit(ctx); err != nil {
			t.Fatalf("Commit: %v", err)
		}
		// Release after Commit is a no-op.
		if err := lease2.Release(ctx); err != nil {
			t.Fatalf("Release(after Commit): %v", err)
		}

		replays := []*ap2bridge.VerifiedSummary{
			{ClosedCheckoutJTI: "cc_jti_1"},
			{ClosedPaymentJTI: "cp_jti_1"},
			{ClosedCheckoutReference: "chk_hash_1"},
			{ClosedPaymentReference: "pay_hash_1"},
		}
		for i, r := range replays {
			if _, err := store.Reserve(ctx, "tenant-a", r, 30*time.Second); !errors.Is(err, ap2bridge.ErrReplayDetected) {
				t.Fatalf("replay[%d] Reserve err = %v, want ap2bridge.ErrReplayDetected", i, err)
			}
		}

		// Different tenantID is completely isolated.
		otherLease, err := store.Reserve(ctx, "tenant-b", sum, 30*time.Second)
		if err != nil {
			t.Fatalf("Reserve(tenant-b isolated): %v", err)
		}
		if err := otherLease.Commit(ctx); err != nil {
			t.Fatalf("Commit(tenant-b): %v", err)
		}
	})

	t.Run("LeaseExpiryAndRetentionExpiry", func(t *testing.T) {
		ctx := t.Context()
		clk := newControllableClock(time.Unix(1_700_000_000, 0))
		store := factory(t, 8, 1*time.Minute, clk.Now)

		sum := &ap2bridge.VerifiedSummary{ClosedCheckoutJTI: "cc_exp_1"}
		lease, err := store.Reserve(ctx, "t1", sum, 10*time.Second)
		if err != nil {
			t.Fatalf("Reserve: %v", err)
		}
		clk.Advance(11 * time.Second)
		if err := lease.Commit(ctx); !errors.Is(err, ap2bridge.ErrLeaseExpired) {
			t.Fatalf("Commit(expired lease) err = %v, want ap2bridge.ErrLeaseExpired", err)
		}

		// After expired lease cleanup, a new Reserve + Commit succeeds.
		lease2, err := store.Reserve(ctx, "t1", sum, 10*time.Second)
		if err != nil {
			t.Fatalf("Reserve(after lease expiry): %v", err)
		}
		if err := lease2.Commit(ctx); err != nil {
			t.Fatalf("Commit(lease2): %v", err)
		}
		// Advance past defaultTTL (1m) -> committed entry expires.
		clk.Advance(61 * time.Second)
		lease3, err := store.Reserve(ctx, "t1", sum, 10*time.Second)
		if err != nil {
			t.Fatalf("Reserve(after retention expiry): %v", err)
		}
		_ = lease3.Release(ctx)
	})

	t.Run("CumulativeOpenMandateBudgetAndTenantScoping", func(t *testing.T) {
		ctx := t.Context()
		clk := newControllableClock(time.Unix(1_700_000_000, 0))
		store := factory(t, 16, 10*time.Minute, clk.Now)

		mkOpen := func(jti string, amount int64, currency string) *ap2bridge.VerifiedSummary {
			return &ap2bridge.VerifiedSummary{
				ClosedCheckoutJTI:    jti,
				OpenPaymentSDHash:    "open_hash_1",
				OpenPaymentMaxAmount: mandate.Amount{Amount: 10000, Currency: "USD"},
				Amount:               mandate.Amount{Amount: amount, Currency: currency},
			}
		}

		l1, err := store.Reserve(ctx, "tenant-a", mkOpen("cc_1", 6000, "USD"), 30*time.Second)
		if err != nil {
			t.Fatalf("Reserve(6000): %v", err)
		}
		if err := l1.Commit(ctx); err != nil {
			t.Fatalf("Commit(6000): %v", err)
		}

		// Pending 4000 reaches exact cap 10000.
		l2, err := store.Reserve(ctx, "tenant-a", mkOpen("cc_2", 4000, "USD"), 30*time.Second)
		if err != nil {
			t.Fatalf("Reserve(4000): %v", err)
		}
		// Exceeding cap fails with ErrCumulativeBudgetExceeded.
		if _, err := store.Reserve(ctx, "tenant-a", mkOpen("cc_3", 1, "USD"), 30*time.Second); !errors.Is(err, ap2bridge.ErrCumulativeBudgetExceeded) {
			t.Fatalf("Reserve(over cap) err = %v, want ap2bridge.ErrCumulativeBudgetExceeded", err)
		}
		// Currency mismatch fails with ErrCumulativeBudgetExceeded.
		if _, err := store.Reserve(ctx, "tenant-a", mkOpen("cc_eur", 100, "EUR"), 30*time.Second); !errors.Is(err, ap2bridge.ErrCumulativeBudgetExceeded) {
			t.Fatalf("Reserve(currency mismatch) err = %v, want ap2bridge.ErrCumulativeBudgetExceeded", err)
		}
		// Tenant B has an independent budget ledger for the same OpenPaymentIssuerHash.
		lOther, err := store.Reserve(ctx, "tenant-b", mkOpen("cc_b1", 10000, "USD"), 30*time.Second)
		if err != nil {
			t.Fatalf("Reserve(tenant-b full cap): %v", err)
		}
		_ = lOther.Release(ctx)

		// Releasing pending 4000 returns budget to tenant-a.
		if err := l2.Release(ctx); err != nil {
			t.Fatalf("Release(4000): %v", err)
		}
		l3, err := store.Reserve(ctx, "tenant-a", mkOpen("cc_4", 4000, "USD"), 30*time.Second)
		if err != nil {
			t.Fatalf("Reserve(4000 after Release): %v", err)
		}
		if err := l3.Commit(ctx); err != nil {
			t.Fatalf("Commit(4000): %v", err)
		}
	})

	t.Run("FailClosedCapacity", func(t *testing.T) {
		ctx := t.Context()
		clk := newControllableClock(time.Unix(1_700_000_000, 0))
		store := factory(t, 2, 1*time.Minute, clk.Now)

		for _, jti := range []string{"cap_1", "cap_2"} {
			l, err := store.Reserve(ctx, "t1", &ap2bridge.VerifiedSummary{ClosedCheckoutJTI: jti}, 30*time.Second)
			if err != nil {
				t.Fatalf("Reserve(%s): %v", jti, err)
			}
			if err := l.Commit(ctx); err != nil {
				t.Fatalf("Commit(%s): %v", jti, err)
			}
		}
		if _, err := store.Reserve(ctx, "t1", &ap2bridge.VerifiedSummary{ClosedCheckoutJTI: "cap_3"}, 30*time.Second); !errors.Is(err, ap2bridge.ErrCapacityExceeded) {
			t.Fatalf("Reserve(cap_3 full) err = %v, want ap2bridge.ErrCapacityExceeded", err)
		}

		// Advancing past defaultTTL allows new reservations.
		clk.Advance(61 * time.Second)
		l3, err := store.Reserve(ctx, "t1", &ap2bridge.VerifiedSummary{ClosedCheckoutJTI: "cap_3"}, 30*time.Second)
		if err != nil {
			t.Fatalf("Reserve(cap_3 after expiry): %v", err)
		}
		_ = l3.Release(ctx)
	})

	t.Run("ContextCancellation", func(t *testing.T) {
		clk := newControllableClock(time.Unix(1_700_000_000, 0))
		store := factory(t, 4, time.Minute, clk.Now)
		canceledCtx, cancel := context.WithCancel(t.Context())
		cancel()

		if _, err := store.Reserve(canceledCtx, "t1", &ap2bridge.VerifiedSummary{ClosedCheckoutJTI: "cc_cancel"}, time.Second); !errors.Is(err, context.Canceled) {
			t.Fatalf("Reserve(canceled) err = %v, want context.Canceled", err)
		}
	})

	t.Run("ConcurrencyReplayAndBudget", func(t *testing.T) {
		ctx := t.Context()
		clk := newControllableClock(time.Unix(1_700_000_000, 0))
		store := factory(t, 64, 10*time.Minute, clk.Now)

		// 1. Concurrent replay race: only 1 winner.
		const workers = 16
		var replayWins atomic.Int32
		start := make(chan struct{})
		var wg sync.WaitGroup
		for range workers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				l, err := store.Reserve(ctx, "t-race", &ap2bridge.VerifiedSummary{ClosedCheckoutJTI: "race_jti"}, 30*time.Second)
				if err == nil {
					replayWins.Add(1)
					if cErr := l.Commit(ctx); cErr != nil {
						t.Errorf("Commit(winner): %v", cErr)
					}
				} else if !errors.Is(err, ap2bridge.ErrReplayDetected) {
					t.Errorf("unexpected concurrent Reserve err: %v", err)
				}
			}()
		}
		close(start)
		wg.Wait()
		if replayWins.Load() != 1 {
			t.Fatalf("concurrent replay wins = %d, want 1", replayWins.Load())
		}

		// 2. Concurrent budget cap race: cap=5000, 12 workers x 1000 -> at most 5 succeed.
		var budgetWins atomic.Int32
		start2 := make(chan struct{})
		for i := range 12 {
			wg.Add(1)
			go func(id int) {
				defer wg.Done()
				<-start2
				l, err := store.Reserve(ctx, "t-race", &ap2bridge.VerifiedSummary{
					ClosedCheckoutJTI:    fmt.Sprintf("budget_jti_%d", id),
					OpenPaymentSDHash:    "open_race_1",
					OpenPaymentMaxAmount: mandate.Amount{Amount: 5000, Currency: "USD"},
					Amount:               mandate.Amount{Amount: 1000, Currency: "USD"},
				}, 30*time.Second)
				if err == nil {
					budgetWins.Add(1)
					if cErr := l.Commit(ctx); cErr != nil {
						t.Errorf("Commit(budget winner): %v", cErr)
					}
				} else if !errors.Is(err, ap2bridge.ErrCumulativeBudgetExceeded) {
					t.Errorf("unexpected concurrent budget err: %v", err)
				}
			}(i)
		}
		close(start2)
		wg.Wait()
		if budgetWins.Load() != 5 {
			t.Fatalf("concurrent budget wins = %d, want 5", budgetWins.Load())
		}
	})

	t.Run("SecurityNegativeOverflowAndLeaseExpiry", func(t *testing.T) {
		ctx := t.Context()
		clk := newControllableClock(time.Unix(1_700_000_000, 0))
		store := factory(t, 4, 30*time.Second, clk.Now)

		// Negative cumulative payment amount must be rejected.
		if _, err := store.Reserve(ctx, "t-sec", &ap2bridge.VerifiedSummary{
			ClosedCheckoutJTI:    "neg_jti",
			OpenPaymentSDHash:    "open_sec",
			OpenPaymentMaxAmount: mandate.Amount{Amount: 5000, Currency: "USD"},
			Amount:               mandate.Amount{Amount: -100, Currency: "USD"},
		}, 10*time.Second); !errors.Is(err, ap2bridge.ErrCumulativeBudgetExceeded) {
			t.Fatalf("negative amount Reserve err = %v, want ErrCumulativeBudgetExceeded", err)
		}

		// Overflowing cumulative amount (committed + MaxInt64) must be rejected.
		l1, err := store.Reserve(ctx, "t-sec", &ap2bridge.VerifiedSummary{
			ClosedCheckoutJTI:    "ovf_jti_1",
			OpenPaymentSDHash:    "open_ovf",
			OpenPaymentMaxAmount: mandate.Amount{Amount: math.MaxInt64, Currency: "USD"},
			Amount:               mandate.Amount{Amount: 1000, Currency: "USD"},
		}, 10*time.Second)
		if err != nil {
			t.Fatalf("Reserve(ovf_1): %v", err)
		}
		if err := l1.Commit(ctx); err != nil {
			t.Fatalf("Commit(ovf_1): %v", err)
		}
		if _, err := store.Reserve(ctx, "t-sec", &ap2bridge.VerifiedSummary{
			ClosedCheckoutJTI:    "ovf_jti_2",
			OpenPaymentSDHash:    "open_ovf",
			OpenPaymentMaxAmount: mandate.Amount{Amount: math.MaxInt64, Currency: "USD"},
			Amount:               mandate.Amount{Amount: math.MaxInt64, Currency: "USD"},
		}, 10*time.Second); !errors.Is(err, ap2bridge.ErrCumulativeBudgetExceeded) {
			t.Fatalf("overflow Reserve err = %v, want ErrCumulativeBudgetExceeded", err)
		}

		// Expired lease frees capacity and allows re-reservation.
		lExp, err := store.Reserve(ctx, "t-sec", &ap2bridge.VerifiedSummary{
			ClosedCheckoutJTI:    "exp_reclaim_jti",
			OpenPaymentSDHash:    "open_exp",
			OpenPaymentMaxAmount: mandate.Amount{Amount: 1000, Currency: "USD"},
			Amount:               mandate.Amount{Amount: 1000, Currency: "USD"},
		}, 5*time.Second)
		if err != nil {
			t.Fatalf("Reserve(exp_reclaim): %v", err)
		}
		_ = lExp
		clk.Advance(6 * time.Second)
		lRe, err := store.Reserve(ctx, "t-sec", &ap2bridge.VerifiedSummary{
			ClosedCheckoutJTI:    "exp_reclaim_jti",
			OpenPaymentSDHash:    "open_exp",
			OpenPaymentMaxAmount: mandate.Amount{Amount: 1000, Currency: "USD"},
			Amount:               mandate.Amount{Amount: 1000, Currency: "USD"},
		}, 5*time.Second)
		if err != nil {
			t.Fatalf("re-Reserve after lease expiry failed: %v", err)
		}
		if err := lRe.Release(ctx); err != nil {
			t.Fatalf("Release(re-reserved): %v", err)
		}
	})
}

// RunDeduplicationStoreSuite verifies that a [webhooks.DeduplicationStore]
// implementation satisfies event.MerchantID scoping, duplicate acknowledgment,
// Release rollback, lease expiration and token fencing, in-flight contention
// (webhooks.ErrDeduplicationInFlight), and concurrent access under -race.
func RunDeduplicationStoreSuite(t *testing.T, factory DeduplicationStoreFactory) {
	t.Helper()
	if factory == nil {
		t.Fatal("RunDeduplicationStoreSuite: factory is nil")
	}

	t.Run("LifecycleScopingAndExpiry", func(t *testing.T) {
		ctx := t.Context()
		clk := newControllableClock(time.Unix(1_700_000_000, 0))
		store := factory(t, 8, clk.Now)

		lease, acquired, err := store.TryAcquire(ctx, "merchant-a", "evt_1", 30*time.Second)
		if err != nil || !acquired || lease == nil {
			t.Fatalf("TryAcquire(initial) = (%v, %v, %v), want acquired=true", lease, acquired, err)
		}
		if err := lease.MarkProcessed(ctx, time.Minute); err != nil {
			t.Fatalf("MarkProcessed: %v", err)
		}
		// Processed event returns (nil, false, nil) duplicate ack.
		dupLease, dupAcquired, err := store.TryAcquire(ctx, "merchant-a", "evt_1", 30*time.Second)
		if err != nil || dupAcquired || dupLease != nil {
			t.Fatalf("TryAcquire(duplicate) = (%v, %v, %v), want (nil, false, nil)", dupLease, dupAcquired, err)
		}

		// Different MerchantID scope with same eventID is isolated.
		otherLease, otherAcquired, err := store.TryAcquire(ctx, "merchant-b", "evt_1", 30*time.Second)
		if err != nil || !otherAcquired || otherLease == nil {
			t.Fatalf("TryAcquire(merchant-b isolated) = (%v, %v, %v), want acquired=true", otherLease, otherAcquired, err)
		}
		if err := otherLease.Release(ctx); err != nil {
			t.Fatalf("Release(merchant-b): %v", err)
		}
		// After Release, merchant-b can re-acquire immediately.
		reLease, reAcquired, err := store.TryAcquire(ctx, "merchant-b", "evt_1", 30*time.Second)
		if err != nil || !reAcquired || reLease == nil {
			t.Fatalf("TryAcquire(after Release) = (%v, %v, %v), want acquired=true", reLease, reAcquired, err)
		}
		_ = reLease.Release(ctx)

		// After processed TTL expires, merchant-a can acquire evt_1 again.
		clk.Advance(61 * time.Second)
		freshLease, freshAcquired, err := store.TryAcquire(ctx, "merchant-a", "evt_1", 30*time.Second)
		if err != nil || !freshAcquired || freshLease == nil {
			t.Fatalf("TryAcquire(after TTL expiry) = (%v, %v, %v), want acquired=true", freshLease, freshAcquired, err)
		}
		_ = freshLease.Release(ctx)
	})

	t.Run("LeaseExpiryAndTokenFencing", func(t *testing.T) {
		ctx := t.Context()
		clk := newControllableClock(time.Unix(1_700_000_000, 0))
		store := factory(t, 8, clk.Now)

		lease1, acquired1, err := store.TryAcquire(ctx, "merchant-a", "evt_fence", 10*time.Second)
		if err != nil || !acquired1 || lease1 == nil {
			t.Fatalf("TryAcquire(lease1) = (%v, %v, %v)", lease1, acquired1, err)
		}
		// Expire lease1 so worker 2 takes over with a fresh token.
		clk.Advance(11 * time.Second)

		lease2, acquired2, err := store.TryAcquire(ctx, "merchant-a", "evt_fence", 10*time.Second)
		if err != nil || !acquired2 || lease2 == nil {
			t.Fatalf("TryAcquire(takeover lease2) = (%v, %v, %v)", lease2, acquired2, err)
		}

		// Stale lease1 Release and MarkProcessed must be fenced (must not alter lease2).
		if err := lease1.Release(ctx); err != nil {
			t.Fatalf("stale lease1.Release: %v", err)
		}
		if err := lease1.MarkProcessed(ctx, time.Hour); err != nil {
			t.Fatalf("stale lease1.MarkProcessed: %v", err)
		}

		// If stale lease1 had marked the event processed, releasing lease2 would still
		// leave it processed; releasing lease2 must allow worker 3 to acquire.
		if err := lease2.Release(ctx); err != nil {
			t.Fatalf("lease2.Release: %v", err)
		}
		lease3, acquired3, err := store.TryAcquire(ctx, "merchant-a", "evt_fence", 10*time.Second)
		if err != nil || !acquired3 || lease3 == nil {
			t.Fatalf("TryAcquire(after lease2.Release) = (%v, %v, %v), want acquired=true (stale lease1 must be fenced)", lease3, acquired3, err)
		}
		_ = lease3.Release(ctx)
	})

	t.Run("InFlightCapacityAndContention", func(t *testing.T) {
		ctx := t.Context()
		clk := newControllableClock(time.Unix(1_700_000_000, 0))
		store := factory(t, 2, clk.Now)

		l1, ok1, err := store.TryAcquire(ctx, "m1", "evt_cap_1", time.Minute)
		if err != nil || !ok1 {
			t.Fatalf("TryAcquire(evt_cap_1) = (%v, %v)", ok1, err)
		}
		l2, ok2, err := store.TryAcquire(ctx, "m1", "evt_cap_2", time.Minute)
		if err != nil || !ok2 {
			t.Fatalf("TryAcquire(evt_cap_2) = (%v, %v)", ok2, err)
		}
		// All capacity slots are active in-flight -> 3rd event returns ErrDeduplicationInFlight.
		if _, _, err := store.TryAcquire(ctx, "m1", "evt_cap_3", time.Minute); !errors.Is(err, webhooks.ErrDeduplicationInFlight) {
			t.Fatalf("TryAcquire(full in-flight) err = %v, want webhooks.ErrDeduplicationInFlight", err)
		}
		// Marking l1 processed allows evicting the processed entry for evt_cap_3.
		if err := l1.MarkProcessed(ctx, time.Minute); err != nil {
			t.Fatalf("MarkProcessed(l1): %v", err)
		}
		l3, ok3, err := store.TryAcquire(ctx, "m1", "evt_cap_3", time.Minute)
		if err != nil || !ok3 {
			t.Fatalf("TryAcquire(evt_cap_3 after MarkProcessed) = (%v, %v)", ok3, err)
		}
		_ = l2.Release(ctx)
		_ = l3.Release(ctx)

		// Deterministic concurrent same-key contention using testing/synctest:
		// a store may either return ErrDeduplicationInFlight immediately or block
		// until the holder finishes and then return (nil, false, nil).
		synctest.Test(t, func(t *testing.T) {
			sCtx := t.Context()
			sClk := newControllableClock(time.Unix(1_700_000_000, 0))
			sStore := factory(t, 8, sClk.Now)

			holder, acquired, err := sStore.TryAcquire(sCtx, "m1", "evt_sync", 30*time.Second)
			if err != nil || !acquired {
				t.Fatalf("holder TryAcquire = (%v, %v)", acquired, err)
			}

			type secondResult struct {
				acquired bool
				err      error
			}
			resCh := make(chan secondResult, 1)
			go func() {
				_, acq, tErr := sStore.TryAcquire(sCtx, "m1", "evt_sync", 30*time.Second)
				resCh <- secondResult{acquired: acq, err: tErr}
			}()

			synctest.Wait()
			if err := holder.MarkProcessed(sCtx, time.Minute); err != nil {
				t.Fatalf("holder MarkProcessed: %v", err)
			}
			res := <-resCh
			if res.acquired {
				t.Fatal("second concurrent TryAcquire must not acquire while holder is active or after MarkProcessed")
			}
			if res.err != nil && !errors.Is(res.err, webhooks.ErrDeduplicationInFlight) {
				t.Fatalf("second concurrent TryAcquire err = %v, want nil (duplicate) or ErrDeduplicationInFlight", res.err)
			}
		})
	})

	t.Run("ContextCancellation", func(t *testing.T) {
		clk := newControllableClock(time.Unix(1_700_000_000, 0))
		store := factory(t, 4, clk.Now)
		canceledCtx, cancel := context.WithCancel(t.Context())
		cancel()

		if _, _, err := store.TryAcquire(canceledCtx, "m1", "evt_c", time.Second); !errors.Is(err, context.Canceled) {
			t.Fatalf("TryAcquire(canceled) err = %v, want context.Canceled", err)
		}
	})

	t.Run("Concurrency", func(t *testing.T) {
		ctx := t.Context()
		clk := newControllableClock(time.Unix(1_700_000_000, 0))
		store := factory(t, 32, clk.Now)

		const workers = 16
		var winners atomic.Int32
		start := make(chan struct{})
		var wg sync.WaitGroup
		for range workers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				lease, acq, err := store.TryAcquire(ctx, "m-race", "evt-race", 30*time.Second)
				if err != nil {
					if !errors.Is(err, webhooks.ErrDeduplicationInFlight) {
						t.Errorf("unexpected concurrent TryAcquire err: %v", err)
					}
					return
				}
				if acq {
					winners.Add(1)
					if mErr := lease.MarkProcessed(ctx, time.Minute); mErr != nil {
						t.Errorf("MarkProcessed: %v", mErr)
					}
				}
			}()
		}
		close(start)
		wg.Wait()
		if winners.Load() != 1 {
			t.Fatalf("concurrent webhook winners = %d, want 1", winners.Load())
		}
	})
}

// RunMCPSessionStoreSuite verifies that an [mcp.SessionStore] implementation
// satisfies session ID validation, owner enforcement, empty-owner handling,
// sliding idle-timeout expiration, LRU eviction, context cancellation, and
// concurrent access under -race.
func RunMCPSessionStoreSuite(t *testing.T, factory MCPSessionStoreFactory) {
	t.Helper()
	if factory == nil {
		t.Fatal("RunMCPSessionStoreSuite: factory is nil")
	}

	t.Run("ValidationOwnerAndEmptyOwner", func(t *testing.T) {
		ctx := t.Context()
		clk := newControllableClock(time.Unix(1_700_000_000, 0))
		store := factory(t, 8, clk.Now)

		if err := store.Create(ctx, mcp.SessionRecord{ID: ""}, time.Minute); !errors.Is(err, transport.ErrInvalidRequest) {
			t.Fatalf("Create(empty ID) err = %v, want transport.ErrInvalidRequest", err)
		}
		if err := store.ValidateAndTouch(ctx, "missing", "owner-a", time.Minute); !errors.Is(err, transport.ErrNotFound) {
			t.Fatalf("ValidateAndTouch(missing) err = %v, want transport.ErrNotFound", err)
		}
		if err := store.Delete(ctx, "missing", "owner-a"); !errors.Is(err, transport.ErrNotFound) {
			t.Fatalf("Delete(missing) err = %v, want transport.ErrNotFound", err)
		}

		// Bound owner session rejects mismatched owner on both ValidateAndTouch and Delete.
		if err := store.Create(ctx, mcp.SessionRecord{ID: "sess-1", Owner: "https://agent-a.example", ProtocolVersion: "2025-03-26"}, time.Minute); err != nil {
			t.Fatalf("Create(sess-1): %v", err)
		}
		if err := store.ValidateAndTouch(ctx, "sess-1", "https://agent-b.example", time.Minute); !errors.Is(err, transport.ErrUnauthorized) {
			t.Fatalf("ValidateAndTouch(wrong owner) err = %v, want transport.ErrUnauthorized", err)
		}
		if err := store.Delete(ctx, "sess-1", "https://agent-b.example"); !errors.Is(err, transport.ErrUnauthorized) {
			t.Fatalf("Delete(wrong owner) err = %v, want transport.ErrUnauthorized", err)
		}
		if err := store.ValidateAndTouch(ctx, "sess-1", "https://agent-a.example", time.Minute); err != nil {
			t.Fatalf("ValidateAndTouch(correct owner): %v", err)
		}
		if err := store.Delete(ctx, "sess-1", "https://agent-a.example"); err != nil {
			t.Fatalf("Delete(correct owner): %v", err)
		}
		if err := store.ValidateAndTouch(ctx, "sess-1", "https://agent-a.example", time.Minute); !errors.Is(err, transport.ErrNotFound) {
			t.Fatalf("ValidateAndTouch(after Delete) err = %v, want transport.ErrNotFound", err)
		}

		// Empty Owner session allows any caller owner on ValidateAndTouch and Delete.
		if err := store.Create(ctx, mcp.SessionRecord{ID: "sess-anon", Owner: ""}, time.Minute); err != nil {
			t.Fatalf("Create(sess-anon): %v", err)
		}
		if err := store.ValidateAndTouch(ctx, "sess-anon", "", time.Minute); err != nil {
			t.Fatalf("ValidateAndTouch(anon empty caller): %v", err)
		}
		if err := store.ValidateAndTouch(ctx, "sess-anon", "https://any-agent.example", time.Minute); err != nil {
			t.Fatalf("ValidateAndTouch(anon non-empty caller): %v", err)
		}
		if err := store.Delete(ctx, "sess-anon", "https://any-agent.example"); err != nil {
			t.Fatalf("Delete(anon): %v", err)
		}

		// Colliding Create on an active session owned by another owner returns ErrConflict.
		if err := store.Create(ctx, mcp.SessionRecord{ID: "sess-collide", Owner: "https://agent-a.example"}, time.Minute); err != nil {
			t.Fatalf("Create(sess-collide): %v", err)
		}
		if err := store.Create(ctx, mcp.SessionRecord{ID: "sess-collide", Owner: "https://agent-b.example"}, time.Minute); !errors.Is(err, transport.ErrConflict) {
			t.Fatalf("colliding Create(other owner) err = %v, want transport.ErrConflict", err)
		}
		_ = store.Delete(ctx, "sess-collide", "https://agent-a.example")
	})

	t.Run("SlidingTTLAndLRUEviction", func(t *testing.T) {
		ctx := t.Context()
		clk := newControllableClock(time.Unix(1_700_000_000, 0))
		store := factory(t, 2, clk.Now)

		if err := store.Create(ctx, mcp.SessionRecord{ID: "s1", Owner: "a1"}, 10*time.Second); err != nil {
			t.Fatalf("Create(s1): %v", err)
		}
		clk.Advance(7 * time.Second)
		// Touch extends s1 expiry to t+17s.
		if err := store.ValidateAndTouch(ctx, "s1", "a1", 10*time.Second); err != nil {
			t.Fatalf("ValidateAndTouch(s1 at +7s): %v", err)
		}
		clk.Advance(7 * time.Second) // t+14s (past original t+10s, within t+17s)
		if err := store.ValidateAndTouch(ctx, "s1", "a1", 10*time.Second); err != nil {
			t.Fatalf("ValidateAndTouch(s1 at +14s): %v", err)
		}
		clk.Advance(11 * time.Second) // t+25s (past t+24s)
		if err := store.ValidateAndTouch(ctx, "s1", "a1", 10*time.Second); !errors.Is(err, transport.ErrNotFound) {
			t.Fatalf("ValidateAndTouch(expired s1) err = %v, want transport.ErrNotFound", err)
		}

		// Delete on expired session returns ErrNotFound.
		if err := store.Create(ctx, mcp.SessionRecord{ID: "s-exp", Owner: "a1"}, 5*time.Second); err != nil {
			t.Fatalf("Create(s-exp): %v", err)
		}
		clk.Advance(6 * time.Second)
		if err := store.Delete(ctx, "s-exp", "a1"); !errors.Is(err, transport.ErrNotFound) {
			t.Fatalf("Delete(expired s-exp) err = %v, want transport.ErrNotFound", err)
		}

		// LRU eviction with capacity=2: touch sA so sB is evicted when sC is added.
		if err := store.Create(ctx, mcp.SessionRecord{ID: "sA", Owner: "a1"}, time.Minute); err != nil {
			t.Fatalf("Create(sA): %v", err)
		}
		if err := store.Create(ctx, mcp.SessionRecord{ID: "sB", Owner: "a1"}, time.Minute); err != nil {
			t.Fatalf("Create(sB): %v", err)
		}
		if err := store.ValidateAndTouch(ctx, "sA", "a1", time.Minute); err != nil {
			t.Fatalf("ValidateAndTouch(sA): %v", err)
		}
		if err := store.Create(ctx, mcp.SessionRecord{ID: "sC", Owner: "a1"}, time.Minute); err != nil {
			t.Fatalf("Create(sC): %v", err)
		}
		if err := store.ValidateAndTouch(ctx, "sB", "a1", time.Minute); !errors.Is(err, transport.ErrNotFound) {
			t.Fatalf("ValidateAndTouch(evicted sB) err = %v, want transport.ErrNotFound", err)
		}
		if err := store.ValidateAndTouch(ctx, "sA", "a1", time.Minute); err != nil {
			t.Fatalf("ValidateAndTouch(sA): %v", err)
		}
		if err := store.ValidateAndTouch(ctx, "sC", "a1", time.Minute); err != nil {
			t.Fatalf("ValidateAndTouch(sC): %v", err)
		}
	})

	t.Run("ContextCancellation", func(t *testing.T) {
		clk := newControllableClock(time.Unix(1_700_000_000, 0))
		store := factory(t, 4, clk.Now)
		canceledCtx, cancel := context.WithCancel(t.Context())
		cancel()

		if err := store.Create(canceledCtx, mcp.SessionRecord{ID: "s1"}, time.Minute); !errors.Is(err, context.Canceled) {
			t.Fatalf("Create(canceled) err = %v, want context.Canceled", err)
		}
		if err := store.ValidateAndTouch(canceledCtx, "s1", "", time.Minute); !errors.Is(err, context.Canceled) {
			t.Fatalf("ValidateAndTouch(canceled) err = %v, want context.Canceled", err)
		}
		if err := store.Delete(canceledCtx, "s1", ""); !errors.Is(err, context.Canceled) {
			t.Fatalf("Delete(canceled) err = %v, want context.Canceled", err)
		}
	})

	t.Run("Concurrency", func(t *testing.T) {
		ctx := t.Context()
		clk := newControllableClock(time.Unix(1_700_000_000, 0))
		store := factory(t, 64, clk.Now)

		const workers = 16
		var wg sync.WaitGroup
		for i := range workers {
			wg.Add(1)
			go func(id int) {
				defer wg.Done()
				sid := fmt.Sprintf("sess-%d", id)
				owner := fmt.Sprintf("https://agent-%d.example", id)
				for range 20 {
					if err := store.Create(ctx, mcp.SessionRecord{ID: sid, Owner: owner}, time.Minute); err != nil {
						t.Errorf("Create(%s): %v", sid, err)
					}
					if err := store.ValidateAndTouch(ctx, sid, owner, time.Minute); err != nil {
						t.Errorf("ValidateAndTouch(%s): %v", sid, err)
					}
					if err := store.Delete(ctx, sid, owner); err != nil {
						t.Errorf("Delete(%s): %v", sid, err)
					}
				}
			}(i)
		}
		wg.Wait()
	})
}

// RunA2ATaskStoreSuite verifies that an [a2a.TaskStore] implementation satisfies
// task ID validation, owner isolation (transport.ErrUnauthorized), TTL expiry,
// bounded LRU eviction, context cancellation, and concurrent access under -race.
func RunA2ATaskStoreSuite(t *testing.T, factory A2ATaskStoreFactory) {
	t.Helper()
	if factory == nil {
		t.Fatal("RunA2ATaskStoreSuite: factory is nil")
	}

	t.Run("ValidationAndOwnerIsolation", func(t *testing.T) {
		ctx := t.Context()
		clk := newControllableClock(time.Unix(1_700_000_000, 0))
		store := factory(t, 8, clk.Now)

		if err := store.Put(ctx, a2a.TaskRecord{Owner: "agent-a"}, time.Minute); !errors.Is(err, transport.ErrInvalidRequest) {
			t.Fatalf("Put(empty ID) err = %v, want transport.ErrInvalidRequest", err)
		}
		if _, err := store.Get(ctx, "missing", "agent-a"); !errors.Is(err, a2a.ErrTaskNotFound) {
			t.Fatalf("Get(missing) err = %v, want a2a.ErrTaskNotFound", err)
		}

		rec := a2a.TaskRecord{
			Task:      a2a.Task{ID: "task-1", ContextID: "ctx-1", Status: a2a.TaskStatus{State: a2a.TaskStateWorking}},
			Owner:     "agent-a",
			Operation: transport.OpLookupCatalogItem,
		}
		if err := store.Put(ctx, rec, time.Minute); err != nil {
			t.Fatalf("Put(task-1): %v", err)
		}
		if _, err := store.Get(ctx, "task-1", "agent-b"); !errors.Is(err, transport.ErrUnauthorized) {
			t.Fatalf("Get(wrong owner) err = %v, want transport.ErrUnauthorized", err)
		}
		if err := store.Put(ctx, a2a.TaskRecord{Task: a2a.Task{ID: "task-1"}, Owner: "agent-b"}, time.Minute); !errors.Is(err, transport.ErrUnauthorized) {
			t.Fatalf("Put(overwrite by wrong owner) err = %v, want transport.ErrUnauthorized", err)
		}
		got, err := store.Get(ctx, "task-1", "agent-a")
		if err != nil || got == nil || got.Task.ID != "task-1" {
			t.Fatalf("Get(correct owner) = (%+v, %v), want task-1", got, err)
		}
	})

	t.Run("TTLExpiryAndEviction", func(t *testing.T) {
		ctx := t.Context()
		clk := newControllableClock(time.Unix(1_700_000_000, 0))
		store := factory(t, 2, clk.Now)

		if err := store.Put(ctx, a2a.TaskRecord{Task: a2a.Task{ID: "t-exp"}, Owner: "a"}, 10*time.Second); err != nil {
			t.Fatalf("Put(t-exp): %v", err)
		}
		clk.Advance(11 * time.Second)
		if _, err := store.Get(ctx, "t-exp", "a"); !errors.Is(err, a2a.ErrTaskNotFound) {
			t.Fatalf("Get(expired) err = %v, want a2a.ErrTaskNotFound", err)
		}

		// With maxTasks=2, adding a 3rd task evicts the non-checkout task before active checkout tasks.
		if err := store.Put(ctx, a2a.TaskRecord{Task: a2a.Task{ID: "t-chk"}, Owner: "a", Operation: transport.OpCreateCheckout}, time.Minute); err != nil {
			t.Fatalf("Put(t-chk): %v", err)
		}
		if err := store.Put(ctx, a2a.TaskRecord{Task: a2a.Task{ID: "t-cat"}, Owner: "a", Operation: transport.OpSearchCatalog}, time.Minute); err != nil {
			t.Fatalf("Put(t-cat): %v", err)
		}
		if _, err := store.Get(ctx, "t-chk", "a"); err != nil {
			t.Fatalf("Get(t-chk): %v", err)
		}
		if err := store.Put(ctx, a2a.TaskRecord{Task: a2a.Task{ID: "t-new"}, Owner: "a", Operation: transport.OpSearchCatalog}, time.Minute); err != nil {
			t.Fatalf("Put(t-new): %v", err)
		}
		if _, err := store.Get(ctx, "t-cat", "a"); !errors.Is(err, a2a.ErrTaskNotFound) {
			t.Fatalf("expected non-checkout task t-cat to be evicted, got err = %v", err)
		}
		if _, err := store.Get(ctx, "t-chk", "a"); err != nil {
			t.Fatalf("expected checkout task t-chk to survive eviction, got err = %v", err)
		}
	})

	t.Run("ContextCancellationAndConcurrency", func(t *testing.T) {
		clk := newControllableClock(time.Unix(1_700_000_000, 0))
		store := factory(t, 64, clk.Now)
		canceledCtx, cancel := context.WithCancel(t.Context())
		cancel()

		if err := store.Put(canceledCtx, a2a.TaskRecord{Task: a2a.Task{ID: "t-cancel"}}, time.Minute); !errors.Is(err, context.Canceled) {
			t.Fatalf("Put(canceled) err = %v, want context.Canceled", err)
		}
		if _, err := store.Get(canceledCtx, "t-cancel", ""); !errors.Is(err, context.Canceled) {
			t.Fatalf("Get(canceled) err = %v, want context.Canceled", err)
		}

		ctx := t.Context()
		var wg sync.WaitGroup
		for i := range 16 {
			wg.Add(1)
			go func(id int) {
				defer wg.Done()
				tid := fmt.Sprintf("task-%d", id)
				owner := fmt.Sprintf("agent-%d", id)
				for range 20 {
					if err := store.Put(ctx, a2a.TaskRecord{Task: a2a.Task{ID: tid}, Owner: owner}, time.Minute); err != nil {
						t.Errorf("Put(%s): %v", tid, err)
					}
					if _, err := store.Get(ctx, tid, owner); err != nil {
						t.Errorf("Get(%s): %v", tid, err)
					}
				}
			}(i)
		}
		wg.Wait()
	})
}
