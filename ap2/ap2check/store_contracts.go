package ap2check

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ap2.abcubed3.dev/agent"
	"ap2.abcubed3.dev/mandate"
	"ap2.abcubed3.dev/processor"
	"ap2.abcubed3.dev/provider"
	"ap2.abcubed3.dev/verify"
)

type suiteConfig struct {
	skipCapacityCheck  bool
	realClock          bool
	clockSkewTolerance time.Duration
}

// SuiteOption customizes execution of the reusable contract test suites in this package.
type SuiteOption func(*suiteConfig)

// WithSkipCapacityCheck disables bounded-capacity rejection assertions for
// unbounded durable backends (for example, PostgreSQL or Cloud Spanner).
func WithSkipCapacityCheck() SuiteOption {
	return func(c *suiteConfig) {
		c.skipCapacityCheck = true
	}
}

// WithRealClock anchors test timestamps and ExpiresAt values to time.Now().UTC()
// and uses short real-time TTLs and bounded waits instead of synthetic clock
// jumps. Enable this when verifying stores backed by external databases that
// rely on server wall-clock time (for example, Redis PX/PEXPIRE, PostgreSQL
// NOW(), or Cloud Spanner CURRENT_TIMESTAMP()).
func WithRealClock() SuiteOption {
	return func(c *suiteConfig) {
		c.realClock = true
	}
}

// WithClockSkewTolerance configures additional clock-skew and roundtrip
// tolerance for real-clock expiry waits and timestamp window assertions.
// Negative durations are ignored.
func WithClockSkewTolerance(d time.Duration) SuiteOption {
	return func(c *suiteConfig) {
		if d > 0 {
			c.clockSkewTolerance = d
		}
	}
}

func resolveSuiteConfig(opts ...SuiteOption) suiteConfig {
	var cfg suiteConfig
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	return cfg
}

// MandateStoreFactory constructs a fresh [agent.MandateStore] bounded to
// maxEntries (when supported) and using clock for default timestamps.
type MandateStoreFactory func(t *testing.T, maxEntries int, clock func() time.Time) agent.MandateStore

// PaymentTokenStoreFactory constructs a fresh [provider.PaymentTokenStore]
// bounded to maxEntries (when supported) and using clock for commit timestamps.
type PaymentTokenStoreFactory func(t *testing.T, maxEntries int, clock func() time.Time) provider.PaymentTokenStore

// SettlementStoreFactory constructs a fresh [processor.SettlementStore]
// bounded to maxSettledRefs (when supported).
type SettlementStoreFactory func(t *testing.T, maxSettledRefs int) processor.SettlementStore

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

const realClockWaitMargin = 80 * time.Millisecond

type suiteClock struct {
	real      bool
	tolerance time.Duration
	synthetic *controllableClock
}

func newSuiteClock(cfg suiteConfig, syntheticStart time.Time) *suiteClock {
	if cfg.realClock {
		return &suiteClock{
			real:      true,
			tolerance: cfg.clockSkewTolerance,
		}
	}
	return &suiteClock{
		synthetic: newControllableClock(syntheticStart),
	}
}

func (c *suiteClock) Now() time.Time {
	if c.real {
		return time.Now().UTC()
	}
	return c.synthetic.Now()
}

func (c *suiteClock) Advance(d time.Duration) {
	if c.real {
		time.Sleep(d)
		return
	}
	c.synthetic.Advance(d)
}

func (c *suiteClock) TTL(synthetic, wall time.Duration) time.Duration {
	if c.real {
		return wall
	}
	return synthetic
}

func (c *suiteClock) WaitPast(syntheticAdvance, realTTL time.Duration) {
	if c.real {
		time.Sleep(realTTL + realClockWaitMargin + c.tolerance)
		return
	}
	c.synthetic.Advance(syntheticAdvance)
}

// RunMandateStoreSuite verifies that an [agent.MandateStore] implementation
// satisfies handle validation, ID generation, lease lifecycle and receipt state
// transitions, deterministic expiry, caller mutation isolation, optional
// [agent.SignLeaseUsageStore] semantics, bounded capacity (unless
// [WithSkipCapacityCheck] is set), context cancellation, and concurrent lease
// contention under -race.
func RunMandateStoreSuite(t *testing.T, factory MandateStoreFactory, opts ...SuiteOption) {
	t.Helper()
	if factory == nil {
		t.Fatal("RunMandateStoreSuite: factory is nil")
	}
	cfg := resolveSuiteConfig(opts...)

	// Synthetic non-secret mandate token placeholders used only by contract tests.
	const (
		//nolint:gosec // synthetic contract-test token placeholder, not a credential
		testRawToken = "hdr.pay.sig~"
	)

	t.Run("ValidationAndCRUD", func(t *testing.T) {
		ctx := t.Context()
		clk := newSuiteClock(cfg, time.Unix(1_700_000_000, 0))
		store := factory(t, 8, clk.Now)
		now := clk.Now()

		if _, err := store.Register(ctx, agent.StoredMandate{
			Kind:      agent.KindOpenPayment,
			ExpiresAt: now.Add(time.Hour),
		}); !errors.Is(err, agent.ErrInvalidHandle) {
			t.Fatalf("Register(empty RawToken) err = %v, want agent.ErrInvalidHandle", err)
		}
		if _, err := store.Register(ctx, agent.StoredMandate{
			Kind:      "unknown",
			RawToken:  testRawToken,
			ExpiresAt: now.Add(time.Hour),
		}); !errors.Is(err, agent.ErrInvalidHandle) {
			t.Fatalf("Register(bad Kind) err = %v, want agent.ErrInvalidHandle", err)
		}
		if _, err := store.Register(ctx, agent.StoredMandate{
			Kind:     agent.KindOpenPayment,
			RawToken: testRawToken,
		}); !errors.Is(err, agent.ErrInvalidHandle) {
			t.Fatalf("Register(zero ExpiresAt) err = %v, want agent.ErrInvalidHandle", err)
		}

		// Auto-generated ID when empty.
		id, err := store.Register(ctx, agent.StoredMandate{
			Kind:      agent.KindOpenPayment,
			RawToken:  testRawToken,
			ExpiresAt: now.Add(time.Hour),
		})
		if err != nil {
			t.Fatalf("Register(auto id): %v", err)
		}
		if id == "" {
			t.Fatal("Register(auto id) returned empty MandateHandleID")
		}
		if _, err := store.Register(ctx, agent.StoredMandate{
			ID:        id,
			Kind:      agent.KindOpenPayment,
			RawToken:  testRawToken,
			ExpiresAt: now.Add(time.Hour),
		}); !errors.Is(err, agent.ErrInvalidHandle) {
			t.Fatalf("Register(duplicate ID) err = %v, want agent.ErrInvalidHandle", err)
		}

		got, err := store.Get(ctx, id)
		if err != nil {
			t.Fatalf("Get(%s): %v", id, err)
		}
		if got.ID != id || got.Status != agent.StatusActive || got.CreatedAt.IsZero() {
			t.Fatalf("Get(%s) unexpected record: %+v", id, got)
		}
		if _, err := store.Get(ctx, "missing"); !errors.Is(err, agent.ErrHandleNotFound) {
			t.Fatalf("Get(missing) err = %v, want agent.ErrHandleNotFound", err)
		}
		if err := store.Revoke(ctx, "missing"); !errors.Is(err, agent.ErrHandleNotFound) {
			t.Fatalf("Revoke(missing) err = %v, want agent.ErrHandleNotFound", err)
		}
		if err := store.Revoke(ctx, id); err != nil {
			t.Fatalf("Revoke(%s): %v", id, err)
		}
		if _, err := store.AcquireSignLease(ctx, id, now, mandate.Amount{Currency: "USD", Amount: 100}, ""); !errors.Is(err, agent.ErrHandleRevoked) {
			t.Fatalf("AcquireSignLease(revoked) err = %v, want agent.ErrHandleRevoked", err)
		}
		active, err := store.ListActive(ctx, now)
		if err != nil {
			t.Fatalf("ListActive: %v", err)
		}
		for _, item := range active {
			if item.ID == id {
				t.Fatalf("revoked handle %s must not appear in ListActive", id)
			}
		}
	})

	t.Run("LeaseLifecycleAndReceiptTransitions", func(t *testing.T) {
		ctx := t.Context()
		clk := newSuiteClock(cfg, time.Unix(1_700_000_000, 0))
		store := factory(t, 8, clk.Now)
		now := clk.Now()

		// Recurring handle lifecycle.
		recID, err := store.Register(ctx, agent.StoredMandate{
			Kind:      agent.KindOpenPayment,
			RawToken:  testRawToken,
			OneShot:   false,
			ExpiresAt: now.Add(time.Hour),
		})
		if err != nil {
			t.Fatalf("Register(recurring): %v", err)
		}

		if _, err := store.AcquireSignLease(ctx, recID, now, mandate.Amount{Currency: "USD", Amount: -1}, ""); !errors.Is(err, agent.ErrInvalidHandle) {
			t.Fatalf("AcquireSignLease(negative) err = %v, want agent.ErrInvalidHandle", err)
		}

		// Acquire lease, then release before attaching reference.
		lease0, err := store.AcquireSignLease(ctx, recID, now, mandate.Amount{Currency: "USD", Amount: 500}, "p1")
		if err != nil {
			t.Fatalf("AcquireSignLease(0): %v", err)
		}
		if err := store.AttachLeaseReference(ctx, recID, lease0, ""); !errors.Is(err, agent.ErrInvalidHandle) {
			t.Fatalf("AttachLeaseReference(empty) err = %v, want agent.ErrInvalidHandle", err)
		}
		if err := store.ReleaseLeaseOnSignError(ctx, recID, "wrong_lease"); !errors.Is(err, agent.ErrLeaseMismatch) {
			t.Fatalf("ReleaseLeaseOnSignError(wrong) err = %v, want agent.ErrLeaseMismatch", err)
		}
		if err := store.ReleaseLeaseOnSignError(ctx, recID, lease0); err != nil {
			t.Fatalf("ReleaseLeaseOnSignError(lease0): %v", err)
		}

		// Re-acquire, verify ListActive includes StatusInFlight, attach ref, verify ReleaseLeaseOnSignError is blocked.
		lease1, err := store.AcquireSignLease(ctx, recID, now, mandate.Amount{Currency: "USD", Amount: 500}, "p1")
		if err != nil {
			t.Fatalf("AcquireSignLease(1): %v", err)
		}
		active, err := store.ListActive(ctx, now)
		if err != nil {
			t.Fatalf("ListActive(in_flight): %v", err)
		}
		foundInFlight := false
		for _, item := range active {
			if item.ID == recID && item.Status == agent.StatusInFlight && item.InFlight {
				foundInFlight = true
			}
		}
		if !foundInFlight {
			t.Fatalf("ListActive must include in-flight handle %s, got %+v", recID, active)
		}
		if err := store.AttachLeaseReference(ctx, recID, "wrong", "ref_1"); !errors.Is(err, agent.ErrLeaseMismatch) {
			t.Fatalf("AttachLeaseReference(wrong lease) err = %v, want agent.ErrLeaseMismatch", err)
		}
		if err := store.AttachLeaseReference(ctx, recID, lease1, "ref_1"); err != nil {
			t.Fatalf("AttachLeaseReference(ref_1): %v", err)
		}
		if err := store.AttachLeaseReference(ctx, recID, lease1, "ref_other"); !errors.Is(err, agent.ErrLeaseMismatch) {
			t.Fatalf("AttachLeaseReference(different ref) err = %v, want agent.ErrLeaseMismatch", err)
		}
		if err := store.ReleaseLeaseOnSignError(ctx, recID, lease1); !errors.Is(err, agent.ErrLeaseMismatch) {
			t.Fatalf("ReleaseLeaseOnSignError(after attach) err = %v, want agent.ErrLeaseMismatch", err)
		}
		if err := store.RecordReceipt(ctx, recID, false, "ref_wrong", now); !errors.Is(err, agent.ErrLeaseMismatch) {
			t.Fatalf("RecordReceipt(wrong ref) err = %v, want agent.ErrLeaseMismatch", err)
		}

		// Rejection receipt unlocks without recording periodKey or incrementing usage.
		if err := store.RecordReceipt(ctx, recID, false, "ref_1", now); err != nil {
			t.Fatalf("RecordReceipt(reject): %v", err)
		}
		got, err := store.Get(ctx, recID)
		if err != nil {
			t.Fatalf("Get(after reject): %v", err)
		}
		if got.Status != agent.StatusActive || got.Usage.TotalUses != 0 || got.Usage.PastSpend != 0 {
			t.Fatalf("after reject unexpected state: %+v", got)
		}

		// Retry same periodKey succeeds and commits usage on Success receipt.
		lease2, err := store.AcquireSignLease(ctx, recID, now, mandate.Amount{Currency: "USD", Amount: 500}, "p1")
		if err != nil {
			t.Fatalf("AcquireSignLease(retry p1): %v", err)
		}
		if err := store.AttachLeaseReference(ctx, recID, lease2, "ref_2"); err != nil {
			t.Fatalf("AttachLeaseReference(ref_2): %v", err)
		}
		if err := store.RecordReceipt(ctx, recID, true, "ref_2", now.Add(time.Second)); err != nil {
			t.Fatalf("RecordReceipt(success): %v", err)
		}
		got, err = store.Get(ctx, recID)
		if err != nil {
			t.Fatalf("Get(after success): %v", err)
		}
		if got.Status != agent.StatusActive || got.Usage.TotalUses != 1 || got.Usage.PastSpend != 500 || got.Usage.Currency != "USD" {
			t.Fatalf("after success unexpected state: %+v", got)
		}

		// Duplicate committed periodKey blocked; mismatched currency rejected.
		if _, err := store.AcquireSignLease(ctx, recID, now, mandate.Amount{Currency: "USD", Amount: 100}, "p1"); !errors.Is(err, agent.ErrDoubleSpendBlocked) {
			t.Fatalf("AcquireSignLease(dup period) err = %v, want agent.ErrDoubleSpendBlocked", err)
		}
		if _, err := store.AcquireSignLease(ctx, recID, now, mandate.Amount{Currency: "EUR", Amount: 100}, "p2"); !errors.Is(err, agent.ErrInvalidHandle) {
			t.Fatalf("AcquireSignLease(currency mismatch) err = %v, want agent.ErrInvalidHandle", err)
		}

		// ConfirmNotExecuted unlocks orphaned lease and rejects empty reason.
		if _, err := store.AcquireSignLease(ctx, recID, now, mandate.Amount{Currency: "USD", Amount: 100}, "p2"); err != nil {
			t.Fatalf("AcquireSignLease(p2): %v", err)
		}
		if err := store.ConfirmNotExecuted(ctx, recID, ""); !errors.Is(err, agent.ErrInvalidHandle) {
			t.Fatalf("ConfirmNotExecuted(empty reason) err = %v, want agent.ErrInvalidHandle", err)
		}
		if err := store.ConfirmNotExecuted(ctx, recID, "timeout confirmed"); err != nil {
			t.Fatalf("ConfirmNotExecuted: %v", err)
		}
		// Idempotent no-op when already unlocked.
		if err := store.ConfirmNotExecuted(ctx, recID, "second call"); err != nil {
			t.Fatalf("ConfirmNotExecuted(idempotent): %v", err)
		}

		// OneShot handle exhausts on Success receipt.
		oneID, err := store.Register(ctx, agent.StoredMandate{
			Kind:      agent.KindOpenCheckout,
			RawToken:  testRawToken,
			OneShot:   true,
			ExpiresAt: now.Add(time.Hour),
		})
		if err != nil {
			t.Fatalf("Register(oneshot): %v", err)
		}
		oneLease, err := store.AcquireSignLease(ctx, oneID, now, mandate.Amount{Currency: "USD", Amount: 100}, "")
		if err != nil {
			t.Fatalf("AcquireSignLease(oneshot): %v", err)
		}
		if err := store.AttachLeaseReference(ctx, oneID, oneLease, "ref_one"); err != nil {
			t.Fatalf("AttachLeaseReference(oneshot): %v", err)
		}
		if err := store.RecordReceipt(ctx, oneID, true, "ref_one", now); err != nil {
			t.Fatalf("RecordReceipt(oneshot success): %v", err)
		}
		if _, err := store.AcquireSignLease(ctx, oneID, now, mandate.Amount{Currency: "USD", Amount: 100}, ""); !errors.Is(err, agent.ErrHandleExhausted) {
			t.Fatalf("AcquireSignLease(exhausted) err = %v, want agent.ErrHandleExhausted", err)
		}
	})

	t.Run("DeterministicExpiry", func(t *testing.T) {
		ctx := t.Context()
		clk := newSuiteClock(cfg, time.Unix(1_700_000_000, 0))
		store := factory(t, 8, clk.Now)
		now := clk.Now()
		ttl := clk.TTL(10*time.Second, 150*time.Millisecond+cfg.clockSkewTolerance)

		id, err := store.Register(ctx, agent.StoredMandate{
			Kind:      agent.KindOpenPayment,
			RawToken:  testRawToken,
			ExpiresAt: now.Add(ttl),
		})
		if err != nil {
			t.Fatalf("Register: %v", err)
		}
		clk.WaitPast(11*time.Second, ttl)
		active, err := store.ListActive(ctx, clk.Now())
		if err != nil {
			t.Fatalf("ListActive: %v", err)
		}
		for _, item := range active {
			if item.ID == id {
				t.Fatalf("expired handle %s must not appear in ListActive", id)
			}
		}
		if _, err := store.AcquireSignLease(ctx, id, clk.Now(), mandate.Amount{Currency: "USD", Amount: 100}, ""); !errors.Is(err, agent.ErrHandleExpired) {
			t.Fatalf("AcquireSignLease(expired) err = %v, want agent.ErrHandleExpired", err)
		}
	})

	t.Run("CallerMutationIsolation", func(t *testing.T) {
		ctx := t.Context()
		clk := newSuiteClock(cfg, time.Unix(1_700_000_000, 0))
		store := factory(t, 8, clk.Now)
		now := clk.Now()
		origLastUsed := now.Truncate(time.Millisecond).Add(-time.Minute)
		lastUsed := origLastUsed

		entry := agent.StoredMandate{
			Kind:        agent.KindOpenPayment,
			RawToken:    testRawToken,
			OpenPayment: &mandate.OpenPaymentMandate{VCT: mandate.VCTOpenPaymentMandate},
			ExpiresAt:   now.Add(time.Hour),
			Usage:       agent.UsageStats{PastSpend: 250, TotalUses: 1, LastUsedAt: &lastUsed, Currency: "USD"},
		}
		id, err := store.Register(ctx, entry)
		if err != nil {
			t.Fatalf("Register: %v", err)
		}
		entry.OpenPayment.VCT = "mutated_in"
		*entry.Usage.LastUsedAt = now.Add(time.Hour)

		got, err := store.Get(ctx, id)
		if err != nil {
			t.Fatalf("Get(1): %v", err)
		}
		if got.OpenPayment == nil || got.OpenPayment.VCT != mandate.VCTOpenPaymentMandate {
			t.Fatalf("stored OpenPayment mutated by caller: %+v", got.OpenPayment)
		}
		if got.Usage.LastUsedAt == nil || !got.Usage.LastUsedAt.Equal(origLastUsed) {
			t.Fatalf("stored LastUsedAt mutated by caller: got %v, want %v", got.Usage.LastUsedAt, origLastUsed)
		}

		leaseID, err := store.AcquireSignLease(ctx, id, now, mandate.Amount{Currency: "USD", Amount: 100}, "")
		if err != nil {
			t.Fatalf("AcquireSignLease: %v", err)
		}
		if err := store.AttachLeaseReference(ctx, id, leaseID, "ref_iso"); err != nil {
			t.Fatalf("AttachLeaseReference: %v", err)
		}
		got, err = store.Get(ctx, id)
		if err != nil {
			t.Fatalf("Get(2): %v", err)
		}
		got.ActiveLease.ClosedReference = "mutated_out"
		*got.Usage.LastUsedAt = now.Add(2 * time.Hour)

		got2, err := store.Get(ctx, id)
		if err != nil {
			t.Fatalf("Get(3): %v", err)
		}
		if got2.ActiveLease == nil || got2.ActiveLease.ClosedReference != "ref_iso" {
			t.Fatalf("stored ActiveLease mutated via Get return value: %+v", got2.ActiveLease)
		}
		if got2.Usage.LastUsedAt == nil || !got2.Usage.LastUsedAt.Equal(origLastUsed) {
			t.Fatalf("stored LastUsedAt mutated via Get return value: got %v, want %v", got2.Usage.LastUsedAt, origLastUsed)
		}
	})

	t.Run("OptionalSignLeaseUsageStore", func(t *testing.T) {
		ctx := t.Context()
		clk := newSuiteClock(cfg, time.Unix(1_700_000_000, 0))
		store := factory(t, 8, clk.Now)
		usageStore, ok := store.(agent.SignLeaseUsageStore)
		if !ok {
			t.Skip("store does not implement agent.SignLeaseUsageStore")
		}
		now := clk.Now()
		id, err := store.Register(ctx, agent.StoredMandate{
			Kind:      agent.KindOpenPayment,
			RawToken:  testRawToken,
			ExpiresAt: now.Add(time.Hour),
			Usage:     agent.UsageStats{PastSpend: 700, TotalUses: 2, Currency: "USD"},
		})
		if err != nil {
			t.Fatalf("Register: %v", err)
		}
		leaseID, usage, err := usageStore.AcquireSignLeaseWithUsage(ctx, id, now, mandate.Amount{Currency: "USD", Amount: 100}, "")
		if err != nil {
			t.Fatalf("AcquireSignLeaseWithUsage: %v", err)
		}
		if leaseID == "" || usage.PastSpend != 700 || usage.TotalUses != 2 || usage.Currency != "USD" {
			t.Fatalf("AcquireSignLeaseWithUsage returned leaseID=%q usage=%+v", leaseID, usage)
		}
		if _, _, err := usageStore.AcquireSignLeaseWithUsage(ctx, id, now, mandate.Amount{Currency: "USD", Amount: 100}, ""); !errors.Is(err, agent.ErrDoubleSpendInFlight) {
			t.Fatalf("second AcquireSignLeaseWithUsage err = %v, want agent.ErrDoubleSpendInFlight", err)
		}
	})

	t.Run("OptionalReclaimableMandateStore", func(t *testing.T) {
		ctx := t.Context()
		clk := newSuiteClock(cfg, time.Unix(1_700_000_000, 0))
		store := factory(t, 64, clk.Now)
		reclaimable, ok := store.(agent.ReclaimableMandateStore)
		if !ok {
			t.Skip("store does not implement agent.ReclaimableMandateStore")
		}
		now := clk.Now()

		activeID, err := store.Register(ctx, agent.StoredMandate{
			Kind:      agent.KindOpenPayment,
			RawToken:  testRawToken,
			ExpiresAt: now.Add(72 * time.Hour),
		})
		if err != nil {
			t.Fatalf("Register(active): %v", err)
		}
		expiringID, err := store.Register(ctx, agent.StoredMandate{
			Kind:      agent.KindOpenPayment,
			RawToken:  testRawToken,
			ExpiresAt: now.Add(10 * time.Second),
		})
		if err != nil {
			t.Fatalf("Register(expiring): %v", err)
		}
		inFlightID, err := store.Register(ctx, agent.StoredMandate{
			Kind:      agent.KindOpenPayment,
			RawToken:  testRawToken,
			ExpiresAt: now.Add(10 * time.Second),
		})
		if err != nil {
			t.Fatalf("Register(in_flight): %v", err)
		}
		if _, err := store.AcquireSignLease(ctx, inFlightID, now, mandate.Amount{Currency: "USD", Amount: 100}, ""); err != nil {
			t.Fatalf("AcquireSignLease(in_flight): %v", err)
		}
		revokedID, err := store.Register(ctx, agent.StoredMandate{
			Kind:      agent.KindOpenPayment,
			RawToken:  testRawToken,
			ExpiresAt: now.Add(72 * time.Hour),
		})
		if err != nil {
			t.Fatalf("Register(revoked): %v", err)
		}
		if err := store.Revoke(ctx, revokedID); err != nil {
			t.Fatalf("Revoke: %v", err)
		}

		// Step 1: Due active handle transitions to expired, while active and in-flight remain.
		afterExpiry := now.Add(30 * time.Second)
		n, err := reclaimable.ReclaimExpired(ctx, afterExpiry)
		if err != nil {
			t.Fatalf("ReclaimExpired(afterExpiry): %v", err)
		}
		if n < 1 {
			t.Fatalf("ReclaimExpired(afterExpiry) = %d, want >= 1", n)
		}
		active, err := store.ListActive(ctx, afterExpiry)
		if err != nil {
			t.Fatalf("ListActive: %v", err)
		}
		seen := make(map[agent.MandateHandleID]bool, len(active))
		for _, h := range active {
			seen[h.ID] = true
		}
		if seen[expiringID] {
			t.Fatalf("expired handle %s must not remain in ListActive", expiringID)
		}
		if !seen[activeID] || !seen[inFlightID] {
			t.Fatalf("active (%v) and in-flight (%v) handles must remain in ListActive", seen[activeID], seen[inFlightID])
		}

		// Step 2: Past terminal retention TTL, terminal handles are evicted while active and in-flight remain.
		afterRetention := now.Add(48 * time.Hour)
		if _, err := reclaimable.ReclaimExpired(ctx, afterRetention); err != nil {
			t.Fatalf("ReclaimExpired(afterRetention): %v", err)
		}
		if _, err := store.Get(ctx, expiringID); !errors.Is(err, agent.ErrHandleNotFound) {
			t.Fatalf("Get(evicted expired) err = %v, want agent.ErrHandleNotFound", err)
		}
		if _, err := store.Get(ctx, revokedID); !errors.Is(err, agent.ErrHandleNotFound) {
			t.Fatalf("Get(evicted revoked) err = %v, want agent.ErrHandleNotFound", err)
		}
		if _, err := store.Get(ctx, activeID); err != nil {
			t.Fatalf("Get(active after retention): %v", err)
		}
		if _, err := store.Get(ctx, inFlightID); err != nil {
			t.Fatalf("Get(inFlight after retention): %v", err)
		}

		// Step 3: Concurrency safety under -race.
		var wg sync.WaitGroup
		errs := make(chan error, 32)
		for i := range 8 {
			wg.Add(2)
			go func(idx int) {
				defer wg.Done()
				if _, rErr := store.Register(ctx, agent.StoredMandate{
					Kind:      agent.KindOpenPayment,
					RawToken:  fmt.Sprintf("hdr.reclaim.%d~", idx),
					ExpiresAt: now.Add(time.Minute),
				}); rErr != nil {
					errs <- rErr
				}
			}(i)
			go func() {
				defer wg.Done()
				if _, rErr := reclaimable.ReclaimExpired(ctx, afterRetention); rErr != nil {
					errs <- rErr
				}
			}()
		}
		wg.Wait()
		close(errs)
		for rErr := range errs {
			t.Fatalf("concurrent reclaim error: %v", rErr)
		}
	})

	t.Run("CapacityEnforcement", func(t *testing.T) {
		if cfg.skipCapacityCheck {
			t.Skip("capacity check skipped via WithSkipCapacityCheck")
		}
		ctx := t.Context()
		clk := newSuiteClock(cfg, time.Unix(1_700_000_000, 0))
		store := factory(t, 2, clk.Now)
		now := clk.Now()

		for i := range 2 {
			if _, err := store.Register(ctx, agent.StoredMandate{
				Kind:      agent.KindOpenPayment,
				RawToken:  fmt.Sprintf("hdr.pay.%d~", i),
				ExpiresAt: now.Add(time.Hour),
			}); err != nil {
				t.Fatalf("Register(%d): %v", i, err)
			}
		}
		if _, err := store.Register(ctx, agent.StoredMandate{
			Kind:      agent.KindOpenPayment,
			RawToken:  testRawToken,
			ExpiresAt: now.Add(time.Hour),
		}); !errors.Is(err, agent.ErrInvalidHandle) {
			t.Fatalf("Register(overflow) err = %v, want agent.ErrInvalidHandle", err)
		}
	})

	t.Run("ContextCancellation", func(t *testing.T) {
		clk := newSuiteClock(cfg, time.Unix(1_700_000_000, 0))
		store := factory(t, 4, clk.Now)
		canceled, cancel := context.WithCancel(t.Context())
		cancel()

		now := clk.Now()
		if _, err := store.Register(canceled, agent.StoredMandate{Kind: agent.KindOpenPayment, RawToken: "t", ExpiresAt: now.Add(time.Hour)}); !errors.Is(err, context.Canceled) {
			t.Fatalf("Register(canceled) err = %v, want context.Canceled", err)
		}
		if _, err := store.Get(canceled, "id"); !errors.Is(err, context.Canceled) {
			t.Fatalf("Get(canceled) err = %v, want context.Canceled", err)
		}
		if _, err := store.ListActive(canceled, now); !errors.Is(err, context.Canceled) {
			t.Fatalf("ListActive(canceled) err = %v, want context.Canceled", err)
		}
		if err := store.Revoke(canceled, "id"); !errors.Is(err, context.Canceled) {
			t.Fatalf("Revoke(canceled) err = %v, want context.Canceled", err)
		}
		if _, err := store.AcquireSignLease(canceled, "id", now, mandate.Amount{Currency: "USD", Amount: 10}, ""); !errors.Is(err, context.Canceled) {
			t.Fatalf("AcquireSignLease(canceled) err = %v, want context.Canceled", err)
		}
		if err := store.AttachLeaseReference(canceled, "id", "l", "r"); !errors.Is(err, context.Canceled) {
			t.Fatalf("AttachLeaseReference(canceled) err = %v, want context.Canceled", err)
		}
		if err := store.ReleaseLeaseOnSignError(canceled, "id", "l"); !errors.Is(err, context.Canceled) {
			t.Fatalf("ReleaseLeaseOnSignError(canceled) err = %v, want context.Canceled", err)
		}
		if err := store.RecordReceipt(canceled, "id", false, "r", now); !errors.Is(err, context.Canceled) {
			t.Fatalf("RecordReceipt(canceled) err = %v, want context.Canceled", err)
		}
		if err := store.ConfirmNotExecuted(canceled, "id", "reason"); !errors.Is(err, context.Canceled) {
			t.Fatalf("ConfirmNotExecuted(canceled) err = %v, want context.Canceled", err)
		}
		if rs, ok := store.(agent.ReclaimableMandateStore); ok {
			if _, err := rs.ReclaimExpired(canceled, now); !errors.Is(err, context.Canceled) {
				t.Fatalf("ReclaimExpired(canceled) err = %v, want context.Canceled", err)
			}
		}
	})

	t.Run("ConcurrentLeaseContention", func(t *testing.T) {
		ctx := t.Context()
		clk := newSuiteClock(cfg, time.Unix(1_700_000_000, 0))
		store := factory(t, 8, clk.Now)
		now := clk.Now()

		id, err := store.Register(ctx, agent.StoredMandate{
			Kind:      agent.KindOpenPayment,
			RawToken:  testRawToken,
			ExpiresAt: now.Add(time.Hour),
		})
		if err != nil {
			t.Fatalf("Register: %v", err)
		}

		const workers = 16
		var wg sync.WaitGroup
		var wins atomic.Int32
		var blocked atomic.Int32
		errs := make(chan error, workers)
		wg.Add(workers)
		for range workers {
			go func() {
				defer wg.Done()
				_, err := store.AcquireSignLease(ctx, id, now, mandate.Amount{Currency: "USD", Amount: 100}, "")
				switch {
				case err == nil:
					wins.Add(1)
				case errors.Is(err, agent.ErrDoubleSpendInFlight):
					blocked.Add(1)
				default:
					errs <- err
				}
			}()
		}
		wg.Wait()
		close(errs)
		for err := range errs {
			t.Fatalf("unexpected contention error: %v", err)
		}
		if wins.Load() != 1 || blocked.Load() != workers-1 {
			t.Fatalf("expected 1 winner and %d ErrDoubleSpendInFlight, got wins=%d blocked=%d", workers-1, wins.Load(), blocked.Load())
		}
	})
}

// RunPaymentTokenStoreSuite verifies that a [provider.PaymentTokenStore]
// implementation satisfies reservation validation, token ID generation, atomic
// budget and recurrence enforcement, commit/release finality, optional
// [provider.RecurrencePaymentTokenStore] / [provider.CommitAtPaymentTokenStore] /
// [provider.ContextReferenceStore] extensions, bounded capacity (unless
// [WithSkipCapacityCheck] is set), context cancellation, and concurrent
// budget/recurrence contention under -race.
func RunPaymentTokenStoreSuite(t *testing.T, factory PaymentTokenStoreFactory, opts ...SuiteOption) {
	t.Helper()
	if factory == nil {
		t.Fatal("RunPaymentTokenStoreSuite: factory is nil")
	}
	cfg := resolveSuiteConfig(opts...)

	makeReq := func(ref, budgetKey string, amount, budgetMax int64, now time.Time) provider.BudgetReserveRequest {
		return provider.BudgetReserveRequest{
			Record: provider.TokenRecord{
				ClosedPaymentReference: ref,
				TransactionID:          "tx_" + ref,
				BudgetKey:              budgetKey,
				Amount:                 mandate.Amount{Currency: "USD", Amount: amount},
				IssuedAt:               now,
				ExpiresAt:              now.Add(10 * time.Minute),
			},
			BudgetCurrency: "USD",
			BudgetMax:      budgetMax,
		}
	}

	t.Run("ValidationAndLookup", func(t *testing.T) {
		ctx := t.Context()
		clk := newSuiteClock(cfg, time.Unix(1_700_000_000, 0))
		store := factory(t, 8, clk.Now)
		now := clk.Now()

		if _, err := store.Reserve(ctx, makeReq("", "bk1", 100, 500, now), now); !errors.Is(err, provider.ErrInvalidConfig) {
			t.Fatalf("Reserve(empty ref) err = %v, want provider.ErrInvalidConfig", err)
		}
		badTx := makeReq("r_badtx", "bk1", 100, 500, now)
		badTx.Record.TransactionID = ""
		if _, err := store.Reserve(ctx, badTx, now); !errors.Is(err, provider.ErrInvalidConfig) {
			t.Fatalf("Reserve(empty txn) err = %v, want provider.ErrInvalidConfig", err)
		}
		if _, found, err := store.LookupByTokenID(ctx, "missing"); err != nil || found {
			t.Fatalf("LookupByTokenID(missing) = (found=%v, err=%v), want (false, nil)", found, err)
		}
		if store.HasReference("missing") {
			t.Fatal("HasReference(missing) = true, want false")
		}
		if spend, uses, last, err := store.CommittedAndReservedSpend(ctx, "unknown"); err != nil || spend != 0 || uses != 0 || last != nil {
			t.Fatalf("CommittedAndReservedSpend(unknown) = (%d, %d, %v, %v), want (0, 0, nil, nil)", spend, uses, last, err)
		}
	})

	t.Run("BudgetReservationCommitAndRelease", func(t *testing.T) {
		ctx := t.Context()
		clk := newSuiteClock(cfg, time.Unix(1_700_000_000, 0))
		store := factory(t, 8, clk.Now)
		now := clk.Now()

		rec1, err := store.Reserve(ctx, makeReq("ref_1", "bk_budget", 600, 1000, now), now)
		if err != nil {
			t.Fatalf("Reserve(ref_1): %v", err)
		}
		if rec1.TokenID == "" || rec1.Status != provider.TokenStatusReserved {
			t.Fatalf("unexpected rec1: %+v", rec1)
		}
		if !store.HasReference("ref_1") {
			t.Fatal("HasReference(ref_1) = false, want true")
		}
		gotTok, found, err := store.LookupByTokenID(ctx, rec1.TokenID)
		if err != nil || !found || gotTok.ClosedPaymentReference != "ref_1" {
			t.Fatalf("LookupByTokenID(rec1) = (%+v, %v, %v)", gotTok, found, err)
		}
		if _, err := store.Reserve(ctx, makeReq("ref_1", "bk_budget", 100, 1000, now), now); !errors.Is(err, provider.ErrDuplicateReference) {
			t.Fatalf("Reserve(dup ref) err = %v, want provider.ErrDuplicateReference", err)
		}
		if _, err := store.Reserve(ctx, makeReq("ref_over", "bk_budget", 500, 1000, now), now); !errors.Is(err, verify.ErrBudgetExceeded) {
			t.Fatalf("Reserve(over budget) err = %v, want verify.ErrBudgetExceeded", err)
		}
		curMismatch := makeReq("ref_cur", "bk_budget", 100, 1000, now)
		curMismatch.Record.Amount.Currency = "EUR"
		if _, err := store.Reserve(ctx, curMismatch, now); !errors.Is(err, verify.ErrBudgetExceeded) {
			t.Fatalf("Reserve(currency mismatch) err = %v, want verify.ErrBudgetExceeded", err)
		}

		// Release restores headroom and finalizes the token.
		rel, err := store.Release(ctx, "ref_1", "declined")
		if err != nil || rel.Status != provider.TokenStatusRevoked {
			t.Fatalf("Release(ref_1) = (%+v, %v), want revoked", rel, err)
		}
		if _, err := store.Commit(ctx, "ref_1"); !errors.Is(err, provider.ErrTokenAlreadySettled) {
			t.Fatalf("Commit(revoked) err = %v, want provider.ErrTokenAlreadySettled", err)
		}
		if _, err := store.Release(ctx, "ref_1", "again"); !errors.Is(err, provider.ErrTokenAlreadySettled) {
			t.Fatalf("Release(revoked) err = %v, want provider.ErrTokenAlreadySettled", err)
		}
		if _, err := store.Commit(ctx, "missing"); !errors.Is(err, provider.ErrTokenNotFound) {
			t.Fatalf("Commit(missing) err = %v, want provider.ErrTokenNotFound", err)
		}
		if _, err := store.Release(ctx, "missing", "r"); !errors.Is(err, provider.ErrTokenNotFound) {
			t.Fatalf("Release(missing) err = %v, want provider.ErrTokenNotFound", err)
		}

		// Re-reserving restored budget succeeds, and Commit stamps lastUsed.
		var commitAt, beforeCommit, afterCommit time.Time
		if cfg.realClock {
			commitAt = clk.Now()
		} else {
			clk.Advance(2 * time.Minute)
			commitAt = clk.Now()
		}
		if _, err := store.Reserve(ctx, makeReq("ref_2", "bk_budget", 900, 1000, commitAt), commitAt); err != nil {
			t.Fatalf("Reserve(ref_2 after release): %v", err)
		}
		beforeCommit = clk.Now()
		committed, err := store.Commit(ctx, "ref_2")
		afterCommit = clk.Now()
		if err != nil || committed.Status != provider.TokenStatusCommitted {
			t.Fatalf("Commit(ref_2) = (%+v, %v), want committed", committed, err)
		}
		if _, err := store.Release(ctx, "ref_2", "too late"); !errors.Is(err, provider.ErrTokenAlreadySettled) {
			t.Fatalf("Release(committed) err = %v, want provider.ErrTokenAlreadySettled", err)
		}
		spend, uses, last, err := store.CommittedAndReservedSpend(ctx, "bk_budget")
		if err != nil || spend != 900 || uses != 1 || last == nil {
			t.Fatalf("CommittedAndReservedSpend = (%d, %d, %v, %v), want (900, 1, non-nil, nil)", spend, uses, last, err)
		}
		if cfg.realClock {
			tol := cfg.clockSkewTolerance
			if tol == 0 {
				tol = time.Second
			}
			minAllowed := beforeCommit.Add(-tol)
			maxAllowed := afterCommit.Add(tol)
			if last.Before(minAllowed) || last.After(maxAllowed) {
				t.Fatalf("CommittedAndReservedSpend lastUsed = %v, want within [%v, %v]", last, minAllowed, maxAllowed)
			}
		} else if !last.Equal(commitAt) {
			t.Fatalf("CommittedAndReservedSpend = (%d, %d, %v, %v), want (900, 1, %v, nil)", spend, uses, last, err, commitAt)
		}
	})

	t.Run("RecurrenceFrequencyAndInFlightGuard", func(t *testing.T) {
		ctx := t.Context()
		clk := newSuiteClock(cfg, time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC))
		store := factory(t, 8, clk.Now)
		now := clk.Now()

		req1 := makeReq("rec_1", "bk_freq", 100, 5000, now)
		req1.RecurrenceFrequency = mandate.FrequencyDaily
		if _, err := store.Reserve(ctx, req1, now); err != nil {
			t.Fatalf("Reserve(rec_1): %v", err)
		}
		// Concurrent reservation in flight must be rejected.
		req2 := makeReq("rec_2", "bk_freq", 100, 5000, now.Add(time.Minute))
		req2.RecurrenceFrequency = mandate.FrequencyDaily
		if _, err := store.Reserve(ctx, req2, now.Add(time.Minute)); !errors.Is(err, verify.ErrRecurrenceExceeded) {
			t.Fatalf("Reserve(in-flight recurrence) err = %v, want verify.ErrRecurrenceExceeded", err)
		}
		if _, err := store.Commit(ctx, "rec_1"); err != nil {
			t.Fatalf("Commit(rec_1): %v", err)
		}
		// Within daily waiting window must fail.
		if _, err := store.Reserve(ctx, req2, now.Add(2*time.Hour)); !errors.Is(err, verify.ErrRecurrenceExceeded) {
			t.Fatalf("Reserve(before next window) err = %v, want verify.ErrRecurrenceExceeded", err)
		}
		// After waiting window passes, reservation succeeds.
		// Pass an explicit future timestamp in real-clock mode so daily-window
		// checks do not require a 25-hour sleep.
		var afterWindow time.Time
		if cfg.realClock {
			afterWindow = now.Add(25 * time.Hour)
		} else {
			clk.Advance(25 * time.Hour)
			afterWindow = clk.Now()
		}
		req2After := makeReq("rec_2", "bk_freq", 100, 5000, afterWindow)
		req2After.RecurrenceFrequency = mandate.FrequencyDaily
		if _, err := store.Reserve(ctx, req2After, afterWindow); err != nil {
			t.Fatalf("Reserve(after next window): %v", err)
		}
	})

	t.Run("OptionalExtensions", func(t *testing.T) {
		ctx := t.Context()
		clk := newSuiteClock(cfg, time.Unix(1_700_000_000, 0))
		store := factory(t, 8, clk.Now)
		now := clk.Now()

		if rs, ok := store.(provider.RecurrencePaymentTokenStore); ok {
			one := int64(1)
			if _, err := rs.ReserveWithRecurrence(ctx, makeReq("ext_r1", "bk_ext", 100, 1000, now), &one, now); err != nil {
				t.Fatalf("ReserveWithRecurrence(1): %v", err)
			}
			if _, err := rs.ReserveWithRecurrence(ctx, makeReq("ext_r2", "bk_ext", 100, 1000, now), &one, now); !errors.Is(err, verify.ErrRecurrenceExceeded) {
				t.Fatalf("ReserveWithRecurrence(2) err = %v, want verify.ErrRecurrenceExceeded", err)
			}
			if store.HasReference("ext_r2") {
				t.Fatal("failed ReserveWithRecurrence must not leave token record behind")
			}
		}

		if ca, ok := store.(provider.CommitAtPaymentTokenStore); ok {
			if _, err := store.Reserve(ctx, makeReq("ext_ca", "bk_ca", 200, 1000, now), now); err != nil {
				t.Fatalf("Reserve(ext_ca): %v", err)
			}
			explicitAt := now.Truncate(time.Millisecond).Add(5 * time.Minute)
			if _, err := ca.CommitAt(ctx, "ext_ca", explicitAt); err != nil {
				t.Fatalf("CommitAt: %v", err)
			}
			_, _, last, err := store.CommittedAndReservedSpend(ctx, "bk_ca")
			if err != nil || last == nil || !last.Equal(explicitAt) {
				t.Fatalf("CommitAt lastUsed = %v (err=%v), want %v", last, err, explicitAt)
			}
		}

		if cr, ok := store.(provider.ContextReferenceStore); ok {
			if _, err := store.Reserve(ctx, makeReq("ext_cr", "bk_cr", 100, 1000, now), now); err != nil {
				t.Fatalf("Reserve(ext_cr): %v", err)
			}
			found, err := cr.HasReferenceContext(ctx, "ext_cr")
			if err != nil || !found {
				t.Fatalf("HasReferenceContext(ext_cr) = (%v, %v), want (true, nil)", found, err)
			}
			found, err = cr.HasReferenceContext(ctx, "missing_cr")
			if err != nil || found {
				t.Fatalf("HasReferenceContext(missing) = (%v, %v), want (false, nil)", found, err)
			}
		}
	})

	t.Run("OptionalReclaimableTokenStore", func(t *testing.T) {
		ctx := t.Context()
		clk := newSuiteClock(cfg, time.Unix(1_700_000_000, 0))
		store := factory(t, 64, clk.Now)
		reclaimable, ok := store.(provider.ReclaimableTokenStore)
		if !ok {
			t.Skip("store does not implement provider.ReclaimableTokenStore")
		}
		now := clk.Now()

		// Stale recurring reservation that will expire.
		staleReq := makeReq("reclaim_stale", "bk_reclaim", 800, 1000, now)
		staleReq.Record.ExpiresAt = now.Add(5 * time.Minute)
		staleReq.RecurrenceFrequency = mandate.FrequencyDaily
		if _, err := store.Reserve(ctx, staleReq, now); err != nil {
			t.Fatalf("Reserve(stale): %v", err)
		}

		// Committed token on separate budget key to verify ledger preservation after eviction.
		commitReq := makeReq("reclaim_committed", "bk_reclaim_committed", 300, 1000, now)
		commitReq.Record.ExpiresAt = now.Add(5 * time.Minute)
		if _, err := store.Reserve(ctx, commitReq, now); err != nil {
			t.Fatalf("Reserve(committed): %v", err)
		}
		if _, err := store.Commit(ctx, "reclaim_committed"); err != nil {
			t.Fatalf("Commit(committed): %v", err)
		}

		// Long-lived active reservation that must NOT be evicted.
		activeReq := makeReq("reclaim_active", "bk_reclaim_active", 200, 1000, now)
		activeReq.Record.ExpiresAt = now.Add(72 * time.Hour)
		if _, err := store.Reserve(ctx, activeReq, now); err != nil {
			t.Fatalf("Reserve(active): %v", err)
		}

		// Before expiry, bk_reclaim is blocked by the active reservation.
		blockedReq := makeReq("reclaim_blocked", "bk_reclaim", 500, 1000, now.Add(time.Minute))
		blockedReq.RecurrenceFrequency = mandate.FrequencyDaily
		if _, err := store.Reserve(ctx, blockedReq, now.Add(time.Minute)); !errors.Is(err, verify.ErrBudgetExceeded) && !errors.Is(err, verify.ErrRecurrenceExceeded) {
			t.Fatalf("Reserve(while active) err = %v, want budget or recurrence error", err)
		}

		// Step 1: Reclaim past ExpiresAt + grace releases reserved budget, uses, and recurrence slot.
		afterGrace := now.Add(10 * time.Minute)
		n, err := reclaimable.ReclaimExpired(ctx, afterGrace)
		if err != nil {
			t.Fatalf("ReclaimExpired(afterGrace): %v", err)
		}
		if n < 1 {
			t.Fatalf("ReclaimExpired(afterGrace) = %d, want >= 1", n)
		}
		spend, uses, lastUsed, err := store.CommittedAndReservedSpend(ctx, "bk_reclaim")
		if err != nil || spend != 0 || uses != 0 || lastUsed != nil {
			t.Fatalf("CommittedAndReservedSpend(bk_reclaim) = (%d, %d, %v, %v), want (0, 0, nil, nil)", spend, uses, lastUsed, err)
		}
		nextReq := makeReq("reclaim_after", "bk_reclaim", 900, 1000, afterGrace)
		nextReq.Record.ExpiresAt = now.Add(72 * time.Hour)
		nextReq.RecurrenceFrequency = mandate.FrequencyDaily
		if _, err := store.Reserve(ctx, nextReq, afterGrace); err != nil {
			t.Fatalf("Reserve(after reclaim): %v", err)
		}

		// Step 2: Reclaim past terminal retention TTL evicts terminal records while preserving committed ledger totals and active reservations.
		afterRetention := now.Add(48 * time.Hour)
		if _, err := reclaimable.ReclaimExpired(ctx, afterRetention); err != nil {
			t.Fatalf("ReclaimExpired(afterRetention): %v", err)
		}
		if store.HasReference("reclaim_stale") {
			t.Fatal("expected expired terminal record reclaim_stale to be evicted")
		}
		if store.HasReference("reclaim_committed") {
			t.Fatal("expected committed terminal record reclaim_committed to be evicted")
		}
		if !store.HasReference("reclaim_active") {
			t.Fatal("expected unexpired active reservation reclaim_active to be preserved")
		}
		cSpend, cUses, _, err := store.CommittedAndReservedSpend(ctx, "bk_reclaim_committed")
		if err != nil || cSpend != 300 || cUses != 1 {
			t.Fatalf("CommittedAndReservedSpend(bk_reclaim_committed) after eviction = (%d, %d, %v), want (300, 1, nil)", cSpend, cUses, err)
		}

		// Step 3: Concurrency safety under -race.
		var wg sync.WaitGroup
		errs := make(chan error, 32)
		for i := range 8 {
			wg.Add(2)
			go func(idx int) {
				defer wg.Done()
				req := makeReq(fmt.Sprintf("reclaim_race_%d", idx), fmt.Sprintf("bk_rr_%d", idx), 50, 500, now)
				req.Record.ExpiresAt = now.Add(time.Minute)
				if _, rErr := store.Reserve(ctx, req, now); rErr != nil {
					errs <- rErr
				}
			}(i)
			go func() {
				defer wg.Done()
				if _, rErr := reclaimable.ReclaimExpired(ctx, afterRetention); rErr != nil {
					errs <- rErr
				}
			}()
		}
		wg.Wait()
		close(errs)
		for rErr := range errs {
			t.Fatalf("concurrent reclaim error: %v", rErr)
		}
	})

	t.Run("CapacityEnforcement", func(t *testing.T) {
		if cfg.skipCapacityCheck {
			t.Skip("capacity check skipped via WithSkipCapacityCheck")
		}
		ctx := t.Context()
		clk := newSuiteClock(cfg, time.Unix(1_700_000_000, 0))
		store := factory(t, 2, clk.Now)
		now := clk.Now()

		if _, err := store.Reserve(ctx, makeReq("c1", "bk_c", 100, 1000, now), now); err != nil {
			t.Fatalf("Reserve(c1): %v", err)
		}
		if _, err := store.Reserve(ctx, makeReq("c2", "bk_c", 100, 1000, now), now); err != nil {
			t.Fatalf("Reserve(c2): %v", err)
		}
		if _, err := store.Reserve(ctx, makeReq("c3", "bk_c", 100, 1000, now), now); !errors.Is(err, provider.ErrInvalidConfig) {
			t.Fatalf("Reserve(c3 overflow) err = %v, want provider.ErrInvalidConfig", err)
		}
	})

	t.Run("ContextCancellation", func(t *testing.T) {
		clk := newSuiteClock(cfg, time.Unix(1_700_000_000, 0))
		store := factory(t, 4, clk.Now)
		canceled, cancel := context.WithCancel(t.Context())
		cancel()

		now := clk.Now()
		if _, err := store.Reserve(canceled, makeReq("cx", "bk", 10, 100, now), now); !errors.Is(err, context.Canceled) {
			t.Fatalf("Reserve(canceled) err = %v, want context.Canceled", err)
		}
		if _, err := store.Commit(canceled, "cx"); !errors.Is(err, context.Canceled) {
			t.Fatalf("Commit(canceled) err = %v, want context.Canceled", err)
		}
		if _, err := store.Release(canceled, "cx", "r"); !errors.Is(err, context.Canceled) {
			t.Fatalf("Release(canceled) err = %v, want context.Canceled", err)
		}
		if _, _, err := store.LookupByTokenID(canceled, "tok"); !errors.Is(err, context.Canceled) {
			t.Fatalf("LookupByTokenID(canceled) err = %v, want context.Canceled", err)
		}
		if _, _, _, err := store.CommittedAndReservedSpend(canceled, "bk"); !errors.Is(err, context.Canceled) {
			t.Fatalf("CommittedAndReservedSpend(canceled) err = %v, want context.Canceled", err)
		}
		if cr, ok := store.(provider.ContextReferenceStore); ok {
			if _, err := cr.HasReferenceContext(canceled, "cx"); !errors.Is(err, context.Canceled) {
				t.Fatalf("HasReferenceContext(canceled) err = %v, want context.Canceled", err)
			}
		}
		if rs, ok := store.(provider.ReclaimableTokenStore); ok {
			if _, err := rs.ReclaimExpired(canceled, now); !errors.Is(err, context.Canceled) {
				t.Fatalf("ReclaimExpired(canceled) err = %v, want context.Canceled", err)
			}
		}
	})

	t.Run("ConcurrentBudgetAndRecurrenceContention", func(t *testing.T) {
		ctx := t.Context()
		clk := newSuiteClock(cfg, time.Unix(1_700_000_000, 0))
		store := factory(t, 64, clk.Now)
		now := clk.Now()

		const workers = 16
		var wg sync.WaitGroup
		var wins atomic.Int32
		var exceeded atomic.Int32
		errs := make(chan error, workers)
		wg.Add(workers)
		for i := range workers {
			go func(idx int) {
				defer wg.Done()
				// Budget cap allows strictly 3 reservations of 100.
				_, err := store.Reserve(ctx, makeReq(fmt.Sprintf("race_b_%d", idx), "bk_race", 100, 300, now), now)
				switch {
				case err == nil:
					wins.Add(1)
				case errors.Is(err, verify.ErrBudgetExceeded):
					exceeded.Add(1)
				default:
					errs <- err
				}
			}(i)
		}
		wg.Wait()
		close(errs)
		for err := range errs {
			t.Fatalf("unexpected budget contention error: %v", err)
		}
		if wins.Load() != 3 || exceeded.Load() != workers-3 {
			t.Fatalf("budget race: wins=%d exceeded=%d, want 3 and %d", wins.Load(), exceeded.Load(), workers-3)
		}

		if rs, ok := store.(provider.RecurrencePaymentTokenStore); ok {
			two := int64(2)
			var rWins atomic.Int32
			var rExceeded atomic.Int32
			rErrs := make(chan error, workers)
			wg.Add(workers)
			for i := range workers {
				go func(idx int) {
					defer wg.Done()
					_, err := rs.ReserveWithRecurrence(ctx, makeReq(fmt.Sprintf("race_r_%d", idx), "bk_race_rec", 100, 10_000, now), &two, now)
					switch {
					case err == nil:
						rWins.Add(1)
					case errors.Is(err, verify.ErrRecurrenceExceeded):
						rExceeded.Add(1)
					default:
						rErrs <- err
					}
				}(i)
			}
			wg.Wait()
			close(rErrs)
			for err := range rErrs {
				t.Fatalf("unexpected recurrence contention error: %v", err)
			}
			if rWins.Load() != 2 || rExceeded.Load() != workers-2 {
				t.Fatalf("recurrence race: wins=%d exceeded=%d, want 2 and %d", rWins.Load(), rExceeded.Load(), workers-2)
			}
		}
	})
}

// RunSettlementStoreSuite verifies that a [processor.SettlementStore]
// implementation satisfies atomic replay and in-flight conflict protection,
// decline release for retry, context cancellation semantics, and concurrent
// double-settlement contention under -race.
//
// This suite intentionally does not assert FIFO ring eviction so durable
// backends that retain settled references indefinitely pass cleanly.
func RunSettlementStoreSuite(t *testing.T, factory SettlementStoreFactory, opts ...SuiteOption) {
	t.Helper()
	if factory == nil {
		t.Fatal("RunSettlementStoreSuite: factory is nil")
	}
	_ = resolveSuiteConfig(opts...)

	t.Run("BasicLifecycleAndReplayProtection", func(t *testing.T) {
		ctx := t.Context()
		store := factory(t, 16)

		if err := store.BeginSettlement(ctx, "ref_1"); err != nil {
			t.Fatalf("BeginSettlement(ref_1): %v", err)
		}
		if err := store.FinishSettlement(ctx, "ref_1", true); err != nil {
			t.Fatalf("FinishSettlement(ref_1, approved): %v", err)
		}
		if err := store.BeginSettlement(ctx, "ref_1"); !errors.Is(err, verify.ErrPaymentBindingMismatch) {
			t.Fatalf("replay BeginSettlement(ref_1) err = %v, want verify.ErrPaymentBindingMismatch", err)
		}
	})

	t.Run("InFlightConflictAndDeclineRelease", func(t *testing.T) {
		ctx := t.Context()
		store := factory(t, 16)

		if err := store.BeginSettlement(ctx, "ref_2"); err != nil {
			t.Fatalf("BeginSettlement(ref_2): %v", err)
		}
		if err := store.BeginSettlement(ctx, "ref_2"); !errors.Is(err, verify.ErrPaymentBindingMismatch) {
			t.Fatalf("in-flight BeginSettlement(ref_2) err = %v, want verify.ErrPaymentBindingMismatch", err)
		}
		if err := store.FinishSettlement(ctx, "ref_2", false); err != nil {
			t.Fatalf("FinishSettlement(ref_2, declined): %v", err)
		}
		// Retry must succeed after decline release.
		if err := store.BeginSettlement(ctx, "ref_2"); err != nil {
			t.Fatalf("BeginSettlement(ref_2 retry): %v", err)
		}
		if err := store.FinishSettlement(ctx, "ref_2", true); err != nil {
			t.Fatalf("FinishSettlement(ref_2 retry approved): %v", err)
		}
		if err := store.BeginSettlement(ctx, "ref_2"); !errors.Is(err, verify.ErrPaymentBindingMismatch) {
			t.Fatalf("replay after approved retry err = %v, want verify.ErrPaymentBindingMismatch", err)
		}
	})

	t.Run("ContextCancellationAndWithoutCancel", func(t *testing.T) {
		store := factory(t, 16)
		canceled, cancel := context.WithCancel(t.Context())
		cancel()

		if err := store.BeginSettlement(canceled, "ref_cx"); !errors.Is(err, context.Canceled) {
			t.Fatalf("BeginSettlement(canceled) err = %v, want context.Canceled", err)
		}
		if err := store.BeginSettlement(t.Context(), "ref_fin"); err != nil {
			t.Fatalf("BeginSettlement(ref_fin): %v", err)
		}
		if err := store.FinishSettlement(context.WithoutCancel(canceled), "ref_fin", false); err != nil {
			t.Fatalf("FinishSettlement(WithoutCancel): %v", err)
		}
	})

	t.Run("ConcurrentDoubleSettlement", func(t *testing.T) {
		ctx := t.Context()
		store := factory(t, 32)
		const workers = 16

		race := func(ref string) int32 {
			var wg sync.WaitGroup
			var wins atomic.Int32
			errs := make(chan error, workers)
			wg.Add(workers)
			for range workers {
				go func() {
					defer wg.Done()
					err := store.BeginSettlement(ctx, ref)
					switch {
					case err == nil:
						wins.Add(1)
					case errors.Is(err, verify.ErrPaymentBindingMismatch):
					default:
						errs <- err
					}
				}()
			}
			wg.Wait()
			close(errs)
			for err := range errs {
				t.Fatalf("unexpected settlement contention error for %s: %v", ref, err)
			}
			return wins.Load()
		}

		// Initial claim: strictly one winner.
		if got := race("ref_race"); got != 1 {
			t.Fatalf("initial race wins = %d, want 1", got)
		}
		// After decline release: strictly one winner again.
		if err := store.FinishSettlement(ctx, "ref_race", false); err != nil {
			t.Fatalf("FinishSettlement(false): %v", err)
		}
		if got := race("ref_race"); got != 1 {
			t.Fatalf("post-decline race wins = %d, want 1", got)
		}
		// After approval: zero winners.
		if err := store.FinishSettlement(ctx, "ref_race", true); err != nil {
			t.Fatalf("FinishSettlement(true): %v", err)
		}
		if got := race("ref_race"); got != 0 {
			t.Fatalf("post-approval race wins = %d, want 0", got)
		}
	})
}
