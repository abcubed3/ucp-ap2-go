package agent_test

import (
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"ap2.abcubed3.dev/agent"
	"ap2.abcubed3.dev/mandate"
)

func TestMemoryMandateStoreSynctestLeaseAndExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := agent.NewMemoryMandateStore()
		now := time.Now().UTC()

		id, err := store.Register(t.Context(), agent.StoredMandate{
			Kind:      agent.KindOpenPayment,
			RawToken:  "hdr.pay.sig~",
			OneShot:   true,
			ExpiresAt: now.Add(5 * time.Minute),
			CreatedAt: now,
		})
		if err != nil {
			t.Fatalf("Register: %v", err)
		}

		// Concurrent AcquireSignLease contention: exactly one goroutine wins.
		const workers = 8
		var wg sync.WaitGroup
		wg.Add(workers)
		wins := make(chan string, workers)
		errs := make(chan error, workers)
		for range workers {
			go func() {
				defer wg.Done()
				leaseID, err := store.AcquireSignLease(t.Context(), id, now, mandate.Amount{Currency: "USD", Amount: 1000}, "")
				if err != nil {
					errs <- err
					return
				}
				wins <- leaseID
			}()
		}
		wg.Wait()
		close(wins)
		close(errs)

		var wonLeases []string
		for l := range wins {
			wonLeases = append(wonLeases, l)
		}
		if len(wonLeases) != 1 {
			t.Fatalf("expected exactly 1 winning lease, got %d", len(wonLeases))
		}
		for err := range errs {
			if !errors.Is(err, agent.ErrDoubleSpendInFlight) {
				t.Fatalf("expected ErrDoubleSpendInFlight for losing goroutine, got %v", err)
			}
		}

		// Wrong ClosedReference cannot unlock lease.
		if err := store.AttachLeaseReference(t.Context(), id, wonLeases[0], "ref_real_1"); err != nil {
			t.Fatalf("AttachLeaseReference: %v", err)
		}
		if err := store.RecordReceipt(t.Context(), id, false, "ref_forged", now); !errors.Is(err, agent.ErrLeaseMismatch) {
			t.Fatalf("expected ErrLeaseMismatch on wrong reference, got %v", err)
		}

		// Matching Rejection Receipt unlocks handle back to StatusActive.
		if err := store.RecordReceipt(t.Context(), id, false, "ref_real_1", now); err != nil {
			t.Fatalf("RecordReceipt(Error): %v", err)
		}

		// ConfirmNotExecuted also handles orphaned leases cleanly.
		lease2, err := store.AcquireSignLease(t.Context(), id, now, mandate.Amount{Currency: "USD", Amount: 1000}, "")
		if err != nil {
			t.Fatalf("second AcquireSignLease after rejection: %v", err)
		}
		_ = lease2
		if err := store.ConfirmNotExecuted(t.Context(), id, "merchant timed out before order creation"); err != nil {
			t.Fatalf("ConfirmNotExecuted: %v", err)
		}

		// Advance fake synctest clock past TTL -> AcquireSignLease must report ErrHandleExpired.
		time.Sleep(6 * time.Minute)
		_, err = store.AcquireSignLease(t.Context(), id, time.Now().UTC(), mandate.Amount{Currency: "USD", Amount: 1000}, "")
		if !errors.Is(err, agent.ErrHandleExpired) {
			t.Fatalf("expected ErrHandleExpired after TTL elapses, got %v", err)
		}
	})
}

func TestMemoryMandateStoreActiveListOrderAndTransitions(t *testing.T) {
	ctx := t.Context()
	store := agent.NewMemoryMandateStore()
	now := time.Date(2026, 7, 5, 12, 0, 0, 0, time.UTC)

	register := func(id agent.MandateHandleID, oneShot bool, status agent.HandleStatus, expiresAt time.Time) agent.MandateHandleID {
		t.Helper()
		gotID, err := store.Register(ctx, agent.StoredMandate{
			ID:        id,
			Kind:      agent.KindOpenPayment,
			RawToken:  "hdr.pay.sig~",
			Status:    status,
			OneShot:   oneShot,
			ExpiresAt: expiresAt,
			CreatedAt: now,
		})
		if err != nil {
			t.Fatalf("Register(%s): %v", id, err)
		}
		return gotID
	}

	activeIDs := func(at time.Time) []agent.MandateHandleID {
		t.Helper()
		summaries, err := store.ListActive(ctx, at)
		if err != nil {
			t.Fatalf("ListActive: %v", err)
		}
		ids := make([]agent.MandateHandleID, len(summaries))
		for i, s := range summaries {
			ids[i] = s.ID
		}
		return ids
	}

	// Register handles in known order, including one registered with terminal status.
	h1 := register("h1", false, agent.StatusActive, now.Add(2*time.Hour))
	h2 := register("h2", true, agent.StatusActive, now.Add(2*time.Hour))
	hTerm := register("h_term", true, agent.StatusRevoked, now.Add(2*time.Hour))
	h3 := register("h3", false, agent.StatusActive, now.Add(10*time.Minute))
	h4 := register("h4", false, agent.StatusActive, now.Add(10*time.Minute))
	h5 := register("h5", false, agent.StatusActive, now.Add(2*time.Hour))

	// Terminal-registered handle must not appear in ListActive, but must remain retrievable via Get.
	if got := activeIDs(now); !slices.Equal(got, []agent.MandateHandleID{h1, h2, h3, h4, h5}) {
		t.Fatalf("initial ListActive order = %v, want [h1 h2 h3 h4 h5]", got)
	}
	if rec, err := store.Get(ctx, hTerm); err != nil || rec.Status != agent.StatusRevoked {
		t.Fatalf("Get(h_term) = (%v, %v), want StatusRevoked", rec, err)
	}

	// Exhaust h2 (one-shot): unlinked from active list, still present in Get.
	leaseH2, err := store.AcquireSignLease(ctx, h2, now, mandate.Amount{Currency: "USD", Amount: 500}, "")
	if err != nil {
		t.Fatalf("AcquireSignLease(h2): %v", err)
	}
	if err := store.AttachLeaseReference(ctx, h2, leaseH2, "ref_h2"); err != nil {
		t.Fatalf("AttachLeaseReference(h2): %v", err)
	}
	if err := store.RecordReceipt(ctx, h2, true, "ref_h2", now); err != nil {
		t.Fatalf("RecordReceipt(h2): %v", err)
	}
	if got := activeIDs(now); !slices.Equal(got, []agent.MandateHandleID{h1, h3, h4, h5}) {
		t.Fatalf("after h2 exhausted, ListActive = %v, want [h1 h3 h4 h5]", got)
	}
	if rec, err := store.Get(ctx, h2); err != nil || rec.Status != agent.StatusExhausted {
		t.Fatalf("Get(h2) = (%v, %v), want StatusExhausted", rec, err)
	}

	// Acquire lease on h4 so it is StatusInFlight; it must stay in registration order and NOT expire during ListActive.
	leaseH4, err := store.AcquireSignLease(ctx, h4, now, mandate.Amount{Currency: "USD", Amount: 500}, "")
	if err != nil {
		t.Fatalf("AcquireSignLease(h4): %v", err)
	}
	if err := store.AttachLeaseReference(ctx, h4, leaseH4, "ref_h4"); err != nil {
		t.Fatalf("AttachLeaseReference(h4): %v", err)
	}

	// Advance time past h3 and h4 expiry: h3 expires and is unlinked, h4 remains active because it is StatusInFlight.
	later := now.Add(15 * time.Minute)
	summaries, err := store.ListActive(ctx, later)
	if err != nil {
		t.Fatalf("ListActive(later): %v", err)
	}
	gotLater := make([]agent.MandateHandleID, len(summaries))
	for i, s := range summaries {
		gotLater[i] = s.ID
	}
	if !slices.Equal(gotLater, []agent.MandateHandleID{h1, h4, h5}) {
		t.Fatalf("after h3 expiry, ListActive = %v, want [h1 h4 h5]", gotLater)
	}
	if summaries[1].Status != agent.StatusInFlight || !summaries[1].InFlight {
		t.Fatalf("h4 summary = %+v, want StatusInFlight with InFlight=true", summaries[1])
	}
	if rec, err := store.Get(ctx, h3); err != nil || rec.Status != agent.StatusExpired {
		t.Fatalf("Get(h3) = (%v, %v), want StatusExpired", rec, err)
	}

	// Rejection receipt on h4 at `later` transitions StatusInFlight -> StatusActive -> StatusExpired and unlinks it.
	if err := store.RecordReceipt(ctx, h4, false, "ref_h4", later); err != nil {
		t.Fatalf("RecordReceipt(h4, false): %v", err)
	}
	if got := activeIDs(later); !slices.Equal(got, []agent.MandateHandleID{h1, h5}) {
		t.Fatalf("after h4 rejection+expiry, ListActive = %v, want [h1 h5]", got)
	}

	// Idempotent revokes on active, already-revoked, expired, and exhausted handles.
	for _, id := range []agent.MandateHandleID{h1, h1, hTerm, h2, h3, h5, h5} {
		if err := store.Revoke(ctx, id); err != nil {
			t.Fatalf("Revoke(%s): %v", id, err)
		}
	}
	if got := activeIDs(later); len(got) != 0 {
		t.Fatalf("after revoking all, ListActive = %v, want empty", got)
	}
}

func TestMemoryMandateStoreRevokedInFlightNonOneShotSuccessRelinks(t *testing.T) {
	ctx := t.Context()
	store := agent.NewMemoryMandateStore()
	now := time.Date(2026, 7, 5, 12, 0, 0, 0, time.UTC)

	id, err := store.Register(ctx, agent.StoredMandate{
		ID:        "h_relink",
		Kind:      agent.KindOpenPayment,
		RawToken:  "hdr.pay.sig~",
		OneShot:   false,
		ExpiresAt: now.Add(time.Hour),
		CreatedAt: now,
	})
	if err != nil {
		t.Fatalf("Register: %v", err)
	}

	leaseID, err := store.AcquireSignLease(ctx, id, now, mandate.Amount{Currency: "USD", Amount: 250}, "")
	if err != nil {
		t.Fatalf("AcquireSignLease: %v", err)
	}
	if err := store.AttachLeaseReference(ctx, id, leaseID, "ref_relink"); err != nil {
		t.Fatalf("AttachLeaseReference: %v", err)
	}
	// Revoke while in flight unlinks from active list.
	if err := store.Revoke(ctx, id); err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	if got, err := store.ListActive(ctx, now); err != nil || len(got) != 0 {
		t.Fatalf("ListActive after Revoke = (%v, %v), want empty", got, err)
	}

	// Success receipt on non-one-shot handle sets StatusActive without expiring -> must re-link into active list.
	if err := store.RecordReceipt(ctx, id, true, "ref_relink", now); err != nil {
		t.Fatalf("RecordReceipt: %v", err)
	}
	got, err := store.ListActive(ctx, now)
	if err != nil {
		t.Fatalf("ListActive after RecordReceipt: %v", err)
	}
	if len(got) != 1 || got[0].ID != id || got[0].Status != agent.StatusActive {
		t.Fatalf("ListActive after re-link = %+v, want [%s StatusActive]", got, id)
	}
}

func TestMemoryMandateStoreListActiveCapacityBoundedByActiveCount(t *testing.T) {
	ctx := t.Context()
	store := agent.NewMemoryMandateStore()
	now := time.Date(2026, 7, 5, 12, 0, 0, 0, time.UTC)

	const (
		historicalCount = 2000
		activeCount     = 5
	)
	for i := range historicalCount {
		id, err := store.Register(ctx, agent.StoredMandate{
			ID:        agent.MandateHandleID(fmt.Sprintf("hist_%d", i)),
			Kind:      agent.KindOpenCheckout,
			RawToken:  "hdr.pay.sig~",
			OneShot:   true,
			ExpiresAt: now.Add(time.Hour),
			CreatedAt: now,
		})
		if err != nil {
			t.Fatalf("Register historical(%d): %v", i, err)
		}
		if err := store.Revoke(ctx, id); err != nil {
			t.Fatalf("Revoke(%s): %v", id, err)
		}
	}

	wantIDs := make([]agent.MandateHandleID, activeCount)
	for i := range activeCount {
		id, err := store.Register(ctx, agent.StoredMandate{
			ID:        agent.MandateHandleID(fmt.Sprintf("act_%d", i)),
			Kind:      agent.KindOpenPayment,
			RawToken:  "hdr.pay.sig~",
			OneShot:   false,
			ExpiresAt: now.Add(time.Hour),
			CreatedAt: now,
		})
		if err != nil {
			t.Fatalf("Register active(%d): %v", i, err)
		}
		wantIDs[i] = id
	}

	// Fast path (RLock): slice capacity must be O(N_active), not O(N_total).
	got, err := store.ListActive(ctx, now)
	if err != nil {
		t.Fatalf("ListActive(fast): %v", err)
	}
	if len(got) != activeCount {
		t.Fatalf("len(ListActive) = %d, want %d", len(got), activeCount)
	}
	if cap(got) != activeCount {
		t.Fatalf("cap(ListActive) = %d, want %d (O(N_active))", cap(got), activeCount)
	}
	for i, s := range got {
		if s.ID != wantIDs[i] {
			t.Fatalf("got[%d].ID = %s, want %s", i, s.ID, wantIDs[i])
		}
	}

	// Expiry path (Lock): add one expiring handle and verify cap(got) stays bounded by active count before expiry.
	if _, err := store.Register(ctx, agent.StoredMandate{
		ID:        "exp_soon",
		Kind:      agent.KindOpenCheckout,
		RawToken:  "hdr.pay.sig~",
		OneShot:   true,
		ExpiresAt: now.Add(-time.Second),
		CreatedAt: now.Add(-time.Minute),
	}); err != nil {
		t.Fatalf("Register expiring: %v", err)
	}
	gotExp, err := store.ListActive(ctx, now)
	if err != nil {
		t.Fatalf("ListActive(expiry): %v", err)
	}
	if len(gotExp) != activeCount {
		t.Fatalf("len(ListActive expiry) = %d, want %d", len(gotExp), activeCount)
	}
	if cap(gotExp) != activeCount+1 {
		t.Fatalf("cap(ListActive expiry) = %d, want %d (O(N_active))", cap(gotExp), activeCount+1)
	}
}

func TestMemoryMandateStoreWithOptions(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	fixedNow := time.Date(2026, 8, 1, 9, 0, 0, 0, time.UTC)

	store := agent.NewMemoryMandateStoreWithOptions(
		agent.WithMaxMandateEntries(2),
		agent.WithMaxUsedPeriods(1),
		agent.WithClock(func() time.Time { return fixedNow }),
	)

	id1, err := store.Register(ctx, agent.StoredMandate{
		Kind:      agent.KindOpenPayment,
		RawToken:  "hdr.pay.1~",
		ExpiresAt: fixedNow.Add(time.Hour),
	})
	if err != nil {
		t.Fatalf("Register(1): %v", err)
	}
	got1, err := store.Get(ctx, id1)
	if err != nil {
		t.Fatalf("Get(1): %v", err)
	}
	if !got1.CreatedAt.Equal(fixedNow) {
		t.Fatalf("CreatedAt = %v, want %v", got1.CreatedAt, fixedNow)
	}

	if _, err := store.Register(ctx, agent.StoredMandate{
		Kind:      agent.KindOpenPayment,
		RawToken:  "hdr.pay.2~",
		ExpiresAt: fixedNow.Add(time.Hour),
	}); err != nil {
		t.Fatalf("Register(2): %v", err)
	}
	if _, err := store.Register(ctx, agent.StoredMandate{
		Kind:      agent.KindOpenPayment,
		RawToken:  "hdr.pay.3~",
		ExpiresAt: fixedNow.Add(time.Hour),
	}); !errors.Is(err, agent.ErrInvalidHandle) {
		t.Fatalf("Register(3) err = %v, want ErrInvalidHandle (capacity reached)", err)
	}

	// Verify WithMaxUsedPeriods(1) allows first period commit and rejects second period key.
	lease1, err := store.AcquireSignLease(ctx, id1, time.Time{}, mandate.Amount{Currency: "USD", Amount: 100}, "2026-08-01")
	if err != nil {
		t.Fatalf("AcquireSignLease(p1): %v", err)
	}
	if err := store.AttachLeaseReference(ctx, id1, lease1, "ref_p1"); err != nil {
		t.Fatalf("AttachLeaseReference(p1): %v", err)
	}
	if err := store.RecordReceipt(ctx, id1, true, "ref_p1", time.Time{}); err != nil {
		t.Fatalf("RecordReceipt(p1): %v", err)
	}
	gotAfter, err := store.Get(ctx, id1)
	if err != nil {
		t.Fatalf("Get(after): %v", err)
	}
	if gotAfter.Usage.LastUsedAt == nil || !gotAfter.Usage.LastUsedAt.Equal(fixedNow) {
		t.Fatalf("LastUsedAt = %v, want %v", gotAfter.Usage.LastUsedAt, fixedNow)
	}
	if _, err := store.AcquireSignLease(ctx, id1, fixedNow, mandate.Amount{Currency: "USD", Amount: 100}, "2026-08-02"); !errors.Is(err, agent.ErrInvalidHandle) {
		t.Fatalf("AcquireSignLease(p2) err = %v, want ErrInvalidHandle (period capacity reached)", err)
	}
}
