package agent_test

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"ap2.abcubed3.dev/agent"
	"ap2.abcubed3.dev/mandate"
)

func TestMemoryMandateStoreReclaimExpiredBoundaries(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	base := time.Date(2026, 9, 1, 12, 0, 0, 0, time.UTC)
	var clockNanos atomic.Int64
	clockNanos.Store(base.UnixNano())
	clock := func() time.Time { return time.Unix(0, clockNanos.Load()).UTC() }

	store := agent.NewMemoryMandateStoreWithOptions(
		agent.WithClock(clock),
		agent.WithTerminalRetentionTTL(time.Hour),
	)

	// Active handle expiring at base + 5m.
	expID, err := store.Register(ctx, agent.StoredMandate{
		Kind:      agent.KindOpenPayment,
		RawToken:  "tok.exp~",
		ExpiresAt: base.Add(5 * time.Minute),
	})
	if err != nil {
		t.Fatalf("Register(exp): %v", err)
	}
	// In-flight handle with same ExpiresAt (must NOT be expired or evicted).
	inFlightID, err := store.Register(ctx, agent.StoredMandate{
		Kind:      agent.KindOpenPayment,
		RawToken:  "tok.inflight~",
		ExpiresAt: base.Add(5 * time.Minute),
	})
	if err != nil {
		t.Fatalf("Register(inFlight): %v", err)
	}
	if _, err := store.AcquireSignLease(ctx, inFlightID, base, mandate.Amount{Currency: "USD", Amount: 100}, ""); err != nil {
		t.Fatalf("AcquireSignLease: %v", err)
	}
	// Revoked handle at base.
	revID, err := store.Register(ctx, agent.StoredMandate{
		Kind:      agent.KindOpenPayment,
		RawToken:  "tok.rev~",
		ExpiresAt: base.Add(10 * time.Hour),
	})
	if err != nil {
		t.Fatalf("Register(rev): %v", err)
	}
	if err := store.Revoke(ctx, revID); err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	// OneShot exhausted handle at base + 2m.
	exhID, err := store.Register(ctx, agent.StoredMandate{
		Kind:      agent.KindOpenCheckout,
		RawToken:  "tok.exh~",
		OneShot:   true,
		ExpiresAt: base.Add(10 * time.Hour),
	})
	if err != nil {
		t.Fatalf("Register(exh): %v", err)
	}
	leaseID, err := store.AcquireSignLease(ctx, exhID, base, mandate.Amount{Currency: "USD", Amount: 50}, "")
	if err != nil {
		t.Fatalf("AcquireSignLease(exh): %v", err)
	}
	if err := store.AttachLeaseReference(ctx, exhID, leaseID, "ref_exh"); err != nil {
		t.Fatalf("AttachLeaseReference(exh): %v", err)
	}
	if err := store.RecordReceipt(ctx, exhID, true, "ref_exh", base.Add(2*time.Minute)); err != nil {
		t.Fatalf("RecordReceipt(exh): %v", err)
	}

	// Before expiry (4m59s): nothing reclaimed.
	n, err := store.ReclaimExpired(ctx, base.Add(4*time.Minute+59*time.Second))
	if err != nil || n != 0 {
		t.Fatalf("ReclaimExpired(before expiry) = (%d, %v), want (0, nil)", n, err)
	}

	// At expiry (5m): expID transitions to StatusExpired, retained until 1h5m.
	n, err = store.ReclaimExpired(ctx, base.Add(5*time.Minute))
	if err != nil || n != 1 {
		t.Fatalf("ReclaimExpired(at expiry) = (%d, %v), want (1, nil)", n, err)
	}
	gotExp, err := store.Get(ctx, expID)
	if err != nil || gotExp.Status != agent.StatusExpired {
		t.Fatalf("Get(expID) = (%+v, %v), want StatusExpired", gotExp, err)
	}

	// At base + 1h: revID evicted; exhID (1h2m) and expID (1h5m) still retained.
	n, err = store.ReclaimExpired(ctx, base.Add(time.Hour))
	if err != nil || n != 1 {
		t.Fatalf("ReclaimExpired(1h) = (%d, %v), want (1, nil)", n, err)
	}
	if _, err := store.Get(ctx, revID); !errors.Is(err, agent.ErrHandleNotFound) {
		t.Fatalf("Get(revID) err = %v, want ErrHandleNotFound", err)
	}
	if _, err := store.Get(ctx, exhID); err != nil {
		t.Fatalf("Get(exhID before retention): %v", err)
	}
	if _, err := store.Get(ctx, expID); err != nil {
		t.Fatalf("Get(expID before retention): %v", err)
	}

	// At base + 1h5m: both exhID and expID evicted; inFlightID still preserved!
	n, err = store.ReclaimExpired(ctx, base.Add(time.Hour+5*time.Minute))
	if err != nil || n != 2 {
		t.Fatalf("ReclaimExpired(1h5m) = (%d, %v), want (2, nil)", n, err)
	}
	if _, err := store.Get(ctx, exhID); !errors.Is(err, agent.ErrHandleNotFound) {
		t.Fatalf("Get(exhID) err = %v, want ErrHandleNotFound", err)
	}
	if _, err := store.Get(ctx, expID); !errors.Is(err, agent.ErrHandleNotFound) {
		t.Fatalf("Get(expID) err = %v, want ErrHandleNotFound", err)
	}
	gotIF, err := store.Get(ctx, inFlightID)
	if err != nil || gotIF.Status != agent.StatusInFlight {
		t.Fatalf("Get(inFlightID) = (%+v, %v), want StatusInFlight preserved", gotIF, err)
	}
}

func TestMemoryMandateStoreRegisterSyncFallback(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	base := time.Date(2026, 9, 1, 12, 0, 0, 0, time.UTC)
	var clockNanos atomic.Int64
	clockNanos.Store(base.UnixNano())
	clock := func() time.Time { return time.Unix(0, clockNanos.Load()).UTC() }

	store := agent.NewMemoryMandateStoreWithOptions(
		agent.WithMaxMandateEntries(2),
		agent.WithClock(clock),
		agent.WithTerminalRetentionTTL(10*time.Minute),
	)

	id1, err := store.Register(ctx, agent.StoredMandate{
		Kind:      agent.KindOpenPayment,
		RawToken:  "tok.1~",
		ExpiresAt: base.Add(2 * time.Minute),
	})
	if err != nil {
		t.Fatalf("Register(1): %v", err)
	}
	id2, err := store.Register(ctx, agent.StoredMandate{
		Kind:      agent.KindOpenPayment,
		RawToken:  "tok.2~",
		ExpiresAt: base.Add(2 * time.Hour),
	})
	if err != nil {
		t.Fatalf("Register(2): %v", err)
	}

	// At capacity with both active: Register fails closed.
	if _, err := store.Register(ctx, agent.StoredMandate{
		Kind:      agent.KindOpenPayment,
		RawToken:  "tok.3~",
		ExpiresAt: base.Add(2 * time.Hour),
	}); !errors.Is(err, agent.ErrInvalidHandle) {
		t.Fatalf("Register(full active) err = %v, want ErrInvalidHandle", err)
	}

	// Past id1 expiry (5m), within retention TTL (12m): Register still fails closed.
	clockNanos.Store(base.Add(5 * time.Minute).UnixNano())
	if _, err := store.Register(ctx, agent.StoredMandate{
		Kind:      agent.KindOpenPayment,
		RawToken:  "tok.3~",
		ExpiresAt: base.Add(2 * time.Hour),
	}); !errors.Is(err, agent.ErrInvalidHandle) {
		t.Fatalf("Register(full within retention) err = %v, want ErrInvalidHandle", err)
	}

	// Past id1 retention TTL (15m): Register synchronously reclaims id1 and succeeds!
	clockNanos.Store(base.Add(15 * time.Minute).UnixNano())
	if _, err := store.Register(ctx, agent.StoredMandate{
		Kind:      agent.KindOpenPayment,
		RawToken:  "tok.3~",
		ExpiresAt: base.Add(2 * time.Hour),
	}); err != nil {
		t.Fatalf("Register(after retention fallback): %v", err)
	}
	if _, err := store.Get(ctx, id1); !errors.Is(err, agent.ErrHandleNotFound) {
		t.Fatalf("expected id1 to be evicted, got err=%v", err)
	}
	if _, err := store.Get(ctx, id2); err != nil {
		t.Fatalf("expected active id2 to remain, got err=%v", err)
	}
}

func TestMemoryMandateStoreBackgroundSweeper(t *testing.T) {
	t.Parallel()

	t.Run("WithSweepInterval and Close", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctx := t.Context()
			base := time.Now().UTC()

			store := agent.NewMemoryMandateStoreWithOptions(
				agent.WithTerminalRetentionTTL(2*time.Second),
				agent.WithSweepInterval(500*time.Millisecond),
			)
			defer func() { _ = store.Close() }()

			id, err := store.Register(ctx, agent.StoredMandate{
				Kind:      agent.KindOpenPayment,
				RawToken:  "tok.sw~",
				ExpiresAt: base.Add(time.Second),
			})
			if err != nil {
				t.Fatalf("Register: %v", err)
			}

			// Advance fake time past expiry (1s) + retention (2s) + sweep interval (0.5s) without any write traffic.
			time.Sleep(4 * time.Second)
			synctest.Wait()

			if _, err := store.Get(ctx, id); !errors.Is(err, agent.ErrHandleNotFound) {
				t.Fatalf("expected background sweeper to evict expired handle, got err=%v", err)
			}

			if err := store.Close(); err != nil {
				t.Fatalf("Close(1): %v", err)
			}
			if err := store.Close(); err != nil {
				t.Fatalf("Close(2): %v", err)
			}
		})
	})

	t.Run("StartSweeper exits on context cancellation", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			sweepCtx, cancel := context.WithCancel(t.Context())
			base := time.Now().UTC()

			store := agent.NewMemoryMandateStoreWithOptions(
				agent.WithTerminalRetentionTTL(time.Second),
			)
			store.StartSweeper(sweepCtx, 200*time.Millisecond)

			id, err := store.Register(t.Context(), agent.StoredMandate{
				Kind:      agent.KindOpenPayment,
				RawToken:  "tok.swctx~",
				ExpiresAt: base.Add(200 * time.Millisecond),
			})
			if err != nil {
				t.Fatalf("Register: %v", err)
			}

			time.Sleep(2 * time.Second)
			synctest.Wait()

			if _, err := store.Get(t.Context(), id); !errors.Is(err, agent.ErrHandleNotFound) {
				t.Fatalf("expected StartSweeper to evict expired handle, got err=%v", err)
			}
			cancel()
			synctest.Wait()
		})
	})
}
