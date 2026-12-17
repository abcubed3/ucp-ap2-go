package agent_test

import (
	"errors"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ap2/agent"
	"github.com/abcubed3/ucp-ap2-go/ap2/mandate"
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
