package agent_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"ap2.abcubed3.dev/agent"
	"ap2.abcubed3.dev/mandate"
	"ap2.abcubed3.dev/receipt"
	"ap2.abcubed3.dev/vdc"
	"ap2.abcubed3.dev/verify"
)

// countingExtendedMandateStore wraps *agent.MemoryMandateStore while exposing
// both MandateStore and SignLeaseUsageStore and recording every SPI call.
type countingExtendedMandateStore struct {
	inner           *agent.MemoryMandateStore
	mu              sync.Mutex
	calls           []string
	beforeLeaseHook func()
}

var (
	_ agent.MandateStore        = (*countingExtendedMandateStore)(nil)
	_ agent.SignLeaseUsageStore = (*countingExtendedMandateStore)(nil)
)

func (s *countingExtendedMandateStore) record(name string) {
	s.mu.Lock()
	s.calls = append(s.calls, name)
	s.mu.Unlock()
}

func (s *countingExtendedMandateStore) snapshotCalls() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.calls)
}

func (s *countingExtendedMandateStore) resetCalls() {
	s.mu.Lock()
	s.calls = nil
	s.mu.Unlock()
}

func (s *countingExtendedMandateStore) Register(ctx context.Context, entry agent.StoredMandate) (agent.MandateHandleID, error) {
	s.record("Register")
	return s.inner.Register(ctx, entry)
}

func (s *countingExtendedMandateStore) Get(ctx context.Context, id agent.MandateHandleID) (*agent.StoredMandate, error) {
	s.record("Get")
	return s.inner.Get(ctx, id)
}

func (s *countingExtendedMandateStore) ListActive(ctx context.Context, now time.Time) ([]agent.HandleSummary, error) {
	s.record("ListActive")
	return s.inner.ListActive(ctx, now)
}

func (s *countingExtendedMandateStore) Revoke(ctx context.Context, id agent.MandateHandleID) error {
	s.record("Revoke")
	return s.inner.Revoke(ctx, id)
}

func (s *countingExtendedMandateStore) AcquireSignLease(ctx context.Context, id agent.MandateHandleID, now time.Time, amount mandate.Amount, periodKey string) (string, error) {
	s.record("AcquireSignLease")
	return s.inner.AcquireSignLease(ctx, id, now, amount, periodKey)
}

func (s *countingExtendedMandateStore) AcquireSignLeaseWithUsage(ctx context.Context, id agent.MandateHandleID, now time.Time, amount mandate.Amount, periodKey string) (string, agent.UsageStats, error) {
	if s.beforeLeaseHook != nil {
		hook := s.beforeLeaseHook
		s.beforeLeaseHook = nil
		hook()
	}
	s.record("AcquireSignLeaseWithUsage")
	return s.inner.AcquireSignLeaseWithUsage(ctx, id, now, amount, periodKey)
}

func (s *countingExtendedMandateStore) AttachLeaseReference(ctx context.Context, id agent.MandateHandleID, leaseID, closedReference string) error {
	s.record("AttachLeaseReference")
	return s.inner.AttachLeaseReference(ctx, id, leaseID, closedReference)
}

func (s *countingExtendedMandateStore) ReleaseLeaseOnSignError(ctx context.Context, id agent.MandateHandleID, leaseID string) error {
	s.record("ReleaseLeaseOnSignError")
	return s.inner.ReleaseLeaseOnSignError(ctx, id, leaseID)
}

func (s *countingExtendedMandateStore) RecordReceipt(ctx context.Context, id agent.MandateHandleID, isSuccess bool, closedReference string, now time.Time) error {
	s.record("RecordReceipt")
	return s.inner.RecordReceipt(ctx, id, isSuccess, closedReference, now)
}

func (s *countingExtendedMandateStore) ConfirmNotExecuted(ctx context.Context, id agent.MandateHandleID, reason string) error {
	s.record("ConfirmNotExecuted")
	return s.inner.ConfirmNotExecuted(ctx, id, reason)
}

// countingLegacyMandateStore implements ONLY MandateStore (hiding SignLeaseUsageStore)
// to verify backwards-compatible fallback behavior.
type countingLegacyMandateStore struct {
	inner           *agent.MemoryMandateStore
	mu              sync.Mutex
	calls           []string
	beforeLeaseHook func()
}

var _ agent.MandateStore = (*countingLegacyMandateStore)(nil)

func (s *countingLegacyMandateStore) record(name string) {
	s.mu.Lock()
	s.calls = append(s.calls, name)
	s.mu.Unlock()
}

func (s *countingLegacyMandateStore) snapshotCalls() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.calls)
}

func (s *countingLegacyMandateStore) resetCalls() {
	s.mu.Lock()
	s.calls = nil
	s.mu.Unlock()
}

func (s *countingLegacyMandateStore) Register(ctx context.Context, entry agent.StoredMandate) (agent.MandateHandleID, error) {
	s.record("Register")
	return s.inner.Register(ctx, entry)
}

func (s *countingLegacyMandateStore) Get(ctx context.Context, id agent.MandateHandleID) (*agent.StoredMandate, error) {
	s.record("Get")
	return s.inner.Get(ctx, id)
}

func (s *countingLegacyMandateStore) ListActive(ctx context.Context, now time.Time) ([]agent.HandleSummary, error) {
	s.record("ListActive")
	return s.inner.ListActive(ctx, now)
}

func (s *countingLegacyMandateStore) Revoke(ctx context.Context, id agent.MandateHandleID) error {
	s.record("Revoke")
	return s.inner.Revoke(ctx, id)
}

func (s *countingLegacyMandateStore) AcquireSignLease(ctx context.Context, id agent.MandateHandleID, now time.Time, amount mandate.Amount, periodKey string) (string, error) {
	if s.beforeLeaseHook != nil {
		hook := s.beforeLeaseHook
		s.beforeLeaseHook = nil
		hook()
	}
	s.record("AcquireSignLease")
	return s.inner.AcquireSignLease(ctx, id, now, amount, periodKey)
}

func (s *countingLegacyMandateStore) AttachLeaseReference(ctx context.Context, id agent.MandateHandleID, leaseID, closedReference string) error {
	s.record("AttachLeaseReference")
	return s.inner.AttachLeaseReference(ctx, id, leaseID, closedReference)
}

func (s *countingLegacyMandateStore) ReleaseLeaseOnSignError(ctx context.Context, id agent.MandateHandleID, leaseID string) error {
	s.record("ReleaseLeaseOnSignError")
	return s.inner.ReleaseLeaseOnSignError(ctx, id, leaseID)
}

func (s *countingLegacyMandateStore) RecordReceipt(ctx context.Context, id agent.MandateHandleID, isSuccess bool, closedReference string, now time.Time) error {
	s.record("RecordReceipt")
	return s.inner.RecordReceipt(ctx, id, isSuccess, closedReference, now)
}

func (s *countingLegacyMandateStore) ConfirmNotExecuted(ctx context.Context, id agent.MandateHandleID, reason string) error {
	s.record("ConfirmNotExecuted")
	return s.inner.ConfirmNotExecuted(ctx, id, reason)
}

func newTestPaymentSignerAndHandle(t *testing.T, store agent.MandateStore, now time.Time, budgetMax int64) (*agent.MandateSigner, agent.MandateHandleID) {
	t.Helper()
	userPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(user): %v", err)
	}
	agentPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(agent): %v", err)
	}
	agentJWK, err := vdc.JWKFromPublicKey(&agentPriv.PublicKey)
	if err != nil {
		t.Fatalf("JWKFromPublicKey: %v", err)
	}

	signer, err := agent.NewMandateSigner(agent.MandateSignerConfig{
		Signer: agentPriv,
		KeyID:  "agent-ext",
		Store:  store,
		Clock:  func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewMandateSigner: %v", err)
	}

	op, err := mandate.NewOpenPaymentMandateV2Builder().
		CNF(map[string]any{"jwk": agentJWK}).
		AddConstraint(mandate.PaymentReferenceConstraint{ConditionalTransactionID: "oc_ext_hash"}).
		AddConstraint(mandate.PaymentAmountRangeConstraint{Currency: "USD", Max: budgetMax}).
		AddConstraint(mandate.PaymentBudgetConstraint{Currency: "USD", Max: budgetMax}).
		AddConstraint(mandate.PaymentAgentRecurrenceConstraint{Frequency: mandate.FrequencyOnDemand}).
		IssuedAt(now.Unix()).
		ExpiresAt(now.Add(24 * time.Hour).Unix()).
		Build()
	if err != nil {
		t.Fatalf("OpenPayment Build: %v", err)
	}
	opTok, err := vdc.IssueOpenPaymentMandateV2(userPriv, op, vdc.MandateIssueOptions{})
	if err != nil {
		t.Fatalf("IssueOpenPaymentMandateV2: %v", err)
	}
	handle, err := signer.RegisterOpenPayment(t.Context(), opTok)
	if err != nil {
		t.Fatalf("RegisterOpenPayment: %v", err)
	}
	return signer, handle
}

func TestSignClosedPaymentStoreCallCounts(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 7, 5, 12, 0, 0, 0, time.UTC)

	t.Run("extended store executes 3 calls on success", func(t *testing.T) {
		t.Parallel()
		store := &countingExtendedMandateStore{inner: agent.NewMemoryMandateStore()}
		signer, handle := newTestPaymentSignerAndHandle(t, store, now, 2000)
		store.resetCalls()

		_, err := signer.SignClosedPayment(t.Context(), handle, agent.SignPaymentInput{
			Payee:              mandate.Merchant{ID: "merch_1", Name: "Acme"},
			PaymentAmount:      mandate.Amount{Currency: "USD", Amount: 1000},
			PaymentInstrument:  mandate.PaymentInstrument{ID: "pm_1", Type: "card"},
			TransactionID:      "txn_1",
			OpenCheckoutSDHash: "oc_ext_hash",
			Audience:           "https://proc.example",
			Nonce:              "n_1",
		})
		if err != nil {
			t.Fatalf("SignClosedPayment: %v", err)
		}
		want := []string{"Get", "AcquireSignLeaseWithUsage", "AttachLeaseReference"}
		got := store.snapshotCalls()
		if !slices.Equal(got, want) {
			t.Fatalf("extended store calls = %v, want %v", got, want)
		}
	})

	t.Run("legacy store falls back to 4 calls on success", func(t *testing.T) {
		t.Parallel()
		store := &countingLegacyMandateStore{inner: agent.NewMemoryMandateStore()}
		if _, ok := any(store).(agent.SignLeaseUsageStore); ok {
			t.Fatalf("legacy wrapper unexpectedly implements SignLeaseUsageStore")
		}
		signer, handle := newTestPaymentSignerAndHandle(t, store, now, 2000)
		store.resetCalls()

		_, err := signer.SignClosedPayment(t.Context(), handle, agent.SignPaymentInput{
			Payee:              mandate.Merchant{ID: "merch_1", Name: "Acme"},
			PaymentAmount:      mandate.Amount{Currency: "USD", Amount: 1000},
			PaymentInstrument:  mandate.PaymentInstrument{ID: "pm_1", Type: "card"},
			TransactionID:      "txn_1",
			OpenCheckoutSDHash: "oc_ext_hash",
			Audience:           "https://proc.example",
			Nonce:              "n_1",
		})
		if err != nil {
			t.Fatalf("SignClosedPayment: %v", err)
		}
		want := []string{"Get", "AcquireSignLease", "Get", "AttachLeaseReference"}
		got := store.snapshotCalls()
		if !slices.Equal(got, want) {
			t.Fatalf("legacy store calls = %v, want %v", got, want)
		}
	})

	t.Run("invalid request still fails fast in 1 read-only Get call", func(t *testing.T) {
		t.Parallel()
		store := &countingExtendedMandateStore{inner: agent.NewMemoryMandateStore()}
		signer, handle := newTestPaymentSignerAndHandle(t, store, now, 2000)
		store.resetCalls()

		_, err := signer.SignClosedPayment(t.Context(), handle, agent.SignPaymentInput{
			Payee:              mandate.Merchant{ID: "merch_1", Name: "Acme"},
			PaymentAmount:      mandate.Amount{Currency: "USD", Amount: 5000},
			PaymentInstrument:  mandate.PaymentInstrument{ID: "pm_1", Type: "card"},
			TransactionID:      "txn_bad",
			OpenCheckoutSDHash: "oc_ext_hash",
			Audience:           "https://proc.example",
			Nonce:              "n_bad",
		})
		var escErr *agent.EscalationRequiredError
		if !errors.As(err, &escErr) || !errors.Is(err, verify.ErrUnresolvedConstraint) {
			t.Fatalf("expected *EscalationRequiredError wrapping ErrUnresolvedConstraint, got %v", err)
		}
		want := []string{"Get"}
		got := store.snapshotCalls()
		if !slices.Equal(got, want) {
			t.Fatalf("fail-fast store calls = %v, want %v", got, want)
		}
	})
}

func TestSignClosedPaymentTOCTOUConcurrentRecordReceipt(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 7, 5, 12, 0, 0, 0, time.UTC)

	for _, mode := range []string{"extended", "legacy"} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			ctx := t.Context()
			inner := agent.NewMemoryMandateStore()
			var (
				store       agent.MandateStore
				setHook     func(func())
				getCalls    func() []string
				resetCalls  func()
				expectCalls []string
			)
			if mode == "extended" {
				ext := &countingExtendedMandateStore{inner: inner}
				store = ext
				setHook = func(fn func()) { ext.beforeLeaseHook = fn }
				getCalls = ext.snapshotCalls
				resetCalls = ext.resetCalls
				expectCalls = []string{"Get", "AcquireSignLeaseWithUsage", "ReleaseLeaseOnSignError"}
			} else {
				leg := &countingLegacyMandateStore{inner: inner}
				store = leg
				setHook = func(fn func()) { leg.beforeLeaseHook = fn }
				getCalls = leg.snapshotCalls
				resetCalls = leg.resetCalls
				expectCalls = []string{"Get", "AcquireSignLease", "Get", "ReleaseLeaseOnSignError"}
			}

			signer, handle := newTestPaymentSignerAndHandle(t, store, now, 2000)
			resetCalls()

			// Simulate a concurrent RecordReceipt settling $15.00 between the initial Get
			// and AcquireSignLease / AcquireSignLeaseWithUsage.
			setHook(func() {
				done := make(chan error, 1)
				go func() {
					lid, lErr := inner.AcquireSignLease(ctx, handle, now, mandate.Amount{Currency: "USD", Amount: 1500}, "")
					if lErr != nil {
						done <- lErr
						return
					}
					if aErr := inner.AttachLeaseReference(ctx, handle, lid, "concurrent_settled_ref"); aErr != nil {
						done <- aErr
						return
					}
					done <- inner.RecordReceipt(ctx, handle, true, "concurrent_settled_ref", now)
				}()
				if rErr := <-done; rErr != nil {
					t.Errorf("concurrent settlement failed: %v", rErr)
				}
			})

			// Requesting $10.00 passes initial Get (PastSpend=0), then sees post-lock PastSpend=1500
			// (1500+1000=2500 > 2000), must release lease and return EscalationRequiredError.
			_, err := signer.SignClosedPayment(ctx, handle, agent.SignPaymentInput{
				Payee:              mandate.Merchant{ID: "merch_1", Name: "Acme"},
				PaymentAmount:      mandate.Amount{Currency: "USD", Amount: 1000},
				PaymentInstrument:  mandate.PaymentInstrument{ID: "pm_1", Type: "card"},
				TransactionID:      "txn_toctou",
				OpenCheckoutSDHash: "oc_ext_hash",
				Audience:           "https://proc.example",
				Nonce:              "n_toctou",
			})
			var escErr *agent.EscalationRequiredError
			if !errors.As(err, &escErr) || !errors.Is(err, verify.ErrUnresolvedConstraint) {
				t.Fatalf("expected *EscalationRequiredError wrapping ErrUnresolvedConstraint, got %v", err)
			}
			if escErr.Action == nil || escErr.Action.HandleID != handle {
				t.Fatalf("expected EscalationAction for handle %s, got %+v", handle, escErr.Action)
			}
			if got := getCalls(); !slices.Equal(got, expectCalls) {
				t.Fatalf("TOCTOU %s calls = %v, want %v", mode, got, expectCalls)
			}

			// Lease must be cleanly released so a subsequent $5.00 payment within remaining budget succeeds.
			stored, err := inner.Get(ctx, handle)
			if err != nil {
				t.Fatalf("Get after rollback: %v", err)
			}
			if stored.Status != agent.StatusActive || stored.ActiveLease != nil {
				t.Fatalf("expected unlocked StatusActive after rollback, got status=%s lease=%+v", stored.Status, stored.ActiveLease)
			}

			pres, err := signer.SignClosedPayment(ctx, handle, agent.SignPaymentInput{
				Payee:              mandate.Merchant{ID: "merch_1", Name: "Acme"},
				PaymentAmount:      mandate.Amount{Currency: "USD", Amount: 500},
				PaymentInstrument:  mandate.PaymentInstrument{ID: "pm_1", Type: "card"},
				TransactionID:      "txn_within_budget",
				OpenCheckoutSDHash: "oc_ext_hash",
				Audience:           "https://proc.example",
				Nonce:              "n_within_budget",
			})
			if err != nil || pres == nil {
				t.Fatalf("expected follow-up $5.00 payment to succeed, got pres=%+v err=%v", pres, err)
			}
			// Also confirm RecordPaymentReceipt still works cleanly after extended lease acquire.
			procPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				t.Fatalf("GenerateKey(proc): %v", err)
			}
			okRec, err := receipt.IssuePaymentSuccessReceipt(procPriv, "https://proc.example", "pay_ok", "psp_1", "net_1", pres.ChainToken, receipt.WithIssuedAt(now.Unix()))
			if err != nil {
				t.Fatalf("IssuePaymentSuccessReceipt: %v", err)
			}
			if _, _, err := signer.RecordPaymentReceipt(ctx, handle, &procPriv.PublicKey, okRec, nil); err != nil {
				t.Fatalf("RecordPaymentReceipt: %v", err)
			}
		})
	}
}
