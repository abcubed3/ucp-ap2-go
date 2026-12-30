package provider_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ap2.abcubed3.dev/mandate"
	"ap2.abcubed3.dev/provider"
	"ap2.abcubed3.dev/receipt"
	"ap2.abcubed3.dev/vdc"
	"ap2.abcubed3.dev/verify"
)

// countingExtendedTokenStore wraps *provider.MemoryPaymentTokenStore while exposing
// PaymentTokenStore and RecurrencePaymentTokenStore and recording every SPI call.
type countingExtendedTokenStore struct {
	inner             *provider.MemoryPaymentTokenStore
	mu                sync.Mutex
	calls             []string
	beforeReserveHook func()
}

var (
	_ provider.PaymentTokenStore           = (*countingExtendedTokenStore)(nil)
	_ provider.RecurrencePaymentTokenStore = (*countingExtendedTokenStore)(nil)
)

func (s *countingExtendedTokenStore) record(name string) {
	s.mu.Lock()
	s.calls = append(s.calls, name)
	s.mu.Unlock()
}

func (s *countingExtendedTokenStore) snapshotCalls() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.calls)
}

func (s *countingExtendedTokenStore) resetCalls() {
	s.mu.Lock()
	s.calls = nil
	s.mu.Unlock()
}

func (s *countingExtendedTokenStore) Reserve(ctx context.Context, req provider.BudgetReserveRequest, now time.Time) (provider.TokenRecord, error) {
	s.record("Reserve")
	return s.inner.Reserve(ctx, req, now)
}

func (s *countingExtendedTokenStore) ReserveWithRecurrence(ctx context.Context, req provider.BudgetReserveRequest, maxOccurrences *int64, now time.Time) (provider.TokenRecord, error) {
	if s.beforeReserveHook != nil {
		hook := s.beforeReserveHook
		s.beforeReserveHook = nil
		hook()
	}
	s.record("ReserveWithRecurrence")
	return s.inner.ReserveWithRecurrence(ctx, req, maxOccurrences, now)
}

func (s *countingExtendedTokenStore) Commit(ctx context.Context, closedPaymentReference string) (provider.TokenRecord, error) {
	s.record("Commit")
	return s.inner.Commit(ctx, closedPaymentReference)
}

func (s *countingExtendedTokenStore) CommitAt(ctx context.Context, closedPaymentReference string, now time.Time) (provider.TokenRecord, error) {
	s.record("CommitAt")
	return s.inner.CommitAt(ctx, closedPaymentReference, now)
}

func (s *countingExtendedTokenStore) Release(ctx context.Context, closedPaymentReference, reason string) (provider.TokenRecord, error) {
	s.record("Release")
	return s.inner.Release(ctx, closedPaymentReference, reason)
}

func (s *countingExtendedTokenStore) LookupByTokenID(ctx context.Context, tokenID string) (provider.TokenRecord, bool, error) {
	s.record("LookupByTokenID")
	return s.inner.LookupByTokenID(ctx, tokenID)
}

func (s *countingExtendedTokenStore) HasReference(closedPaymentReference string) bool {
	s.record("HasReference")
	return s.inner.HasReference(closedPaymentReference)
}

func (s *countingExtendedTokenStore) CommittedAndReservedSpend(ctx context.Context, budgetKey string) (int64, int64, *time.Time, error) {
	s.record("CommittedAndReservedSpend")
	return s.inner.CommittedAndReservedSpend(ctx, budgetKey)
}

// countingLegacyTokenStore implements ONLY PaymentTokenStore (hiding RecurrencePaymentTokenStore)
// to verify backwards-compatible fallback behavior.
type countingLegacyTokenStore struct {
	inner             *provider.MemoryPaymentTokenStore
	mu                sync.Mutex
	calls             []string
	beforeReserveHook func()
}

var _ provider.PaymentTokenStore = (*countingLegacyTokenStore)(nil)

func (s *countingLegacyTokenStore) record(name string) {
	s.mu.Lock()
	s.calls = append(s.calls, name)
	s.mu.Unlock()
}

func (s *countingLegacyTokenStore) snapshotCalls() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.calls)
}

func (s *countingLegacyTokenStore) resetCalls() {
	s.mu.Lock()
	s.calls = nil
	s.mu.Unlock()
}

func (s *countingLegacyTokenStore) Reserve(ctx context.Context, req provider.BudgetReserveRequest, now time.Time) (provider.TokenRecord, error) {
	if s.beforeReserveHook != nil {
		hook := s.beforeReserveHook
		s.beforeReserveHook = nil
		hook()
	}
	s.record("Reserve")
	return s.inner.Reserve(ctx, req, now)
}

func (s *countingLegacyTokenStore) Commit(ctx context.Context, closedPaymentReference string) (provider.TokenRecord, error) {
	s.record("Commit")
	return s.inner.Commit(ctx, closedPaymentReference)
}

func (s *countingLegacyTokenStore) Release(ctx context.Context, closedPaymentReference, reason string) (provider.TokenRecord, error) {
	s.record("Release")
	return s.inner.Release(ctx, closedPaymentReference, reason)
}

func (s *countingLegacyTokenStore) LookupByTokenID(ctx context.Context, tokenID string) (provider.TokenRecord, bool, error) {
	s.record("LookupByTokenID")
	return s.inner.LookupByTokenID(ctx, tokenID)
}

func (s *countingLegacyTokenStore) HasReference(closedPaymentReference string) bool {
	s.record("HasReference")
	return s.inner.HasReference(closedPaymentReference)
}

func (s *countingLegacyTokenStore) CommittedAndReservedSpend(ctx context.Context, budgetKey string) (int64, int64, *time.Time, error) {
	s.record("CommittedAndReservedSpend")
	return s.inner.CommittedAndReservedSpend(ctx, budgetKey)
}

type recurringTestFixture struct {
	cp     *provider.CredentialProvider
	cpPub  *ecdsa.PublicKey
	chains []string
}

func newRecurringProviderFixture(t *testing.T, store provider.PaymentTokenStore, now time.Time, maxOcc int64, numChains int) recurringTestFixture {
	t.Helper()
	userPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(user): %v", err)
	}
	agentPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(agent): %v", err)
	}
	cpPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(cp): %v", err)
	}
	agentJWK, err := vdc.JWKFromPublicKey(&agentPriv.PublicKey)
	if err != nil {
		t.Fatalf("JWKFromPublicKey: %v", err)
	}

	cp, err := provider.NewCredentialProvider(provider.CredentialProviderConfig{
		Issuer: "https://cp.example",
		Signer: cpPriv,
		KeyID:  "cp-ext",
		Store:  store,
		Clock:  func() time.Time { return now },
		ChainVerifyBase: verify.ChainVerifyOptions{
			RootKey:                      &userPriv.PublicKey,
			AllowMissingExpectedAudNonce: true,
		},
	})
	if err != nil {
		t.Fatalf("NewCredentialProvider: %v", err)
	}

	op, err := mandate.NewOpenPaymentMandateV2Builder().
		CNF(map[string]any{"jwk": agentJWK}).
		AddConstraint(mandate.PaymentReferenceConstraint{ConditionalTransactionID: "oc_rec_ext"}).
		AddConstraint(mandate.PaymentAmountRangeConstraint{Currency: "USD", Max: 5000}).
		AddConstraint(mandate.PaymentBudgetConstraint{Currency: "USD", Max: 5000}).
		AddConstraint(mandate.PaymentAgentRecurrenceConstraint{
			Frequency:      mandate.FrequencyOnDemand,
			MaxOccurrences: &maxOcc,
		}).
		IssuedAt(now.Unix()).
		ExpiresAt(now.Add(2 * time.Hour).Unix()).
		Build()
	if err != nil {
		t.Fatalf("OpenPayment Build: %v", err)
	}
	opTok, err := vdc.IssueOpenPaymentMandateV2(userPriv, op, vdc.MandateIssueOptions{})
	if err != nil {
		t.Fatalf("IssueOpenPaymentMandateV2: %v", err)
	}

	chains := make([]string, numChains)
	for i := range numChains {
		pm, err := mandate.NewPaymentMandateBuilder().
			TransactionID(fmt.Sprintf("txn_ext_%d", i)).
			Payee(mandate.Merchant{ID: "merch_1", Name: "Acme"}).
			PaymentAmount(mandate.Amount{Currency: "USD", Amount: 500}).
			PaymentInstrument(mandate.PaymentInstrument{ID: "pm_1", Type: "card"}).
			IssuedAt(now.Unix()).
			ExpiresAt(now.Add(15 * time.Minute).Unix()).
			Build()
		if err != nil {
			t.Fatalf("PaymentMandate Build(%d): %v", i, err)
		}
		ch, err := vdc.DelegateMandate(opTok, agentPriv, vdc.DelegateHopOptions{
			Audience: "https://cp.example",
			Nonce:    fmt.Sprintf("n_ext_%d", i),
			IssuedAt: now.Unix(),
		}, pm)
		if err != nil {
			t.Fatalf("DelegateMandate(%d): %v", i, err)
		}
		chains[i] = ch
	}

	return recurringTestFixture{
		cp:     cp,
		cpPub:  &cpPriv.PublicKey,
		chains: chains,
	}
}

func TestIssuePaymentCredentialStoreCallCounts(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 7, 5, 12, 0, 0, 0, time.UTC)

	t.Run("extended store executes 2 calls on recurring success", func(t *testing.T) {
		t.Parallel()
		store := &countingExtendedTokenStore{inner: provider.NewMemoryPaymentTokenStore()}
		fx := newRecurringProviderFixture(t, store, now, 2, 1)
		store.resetCalls()

		cred, rej, err := fx.cp.IssuePaymentCredential(t.Context(), provider.IssueCredentialRequest{
			PaymentMandateChain:      fx.chains[0],
			ExpectedOpenCheckoutHash: "oc_rec_ext",
		})
		if err != nil || rej != "" || cred == nil {
			t.Fatalf("IssuePaymentCredential: cred=%+v rej=%q err=%v", cred, rej, err)
		}
		want := []string{"CommittedAndReservedSpend", "ReserveWithRecurrence"}
		if got := store.snapshotCalls(); !slices.Equal(got, want) {
			t.Fatalf("extended store calls = %v, want %v", got, want)
		}
	})

	t.Run("legacy store executes 3 calls on recurring success", func(t *testing.T) {
		t.Parallel()
		store := &countingLegacyTokenStore{inner: provider.NewMemoryPaymentTokenStore()}
		if _, ok := any(store).(provider.RecurrencePaymentTokenStore); ok {
			t.Fatalf("legacy wrapper unexpectedly implements RecurrencePaymentTokenStore")
		}
		fx := newRecurringProviderFixture(t, store, now, 2, 1)
		store.resetCalls()

		cred, rej, err := fx.cp.IssuePaymentCredential(t.Context(), provider.IssueCredentialRequest{
			PaymentMandateChain:      fx.chains[0],
			ExpectedOpenCheckoutHash: "oc_rec_ext",
		})
		if err != nil || rej != "" || cred == nil {
			t.Fatalf("IssuePaymentCredential: cred=%+v rej=%q err=%v", cred, rej, err)
		}
		want := []string{"CommittedAndReservedSpend", "Reserve", "CommittedAndReservedSpend"}
		if got := store.snapshotCalls(); !slices.Equal(got, want) {
			t.Fatalf("legacy store calls = %v, want %v", got, want)
		}
	})

	t.Run("extended store executes 2 calls on concurrent max_occurrences breach without creating reservation", func(t *testing.T) {
		t.Parallel()
		ctx := t.Context()
		inner := provider.NewMemoryPaymentTokenStore()
		store := &countingExtendedTokenStore{inner: inner}
		fx := newRecurringProviderFixture(t, store, now, 1, 2)

		var firstBudgetKey string
		store.beforeReserveHook = func() {
			// Concurrent request wins the single allowed occurrence before our ReserveWithRecurrence runs.
			cred, _, err := fx.cp.IssuePaymentCredential(ctx, provider.IssueCredentialRequest{
				PaymentMandateChain:      fx.chains[0],
				ExpectedOpenCheckoutHash: "oc_rec_ext",
			})
			if err != nil {
				t.Errorf("concurrent winning IssuePaymentCredential: %v", err)
				return
			}
			rec, ok, err := inner.LookupByTokenID(ctx, cred.TokenID)
			if err != nil || !ok {
				t.Errorf("LookupByTokenID: ok=%v err=%v", ok, err)
				return
			}
			firstBudgetKey = rec.BudgetKey
			// Reset call log so we assert only the racing caller's calls (re-add its initial CommittedAndReservedSpend).
			store.mu.Lock()
			store.calls = []string{"CommittedAndReservedSpend"}
			store.mu.Unlock()
		}

		cred, rej, err := fx.cp.IssuePaymentCredential(ctx, provider.IssueCredentialRequest{
			PaymentMandateChain:      fx.chains[1],
			ExpectedOpenCheckoutHash: "oc_rec_ext",
		})
		if !errors.Is(err, verify.ErrRecurrenceExceeded) {
			t.Fatalf("expected ErrRecurrenceExceeded, got cred=%+v err=%v", cred, err)
		}
		if rej == "" {
			t.Fatalf("expected signed rejection receipt on recurrence breach")
		}
		rejectedRef, refErr := receipt.MandateReference(fx.chains[1])
		if refErr != nil {
			t.Fatalf("MandateReference: %v", refErr)
		}
		parsedRej, vErr := receipt.VerifyPaymentReceipt(fx.cpPub, rej, rejectedRef)
		if vErr != nil {
			t.Fatalf("VerifyPaymentReceipt: %v", vErr)
		}
		if parsedRej.Error != receipt.ErrCodeUnresolvedConstraint {
			t.Fatalf("rejection receipt error code = %q, want %q", parsedRej.Error, receipt.ErrCodeUnresolvedConstraint)
		}

		want := []string{"CommittedAndReservedSpend", "ReserveWithRecurrence"}
		if got := store.snapshotCalls(); !slices.Equal(got, want) {
			t.Fatalf("extended breach calls = %v, want %v", got, want)
		}

		// Verify rejected chain did NOT create a token record and did NOT leak reservedUses.
		if inner.HasReference(rejectedRef) {
			t.Fatalf("expected rejected chain not to create a token record in store")
		}
		spend, totalUses, _, err := inner.CommittedAndReservedSpend(ctx, firstBudgetKey)
		if err != nil {
			t.Fatalf("CommittedAndReservedSpend: %v", err)
		}
		if spend != 500 || totalUses != 1 {
			t.Fatalf("expected spend=500 totalUses=1 (no leaked reservation), got spend=%d totalUses=%d", spend, totalUses)
		}
	})

	t.Run("legacy store executes 4 calls on concurrent max_occurrences breach with compensating Release", func(t *testing.T) {
		t.Parallel()
		ctx := t.Context()
		inner := provider.NewMemoryPaymentTokenStore()
		store := &countingLegacyTokenStore{inner: inner}
		fx := newRecurringProviderFixture(t, store, now, 1, 2)

		var firstBudgetKey string
		store.beforeReserveHook = func() {
			cred, _, err := fx.cp.IssuePaymentCredential(ctx, provider.IssueCredentialRequest{
				PaymentMandateChain:      fx.chains[0],
				ExpectedOpenCheckoutHash: "oc_rec_ext",
			})
			if err != nil {
				t.Errorf("concurrent winning IssuePaymentCredential: %v", err)
				return
			}
			rec, ok, err := inner.LookupByTokenID(ctx, cred.TokenID)
			if err != nil || !ok {
				t.Errorf("LookupByTokenID: ok=%v err=%v", ok, err)
				return
			}
			firstBudgetKey = rec.BudgetKey
			store.mu.Lock()
			store.calls = []string{"CommittedAndReservedSpend"}
			store.mu.Unlock()
		}

		cred, rej, err := fx.cp.IssuePaymentCredential(ctx, provider.IssueCredentialRequest{
			PaymentMandateChain:      fx.chains[1],
			ExpectedOpenCheckoutHash: "oc_rec_ext",
		})
		if !errors.Is(err, verify.ErrRecurrenceExceeded) {
			t.Fatalf("expected ErrRecurrenceExceeded, got cred=%+v err=%v", cred, err)
		}
		if rej == "" {
			t.Fatalf("expected signed rejection receipt on recurrence breach")
		}
		rejectedRef, refErr := receipt.MandateReference(fx.chains[1])
		if refErr != nil {
			t.Fatalf("MandateReference: %v", refErr)
		}
		parsedRej, vErr := receipt.VerifyPaymentReceipt(fx.cpPub, rej, rejectedRef)
		if vErr != nil {
			t.Fatalf("VerifyPaymentReceipt: %v", vErr)
		}
		if parsedRej.Error != receipt.ErrCodeUnresolvedConstraint {
			t.Fatalf("rejection receipt error code = %q, want %q", parsedRej.Error, receipt.ErrCodeUnresolvedConstraint)
		}

		want := []string{"CommittedAndReservedSpend", "Reserve", "CommittedAndReservedSpend", "Release"}
		if got := store.snapshotCalls(); !slices.Equal(got, want) {
			t.Fatalf("legacy breach calls = %v, want %v", got, want)
		}

		spend, totalUses, _, err := inner.CommittedAndReservedSpend(ctx, firstBudgetKey)
		if err != nil {
			t.Fatalf("CommittedAndReservedSpend: %v", err)
		}
		if spend != 500 || totalUses != 1 {
			t.Fatalf("expected spend=500 totalUses=1 after compensating Release, got spend=%d totalUses=%d", spend, totalUses)
		}
	})
}

func TestCredentialProviderConcurrentMaxOccurrencesExtendedAndLegacy(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 7, 5, 12, 0, 0, 0, time.UTC)

	for _, mode := range []string{"extended", "legacy"} {
		for _, maxOcc := range []int64{1, 2} {
			t.Run(fmt.Sprintf("%s_max_%d", mode, maxOcc), func(t *testing.T) {
				t.Parallel()
				ctx := t.Context()
				inner := provider.NewMemoryPaymentTokenStore()
				var store provider.PaymentTokenStore = inner
				if mode == "legacy" {
					store = &countingLegacyTokenStore{inner: inner}
				}

				const workers = 8
				fx := newRecurringProviderFixture(t, store, now, maxOcc, workers)

				var (
					approved  atomic.Int64
					rejected  atomic.Int64
					budgetKey string
					bkOnce    sync.Once
					wg        sync.WaitGroup
				)
				wg.Add(workers)
				for i := range workers {
					go func(chain string) {
						defer wg.Done()
						cred, rej, err := fx.cp.IssuePaymentCredential(ctx, provider.IssueCredentialRequest{
							PaymentMandateChain:      chain,
							ExpectedOpenCheckoutHash: "oc_rec_ext",
						})
						if err == nil {
							approved.Add(1)
							rec, ok, lErr := inner.LookupByTokenID(ctx, cred.TokenID)
							if lErr == nil && ok {
								bkOnce.Do(func() { budgetKey = rec.BudgetKey })
							}
							return
						}
						if !errors.Is(err, verify.ErrRecurrenceExceeded) {
							t.Errorf("expected ErrRecurrenceExceeded on rejected worker, got %v", err)
						}
						if rej == "" {
							t.Errorf("expected signed rejection receipt on rejected worker")
						}
						rejected.Add(1)
					}(fx.chains[i])
				}
				wg.Wait()

				if got := approved.Load(); got != maxOcc {
					t.Fatalf("%s maxOcc=%d: approved=%d, want %d", mode, maxOcc, got, maxOcc)
				}
				if got := rejected.Load(); got != workers-maxOcc {
					t.Fatalf("%s maxOcc=%d: rejected=%d, want %d", mode, maxOcc, got, workers-maxOcc)
				}
				if budgetKey == "" {
					t.Fatalf("expected budgetKey to be populated from winning reservation")
				}
				spend, totalUses, _, err := inner.CommittedAndReservedSpend(ctx, budgetKey)
				if err != nil {
					t.Fatalf("CommittedAndReservedSpend: %v", err)
				}
				if totalUses != maxOcc || spend != maxOcc*500 {
					t.Fatalf("%s maxOcc=%d: expected totalUses=%d spend=%d (zero leaked reservedUses), got totalUses=%d spend=%d",
						mode, maxOcc, maxOcc, maxOcc*500, totalUses, spend)
				}
			})
		}
	}
}

func TestMemoryPaymentTokenStoreReserveWithRecurrenceEdgeCases(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	now := time.Date(2026, 7, 5, 12, 0, 0, 0, time.UTC)
	store := provider.NewMemoryPaymentTokenStore()

	zero := int64(0)
	_, err := store.ReserveWithRecurrence(ctx, provider.BudgetReserveRequest{
		Record: provider.TokenRecord{
			ClosedPaymentReference: "ref_zero",
			TransactionID:          "tx_zero",
			BudgetKey:              "bk_zero",
			Amount:                 mandate.Amount{Currency: "USD", Amount: 100},
			IssuedAt:               now,
			ExpiresAt:              now.Add(time.Minute),
		},
		BudgetMax: 1000,
	}, &zero, now)
	if !errors.Is(err, verify.ErrRecurrenceExceeded) {
		t.Fatalf("expected ErrRecurrenceExceeded for maxOccurrences=0, got %v", err)
	}
	if store.HasReference("ref_zero") {
		t.Fatalf("expected no token record created when maxOccurrences=0 fails")
	}

	one := int64(1)
	if _, err := store.ReserveWithRecurrence(ctx, provider.BudgetReserveRequest{
		Record: provider.TokenRecord{
			ClosedPaymentReference: "ref_one_a",
			TransactionID:          "tx_one_a",
			BudgetKey:              "bk_one",
			Amount:                 mandate.Amount{Currency: "USD", Amount: 100},
			IssuedAt:               now,
			ExpiresAt:              now.Add(time.Minute),
		},
		BudgetMax: 1000,
	}, &one, now); err != nil {
		t.Fatalf("first ReserveWithRecurrence: %v", err)
	}

	_, err = store.ReserveWithRecurrence(ctx, provider.BudgetReserveRequest{
		Record: provider.TokenRecord{
			ClosedPaymentReference: "ref_one_b",
			TransactionID:          "tx_one_b",
			BudgetKey:              "bk_one",
			Amount:                 mandate.Amount{Currency: "USD", Amount: 100},
			IssuedAt:               now,
			ExpiresAt:              now.Add(time.Minute),
		},
		BudgetMax: 1000,
	}, &one, now)
	if !errors.Is(err, verify.ErrRecurrenceExceeded) {
		t.Fatalf("second ReserveWithRecurrence: expected ErrRecurrenceExceeded, got %v", err)
	}
	if store.HasReference("ref_one_b") {
		t.Fatalf("expected no token record created on recurrence breach")
	}
	spend, uses, _, err := store.CommittedAndReservedSpend(ctx, "bk_one")
	if err != nil {
		t.Fatalf("CommittedAndReservedSpend: %v", err)
	}
	if spend != 100 || uses != 1 {
		t.Fatalf("expected spend=100 uses=1 after rejected second reserve, got spend=%d uses=%d", spend, uses)
	}
}
