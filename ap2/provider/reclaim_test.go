package provider_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"ap2.abcubed3.dev/mandate"
	"ap2.abcubed3.dev/provider"
	"ap2.abcubed3.dev/vdc"
	"ap2.abcubed3.dev/verify"
)

func TestMemoryPaymentTokenStoreReclaimExpiredBoundaries(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	base := time.Date(2026, 9, 1, 12, 0, 0, 0, time.UTC)
	var clockNanos atomic.Int64
	clockNanos.Store(base.UnixNano())
	clock := func() time.Time { return time.Unix(0, clockNanos.Load()).UTC() }

	store := provider.NewMemoryPaymentTokenStoreWithOptions(
		provider.WithClock(clock),
		provider.WithReservationGrace(30*time.Second),
		provider.WithTerminalRetentionTTL(time.Hour),
	)

	makeReq := func(ref, bk string, amount int64, exp time.Time) provider.BudgetReserveRequest {
		return provider.BudgetReserveRequest{
			Record: provider.TokenRecord{
				ClosedPaymentReference: ref,
				TransactionID:          "tx_" + ref,
				BudgetKey:              bk,
				Amount:                 mandate.Amount{Currency: "USD", Amount: amount},
				IssuedAt:               base,
				ExpiresAt:              exp,
			},
			BudgetCurrency:      "USD",
			BudgetMax:           1000,
			RecurrenceFrequency: mandate.FrequencyDaily,
		}
	}

	// Reserve a token expiring at base + 5m.
	resRec, err := store.Reserve(ctx, makeReq("ref_exp", "bk_1", 700, base.Add(5*time.Minute)), base)
	if err != nil {
		t.Fatalf("Reserve(ref_exp): %v", err)
	}
	// Reserve and commit a token on another budget key.
	commRec, err := store.Reserve(ctx, makeReq("ref_comm", "bk_2", 400, base.Add(5*time.Minute)), base)
	if err != nil {
		t.Fatalf("Reserve(ref_comm): %v", err)
	}
	if _, err := store.CommitAt(ctx, "ref_comm", base.Add(time.Minute)); err != nil {
		t.Fatalf("CommitAt(ref_comm): %v", err)
	}

	// Just before ExpiresAt + grace (5m29s): nothing reclaimed.
	n, err := store.ReclaimExpired(ctx, base.Add(5*time.Minute+29*time.Second))
	if err != nil || n != 0 {
		t.Fatalf("ReclaimExpired(before grace) = (%d, %v), want (0, nil)", n, err)
	}
	spend, uses, _, err := store.CommittedAndReservedSpend(ctx, "bk_1")
	if err != nil || spend != 700 || uses != 1 {
		t.Fatalf("spend before grace = (%d, %d, %v), want (700, 1, nil)", spend, uses, err)
	}

	// Exactly at ExpiresAt + grace (5m30s): transitions to revoked and releases budget/uses/activeReservedAt,
	// but remains in byRef/byToken until retention TTL elapses.
	atGrace := base.Add(5*time.Minute + 30*time.Second)
	n, err = store.ReclaimExpired(ctx, atGrace)
	if err != nil || n != 1 {
		t.Fatalf("ReclaimExpired(at grace) = (%d, %v), want (1, nil)", n, err)
	}
	spend, uses, lastUsed, err := store.CommittedAndReservedSpend(ctx, "bk_1")
	if err != nil || spend != 0 || uses != 0 || lastUsed != nil {
		t.Fatalf("spend after grace = (%d, %d, %v, %v), want (0, 0, nil, nil)", spend, uses, lastUsed, err)
	}
	got, found, err := store.LookupByTokenID(ctx, resRec.TokenID)
	if err != nil || !found || got.Status != provider.TokenStatusRevoked {
		t.Fatalf("LookupByTokenID(ref_exp) = (%+v, %v, %v), want revoked & retained", got, found, err)
	}
	if _, err := store.CommitAt(ctx, "ref_exp", atGrace); !errors.Is(err, provider.ErrTokenAlreadySettled) {
		t.Fatalf("CommitAt(reclaimed) err = %v, want ErrTokenAlreadySettled", err)
	}

	// Just before retention TTL elapses for committed (1m + 59m59s = 1h0m59s): still retained.
	n, err = store.ReclaimExpired(ctx, base.Add(time.Hour+59*time.Second))
	if err != nil || n != 0 {
		t.Fatalf("ReclaimExpired(before retention) = (%d, %v), want (0, nil)", n, err)
	}
	if !store.HasReference("ref_comm") || !store.HasReference("ref_exp") {
		t.Fatal("terminal records must not be evicted before retention TTL elapses")
	}

	// Past retention TTL for both (5m30s + 1h = 1h5m30s): both evicted from byRef and byToken,
	// while committed budget ledger totals remain intact.
	n, err = store.ReclaimExpired(ctx, base.Add(time.Hour+5*time.Minute+30*time.Second))
	if err != nil || n != 2 {
		t.Fatalf("ReclaimExpired(after retention) = (%d, %v), want (2, nil)", n, err)
	}
	if store.HasReference("ref_exp") || store.HasReference("ref_comm") {
		t.Fatal("expected terminal records to be evicted after retention TTL")
	}
	if _, found, err := store.LookupByTokenID(ctx, resRec.TokenID); err != nil || found {
		t.Fatalf("LookupByTokenID(evicted ref_exp) = (found=%v, err=%v), want (false, nil)", found, err)
	}
	if _, found, err := store.LookupByTokenID(ctx, commRec.TokenID); err != nil || found {
		t.Fatalf("LookupByTokenID(evicted ref_comm) = (found=%v, err=%v), want (false, nil)", found, err)
	}
	cSpend, cUses, cLast, err := store.CommittedAndReservedSpend(ctx, "bk_2")
	if err != nil || cSpend != 400 || cUses != 1 || cLast == nil {
		t.Fatalf("committed ledger after eviction = (%d, %d, %v, %v), want (400, 1, non-nil, nil)", cSpend, cUses, cLast, err)
	}
}

func TestMemoryPaymentTokenStoreSyncFallbacks(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	base := time.Date(2026, 9, 1, 12, 0, 0, 0, time.UTC)
	var clockNanos atomic.Int64
	clockNanos.Store(base.UnixNano())
	clock := func() time.Time { return time.Unix(0, clockNanos.Load()).UTC() }

	store := provider.NewMemoryPaymentTokenStoreWithOptions(
		provider.WithMaxTokenEntries(2),
		provider.WithClock(clock),
		provider.WithReservationGrace(30*time.Second),
		provider.WithTerminalRetentionTTL(10*time.Minute),
	)

	makeReq := func(ref, bk string, amount int64, now, exp time.Time) provider.BudgetReserveRequest {
		return provider.BudgetReserveRequest{
			Record: provider.TokenRecord{
				ClosedPaymentReference: ref,
				TransactionID:          "tx_" + ref,
				BudgetKey:              bk,
				Amount:                 mandate.Amount{Currency: "USD", Amount: amount},
				IssuedAt:               now,
				ExpiresAt:              exp,
			},
			BudgetCurrency:      "USD",
			BudgetMax:           1000,
			RecurrenceFrequency: mandate.FrequencyDaily,
		}
	}

	// Fill capacity with 2 reservations.
	if _, err := store.Reserve(ctx, makeReq("r1", "bk_a", 900, base, base.Add(2*time.Minute)), base); err != nil {
		t.Fatalf("Reserve(r1): %v", err)
	}
	if _, err := store.Reserve(ctx, makeReq("r2", "bk_b", 500, base, base.Add(2*time.Hour)), base); err != nil {
		t.Fatalf("Reserve(r2): %v", err)
	}

	// At capacity with both active: Reserve must fail closed.
	if _, err := store.Reserve(ctx, makeReq("r3", "bk_c", 100, base, base.Add(2*time.Hour)), base); !errors.Is(err, provider.ErrInvalidConfig) {
		t.Fatalf("Reserve(full active) err = %v, want ErrInvalidConfig", err)
	}

	// Advance past r1 expiry + grace (3m), but before r1 retention TTL (2m30s + 10m = 12m30s).
	t1 := base.Add(3 * time.Minute)
	clockNanos.Store(t1.UnixNano())

	// CommittedAndReservedSpend synchronously reclaims stale reservation r1 on bk_a.
	spend, uses, lastUsed, err := store.CommittedAndReservedSpend(ctx, "bk_a")
	if err != nil || spend != 0 || uses != 0 || lastUsed != nil {
		t.Fatalf("CommittedAndReservedSpend(stale bk_a) = (%d, %d, %v, %v), want (0, 0, nil, nil)", spend, uses, lastUsed, err)
	}

	// Still at capacity because r1 is within retention TTL and r2 is active: must still fail closed.
	if _, err := store.Reserve(ctx, makeReq("r3", "bk_a", 900, t1, t1.Add(time.Hour)), t1); !errors.Is(err, provider.ErrInvalidConfig) {
		t.Fatalf("Reserve(full within retention) err = %v, want ErrInvalidConfig", err)
	}

	// Advance past r1 retention TTL (15m): Reserve synchronously evicts r1 and succeeds on bk_a!
	t2 := base.Add(15 * time.Minute)
	clockNanos.Store(t2.UnixNano())
	if _, err := store.Reserve(ctx, makeReq("r3", "bk_a", 900, t2, t2.Add(time.Hour)), t2); err != nil {
		t.Fatalf("Reserve(after retention fallback): %v", err)
	}
	if store.HasReference("r1") {
		t.Fatal("expected r1 to be evicted by synchronous fallback in ReserveWithRecurrence")
	}
	if !store.HasReference("r2") {
		t.Fatal("expected active reservation r2 to remain untouched")
	}
}

func TestMemoryPaymentTokenStoreBackgroundSweeper(t *testing.T) {
	t.Parallel()

	t.Run("WithSweepInterval and Close", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctx := t.Context()
			base := time.Now().UTC()

			store := provider.NewMemoryPaymentTokenStoreWithOptions(
				provider.WithReservationGrace(time.Second),
				provider.WithTerminalRetentionTTL(2*time.Second),
				provider.WithSweepInterval(500*time.Millisecond),
			)
			defer func() { _ = store.Close() }()

			if _, err := store.Reserve(ctx, provider.BudgetReserveRequest{
				Record: provider.TokenRecord{
					ClosedPaymentReference: "sw_1",
					TransactionID:          "tx_sw_1",
					BudgetKey:              "bk_sw",
					Amount:                 mandate.Amount{Currency: "USD", Amount: 500},
					IssuedAt:               base,
					ExpiresAt:              base.Add(time.Second),
				},
				BudgetCurrency: "USD",
				BudgetMax:      1000,
			}, base); err != nil {
				t.Fatalf("Reserve: %v", err)
			}

			// Advance fake time past expiry (1s) + grace (1s) + retention (2s) + sweep interval (0.5s) with zero write traffic.
			time.Sleep(5 * time.Second)
			synctest.Wait()

			if store.HasReference("sw_1") {
				t.Fatal("expected background sweeper to evict expired sw_1 without incoming write traffic")
			}
			spend, uses, _, err := store.CommittedAndReservedSpend(ctx, "bk_sw")
			if err != nil || spend != 0 || uses != 0 {
				t.Fatalf("expected reclaimed budget (0, 0), got (%d, %d, %v)", spend, uses, err)
			}

			// Close is idempotent and exits the sweeper goroutine cleanly (synctest verifies zero leaked goroutines).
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

			store := provider.NewMemoryPaymentTokenStoreWithOptions(
				provider.WithReservationGrace(0),
				provider.WithTerminalRetentionTTL(time.Second),
			)
			store.StartSweeper(sweepCtx, 200*time.Millisecond)

			if _, err := store.Reserve(t.Context(), provider.BudgetReserveRequest{
				Record: provider.TokenRecord{
					ClosedPaymentReference: "sw_ctx",
					TransactionID:          "tx_sw_ctx",
					BudgetKey:              "bk_ctx",
					Amount:                 mandate.Amount{Currency: "USD", Amount: 100},
					IssuedAt:               base,
					ExpiresAt:              base.Add(200 * time.Millisecond),
				},
				BudgetCurrency: "USD",
				BudgetMax:      1000,
			}, base); err != nil {
				t.Fatalf("Reserve: %v", err)
			}

			time.Sleep(2 * time.Second)
			synctest.Wait()

			if store.HasReference("sw_ctx") {
				t.Fatal("expected StartSweeper to evict expired sw_ctx")
			}
			cancel()
			synctest.Wait()
		})
	})
}

func TestNewCredentialProviderWiresClockToDefaultStore(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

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

	base := time.Date(2026, 9, 10, 10, 0, 0, 0, time.UTC)
	var clockNanos atomic.Int64
	clockNanos.Store(base.UnixNano())
	clock := func() time.Time { return time.Unix(0, clockNanos.Load()).UTC() }

	cp, err := provider.NewCredentialProvider(provider.CredentialProviderConfig{
		Issuer:   "https://cp.example",
		Signer:   cpPriv,
		KeyID:    "cp-clock",
		TokenTTL: 5 * time.Minute,
		Clock:    clock,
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
		AddConstraint(mandate.PaymentReferenceConstraint{ConditionalTransactionID: "oc_clk"}).
		AddConstraint(mandate.PaymentAmountRangeConstraint{Currency: "USD", Max: 1000}).
		AddConstraint(mandate.PaymentBudgetConstraint{Currency: "USD", Max: 1000}).
		AddConstraint(mandate.PaymentAgentRecurrenceConstraint{Frequency: mandate.FrequencyDaily}).
		IssuedAt(base.Unix()).
		ExpiresAt(base.Add(4 * time.Hour).Unix()).
		Build()
	if err != nil {
		t.Fatalf("OpenPayment Build: %v", err)
	}
	opTok, err := vdc.IssueOpenPaymentMandateV2(userPriv, op, vdc.MandateIssueOptions{})
	if err != nil {
		t.Fatalf("IssueOpenPaymentMandateV2: %v", err)
	}

	makeChain := func(txn string, at time.Time) string {
		pm, bErr := mandate.NewPaymentMandateBuilder().
			TransactionID(txn).
			Payee(mandate.Merchant{ID: "m1", Name: "Acme"}).
			PaymentAmount(mandate.Amount{Currency: "USD", Amount: 800}).
			PaymentInstrument(mandate.PaymentInstrument{ID: "pm_1", Type: "card"}).
			IssuedAt(at.Unix()).
			ExpiresAt(at.Add(30 * time.Minute).Unix()).
			Build()
		if bErr != nil {
			t.Fatalf("PaymentMandate Build: %v", bErr)
		}
		ch, dErr := vdc.DelegateMandate(opTok, agentPriv, vdc.DelegateHopOptions{
			Audience: "https://cp.example",
			Nonce:    txn,
			IssuedAt: at.Unix(),
		}, pm)
		if dErr != nil {
			t.Fatalf("DelegateMandate: %v", dErr)
		}
		return ch
	}

	// Issue first credential (abandoned; never settled).
	if _, rej, err := cp.IssuePaymentCredential(ctx, provider.IssueCredentialRequest{
		PaymentMandateChain:      makeChain("txn_1", base),
		ExpectedOpenCheckoutHash: "oc_clk",
	}); err != nil || rej != "" {
		t.Fatalf("first IssuePaymentCredential: err=%v rej=%q", err, rej)
	}

	// Advance synthetic provider clock past TokenTTL (5m) + default grace (30s).
	// Because NewCredentialProvider wired cfg.Clock into the default store,
	// CommittedAndReservedSpend and ReserveWithRecurrence see the synthetic time and reclaim the abandoned reservation.
	later := base.Add(6 * time.Minute)
	clockNanos.Store(later.UnixNano())

	if _, rej, err := cp.IssuePaymentCredential(ctx, provider.IssueCredentialRequest{
		PaymentMandateChain:      makeChain("txn_2", later),
		ExpectedOpenCheckoutHash: "oc_clk",
	}); err != nil || rej != "" {
		t.Fatalf("second IssuePaymentCredential after abandoned reservation expired: err=%v rej=%q", err, rej)
	}
}
