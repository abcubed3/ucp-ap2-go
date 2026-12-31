package provider_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"ap2.abcubed3.dev/jcs"
	"ap2.abcubed3.dev/mandate"
	"ap2.abcubed3.dev/provider"
	"ap2.abcubed3.dev/receipt"
	"ap2.abcubed3.dev/vdc"
	"ap2.abcubed3.dev/verify"
)

func TestCredentialProviderBudgetReserveErrorRollbackAndCommit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		now := time.Now().UTC()
		clk := func() time.Time { return now }

		userPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		agentPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		cpPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		mppPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		agentJWK, _ := vdc.JWKFromPublicKey(&agentPriv.PublicKey)

		cp, err := provider.NewCredentialProvider(provider.CredentialProviderConfig{
			Issuer: "https://cp.example",
			Signer: cpPriv,
			KeyID:  "cp-1",
			Clock:  clk,
			ChainVerifyBase: verify.ChainVerifyOptions{
				RootKey:                      &userPriv.PublicKey,
				AllowMissingExpectedAudNonce: true,
			},
		})
		if err != nil {
			t.Fatalf("NewCredentialProvider: %v", err)
		}

		// Issue recurring OpenPayment with max budget $20.00 (2000 cents).
		op, _ := mandate.NewOpenPaymentMandateV2Builder().
			CNF(map[string]any{"jwk": agentJWK}).
			AddConstraint(mandate.PaymentReferenceConstraint{ConditionalTransactionID: "open_chk_hash_1"}).
			AddConstraint(mandate.PaymentAmountRangeConstraint{Currency: "USD", Max: 2000}).
			AddConstraint(mandate.PaymentBudgetConstraint{Currency: "USD", Max: 2000}).
			AddConstraint(mandate.PaymentAgentRecurrenceConstraint{Frequency: mandate.FrequencyDaily}).
			IssuedAt(now.Unix()).
			ExpiresAt(now.Add(72 * time.Hour).Unix()).
			Build()
		opTok, _ := vdc.IssueOpenPaymentMandateV2(userPriv, op, vdc.MandateIssueOptions{})

		// Mint first ClosedPayment for $15.00.
		pm1, _ := mandate.NewPaymentMandateBuilder().
			TransactionID("txn_1").
			Payee(mandate.Merchant{ID: "merch_1", Name: "Acme"}).
			PaymentAmount(mandate.Amount{Currency: "USD", Amount: 1500}).
			PaymentInstrument(mandate.PaymentInstrument{ID: "pm_1", Type: "card"}).
			IssuedAt(now.Unix()).
			ExpiresAt(now.Add(15 * time.Minute).Unix()).
			Build()
		chain1, _ := vdc.DelegateMandate(opTok, agentPriv, vdc.DelegateHopOptions{
			Audience: "https://cp.example",
			Nonce:    "n_1",
			IssuedAt: now.Unix(),
		}, pm1)

		cred1, rej1, err := cp.IssuePaymentCredential(t.Context(), provider.IssueCredentialRequest{
			PaymentMandateChain:      chain1,
			ExpectedOpenCheckoutHash: "open_chk_hash_1",
		})
		if err != nil || rej1 != "" {
			t.Fatalf("IssuePaymentCredential 1: err=%v rej=%q", err, rej1)
		}
		parsedComp, err := provider.ParseCompositePaymentToken(&cpPriv.PublicKey, cred1.Token, now, nil)
		if err != nil {
			t.Fatalf("ParseCompositePaymentToken: %v", err)
		}
		if parsedComp.ClosedPaymentReference != cred1.ClosedPaymentReference {
			t.Fatalf("composite reference mismatch")
		}

		// Attempting a second $10.00 payment while $15.00 is reserved MUST fail budget AND emit a signed CP Rejection Receipt!
		pm2, _ := mandate.NewPaymentMandateBuilder().
			TransactionID("txn_2").
			Payee(mandate.Merchant{ID: "merch_1", Name: "Acme"}).
			PaymentAmount(mandate.Amount{Currency: "USD", Amount: 1000}).
			PaymentInstrument(mandate.PaymentInstrument{ID: "pm_1", Type: "card"}).
			IssuedAt(now.Unix()).
			ExpiresAt(now.Add(15 * time.Minute).Unix()).
			Build()
		chain2, _ := vdc.DelegateMandate(opTok, agentPriv, vdc.DelegateHopOptions{
			Audience: "https://cp.example",
			Nonce:    "n_2",
			IssuedAt: now.Unix(),
		}, pm2)
		_, rej2, err := cp.IssuePaymentCredential(t.Context(), provider.IssueCredentialRequest{
			PaymentMandateChain:      chain2,
			ExpectedOpenCheckoutHash: "open_chk_hash_1",
		})
		if !errors.Is(err, verify.ErrUnresolvedConstraint) || rej2 == "" {
			t.Fatalf("expected budget violation with signed CP rejection receipt, got err=%v rej=%q", err, rej2)
		}

		// MPP declines first attempt -> CP releases reserved $15.00 budget.
		mppErrRec, _ := receipt.IssuePaymentRejectionReceipt(mppPriv, "https://mpp.example", "pay_1", receipt.ErrCodeInvalidCredential, "insufficient funds", chain1, receipt.WithIssuedAt(now.Unix()))
		if _, err := cp.RecordPaymentReceipt(t.Context(), &mppPriv.PublicKey, mppErrRec, nil); err != nil {
			t.Fatalf("RecordPaymentReceipt(Error): %v", err)
		}

		// Wait next day (Daily recurrence), now $10.00 retry succeeds inside restored $20.00 budget!
		now = now.Add(25 * time.Hour)
		pm3, _ := mandate.NewPaymentMandateBuilder().
			TransactionID("txn_3").
			Payee(mandate.Merchant{ID: "merch_1", Name: "Acme"}).
			PaymentAmount(mandate.Amount{Currency: "USD", Amount: 1000}).
			PaymentInstrument(mandate.PaymentInstrument{ID: "pm_1", Type: "card"}).
			IssuedAt(now.Unix()).
			ExpiresAt(now.Add(15 * time.Minute).Unix()).
			Build()
		chain3, _ := vdc.DelegateMandate(opTok, agentPriv, vdc.DelegateHopOptions{
			Audience: "https://cp.example",
			Nonce:    "n_3",
			IssuedAt: now.Unix(),
		}, pm3)
		cred3, _, err := cp.IssuePaymentCredential(t.Context(), provider.IssueCredentialRequest{
			PaymentMandateChain:      chain3,
			ExpectedOpenCheckoutHash: "open_chk_hash_1",
		})
		if err != nil {
			t.Fatalf("IssuePaymentCredential 3 after budget restore: %v", err)
		}
		mppOKRec, _ := receipt.IssuePaymentSuccessReceipt(mppPriv, "https://mpp.example", "pay_3", "psp_3", "net_3", chain3, receipt.WithIssuedAt(now.Unix()))
		if _, err := cp.RecordPaymentReceipt(t.Context(), &mppPriv.PublicKey, mppOKRec, nil); err != nil {
			t.Fatalf("RecordPaymentReceipt(Success): %v", err)
		}
		if !cp.Store().HasReference(cred3.ClosedPaymentReference) {
			t.Fatalf("expected HasReference true for committed token")
		}
	})
}

func TestCredentialProviderBudgetAndRecurrenceEnforcedAcrossDisclosurePermutations(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	clk := func() time.Time { return now }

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

	merchA := mandate.Merchant{ID: "merch_a", Name: "Merchant A"}
	merchB := mandate.Merchant{ID: "merch_b", Name: "Merchant B"}
	inst := mandate.PaymentInstrument{ID: "pm_1", Type: "card"}

	newCP := func(t *testing.T) *provider.CredentialProvider {
		t.Helper()
		cp, err := provider.NewCredentialProvider(provider.CredentialProviderConfig{
			Issuer: "https://cp.example",
			Signer: cpPriv,
			KeyID:  "cp-1",
			Clock:  clk,
			ChainVerifyBase: verify.ChainVerifyOptions{
				RootKey:                      &userPriv.PublicKey,
				AllowMissingExpectedAudNonce: true,
			},
		})
		if err != nil {
			t.Fatalf("NewCredentialProvider: %v", err)
		}
		return cp
	}

	splitDisclosures := func(t *testing.T, opTok string) (issuerJWT, reordered, subsetA, subsetB string) {
		t.Helper()
		parts := strings.Split(opTok, "~")
		if len(parts) < 5 {
			t.Fatalf("expected at least 3 disclosures in opTok, got %d parts", len(parts))
		}
		issuerJWT = parts[0]

		reorderedParts := append([]string(nil), parts...)
		reorderedParts[1], reorderedParts[2] = reorderedParts[2], reorderedParts[1]
		reordered = strings.Join(reorderedParts, "~")

		var discMerchA, discMerchB, discInst string
		for _, d := range parts[1 : len(parts)-1] {
			raw, decErr := base64.RawURLEncoding.DecodeString(d)
			if decErr != nil {
				t.Fatalf("decode disclosure: %v", decErr)
			}
			s := string(raw)
			switch {
			case strings.Contains(s, `"merch_a"`):
				discMerchA = d
			case strings.Contains(s, `"merch_b"`):
				discMerchB = d
			case strings.Contains(s, `"pm_1"`):
				discInst = d
			}
		}
		if discMerchA == "" || discMerchB == "" || discInst == "" {
			t.Fatalf("missing disclosures: merchA=%q merchB=%q inst=%q", discMerchA, discMerchB, discInst)
		}
		subsetA = strings.Join([]string{issuerJWT, discMerchA, discInst, ""}, "~")
		subsetB = strings.Join([]string{issuerJWT, discMerchB, discInst, ""}, "~")
		return issuerJWT, reordered, subsetA, subsetB
	}

	delegatePayment := func(t *testing.T, opTok string, payee mandate.Merchant, amount int64, txnID, nonce string) string {
		t.Helper()
		pm, err := mandate.NewPaymentMandateBuilder().
			TransactionID(txnID).
			Payee(payee).
			PaymentAmount(mandate.Amount{Currency: "USD", Amount: amount}).
			PaymentInstrument(inst).
			IssuedAt(now.Unix()).
			ExpiresAt(now.Add(15 * time.Minute).Unix()).
			Build()
		if err != nil {
			t.Fatalf("PaymentMandate Build(%s): %v", txnID, err)
		}
		chain, err := vdc.DelegateMandate(opTok, agentPriv, vdc.DelegateHopOptions{
			Audience: "https://cp.example",
			Nonce:    nonce,
			IssuedAt: now.Unix(),
		}, pm)
		if err != nil {
			t.Fatalf("DelegateMandate(%s): %v", txnID, err)
		}
		return chain
	}

	t.Run("budget rejected on reordered disclosures", func(t *testing.T) {
		t.Parallel()
		cp := newCP(t)
		op, err := mandate.NewOpenPaymentMandateV2Builder().
			CNF(map[string]any{"jwk": agentJWK}).
			AddConstraint(mandate.PaymentReferenceConstraint{ConditionalTransactionID: "open_chk_reord"}).
			AddConstraint(mandate.PaymentAmountRangeConstraint{Currency: "USD", Max: 1000}).
			AddConstraint(mandate.PaymentBudgetConstraint{Currency: "USD", Max: 1000}).
			AddConstraint(mandate.PaymentAllowedPayeesConstraint{Allowed: []mandate.Merchant{merchA, merchB}}).
			AddConstraint(mandate.PaymentAllowedInstrumentsConstraint{Allowed: []mandate.PaymentInstrument{inst}}).
			IssuedAt(now.Unix()).
			ExpiresAt(now.Add(24 * time.Hour).Unix()).
			Build()
		if err != nil {
			t.Fatalf("OpenPaymentMandateV2 Build: %v", err)
		}
		opTok, err := vdc.IssueOpenPaymentMandateV2(userPriv, op, vdc.MandateIssueOptions{})
		if err != nil {
			t.Fatalf("IssueOpenPaymentMandateV2: %v", err)
		}
		_, opTokReordered, _, _ := splitDisclosures(t, opTok)

		chain1 := delegatePayment(t, opTok, merchA, 1000, "txn_reord_1", "n_reord_1")
		if _, rej, err := cp.IssuePaymentCredential(t.Context(), provider.IssueCredentialRequest{
			PaymentMandateChain:      chain1,
			ExpectedOpenCheckoutHash: "open_chk_reord",
		}); err != nil || rej != "" {
			t.Fatalf("first payment failed: err=%v rej=%q", err, rej)
		}

		chain2 := delegatePayment(t, opTokReordered, merchA, 1000, "txn_reord_2", "n_reord_2")
		_, rej2, err := cp.IssuePaymentCredential(t.Context(), provider.IssueCredentialRequest{
			PaymentMandateChain:      chain2,
			ExpectedOpenCheckoutHash: "open_chk_reord",
		})
		if !errors.Is(err, verify.ErrUnresolvedConstraint) || rej2 == "" {
			t.Fatalf("reordered disclosure budget bypass: got err=%v rej=%q, want ErrUnresolvedConstraint + rejection receipt", err, rej2)
		}
	})

	t.Run("budget rejected on subsetted disclosures across merchants", func(t *testing.T) {
		t.Parallel()
		cp := newCP(t)
		op, err := mandate.NewOpenPaymentMandateV2Builder().
			CNF(map[string]any{"jwk": agentJWK}).
			AddConstraint(mandate.PaymentReferenceConstraint{ConditionalTransactionID: "open_chk_sub"}).
			AddConstraint(mandate.PaymentAmountRangeConstraint{Currency: "USD", Max: 5000}).
			AddConstraint(mandate.PaymentBudgetConstraint{Currency: "USD", Max: 5000}).
			AddConstraint(mandate.PaymentAllowedPayeesConstraint{Allowed: []mandate.Merchant{merchA, merchB}}).
			AddConstraint(mandate.PaymentAllowedInstrumentsConstraint{Allowed: []mandate.PaymentInstrument{inst}}).
			IssuedAt(now.Unix()).
			ExpiresAt(now.Add(24 * time.Hour).Unix()).
			Build()
		if err != nil {
			t.Fatalf("OpenPaymentMandateV2 Build: %v", err)
		}
		opTok, err := vdc.IssueOpenPaymentMandateV2(userPriv, op, vdc.MandateIssueOptions{})
		if err != nil {
			t.Fatalf("IssueOpenPaymentMandateV2: %v", err)
		}
		_, _, opTokSubsetA, opTokSubsetB := splitDisclosures(t, opTok)

		// $30.00 at Merchant A (disclosing only Merchant A) succeeds.
		chainA := delegatePayment(t, opTokSubsetA, merchA, 3000, "txn_sub_a", "n_sub_a")
		if _, rej, err := cp.IssuePaymentCredential(t.Context(), provider.IssueCredentialRequest{
			PaymentMandateChain:      chainA,
			ExpectedOpenCheckoutHash: "open_chk_sub",
		}); err != nil || rej != "" {
			t.Fatalf("Merchant A payment failed: err=%v rej=%q", err, rej)
		}

		// $30.00 at Merchant B (disclosing only Merchant B) shares the $50.00 ledger and must fail.
		chainB := delegatePayment(t, opTokSubsetB, merchB, 3000, "txn_sub_b", "n_sub_b")
		_, rejB, err := cp.IssuePaymentCredential(t.Context(), provider.IssueCredentialRequest{
			PaymentMandateChain:      chainB,
			ExpectedOpenCheckoutHash: "open_chk_sub",
		})
		if !errors.Is(err, verify.ErrUnresolvedConstraint) || rejB == "" {
			t.Fatalf("subsetted disclosure budget bypass: got err=%v rej=%q, want ErrUnresolvedConstraint + rejection receipt", err, rejB)
		}
	})

	t.Run("recurrence rejected on reordered and subsetted disclosures", func(t *testing.T) {
		t.Parallel()
		recNow := time.Now().UTC().Truncate(time.Second)
		recClk := func() time.Time { return recNow }
		mppPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("GenerateKey(mpp): %v", err)
		}
		cp, err := provider.NewCredentialProvider(provider.CredentialProviderConfig{
			Issuer: "https://cp.example",
			Signer: cpPriv,
			KeyID:  "cp-1",
			Clock:  recClk,
			ChainVerifyBase: verify.ChainVerifyOptions{
				RootKey:                      &userPriv.PublicKey,
				AllowMissingExpectedAudNonce: true,
			},
		})
		if err != nil {
			t.Fatalf("NewCredentialProvider: %v", err)
		}

		maxOccurrences := int64(1)
		op, err := mandate.NewOpenPaymentMandateV2Builder().
			CNF(map[string]any{"jwk": agentJWK}).
			AddConstraint(mandate.PaymentReferenceConstraint{ConditionalTransactionID: "open_chk_rec"}).
			AddConstraint(mandate.PaymentAmountRangeConstraint{Currency: "USD", Max: 5000}).
			AddConstraint(mandate.PaymentBudgetConstraint{Currency: "USD", Max: 5000}).
			AddConstraint(mandate.PaymentAgentRecurrenceConstraint{
				Frequency:      mandate.FrequencyDaily,
				MaxOccurrences: &maxOccurrences,
			}).
			AddConstraint(mandate.PaymentAllowedPayeesConstraint{Allowed: []mandate.Merchant{merchA, merchB}}).
			AddConstraint(mandate.PaymentAllowedInstrumentsConstraint{Allowed: []mandate.PaymentInstrument{inst}}).
			IssuedAt(recNow.Unix()).
			ExpiresAt(recNow.Add(72 * time.Hour).Unix()).
			Build()
		if err != nil {
			t.Fatalf("OpenPaymentMandateV2 Build: %v", err)
		}
		opTok, err := vdc.IssueOpenPaymentMandateV2(userPriv, op, vdc.MandateIssueOptions{})
		if err != nil {
			t.Fatalf("IssueOpenPaymentMandateV2: %v", err)
		}
		_, opTokReordered, _, opTokSubsetB := splitDisclosures(t, opTok)

		delegateAt := func(t *testing.T, presentedOP string, payee mandate.Merchant, amount int64, txnID, nonce string) string {
			t.Helper()
			pm, err := mandate.NewPaymentMandateBuilder().
				TransactionID(txnID).
				Payee(payee).
				PaymentAmount(mandate.Amount{Currency: "USD", Amount: amount}).
				PaymentInstrument(inst).
				IssuedAt(recNow.Unix()).
				ExpiresAt(recNow.Add(15 * time.Minute).Unix()).
				Build()
			if err != nil {
				t.Fatalf("PaymentMandate Build(%s): %v", txnID, err)
			}
			chain, err := vdc.DelegateMandate(presentedOP, agentPriv, vdc.DelegateHopOptions{
				Audience: "https://cp.example",
				Nonce:    nonce,
				IssuedAt: recNow.Unix(),
			}, pm)
			if err != nil {
				t.Fatalf("DelegateMandate(%s): %v", txnID, err)
			}
			return chain
		}

		// First $10.00 charge succeeds and settles (well within $50.00 budget).
		chain1 := delegateAt(t, opTok, merchA, 1000, "txn_rec_1", "n_rec_1")
		if _, rej, err := cp.IssuePaymentCredential(t.Context(), provider.IssueCredentialRequest{
			PaymentMandateChain:      chain1,
			ExpectedOpenCheckoutHash: "open_chk_rec",
		}); err != nil || rej != "" {
			t.Fatalf("first recurring payment failed: err=%v rej=%q", err, rej)
		}
		mppOKRec, err := receipt.IssuePaymentSuccessReceipt(mppPriv, "https://mpp.example", "pay_rec_1", "psp_1", "net_1", chain1, receipt.WithIssuedAt(recNow.Unix()))
		if err != nil {
			t.Fatalf("IssuePaymentSuccessReceipt: %v", err)
		}
		if _, err := cp.RecordPaymentReceipt(t.Context(), &mppPriv.PublicKey, mppOKRec, nil); err != nil {
			t.Fatalf("RecordPaymentReceipt(Success): %v", err)
		}

		// Same-day second charge with reordered disclosures must violate recurrence.
		chain2 := delegateAt(t, opTokReordered, merchA, 1000, "txn_rec_2", "n_rec_2")
		_, rej2, err := cp.IssuePaymentCredential(t.Context(), provider.IssueCredentialRequest{
			PaymentMandateChain:      chain2,
			ExpectedOpenCheckoutHash: "open_chk_rec",
		})
		if !errors.Is(err, verify.ErrRecurrenceExceeded) || rej2 == "" {
			t.Fatalf("reordered disclosure recurrence bypass: got err=%v rej=%q, want ErrRecurrenceExceeded + rejection receipt", err, rej2)
		}

		// Same-day third charge with subsetted disclosures (Merchant B) must also violate recurrence.
		chain3 := delegateAt(t, opTokSubsetB, merchB, 1000, "txn_rec_3", "n_rec_3")
		_, rej3, err := cp.IssuePaymentCredential(t.Context(), provider.IssueCredentialRequest{
			PaymentMandateChain:      chain3,
			ExpectedOpenCheckoutHash: "open_chk_rec",
		})
		if !errors.Is(err, verify.ErrRecurrenceExceeded) || rej3 == "" {
			t.Fatalf("subsetted disclosure recurrence bypass: got err=%v rej=%q, want ErrRecurrenceExceeded + rejection receipt", err, rej3)
		}
	})
}

func TestCredentialProviderExecutionDateEnforcement(t *testing.T) {
	t.Parallel()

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

	windowStart := time.Date(2026, 7, 10, 12, 0, 0, 0, time.UTC)
	windowEnd := time.Date(2026, 7, 10, 14, 0, 0, 0, time.UTC)

	op, err := mandate.NewOpenPaymentMandateV2Builder().
		CNF(map[string]any{"jwk": agentJWK}).
		AddConstraint(mandate.PaymentReferenceConstraint{ConditionalTransactionID: "oc_cp_exec"}).
		AddConstraint(mandate.PaymentAmountRangeConstraint{Currency: "USD", Max: 5000}).
		AddConstraint(mandate.PaymentExecutionDateConstraint{
			NotBefore: windowStart.Format(time.RFC3339),
			NotAfter:  windowEnd.Format(time.RFC3339),
		}).
		IssuedAt(windowStart.Add(-24 * time.Hour).Unix()).
		ExpiresAt(windowEnd.Add(24 * time.Hour).Unix()).
		Build()
	if err != nil {
		t.Fatalf("OpenPayment Build: %v", err)
	}
	opTok, err := vdc.IssueOpenPaymentMandateV2(userPriv, op, vdc.MandateIssueOptions{})
	if err != nil {
		t.Fatalf("IssueOpenPaymentMandateV2: %v", err)
	}

	newCPAt := func(t *testing.T, at time.Time) *provider.CredentialProvider {
		t.Helper()
		cp, err := provider.NewCredentialProvider(provider.CredentialProviderConfig{
			Issuer:   "https://cp.example",
			Signer:   cpPriv,
			KeyID:    "cp-exec",
			TokenTTL: 10 * time.Minute,
			Clock:    func() time.Time { return at },
			ChainVerifyBase: verify.ChainVerifyOptions{
				RootKey:                      &userPriv.PublicKey,
				AllowMissingExpectedAudNonce: true,
			},
		})
		if err != nil {
			t.Fatalf("NewCredentialProvider: %v", err)
		}
		return cp
	}

	delegateAt := func(t *testing.T, at time.Time, execDate, txnID, nonce string) string {
		t.Helper()
		pm, err := mandate.NewPaymentMandateBuilder().
			TransactionID(txnID).
			Payee(mandate.Merchant{ID: "merch_1", Name: "Acme"}).
			PaymentAmount(mandate.Amount{Currency: "USD", Amount: 1500}).
			PaymentInstrument(mandate.PaymentInstrument{ID: "pm_1", Type: "card"}).
			ExecutionDate(execDate).
			IssuedAt(at.Unix()).
			ExpiresAt(at.Add(2 * time.Hour).Unix()).
			Build()
		if err != nil {
			t.Fatalf("PaymentMandate Build: %v", err)
		}
		chain, err := vdc.DelegateMandate(opTok, agentPriv, vdc.DelegateHopOptions{
			Audience: "https://cp.example",
			Nonce:    nonce,
			IssuedAt: at.Unix(),
		}, pm)
		if err != nil {
			t.Fatalf("DelegateMandate: %v", err)
		}
		return chain
	}

	inWindowExec := windowStart.Add(30 * time.Minute).Format(time.RFC3339)

	// 1. now before not_before with in-window closed.ExecutionDate must fail.
	earlyNow := windowStart.Add(-5 * time.Minute)
	cpEarly := newCPAt(t, earlyNow)
	if _, rej, err := cpEarly.IssuePaymentCredential(t.Context(), provider.IssueCredentialRequest{
		PaymentMandateChain:      delegateAt(t, earlyNow, inWindowExec, "txn_early", "n_early"),
		ExpectedOpenCheckoutHash: "oc_cp_exec",
	}); !errors.Is(err, verify.ErrUnresolvedConstraint) || rej == "" {
		t.Fatalf("early credential issuance: got err=%v rej=%q, want ErrUnresolvedConstraint + rejection receipt", err, rej)
	}

	// 2. now after not_after with in-window closed.ExecutionDate must fail.
	lateNow := windowEnd.Add(5 * time.Minute)
	cpLate := newCPAt(t, lateNow)
	if _, rej, err := cpLate.IssuePaymentCredential(t.Context(), provider.IssueCredentialRequest{
		PaymentMandateChain:      delegateAt(t, lateNow, inWindowExec, "txn_late", "n_late"),
		ExpectedOpenCheckoutHash: "oc_cp_exec",
	}); !errors.Is(err, verify.ErrUnresolvedConstraint) || rej == "" {
		t.Fatalf("late credential issuance: got err=%v rej=%q, want ErrUnresolvedConstraint + rejection receipt", err, rej)
	}

	// 3. Future closed.ExecutionDate exceeding token ExpiresAt (10m TTL) must fail and not reserve budget.
	inWindowNow := windowStart.Add(15 * time.Minute)
	cpNow := newCPAt(t, inWindowNow)
	unreadyExec := inWindowNow.Add(30 * time.Minute).Format(time.RFC3339) // inside [windowStart, windowEnd], beyond 10m TTL
	if _, rej, err := cpNow.IssuePaymentCredential(t.Context(), provider.IssueCredentialRequest{
		PaymentMandateChain:      delegateAt(t, inWindowNow, unreadyExec, "txn_unready", "n_unready"),
		ExpectedOpenCheckoutHash: "oc_cp_exec",
	}); !errors.Is(err, verify.ErrNotYetValid) || rej == "" {
		t.Fatalf("unready future credential issuance: got err=%v rej=%q, want ErrNotYetValid + rejection receipt", err, rej)
	}

	// 4. closed.ExecutionDate within token ExpiresAt window succeeds.
	readyExec := inWindowNow.Add(5 * time.Minute).Format(time.RFC3339)
	cred, rej, err := cpNow.IssuePaymentCredential(t.Context(), provider.IssueCredentialRequest{
		PaymentMandateChain:      delegateAt(t, inWindowNow, readyExec, "txn_ready", "n_ready"),
		ExpectedOpenCheckoutHash: "oc_cp_exec",
	})
	if err != nil || rej != "" || cred == nil {
		t.Fatalf("ready credential issuance failed: err=%v rej=%q cred=%+v", err, rej, cred)
	}
}

func TestCredentialProviderEvaluatesConstraintsOnceAndCanonicalizesCompositeToken(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 7, 10, 12, 0, 0, 0, time.UTC)
	clk := func() time.Time { return now }

	userPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	agentPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	cpPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	agentJWK, _ := vdc.JWKFromPublicKey(&agentPriv.PublicKey)

	const customType = "payment.eval_counter"
	var evalCount atomic.Int32
	reg := verify.DefaultConstraintRegistry()
	reg.RegisterPaymentEvaluator(customType, func(_ mandate.Constraint, _ *mandate.PaymentMandate, _ string, _ *verify.MandateUsageContext) error {
		evalCount.Add(1)
		return nil
	})

	// Issuer includes HTML-significant characters (<, >, &) and non-ASCII UTF-8 to verify RFC 8785 canonicalization.
	cpIssuer := `https://cp.example/issuer?a=1&b=<ok>"café"`
	cp, err := provider.NewCredentialProvider(provider.CredentialProviderConfig{
		Issuer: cpIssuer,
		Signer: cpPriv,
		KeyID:  "cp-once",
		Clock:  clk,
		ChainVerifyBase: verify.ChainVerifyOptions{
			RootKey:                      &userPriv.PublicKey,
			AllowMissingExpectedAudNonce: true,
			Registry:                     reg,
		},
	})
	if err != nil {
		t.Fatalf("NewCredentialProvider: %v", err)
	}

	op, err := mandate.NewOpenPaymentMandateV2Builder().
		CNF(map[string]any{"jwk": agentJWK}).
		AddConstraint(mandate.PaymentReferenceConstraint{ConditionalTransactionID: "open_chk_once"}).
		AddConstraint(mandate.PaymentAmountRangeConstraint{Currency: "USD", Max: 5000}).
		AddConstraint(mandate.PaymentBudgetConstraint{Currency: "USD", Max: 5000}).
		AddConstraint(mandate.RawConstraint{Type: customType, Raw: []byte(`{"type":"payment.eval_counter"}`)}).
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
	pm, err := mandate.NewPaymentMandateBuilder().
		TransactionID("txn_once_1").
		Payee(mandate.Merchant{ID: "merch_1", Name: "Store"}).
		PaymentAmount(mandate.Amount{Currency: "USD", Amount: 1200}).
		PaymentInstrument(mandate.PaymentInstrument{ID: "pm_1", Type: "card"}).
		IssuedAt(now.Unix()).
		ExpiresAt(now.Add(15 * time.Minute).Unix()).
		Build()
	if err != nil {
		t.Fatalf("PaymentMandate Build: %v", err)
	}
	chain, err := vdc.DelegateMandate(opTok, agentPriv, vdc.DelegateHopOptions{
		Audience: cpIssuer,
		Nonce:    "n_once",
		IssuedAt: now.Unix(),
	}, pm)
	if err != nil {
		t.Fatalf("DelegateMandate: %v", err)
	}

	cred, rej, err := cp.IssuePaymentCredential(t.Context(), provider.IssueCredentialRequest{
		PaymentMandateChain:      chain,
		ExpectedOpenCheckoutHash: "open_chk_once",
	})
	if err != nil || rej != "" || cred == nil {
		t.Fatalf("IssuePaymentCredential: err=%v rej=%q cred=%+v", err, rej, cred)
	}
	if got := evalCount.Load(); got != 1 {
		t.Fatalf("expected payment constraint evaluated once per issuance, got %d", got)
	}

	// Verify the composite JWS payload bytes are exact RFC 8785 canonical JSON.
	parsedJWS, err := vdc.VerifyJWS(&cpPriv.PublicKey, cred.Token, vdc.JWSVerifyOptions{
		ExpectedTyp: provider.TypCompositePaymentToken,
	})
	if err != nil {
		t.Fatalf("VerifyJWS: %v", err)
	}
	parsedTok, err := provider.ParseCompositePaymentToken(&cpPriv.PublicKey, cred.Token, now, nil)
	if err != nil {
		t.Fatalf("ParseCompositePaymentToken: %v", err)
	}
	if parsedTok.ISS != cpIssuer {
		t.Fatalf("ISS = %q, want %q", parsedTok.ISS, cpIssuer)
	}
	rawJSON, err := json.Marshal(parsedTok)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	wantCanon, err := jcs.Canonicalize(rawJSON)
	if err != nil {
		t.Fatalf("jcs.Canonicalize: %v", err)
	}
	if !bytes.Equal(parsedJWS.Payload, wantCanon) {
		t.Fatalf("composite token payload not byte-exact RFC 8785:\ngot:  %s\nwant: %s", parsedJWS.Payload, wantCanon)
	}
}
