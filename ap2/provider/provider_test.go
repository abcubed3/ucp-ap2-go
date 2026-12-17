package provider_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ap2/mandate"
	"github.com/abcubed3/ucp-ap2-go/ap2/provider"
	"github.com/abcubed3/ucp-ap2-go/ap2/receipt"
	"github.com/abcubed3/ucp-ap2-go/ap2/vdc"
	"github.com/abcubed3/ucp-ap2-go/ap2/verify"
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
