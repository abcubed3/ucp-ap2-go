package processor_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"math/big"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ap2.abcubed3.dev/mandate"
	"ap2.abcubed3.dev/processor"
	"ap2.abcubed3.dev/provider"
	"ap2.abcubed3.dev/vdc"
	"ap2.abcubed3.dev/verify"
)

func TestProcessorReplayDoubleSettlementZeroTotalAndAllowedAlgs(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	now := time.Date(2026, 7, 10, 12, 0, 0, 0, time.UTC)
	fixedClock := func() time.Time { return now }

	userPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(user): %v", err)
	}
	agentPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(agent): %v", err)
	}
	merchPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(merch): %v", err)
	}
	merchEdPub, merchEdPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	cpPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(cp): %v", err)
	}
	mppPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(mpp): %v", err)
	}
	agentJWK, err := vdc.JWKFromPublicKey(&agentPriv.PublicKey)
	if err != nil {
		t.Fatalf("JWKFromPublicKey: %v", err)
	}

	op, err := mandate.NewOpenPaymentMandateV2Builder().
		CNF(map[string]any{"jwk": agentJWK}).
		AddConstraint(mandate.PaymentReferenceConstraint{ConditionalTransactionID: "oc_sec"}).
		AddConstraint(mandate.PaymentAmountRangeConstraint{Currency: "USD", Max: 5000}).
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

	cp, err := provider.NewCredentialProvider(provider.CredentialProviderConfig{
		Issuer: "https://cp.example",
		Signer: cpPriv,
		KeyID:  "cp-sec",
		Clock:  fixedClock,
		ChainVerifyBase: verify.ChainVerifyOptions{
			RootKey:                      &userPriv.PublicKey,
			AllowMissingExpectedAudNonce: true,
			CheckoutJWTConfig: vdc.CheckoutJWTConfig{
				AllowEdDSACheckoutJWT: true,
			},
		},
	})
	if err != nil {
		t.Fatalf("NewCredentialProvider: %v", err)
	}

	mpp, err := processor.New(processor.Config{
		Issuer:      "https://mpp.example",
		Signer:      mppPriv,
		KeyID:       "mpp-sec",
		CPPublicKey: &cpPriv.PublicKey,
		Clock:       fixedClock,
		ChainVerifyBase: verify.ChainVerifyOptions{
			RootKey:                      &userPriv.PublicKey,
			AllowMissingExpectedAudNonce: true,
			CheckoutJWTConfig: vdc.CheckoutJWTConfig{
				AllowEdDSACheckoutJWT: true,
			},
		},
	})
	if err != nil {
		t.Fatalf("processor.New: %v", err)
	}

	issueForCheckout := func(t *testing.T, chkHash string, amount int64, nonce string) string {
		t.Helper()
		pm, err := mandate.NewPaymentMandateBuilder().
			TransactionID(chkHash).
			Payee(mandate.Merchant{ID: "merch_s", Name: "Sec Store"}).
			PaymentAmount(mandate.Amount{Currency: "USD", Amount: amount}).
			PaymentInstrument(mandate.PaymentInstrument{ID: "pm_card", Type: "card"}).
			IssuedAt(now.Unix()).
			ExpiresAt(now.Add(15 * time.Minute).Unix()).
			Build()
		if err != nil {
			t.Fatalf("PaymentMandate Build: %v", err)
		}
		chain, err := vdc.DelegateMandate(opTok, agentPriv, vdc.DelegateHopOptions{
			Audience: "https://cp.example",
			Nonce:    nonce,
			IssuedAt: now.Unix(),
		}, pm)
		if err != nil {
			t.Fatalf("DelegateMandate: %v", err)
		}
		cred, rej, err := cp.IssuePaymentCredential(ctx, provider.IssueCredentialRequest{
			PaymentMandateChain:      chain,
			ExpectedOpenCheckoutHash: "oc_sec",
		})
		if err != nil || rej != "" {
			t.Fatalf("IssuePaymentCredential: err=%v rej=%q", err, rej)
		}
		return cred.Token
	}

	// 1. Concurrent & sequential replay guard: Authorizer called strictly ONCE.
	chkJWT, chkHash, err := vdc.SignCheckoutJWT(merchPriv, map[string]any{
		"id":       "chk_replay",
		"currency": "USD",
		"merchant": map[string]any{"id": "merch_s", "name": "Sec Store"},
		"totals":   []map[string]any{{"type": "total", "amount": 1500}},
	}, vdc.CheckoutJWTConfig{KeyID: "merch-1"})
	if err != nil {
		t.Fatalf("SignCheckoutJWT: %v", err)
	}
	tok1 := issueForCheckout(t, chkHash, 1500, "n_replay")

	var authCalls atomic.Int32
	var wg sync.WaitGroup
	const workers = 6
	wg.Add(workers)
	var approved atomic.Int32
	for range workers {
		go func() {
			defer wg.Done()
			res, err := mpp.VerifyAndSettlePayment(ctx, processor.SettleRequest{
				PaymentToken:       tok1,
				CheckoutJWT:        chkJWT,
				OpenCheckoutSDHash: "oc_sec",
				MerchantPublicKey:  &merchPriv.PublicKey,
				Authorizer: func(_ context.Context, _ processor.AuthorizeInput) (processor.AuthorizeDecision, error) {
					authCalls.Add(1)
					return processor.AuthorizeDecision{
						Approved:              true,
						PaymentID:             "pay_once",
						PSPConfirmationID:     "psp_1",
						NetworkConfirmationID: "net_1",
					}, nil
				},
			})
			if err == nil && res != nil && res.Approved {
				approved.Add(1)
			}
		}()
	}
	wg.Wait()
	if authCalls.Load() != 1 || approved.Load() != 1 {
		t.Fatalf("expected exactly 1 authorize call and 1 approval, got authCalls=%d approved=%d", authCalls.Load(), approved.Load())
	}

	// Sequential replay after approval must fail closed before Authorizer.
	replayRes, err := mpp.VerifyAndSettlePayment(ctx, processor.SettleRequest{
		PaymentToken:       tok1,
		CheckoutJWT:        chkJWT,
		OpenCheckoutSDHash: "oc_sec",
		MerchantPublicKey:  &merchPriv.PublicKey,
		Authorizer: func(_ context.Context, _ processor.AuthorizeInput) (processor.AuthorizeDecision, error) {
			t.Fatal("Authorizer must NOT be called on replay")
			return processor.AuthorizeDecision{}, nil
		},
	})
	if !errors.Is(err, verify.ErrPaymentBindingMismatch) || replayRes == nil || replayRes.PaymentReceipt == "" {
		t.Fatalf("expected replay ErrPaymentBindingMismatch with signed rejection receipt, got err=%v", err)
	}

	// 2. Zero-total checkout must reject non-zero payment amount.
	zeroJWT, zeroHash, err := vdc.SignCheckoutJWT(merchPriv, map[string]any{
		"id":       "chk_zero",
		"currency": "USD",
		"merchant": map[string]any{"id": "merch_s", "name": "Sec Store"},
		"totals":   []map[string]any{{"type": "total", "amount": 0}},
	}, vdc.CheckoutJWTConfig{KeyID: "merch-1"})
	if err != nil {
		t.Fatalf("SignCheckoutJWT(zero): %v", err)
	}
	tokZero := issueForCheckout(t, zeroHash, 500, "n_zero")
	if _, err := mpp.VerifyAndSettlePayment(ctx, processor.SettleRequest{
		PaymentToken:       tokZero,
		CheckoutJWT:        zeroJWT,
		OpenCheckoutSDHash: "oc_sec",
		MerchantPublicKey:  &merchPriv.PublicKey,
		Authorizer: func(_ context.Context, _ processor.AuthorizeInput) (processor.AuthorizeDecision, error) {
			t.Fatal("Authorizer must NOT be called for amount mismatch against $0.00 checkout")
			return processor.AuthorizeDecision{}, nil
		},
	}); !errors.Is(err, verify.ErrPaymentBindingMismatch) {
		t.Fatalf("expected ErrPaymentBindingMismatch for $5 vs $0 checkout, got %v", err)
	}

	// 3. AllowedCheckoutJWTAlgs must be enforced.
	edJWT, edHash, err := vdc.SignCheckoutJWT(merchEdPriv, map[string]any{
		"id":       "chk_ed",
		"nonce":    "0123456789abcdef0123456789abcdef",
		"currency": "USD",
		"merchant": map[string]any{"id": "merch_s", "name": "Sec Store"},
		"totals":   []map[string]any{{"type": "total", "amount": 1500}},
	}, vdc.CheckoutJWTConfig{KeyID: "merch-ed", AllowEdDSACheckoutJWT: true})
	if err != nil {
		t.Fatalf("SignCheckoutJWT(ed): %v", err)
	}
	tokEd := issueForCheckout(t, edHash, 1500, "n_ed")
	if _, err := mpp.VerifyAndSettlePayment(ctx, processor.SettleRequest{
		PaymentToken:           tokEd,
		CheckoutJWT:            edJWT,
		OpenCheckoutSDHash:     "oc_sec",
		MerchantPublicKey:      merchEdPub,
		AllowedCheckoutJWTAlgs: []string{"ES256"},
		Authorizer: func(_ context.Context, _ processor.AuthorizeInput) (processor.AuthorizeDecision, error) {
			t.Fatal("Authorizer must NOT be called when checkout JWT alg is disallowed")
			return processor.AuthorizeDecision{}, nil
		},
	}); !errors.Is(err, verify.ErrCheckoutDigestMismatch) {
		t.Fatalf("expected ErrCheckoutDigestMismatch for disallowed checkout JWT alg, got %v", err)
	}
}

type failingSettlementStore struct {
	err error
}

func (f failingSettlementStore) BeginSettlement(context.Context, string) error {
	return f.err
}

func (f failingSettlementStore) FinishSettlement(context.Context, string, bool) error {
	return nil
}

func TestProcessorSharedSettlementStoreAcrossReplicas(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	now := time.Date(2026, 7, 10, 12, 0, 0, 0, time.UTC)
	fixedClock := func() time.Time { return now }

	userPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(user): %v", err)
	}
	agentPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(agent): %v", err)
	}
	merchPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(merch): %v", err)
	}
	cpPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(cp): %v", err)
	}
	mppPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(mpp): %v", err)
	}
	agentJWK, err := vdc.JWKFromPublicKey(&agentPriv.PublicKey)
	if err != nil {
		t.Fatalf("JWKFromPublicKey: %v", err)
	}

	op, err := mandate.NewOpenPaymentMandateV2Builder().
		CNF(map[string]any{"jwk": agentJWK}).
		AddConstraint(mandate.PaymentReferenceConstraint{ConditionalTransactionID: "oc_rep"}).
		AddConstraint(mandate.PaymentAmountRangeConstraint{Currency: "USD", Max: 5000}).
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
	cp, err := provider.NewCredentialProvider(provider.CredentialProviderConfig{
		Issuer: "https://cp.example",
		Signer: cpPriv,
		KeyID:  "cp-rep",
		Clock:  fixedClock,
		ChainVerifyBase: verify.ChainVerifyOptions{
			RootKey:                      &userPriv.PublicKey,
			AllowMissingExpectedAudNonce: true,
		},
	})
	if err != nil {
		t.Fatalf("NewCredentialProvider: %v", err)
	}
	chkJWT, chkHash, err := vdc.SignCheckoutJWT(merchPriv, map[string]any{
		"id":       "chk_rep",
		"currency": "USD",
		"merchant": map[string]any{"id": "merch_r", "name": "Rep Store"},
		"totals":   []map[string]any{{"type": "total", "amount": 1500}},
	}, vdc.CheckoutJWTConfig{KeyID: "merch-1"})
	if err != nil {
		t.Fatalf("SignCheckoutJWT: %v", err)
	}
	pm, err := mandate.NewPaymentMandateBuilder().
		TransactionID(chkHash).
		Payee(mandate.Merchant{ID: "merch_r", Name: "Rep Store"}).
		PaymentAmount(mandate.Amount{Currency: "USD", Amount: 1500}).
		PaymentInstrument(mandate.PaymentInstrument{ID: "pm_card", Type: "card"}).
		IssuedAt(now.Unix()).
		ExpiresAt(now.Add(15 * time.Minute).Unix()).
		Build()
	if err != nil {
		t.Fatalf("PaymentMandate Build: %v", err)
	}
	chain, err := vdc.DelegateMandate(opTok, agentPriv, vdc.DelegateHopOptions{
		Audience: "https://cp.example",
		Nonce:    "n_rep",
		IssuedAt: now.Unix(),
	}, pm)
	if err != nil {
		t.Fatalf("DelegateMandate: %v", err)
	}
	cred, rej, err := cp.IssuePaymentCredential(ctx, provider.IssueCredentialRequest{
		PaymentMandateChain:      chain,
		ExpectedOpenCheckoutHash: "oc_rep",
	})
	if err != nil || rej != "" {
		t.Fatalf("IssuePaymentCredential: err=%v rej=%q", err, rej)
	}

	shared := processor.NewMemorySettlementStore()
	baseCfg := func(store processor.SettlementStore) processor.Config {
		return processor.Config{
			Issuer:          "https://mpp.example",
			Signer:          mppPriv,
			KeyID:           "mpp-rep",
			CPPublicKey:     &cpPriv.PublicKey,
			SettlementStore: store,
			Clock:           fixedClock,
			ChainVerifyBase: verify.ChainVerifyOptions{
				RootKey:                      &userPriv.PublicKey,
				AllowMissingExpectedAudNonce: true,
			},
		}
	}
	mpp1, err := processor.New(baseCfg(shared))
	if err != nil {
		t.Fatalf("processor.New(1): %v", err)
	}
	mpp2, err := processor.New(baseCfg(shared))
	if err != nil {
		t.Fatalf("processor.New(2): %v", err)
	}

	// 1. Concurrent settlement across two replicas sharing SettlementStore allows strictly one authorizer call.
	var authCalls atomic.Int32
	var okCalls atomic.Int32
	var wg sync.WaitGroup
	wg.Add(2)
	for _, p := range []*processor.Processor{mpp1, mpp2} {
		go func(proc *processor.Processor) {
			defer wg.Done()
			res, sErr := proc.VerifyAndSettlePayment(ctx, processor.SettleRequest{
				PaymentToken:       cred.Token,
				CheckoutJWT:        chkJWT,
				OpenCheckoutSDHash: "oc_rep",
				MerchantPublicKey:  &merchPriv.PublicKey,
				Authorizer: func(_ context.Context, _ processor.AuthorizeInput) (processor.AuthorizeDecision, error) {
					authCalls.Add(1)
					time.Sleep(10 * time.Millisecond)
					return processor.AuthorizeDecision{
						Approved:              true,
						PaymentID:             "pay_rep",
						PSPConfirmationID:     "psp_rep",
						NetworkConfirmationID: "net_rep",
					}, nil
				},
			})
			if sErr == nil && res != nil && res.Approved {
				okCalls.Add(1)
			}
		}(p)
	}
	wg.Wait()
	if authCalls.Load() != 1 || okCalls.Load() != 1 {
		t.Fatalf("expected strictly 1 authorization/approval across replicas, got auth=%d ok=%d", authCalls.Load(), okCalls.Load())
	}

	// 2. Subsequent replay on replica 2 is rejected.
	if _, err := mpp2.VerifyAndSettlePayment(ctx, processor.SettleRequest{
		PaymentToken:       cred.Token,
		CheckoutJWT:        chkJWT,
		OpenCheckoutSDHash: "oc_rep",
		MerchantPublicKey:  &merchPriv.PublicKey,
		Authorizer: func(_ context.Context, _ processor.AuthorizeInput) (processor.AuthorizeDecision, error) {
			t.Fatal("Authorizer must NOT be called on replay against replica 2")
			return processor.AuthorizeDecision{}, nil
		},
	}); !errors.Is(err, verify.ErrPaymentBindingMismatch) {
		t.Fatalf("expected ErrPaymentBindingMismatch on replay, got %v", err)
	}

	// 3. BeginSettlement error fails closed with a signed rejection receipt.
	storeErr := errors.New("settlement store unavailable")
	mppFail, err := processor.New(baseCfg(failingSettlementStore{err: storeErr}))
	if err != nil {
		t.Fatalf("processor.New(fail): %v", err)
	}
	res, err := mppFail.VerifyAndSettlePayment(ctx, processor.SettleRequest{
		PaymentToken:       cred.Token,
		CheckoutJWT:        chkJWT,
		OpenCheckoutSDHash: "oc_rep",
		MerchantPublicKey:  &merchPriv.PublicKey,
		Authorizer: func(_ context.Context, _ processor.AuthorizeInput) (processor.AuthorizeDecision, error) {
			t.Fatal("Authorizer must NOT be called when SettlementStore.BeginSettlement fails")
			return processor.AuthorizeDecision{}, nil
		},
	})
	if !errors.Is(err, storeErr) {
		t.Fatalf("expected %v, got %v", storeErr, err)
	}
	if res == nil || res.Approved || res.PaymentReceipt == "" {
		t.Fatalf("expected signed rejection receipt on store error, got %+v", res)
	}
}

func TestProcessorRejectsMalleatedHighSMandateChain(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	now := time.Date(2026, 7, 10, 12, 0, 0, 0, time.UTC)
	fixedClock := func() time.Time { return now }

	userPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(user): %v", err)
	}
	agentPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(agent): %v", err)
	}
	merchPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(merch): %v", err)
	}
	mppPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(mpp): %v", err)
	}
	agentJWK, err := vdc.JWKFromPublicKey(&agentPriv.PublicKey)
	if err != nil {
		t.Fatalf("JWKFromPublicKey: %v", err)
	}

	op, err := mandate.NewOpenPaymentMandateV2Builder().
		CNF(map[string]any{"jwk": agentJWK}).
		AddConstraint(mandate.PaymentReferenceConstraint{ConditionalTransactionID: "oc_highs"}).
		AddConstraint(mandate.PaymentAmountRangeConstraint{Currency: "USD", Max: 5000}).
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

	chkJWT, chkHash, err := vdc.SignCheckoutJWT(merchPriv, map[string]any{
		"id":       "chk_highs",
		"currency": "USD",
		"merchant": map[string]any{"id": "merch_h", "name": "HighS Store"},
		"totals":   []map[string]any{{"type": "total", "amount": 1200}},
	}, vdc.CheckoutJWTConfig{KeyID: "merch-h"})
	if err != nil {
		t.Fatalf("SignCheckoutJWT: %v", err)
	}

	pm, err := mandate.NewPaymentMandateBuilder().
		TransactionID(chkHash).
		Payee(mandate.Merchant{ID: "merch_h", Name: "HighS Store"}).
		PaymentAmount(mandate.Amount{Currency: "USD", Amount: 1200}).
		PaymentInstrument(mandate.PaymentInstrument{ID: "pm_card", Type: "card"}).
		IssuedAt(now.Unix()).
		ExpiresAt(now.Add(15 * time.Minute).Unix()).
		Build()
	if err != nil {
		t.Fatalf("PaymentMandate Build: %v", err)
	}
	chain, err := vdc.DelegateMandate(opTok, agentPriv, vdc.DelegateHopOptions{
		Audience: "https://mpp.example",
		Nonce:    "n_highs",
		IssuedAt: now.Unix(),
	}, pm)
	if err != nil {
		t.Fatalf("DelegateMandate: %v", err)
	}

	malleatedChain := malleateTerminalHopHighS(t, chain)

	sharedStore := processor.NewMemorySettlementStore()
	mppStrict, err := processor.New(processor.Config{
		Issuer:          "https://mpp.example",
		Signer:          mppPriv,
		KeyID:           "mpp-highs",
		SettlementStore: sharedStore,
		Clock:           fixedClock,
		ChainVerifyBase: verify.ChainVerifyOptions{
			RootKey:                      &userPriv.PublicKey,
			AllowMissingExpectedAudNonce: true,
		},
	})
	if err != nil {
		t.Fatalf("processor.New(strict): %v", err)
	}

	// 1. Canonical chain settles cleanly once.
	res, err := mppStrict.VerifyAndSettlePayment(ctx, processor.SettleRequest{
		PaymentMandateChain: chain,
		CheckoutJWT:         chkJWT,
		OpenCheckoutSDHash:  "oc_highs",
		MerchantPublicKey:   &merchPriv.PublicKey,
		Authorizer: func(_ context.Context, _ processor.AuthorizeInput) (processor.AuthorizeDecision, error) {
			return processor.AuthorizeDecision{
				Approved:              true,
				PaymentID:             "pay_canon",
				PSPConfirmationID:     "psp_1",
				NetworkConfirmationID: "net_1",
			}, nil
		},
	})
	if err != nil || res == nil || !res.Approved {
		t.Fatalf("canonical settlement failed: res=%+v err=%v", res, err)
	}

	// 2. Malleated high-S terminal signature fails closed under strict verification before Authorizer.
	if _, err := mppStrict.VerifyAndSettlePayment(ctx, processor.SettleRequest{
		PaymentMandateChain: malleatedChain,
		CheckoutJWT:         chkJWT,
		OpenCheckoutSDHash:  "oc_highs",
		MerchantPublicKey:   &merchPriv.PublicKey,
		Authorizer: func(_ context.Context, _ processor.AuthorizeInput) (processor.AuthorizeDecision, error) {
			t.Fatal("Authorizer must NOT be called for high-S malleated chain")
			return processor.AuthorizeDecision{}, nil
		},
	}); !errors.Is(err, verify.ErrSignatureInvalid) {
		t.Fatalf("expected verify.ErrSignatureInvalid for high-S chain, got %v", err)
	}

	// 3. Defense in depth: even with AllowHighSECDSA=true, canonicalized ClosedPaymentReference blocks replay.
	mppCompat, err := processor.New(processor.Config{
		Issuer:          "https://mpp.example",
		Signer:          mppPriv,
		KeyID:           "mpp-highs-compat",
		SettlementStore: sharedStore,
		Clock:           fixedClock,
		ChainVerifyBase: verify.ChainVerifyOptions{
			RootKey:                      &userPriv.PublicKey,
			AllowMissingExpectedAudNonce: true,
			AllowHighSECDSA:              true,
		},
	})
	if err != nil {
		t.Fatalf("processor.New(compat): %v", err)
	}
	if _, err := mppCompat.VerifyAndSettlePayment(ctx, processor.SettleRequest{
		PaymentMandateChain: malleatedChain,
		CheckoutJWT:         chkJWT,
		OpenCheckoutSDHash:  "oc_highs",
		MerchantPublicKey:   &merchPriv.PublicKey,
		Authorizer: func(_ context.Context, _ processor.AuthorizeInput) (processor.AuthorizeDecision, error) {
			t.Fatal("Authorizer must NOT be called on malleated replay even in compat mode")
			return processor.AuthorizeDecision{}, nil
		},
	}); !errors.Is(err, verify.ErrPaymentBindingMismatch) {
		t.Fatalf("expected verify.ErrPaymentBindingMismatch on malleated replay in compat mode, got %v", err)
	}
}

func malleateTerminalHopHighS(t *testing.T, chain string) string {
	t.Helper()
	hops := strings.Split(chain, "~~")
	lastIdx := len(hops) - 1
	jwtPart, rest, hasTilde := strings.Cut(hops[lastIdx], "~")
	parts := strings.Split(jwtPart, ".")
	if len(parts) != 3 {
		t.Fatalf("expected 3 JWT segments, got %d", len(parts))
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		t.Fatalf("DecodeString: %v", err)
	}
	order := elliptic.P256().Params().N
	highS := new(big.Int).Sub(order, new(big.Int).SetBytes(sig[32:]))
	out := make([]byte, 64)
	copy(out[:32], sig[:32])
	highS.FillBytes(out[32:])
	malleatedJWT := parts[0] + "." + parts[1] + "." + base64.RawURLEncoding.EncodeToString(out)
	if hasTilde {
		hops[lastIdx] = malleatedJWT + "~" + rest
	} else {
		hops[lastIdx] = malleatedJWT
	}
	return strings.Join(hops, "~~")
}

func TestProcessorExecutionDateEnforcement(t *testing.T) {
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
	merchPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(merch): %v", err)
	}
	mppPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(mpp): %v", err)
	}
	agentJWK, err := vdc.JWKFromPublicKey(&agentPriv.PublicKey)
	if err != nil {
		t.Fatalf("JWKFromPublicKey: %v", err)
	}

	windowStart := time.Date(2026, 7, 10, 12, 0, 0, 0, time.UTC)
	windowEnd := time.Date(2026, 7, 10, 13, 0, 0, 0, time.UTC)

	op, err := mandate.NewOpenPaymentMandateV2Builder().
		CNF(map[string]any{"jwk": agentJWK}).
		AddConstraint(mandate.PaymentReferenceConstraint{ConditionalTransactionID: "oc_exec"}).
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

	chkJWT, chkHash, err := vdc.SignCheckoutJWT(merchPriv, map[string]any{
		"id":       "chk_exec",
		"currency": "USD",
		"merchant": map[string]any{"id": "merch_e", "name": "Exec Store"},
		"totals":   []map[string]any{{"type": "total", "amount": 1500}},
	}, vdc.CheckoutJWTConfig{KeyID: "merch-1"})
	if err != nil {
		t.Fatalf("SignCheckoutJWT: %v", err)
	}

	makeChain := func(t *testing.T, at time.Time, execDate, nonce string) string {
		t.Helper()
		pm, err := mandate.NewPaymentMandateBuilder().
			TransactionID(chkHash).
			Payee(mandate.Merchant{ID: "merch_e", Name: "Exec Store"}).
			PaymentAmount(mandate.Amount{Currency: "USD", Amount: 1500}).
			PaymentInstrument(mandate.PaymentInstrument{ID: "pm_card", Type: "card"}).
			ExecutionDate(execDate).
			IssuedAt(at.Unix()).
			ExpiresAt(at.Add(2 * time.Hour).Unix()).
			Build()
		if err != nil {
			t.Fatalf("PaymentMandate Build: %v", err)
		}
		chain, err := vdc.DelegateMandate(opTok, agentPriv, vdc.DelegateHopOptions{
			Audience: "https://mpp.example",
			Nonce:    nonce,
			IssuedAt: at.Unix(),
		}, pm)
		if err != nil {
			t.Fatalf("DelegateMandate: %v", err)
		}
		return chain
	}

	newProc := func(t *testing.T, at time.Time, skew time.Duration, allowScheduled bool) *processor.Processor {
		t.Helper()
		p, err := processor.New(processor.Config{
			Issuer:                   "https://mpp.example",
			Signer:                   mppPriv,
			KeyID:                    "mpp-exec",
			AllowScheduledSettlement: allowScheduled,
			Clock:                    func() time.Time { return at },
			ChainVerifyBase: verify.ChainVerifyOptions{
				RootKey:                      &userPriv.PublicKey,
				AllowMissingExpectedAudNonce: true,
				ClockSkew:                    skew,
			},
		})
		if err != nil {
			t.Fatalf("processor.New: %v", err)
		}
		return p
	}

	inWindowExec := windowStart.Add(30 * time.Minute).Format(time.RFC3339)

	// 1. now before not_before with in-window closed.ExecutionDate must fail before Authorizer.
	earlyNow := windowStart.Add(-5 * time.Minute)
	earlyProc := newProc(t, earlyNow, 0, false)
	res, err := earlyProc.VerifyAndSettlePayment(ctx, processor.SettleRequest{
		PaymentMandateChain: makeChain(t, earlyNow, inWindowExec, "n_early"),
		CheckoutJWT:         chkJWT,
		OpenCheckoutSDHash:  "oc_exec",
		MerchantPublicKey:   &merchPriv.PublicKey,
		Authorizer: func(_ context.Context, _ processor.AuthorizeInput) (processor.AuthorizeDecision, error) {
			t.Fatal("Authorizer must NOT be called before not_before")
			return processor.AuthorizeDecision{}, nil
		},
	})
	if !errors.Is(err, verify.ErrUnresolvedConstraint) || res == nil || res.PaymentReceipt == "" {
		t.Fatalf("early settlement: got err=%v res=%+v, want ErrUnresolvedConstraint + signed rejection receipt", err, res)
	}

	// 2. now after not_after with in-window closed.ExecutionDate must fail before Authorizer.
	lateNow := windowEnd.Add(5 * time.Minute)
	lateProc := newProc(t, lateNow, 0, false)
	res, err = lateProc.VerifyAndSettlePayment(ctx, processor.SettleRequest{
		PaymentMandateChain: makeChain(t, lateNow, inWindowExec, "n_late"),
		CheckoutJWT:         chkJWT,
		OpenCheckoutSDHash:  "oc_exec",
		MerchantPublicKey:   &merchPriv.PublicKey,
		Authorizer: func(_ context.Context, _ processor.AuthorizeInput) (processor.AuthorizeDecision, error) {
			t.Fatal("Authorizer must NOT be called after not_after")
			return processor.AuthorizeDecision{}, nil
		},
	})
	if !errors.Is(err, verify.ErrUnresolvedConstraint) || res == nil || res.PaymentReceipt == "" {
		t.Fatalf("late settlement: got err=%v res=%+v, want ErrUnresolvedConstraint + signed rejection receipt", err, res)
	}

	// 3. Future closed.ExecutionDate beyond ClockSkew must be rejected on immediate settlement.
	inWindowNow := windowStart.Add(10 * time.Minute)
	futureExec := inWindowNow.Add(15 * time.Minute).Format(time.RFC3339) // inside [windowStart, windowEnd], but 15m in future
	immProc := newProc(t, inWindowNow, 30*time.Second, false)
	futureChain := makeChain(t, inWindowNow, futureExec, "n_future")
	res, err = immProc.VerifyAndSettlePayment(ctx, processor.SettleRequest{
		PaymentMandateChain: futureChain,
		CheckoutJWT:         chkJWT,
		OpenCheckoutSDHash:  "oc_exec",
		MerchantPublicKey:   &merchPriv.PublicKey,
		Authorizer: func(_ context.Context, _ processor.AuthorizeInput) (processor.AuthorizeDecision, error) {
			t.Fatal("Authorizer must NOT be called for future ExecutionDate on immediate settlement")
			return processor.AuthorizeDecision{}, nil
		},
	})
	if !errors.Is(err, verify.ErrNotYetValid) || res == nil || res.PaymentReceipt == "" {
		t.Fatalf("future immediate settlement: got err=%v res=%+v, want ErrNotYetValid + signed rejection receipt", err, res)
	}

	// 4. Future closed.ExecutionDate within ClockSkew succeeds and forwards ExecutionDate to Authorizer.
	skewExec := inWindowNow.Add(15 * time.Second).Format(time.RFC3339)
	var gotExecDate string
	res, err = immProc.VerifyAndSettlePayment(ctx, processor.SettleRequest{
		PaymentMandateChain: makeChain(t, inWindowNow, skewExec, "n_skew"),
		CheckoutJWT:         chkJWT,
		OpenCheckoutSDHash:  "oc_exec",
		MerchantPublicKey:   &merchPriv.PublicKey,
		Authorizer: func(_ context.Context, in processor.AuthorizeInput) (processor.AuthorizeDecision, error) {
			gotExecDate = in.ExecutionDate
			return processor.AuthorizeDecision{
				Approved:              true,
				PaymentID:             "pay_skew",
				PSPConfirmationID:     "psp_skew",
				NetworkConfirmationID: "net_skew",
			}, nil
		},
	})
	if err != nil || res == nil || !res.Approved {
		t.Fatalf("within-skew settlement failed: err=%v res=%+v", err, res)
	}
	if gotExecDate != skewExec {
		t.Fatalf("AuthorizeInput.ExecutionDate = %q, want %q", gotExecDate, skewExec)
	}

	// 5. Future closed.ExecutionDate succeeds when AllowScheduledSettlement is enabled and forwards ExecutionDate.
	schedProc := newProc(t, inWindowNow, 0, true)
	gotExecDate = ""
	res, err = schedProc.VerifyAndSettlePayment(ctx, processor.SettleRequest{
		PaymentMandateChain: futureChain,
		CheckoutJWT:         chkJWT,
		OpenCheckoutSDHash:  "oc_exec",
		MerchantPublicKey:   &merchPriv.PublicKey,
		Authorizer: func(_ context.Context, in processor.AuthorizeInput) (processor.AuthorizeDecision, error) {
			gotExecDate = in.ExecutionDate
			return processor.AuthorizeDecision{
				Approved:              true,
				PaymentID:             "pay_sched",
				PSPConfirmationID:     "psp_sched",
				NetworkConfirmationID: "net_sched",
			}, nil
		},
	})
	if err != nil || res == nil || !res.Approved {
		t.Fatalf("scheduled settlement failed: err=%v res=%+v", err, res)
	}
	if gotExecDate != futureExec {
		t.Fatalf("AuthorizeInput.ExecutionDate = %q, want %q", gotExecDate, futureExec)
	}
}

type failingFinishSettlementStore struct {
	inner     *processor.MemorySettlementStore
	finishErr error
}

func (s failingFinishSettlementStore) BeginSettlement(ctx context.Context, closedReference string) error {
	return s.inner.BeginSettlement(ctx, closedReference)
}

func (s failingFinishSettlementStore) FinishSettlement(_ context.Context, _ string, _ bool) error {
	return s.finishErr
}

func TestProcessorFinishSettlementErrorSurfacing(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	now := time.Date(2026, 8, 1, 12, 0, 0, 0, time.UTC)
	fixedClock := func() time.Time { return now }

	userPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(user): %v", err)
	}
	agentPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(agent): %v", err)
	}
	merchPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(merch): %v", err)
	}
	mppPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(mpp): %v", err)
	}
	agentJWK, err := vdc.JWKFromPublicKey(&agentPriv.PublicKey)
	if err != nil {
		t.Fatalf("JWKFromPublicKey: %v", err)
	}
	chkJWT, chkHash, err := vdc.SignCheckoutJWT(merchPriv, []byte(`{"merchant":{"id":"m_fin","name":"Fin Store"},"totals":[{"type":"total","amount":1500}],"currency":"USD"}`), vdc.CheckoutJWTConfig{KeyID: "merch-fin"})
	if err != nil {
		t.Fatalf("SignCheckoutJWT: %v", err)
	}
	op, err := mandate.NewOpenPaymentMandateV2Builder().
		CNF(map[string]any{"jwk": agentJWK}).
		AddConstraint(mandate.PaymentReferenceConstraint{ConditionalTransactionID: "oc_fin"}).
		AddConstraint(mandate.PaymentAmountRangeConstraint{Currency: "USD", Max: 5000}).
		IssuedAt(now.Unix()).
		ExpiresAt(now.Add(time.Hour).Unix()).
		Build()
	if err != nil {
		t.Fatalf("OpenPaymentMandateV2Builder: %v", err)
	}
	opTok, err := vdc.IssueOpenPaymentMandateV2(userPriv, op, vdc.MandateIssueOptions{})
	if err != nil {
		t.Fatalf("IssueOpenPaymentMandateV2: %v", err)
	}

	makeChain := func(t *testing.T, nonce string) string {
		t.Helper()
		pm, err := mandate.NewPaymentMandateBuilder().
			TransactionID(chkHash).
			Payee(mandate.Merchant{ID: "m_fin", Name: "Fin Store"}).
			PaymentAmount(mandate.Amount{Currency: "USD", Amount: 1500}).
			PaymentInstrument(mandate.PaymentInstrument{ID: "card_1", Type: "tokenized_card"}).
			IssuedAt(now.Unix()).
			ExpiresAt(now.Add(30 * time.Minute).Unix()).
			Build()
		if err != nil {
			t.Fatalf("PaymentMandateBuilder: %v", err)
		}
		chain, err := vdc.DelegateMandate(opTok, agentPriv, vdc.DelegateHopOptions{
			Audience: "https://mpp.example",
			Nonce:    nonce,
			IssuedAt: now.Unix(),
		}, pm)
		if err != nil {
			t.Fatalf("DelegateMandate: %v", err)
		}
		return chain
	}

	tests := []struct {
		name         string
		approved     bool
		authErr      error
		wantApproved bool
		wantErr      bool
	}{
		{name: "approved", approved: true, wantApproved: true},
		{name: "declined", approved: false, wantApproved: false},
		{name: "authorizer_error", authErr: errors.New("psp timeout"), wantApproved: false, wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			wantFinErr := errors.New("db write failed")
			var hookCalled bool
			var hookApproved bool
			var hookRef string
			var hookErr error
			mpp, err := processor.New(processor.Config{
				Issuer: "https://mpp.example",
				Signer: mppPriv,
				KeyID:  "mpp-fin",
				SettlementStore: failingFinishSettlementStore{
					inner:     processor.NewMemorySettlementStore(),
					finishErr: wantFinErr,
				},
				Clock: fixedClock,
				ChainVerifyBase: verify.ChainVerifyOptions{
					RootKey:                      &userPriv.PublicKey,
					AllowMissingExpectedAudNonce: true,
				},
				OnSettlementStoreError: func(_ context.Context, ref string, approved bool, err error) {
					hookCalled = true
					hookRef = ref
					hookApproved = approved
					hookErr = err
				},
			})
			if err != nil {
				t.Fatalf("processor.New: %v", err)
			}

			res, err := mpp.VerifyAndSettlePayment(ctx, processor.SettleRequest{
				PaymentMandateChain: makeChain(t, "n_"+tc.name),
				CheckoutJWT:         chkJWT,
				OpenCheckoutSDHash:  "oc_fin",
				MerchantPublicKey:   &merchPriv.PublicKey,
				Authorizer: func(_ context.Context, _ processor.AuthorizeInput) (processor.AuthorizeDecision, error) {
					if tc.authErr != nil {
						return processor.AuthorizeDecision{}, tc.authErr
					}
					return processor.AuthorizeDecision{
						Approved:              tc.approved,
						PaymentID:             "pay_" + tc.name,
						PSPConfirmationID:     "psp_1",
						NetworkConfirmationID: "net_1",
					}, nil
				},
			})
			if tc.wantErr && !errors.Is(err, tc.authErr) {
				t.Fatalf("err = %v, want %v", err, tc.authErr)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("unexpected err: %v", err)
			}
			if res == nil || res.Approved != tc.wantApproved || res.PaymentReceipt == "" {
				t.Fatalf("res = %+v, want approved=%v with signed receipt", res, tc.wantApproved)
			}
			if !errors.Is(res.SettlementStoreErr, wantFinErr) {
				t.Fatalf("SettlementStoreErr = %v, want %v", res.SettlementStoreErr, wantFinErr)
			}
			if !hookCalled || hookRef != res.ClosedReference || hookApproved != tc.wantApproved || !errors.Is(hookErr, wantFinErr) {
				t.Fatalf("hook mismatch: called=%v ref=%q (want %q) approved=%v (want %v) err=%v",
					hookCalled, hookRef, res.ClosedReference, hookApproved, tc.wantApproved, hookErr)
			}
		})
	}
}

func TestMemorySettlementStoreWithMaxSettledRefs(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	store := processor.NewMemorySettlementStoreWithOptions(processor.WithMaxSettledRefs(2))

	for _, ref := range []string{"r1", "r2"} {
		if err := store.BeginSettlement(ctx, ref); err != nil {
			t.Fatalf("BeginSettlement(%s): %v", ref, err)
		}
		if err := store.FinishSettlement(ctx, ref, true); err != nil {
			t.Fatalf("FinishSettlement(%s): %v", ref, err)
		}
	}
	if err := store.BeginSettlement(ctx, "r1"); !errors.Is(err, verify.ErrPaymentBindingMismatch) {
		t.Fatalf("expected r1 still settled, got %v", err)
	}
	if err := store.BeginSettlement(ctx, "r3"); err != nil {
		t.Fatalf("BeginSettlement(r3): %v", err)
	}
	if err := store.FinishSettlement(ctx, "r3", true); err != nil {
		t.Fatalf("FinishSettlement(r3): %v", err)
	}
	// Ring size is 2, so r1 should have been evicted while r2 and r3 remain settled.
	if err := store.BeginSettlement(ctx, "r2"); !errors.Is(err, verify.ErrPaymentBindingMismatch) {
		t.Fatalf("expected r2 still settled, got %v", err)
	}
	if err := store.BeginSettlement(ctx, "r1"); err != nil {
		t.Fatalf("expected r1 evicted after r3 settled, got %v", err)
	}
}

func TestProcessorFailClosedOmittedCheckoutFields(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	now := time.Date(2026, 7, 10, 12, 0, 0, 0, time.UTC)
	fixedClock := func() time.Time { return now }

	userPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(user): %v", err)
	}
	merchPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(merch): %v", err)
	}
	mppPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(mpp): %v", err)
	}
	userJWK, err := vdc.JWKFromPublicKey(&userPriv.PublicKey)
	if err != nil {
		t.Fatalf("JWKFromPublicKey: %v", err)
	}

	newProc := func(t *testing.T, requireMerchant bool) *processor.Processor {
		t.Helper()
		p, err := processor.New(processor.Config{
			Issuer: "https://mpp.example",
			Signer: mppPriv,
			KeyID:  "mpp-fail-closed",
			Clock:  fixedClock,
			ChainVerifyBase: verify.ChainVerifyOptions{
				RootKey:                      &userPriv.PublicKey,
				AllowMissingExpectedAudNonce: true,
				RequireCheckoutMerchant:      requireMerchant,
			},
		})
		if err != nil {
			t.Fatalf("processor.New: %v", err)
		}
		return p
	}

	issuePaymentChain := func(t *testing.T, chkHash string, amt mandate.Amount, nonce string) string {
		t.Helper()
		pm, err := mandate.NewPaymentMandateBuilder().
			TransactionID(chkHash).
			Payee(mandate.Merchant{ID: "merch_1", Name: "Shop"}).
			PaymentAmount(amt).
			PaymentInstrument(mandate.PaymentInstrument{ID: "pi_1", Type: "card"}).
			IssuedAt(now.Unix()).
			ExpiresAt(now.Add(15 * time.Minute).Unix()).
			Build()
		if err != nil {
			t.Fatalf("PaymentMandate Build: %v", err)
		}
		tok, err := vdc.IssueDirectPaymentMandate(userPriv, pm, vdc.MandateIssueOptions{
			CNF: userJWK,
			KeyBinding: &vdc.KeyBindingOptions{
				HolderSigner: userPriv,
				Audience:     "https://mpp.example",
				Nonce:        nonce,
				IssuedAt:     now.Unix(),
			},
		})
		if err != nil {
			t.Fatalf("IssueDirectPaymentMandate: %v", err)
		}
		return tok
	}

	rejectCases := []struct {
		name            string
		payload         map[string]any
		payAmt          mandate.Amount
		requireMerchant bool
	}{
		{
			name:    "minimal_omitted_fields",
			payload: map[string]any{"id": "chk_omitted_fields_1", "line_items": []any{}},
			payAmt:  mandate.Amount{Amount: 99999, Currency: "EUR"},
		},
		{
			name: "non_total_type_subtotal_only",
			payload: map[string]any{
				"id":       "chk_subtotal_only",
				"currency": "USD",
				"totals":   []map[string]any{{"type": "subtotal", "amount": 5000}},
			},
			payAmt: mandate.Amount{Amount: 5000, Currency: "USD"},
		},
		{
			name: "omitted_currency",
			payload: map[string]any{
				"id":     "chk_no_currency",
				"totals": []map[string]any{{"type": "total", "amount": 5000}},
			},
			payAmt: mandate.Amount{Amount: 5000, Currency: "USD"},
		},
		{
			name: "zero_total_with_nonzero_payment",
			payload: map[string]any{
				"id":       "chk_zero_mismatch",
				"currency": "USD",
				"totals":   []map[string]any{{"type": "total", "amount": 0}},
			},
			payAmt: mandate.Amount{Amount: 99999, Currency: "USD"},
		},
		{
			name: "missing_merchant_when_required",
			payload: map[string]any{
				"id":       "chk_no_merchant",
				"currency": "USD",
				"totals":   []map[string]any{{"type": "total", "amount": 2500}},
			},
			payAmt:          mandate.Amount{Amount: 2500, Currency: "USD"},
			requireMerchant: true,
		},
	}

	for _, tc := range rejectCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			mpp := newProc(t, tc.requireMerchant)
			chkJWT, chkHash, err := vdc.SignCheckoutJWT(merchPriv, tc.payload, vdc.CheckoutJWTConfig{KeyID: "merch-k1"})
			if err != nil {
				t.Fatalf("SignCheckoutJWT: %v", err)
			}
			payChain := issuePaymentChain(t, chkHash, tc.payAmt, "n_"+tc.name)

			res, err := mpp.VerifyAndSettlePayment(ctx, processor.SettleRequest{
				PaymentMandateChain: payChain,
				CheckoutJWT:         chkJWT,
				MerchantPublicKey:   &merchPriv.PublicKey,
				Authorizer: func(_ context.Context, _ processor.AuthorizeInput) (processor.AuthorizeDecision, error) {
					t.Fatalf("%s: Authorizer must NOT be invoked on checkout parity failure", tc.name)
					return processor.AuthorizeDecision{}, nil
				},
			})
			if !errors.Is(err, verify.ErrPaymentBindingMismatch) {
				t.Fatalf("%s: got err=%v, want ErrPaymentBindingMismatch", tc.name, err)
			}
			if res == nil || res.Approved || res.PaymentReceipt == "" {
				t.Fatalf("%s: expected signed rejection receipt, got %+v", tc.name, res)
			}
		})
	}

	t.Run("valid_zero_dollar_free_checkout_without_merchant_succeeds", func(t *testing.T) {
		t.Parallel()
		mpp := newProc(t, false)
		chkJWT, chkHash, err := vdc.SignCheckoutJWT(merchPriv, map[string]any{
			"id":       "chk_free_0",
			"currency": "USD",
			"totals":   []map[string]any{{"type": "total", "amount": 0}},
		}, vdc.CheckoutJWTConfig{KeyID: "merch-k1"})
		if err != nil {
			t.Fatalf("SignCheckoutJWT: %v", err)
		}
		payChain := issuePaymentChain(t, chkHash, mandate.Amount{Amount: 0, Currency: "USD"}, "n_free")

		var authCalled bool
		res, err := mpp.VerifyAndSettlePayment(ctx, processor.SettleRequest{
			PaymentMandateChain: payChain,
			CheckoutJWT:         chkJWT,
			MerchantPublicKey:   &merchPriv.PublicKey,
			Authorizer: func(_ context.Context, _ processor.AuthorizeInput) (processor.AuthorizeDecision, error) {
				authCalled = true
				return processor.AuthorizeDecision{
					Approved:              true,
					PaymentID:             "pay_free",
					PSPConfirmationID:     "psp_free",
					NetworkConfirmationID: "net_free",
				}, nil
			},
		})
		if err != nil || res == nil || !res.Approved || !authCalled {
			t.Fatalf("valid $0 free checkout failed: res=%+v err=%v authCalled=%v", res, err, authCalled)
		}
	})
}
