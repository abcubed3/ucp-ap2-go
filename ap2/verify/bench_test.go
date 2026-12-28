package verify_test

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"fmt"
	"testing"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ap2/mandate"
	"github.com/abcubed3/ucp-ap2-go/ap2/receipt"
	"github.com/abcubed3/ucp-ap2-go/ap2/vdc"
	"github.com/abcubed3/ucp-ap2-go/ap2/verify"
)

type benchDisputeFixture struct {
	now        time.Time
	direct     verify.DisputeBundle
	autonomous verify.DisputeBundle
	directIn   verify.DirectV2Input
	autoIn     verify.AutonomousV2Input
	chainOpts  verify.ChainVerifyOptions
	dispOpts   verify.DisputeVerifyOptions
}

func buildBenchFixture(b *testing.B) *benchDisputeFixture {
	b.Helper()

	now := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)
	fixedClock := func() time.Time { return now }

	userPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		b.Fatalf("GenerateKey(user): %v", err)
	}
	_, agentPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		b.Fatalf("GenerateKey(agent): %v", err)
	}
	merchPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		b.Fatalf("GenerateKey(merch): %v", err)
	}
	procPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		b.Fatalf("GenerateKey(proc): %v", err)
	}

	userJWK, _ := vdc.JWKFromPublicKey(&userPriv.PublicKey)
	agentJWK, _ := vdc.JWKFromPublicKey(agentPriv.Public())

	checkoutPayload := []byte(`{"id":"chk_bench_1","currency":"USD","merchant":{"id":"merch_bench","name":"Bench Store","website":"https://merchant.example"},"totals":[{"type":"total","amount":5000}],"line_items":[{"item":{"id":"sku_a","title":"Widget","price":5000},"quantity":1}]}`)
	chkJWT, chkHash, err := vdc.SignCheckoutJWT(merchPriv, checkoutPayload, vdc.CheckoutJWTConfig{KeyID: "merch-1"})
	if err != nil {
		b.Fatalf("SignCheckoutJWT: %v", err)
	}

	directChk, _ := mandate.NewCheckoutMandateBuilder().
		CheckoutJWT(chkJWT).
		CheckoutHash(chkHash).
		IssuedAt(now.Unix()).
		ExpiresAt(now.Add(15 * time.Minute).Unix()).
		Build()
	directChkToken, _ := vdc.IssueDirectCheckoutMandate(userPriv, directChk, vdc.MandateIssueOptions{
		CNF: userJWK,
		KeyBinding: &vdc.KeyBindingOptions{
			HolderSigner: userPriv,
			Audience:     "https://merchant.example",
			Nonce:        "n_bench_1",
			IssuedAt:     now.Unix(),
		},
	})
	directChkRec, _ := receipt.IssueCheckoutSuccessReceipt(merchPriv, "https://merchant.example", "ord_dir_1", directChkToken, receipt.WithIssuedAt(now.Unix()))

	directPay, _ := mandate.NewPaymentMandateBuilder().
		TransactionID(chkHash).
		Payee(mandate.Merchant{ID: "merch_bench", Name: "Bench Store", Website: "https://merchant.example"}).
		PaymentAmount(mandate.Amount{Currency: "USD", Amount: 5000}).
		PaymentInstrument(mandate.PaymentInstrument{Type: "card", ID: "pm_1"}).
		IssuedAt(now.Unix()).
		ExpiresAt(now.Add(15 * time.Minute).Unix()).
		Build()
	directPayToken, _ := vdc.IssueDirectPaymentMandate(userPriv, directPay, vdc.MandateIssueOptions{
		CNF: userJWK,
		KeyBinding: &vdc.KeyBindingOptions{
			HolderSigner: userPriv,
			Audience:     "https://merchant.example",
			Nonce:        "n_bench_1",
			IssuedAt:     now.Unix(),
		},
	})
	directPayRec, _ := receipt.IssuePaymentSuccessReceipt(procPriv, "https://processor.example", "pay_dir_1", "psp_1", "net_1", directPayToken, receipt.WithIssuedAt(now.Unix()))

	openChk, _ := mandate.NewOpenCheckoutMandateV2Builder().
		CNF(map[string]any{"jwk": agentJWK}).
		AddConstraint(mandate.CheckoutAllowedMerchantsConstraint{
			Allowed: []mandate.Merchant{{ID: "merch_bench", Name: "Bench Store", Website: "https://merchant.example"}},
		}).
		AddConstraint(mandate.CheckoutLineItemsConstraint{
			Items: []mandate.LineItemRequirements{{
				ID:              "req_1",
				AcceptableItems: []mandate.Item{{ID: "sku_a", Title: "Widget", Price: 5000}},
				Quantity:        1,
			}},
		}).
		IssuedAt(now.Unix()).
		ExpiresAt(now.Add(1 * time.Hour).Unix()).
		Build()
	openChkToken, _ := vdc.IssueOpenCheckoutMandateV2(userPriv, openChk, vdc.MandateIssueOptions{})
	openChkSDHash, _ := vdc.DigestTokenWithAlg(vdc.HashAlgSHA256, openChkToken)

	closedChkChain, _ := vdc.DelegateMandate(openChkToken, agentPriv, vdc.DelegateHopOptions{
		Audience: "https://merchant.example",
		Nonce:    "n_bench_1",
		IssuedAt: now.Unix(),
		HashMode: vdc.HashModeSDHash,
	}, directChk)
	autoChkRec, _ := receipt.IssueCheckoutSuccessReceipt(merchPriv, "https://merchant.example", "ord_auto_1", closedChkChain, receipt.WithIssuedAt(now.Unix()))

	openPay, _ := mandate.NewOpenPaymentMandateV2Builder().
		CNF(map[string]any{"jwk": agentJWK}).
		AddConstraint(mandate.PaymentReferenceConstraint{ConditionalTransactionID: openChkSDHash}).
		AddConstraint(mandate.PaymentAmountRangeConstraint{Currency: "USD", Max: 10000}).
		IssuedAt(now.Unix()).
		ExpiresAt(now.Add(1 * time.Hour).Unix()).
		Build()
	openPayToken, _ := vdc.IssueOpenPaymentMandateV2(userPriv, openPay, vdc.MandateIssueOptions{})
	closedPayChain, _ := vdc.DelegateMandate(openPayToken, agentPriv, vdc.DelegateHopOptions{
		Audience: "https://merchant.example",
		Nonce:    "n_bench_1",
		IssuedAt: now.Unix(),
		HashMode: vdc.HashModeSDHash,
	}, directPay)
	autoPayRec, _ := receipt.IssuePaymentSuccessReceipt(procPriv, "https://processor.example", "pay_auto_1", "psp_2", "net_2", closedPayChain, receipt.WithIssuedAt(now.Unix()))

	chainOpts := verify.ChainVerifyOptions{
		RootKey:           &userPriv.PublicKey,
		MerchantPublicKey: &merchPriv.PublicKey,
		CheckoutPayload:   checkoutPayload,
		ExpectedTotal:     &mandate.Amount{Amount: 5000, Currency: "USD"},
		ExpectedAudience:  "https://merchant.example",
		ExpectedNonce:     "n_bench_1",
		Clock:             fixedClock,
	}

	return &benchDisputeFixture{
		now: now,
		direct: verify.DisputeBundle{
			CheckoutMandateToken: directChkToken,
			CheckoutReceiptJWT:   directChkRec,
			PaymentMandateToken:  directPayToken,
			PaymentReceiptJWT:    directPayRec,
		},
		autonomous: verify.DisputeBundle{
			CheckoutMandateToken: closedChkChain,
			CheckoutReceiptJWT:   autoChkRec,
			PaymentMandateToken:  closedPayChain,
			PaymentReceiptJWT:    autoPayRec,
		},
		directIn: verify.DirectV2Input{
			CheckoutMandateToken: directChkToken,
			PaymentMandateToken:  directPayToken,
		},
		autoIn: verify.AutonomousV2Input{
			CheckoutMandateChain: closedChkChain,
			PaymentMandateChain:  closedPayChain,
		},
		chainOpts: chainOpts,
		dispOpts: verify.DisputeVerifyOptions{
			ChainOptions: chainOpts,
			ProcessorKey: &procPriv.PublicKey,
		},
	}
}

func BenchmarkVerifyDirectContext(b *testing.B) {
	fx := buildBenchFixture(b)
	ctx := b.Context()
	b.ReportAllocs()
	for b.Loop() {
		if _, err := verify.VerifyDirectContext(ctx, fx.directIn, fx.chainOpts); err != nil {
			b.Fatalf("VerifyDirectContext: %v", err)
		}
	}
}

func BenchmarkVerifyAutonomousContext(b *testing.B) {
	fx := buildBenchFixture(b)
	ctx := b.Context()
	b.ReportAllocs()
	for b.Loop() {
		if _, err := verify.VerifyAutonomousContext(ctx, fx.autoIn, fx.chainOpts); err != nil {
			b.Fatalf("VerifyAutonomousContext: %v", err)
		}
	}
}

func BenchmarkVerifyCheckoutMandateChain(b *testing.B) {
	fx := buildBenchFixture(b)
	ctx := b.Context()
	b.ReportAllocs()
	for b.Loop() {
		if _, err := verify.VerifyCheckoutMandateChain(ctx, fx.autoIn.CheckoutMandateChain, fx.chainOpts); err != nil {
			b.Fatalf("VerifyCheckoutMandateChain: %v", err)
		}
	}
}

func BenchmarkVerifyPaymentMandateChain(b *testing.B) {
	fx := buildBenchFixture(b)
	ctx := b.Context()
	opts := fx.chainOpts
	chkRes, err := verify.VerifyCheckoutMandateChain(ctx, fx.autoIn.CheckoutMandateChain, opts)
	if err != nil {
		b.Fatalf("setup VerifyCheckoutMandateChain: %v", err)
	}
	opts.ExpectedTransactionID = chkRes.ClosedMandate.CheckoutHash
	opts.ExpectedOpenCheckoutHash = chkRes.OpenCheckoutSDHash
	b.ReportAllocs()
	for b.Loop() {
		if _, err := verify.VerifyPaymentMandateChain(ctx, fx.autoIn.PaymentMandateChain, opts); err != nil {
			b.Fatalf("VerifyPaymentMandateChain: %v", err)
		}
	}
}

func BenchmarkVerifyDisputeDirect(b *testing.B) {
	fx := buildBenchFixture(b)
	ctx := b.Context()
	b.ReportAllocs()
	for b.Loop() {
		if _, err := verify.VerifyDispute(ctx, fx.direct, fx.dispOpts); err != nil {
			b.Fatalf("VerifyDispute(direct): %v", err)
		}
	}
}

func BenchmarkVerifyDisputeAutonomous(b *testing.B) {
	fx := buildBenchFixture(b)
	ctx := b.Context()
	b.ReportAllocs()
	for b.Loop() {
		if _, err := verify.VerifyDispute(ctx, fx.autonomous, fx.dispOpts); err != nil {
			b.Fatalf("VerifyDispute(autonomous): %v", err)
		}
	}
}

func makeBenchLineItems(n int) ([]verify.CartLineItem, []mandate.LineItemRequirements) {
	cart := make([]verify.CartLineItem, n)
	reqs := make([]mandate.LineItemRequirements, n)
	for i := range n {
		sku := fmt.Sprintf("SKU_%03d", i)
		alt := fmt.Sprintf("SKU_%03d", (i+1)%n)
		cart[i] = verify.CartLineItem{ID: sku, Quantity: 1}
		reqs[i] = mandate.LineItemRequirements{
			ID: fmt.Sprintf("req_%03d", i),
			AcceptableItems: []mandate.Item{
				{ID: sku, Title: sku},
				{ID: alt, Title: alt},
			},
			Quantity: 1,
		}
	}
	return cart, reqs
}

func BenchmarkMaxFlowSmall(b *testing.B) {
	cart, reqs := makeBenchLineItems(5)
	b.ReportAllocs()
	for b.Loop() {
		if err := verify.EvaluateLineItemsMaxFlow(cart, reqs); err != nil {
			b.Fatalf("EvaluateLineItemsMaxFlow(small): %v", err)
		}
	}
}

func BenchmarkMaxFlowMedium(b *testing.B) {
	cart, reqs := makeBenchLineItems(50)
	b.ReportAllocs()
	for b.Loop() {
		if err := verify.EvaluateLineItemsMaxFlow(cart, reqs); err != nil {
			b.Fatalf("EvaluateLineItemsMaxFlow(medium): %v", err)
		}
	}
}

func BenchmarkMaxFlowLarge(b *testing.B) {
	cart, reqs := makeBenchLineItems(250)
	b.ReportAllocs()
	for b.Loop() {
		if err := verify.EvaluateLineItemsMaxFlow(cart, reqs); err != nil {
			b.Fatalf("EvaluateLineItemsMaxFlow(large): %v", err)
		}
	}
}

func BenchmarkMaxFlowBacktracking(b *testing.B) {
	items := []mandate.Item{
		{ID: "A", Title: "A"},
		{ID: "B", Title: "B"},
	}
	reqs := []mandate.LineItemRequirements{
		{ID: "r1", AcceptableItems: items, Quantity: 3},
		{ID: "r2", AcceptableItems: items, Quantity: 3},
		{ID: "r3", AcceptableItems: items, Quantity: 2},
		{ID: "r4", AcceptableItems: items, Quantity: 2},
	}
	cart := []verify.CartLineItem{
		{ID: "A", Quantity: 5},
		{ID: "B", Quantity: 5},
	}
	b.ReportAllocs()
	for b.Loop() {
		if err := verify.EvaluateLineItemsMaxFlow(cart, reqs); err != nil {
			b.Fatalf("EvaluateLineItemsMaxFlow(backtracking): %v", err)
		}
	}
}

func BenchmarkEvaluatePaymentConstraints(b *testing.B) {
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	lastUsed := time.Date(2026, 5, 10, 12, 0, 0, 0, time.UTC)
	minAmt := int64(500)
	maxOcc := int64(3)
	reg := verify.DefaultConstraintRegistry()
	op := &mandate.OpenPaymentMandate{
		VCT: mandate.VCTOpenPaymentMandate,
		CNF: map[string]any{"jwk": map[string]any{"kty": "EC"}},
		TypedConstraints: mandate.ConstraintList{
			mandate.PaymentAmountRangeConstraint{Currency: "USD", Min: &minAmt, Max: 10000},
			mandate.PaymentAllowedPayeesConstraint{Allowed: []mandate.Merchant{{ID: "m_1", Name: "Acme", Website: "https://acme.example"}}},
			mandate.PaymentAllowedInstrumentsConstraint{Allowed: []mandate.PaymentInstrument{{ID: "pi_1", Type: "card"}}},
			mandate.PaymentAllowedPISPsConstraint{Allowed: []mandate.PISP{{LegalName: "Acme Pay Ltd", BrandName: "AcmePay", DomainName: "pay.acme.example"}}},
			mandate.PaymentReferenceConstraint{ConditionalTransactionID: "oc_sd_hash_1"},
			mandate.PaymentAgentRecurrenceConstraint{Frequency: mandate.FrequencyMonthly, MaxOccurrences: &maxOcc},
			mandate.PaymentBudgetConstraint{Currency: "USD", Max: 25000},
			mandate.PaymentExecutionDateConstraint{NotBefore: "2026-06-01T00:00:00Z", NotAfter: "2026-07-01T00:00:00Z"},
		},
	}
	cp := &mandate.PaymentMandate{
		VCT:               mandate.VCTPaymentMandate,
		TransactionID:     "chk_hash_1",
		Payee:             mandate.Merchant{ID: "m_1", Name: "Acme", Website: "https://acme.example"},
		PISP:              &mandate.PISP{LegalName: "Acme Pay Ltd", BrandName: "AcmePay", DomainName: "pay.acme.example"},
		PaymentAmount:     mandate.Amount{Amount: 5000, Currency: "USD"},
		PaymentInstrument: mandate.PaymentInstrument{ID: "pi_1", Type: "card"},
		ExecutionDate:     "2026-06-15T12:00:00Z",
	}
	usage := &verify.MandateUsageContext{
		PastSpend:  10000,
		TotalUses:  1,
		LastUsedAt: &lastUsed,
		Now:        now,
	}
	b.ReportAllocs()
	for b.Loop() {
		if err := reg.EvaluatePayment(op, cp, "oc_sd_hash_1", usage); err != nil {
			b.Fatalf("EvaluatePayment: %v", err)
		}
	}
}

func BenchmarkEvaluateCheckoutConstraints(b *testing.B) {
	reg := verify.DefaultConstraintRegistry()
	oc := &mandate.OpenCheckoutMandate{
		VCT: mandate.VCTOpenCheckoutMandate,
		CNF: map[string]any{"jwk": map[string]any{"kty": "EC"}},
		TypedConstraints: mandate.ConstraintList{
			mandate.CheckoutAllowedMerchantsConstraint{
				Allowed: []mandate.Merchant{{ID: "m_1", Name: "Acme", Website: "https://acme.example"}},
			},
			mandate.CheckoutLineItemsConstraint{
				Items: []mandate.LineItemRequirements{{
					ID:              "req_1",
					AcceptableItems: []mandate.Item{{ID: "sku_1", Title: "Widget", Price: 1999}},
					Quantity:        2,
				}},
			},
		},
	}
	chk := &verify.CheckoutContext{
		ID:          "chk_1",
		Currency:    "USD",
		TotalAmount: 3998,
		Merchant:    &mandate.Merchant{ID: "m_1", Name: "Acme", Website: "https://acme.example"},
		LineItems:   []verify.CartLineItem{{ID: "sku_1", Quantity: 2, Price: 1999}},
	}
	b.ReportAllocs()
	for b.Loop() {
		if err := reg.EvaluateCheckout(oc, chk); err != nil {
			b.Fatalf("EvaluateCheckout: %v", err)
		}
	}
}

func BenchmarkExtractCheckoutContext(b *testing.B) {
	payload := []byte(`{"id":"chk_bench_1","currency":"USD","merchant":{"id":"merch_bench","name":"Bench Store","website":"https://merchant.example"},"totals":[{"type":"total","amount":5000}],"line_items":[{"item":{"id":"sku_a","title":"Widget","price":2500},"quantity":2}]}`)
	b.ReportAllocs()
	for b.Loop() {
		if _, err := verify.ExtractCheckoutContext(payload); err != nil {
			b.Fatalf("ExtractCheckoutContext: %v", err)
		}
	}
}
