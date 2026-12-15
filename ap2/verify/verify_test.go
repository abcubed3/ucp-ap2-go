package verify_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ap2/jcs"
	"github.com/abcubed3/ucp-ap2-go/ap2/mandate"
	"github.com/abcubed3/ucp-ap2-go/ap2/telemetry"
	"github.com/abcubed3/ucp-ap2-go/ap2/vdc"
	"github.com/abcubed3/ucp-ap2-go/ap2/verify"
)

type captureObserver struct {
	events []telemetry.VerifyEvent
}

func (o *captureObserver) OnVerify(_ context.Context, ev telemetry.VerifyEvent) {
	o.events = append(o.events, ev)
}

type autonomousFixture struct {
	userPriv   *ecdsa.PrivateKey
	userJWK    *vdc.JWK
	agentPriv  ed25519.PrivateKey
	agentJWK   *vdc.JWK
	checkout   []byte
	openChk    string
	openPay    string
	closedChk  string
	closedPay  string
	now        time.Time
	merchantID string
}

func buildAutonomousFixture(t testing.TB, now time.Time) *autonomousFixture {
	t.Helper()

	userPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(user) failed: %v", err)
	}
	userJWK, err := vdc.JWKFromPublicKey(&userPriv.PublicKey)
	if err != nil {
		t.Fatalf("JWKFromPublicKey(user) failed: %v", err)
	}

	_, agentPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(agent) failed: %v", err)
	}
	agentJWK, err := vdc.JWKFromPublicKey(agentPriv.Public())
	if err != nil {
		t.Fatalf("JWKFromPublicKey(agent) failed: %v", err)
	}

	checkoutPayload := []byte(`{"id":"chk_auto_1","currency":"USD","line_items":[{"sku":"SKU-HP-1","quantity":1,"unit_price":{"amount_minor":19900,"currency":"USD"}}],"total":{"amount_minor":19900,"currency":"USD"}}`)
	checkoutHash, err := jcs.DigestSHA256Base64URL(checkoutPayload)
	if err != nil {
		t.Fatalf("DigestSHA256Base64URL() failed: %v", err)
	}

	exp := now.Add(30 * time.Minute).Unix()
	nbf := now.Unix()
	merchantID := "merchant.example.com"

	oc, err := mandate.NewOpenCheckoutMandateBuilder().
		MandateID("mnd_oc_1").
		Issuer("did:web:user.example").
		Subject("agent:assistant").
		MaxAmount(mandate.Money{AmountMinor: 25000, Currency: "USD"}).
		AllowedMerchants(merchantID).
		AllowedSKUs("SKU-HP-1").
		IssuedAt(nbf).
		NotBefore(nbf).
		ExpiresAt(exp).
		Build()
	if err != nil {
		t.Fatalf("OpenCheckoutMandate Build() failed: %v", err)
	}
	ocClaims, err := vdc.ClaimsMap(oc)
	if err != nil {
		t.Fatalf("ClaimsMap(oc) failed: %v", err)
	}
	ocClaims["jti"] = "jti_oc_1"
	ocClaims["iat"] = nbf
	ocClaims["nbf"] = nbf
	ocClaims["exp"] = exp
	openChkRaw, err := vdc.IssueSDJWT(userPriv, ocClaims, vdc.IssueOptions{
		CNF:                 agentJWK,
		SelectivelyDisclose: []string{"constraints"},
	})
	if err != nil {
		t.Fatalf("IssueSDJWT(openChk) failed: %v", err)
	}
	openChk, err := vdc.AttachKeyBinding(openChkRaw, agentPriv, vdc.KeyBindingOptions{
		Audience: merchantID,
		Nonce:    "nonce-1",
		IssuedAt: nbf,
	})
	if err != nil {
		t.Fatalf("AttachKeyBinding(openChk) failed: %v", err)
	}

	op, err := mandate.NewOpenPaymentMandateBuilder().
		MandateID("mnd_op_1").
		Issuer("did:web:user.example").
		Subject("agent:assistant").
		PayerID("usr_1").
		MaxAmount(mandate.Money{AmountMinor: 25000, Currency: "USD"}).
		AllowedMerchants(merchantID).
		AllowedInstruments("tokenized_card", "card_visa_4242").
		IssuedAt(nbf).
		NotBefore(nbf).
		ExpiresAt(exp).
		Build()
	if err != nil {
		t.Fatalf("OpenPaymentMandate Build() failed: %v", err)
	}
	opClaims, err := vdc.ClaimsMap(op)
	if err != nil {
		t.Fatalf("ClaimsMap(op) failed: %v", err)
	}
	opClaims["jti"] = "jti_op_1"
	opClaims["iat"] = nbf
	opClaims["nbf"] = nbf
	opClaims["exp"] = exp
	openPayRaw, err := vdc.IssueSDJWT(userPriv, opClaims, vdc.IssueOptions{
		CNF:                 agentJWK,
		SelectivelyDisclose: []string{"constraints", "payer_id"},
	})
	if err != nil {
		t.Fatalf("IssueSDJWT(openPay) failed: %v", err)
	}
	openPay, err := vdc.AttachKeyBinding(openPayRaw, agentPriv, vdc.KeyBindingOptions{
		Audience: merchantID,
		Nonce:    "nonce-1",
		IssuedAt: nbf,
	})
	if err != nil {
		t.Fatalf("AttachKeyBinding(openPay) failed: %v", err)
	}

	cc, err := mandate.NewClosedCheckoutMandateBuilder().
		MandateID("mnd_cc_1").
		CheckoutID("chk_auto_1").
		MerchantID(merchantID).
		CheckoutHash(checkoutHash).
		OpenCheckoutMandateHash(vdc.DigestToken(openChk)).
		Total(mandate.Money{AmountMinor: 19900, Currency: "USD"}).
		AddLineItem(mandate.LineItem{
			SKU:       "SKU-HP-1",
			Name:      "Headphones",
			Quantity:  1,
			UnitPrice: mandate.Money{AmountMinor: 19900, Currency: "USD"},
		}).
		IssuedAt(nbf).
		NotBefore(nbf).
		ExpiresAt(exp).
		Build()
	if err != nil {
		t.Fatalf("ClosedCheckoutMandate Build() failed: %v", err)
	}
	ccClaims, err := vdc.ClaimsMap(cc)
	if err != nil {
		t.Fatalf("ClaimsMap(cc) failed: %v", err)
	}
	ccClaims["jti"] = "jti_cc_1"
	ccClaims["iat"] = nbf
	ccClaims["nbf"] = nbf
	ccClaims["exp"] = exp
	closedChk, err := vdc.IssueSDJWT(agentPriv, ccClaims, vdc.IssueOptions{
		IncludeJWK: true,
	})
	if err != nil {
		t.Fatalf("IssueSDJWT(closedChk) failed: %v", err)
	}

	cp, err := mandate.NewClosedPaymentMandateBuilder().
		MandateID("mnd_cp_1").
		MerchantID(merchantID).
		CheckoutMandateHash(vdc.DigestToken(closedChk)).
		OpenPaymentMandateHash(vdc.DigestToken(openPay)).
		Amount(mandate.Money{AmountMinor: 19900, Currency: "USD"}).
		Instrument(mandate.PaymentInstrument{
			ID:      "card_visa_4242",
			Type:    "tokenized_card",
			Network: "visa",
			Last4:   "4242",
		}).
		PayerID("usr_1").
		IssuedAt(nbf).
		NotBefore(nbf).
		ExpiresAt(exp).
		Build()
	if err != nil {
		t.Fatalf("ClosedPaymentMandate Build() failed: %v", err)
	}
	cpClaims, err := vdc.ClaimsMap(cp)
	if err != nil {
		t.Fatalf("ClaimsMap(cp) failed: %v", err)
	}
	cpClaims["jti"] = "jti_cp_1"
	cpClaims["iat"] = nbf
	cpClaims["nbf"] = nbf
	cpClaims["exp"] = exp
	closedPay, err := vdc.IssueSDJWT(agentPriv, cpClaims, vdc.IssueOptions{
		IncludeJWK: true,
	})
	if err != nil {
		t.Fatalf("IssueSDJWT(closedPay) failed: %v", err)
	}

	return &autonomousFixture{
		userPriv:   userPriv,
		userJWK:    userJWK,
		agentPriv:  agentPriv,
		agentJWK:   agentJWK,
		checkout:   checkoutPayload,
		openChk:    openChk,
		openPay:    openPay,
		closedChk:  closedChk,
		closedPay:  closedPay,
		now:        now,
		merchantID: merchantID,
	}
}

func TestVerifyDirectValid(t *testing.T) {
	t.Parallel()

	userPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey() failed: %v", err)
	}
	userJWK, err := vdc.JWKFromPublicKey(&userPriv.PublicKey)
	if err != nil {
		t.Fatalf("JWKFromPublicKey() failed: %v", err)
	}

	now := time.Unix(1750000000, 0)
	checkoutPayload := []byte(`{"id":"chk_dir_1","total":{"amount_minor":2500,"currency":"USD"}}`)
	checkoutHash, err := jcs.DigestSHA256Base64URL(checkoutPayload)
	if err != nil {
		t.Fatalf("DigestSHA256Base64URL() failed: %v", err)
	}

	cc, err := mandate.NewClosedCheckoutMandateBuilder().
		MandateID("mnd_dir_chk_1").
		CheckoutID("chk_dir_1").
		MerchantID("merchant.example.com").
		CheckoutHash(checkoutHash).
		Total(mandate.Money{AmountMinor: 2500, Currency: "USD"}).
		IssuedAt(now.Unix()).
		ExpiresAt(now.Add(15 * time.Minute).Unix()).
		Build()
	if err != nil {
		t.Fatalf("ClosedCheckoutMandate Build() failed: %v", err)
	}
	ccClaims, err := vdc.ClaimsMap(cc)
	if err != nil {
		t.Fatalf("ClaimsMap(cc) failed: %v", err)
	}
	ccClaims["jti"] = "jti_dir_cc"
	ccClaims["exp"] = now.Add(15 * time.Minute).Unix()
	closedChk, err := vdc.IssueSDJWT(userPriv, ccClaims, vdc.IssueOptions{})
	if err != nil {
		t.Fatalf("IssueSDJWT(closedChk) failed: %v", err)
	}

	cp, err := mandate.NewClosedPaymentMandateBuilder().
		MandateID("mnd_dir_pay_1").
		MerchantID("merchant.example.com").
		CheckoutMandateHash(vdc.DigestToken(closedChk)).
		Amount(mandate.Money{AmountMinor: 2500, Currency: "USD"}).
		Instrument(mandate.PaymentInstrument{ID: "card_1", Type: "card", Last4: "4242"}).
		IssuedAt(now.Unix()).
		ExpiresAt(now.Add(15 * time.Minute).Unix()).
		Build()
	if err != nil {
		t.Fatalf("ClosedPaymentMandate Build() failed: %v", err)
	}
	cpClaims, err := vdc.ClaimsMap(cp)
	if err != nil {
		t.Fatalf("ClaimsMap(cp) failed: %v", err)
	}
	cpClaims["jti"] = "jti_dir_cp"
	cpClaims["exp"] = now.Add(15 * time.Minute).Unix()
	closedPay, err := vdc.IssueSDJWT(userPriv, cpClaims, vdc.IssueOptions{})
	if err != nil {
		t.Fatalf("IssueSDJWT(closedPay) failed: %v", err)
	}

	var obs captureObserver
	summary, err := verify.VerifyDirect(verify.DirectInput{
		ClosedCheckoutVDC:  closedChk,
		ClosedPaymentVDC:   closedPay,
		CheckoutPayload:    checkoutPayload,
		UserPublicKey:      userJWK,
		ExpectedMerchantID: "merchant.example.com",
	}, verify.VerifyOptions{
		Clock:    func() time.Time { return now },
		Observer: &obs,
		Context:  t.Context(),
	})
	if err != nil {
		t.Fatalf("VerifyDirect() failed: %v", err)
	}
	if summary.Mode != telemetry.ModeDirect || summary.Amount.AmountMinor != 2500 {
		t.Fatalf("unexpected VerifiedSummary: %+v", summary)
	}
	if len(obs.events) != 1 || obs.events[0].Outcome != telemetry.OutcomeSuccess || obs.events[0].Mode != telemetry.ModeDirect {
		t.Fatalf("unexpected telemetry events: %+v", obs.events)
	}
}

func TestVerifyAutonomousValid(t *testing.T) {
	t.Parallel()

	now := time.Unix(1750000000, 0)
	fx := buildAutonomousFixture(t, now)

	var obs captureObserver
	summary, err := verify.VerifyAutonomous(verify.AutonomousInput{
		OpenCheckoutVDC:    fx.openChk,
		OpenPaymentVDC:     fx.openPay,
		ClosedCheckoutVDC:  fx.closedChk,
		ClosedPaymentVDC:   fx.closedPay,
		CheckoutPayload:    fx.checkout,
		UserPublicKey:      fx.userJWK,
		AgentPublicKey:     fx.agentJWK,
		ExpectedMerchantID: fx.merchantID,
		ExpectedAudience:   fx.merchantID,
		ExpectedNonce:      "nonce-1",
	}, verify.VerifyOptions{
		Clock:    func() time.Time { return now.Add(1 * time.Minute) },
		Observer: &obs,
		Context:  t.Context(),
	})
	if err != nil {
		t.Fatalf("VerifyAutonomous() failed: %v", err)
	}
	if summary.Mode != telemetry.ModeAutonomous {
		t.Fatalf("Mode = %q, want %q", summary.Mode, telemetry.ModeAutonomous)
	}
	if summary.OpenPaymentJTI != "jti_op_1" || summary.ClosedPaymentJTI != "jti_cp_1" {
		t.Fatalf("unexpected JTIs in summary: %+v", summary)
	}
	if summary.OpenPaymentMaxAmount.AmountMinor != 25000 {
		t.Fatalf("OpenPaymentMaxAmount = %+v, want 25000", summary.OpenPaymentMaxAmount)
	}
	if len(obs.events) != 1 || obs.events[0].Outcome != telemetry.OutcomeSuccess || obs.events[0].ErrCode != "" {
		t.Fatalf("unexpected observer events: %+v", obs.events)
	}
}

func TestVerifyDeterministicWindowsSynctest(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		start := time.Now()

		userPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("GenerateKey() failed: %v", err)
		}
		userJWK, err := vdc.JWKFromPublicKey(&userPriv.PublicKey)
		if err != nil {
			t.Fatalf("JWKFromPublicKey() failed: %v", err)
		}

		nbf := start.Add(10 * time.Second).Unix()
		exp := start.Add(60 * time.Second).Unix()
		checkoutPayload := []byte(`{"id":"chk_sync","total":{"amount_minor":1000,"currency":"USD"}}`)
		checkoutHash, _ := jcs.DigestSHA256Base64URL(checkoutPayload)

		cc, err := mandate.NewClosedCheckoutMandateBuilder().
			MandateID("mnd_sync_cc").
			CheckoutID("chk_sync").
			MerchantID("merchant.example.com").
			CheckoutHash(checkoutHash).
			Total(mandate.Money{AmountMinor: 1000, Currency: "USD"}).
			IssuedAt(start.Unix()).
			NotBefore(nbf).
			ExpiresAt(exp).
			Build()
		if err != nil {
			t.Fatalf("Build(cc) failed: %v", err)
		}
		ccClaims, _ := vdc.ClaimsMap(cc)
		ccClaims["nbf"] = nbf
		ccClaims["exp"] = exp
		ccToken, err := vdc.IssueSDJWT(userPriv, ccClaims, vdc.IssueOptions{})
		if err != nil {
			t.Fatalf("IssueSDJWT(cc) failed: %v", err)
		}

		cp, err := mandate.NewClosedPaymentMandateBuilder().
			MandateID("mnd_sync_cp").
			MerchantID("merchant.example.com").
			CheckoutMandateHash(vdc.DigestToken(ccToken)).
			Amount(mandate.Money{AmountMinor: 1000, Currency: "USD"}).
			Instrument(mandate.PaymentInstrument{ID: "card_1", Type: "card"}).
			IssuedAt(start.Unix()).
			NotBefore(nbf).
			ExpiresAt(exp).
			Build()
		if err != nil {
			t.Fatalf("Build(cp) failed: %v", err)
		}
		cpClaims, _ := vdc.ClaimsMap(cp)
		cpClaims["nbf"] = nbf
		cpClaims["exp"] = exp
		cpToken, err := vdc.IssueSDJWT(userPriv, cpClaims, vdc.IssueOptions{})
		if err != nil {
			t.Fatalf("IssueSDJWT(cp) failed: %v", err)
		}

		in := verify.DirectInput{
			ClosedCheckoutVDC: ccToken,
			ClosedPaymentVDC:  cpToken,
			CheckoutPayload:   checkoutPayload,
			UserPublicKey:     userJWK,
		}
		opts := verify.VerifyOptions{Clock: time.Now}

		// Before nbf: ErrNotYetValid.
		if _, err := verify.VerifyDirect(in, opts); !errors.Is(err, verify.ErrNotYetValid) {
			t.Fatalf("at start: got %v, want ErrNotYetValid", err)
		}

		// Advance fake clock to exact nbf (+10s): valid.
		time.Sleep(10 * time.Second)
		if _, err := verify.VerifyDirect(in, opts); err != nil {
			t.Fatalf("at nbf: unexpected err %v", err)
		}

		// Advance to 1s before exp (+49s -> total +59s): still valid.
		time.Sleep(49 * time.Second)
		if _, err := verify.VerifyDirect(in, opts); err != nil {
			t.Fatalf("at exp-1s: unexpected err %v", err)
		}

		// Advance to exact exp (+1s -> total +60s): ErrExpired.
		time.Sleep(1 * time.Second)
		if _, err := verify.VerifyDirect(in, opts); !errors.Is(err, verify.ErrExpired) {
			t.Fatalf("at exp: got %v, want ErrExpired", err)
		}

		// With ClockSkew 5s at exp, still valid; at exp+5s, ErrExpired.
		if _, err := verify.VerifyDirect(in, verify.VerifyOptions{Clock: time.Now, ClockSkew: 5 * time.Second}); err != nil {
			t.Fatalf("at exp with 5s skew: unexpected err %v", err)
		}
		time.Sleep(5 * time.Second)
		if _, err := verify.VerifyDirect(in, verify.VerifyOptions{Clock: time.Now, ClockSkew: 5 * time.Second}); !errors.Is(err, verify.ErrExpired) {
			t.Fatalf("at exp+5s with 5s skew: got %v, want ErrExpired", err)
		}
	})
}

func TestVerifyAutonomousNegativeCases(t *testing.T) {
	t.Parallel()

	now := time.Unix(1750000000, 0)

	type negCase struct {
		name    string
		build   func(t *testing.T) (verify.AutonomousInput, verify.VerifyOptions)
		wantErr error
	}

	makeBase := func(t *testing.T) (*autonomousFixture, verify.AutonomousInput, verify.VerifyOptions) {
		t.Helper()
		fx := buildAutonomousFixture(t, now)
		in := verify.AutonomousInput{
			OpenCheckoutVDC:    fx.openChk,
			OpenPaymentVDC:     fx.openPay,
			ClosedCheckoutVDC:  fx.closedChk,
			ClosedPaymentVDC:   fx.closedPay,
			CheckoutPayload:    fx.checkout,
			UserPublicKey:      fx.userJWK,
			ExpectedMerchantID: fx.merchantID,
			ExpectedAudience:   fx.merchantID,
			ExpectedNonce:      "nonce-1",
		}
		opts := verify.VerifyOptions{Clock: func() time.Time { return now.Add(time.Minute) }}
		return fx, in, opts
	}

	resignClosedPair := func(
		t *testing.T,
		fx *autonomousFixture,
		signer crypto.Signer,
		modifyCC func(*mandate.ClosedCheckoutMandate),
		modifyCP func(*mandate.ClosedPaymentMandate),
	) (string, string) {
		t.Helper()
		nbf := now.Unix()
		exp := now.Add(30 * time.Minute).Unix()
		checkoutHash, _ := jcs.DigestSHA256Base64URL(fx.checkout)
		cc, err := mandate.NewClosedCheckoutMandateBuilder().
			MandateID("mnd_cc_mod").
			CheckoutID("chk_auto_1").
			MerchantID(fx.merchantID).
			CheckoutHash(checkoutHash).
			OpenCheckoutMandateHash(vdc.DigestToken(fx.openChk)).
			Total(mandate.Money{AmountMinor: 19900, Currency: "USD"}).
			AddLineItem(mandate.LineItem{SKU: "SKU-HP-1", Quantity: 1, UnitPrice: mandate.Money{AmountMinor: 19900, Currency: "USD"}}).
			IssuedAt(nbf).NotBefore(nbf).ExpiresAt(exp).
			Build()
		if err != nil {
			t.Fatalf("Build(cc) failed: %v", err)
		}
		if modifyCC != nil {
			modifyCC(cc)
		}
		ccClaims, _ := vdc.ClaimsMap(cc)
		ccClaims["nbf"] = nbf
		ccClaims["exp"] = exp
		ccTok, err := vdc.IssueSDJWT(signer, ccClaims, vdc.IssueOptions{IncludeJWK: true})
		if err != nil {
			t.Fatalf("IssueSDJWT(cc) failed: %v", err)
		}

		cp, err := mandate.NewClosedPaymentMandateBuilder().
			MandateID("mnd_cp_mod").
			MerchantID(fx.merchantID).
			CheckoutMandateHash(vdc.DigestToken(ccTok)).
			OpenPaymentMandateHash(vdc.DigestToken(fx.openPay)).
			Amount(cc.Total).
			Instrument(mandate.PaymentInstrument{ID: "card_visa_4242", Type: "tokenized_card"}).
			IssuedAt(nbf).NotBefore(nbf).ExpiresAt(exp).
			Build()
		if err != nil {
			t.Fatalf("Build(cp) failed: %v", err)
		}
		if modifyCP != nil {
			modifyCP(cp)
		}
		cpClaims, _ := vdc.ClaimsMap(cp)
		cpClaims["nbf"] = nbf
		cpClaims["exp"] = exp
		cpTok, err := vdc.IssueSDJWT(signer, cpClaims, vdc.IssueOptions{IncludeJWK: true})
		if err != nil {
			t.Fatalf("IssueSDJWT(cp) failed: %v", err)
		}
		return ccTok, cpTok
	}

	cases := []negCase{
		{
			name: "TamperedCheckoutDigest",
			build: func(t *testing.T) (verify.AutonomousInput, verify.VerifyOptions) {
				_, in, opts := makeBase(t)
				in.CheckoutPayload = []byte(`{"id":"chk_auto_1","currency":"USD","total":{"amount_minor":99999,"currency":"USD"}}`)
				return in, opts
			},
			wantErr: verify.ErrCheckoutDigestMismatch,
		},
		{
			name: "PaymentHashMismatch",
			build: func(t *testing.T) (verify.AutonomousInput, verify.VerifyOptions) {
				fx, in, opts := makeBase(t)
				ccTok, cpTok := resignClosedPair(t, fx, fx.agentPriv, nil, func(cp *mandate.ClosedPaymentMandate) {
					cp.CheckoutMandateHash = "wrong-checkout-mandate-digest"
				})
				in.ClosedCheckoutVDC = ccTok
				in.ClosedPaymentVDC = cpTok
				return in, opts
			},
			wantErr: verify.ErrPaymentBindingMismatch,
		},
		{
			name: "ExceededOpenBudgetCap",
			build: func(t *testing.T) (verify.AutonomousInput, verify.VerifyOptions) {
				fx, in, opts := makeBase(t)
				fx.checkout = []byte(`{"id":"chk_auto_1","currency":"USD","total":{"amount_minor":30000,"currency":"USD"}}`)
				hash, _ := jcs.DigestSHA256Base64URL(fx.checkout)
				ccTok, cpTok := resignClosedPair(t, fx, fx.agentPriv, func(cc *mandate.ClosedCheckoutMandate) {
					cc.CheckoutHash = hash
					cc.Total = mandate.Money{AmountMinor: 30000, Currency: "USD"}
				}, nil)
				in.CheckoutPayload = fx.checkout
				in.ClosedCheckoutVDC = ccTok
				in.ClosedPaymentVDC = cpTok
				return in, opts
			},
			wantErr: verify.ErrBudgetExceeded,
		},
		{
			name: "DisallowedMerchant",
			build: func(t *testing.T) (verify.AutonomousInput, verify.VerifyOptions) {
				fx, in, opts := makeBase(t)
				ccTok, cpTok := resignClosedPair(t, fx, fx.agentPriv, func(cc *mandate.ClosedCheckoutMandate) {
					cc.MerchantID = "rogue.merchant.example"
				}, func(cp *mandate.ClosedPaymentMandate) {
					cp.MerchantID = "rogue.merchant.example"
				})
				in.ClosedCheckoutVDC = ccTok
				in.ClosedPaymentVDC = cpTok
				in.ExpectedMerchantID = "rogue.merchant.example"
				return in, opts
			},
			wantErr: verify.ErrMerchantDisallowed,
		},
		{
			name: "DisallowedInstrument",
			build: func(t *testing.T) (verify.AutonomousInput, verify.VerifyOptions) {
				fx, in, opts := makeBase(t)
				ccTok, cpTok := resignClosedPair(t, fx, fx.agentPriv, nil, func(cp *mandate.ClosedPaymentMandate) {
					cp.Instrument = mandate.PaymentInstrument{ID: "crypto_unapproved", Type: "crypto_wallet"}
				})
				in.ClosedCheckoutVDC = ccTok
				in.ClosedPaymentVDC = cpTok
				return in, opts
			},
			wantErr: verify.ErrInstrumentDisallowed,
		},
		{
			name: "ExpiredOpenMandate",
			build: func(t *testing.T) (verify.AutonomousInput, verify.VerifyOptions) {
				_, in, opts := makeBase(t)
				opts.Clock = func() time.Time { return now.Add(45 * time.Minute) }
				return in, opts
			},
			wantErr: verify.ErrExpired,
		},
		{
			name: "MismatchedCNFKey",
			build: func(t *testing.T) (verify.AutonomousInput, verify.VerifyOptions) {
				fx, in, opts := makeBase(t)
				_, rogueAgentPriv, err := ed25519.GenerateKey(rand.Reader)
				if err != nil {
					t.Fatalf("GenerateKey(rogue) failed: %v", err)
				}
				ccTok, cpTok := resignClosedPair(t, fx, rogueAgentPriv, nil, nil)
				in.ClosedCheckoutVDC = ccTok
				in.ClosedPaymentVDC = cpTok
				return in, opts
			},
			wantErr: verify.ErrCNFKeyMismatch,
		},
		{
			name: "StrippedRequiredDisclosure",
			build: func(t *testing.T) (verify.AutonomousInput, verify.VerifyOptions) {
				fx, in, opts := makeBase(t)
				// Keep only payer_id disclosure on OpenPaymentMandate, stripping required "constraints".
				stripped, err := vdc.SelectDisclosures(fx.openPay, "payer_id")
				if err != nil {
					t.Fatalf("SelectDisclosures() failed: %v", err)
				}
				withKB, err := vdc.AttachKeyBinding(stripped, fx.agentPriv, vdc.KeyBindingOptions{
					Audience: fx.merchantID,
					Nonce:    "nonce-1",
					IssuedAt: now.Unix(),
				})
				if err != nil {
					t.Fatalf("AttachKeyBinding() failed: %v", err)
				}
				in.OpenPaymentVDC = withKB
				return in, opts
			},
			wantErr: verify.ErrDisclosureTampered,
		},
		{
			name: "MissingKBJWT",
			build: func(t *testing.T) (verify.AutonomousInput, verify.VerifyOptions) {
				fx, in, opts := makeBase(t)
				withoutKB, err := vdc.SelectDisclosures(fx.openChk, "constraints")
				if err != nil {
					t.Fatalf("SelectDisclosures() failed: %v", err)
				}
				in.OpenCheckoutVDC = withoutKB
				return in, opts
			},
			wantErr: verify.ErrSignatureInvalid,
		},
		{
			name: "OpenCheckoutRequiresHumanApproval",
			build: func(t *testing.T) (verify.AutonomousInput, verify.VerifyOptions) {
				fx, in, opts := makeBase(t)
				nbf := now.Unix()
				exp := now.Add(30 * time.Minute).Unix()
				oc, err := mandate.NewOpenCheckoutMandateBuilder().
					MandateID("mnd_oc_human").
					Constraints(mandate.Constraints{
						MaxAmount:             mandate.Money{AmountMinor: 25000, Currency: "USD"},
						AllowedMerchants:      []string{fx.merchantID},
						AllowedSKUs:           []string{"SKU-HP-1"},
						RequiresHumanApproval: true,
					}).
					IssuedAt(nbf).NotBefore(nbf).ExpiresAt(exp).
					Build()
				if err != nil {
					t.Fatalf("Build(oc) failed: %v", err)
				}
				ocClaims, _ := vdc.ClaimsMap(oc)
				ocClaims["nbf"] = nbf
				ocClaims["exp"] = exp
				openChkRaw, err := vdc.IssueSDJWT(fx.userPriv, ocClaims, vdc.IssueOptions{
					CNF:                 fx.agentJWK,
					SelectivelyDisclose: []string{"constraints"},
				})
				if err != nil {
					t.Fatalf("IssueSDJWT(oc) failed: %v", err)
				}
				openChk, err := vdc.AttachKeyBinding(openChkRaw, fx.agentPriv, vdc.KeyBindingOptions{
					Audience: fx.merchantID,
					Nonce:    "nonce-1",
					IssuedAt: nbf,
				})
				if err != nil {
					t.Fatalf("AttachKeyBinding(oc) failed: %v", err)
				}
				fx.openChk = openChk
				ccTok, cpTok := resignClosedPair(t, fx, fx.agentPriv, nil, nil)
				in.OpenCheckoutVDC = openChk
				in.ClosedCheckoutVDC = ccTok
				in.ClosedPaymentVDC = cpTok
				return in, opts
			},
			wantErr: verify.ErrHumanApprovalRequired,
		},
		{
			name: "OpenPaymentRequiresHumanApproval",
			build: func(t *testing.T) (verify.AutonomousInput, verify.VerifyOptions) {
				fx, in, opts := makeBase(t)
				nbf := now.Unix()
				exp := now.Add(30 * time.Minute).Unix()
				op, err := mandate.NewOpenPaymentMandateBuilder().
					MandateID("mnd_op_human").
					Constraints(mandate.Constraints{
						MaxAmount:             mandate.Money{AmountMinor: 25000, Currency: "USD"},
						AllowedMerchants:      []string{fx.merchantID},
						AllowedInstruments:    []string{"tokenized_card", "card_visa_4242"},
						RequiresHumanApproval: true,
					}).
					IssuedAt(nbf).NotBefore(nbf).ExpiresAt(exp).
					Build()
				if err != nil {
					t.Fatalf("Build(op) failed: %v", err)
				}
				opClaims, _ := vdc.ClaimsMap(op)
				opClaims["nbf"] = nbf
				opClaims["exp"] = exp
				openPayRaw, err := vdc.IssueSDJWT(fx.userPriv, opClaims, vdc.IssueOptions{
					CNF:                 fx.agentJWK,
					SelectivelyDisclose: []string{"constraints"},
				})
				if err != nil {
					t.Fatalf("IssueSDJWT(op) failed: %v", err)
				}
				openPay, err := vdc.AttachKeyBinding(openPayRaw, fx.agentPriv, vdc.KeyBindingOptions{
					Audience: fx.merchantID,
					Nonce:    "nonce-1",
					IssuedAt: nbf,
				})
				if err != nil {
					t.Fatalf("AttachKeyBinding(op) failed: %v", err)
				}
				fx.openPay = openPay
				ccTok, cpTok := resignClosedPair(t, fx, fx.agentPriv, nil, nil)
				in.OpenPaymentVDC = openPay
				in.ClosedCheckoutVDC = ccTok
				in.ClosedPaymentVDC = cpTok
				return in, opts
			},
			wantErr: verify.ErrHumanApprovalRequired,
		},
		{
			name: "EmptyOpenCheckoutMandateHash",
			build: func(t *testing.T) (verify.AutonomousInput, verify.VerifyOptions) {
				fx, in, opts := makeBase(t)
				ccTok, cpTok := resignClosedPair(t, fx, fx.agentPriv, func(cc *mandate.ClosedCheckoutMandate) {
					cc.OpenCheckoutMandateHash = ""
				}, nil)
				in.ClosedCheckoutVDC = ccTok
				in.ClosedPaymentVDC = cpTok
				return in, opts
			},
			wantErr: verify.ErrCheckoutDigestMismatch,
		},
		{
			name: "MismatchedOpenCheckoutMandateHash",
			build: func(t *testing.T) (verify.AutonomousInput, verify.VerifyOptions) {
				fx, in, opts := makeBase(t)
				ccTok, cpTok := resignClosedPair(t, fx, fx.agentPriv, func(cc *mandate.ClosedCheckoutMandate) {
					cc.OpenCheckoutMandateHash = "wrong_open_checkout_hash"
				}, nil)
				in.ClosedCheckoutVDC = ccTok
				in.ClosedPaymentVDC = cpTok
				return in, opts
			},
			wantErr: verify.ErrCheckoutDigestMismatch,
		},
		{
			name: "EmptyOpenPaymentMandateHash",
			build: func(t *testing.T) (verify.AutonomousInput, verify.VerifyOptions) {
				fx, in, opts := makeBase(t)
				ccTok, cpTok := resignClosedPair(t, fx, fx.agentPriv, nil, func(cp *mandate.ClosedPaymentMandate) {
					cp.OpenPaymentMandateHash = ""
				})
				in.ClosedCheckoutVDC = ccTok
				in.ClosedPaymentVDC = cpTok
				return in, opts
			},
			wantErr: verify.ErrPaymentBindingMismatch,
		},
		{
			name: "MismatchedOpenPaymentMandateHash",
			build: func(t *testing.T) (verify.AutonomousInput, verify.VerifyOptions) {
				fx, in, opts := makeBase(t)
				ccTok, cpTok := resignClosedPair(t, fx, fx.agentPriv, nil, func(cp *mandate.ClosedPaymentMandate) {
					cp.OpenPaymentMandateHash = "wrong_open_payment_hash"
				})
				in.ClosedCheckoutVDC = ccTok
				in.ClosedPaymentVDC = cpTok
				return in, opts
			},
			wantErr: verify.ErrPaymentBindingMismatch,
		},
		{
			name: "CrossTypeOpenMandateConfusion",
			build: func(t *testing.T) (verify.AutonomousInput, verify.VerifyOptions) {
				fx, in, opts := makeBase(t)
				// Present a valid OpenPaymentMandate token where OpenCheckoutMandate is expected.
				in.OpenCheckoutVDC = fx.openPay
				return in, opts
			},
			wantErr: verify.ErrSignatureInvalid,
		},
		{
			name: "OmittedMandateTypeClaim",
			build: func(t *testing.T) (verify.AutonomousInput, verify.VerifyOptions) {
				fx, in, opts := makeBase(t)
				nbf := now.Unix()
				exp := now.Add(30 * time.Minute).Unix()
				raw, err := vdc.IssueSDJWT(fx.userPriv, map[string]any{
					"mandate_id":  "mnd_no_type",
					"constraints": map[string]any{"max_amount": map[string]any{"amount_minor": 25000, "currency": "USD"}},
					"nbf":         nbf,
					"exp":         exp,
				}, vdc.IssueOptions{CNF: fx.agentJWK})
				if err != nil {
					t.Fatalf("IssueSDJWT() failed: %v", err)
				}
				tok, err := vdc.AttachKeyBinding(raw, fx.agentPriv, vdc.KeyBindingOptions{
					Audience: fx.merchantID,
					Nonce:    "nonce-1",
					IssuedAt: nbf,
				})
				if err != nil {
					t.Fatalf("AttachKeyBinding() failed: %v", err)
				}
				in.OpenCheckoutVDC = tok
				return in, opts
			},
			wantErr: verify.ErrDisclosureTampered,
		},
		{
			name: "WrongClosedCheckoutMandateType",
			build: func(t *testing.T) (verify.AutonomousInput, verify.VerifyOptions) {
				fx, in, opts := makeBase(t)
				ccTok, cpTok := resignClosedPair(t, fx, fx.agentPriv, func(cc *mandate.ClosedCheckoutMandate) {
					cc.MandateType = mandate.TypeOpenCheckout
				}, nil)
				in.ClosedCheckoutVDC = ccTok
				in.ClosedPaymentVDC = cpTok
				return in, opts
			},
			wantErr: verify.ErrSignatureInvalid,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			in, opts := tc.build(t)
			var obs captureObserver
			opts.Observer = &obs
			_, err := verify.VerifyAutonomous(in, opts)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("%s: got error %v, want %v", tc.name, err, tc.wantErr)
			}
			wantCode := verify.ErrorCode(tc.wantErr)
			if len(obs.events) != 1 || obs.events[0].Outcome != telemetry.OutcomeFailure || obs.events[0].ErrCode != wantCode {
				t.Fatalf("%s: expected failure telemetry event with code %q, got %+v", tc.name, wantCode, obs.events)
			}
		})
	}
}

func TestVerifyDirectMandateTypeConfusion(t *testing.T) {
	t.Parallel()

	userPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey() failed: %v", err)
	}
	userJWK, err := vdc.JWKFromPublicKey(&userPriv.PublicKey)
	if err != nil {
		t.Fatalf("JWKFromPublicKey() failed: %v", err)
	}

	now := time.Unix(1750000000, 0)
	checkoutPayload := []byte(`{"id":"chk_dir_type","total":{"amount_minor":2500,"currency":"USD"}}`)
	checkoutHash, _ := jcs.DigestSHA256Base64URL(checkoutPayload)

	// ClosedCheckoutMandate missing mandate_type claim.
	noTypeChk, err := vdc.IssueSDJWT(userPriv, map[string]any{
		"mandate_id":    "mnd_dir_1",
		"checkout_id":   "chk_dir_type",
		"merchant_id":   "merchant.example.com",
		"checkout_hash": checkoutHash,
		"total":         map[string]any{"amount_minor": 2500, "currency": "USD"},
	}, vdc.IssueOptions{})
	if err != nil {
		t.Fatalf("IssueSDJWT(noTypeChk) failed: %v", err)
	}

	// ClosedCheckoutMandate with wrong mandate_type.
	wrongTypeChk, err := vdc.IssueSDJWT(userPriv, map[string]any{
		"mandate_type":  mandate.TypeClosedPayment,
		"mandate_id":    "mnd_dir_1",
		"checkout_id":   "chk_dir_type",
		"merchant_id":   "merchant.example.com",
		"checkout_hash": checkoutHash,
		"total":         map[string]any{"amount_minor": 2500, "currency": "USD"},
	}, vdc.IssueOptions{})
	if err != nil {
		t.Fatalf("IssueSDJWT(wrongTypeChk) failed: %v", err)
	}

	validCC, err := mandate.NewClosedCheckoutMandateBuilder().
		MandateID("mnd_dir_1").
		CheckoutID("chk_dir_type").
		MerchantID("merchant.example.com").
		CheckoutHash(checkoutHash).
		Total(mandate.Money{AmountMinor: 2500, Currency: "USD"}).
		ExpiresAt(now.Add(15 * time.Minute).Unix()).
		Build()
	if err != nil {
		t.Fatalf("Build(validCC) failed: %v", err)
	}
	validCCClaims, _ := vdc.ClaimsMap(validCC)
	validCCTok, err := vdc.IssueSDJWT(userPriv, validCCClaims, vdc.IssueOptions{})
	if err != nil {
		t.Fatalf("IssueSDJWT(validCC) failed: %v", err)
	}

	wrongTypePay, err := vdc.IssueSDJWT(userPriv, map[string]any{
		"mandate_type":          mandate.TypeClosedCheckout,
		"mandate_id":            "mnd_dir_pay",
		"merchant_id":           "merchant.example.com",
		"checkout_mandate_hash": vdc.DigestToken(validCCTok),
		"amount":                map[string]any{"amount_minor": 2500, "currency": "USD"},
		"instrument":            map[string]any{"id": "card_1", "type": "card"},
	}, vdc.IssueOptions{})
	if err != nil {
		t.Fatalf("IssueSDJWT(wrongTypePay) failed: %v", err)
	}

	opts := verify.VerifyOptions{Clock: func() time.Time { return now }}
	if _, err := verify.VerifyDirect(verify.DirectInput{
		ClosedCheckoutVDC: noTypeChk,
		ClosedPaymentVDC:  wrongTypePay,
		CheckoutPayload:   checkoutPayload,
		UserPublicKey:     userJWK,
	}, opts); !errors.Is(err, verify.ErrDisclosureTampered) {
		t.Fatalf("omitted mandate_type: got %v, want ErrDisclosureTampered", err)
	}

	if _, err := verify.VerifyDirect(verify.DirectInput{
		ClosedCheckoutVDC: wrongTypeChk,
		ClosedPaymentVDC:  wrongTypePay,
		CheckoutPayload:   checkoutPayload,
		UserPublicKey:     userJWK,
	}, opts); !errors.Is(err, verify.ErrSignatureInvalid) {
		t.Fatalf("wrong checkout mandate_type: got %v, want ErrSignatureInvalid", err)
	}

	if _, err := verify.VerifyDirect(verify.DirectInput{
		ClosedCheckoutVDC: validCCTok,
		ClosedPaymentVDC:  wrongTypePay,
		CheckoutPayload:   checkoutPayload,
		UserPublicKey:     userJWK,
	}, opts); !errors.Is(err, verify.ErrSignatureInvalid) {
		t.Fatalf("wrong payment mandate_type: got %v, want ErrSignatureInvalid", err)
	}
}

func TestSpecLockAndGoldenVectors(t *testing.T) {
	t.Parallel()

	lockRaw, err := os.ReadFile(filepath.Join("..", "spec", "lock.json"))
	if err != nil {
		t.Fatalf("ReadFile(lock.json) failed: %v", err)
	}
	var lock struct {
		Files map[string]struct {
			SHA256 string `json:"sha256"`
		} `json:"files"`
	}
	if err := json.Unmarshal(lockRaw, &lock); err != nil {
		t.Fatalf("Unmarshal(lock.json) failed: %v", err)
	}
	for rel, entry := range lock.Files {
		data, err := os.ReadFile(filepath.Join("..", "spec", filepath.FromSlash(rel)))
		if err != nil {
			t.Fatalf("ReadFile(%s) failed: %v", rel, err)
		}
		sum := sha256.Sum256(data)
		got := hex.EncodeToString(sum[:])
		if got != entry.SHA256 {
			t.Fatalf("spec %s sha256 = %s, want %s", rel, got, entry.SHA256)
		}
	}
}

func TestVerifyFailClosedMissingPayloadAndStaleKBJWT(t *testing.T) {
	t.Parallel()

	now := time.Unix(1750000000, 0)
	fx := buildAutonomousFixture(t, now)

	// Missing CheckoutPayload must fail closed by default.
	_, err := verify.VerifyAutonomous(verify.AutonomousInput{
		OpenCheckoutVDC:    fx.openChk,
		OpenPaymentVDC:     fx.openPay,
		ClosedCheckoutVDC:  fx.closedChk,
		ClosedPaymentVDC:   fx.closedPay,
		CheckoutPayload:    nil,
		UserPublicKey:      fx.userJWK,
		ExpectedMerchantID: fx.merchantID,
		ExpectedAudience:   fx.merchantID,
		ExpectedNonce:      "nonce-1",
	}, verify.VerifyOptions{
		Clock: func() time.Time { return now.Add(time.Minute) },
	})
	if !errors.Is(err, verify.ErrCheckoutDigestMismatch) {
		t.Fatalf("missing checkout payload: got %v, want ErrCheckoutDigestMismatch", err)
	}

	// Stale kb+jwt (iat older than DefaultMaxKeyBindingAge = 5m) must fail ErrExpired.
	_, err = verify.VerifyAutonomous(verify.AutonomousInput{
		OpenCheckoutVDC:    fx.openChk,
		OpenPaymentVDC:     fx.openPay,
		ClosedCheckoutVDC:  fx.closedChk,
		ClosedPaymentVDC:   fx.closedPay,
		CheckoutPayload:    fx.checkout,
		UserPublicKey:      fx.userJWK,
		ExpectedMerchantID: fx.merchantID,
		ExpectedAudience:   fx.merchantID,
		ExpectedNonce:      "nonce-1",
	}, verify.VerifyOptions{
		Clock: func() time.Time { return now.Add(10 * time.Minute) },
	})
	if !errors.Is(err, verify.ErrExpired) {
		t.Fatalf("stale kb+jwt iat: got %v, want ErrExpired", err)
	}
}

func BenchmarkVerifyAutonomous(b *testing.B) {
	now := time.Unix(1750000000, 0)
	fx := buildAutonomousFixture(b, now)
	in := verify.AutonomousInput{
		OpenCheckoutVDC:    fx.openChk,
		OpenPaymentVDC:     fx.openPay,
		ClosedCheckoutVDC:  fx.closedChk,
		ClosedPaymentVDC:   fx.closedPay,
		CheckoutPayload:    fx.checkout,
		UserPublicKey:      fx.userJWK,
		AgentPublicKey:     fx.agentJWK,
		ExpectedMerchantID: fx.merchantID,
		ExpectedAudience:   fx.merchantID,
		ExpectedNonce:      "nonce-1",
	}
	opts := verify.VerifyOptions{Clock: func() time.Time { return now.Add(time.Minute) }}

	b.ReportAllocs()
	for b.Loop() {
		summary, err := verify.VerifyAutonomous(in, opts)
		if err != nil {
			b.Fatal(err)
		}
		if summary.Amount.AmountMinor != 19900 {
			b.Fatalf("unexpected amount %d", summary.Amount.AmountMinor)
		}
	}
}

type spanCtxKey string

const verifySpanCtxKey spanCtxKey = "verify-span"

type spanTestObserver struct {
	startedCtx  context.Context
	startedMode string
	events      []telemetry.VerifyEvent
	sawSpanKey  any
}

func (s *spanTestObserver) OnVerify(_ context.Context, ev telemetry.VerifyEvent) {
	s.events = append(s.events, ev)
}

func (s *spanTestObserver) StartVerify(ctx context.Context, mode string) (context.Context, func(telemetry.VerifyEvent)) {
	s.startedCtx = ctx
	s.startedMode = mode
	child := context.WithValue(ctx, verifySpanCtxKey, "active-"+mode)
	return child, func(ev telemetry.VerifyEvent) {
		s.sawSpanKey = child.Value(verifySpanCtxKey)
		s.events = append(s.events, ev)
	}
}

func TestVerifyDirectAndAutonomousDigestFastPath(t *testing.T) {
	t.Parallel()

	now := time.Unix(1750000000, 0)
	fx := buildAutonomousFixture(t, now)
	checkoutHash, err := jcs.DigestSHA256Base64URL(fx.checkout)
	if err != nil {
		t.Fatalf("DigestSHA256Base64URL(): %v", err)
	}
	expectedTotal := mandate.Money{AmountMinor: 19900, Currency: "USD"}

	// Also build a Direct pair signed by userPriv matching the same checkout payload.
	dirCC, err := mandate.NewClosedCheckoutMandateBuilder().
		MandateID("mnd_dir_fp_cc").
		CheckoutID("chk_auto_1").
		MerchantID(fx.merchantID).
		CheckoutHash(checkoutHash).
		Total(expectedTotal).
		IssuedAt(now.Unix()).
		ExpiresAt(now.Add(15 * time.Minute).Unix()).
		Build()
	if err != nil {
		t.Fatalf("ClosedCheckoutMandate Build(): %v", err)
	}
	dirCCTok, err := vdc.IssueClosedCheckoutMandate(fx.userPriv, dirCC, vdc.MandateIssueOptions{})
	if err != nil {
		t.Fatalf("IssueClosedCheckoutMandate(): %v", err)
	}
	dirCP, err := mandate.NewClosedPaymentMandateBuilder().
		MandateID("mnd_dir_fp_cp").
		MerchantID(fx.merchantID).
		CheckoutMandateHash(vdc.DigestToken(dirCCTok)).
		Amount(expectedTotal).
		Instrument(mandate.PaymentInstrument{ID: "card_visa_4242", Type: "card"}).
		IssuedAt(now.Unix()).
		ExpiresAt(now.Add(15 * time.Minute).Unix()).
		Build()
	if err != nil {
		t.Fatalf("ClosedPaymentMandate Build(): %v", err)
	}
	dirCPTok, err := vdc.IssueClosedPaymentMandate(fx.userPriv, dirCP, vdc.MandateIssueOptions{})
	if err != nil {
		t.Fatalf("IssueClosedPaymentMandate(): %v", err)
	}

	parentKey := spanCtxKey("trace-parent")
	parentCtx := context.WithValue(t.Context(), parentKey, "parent-123")

	t.Run("DirectFastPathAndSpanObserver", func(t *testing.T) {
		t.Parallel()
		obs := &spanTestObserver{}
		summary, err := verify.VerifyDirectContext(parentCtx, verify.DirectInput{
			ClosedCheckoutVDC:      dirCCTok,
			ClosedPaymentVDC:       dirCPTok,
			ExpectedCheckoutDigest: checkoutHash,
			ExpectedTotal:          &expectedTotal,
			UserPublicKey:          fx.userJWK,
			ExpectedMerchantID:     fx.merchantID,
		}, verify.VerifyOptions{
			Clock:    func() time.Time { return now.Add(30 * time.Second) },
			Observer: obs,
		})
		if err != nil {
			t.Fatalf("VerifyDirectContext() fast-path failed: %v", err)
		}
		if summary.CheckoutHash != checkoutHash || summary.Total != expectedTotal {
			t.Fatalf("unexpected summary: %+v", summary)
		}
		if obs.startedMode != telemetry.ModeDirect || obs.startedCtx.Value(parentKey) != "parent-123" {
			t.Fatalf("SpanObserver did not receive parent context: mode=%q ctxVal=%v", obs.startedMode, obs.startedCtx.Value(parentKey))
		}
		if obs.sawSpanKey != "active-direct" || len(obs.events) != 1 || obs.events[0].Outcome != telemetry.OutcomeSuccess {
			t.Fatalf("unexpected SpanObserver finish state: saw=%v events=%+v", obs.sawSpanKey, obs.events)
		}
	})

	t.Run("AutonomousFastPathAndSpanObserver", func(t *testing.T) {
		t.Parallel()
		obs := &spanTestObserver{}
		summary, err := verify.VerifyAutonomousContext(parentCtx, verify.AutonomousInput{
			OpenCheckoutVDC:        fx.openChk,
			OpenPaymentVDC:         fx.openPay,
			ClosedCheckoutVDC:      fx.closedChk,
			ClosedPaymentVDC:       fx.closedPay,
			ExpectedCheckoutDigest: checkoutHash,
			ExpectedTotal:          &expectedTotal,
			ExpectedSKUs:           []string{"SKU-HP-1"},
			UserPublicKey:          fx.userJWK,
			AgentPublicKey:         fx.agentJWK,
			ExpectedMerchantID:     fx.merchantID,
			ExpectedAudience:       fx.merchantID,
			ExpectedNonce:          "nonce-1",
		}, verify.VerifyOptions{
			Clock:    func() time.Time { return now.Add(30 * time.Second) },
			Observer: obs,
		})
		if err != nil {
			t.Fatalf("VerifyAutonomousContext() fast-path failed: %v", err)
		}
		if summary.CheckoutHash != checkoutHash || summary.Total != expectedTotal {
			t.Fatalf("unexpected summary: %+v", summary)
		}
		if obs.startedMode != telemetry.ModeAutonomous || obs.startedCtx.Value(parentKey) != "parent-123" {
			t.Fatalf("SpanObserver did not receive parent context: mode=%q ctxVal=%v", obs.startedMode, obs.startedCtx.Value(parentKey))
		}
		if len(obs.events) != 1 || obs.events[0].Outcome != telemetry.OutcomeSuccess || obs.events[0].Err != nil {
			t.Fatalf("unexpected SpanObserver events: %+v", obs.events)
		}
	})

	t.Run("FastPathNegativeCases", func(t *testing.T) {
		t.Parallel()
		opts := verify.VerifyOptions{Clock: func() time.Time { return now.Add(30 * time.Second) }}
		baseAuto := func() verify.AutonomousInput {
			return verify.AutonomousInput{
				OpenCheckoutVDC:        fx.openChk,
				OpenPaymentVDC:         fx.openPay,
				ClosedCheckoutVDC:      fx.closedChk,
				ClosedPaymentVDC:       fx.closedPay,
				ExpectedCheckoutDigest: checkoutHash,
				ExpectedTotal:          &expectedTotal,
				UserPublicKey:          fx.userJWK,
				AgentPublicKey:         fx.agentJWK,
				ExpectedMerchantID:     fx.merchantID,
				ExpectedAudience:       fx.merchantID,
				ExpectedNonce:          "nonce-1",
			}
		}

		// 1. Tampered ExpectedCheckoutDigest -> ErrCheckoutDigestMismatch (not ErrMissingCheckoutBinding).
		in := baseAuto()
		in.ExpectedCheckoutDigest = "tampered_digest_value_12345"
		_, err := verify.VerifyAutonomousContext(t.Context(), in, opts)
		if !errors.Is(err, verify.ErrCheckoutDigestMismatch) || errors.Is(err, verify.ErrMissingCheckoutBinding) {
			t.Fatalf("tampered digest: got %v, want ErrCheckoutDigestMismatch (not ErrMissingCheckoutBinding)", err)
		}
		if code := verify.ErrorCode(err); code != "checkout_digest_mismatch" {
			t.Fatalf("ErrorCode = %q, want checkout_digest_mismatch", code)
		}

		// 2. Checkout total mismatch against ExpectedTotal -> ErrCheckoutDigestMismatch.
		in = baseAuto()
		wrongTotal := mandate.Money{AmountMinor: 19901, Currency: "USD"}
		in.ExpectedTotal = &wrongTotal
		_, err = verify.VerifyAutonomousContext(t.Context(), in, opts)
		if !errors.Is(err, verify.ErrCheckoutDigestMismatch) {
			t.Fatalf("checkout total mismatch: got %v, want ErrCheckoutDigestMismatch", err)
		}

		// 3. Payment amount mismatch against ExpectedTotal -> ErrPaymentBindingMismatch.
		// Issue a pair where ClosedCheckout.Total == 19900 (matches ExpectedTotal)
		// while ClosedPayment.Amount == 19800.
		badCP, err := mandate.NewClosedPaymentMandateBuilder().
			MandateID("mnd_bad_pay_amt").
			MerchantID(fx.merchantID).
			CheckoutMandateHash(vdc.DigestToken(fx.closedChk)).
			OpenPaymentMandateHash(vdc.DigestToken(fx.openPay)).
			Amount(mandate.Money{AmountMinor: 19800, Currency: "USD"}).
			Instrument(mandate.PaymentInstrument{ID: "card_visa_4242", Type: "tokenized_card"}).
			IssuedAt(now.Unix()).
			ExpiresAt(now.Add(15 * time.Minute).Unix()).
			Build()
		if err != nil {
			t.Fatalf("ClosedPaymentMandate Build(): %v", err)
		}
		badCPTok, err := vdc.IssueClosedPaymentMandate(fx.agentPriv, badCP, vdc.MandateIssueOptions{})
		if err != nil {
			t.Fatalf("IssueClosedPaymentMandate(): %v", err)
		}
		in = baseAuto()
		in.ClosedPaymentVDC = badCPTok
		_, err = verify.VerifyAutonomousContext(t.Context(), in, opts)
		if !errors.Is(err, verify.ErrPaymentBindingMismatch) {
			t.Fatalf("payment amount mismatch: got %v, want ErrPaymentBindingMismatch", err)
		}

		// 4. Missing ExpectedTotal (with nil CheckoutPayload) -> ErrMissingCheckoutBinding + ErrCheckoutDigestMismatch.
		in = baseAuto()
		in.ExpectedTotal = nil
		obs := &spanTestObserver{}
		optsWithObs := verify.VerifyOptions{Clock: opts.Clock, Observer: obs}
		_, err = verify.VerifyAutonomousContext(t.Context(), in, optsWithObs)
		if !errors.Is(err, verify.ErrMissingCheckoutBinding) || !errors.Is(err, verify.ErrCheckoutDigestMismatch) {
			t.Fatalf("missing ExpectedTotal: got %v, want ErrMissingCheckoutBinding & ErrCheckoutDigestMismatch", err)
		}
		if code := verify.ErrorCode(err); code != "missing_checkout_binding" {
			t.Fatalf("ErrorCode = %q, want missing_checkout_binding", code)
		}
		if len(obs.events) != 1 || obs.events[0].ErrCode != "missing_checkout_binding" || !errors.Is(obs.events[0].Err, verify.ErrMissingCheckoutBinding) {
			t.Fatalf("SpanObserver did not record ErrMissingCheckoutBinding: %+v", obs.events)
		}

		// 5. Missing ExpectedCheckoutDigest in Direct mode -> ErrMissingCheckoutBinding.
		_, err = verify.VerifyDirectContext(t.Context(), verify.DirectInput{
			ClosedCheckoutVDC:  dirCCTok,
			ClosedPaymentVDC:   dirCPTok,
			ExpectedTotal:      &expectedTotal,
			UserPublicKey:      fx.userJWK,
			ExpectedMerchantID: fx.merchantID,
		}, opts)
		if !errors.Is(err, verify.ErrMissingCheckoutBinding) {
			t.Fatalf("direct missing ExpectedCheckoutDigest: got %v, want ErrMissingCheckoutBinding", err)
		}

		// 6. AllowMissingCheckoutPayload opts out cleanly when both digest and total are omitted.
		allowOpts := verify.VerifyOptions{
			Clock:                       opts.Clock,
			AllowMissingCheckoutPayload: true,
		}
		if _, err := verify.VerifyDirectContext(t.Context(), verify.DirectInput{
			ClosedCheckoutVDC:  dirCCTok,
			ClosedPaymentVDC:   dirCPTok,
			UserPublicKey:      fx.userJWK,
			ExpectedMerchantID: fx.merchantID,
		}, allowOpts); err != nil {
			t.Fatalf("AllowMissingCheckoutPayload=true failed: %v", err)
		}
	})
}

func TestVerifyErrorCodesAndConstraintEdgeBranches(t *testing.T) {
	t.Parallel()

	if code := verify.ErrorCode(nil); code != "" {
		t.Fatalf("ErrorCode(nil) = %q, want empty", code)
	}
	if code := verify.ErrorCode(errors.New("unmapped")); code != "verification_error" {
		t.Fatalf("ErrorCode(unmapped) = %q, want verification_error", code)
	}

	now := time.Unix(1750000000, 0)
	fx := buildAutonomousFixture(t, now)
	opts := verify.VerifyOptions{Clock: func() time.Time { return now.Add(time.Minute) }}

	// Nil UserPublicKey fails closed in both Direct and Autonomous modes.
	if _, err := verify.VerifyDirectContext(t.Context(), verify.DirectInput{
		ClosedCheckoutVDC: fx.closedChk,
		ClosedPaymentVDC:  fx.closedPay,
		CheckoutPayload:   fx.checkout,
	}, opts); !errors.Is(err, verify.ErrSignatureInvalid) {
		t.Fatalf("nil UserPublicKey direct: got %v, want ErrSignatureInvalid", err)
	}
	if _, err := verify.VerifyAutonomousContext(t.Context(), verify.AutonomousInput{
		OpenCheckoutVDC:   fx.openChk,
		OpenPaymentVDC:    fx.openPay,
		ClosedCheckoutVDC: fx.closedChk,
		ClosedPaymentVDC:  fx.closedPay,
		CheckoutPayload:   fx.checkout,
	}, opts); !errors.Is(err, verify.ErrSignatureInvalid) {
		t.Fatalf("nil UserPublicKey autonomous: got %v, want ErrSignatureInvalid", err)
	}

	// OpenPayment requiring human approval -> ErrHumanApprovalRequired.
	opHuman, err := mandate.NewOpenPaymentMandateBuilder().
		MandateID("mnd_op_human").
		Constraints(mandate.Constraints{
			MaxAmount:             mandate.Money{AmountMinor: 25000, Currency: "USD"},
			AllowedMerchants:      []string{fx.merchantID},
			AllowedInstruments:    []string{"tokenized_card"},
			RequiresHumanApproval: true,
		}).
		IssuedAt(now.Unix()).
		ExpiresAt(now.Add(30 * time.Minute).Unix()).
		Build()
	if err != nil {
		t.Fatalf("OpenPaymentMandate Build: %v", err)
	}
	opHumanTok, err := vdc.IssueOpenPaymentMandate(fx.userPriv, opHuman, vdc.MandateIssueOptions{
		CNF: fx.agentJWK,
		KeyBinding: &vdc.KeyBindingOptions{
			Audience:     fx.merchantID,
			Nonce:        "nonce-1",
			IssuedAt:     now.Unix(),
			HolderSigner: fx.agentPriv,
		},
	})
	if err != nil {
		t.Fatalf("IssueOpenPaymentMandate: %v", err)
	}
	cpForHuman, err := mandate.NewClosedPaymentMandateBuilder().
		MandateID("mnd_cp_human").
		MerchantID(fx.merchantID).
		CheckoutMandateHash(vdc.DigestToken(fx.closedChk)).
		OpenPaymentMandateHash(vdc.DigestToken(opHumanTok)).
		Amount(mandate.Money{AmountMinor: 19900, Currency: "USD"}).
		Instrument(mandate.PaymentInstrument{ID: "card_visa_4242", Type: "tokenized_card"}).
		IssuedAt(now.Unix()).
		ExpiresAt(now.Add(30 * time.Minute).Unix()).
		Build()
	if err != nil {
		t.Fatalf("ClosedPaymentMandate Build: %v", err)
	}
	cpForHumanTok, err := vdc.IssueClosedPaymentMandate(fx.agentPriv, cpForHuman, vdc.MandateIssueOptions{})
	if err != nil {
		t.Fatalf("IssueClosedPaymentMandate: %v", err)
	}
	if _, err := verify.VerifyAutonomousContext(t.Context(), verify.AutonomousInput{
		OpenCheckoutVDC:    fx.openChk,
		OpenPaymentVDC:     opHumanTok,
		ClosedCheckoutVDC:  fx.closedChk,
		ClosedPaymentVDC:   cpForHumanTok,
		CheckoutPayload:    fx.checkout,
		UserPublicKey:      fx.userJWK,
		ExpectedMerchantID: fx.merchantID,
		ExpectedAudience:   fx.merchantID,
		ExpectedNonce:      "nonce-1",
	}, opts); !errors.Is(err, verify.ErrHumanApprovalRequired) {
		t.Fatalf("RequiresHumanApproval payment: got %v, want ErrHumanApprovalRequired", err)
	}

	// ClosedCheckout missing line_items when AllowedSKUs is set -> ErrMerchantDisallowed.
	chkHash, _ := jcs.DigestSHA256Base64URL(fx.checkout)
	ccNoItems, err := mandate.NewClosedCheckoutMandateBuilder().
		MandateID("mnd_cc_no_items").
		CheckoutID("chk_auto_1").
		MerchantID(fx.merchantID).
		CheckoutHash(chkHash).
		OpenCheckoutMandateHash(vdc.DigestToken(fx.openChk)).
		Total(mandate.Money{AmountMinor: 19900, Currency: "USD"}).
		IssuedAt(now.Unix()).
		ExpiresAt(now.Add(30 * time.Minute).Unix()).
		Build()
	if err != nil {
		t.Fatalf("ClosedCheckoutMandate Build: %v", err)
	}
	ccNoItemsTok, err := vdc.IssueClosedCheckoutMandate(fx.agentPriv, ccNoItems, vdc.MandateIssueOptions{})
	if err != nil {
		t.Fatalf("IssueClosedCheckoutMandate: %v", err)
	}
	cpNoItems, err := mandate.NewClosedPaymentMandateBuilder().
		MandateID("mnd_cp_no_items").
		MerchantID(fx.merchantID).
		CheckoutMandateHash(vdc.DigestToken(ccNoItemsTok)).
		OpenPaymentMandateHash(vdc.DigestToken(fx.openPay)).
		Amount(mandate.Money{AmountMinor: 19900, Currency: "USD"}).
		Instrument(mandate.PaymentInstrument{ID: "card_visa_4242", Type: "tokenized_card"}).
		IssuedAt(now.Unix()).
		ExpiresAt(now.Add(30 * time.Minute).Unix()).
		Build()
	if err != nil {
		t.Fatalf("ClosedPaymentMandate Build: %v", err)
	}
	cpNoItemsTok, err := vdc.IssueClosedPaymentMandate(fx.agentPriv, cpNoItems, vdc.MandateIssueOptions{})
	if err != nil {
		t.Fatalf("IssueClosedPaymentMandate: %v", err)
	}
	if _, err := verify.VerifyAutonomousContext(t.Context(), verify.AutonomousInput{
		OpenCheckoutVDC:    fx.openChk,
		OpenPaymentVDC:     fx.openPay,
		ClosedCheckoutVDC:  ccNoItemsTok,
		ClosedPaymentVDC:   cpNoItemsTok,
		CheckoutPayload:    fx.checkout,
		UserPublicKey:      fx.userJWK,
		ExpectedMerchantID: fx.merchantID,
		ExpectedAudience:   fx.merchantID,
		ExpectedNonce:      "nonce-1",
	}, opts); !errors.Is(err, verify.ErrMerchantDisallowed) {
		t.Fatalf("missing line_items with allowed_skus: got %v, want ErrMerchantDisallowed", err)
	}

	// AllowMissingExpiration allows mandates without exp/expires_at.
	ccNoExp, err := mandate.NewClosedCheckoutMandateBuilder().
		MandateID("mnd_dir_no_exp_cc").
		CheckoutID("chk_auto_1").
		MerchantID(fx.merchantID).
		CheckoutHash(chkHash).
		Total(mandate.Money{AmountMinor: 19900, Currency: "USD"}).
		Build()
	if err != nil {
		t.Fatalf("Build(ccNoExp): %v", err)
	}
	ccNoExpTok, _ := vdc.IssueClosedCheckoutMandate(fx.userPriv, ccNoExp, vdc.MandateIssueOptions{})
	cpNoExp, err := mandate.NewClosedPaymentMandateBuilder().
		MandateID("mnd_dir_no_exp_cp").
		MerchantID(fx.merchantID).
		CheckoutMandateHash(vdc.DigestToken(ccNoExpTok)).
		Amount(mandate.Money{AmountMinor: 19900, Currency: "USD"}).
		Instrument(mandate.PaymentInstrument{ID: "card_1", Type: "card"}).
		Build()
	if err != nil {
		t.Fatalf("Build(cpNoExp): %v", err)
	}
	cpNoExpTok, _ := vdc.IssueClosedPaymentMandate(fx.userPriv, cpNoExp, vdc.MandateIssueOptions{})
	noExpSummary, err := verify.VerifyDirectContext(nil, verify.DirectInput{ //nolint:staticcheck // Intentionally verifying nil-context fallback.
		ClosedCheckoutVDC:  ccNoExpTok,
		ClosedPaymentVDC:   cpNoExpTok,
		CheckoutPayload:    fx.checkout,
		UserPublicKey:      fx.userJWK,
		ExpectedMerchantID: fx.merchantID,
	}, verify.VerifyOptions{
		Clock:                  func() time.Time { return now },
		AllowMissingExpiration: true,
	})
	if err != nil {
		t.Fatalf("AllowMissingExpiration=true failed: %v", err)
	}
	if !noExpSummary.ClosedCheckoutExpiresAt.IsZero() {
		t.Fatalf("expected zero ClosedCheckoutExpiresAt, got %v", noExpSummary.ClosedCheckoutExpiresAt)
	}
}

func TestVerifyRejectsSelectivelyDisclosedTimeClaims(t *testing.T) {
	t.Parallel()

	now := time.Unix(1750000000, 0)
	fx := buildAutonomousFixture(t, now)
	chkHash, err := jcs.DigestSHA256Base64URL(fx.checkout)
	if err != nil {
		t.Fatalf("DigestSHA256Base64URL(): %v", err)
	}

	craftExternalSDJWT := func(t *testing.T, signer crypto.Signer, baseClaims, disclosedClaims map[string]any, includeDisclosures bool) string {
		t.Helper()
		payload := make(map[string]any, len(baseClaims)+2)
		for k, v := range baseClaims {
			payload[k] = v
		}
		var disclosures []string
		var digests []string
		for k, v := range disclosedClaims {
			discRaw, err := json.Marshal([]any{"salt-" + k, k, v})
			if err != nil {
				t.Fatalf("marshal disclosure %q: %v", k, err)
			}
			encDisc := base64.RawURLEncoding.EncodeToString(discRaw)
			disclosures = append(disclosures, encDisc)
			digests = append(digests, vdc.DigestToken(encDisc))
		}
		payload["_sd_alg"] = vdc.HashAlgSHA256
		payload["_sd"] = digests
		rawPayload, err := json.Marshal(payload)
		if err != nil {
			t.Fatalf("marshal payload: %v", err)
		}
		issuerJWS, err := vdc.SignJWS(signer, vdc.JWSHeader{Typ: vdc.DefaultSDJWTTyp}, rawPayload)
		if err != nil {
			t.Fatalf("SignJWS(): %v", err)
		}
		if !includeDisclosures {
			return issuerJWS + "~"
		}
		return issuerJWS + "~" + strings.Join(disclosures, "~") + "~"
	}

	// Build a valid Direct ClosedPaymentMandate bound to a given ClosedCheckoutVDC.
	makeDirectPayment := func(t *testing.T, closedChkVDC string) string {
		t.Helper()
		cp, err := mandate.NewClosedPaymentMandateBuilder().
			MandateID("mnd_dir_sd_cp").
			MerchantID(fx.merchantID).
			CheckoutMandateHash(vdc.DigestToken(closedChkVDC)).
			Amount(mandate.Money{AmountMinor: 19900, Currency: "USD"}).
			Instrument(mandate.PaymentInstrument{ID: "card_1", Type: "card"}).
			IssuedAt(now.Unix()).
			ExpiresAt(now.Add(15 * time.Minute).Unix()).
			Build()
		if err != nil {
			t.Fatalf("Build(cp): %v", err)
		}
		tok, err := vdc.IssueClosedPaymentMandate(fx.userPriv, cp, vdc.MandateIssueOptions{})
		if err != nil {
			t.Fatalf("IssueClosedPaymentMandate(): %v", err)
		}
		return tok
	}

	baseDirectCCClaims := func() map[string]any {
		return map[string]any{
			"mandate_type":  mandate.TypeClosedCheckout,
			"mandate_id":    "mnd_dir_sd_cc",
			"checkout_id":   "chk_auto_1",
			"merchant_id":   fx.merchantID,
			"checkout_hash": chkHash,
			"total":         map[string]any{"amount_minor": 19900, "currency": "USD"},
		}
	}

	verifyOpts := verify.VerifyOptions{Clock: func() time.Time { return now.Add(time.Minute) }}

	t.Run("DirectDisclosedExpiredExp", func(t *testing.T) {
		t.Parallel()
		ccTok := craftExternalSDJWT(t, fx.userPriv, baseDirectCCClaims(), map[string]any{
			"exp": now.Add(-10 * time.Minute).Unix(),
		}, true)
		cpTok := makeDirectPayment(t, ccTok)
		_, err := verify.VerifyDirect(verify.DirectInput{
			ClosedCheckoutVDC:  ccTok,
			ClosedPaymentVDC:   cpTok,
			CheckoutPayload:    fx.checkout,
			UserPublicKey:      fx.userJWK,
			ExpectedMerchantID: fx.merchantID,
		}, verifyOpts)
		if !errors.Is(err, verify.ErrDisclosureTampered) {
			t.Fatalf("VerifyDirect(disclosed expired exp): got %v, want ErrDisclosureTampered", err)
		}
	})

	t.Run("DirectDisclosedFutureNBF", func(t *testing.T) {
		t.Parallel()
		claims := baseDirectCCClaims()
		claims["exp"] = now.Add(15 * time.Minute).Unix()
		ccTok := craftExternalSDJWT(t, fx.userPriv, claims, map[string]any{
			"nbf": now.Add(10 * time.Minute).Unix(),
		}, true)
		cpTok := makeDirectPayment(t, ccTok)
		_, err := verify.VerifyDirect(verify.DirectInput{
			ClosedCheckoutVDC:  ccTok,
			ClosedPaymentVDC:   cpTok,
			CheckoutPayload:    fx.checkout,
			UserPublicKey:      fx.userJWK,
			ExpectedMerchantID: fx.merchantID,
		}, verifyOpts)
		if !errors.Is(err, verify.ErrDisclosureTampered) {
			t.Fatalf("VerifyDirect(disclosed future nbf): got %v, want ErrDisclosureTampered", err)
		}
	})

	t.Run("DirectStrippedDisclosedExp", func(t *testing.T) {
		t.Parallel()
		ccTok := craftExternalSDJWT(t, fx.userPriv, baseDirectCCClaims(), map[string]any{
			"exp": now.Add(-10 * time.Minute).Unix(),
		}, false)
		cpTok := makeDirectPayment(t, ccTok)
		_, err := verify.VerifyDirect(verify.DirectInput{
			ClosedCheckoutVDC:  ccTok,
			ClosedPaymentVDC:   cpTok,
			CheckoutPayload:    fx.checkout,
			UserPublicKey:      fx.userJWK,
			ExpectedMerchantID: fx.merchantID,
		}, verifyOpts)
		if !errors.Is(err, verify.ErrExpired) {
			t.Fatalf("VerifyDirect(stripped disclosed exp): got %v, want ErrExpired", err)
		}
	})

	t.Run("DirectExpiredTopLevelExpWithAllowMissingExpiration", func(t *testing.T) {
		t.Parallel()
		claims := baseDirectCCClaims()
		claims["exp"] = now.Add(-10 * time.Minute).Unix()
		ccTok, err := vdc.IssueSDJWT(fx.userPriv, claims, vdc.IssueOptions{})
		if err != nil {
			t.Fatalf("IssueSDJWT(): %v", err)
		}
		cpTok := makeDirectPayment(t, ccTok)
		_, err = verify.VerifyDirect(verify.DirectInput{
			ClosedCheckoutVDC:  ccTok,
			ClosedPaymentVDC:   cpTok,
			CheckoutPayload:    fx.checkout,
			UserPublicKey:      fx.userJWK,
			ExpectedMerchantID: fx.merchantID,
		}, verify.VerifyOptions{
			Clock:                  verifyOpts.Clock,
			AllowMissingExpiration: true,
		})
		if !errors.Is(err, verify.ErrExpired) {
			t.Fatalf("VerifyDirect(expired exp + AllowMissingExpiration): got %v, want ErrExpired", err)
		}
	})

	t.Run("AutonomousDisclosedExpiredExpInOpenCheckout", func(t *testing.T) {
		t.Parallel()
		rawOC := craftExternalSDJWT(t, fx.userPriv, map[string]any{
			"mandate_type": mandate.TypeOpenCheckout,
			"mandate_id":   "mnd_oc_sd_exp",
			"constraints": map[string]any{
				"max_amount":        map[string]any{"amount_minor": 25000, "currency": "USD"},
				"allowed_merchants": []string{fx.merchantID},
			},
			"cnf": map[string]any{"jwk": fx.agentJWK},
		}, map[string]any{
			"exp": now.Add(-10 * time.Minute).Unix(),
		}, true)
		ocWithKB, err := vdc.AttachKeyBinding(rawOC, fx.agentPriv, vdc.KeyBindingOptions{
			Audience: fx.merchantID,
			Nonce:    "nonce-1",
			IssuedAt: now.Unix(),
		})
		if err != nil {
			t.Fatalf("AttachKeyBinding(): %v", err)
		}
		_, err = verify.VerifyAutonomous(verify.AutonomousInput{
			OpenCheckoutVDC:    ocWithKB,
			OpenPaymentVDC:     fx.openPay,
			ClosedCheckoutVDC:  fx.closedChk,
			ClosedPaymentVDC:   fx.closedPay,
			CheckoutPayload:    fx.checkout,
			UserPublicKey:      fx.userJWK,
			AgentPublicKey:     fx.agentJWK,
			ExpectedMerchantID: fx.merchantID,
			ExpectedAudience:   fx.merchantID,
			ExpectedNonce:      "nonce-1",
		}, verifyOpts)
		if !errors.Is(err, verify.ErrDisclosureTampered) {
			t.Fatalf("VerifyAutonomous(disclosed expired exp): got %v, want ErrDisclosureTampered", err)
		}
	})

	t.Run("AutonomousDisclosedFutureNBFInOpenPayment", func(t *testing.T) {
		t.Parallel()
		rawOP := craftExternalSDJWT(t, fx.userPriv, map[string]any{
			"mandate_type": mandate.TypeOpenPayment,
			"mandate_id":   "mnd_op_sd_nbf",
			"exp":          now.Add(30 * time.Minute).Unix(),
			"constraints": map[string]any{
				"max_amount":        map[string]any{"amount_minor": 25000, "currency": "USD"},
				"allowed_merchants": []string{fx.merchantID},
			},
			"cnf": map[string]any{"jwk": fx.agentJWK},
		}, map[string]any{
			"nbf": now.Add(10 * time.Minute).Unix(),
		}, true)
		opWithKB, err := vdc.AttachKeyBinding(rawOP, fx.agentPriv, vdc.KeyBindingOptions{
			Audience: fx.merchantID,
			Nonce:    "nonce-1",
			IssuedAt: now.Unix(),
		})
		if err != nil {
			t.Fatalf("AttachKeyBinding(): %v", err)
		}
		_, err = verify.VerifyAutonomous(verify.AutonomousInput{
			OpenCheckoutVDC:    fx.openChk,
			OpenPaymentVDC:     opWithKB,
			ClosedCheckoutVDC:  fx.closedChk,
			ClosedPaymentVDC:   fx.closedPay,
			CheckoutPayload:    fx.checkout,
			UserPublicKey:      fx.userJWK,
			AgentPublicKey:     fx.agentJWK,
			ExpectedMerchantID: fx.merchantID,
			ExpectedAudience:   fx.merchantID,
			ExpectedNonce:      "nonce-1",
		}, verifyOpts)
		if !errors.Is(err, verify.ErrDisclosureTampered) {
			t.Fatalf("VerifyAutonomous(disclosed future nbf): got %v, want ErrDisclosureTampered", err)
		}
	})

	t.Run("AutonomousStrippedDisclosedExpInOpenCheckout", func(t *testing.T) {
		t.Parallel()
		rawOC := craftExternalSDJWT(t, fx.userPriv, map[string]any{
			"mandate_type": mandate.TypeOpenCheckout,
			"mandate_id":   "mnd_oc_sd_stripped",
			"constraints": map[string]any{
				"max_amount":        map[string]any{"amount_minor": 25000, "currency": "USD"},
				"allowed_merchants": []string{fx.merchantID},
			},
			"cnf": map[string]any{"jwk": fx.agentJWK},
		}, map[string]any{
			"exp": now.Add(-10 * time.Minute).Unix(),
		}, false)
		ocWithKB, err := vdc.AttachKeyBinding(rawOC, fx.agentPriv, vdc.KeyBindingOptions{
			Audience: fx.merchantID,
			Nonce:    "nonce-1",
			IssuedAt: now.Unix(),
		})
		if err != nil {
			t.Fatalf("AttachKeyBinding(): %v", err)
		}
		_, err = verify.VerifyAutonomous(verify.AutonomousInput{
			OpenCheckoutVDC:    ocWithKB,
			OpenPaymentVDC:     fx.openPay,
			ClosedCheckoutVDC:  fx.closedChk,
			ClosedPaymentVDC:   fx.closedPay,
			CheckoutPayload:    fx.checkout,
			UserPublicKey:      fx.userJWK,
			AgentPublicKey:     fx.agentJWK,
			ExpectedMerchantID: fx.merchantID,
			ExpectedAudience:   fx.merchantID,
			ExpectedNonce:      "nonce-1",
		}, verifyOpts)
		if !errors.Is(err, verify.ErrExpired) {
			t.Fatalf("VerifyAutonomous(stripped disclosed exp): got %v, want ErrExpired", err)
		}
	})
}

func TestVerifyAutonomousOpenPaymentIssuerHashInvariant(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)
	fx := buildAutonomousFixture(t, now)
	nbf := now.Unix()
	exp := now.Add(30 * time.Minute).Unix()

	op, err := mandate.NewOpenPaymentMandateBuilder().
		MandateID("mnd_op_inv").
		Issuer("did:web:buyer.example").
		Subject("agent:shopper-1").
		PayerID("usr_inv_1").
		MaxAmount(mandate.Money{AmountMinor: 50000, Currency: "USD"}).
		AllowedMerchants(fx.merchantID).
		AllowedInstruments("card_visa_4242").
		IssuedAt(nbf).
		NotBefore(nbf).
		ExpiresAt(exp).
		Build()
	if err != nil {
		t.Fatalf("OpenPaymentMandate Build: %v", err)
	}
	opBase, err := vdc.IssueOpenPaymentMandate(fx.userPriv, op, vdc.MandateIssueOptions{
		JTI:                 "jti_op_inv",
		CNF:                 fx.agentJWK,
		SelectivelyDisclose: []string{"constraints", "payer_id"},
	})
	if err != nil {
		t.Fatalf("IssueOpenPaymentMandate: %v", err)
	}

	ocBase := fx.openChk
	if idx := strings.LastIndex(fx.openChk, "~"); idx > 0 {
		ocBase = fx.openChk[:idx+1]
	}

	opParts := strings.Split(opBase, "~")
	if len(opParts) != 4 {
		t.Fatalf("expected 4 '~'-delimited parts in opBase (issuer + 2 disclosures + trailing empty), got %d", len(opParts))
	}
	opReordered := opParts[0] + "~" + opParts[2] + "~" + opParts[1] + "~"
	opReduced, err := vdc.SelectDisclosures(opBase, "constraints")
	if err != nil {
		t.Fatalf("SelectDisclosures: %v", err)
	}

	presentations := []struct {
		name  string
		opRaw string
		nonce string
		kbIat int64
		chkID string
	}{
		{name: "kb1", opRaw: opBase, nonce: "nonce-inv-1", kbIat: nbf, chkID: "chk_inv_1"},
		{name: "kb2_fresh_nonce_iat", opRaw: opBase, nonce: "nonce-inv-2", kbIat: nbf + 1, chkID: "chk_inv_2"},
		{name: "omitted_optional_disclosure", opRaw: opReduced, nonce: "nonce-inv-3", kbIat: nbf + 2, chkID: "chk_inv_3"},
		{name: "reordered_disclosures", opRaw: opReordered, nonce: "nonce-inv-4", kbIat: nbf + 3, chkID: "chk_inv_4"},
	}

	expectedIssuerHash := vdc.DigestToken(opParts[0])
	seenPresentationHashes := make(map[string]struct{}, len(presentations))
	chkHash, _ := jcs.DigestSHA256Base64URL(fx.checkout)

	for _, tc := range presentations {
		openChk, err := vdc.AttachKeyBinding(ocBase, fx.agentPriv, vdc.KeyBindingOptions{
			Audience: fx.merchantID,
			Nonce:    tc.nonce,
			IssuedAt: tc.kbIat,
		})
		if err != nil {
			t.Fatalf("%s AttachKeyBinding(oc): %v", tc.name, err)
		}
		openPay, err := vdc.AttachKeyBinding(tc.opRaw, fx.agentPriv, vdc.KeyBindingOptions{
			Audience: fx.merchantID,
			Nonce:    tc.nonce,
			IssuedAt: tc.kbIat,
		})
		if err != nil {
			t.Fatalf("%s AttachKeyBinding(op): %v", tc.name, err)
		}

		cc, err := mandate.NewClosedCheckoutMandateBuilder().
			MandateID("mnd_cc_" + tc.chkID).
			CheckoutID(tc.chkID).
			MerchantID(fx.merchantID).
			CheckoutHash(chkHash).
			OpenCheckoutMandateHash(vdc.DigestToken(openChk)).
			Total(mandate.Money{AmountMinor: 19900, Currency: "USD"}).
			AddLineItem(mandate.LineItem{
				SKU:       "SKU-HP-1",
				Quantity:  1,
				UnitPrice: mandate.Money{AmountMinor: 19900, Currency: "USD"},
			}).
			IssuedAt(nbf).NotBefore(nbf).ExpiresAt(exp).
			Build()
		if err != nil {
			t.Fatalf("%s ClosedCheckout Build: %v", tc.name, err)
		}
		closedChk, err := vdc.IssueClosedCheckoutMandate(fx.agentPriv, cc, vdc.MandateIssueOptions{})
		if err != nil {
			t.Fatalf("%s IssueClosedCheckoutMandate: %v", tc.name, err)
		}

		cp, err := mandate.NewClosedPaymentMandateBuilder().
			MandateID("mnd_cp_" + tc.chkID).
			MerchantID(fx.merchantID).
			CheckoutMandateHash(vdc.DigestToken(closedChk)).
			OpenPaymentMandateHash(vdc.DigestToken(openPay)).
			Amount(mandate.Money{AmountMinor: 19900, Currency: "USD"}).
			Instrument(mandate.PaymentInstrument{ID: "card_visa_4242", Type: "tokenized_card", Last4: "4242"}).
			IssuedAt(nbf).NotBefore(nbf).ExpiresAt(exp).
			Build()
		if err != nil {
			t.Fatalf("%s ClosedPayment Build: %v", tc.name, err)
		}
		closedPay, err := vdc.IssueClosedPaymentMandate(fx.agentPriv, cp, vdc.MandateIssueOptions{})
		if err != nil {
			t.Fatalf("%s IssueClosedPaymentMandate: %v", tc.name, err)
		}

		summary, err := verify.VerifyAutonomousContext(t.Context(), verify.AutonomousInput{
			OpenCheckoutVDC:    openChk,
			OpenPaymentVDC:     openPay,
			ClosedCheckoutVDC:  closedChk,
			ClosedPaymentVDC:   closedPay,
			CheckoutPayload:    fx.checkout,
			UserPublicKey:      fx.userJWK,
			AgentPublicKey:     fx.agentJWK,
			ExpectedMerchantID: fx.merchantID,
			ExpectedAudience:   fx.merchantID,
			ExpectedNonce:      tc.nonce,
		}, verify.VerifyOptions{
			Clock: func() time.Time { return now.Add(1 * time.Minute) },
		})
		if err != nil {
			t.Fatalf("%s VerifyAutonomousContext: %v", tc.name, err)
		}
		if summary.OpenPaymentIssuerHash != expectedIssuerHash {
			t.Fatalf("%s OpenPaymentIssuerHash = %q, want %q", tc.name, summary.OpenPaymentIssuerHash, expectedIssuerHash)
		}
		if summary.OpenPaymentMandateHash == summary.OpenPaymentIssuerHash {
			t.Fatalf("%s OpenPaymentMandateHash unexpectedly equals OpenPaymentIssuerHash", tc.name)
		}
		seenPresentationHashes[summary.OpenPaymentMandateHash] = struct{}{}
	}

	if len(seenPresentationHashes) != len(presentations) {
		t.Fatalf("expected %d distinct OpenPaymentMandateHash values across presentations, got %d", len(presentations), len(seenPresentationHashes))
	}
}

func TestVerifyDirectExpectedAudienceAndNonceEnforcement(t *testing.T) {
	t.Parallel()

	now := time.Unix(1750000000, 0).UTC()
	fx := buildAutonomousFixture(t, now)
	checkoutPayload := fx.checkout
	checkoutHash, err := jcs.DigestSHA256Base64URL(checkoutPayload)
	if err != nil {
		t.Fatalf("DigestSHA256Base64URL: %v", err)
	}
	total := mandate.Money{AmountMinor: 19900, Currency: "USD"}

	const (
		merchantA = "https://merchant-a.example"
		merchantB = "https://merchant-b.example"
		nonceVal  = "expected-nonce-123"
	)

	makeDirectPair := func(t *testing.T, merchantID, ccAud, cpAud string) (string, string) {
		t.Helper()
		cc, err := mandate.NewClosedCheckoutMandateBuilder().
			MandateID("mnd_dir_aud_cc").
			CheckoutID("chk_aud_1").
			MerchantID(merchantID).
			CheckoutHash(checkoutHash).
			Total(total).
			IssuedAt(now.Unix()).
			ExpiresAt(now.Add(15 * time.Minute).Unix()).
			Build()
		if err != nil {
			t.Fatalf("ClosedCheckoutMandate Build: %v", err)
		}
		ccTok, err := vdc.IssueClosedCheckoutMandate(fx.userPriv, cc, vdc.MandateIssueOptions{
			JTI:      "jti_cc_aud_test",
			Audience: ccAud,
		})
		if err != nil {
			t.Fatalf("IssueClosedCheckoutMandate: %v", err)
		}
		cp, err := mandate.NewClosedPaymentMandateBuilder().
			MandateID("mnd_dir_aud_cp").
			MerchantID(merchantID).
			CheckoutMandateHash(vdc.DigestToken(ccTok)).
			Amount(total).
			Instrument(mandate.PaymentInstrument{ID: "card_1", Type: "card"}).
			IssuedAt(now.Unix()).
			ExpiresAt(now.Add(15 * time.Minute).Unix()).
			Build()
		if err != nil {
			t.Fatalf("ClosedPaymentMandate Build: %v", err)
		}
		cpTok, err := vdc.IssueClosedPaymentMandate(fx.userPriv, cp, vdc.MandateIssueOptions{
			JTI:      "jti_cp_aud_test",
			Audience: cpAud,
		})
		if err != nil {
			t.Fatalf("IssueClosedPaymentMandate: %v", err)
		}
		return ccTok, cpTok
	}

	opts := verify.VerifyOptions{Clock: func() time.Time { return now }}

	// 1. Mismatched issuer aud + ExpectedNonce without kb+jwt must fail closed in both ParseAndVerifySDJWT and VerifyDirect.
	closedChkMismatch, closedPayMismatch := makeDirectPair(t, merchantB, merchantA, merchantA)
	if _, sdErr := vdc.ParseAndVerifySDJWT(closedChkMismatch, vdc.VerifySDJWTOptions{
		IssuerKey:        &fx.userPriv.PublicKey,
		Now:              now,
		ExpectedAudience: merchantB,
		ExpectedNonce:    nonceVal,
	}); !errors.Is(sdErr, vdc.ErrSignatureInvalid) {
		t.Fatalf("ParseAndVerifySDJWT mismatched aud/nonce: got %v, want ErrSignatureInvalid", sdErr)
	}
	if _, dirErr := verify.VerifyDirect(verify.DirectInput{
		ClosedCheckoutVDC:  closedChkMismatch,
		ClosedPaymentVDC:   closedPayMismatch,
		CheckoutPayload:    checkoutPayload,
		UserPublicKey:      fx.userJWK,
		ExpectedMerchantID: merchantB,
		ExpectedAudience:   merchantB,
		ExpectedNonce:      nonceVal,
	}, opts); !errors.Is(dirErr, verify.ErrSignatureInvalid) {
		t.Fatalf("VerifyDirect mismatched aud/nonce: got %v, want ErrSignatureInvalid", dirErr)
	}

	// 2. Missing issuer aud when ExpectedAudience is set must fail closed in VerifyDirect.
	closedChkNoAud, closedPayNoAud := makeDirectPair(t, merchantB, "", "")
	if _, err := verify.VerifyDirect(verify.DirectInput{
		ClosedCheckoutVDC:  closedChkNoAud,
		ClosedPaymentVDC:   closedPayNoAud,
		CheckoutPayload:    checkoutPayload,
		UserPublicKey:      fx.userJWK,
		ExpectedMerchantID: merchantB,
		ExpectedAudience:   merchantB,
	}, opts); !errors.Is(err, verify.ErrSignatureInvalid) {
		t.Fatalf("VerifyDirect missing aud: got %v, want ErrSignatureInvalid", err)
	}

	// 3. Matching issuer aud without kb+jwt: fails when ExpectedNonce is set, succeeds when ExpectedNonce is empty.
	closedChkOK, closedPayOK := makeDirectPair(t, merchantB, merchantB, merchantB)
	if _, err := verify.VerifyDirect(verify.DirectInput{
		ClosedCheckoutVDC:  closedChkOK,
		ClosedPaymentVDC:   closedPayOK,
		CheckoutPayload:    checkoutPayload,
		UserPublicKey:      fx.userJWK,
		ExpectedMerchantID: merchantB,
		ExpectedAudience:   merchantB,
		ExpectedNonce:      nonceVal,
	}, opts); !errors.Is(err, verify.ErrSignatureInvalid) {
		t.Fatalf("VerifyDirect missing nonce without kb+jwt: got %v, want ErrSignatureInvalid", err)
	}
	if _, err := verify.VerifyDirect(verify.DirectInput{
		ClosedCheckoutVDC:  closedChkOK,
		ClosedPaymentVDC:   closedPayOK,
		CheckoutPayload:    checkoutPayload,
		UserPublicKey:      fx.userJWK,
		ExpectedMerchantID: merchantB,
		ExpectedAudience:   merchantB,
	}, opts); err != nil {
		t.Fatalf("VerifyDirect matching aud without ExpectedNonce failed: %v", err)
	}

	// 4. Mismatched ClosedPaymentVDC aud when ClosedCheckoutVDC aud matches must fail closed.
	closedChkMatch, closedPayBad := makeDirectPair(t, merchantB, merchantB, merchantA)
	if _, err := verify.VerifyDirect(verify.DirectInput{
		ClosedCheckoutVDC:  closedChkMatch,
		ClosedPaymentVDC:   closedPayBad,
		CheckoutPayload:    checkoutPayload,
		UserPublicKey:      fx.userJWK,
		ExpectedMerchantID: merchantB,
		ExpectedAudience:   merchantB,
	}, opts); !errors.Is(err, verify.ErrSignatureInvalid) {
		t.Fatalf("VerifyDirect mismatched payment aud: got %v, want ErrSignatureInvalid", err)
	}

	// 5. Autonomous mode: closed mandates without kb+jwt/aud/nonce still pass, but mismatched explicit issuer aud is rejected.
	if _, err := verify.VerifyAutonomous(verify.AutonomousInput{
		OpenCheckoutVDC:    fx.openChk,
		OpenPaymentVDC:     fx.openPay,
		ClosedCheckoutVDC:  fx.closedChk,
		ClosedPaymentVDC:   fx.closedPay,
		CheckoutPayload:    fx.checkout,
		UserPublicKey:      fx.userJWK,
		ExpectedMerchantID: fx.merchantID,
		ExpectedAudience:   fx.merchantID,
		ExpectedNonce:      "nonce-1",
	}, verify.VerifyOptions{Clock: func() time.Time { return now.Add(30 * time.Second) }}); err != nil {
		t.Fatalf("VerifyAutonomous baseline with closed mandates omitting kb+jwt/aud failed: %v", err)
	}

	badAutoCC, err := mandate.NewClosedCheckoutMandateBuilder().
		MandateID("mnd_auto_bad_aud_cc").
		CheckoutID("chk_auto_1").
		MerchantID(fx.merchantID).
		CheckoutHash(checkoutHash).
		OpenCheckoutMandateHash(vdc.DigestToken(fx.openChk)).
		Total(total).
		AddLineItem(mandate.LineItem{SKU: "SKU-HP-1", Quantity: 1, UnitPrice: total}).
		IssuedAt(now.Unix()).
		ExpiresAt(now.Add(15 * time.Minute).Unix()).
		Build()
	if err != nil {
		t.Fatalf("Build(badAutoCC): %v", err)
	}
	badAutoCCTok, err := vdc.IssueClosedCheckoutMandate(fx.agentPriv, badAutoCC, vdc.MandateIssueOptions{
		Audience: merchantA,
	})
	if err != nil {
		t.Fatalf("IssueClosedCheckoutMandate(badAutoCC): %v", err)
	}
	badAutoCP, err := mandate.NewClosedPaymentMandateBuilder().
		MandateID("mnd_auto_bad_aud_cp").
		MerchantID(fx.merchantID).
		CheckoutMandateHash(vdc.DigestToken(badAutoCCTok)).
		OpenPaymentMandateHash(vdc.DigestToken(fx.openPay)).
		Amount(total).
		Instrument(mandate.PaymentInstrument{ID: "card_visa_4242", Type: "card"}).
		IssuedAt(now.Unix()).
		ExpiresAt(now.Add(15 * time.Minute).Unix()).
		Build()
	if err != nil {
		t.Fatalf("Build(badAutoCP): %v", err)
	}
	badAutoCPTok, err := vdc.IssueClosedPaymentMandate(fx.agentPriv, badAutoCP, vdc.MandateIssueOptions{})
	if err != nil {
		t.Fatalf("IssueClosedPaymentMandate(badAutoCP): %v", err)
	}
	if _, err := verify.VerifyAutonomous(verify.AutonomousInput{
		OpenCheckoutVDC:    fx.openChk,
		OpenPaymentVDC:     fx.openPay,
		ClosedCheckoutVDC:  badAutoCCTok,
		ClosedPaymentVDC:   badAutoCPTok,
		CheckoutPayload:    fx.checkout,
		UserPublicKey:      fx.userJWK,
		ExpectedMerchantID: fx.merchantID,
		ExpectedAudience:   fx.merchantID,
		ExpectedNonce:      "nonce-1",
	}, verify.VerifyOptions{Clock: func() time.Time { return now.Add(30 * time.Second) }}); !errors.Is(err, verify.ErrSignatureInvalid) {
		t.Fatalf("VerifyAutonomous with mismatched closed checkout aud: got %v, want ErrSignatureInvalid", err)
	}
}

func TestVerifyAutonomousAllowedSKUsBindingToCheckoutPayload(t *testing.T) {
	t.Parallel()
	now := time.Unix(1750000000, 0)
	nbf := now.Unix()
	exp := now.Add(30 * time.Minute).Unix()
	merchantID := "merchant.example.com"
	nonce := "nonce-sku-1"
	opts := verify.VerifyOptions{
		Clock: func() time.Time { return now.Add(1 * time.Minute) },
	}

	userPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(user): %v", err)
	}
	userJWK, err := vdc.JWKFromPublicKey(&userPriv.PublicKey)
	if err != nil {
		t.Fatalf("JWKFromPublicKey(user): %v", err)
	}
	_, agentPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(agent): %v", err)
	}
	agentJWK, err := vdc.JWKFromPublicKey(agentPriv.Public())
	if err != nil {
		t.Fatalf("JWKFromPublicKey(agent): %v", err)
	}

	buildChain := func(t *testing.T, allowedSKUs []string, payload []byte, mandateSKUs []string) (string, string, string, string, string) {
		t.Helper()
		ocBuilder := mandate.NewOpenCheckoutMandateBuilder().
			MandateID("mnd_oc_sku").
			Issuer("did:web:user.example").
			Subject("agent:assistant").
			MaxAmount(mandate.Money{AmountMinor: 5000, Currency: "USD"}).
			AllowedMerchants(merchantID).
			IssuedAt(nbf).
			NotBefore(nbf).
			ExpiresAt(exp)
		if len(allowedSKUs) > 0 {
			ocBuilder.AllowedSKUs(allowedSKUs...)
		}
		oc, err := ocBuilder.Build()
		if err != nil {
			t.Fatalf("OpenCheckoutMandate Build: %v", err)
		}
		ocVDC, err := vdc.IssueOpenCheckoutMandate(userPriv, oc, vdc.MandateIssueOptions{
			JTI:                 "jti_oc_sku",
			CNF:                 agentJWK,
			SelectivelyDisclose: []string{"constraints"},
			KeyBinding: &vdc.KeyBindingOptions{
				HolderSigner: agentPriv,
				Audience:     merchantID,
				Nonce:        nonce,
				IssuedAt:     nbf,
			},
		})
		if err != nil {
			t.Fatalf("IssueOpenCheckoutMandate: %v", err)
		}

		op, err := mandate.NewOpenPaymentMandateBuilder().
			MandateID("mnd_op_sku").
			Issuer("did:web:user.example").
			Subject("agent:assistant").
			PayerID("usr_sku").
			MaxAmount(mandate.Money{AmountMinor: 5000, Currency: "USD"}).
			AllowedMerchants(merchantID).
			AllowedInstruments("tokenized_card", "card_4242").
			IssuedAt(nbf).
			NotBefore(nbf).
			ExpiresAt(exp).
			Build()
		if err != nil {
			t.Fatalf("OpenPaymentMandate Build: %v", err)
		}
		opVDC, err := vdc.IssueOpenPaymentMandate(userPriv, op, vdc.MandateIssueOptions{
			JTI:                 "jti_op_sku",
			CNF:                 agentJWK,
			SelectivelyDisclose: []string{"constraints"},
			KeyBinding: &vdc.KeyBindingOptions{
				HolderSigner: agentPriv,
				Audience:     merchantID,
				Nonce:        nonce,
				IssuedAt:     nbf,
			},
		})
		if err != nil {
			t.Fatalf("IssueOpenPaymentMandate: %v", err)
		}

		digest, err := jcs.DigestSHA256Base64URL(payload)
		if err != nil {
			t.Fatalf("DigestSHA256Base64URL: %v", err)
		}
		ccBuilder := mandate.NewClosedCheckoutMandateBuilder().
			MandateID("mnd_cc_sku").
			CheckoutID("chk_sku_1").
			MerchantID(merchantID).
			CheckoutHash(digest).
			OpenCheckoutMandateHash(vdc.DigestToken(ocVDC)).
			Total(mandate.Money{AmountMinor: 2500, Currency: "USD"}).
			IssuedAt(nbf).
			NotBefore(nbf).
			ExpiresAt(exp)
		for _, sku := range mandateSKUs {
			ccBuilder.AddLineItem(mandate.LineItem{
				SKU:       sku,
				Quantity:  1,
				UnitPrice: mandate.Money{AmountMinor: 2500, Currency: "USD"},
			})
		}
		cc, err := ccBuilder.Build()
		if err != nil {
			t.Fatalf("ClosedCheckoutMandate Build: %v", err)
		}
		ccVDC, err := vdc.IssueClosedCheckoutMandate(agentPriv, cc, vdc.MandateIssueOptions{JTI: "jti_cc_sku"})
		if err != nil {
			t.Fatalf("IssueClosedCheckoutMandate: %v", err)
		}

		cp, err := mandate.NewClosedPaymentMandateBuilder().
			MandateID("mnd_cp_sku").
			MerchantID(merchantID).
			CheckoutMandateHash(vdc.DigestToken(ccVDC)).
			OpenPaymentMandateHash(vdc.DigestToken(opVDC)).
			Amount(mandate.Money{AmountMinor: 2500, Currency: "USD"}).
			Instrument(mandate.PaymentInstrument{ID: "card_4242", Type: "tokenized_card"}).
			IssuedAt(nbf).
			NotBefore(nbf).
			ExpiresAt(exp).
			Build()
		if err != nil {
			t.Fatalf("ClosedPaymentMandate Build: %v", err)
		}
		cpVDC, err := vdc.IssueClosedPaymentMandate(agentPriv, cp, vdc.MandateIssueOptions{JTI: "jti_cp_sku"})
		if err != nil {
			t.Fatalf("IssueClosedPaymentMandate: %v", err)
		}
		return ocVDC, opVDC, ccVDC, cpVDC, digest
	}

	t.Run("ReproducedProofDisallowedAP2SKURejected", func(t *testing.T) {
		t.Parallel()
		forbiddenAP2Payload := []byte(`{"id":"chk_sku_1","currency":"USD","line_items":[{"sku":"SKU-GIFT-CARD","quantity":1,"unit_price":{"amount_minor":2500,"currency":"USD"}}],"total":{"amount_minor":2500,"currency":"USD"}}`)
		oc1, op1, cc1, cp1, _ := buildChain(t, []string{"SKU-BOOK"}, forbiddenAP2Payload, []string{"SKU-BOOK"})

		_, err := verify.VerifyAutonomous(verify.AutonomousInput{
			OpenCheckoutVDC:    oc1,
			OpenPaymentVDC:     op1,
			ClosedCheckoutVDC:  cc1,
			ClosedPaymentVDC:   cp1,
			CheckoutPayload:    forbiddenAP2Payload,
			UserPublicKey:      userJWK,
			AgentPublicKey:     agentJWK,
			ExpectedMerchantID: merchantID,
			ExpectedAudience:   merchantID,
			ExpectedNonce:      nonce,
		}, opts)
		if !errors.Is(err, verify.ErrMerchantDisallowed) {
			t.Fatalf("VerifyAutonomous(disallowed SKU) = %v, want ErrMerchantDisallowed", err)
		}
	})

	t.Run("UCPItemIDAndNestedItemIDFormats", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name        string
			payload     string
			allowed     []string
			mandateSKUs []string
			wantErr     error
		}{
			{
				name:        "UCPItemIDAllowed",
				payload:     `{"id":"chk_sku_1","currency":"USD","line_items":[{"item_id":"SKU-BOOK","quantity":1}],"totals":[{"type":"total","amount":2500}]}`,
				allowed:     []string{"SKU-BOOK"},
				mandateSKUs: []string{"SKU-BOOK"},
			},
			{
				name:        "UCPItemIDDisallowed",
				payload:     `{"id":"chk_sku_1","currency":"USD","line_items":[{"item_id":"SKU-GIFT-CARD","quantity":1}],"totals":[{"type":"total","amount":2500}]}`,
				allowed:     []string{"SKU-BOOK"},
				mandateSKUs: []string{"SKU-BOOK"},
				wantErr:     verify.ErrMerchantDisallowed,
			},
			{
				name:        "UCPNestedItemIDAllowed",
				payload:     `{"id":"chk_sku_1","currency":"USD","line_items":[{"item":{"id":"SKU-BOOK"},"quantity":1}],"totals":[{"type":"total","amount":2500}]}`,
				allowed:     []string{"SKU-BOOK"},
				mandateSKUs: []string{"SKU-BOOK"},
			},
			{
				name:        "UCPNestedItemIDDisallowed",
				payload:     `{"id":"chk_sku_1","currency":"USD","line_items":[{"item":{"id":"SKU-GIFT-CARD"},"quantity":1}],"totals":[{"type":"total","amount":2500}]}`,
				allowed:     []string{"SKU-BOOK"},
				mandateSKUs: []string{"SKU-BOOK"},
				wantErr:     verify.ErrMerchantDisallowed,
			},
			{
				name:        "MissingLineItemsWhenAllowedSKUsSet",
				payload:     `{"id":"chk_sku_1","currency":"USD","total":{"amount_minor":2500,"currency":"USD"}}`,
				allowed:     []string{"SKU-BOOK"},
				mandateSKUs: []string{"SKU-BOOK"},
				wantErr:     verify.ErrMerchantDisallowed,
			},
			{
				name:        "EmptyLineItemsWhenAllowedSKUsSet",
				payload:     `{"id":"chk_sku_1","currency":"USD","line_items":[],"total":{"amount_minor":2500,"currency":"USD"}}`,
				allowed:     []string{"SKU-BOOK"},
				mandateSKUs: []string{"SKU-BOOK"},
				wantErr:     verify.ErrMerchantDisallowed,
			},
			{
				name:        "MalformedLineItemMissingSKU",
				payload:     `{"id":"chk_sku_1","currency":"USD","line_items":[{"sku":"SKU-BOOK"},{"title":"No SKU"}]}`,
				allowed:     []string{"SKU-BOOK"},
				mandateSKUs: []string{"SKU-BOOK"},
				wantErr:     verify.ErrMerchantDisallowed,
			},
			{
				name:        "ConflictingSKUAndItemID",
				payload:     `{"id":"chk_sku_1","currency":"USD","line_items":[{"sku":"SKU-BOOK","item_id":"SKU-GIFT-CARD"}]}`,
				allowed:     []string{"SKU-BOOK"},
				mandateSKUs: []string{"SKU-BOOK"},
				wantErr:     verify.ErrMerchantDisallowed,
			},
			{
				name:        "MandateLineItemsSubsetMismatch",
				payload:     `{"id":"chk_sku_1","currency":"USD","line_items":[{"sku":"SKU-BOOK"},{"sku":"SKU-PEN"}]}`,
				allowed:     []string{"SKU-BOOK", "SKU-PEN"},
				mandateSKUs: []string{"SKU-BOOK"},
				wantErr:     verify.ErrMerchantDisallowed,
			},
			{
				name:        "NoAllowedSKUsAllowsMinimalPayload",
				payload:     `{"id":"chk_sku_1","currency":"USD","total":{"amount_minor":2500,"currency":"USD"}}`,
				allowed:     nil,
				mandateSKUs: nil,
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				payloadBytes := []byte(tc.payload)
				oc, op, cc, cp, _ := buildChain(t, tc.allowed, payloadBytes, tc.mandateSKUs)
				_, err := verify.VerifyAutonomous(verify.AutonomousInput{
					OpenCheckoutVDC:    oc,
					OpenPaymentVDC:     op,
					ClosedCheckoutVDC:  cc,
					ClosedPaymentVDC:   cp,
					CheckoutPayload:    payloadBytes,
					UserPublicKey:      userJWK,
					AgentPublicKey:     agentJWK,
					ExpectedMerchantID: merchantID,
					ExpectedAudience:   merchantID,
					ExpectedNonce:      nonce,
				}, opts)
				if tc.wantErr == nil {
					if err != nil {
						t.Fatalf("VerifyAutonomous() unexpected error: %v", err)
					}
					return
				}
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("VerifyAutonomous() = %v, want %v", err, tc.wantErr)
				}
			})
		}
	})

	t.Run("FastPathExpectedSKUs", func(t *testing.T) {
		t.Parallel()
		payload := []byte(`{"id":"chk_sku_1","currency":"USD","line_items":[{"sku":"SKU-GIFT-CARD","quantity":1}],"total":{"amount_minor":2500,"currency":"USD"}}`)
		oc, op, cc, cp, digest := buildChain(t, []string{"SKU-BOOK"}, payload, []string{"SKU-BOOK"})
		total := mandate.Money{AmountMinor: 2500, Currency: "USD"}

		// Missing ExpectedSKUs with empty CheckoutPayload must fail closed.
		if _, err := verify.VerifyAutonomous(verify.AutonomousInput{
			OpenCheckoutVDC:        oc,
			OpenPaymentVDC:         op,
			ClosedCheckoutVDC:      cc,
			ClosedPaymentVDC:       cp,
			ExpectedCheckoutDigest: digest,
			ExpectedTotal:          &total,
			UserPublicKey:          userJWK,
			AgentPublicKey:         agentJWK,
			ExpectedMerchantID:     merchantID,
			ExpectedAudience:       merchantID,
			ExpectedNonce:          nonce,
		}, opts); !errors.Is(err, verify.ErrMerchantDisallowed) {
			t.Fatalf("fast-path missing ExpectedSKUs = %v, want ErrMerchantDisallowed", err)
		}

		// Disallowed ExpectedSKUs must fail closed.
		if _, err := verify.VerifyAutonomous(verify.AutonomousInput{
			OpenCheckoutVDC:        oc,
			OpenPaymentVDC:         op,
			ClosedCheckoutVDC:      cc,
			ClosedPaymentVDC:       cp,
			ExpectedCheckoutDigest: digest,
			ExpectedTotal:          &total,
			ExpectedSKUs:           []string{"SKU-GIFT-CARD"},
			UserPublicKey:          userJWK,
			AgentPublicKey:         agentJWK,
			ExpectedMerchantID:     merchantID,
			ExpectedAudience:       merchantID,
			ExpectedNonce:          nonce,
		}, opts); !errors.Is(err, verify.ErrMerchantDisallowed) {
			t.Fatalf("fast-path disallowed ExpectedSKUs = %v, want ErrMerchantDisallowed", err)
		}

		// Matching ExpectedSKUs succeeds.
		if _, err := verify.VerifyAutonomous(verify.AutonomousInput{
			OpenCheckoutVDC:        oc,
			OpenPaymentVDC:         op,
			ClosedCheckoutVDC:      cc,
			ClosedPaymentVDC:       cp,
			ExpectedCheckoutDigest: digest,
			ExpectedTotal:          &total,
			ExpectedSKUs:           []string{"SKU-BOOK"},
			UserPublicKey:          userJWK,
			AgentPublicKey:         agentJWK,
			ExpectedMerchantID:     merchantID,
			ExpectedAudience:       merchantID,
			ExpectedNonce:          nonce,
		}, opts); err != nil {
			t.Fatalf("fast-path matching ExpectedSKUs unexpected error: %v", err)
		}
	})
}
