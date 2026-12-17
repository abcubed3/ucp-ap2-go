package verify_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"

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
	merchPriv  *ecdsa.PrivateKey
	checkout   []byte
	openChk    string
	openPay    string
	chkChain   string
	payChain   string
	chkHash    string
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

	merchPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(merchant) failed: %v", err)
	}

	checkoutPayload := []byte(`{"id":"chk_auto_1","currency":"USD","merchant":{"id":"merchant.example.com","name":"Merchant Example","website":"https://merchant.example.com"},"line_items":[{"id":"li_1","item":{"id":"SKU-HP-1","title":"Headphones","price":19900},"quantity":1}],"totals":[{"type":"total","amount":19900}]}`)
	chkJWT, chkHash, err := vdc.SignCheckoutJWT(merchPriv, checkoutPayload, vdc.CheckoutJWTConfig{KeyID: "merch-k1"})
	if err != nil {
		t.Fatalf("SignCheckoutJWT() failed: %v", err)
	}

	exp := now.Add(30 * time.Minute).Unix()
	nbf := now.Unix()
	merchantID := "merchant.example.com"

	oc, err := mandate.NewOpenCheckoutMandateV2Builder().
		CNF(map[string]any{"jwk": agentJWK}).
		AddConstraint(mandate.CheckoutAllowedMerchantsConstraint{
			Allowed: []mandate.Merchant{{ID: merchantID, Name: "Merchant Example"}},
		}).
		AddConstraint(mandate.CheckoutLineItemsConstraint{
			Items: []mandate.LineItemRequirements{{
				ID:              "li_open_1",
				AcceptableItems: []mandate.Item{{ID: "SKU-HP-1", Title: "Headphones"}},
				Quantity:        1,
			}},
		}).
		IssuedAt(nbf).
		ExpiresAt(exp).
		Build()
	if err != nil {
		t.Fatalf("OpenCheckoutMandate Build() failed: %v", err)
	}
	openChk, err := vdc.IssueOpenCheckoutMandateV2(userPriv, oc, vdc.MandateIssueOptions{
		JTI: "jti_oc_1",
	})
	if err != nil {
		t.Fatalf("IssueOpenCheckoutMandateV2() failed: %v", err)
	}

	op, err := mandate.NewOpenPaymentMandateV2Builder().
		CNF(map[string]any{"jwk": agentJWK}).
		AddConstraint(mandate.PaymentReferenceConstraint{ConditionalTransactionID: vdc.DigestToken(openChk)}).
		AddConstraint(mandate.PaymentAmountRangeConstraint{Currency: "USD", Max: 25000}).
		AddConstraint(mandate.PaymentAllowedPayeesConstraint{Allowed: []mandate.Merchant{{ID: merchantID, Name: "Merchant Example"}}}).
		AddConstraint(mandate.PaymentAllowedInstrumentsConstraint{Allowed: []mandate.PaymentInstrument{{ID: "card_visa_4242", Type: "tokenized_card"}}}).
		IssuedAt(nbf).
		ExpiresAt(exp).
		Build()
	if err != nil {
		t.Fatalf("OpenPaymentMandate Build() failed: %v", err)
	}
	openPay, err := vdc.IssueOpenPaymentMandateV2(userPriv, op, vdc.MandateIssueOptions{
		JTI: "jti_op_1",
	})
	if err != nil {
		t.Fatalf("IssueOpenPaymentMandateV2() failed: %v", err)
	}

	cc, err := mandate.NewCheckoutMandateBuilder().
		CheckoutJWT(chkJWT).
		CheckoutHash(chkHash).
		IssuedAt(nbf).
		ExpiresAt(exp).
		Build()
	if err != nil {
		t.Fatalf("CheckoutMandate Build() failed: %v", err)
	}
	chkChain, err := vdc.DelegateMandate(openChk, agentPriv, vdc.DelegateHopOptions{
		Audience: merchantID,
		Nonce:    "nonce-1",
		IssuedAt: nbf,
	}, cc)
	if err != nil {
		t.Fatalf("DelegateMandate(cc) failed: %v", err)
	}

	cp, err := mandate.NewPaymentMandateBuilder().
		TransactionID(chkHash).
		Payee(mandate.Merchant{ID: merchantID, Name: "Merchant Example"}).
		PaymentAmount(mandate.Amount{Amount: 19900, Currency: "USD"}).
		PaymentInstrument(mandate.PaymentInstrument{ID: "card_visa_4242", Type: "tokenized_card"}).
		IssuedAt(nbf).
		ExpiresAt(exp).
		Build()
	if err != nil {
		t.Fatalf("PaymentMandate Build() failed: %v", err)
	}
	payChain, err := vdc.DelegateMandate(openPay, agentPriv, vdc.DelegateHopOptions{
		Audience: merchantID,
		Nonce:    "nonce-1",
		IssuedAt: nbf,
	}, cp)
	if err != nil {
		t.Fatalf("DelegateMandate(cp) failed: %v", err)
	}

	return &autonomousFixture{
		userPriv:   userPriv,
		userJWK:    userJWK,
		agentPriv:  agentPriv,
		agentJWK:   agentJWK,
		merchPriv:  merchPriv,
		checkout:   checkoutPayload,
		openChk:    openChk,
		openPay:    openPay,
		chkChain:   chkChain,
		payChain:   payChain,
		chkHash:    chkHash,
		now:        now,
		merchantID: merchantID,
	}
}

func TestVerifyDirectValid(t *testing.T) {
	t.Parallel()

	userPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(user) failed: %v", err)
	}
	merchPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(merch) failed: %v", err)
	}

	now := time.Unix(1750000000, 0)
	exp := now.Add(15 * time.Minute).Unix()
	checkoutPayload := []byte(`{"id":"chk_direct_1","currency":"USD","totals":[{"type":"total","amount":4999}]}`)
	chkJWT, chkHash, err := vdc.SignCheckoutJWT(merchPriv, checkoutPayload, vdc.CheckoutJWTConfig{KeyID: "merch-k1"})
	if err != nil {
		t.Fatalf("SignCheckoutJWT() failed: %v", err)
	}

	cc, err := mandate.NewCheckoutMandateBuilder().
		CheckoutJWT(chkJWT).
		CheckoutHash(chkHash).
		IssuedAt(now.Unix()).
		ExpiresAt(exp).
		Build()
	if err != nil {
		t.Fatalf("CheckoutMandate Build() failed: %v", err)
	}
	ccTok, err := vdc.IssueDirectCheckoutMandate(userPriv, cc, vdc.MandateIssueOptions{
		JTI: "jti_direct_cc",
		KeyBinding: &vdc.KeyBindingOptions{
			HolderSigner: userPriv,
			Audience:     "merchant.example.com",
			Nonce:        "n_dir_1",
			IssuedAt:     now.Unix(),
		},
	})
	if err != nil {
		t.Fatalf("IssueDirectCheckoutMandate() failed: %v", err)
	}

	cp, err := mandate.NewPaymentMandateBuilder().
		TransactionID(chkHash).
		Payee(mandate.Merchant{ID: "merchant.example.com", Name: "Merchant Example"}).
		PaymentAmount(mandate.Amount{Amount: 4999, Currency: "USD"}).
		PaymentInstrument(mandate.PaymentInstrument{ID: "card_1", Type: "tokenized_card"}).
		IssuedAt(now.Unix()).
		ExpiresAt(exp).
		Build()
	if err != nil {
		t.Fatalf("PaymentMandate Build() failed: %v", err)
	}
	cpTok, err := vdc.IssueDirectPaymentMandate(userPriv, cp, vdc.MandateIssueOptions{
		JTI: "jti_direct_cp",
		KeyBinding: &vdc.KeyBindingOptions{
			HolderSigner: userPriv,
			Audience:     "merchant.example.com",
			Nonce:        "n_dir_1",
			IssuedAt:     now.Unix(),
		},
	})
	if err != nil {
		t.Fatalf("IssueDirectPaymentMandate() failed: %v", err)
	}

	obs := &captureObserver{}
	summary, err := verify.VerifyDirectContext(t.Context(), verify.DirectV2Input{
		CheckoutMandateToken: ccTok,
		PaymentMandateToken:  cpTok,
	}, verify.ChainVerifyOptions{
		RootKey:                &userPriv.PublicKey,
		MerchantPublicKey:      &merchPriv.PublicKey,
		CheckoutPayload:        checkoutPayload,
		ExpectedCheckoutDigest: chkHash,
		ExpectedTotal:          &mandate.Amount{Amount: 4999, Currency: "USD"},
		ExpectedAudience:       "merchant.example.com",
		ExpectedNonce:          "n_dir_1",
		Clock:                  func() time.Time { return now.Add(30 * time.Second) },
		Observer:               obs,
	})
	if err != nil {
		t.Fatalf("VerifyDirectContext() failed: %v", err)
	}
	if summary.Mode != telemetry.ModeDirect || summary.CheckoutHash != chkHash || summary.ClosedCheckoutReference == "" {
		t.Fatalf("unexpected VerifyDirect summary: %+v", summary)
	}
	if len(obs.events) != 1 || obs.events[0].Outcome != telemetry.OutcomeSuccess {
		t.Fatalf("unexpected telemetry events: %+v", obs.events)
	}
}

func TestVerifyAutonomousValid(t *testing.T) {
	t.Parallel()

	now := time.Unix(1750000000, 0)
	fx := buildAutonomousFixture(t, now)

	obs := &captureObserver{}
	summary, err := verify.VerifyAutonomousContext(t.Context(), verify.AutonomousV2Input{
		CheckoutMandateChain: fx.chkChain,
		PaymentMandateChain:  fx.payChain,
	}, verify.ChainVerifyOptions{
		RootKey:           &fx.userPriv.PublicKey,
		MerchantPublicKey: &fx.merchPriv.PublicKey,
		CheckoutPayload:   fx.checkout,
		ExpectedTotal:     &mandate.Amount{Amount: 19900, Currency: "USD"},
		ExpectedAudience:  fx.merchantID,
		ExpectedNonce:     "nonce-1",
		Clock:             func() time.Time { return now.Add(1 * time.Minute) },
		Observer:          obs,
	})
	if err != nil {
		t.Fatalf("VerifyAutonomousContext() failed: %v", err)
	}
	if summary.Mode != telemetry.ModeAutonomous || summary.Checkout.ChainDepth != 2 || summary.Payment.ChainDepth != 2 {
		t.Fatalf("unexpected VerifyAutonomous summary: %+v", summary)
	}
	if summary.OpenCheckoutSDHash == "" || summary.ClosedCheckoutReference == "" || summary.ClosedPaymentReference == "" {
		t.Fatalf("missing references on VerifiedChainSummary: %+v", summary)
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
		merchPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("GenerateKey(merch) failed: %v", err)
		}

		exp := start.Add(60 * time.Second).Unix()
		checkoutPayload := []byte(`{"id":"chk_sync","currency":"USD","totals":[{"type":"total","amount":1000}]}`)
		chkJWT, chkHash, _ := vdc.SignCheckoutJWT(merchPriv, checkoutPayload, vdc.CheckoutJWTConfig{KeyID: "m1"})

		cc, err := mandate.NewCheckoutMandateBuilder().
			CheckoutJWT(chkJWT).
			CheckoutHash(chkHash).
			IssuedAt(start.Unix()).
			ExpiresAt(exp).
			Build()
		if err != nil {
			t.Fatalf("Build(cc) failed: %v", err)
		}
		ccTok, err := vdc.IssueDirectCheckoutMandate(userPriv, cc, vdc.MandateIssueOptions{
			KeyBinding: &vdc.KeyBindingOptions{
				HolderSigner: userPriv,
				Audience:     "merchant.example.com",
				Nonce:        "n_sync",
				IssuedAt:     start.Unix(),
			},
		})
		if err != nil {
			t.Fatalf("IssueDirectCheckoutMandate() failed: %v", err)
		}

		cp, err := mandate.NewPaymentMandateBuilder().
			TransactionID(chkHash).
			Payee(mandate.Merchant{ID: "merchant.example.com", Name: "Merchant"}).
			PaymentAmount(mandate.Amount{Amount: 1000, Currency: "USD"}).
			PaymentInstrument(mandate.PaymentInstrument{ID: "card_1", Type: "card"}).
			IssuedAt(start.Unix()).
			ExpiresAt(exp).
			Build()
		if err != nil {
			t.Fatalf("Build(cp) failed: %v", err)
		}
		cpTok, err := vdc.IssueDirectPaymentMandate(userPriv, cp, vdc.MandateIssueOptions{
			KeyBinding: &vdc.KeyBindingOptions{
				HolderSigner: userPriv,
				Audience:     "merchant.example.com",
				Nonce:        "n_sync",
				IssuedAt:     start.Unix(),
			},
		})
		if err != nil {
			t.Fatalf("IssueDirectPaymentMandate() failed: %v", err)
		}

		in := verify.DirectV2Input{
			CheckoutMandateToken: ccTok,
			PaymentMandateToken:  cpTok,
		}
		opts := verify.ChainVerifyOptions{
			RootKey:           &userPriv.PublicKey,
			MerchantPublicKey: &merchPriv.PublicKey,
			CheckoutPayload:   checkoutPayload,
			ExpectedAudience:  "merchant.example.com",
			ExpectedNonce:     "n_sync",
			MaxKeyBindingAge:  10 * time.Minute,
			Clock:             time.Now,
		}

		// Valid at start and at exp-1s.
		if _, err := verify.VerifyDirect(in, opts); err != nil {
			t.Fatalf("at start: unexpected err %v", err)
		}
		time.Sleep(59 * time.Second)
		if _, err := verify.VerifyDirect(in, opts); err != nil {
			t.Fatalf("at exp-1s: unexpected err %v", err)
		}

		// Advance to exact exp (+1s -> +60s): ErrExpired.
		time.Sleep(1 * time.Second)
		if _, err := verify.VerifyDirect(in, opts); !errors.Is(err, verify.ErrExpired) {
			t.Fatalf("at exp: got %v, want ErrExpired", err)
		}

		// With ClockSkew 5s at exp, still valid; at exp+5s, ErrExpired.
		optsWithSkew := opts
		optsWithSkew.ClockSkew = 5 * time.Second
		if _, err := verify.VerifyDirect(in, optsWithSkew); err != nil {
			t.Fatalf("at exp with 5s skew: unexpected err %v", err)
		}
		time.Sleep(5 * time.Second)
		if _, err := verify.VerifyDirect(in, optsWithSkew); !errors.Is(err, verify.ErrExpired) {
			t.Fatalf("at exp+5s with 5s skew: got %v, want ErrExpired", err)
		}
	})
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

	_, err := verify.VerifyAutonomous(verify.AutonomousV2Input{
		CheckoutMandateChain: fx.chkChain,
		PaymentMandateChain:  fx.payChain,
	}, verify.ChainVerifyOptions{
		RootKey:           &fx.userPriv.PublicKey,
		MerchantPublicKey: &fx.merchPriv.PublicKey,
		ExpectedAudience:  fx.merchantID,
		ExpectedNonce:     "nonce-1",
		MaxKeyBindingAge:  5 * time.Minute,
		Clock:             func() time.Time { return now.Add(10 * time.Minute) },
	})
	if !errors.Is(err, vdc.ErrExpired) && !errors.Is(err, verify.ErrExpired) {
		t.Fatalf("stale kb+jwt err = %v, want ErrExpired", err)
	}
}

func BenchmarkVerifyAutonomous(b *testing.B) {
	now := time.Unix(1750000000, 0)
	fx := buildAutonomousFixture(b, now)
	opts := verify.ChainVerifyOptions{
		RootKey:           &fx.userPriv.PublicKey,
		MerchantPublicKey: &fx.merchPriv.PublicKey,
		CheckoutPayload:   fx.checkout,
		ExpectedTotal:     &mandate.Amount{Amount: 19900, Currency: "USD"},
		ExpectedAudience:  fx.merchantID,
		ExpectedNonce:     "nonce-1",
		Clock:             func() time.Time { return now.Add(time.Minute) },
	}
	in := verify.AutonomousV2Input{
		CheckoutMandateChain: fx.chkChain,
		PaymentMandateChain:  fx.payChain,
	}

	b.ReportAllocs()
	for b.Loop() {
		if _, err := verify.VerifyAutonomous(in, opts); err != nil {
			b.Fatalf("VerifyAutonomous() failed: %v", err)
		}
	}
}
