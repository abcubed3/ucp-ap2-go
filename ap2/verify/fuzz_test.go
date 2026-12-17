package verify_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"testing"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ap2/mandate"
	"github.com/abcubed3/ucp-ap2-go/ap2/receipt"
	"github.com/abcubed3/ucp-ap2-go/ap2/vdc"
	"github.com/abcubed3/ucp-ap2-go/ap2/verify"
)

func FuzzVerifyChain(f *testing.F) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		f.Fatalf("GenerateKey() failed: %v", err)
	}
	pubJWK, err := vdc.JWKFromPublicKey(&priv.PublicKey)
	if err != nil {
		f.Fatalf("JWKFromPublicKey() failed: %v", err)
	}

	now := time.Unix(1750000000, 0)
	fx := buildAutonomousFixture(f, now)

	// Build v0.2 dSD-JWT autonomous fixture for fuzzing v0.2 chains + Dinic + receipts.
	checkoutPayload := []byte(`{"id":"chk_fuzz","currency":"USD","merchant":{"id":"merch_fuzz","name":"Fuzz Store","website":"https://fuzz.example"},"totals":[{"type":"total","amount":2500}],"line_items":[{"item":{"id":"sku_1","title":"Item 1","price":2500},"quantity":1}]}`)
	chkJWT, chkHash, _ := vdc.SignCheckoutJWT(priv, json.RawMessage(checkoutPayload), vdc.CheckoutJWTConfig{KeyID: "m1"})
	ocV2, _ := mandate.NewOpenCheckoutMandateV2Builder().
		CNF(map[string]any{"jwk": pubJWK}).
		AddConstraint(mandate.CheckoutLineItemsConstraint{
			Items: []mandate.LineItemRequirements{{
				ID:              "req_1",
				AcceptableItems: []mandate.Item{{ID: "sku_1", Title: "Item 1", Price: 2500}},
				Quantity:        1,
			}},
		}).
		IssuedAt(now.Unix()).
		ExpiresAt(now.Add(time.Hour).Unix()).
		Build()
	ocV2Tok, _ := vdc.IssueOpenCheckoutMandateV2(priv, ocV2, vdc.MandateIssueOptions{})
	ccV2, _ := mandate.NewCheckoutMandateBuilder().
		CheckoutJWT(chkJWT).
		CheckoutHash(chkHash).
		IssuedAt(now.Unix()).
		ExpiresAt(now.Add(15 * time.Minute).Unix()).
		Build()
	chkChain, _ := vdc.DelegateMandate(ocV2Tok, priv, vdc.DelegateHopOptions{
		Audience: "https://fuzz.example",
		Nonce:    "nf",
		IssuedAt: now.Unix(),
	}, ccV2)
	chkRec, _ := receipt.IssueCheckoutSuccessReceipt(priv, "https://fuzz.example", "ord_f", chkChain, receipt.WithIssuedAt(now.Unix()))

	constraintJSON, _ := json.Marshal(mandate.CheckoutLineItemsConstraint{
		Items: []mandate.LineItemRequirements{{
			ID:              "req_1",
			AcceptableItems: []mandate.Item{{ID: "sku_1", Title: "Item 1", Price: 2500}},
			Quantity:        1,
		}},
	})

	f.Add(fx.openChk, fx.openPay, fx.closedChk, fx.closedPay, fx.checkout, constraintJSON, chkRec)
	f.Add(chkChain, fx.openPay, ccV2.CheckoutJWT, fx.closedPay, checkoutPayload, constraintJSON, chkRec)
	f.Add("bad~", "bad~", "bad~", "bad~", []byte(`{}`), []byte(`{}`), "bad.jwt.sig")
	f.Add("", "", "", "", []byte(nil), []byte(nil), "")

	f.Fuzz(func(t *testing.T, openChk, openPay, closedChk, closedPay string, checkout, cJSON []byte, rcptJWT string) {
		opts := verify.VerifyOptions{Clock: func() time.Time { return now.Add(time.Minute) }}
		_, _ = verify.VerifyDirect(verify.DirectInput{
			ClosedCheckoutVDC: closedChk,
			ClosedPaymentVDC:  closedPay,
			CheckoutPayload:   checkout,
			UserPublicKey:     pubJWK,
		}, opts)
		_, _ = verify.VerifyAutonomous(verify.AutonomousInput{
			OpenCheckoutVDC:   openChk,
			OpenPaymentVDC:    openPay,
			ClosedCheckoutVDC: closedChk,
			ClosedPaymentVDC:  closedPay,
			CheckoutPayload:   checkout,
			UserPublicKey:     fx.userJWK,
		}, opts)

		v2Opts := verify.ChainVerifyOptions{
			RootKey:                      &priv.PublicKey,
			MerchantPublicKey:            &priv.PublicKey,
			AllowEmbeddedJWK:             true,
			AllowMissingCheckoutPayload:  true,
			AllowMissingExpectedAudNonce: true,
			CheckoutPayload:              checkout,
			Clock:                        func() time.Time { return now.Add(time.Minute) },
		}
		_, _ = verify.VerifyCheckoutMandateChain(t.Context(), openChk, v2Opts)
		_, _ = verify.VerifyPaymentMandateChain(t.Context(), openPay, v2Opts)
		_, _ = verify.VerifyDispute(t.Context(), verify.DisputeBundle{
			CheckoutMandateToken: openChk,
			CheckoutReceiptJWT:   rcptJWT,
			PaymentMandateToken:  openPay,
			PaymentReceiptJWT:    rcptJWT,
		}, verify.DisputeVerifyOptions{
			ChainOptions: v2Opts,
			ProcessorKey: &priv.PublicKey,
		})

		var li mandate.CheckoutLineItemsConstraint
		if json.Unmarshal(cJSON, &li) == nil {
			if ctxOut, err := verify.ExtractCheckoutContext(checkout); err == nil {
				_ = verify.EvaluateLineItemsMaxFlow(ctxOut.LineItems, li.Items)
			}
		}
	})
}
