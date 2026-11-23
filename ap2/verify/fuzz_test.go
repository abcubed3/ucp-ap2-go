package verify_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"testing"
	"time"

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
	f.Add(fx.openChk, fx.openPay, fx.closedChk, fx.closedPay, fx.checkout)
	f.Add("bad~", "bad~", "bad~", "bad~", []byte(`{}`))
	f.Add("", "", "", "", []byte(nil))

	f.Fuzz(func(_ *testing.T, openChk, openPay, closedChk, closedPay string, checkout []byte) {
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
	})
}
