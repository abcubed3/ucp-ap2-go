package a2a_test

import (
	"encoding/json"
	"testing"

	"github.com/abcubed3/ucp-ap2-go/ap2/a2a"
)

func BenchmarkMandateBundleEmbedAndExtract(b *testing.B) {
	bundle := a2a.MandateBundle{
		Mode:                  "autonomous",
		OpenCheckoutMandate:   "open-checkout-sdjwt~disc1~",
		OpenPaymentMandate:    "open-payment-sdjwt~disc1~",
		ClosedCheckoutMandate: "closed-checkout-sdjwt~disc1~~kb.pay.sig",
		ClosedPaymentMandate:  "closed-payment-sdjwt~disc1~~kb.pay.sig",
		CheckoutPayload:       json.RawMessage(`{"id":"chk_1","total":{"amount":19900,"currency":"USD"}}`),
	}
	b.Run("Embed", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if _, err := a2a.EmbedMandateBundle(bundle); err != nil {
				b.Fatalf("EmbedMandateBundle: %v", err)
			}
		}
	})

	part, err := a2a.EmbedMandateBundle(bundle)
	if err != nil {
		b.Fatalf("EmbedMandateBundle setup: %v", err)
	}
	b.Run("Extract", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if _, err := a2a.ExtractMandateBundle(part); err != nil {
				b.Fatalf("ExtractMandateBundle: %v", err)
			}
		}
	})
}

func BenchmarkReceiptBundleEmbedAndExtract(b *testing.B) {
	bundle := a2a.ReceiptBundle{
		CheckoutReceipt: "hdr.pay.sig",
		PaymentReceipt:  "phdr.ppay.psig",
	}
	b.Run("Embed", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if _, err := a2a.EmbedReceiptBundle(bundle); err != nil {
				b.Fatalf("EmbedReceiptBundle: %v", err)
			}
		}
	})

	part, err := a2a.EmbedReceiptBundle(bundle)
	if err != nil {
		b.Fatalf("EmbedReceiptBundle setup: %v", err)
	}
	b.Run("Extract", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if _, err := a2a.ExtractReceiptBundle(part); err != nil {
				b.Fatalf("ExtractReceiptBundle: %v", err)
			}
		}
	})
}

func BenchmarkV1MandatesEncodeAndExtract(b *testing.B) {
	m := a2a.V1Mandates{
		CheckoutMandateSDJWT: "hdr.pay.sig~disc1~~kbhdr.kbpay.kbsig",
		PaymentMandateSDJWT:  "phdr.ppay.psig~pdisc1~~pkbhdr.pkbpay.pkbsig",
	}
	b.Run("Encode", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if _, err := a2a.EncodeV1MandateDataParts(m); err != nil {
				b.Fatalf("EncodeV1MandateDataParts: %v", err)
			}
		}
	})

	parts, _ := a2a.EncodeV1MandateDataParts(m)
	b.Run("Extract", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if _, err := a2a.ExtractMandatesFromDataParts(parts); err != nil {
				b.Fatalf("ExtractMandatesFromDataParts: %v", err)
			}
		}
	})
}

func BenchmarkV1ReceiptsEncodeAndExtract(b *testing.B) {
	r := a2a.V1Receipts{
		CheckoutReceipt: "hdr.pay.sig",
		PaymentReceipt:  "phdr.ppay.psig",
	}
	b.Run("Encode", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if _, err := a2a.EncodeV1ReceiptDataParts(r); err != nil {
				b.Fatalf("EncodeV1ReceiptDataParts: %v", err)
			}
		}
	})

	parts, _ := a2a.EncodeV1ReceiptDataParts(r)
	b.Run("Extract", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if _, err := a2a.ExtractReceiptsFromDataParts(parts); err != nil {
				b.Fatalf("ExtractReceiptsFromDataParts: %v", err)
			}
		}
	})
}
