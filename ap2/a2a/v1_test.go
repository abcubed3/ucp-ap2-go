package a2a_test

import (
	"errors"
	"testing"

	"github.com/abcubed3/ucp-ap2-go/ap2/a2a"
)

func TestA2AV1FlatKeysAndDualCompatAndDuplicateRejection(t *testing.T) {
	t.Parallel()

	chkChain := "hdr.pay.sig~disc1~~kbhdr.kbpay.kbsig~"
	payChain := "phdr.ppay.psig~pdisc1~~pkbhdr.pkbpay.pkbsig"

	parts, err := a2a.EncodeV1MandateDataParts(a2a.V1Mandates{
		CheckoutMandateSDJWT: chkChain,
		PaymentMandateSDJWT:  payChain,
	})
	if err != nil {
		t.Fatalf("EncodeV1MandateDataParts: %v", err)
	}
	if len(parts) != 2 || parts[0].Metadata[a2a.MetadataExtensionKey] != a2a.ExtensionURIV1 {
		t.Fatalf("unexpected v1 DataParts: %+v", parts)
	}
	extracted, err := a2a.ExtractMandatesFromDataParts(parts)
	if err != nil {
		t.Fatalf("ExtractMandatesFromDataParts: %v", err)
	}
	if extracted.CheckoutMandateSDJWT != chkChain || extracted.PaymentMandateSDJWT != payChain {
		t.Fatalf("dSD-JWT ~~ chain corrupted during round-trip: %+v", extracted)
	}

	// Conflicting duplicate values must fail closed.
	conflicting := []*a2a.DataPart{
		parts[0],
		{
			Type: a2a.PartTypeData,
			Data: map[string]any{a2a.DataKeyCheckoutMandateSDJWT: "different.token.sig~"},
		},
	}
	if _, err := a2a.ExtractMandatesFromDataParts(conflicting); !errors.Is(err, a2a.ErrInvalidBundle) {
		t.Fatalf("expected ErrInvalidBundle on conflicting duplicate CheckoutMandateSdJwt, got %v", err)
	}

	// Receipt v1 round-trip + legacy bundle dual support.
	rParts, err := a2a.EncodeV1ReceiptDataParts(a2a.V1Receipts{
		CheckoutReceipt: "chk.rec.jwt",
		PaymentReceipt:  "pay.rec.jwt",
	})
	if err != nil {
		t.Fatalf("EncodeV1ReceiptDataParts: %v", err)
	}
	gotRec, err := a2a.ExtractReceiptsFromDataParts(rParts)
	if err != nil || gotRec.CheckoutReceipt != "chk.rec.jwt" || gotRec.PaymentReceipt != "pay.rec.jwt" {
		t.Fatalf("ExtractReceiptsFromDataParts: %+v, err=%v", gotRec, err)
	}

	legacyPart, _ := a2a.EmbedMandateBundle(a2a.MandateBundle{
		Mode:                  "autonomous",
		ClosedCheckoutMandate: chkChain,
	})
	fromLegacy, err := a2a.ExtractMandatesFromDataParts([]*a2a.DataPart{legacyPart})
	if err != nil || fromLegacy.CheckoutMandateSDJWT != chkChain {
		t.Fatalf("ExtractMandatesFromDataParts(legacy): %+v, err=%v", fromLegacy, err)
	}
}
