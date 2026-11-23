package a2a_test

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/abcubed3/ucp-ap2-go/ap2/a2a"
)

func TestA2ADataPartMandateAndReceiptRoundTrip(t *testing.T) {
	t.Parallel()

	mandateBundle := a2a.MandateBundle{
		Mode:                  "autonomous",
		OpenCheckoutMandate:   "open-checkout-sdjwt~",
		OpenPaymentMandate:    "open-payment-sdjwt~",
		ClosedCheckoutMandate: "closed-checkout-sdjwt~",
		ClosedPaymentMandate:  "closed-payment-sdjwt~",
		CheckoutPayload:       json.RawMessage(`{"id":"chk_1","total":{"amount_minor":19900,"currency":"USD"}}`),
	}
	mandatePart, err := a2a.EmbedMandateBundle(mandateBundle)
	if err != nil {
		t.Fatalf("EmbedMandateBundle() failed: %v", err)
	}
	if mandatePart.Type != a2a.PartTypeData {
		t.Fatalf("DataPart.Type = %q, want %q", mandatePart.Type, a2a.PartTypeData)
	}
	if mandatePart.Metadata[a2a.MetadataExtensionKey] != a2a.ExtensionURI {
		t.Fatalf("DataPart.Metadata = %+v, want extension URI %q", mandatePart.Metadata, a2a.ExtensionURI)
	}

	wireMandate, err := json.Marshal(mandatePart)
	if err != nil {
		t.Fatalf("json.Marshal(mandatePart) failed: %v", err)
	}
	var decodedMandatePart a2a.DataPart
	if err := json.Unmarshal(wireMandate, &decodedMandatePart); err != nil {
		t.Fatalf("json.Unmarshal(mandatePart) failed: %v", err)
	}
	extractedMandates, err := a2a.ExtractMandateBundle(&decodedMandatePart)
	if err != nil {
		t.Fatalf("ExtractMandateBundle() failed: %v", err)
	}
	if extractedMandates.Mode != "autonomous" ||
		extractedMandates.OpenCheckoutMandate != mandateBundle.OpenCheckoutMandate ||
		extractedMandates.ClosedPaymentMandate != mandateBundle.ClosedPaymentMandate ||
		len(extractedMandates.CheckoutPayload) == 0 {
		t.Fatalf("extracted MandateBundle mismatch: %+v", extractedMandates)
	}

	receiptBundle := a2a.ReceiptBundle{
		CheckoutReceipt: "checkout-receipt.jwt.sig",
		PaymentReceipt:  "payment-receipt.jwt.sig",
	}
	receiptPart, err := a2a.EmbedReceiptBundle(receiptBundle)
	if err != nil {
		t.Fatalf("EmbedReceiptBundle() failed: %v", err)
	}
	wireReceipt, err := json.Marshal(receiptPart)
	if err != nil {
		t.Fatalf("json.Marshal(receiptPart) failed: %v", err)
	}
	var decodedReceiptPart a2a.DataPart
	if err := json.Unmarshal(wireReceipt, &decodedReceiptPart); err != nil {
		t.Fatalf("json.Unmarshal(receiptPart) failed: %v", err)
	}
	extractedReceipts, err := a2a.ExtractReceiptBundle(&decodedReceiptPart)
	if err != nil {
		t.Fatalf("ExtractReceiptBundle() failed: %v", err)
	}
	if extractedReceipts.CheckoutReceipt != receiptBundle.CheckoutReceipt ||
		extractedReceipts.PaymentReceipt != receiptBundle.PaymentReceipt {
		t.Fatalf("extracted ReceiptBundle mismatch: %+v", extractedReceipts)
	}

	// Reject DataPart missing AP2 extension URI metadata.
	badPart := &a2a.DataPart{
		Type: a2a.PartTypeData,
		Data: mandatePart.Data,
	}
	if _, err := a2a.ExtractMandateBundle(badPart); !errors.Is(err, a2a.ErrInvalidDataPart) {
		t.Fatalf("missing metadata: got %v, want ErrInvalidDataPart", err)
	}
}
