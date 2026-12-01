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

	// Support ExtensionURI as metadata key directly.
	altMetaPart := &a2a.DataPart{
		Type:     a2a.PartTypeData,
		Data:     receiptPart.Data,
		Metadata: map[string]any{a2a.ExtensionURI: true},
	}
	if got, err := a2a.ExtractReceiptBundle(altMetaPart); err != nil || got.CheckoutReceipt != receiptBundle.CheckoutReceipt {
		t.Fatalf("ExtractReceiptBundle(altMeta) = %+v, err=%v", got, err)
	}
}

func TestA2AErrorCases(t *testing.T) {
	t.Parallel()

	if _, err := a2a.EmbedMandateBundle(a2a.MandateBundle{}); !errors.Is(err, a2a.ErrInvalidBundle) {
		t.Fatalf("empty MandateBundle: got %v, want ErrInvalidBundle", err)
	}
	if _, err := a2a.EmbedMandateBundle(a2a.MandateBundle{
		Mode:                  "invalid_mode",
		ClosedCheckoutMandate: "cc",
	}); !errors.Is(err, a2a.ErrInvalidBundle) {
		t.Fatalf("invalid Mode: got %v, want ErrInvalidBundle", err)
	}
	if _, err := a2a.EmbedReceiptBundle(a2a.ReceiptBundle{}); !errors.Is(err, a2a.ErrInvalidBundle) {
		t.Fatalf("empty ReceiptBundle: got %v, want ErrInvalidBundle", err)
	}

	validMeta := map[string]any{a2a.MetadataExtensionKey: a2a.ExtensionURI}
	if _, err := a2a.ExtractMandateBundle(nil); !errors.Is(err, a2a.ErrInvalidDataPart) {
		t.Fatalf("nil DataPart: got %v, want ErrInvalidDataPart", err)
	}
	if _, err := a2a.ExtractMandateBundle(&a2a.DataPart{Type: "text", Metadata: validMeta}); !errors.Is(err, a2a.ErrInvalidDataPart) {
		t.Fatalf("wrong type: got %v, want ErrInvalidDataPart", err)
	}
	if _, err := a2a.ExtractMandateBundle(&a2a.DataPart{Type: a2a.PartTypeData, Metadata: validMeta}); !errors.Is(err, a2a.ErrInvalidDataPart) {
		t.Fatalf("nil Data: got %v, want ErrInvalidDataPart", err)
	}
	if _, err := a2a.ExtractMandateBundle(&a2a.DataPart{
		Type:     a2a.PartTypeData,
		Metadata: validMeta,
		Data:     map[string]any{"other": 1},
	}); !errors.Is(err, a2a.ErrInvalidDataPart) {
		t.Fatalf("missing key: got %v, want ErrInvalidDataPart", err)
	}
	if _, err := a2a.ExtractMandateBundle(&a2a.DataPart{
		Type:     a2a.PartTypeData,
		Metadata: validMeta,
		Data:     map[string]any{"mandate_bundle": map[string]any{}},
	}); !errors.Is(err, a2a.ErrInvalidBundle) {
		t.Fatalf("empty extracted mandate bundle: got %v, want ErrInvalidBundle", err)
	}
	if _, err := a2a.ExtractMandateBundle(&a2a.DataPart{
		Type:     a2a.PartTypeData,
		Metadata: validMeta,
		Data:     map[string]any{"mandate_bundle": "not-an-object"},
	}); !errors.Is(err, a2a.ErrInvalidBundle) {
		t.Fatalf("malformed mandate bundle: got %v, want ErrInvalidBundle", err)
	}

	if _, err := a2a.ExtractReceiptBundle(&a2a.DataPart{
		Type:     a2a.PartTypeData,
		Metadata: validMeta,
		Data:     map[string]any{"receipt_bundle": map[string]any{}},
	}); !errors.Is(err, a2a.ErrInvalidBundle) {
		t.Fatalf("empty extracted receipt bundle: got %v, want ErrInvalidBundle", err)
	}
	if _, err := a2a.ExtractReceiptBundle(&a2a.DataPart{
		Type:     a2a.PartTypeData,
		Metadata: validMeta,
		Data:     map[string]any{"receipt_bundle": "not-an-object"},
	}); !errors.Is(err, a2a.ErrInvalidBundle) {
		t.Fatalf("malformed receipt bundle: got %v, want ErrInvalidBundle", err)
	}
	if _, err := a2a.ExtractReceiptBundle(&a2a.DataPart{
		Type:     a2a.PartTypeData,
		Metadata: map[string]any{"extension_uri": "https://other.example"},
		Data:     map[string]any{"receipt_bundle": map[string]any{"checkout_receipt": "x"}},
	}); !errors.Is(err, a2a.ErrInvalidDataPart) {
		t.Fatalf("wrong extension uri: got %v, want ErrInvalidDataPart", err)
	}
}
