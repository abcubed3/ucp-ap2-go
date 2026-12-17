// Package a2a provides zero-dependency Agent2Agent (A2A) DataPart envelope
// serialization and extraction helpers for AP2 v0.2 mandates and receipts.
package a2a

import (
	"encoding/json"
	"errors"
	"fmt"
)

const (
	// ExtensionURI identifies the AP2 v0.2 extension on A2A DataPart metadata.
	ExtensionURI = "https://ap2-protocol.org/a2a/v0.2"
	// PartTypeData is the A2A DataPart type discriminator.
	PartTypeData = "data"
	// MetadataExtensionKey stores ExtensionURI on A2A DataPart metadata.
	MetadataExtensionKey = "extension_uri"

	dataKeyMandateBundle = "mandate_bundle"
	dataKeyReceiptBundle = "receipt_bundle"
)

var (
	// ErrInvalidDataPart indicates a missing, malformed, or non-AP2 A2A DataPart.
	ErrInvalidDataPart = errors.New("a2a: invalid AP2 DataPart")
	// ErrInvalidBundle indicates an empty or malformed mandate or receipt bundle.
	ErrInvalidBundle = errors.New("a2a: invalid AP2 bundle")
)

// DataPart represents an A2A structured data message part without external SDK dependencies.
type DataPart struct {
	Type     string         `json:"type"`
	Data     map[string]any `json:"data"`
	Metadata map[string]any `json:"metadata,omitzero"`
}

// MandateBundle holds the serialized VDCs and optional checkout payload for an AP2 exchange.
type MandateBundle struct {
	Mode                  string          `json:"mode,omitzero"`
	OpenCheckoutMandate   string          `json:"open_checkout_mandate,omitzero"`
	OpenPaymentMandate    string          `json:"open_payment_mandate,omitzero"`
	ClosedCheckoutMandate string          `json:"closed_checkout_mandate,omitzero"`
	ClosedPaymentMandate  string          `json:"closed_payment_mandate,omitzero"`
	CheckoutPayload       json.RawMessage `json:"checkout_payload,omitzero"`
}

// ReceiptBundle holds signed CheckoutReceipt and PaymentReceipt tokens returned after settlement.
type ReceiptBundle struct {
	CheckoutReceipt string `json:"checkout_receipt,omitzero"`
	PaymentReceipt  string `json:"payment_receipt,omitzero"`
}

// EmbedMandateBundle serializes bundle into an A2A DataPart tagged with ExtensionURI.
func EmbedMandateBundle(bundle MandateBundle) (*DataPart, error) {
	if bundle.ClosedCheckoutMandate == "" && bundle.ClosedPaymentMandate == "" &&
		bundle.OpenCheckoutMandate == "" && bundle.OpenPaymentMandate == "" {
		return nil, fmt.Errorf("%w: mandate bundle contains no mandates", ErrInvalidBundle)
	}
	if bundle.Mode != "" && bundle.Mode != "direct" && bundle.Mode != "autonomous" {
		return nil, fmt.Errorf("%w: unsupported mode %q", ErrInvalidBundle, bundle.Mode)
	}
	payloadMap, err := structToMap(bundle)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidBundle, err)
	}
	return &DataPart{
		Type: PartTypeData,
		Data: map[string]any{
			dataKeyMandateBundle: payloadMap,
		},
		Metadata: map[string]any{
			MetadataExtensionKey: ExtensionURI,
			"kind":               dataKeyMandateBundle,
		},
	}, nil
}

// ExtractMandateBundle validates an A2A DataPart and decodes its embedded MandateBundle.
func ExtractMandateBundle(part *DataPart) (*MandateBundle, error) {
	rawVal, err := extractDataEntry(part, dataKeyMandateBundle)
	if err != nil {
		return nil, err
	}
	var bundle MandateBundle
	if err := mapToStruct(rawVal, &bundle); err != nil {
		return nil, fmt.Errorf("%w: decoding mandate bundle: %w", ErrInvalidBundle, err)
	}
	if bundle.ClosedCheckoutMandate == "" && bundle.ClosedPaymentMandate == "" &&
		bundle.OpenCheckoutMandate == "" && bundle.OpenPaymentMandate == "" {
		return nil, fmt.Errorf("%w: mandate bundle contains no mandates", ErrInvalidBundle)
	}
	return &bundle, nil
}

// EmbedReceiptBundle serializes bundle into an A2A DataPart tagged with ExtensionURI.
func EmbedReceiptBundle(bundle ReceiptBundle) (*DataPart, error) {
	if bundle.CheckoutReceipt == "" && bundle.PaymentReceipt == "" {
		return nil, fmt.Errorf("%w: receipt bundle contains no receipts", ErrInvalidBundle)
	}
	payloadMap, err := structToMap(bundle)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidBundle, err)
	}
	return &DataPart{
		Type: PartTypeData,
		Data: map[string]any{
			dataKeyReceiptBundle: payloadMap,
		},
		Metadata: map[string]any{
			MetadataExtensionKey: ExtensionURI,
			"kind":               dataKeyReceiptBundle,
		},
	}, nil
}

// ExtractReceiptBundle validates an A2A DataPart and decodes its embedded ReceiptBundle.
func ExtractReceiptBundle(part *DataPart) (*ReceiptBundle, error) {
	rawVal, err := extractDataEntry(part, dataKeyReceiptBundle)
	if err != nil {
		return nil, err
	}
	var bundle ReceiptBundle
	if err := mapToStruct(rawVal, &bundle); err != nil {
		return nil, fmt.Errorf("%w: decoding receipt bundle: %w", ErrInvalidBundle, err)
	}
	if bundle.CheckoutReceipt == "" && bundle.PaymentReceipt == "" {
		return nil, fmt.Errorf("%w: receipt bundle contains no receipts", ErrInvalidBundle)
	}
	return &bundle, nil
}

func extractDataEntry(part *DataPart, key string) (any, error) {
	if part == nil {
		return nil, fmt.Errorf("%w: nil DataPart", ErrInvalidDataPart)
	}
	if part.Type != PartTypeData {
		return nil, fmt.Errorf("%w: unexpected part type %q, want %q", ErrInvalidDataPart, part.Type, PartTypeData)
	}
	if !hasAP2ExtensionMetadata(part.Metadata) {
		return nil, fmt.Errorf("%w: missing AP2 extension URI %q in metadata", ErrInvalidDataPart, ExtensionURI)
	}
	if part.Data == nil {
		return nil, fmt.Errorf("%w: nil Data map", ErrInvalidDataPart)
	}
	val, ok := part.Data[key]
	if !ok {
		return nil, fmt.Errorf("%w: missing %q in DataPart.Data", ErrInvalidDataPart, key)
	}
	return val, nil
}

func hasAP2ExtensionMetadata(meta map[string]any) bool {
	if meta == nil {
		return false
	}
	if uri, ok := meta[MetadataExtensionKey].(string); ok && (uri == ExtensionURI || uri == ExtensionURIV1) {
		return true
	}
	if _, ok := meta[ExtensionURI]; ok {
		return true
	}
	if _, ok := meta[ExtensionURIV1]; ok {
		return true
	}
	return false
}

func structToMap(v any) (map[string]any, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, err
	}
	return m, nil
}

func mapToStruct(v any, dst any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, dst)
}
