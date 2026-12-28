// Package a2a provides zero-dependency Agent2Agent (A2A) DataPart envelope
// serialization and extraction helpers for AP2 v0.2 mandates and receipts.
package a2a

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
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
	if err := validateMandateBundle(bundle); err != nil {
		return nil, err
	}
	payloadMap, err := mandateBundleToMap(bundle)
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
	bundle, err := decodeMandateBundleValue(rawVal)
	if err != nil {
		return nil, fmt.Errorf("%w: decoding mandate bundle: %w", ErrInvalidBundle, err)
	}
	if err := validateMandateBundle(bundle); err != nil {
		return nil, err
	}
	return &bundle, nil
}

// EmbedReceiptBundle serializes bundle into an A2A DataPart tagged with ExtensionURI.
func EmbedReceiptBundle(bundle ReceiptBundle) (*DataPart, error) {
	if err := validateReceiptBundle(bundle); err != nil {
		return nil, err
	}
	payloadMap := receiptBundleToMap(bundle)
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
	bundle, err := decodeReceiptBundleValue(rawVal)
	if err != nil {
		return nil, fmt.Errorf("%w: decoding receipt bundle: %w", ErrInvalidBundle, err)
	}
	if err := validateReceiptBundle(bundle); err != nil {
		return nil, err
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
	if rawURI, hasKey := meta[MetadataExtensionKey]; hasKey {
		uri, ok := rawURI.(string)
		return ok && (uri == ExtensionURI || uri == ExtensionURIV1)
	}
	if v, ok := meta[ExtensionURI]; ok {
		if b, isBool := v.(bool); isBool {
			return b
		}
		return v != nil
	}
	if v, ok := meta[ExtensionURIV1]; ok {
		if b, isBool := v.(bool); isBool {
			return b
		}
		return v != nil
	}
	return false
}

func validateMandateBundle(bundle MandateBundle) error {
	if strings.TrimSpace(bundle.ClosedCheckoutMandate) == "" &&
		strings.TrimSpace(bundle.ClosedPaymentMandate) == "" &&
		strings.TrimSpace(bundle.OpenCheckoutMandate) == "" &&
		strings.TrimSpace(bundle.OpenPaymentMandate) == "" {
		return fmt.Errorf("%w: mandate bundle contains no mandates", ErrInvalidBundle)
	}
	if bundle.Mode != "" && bundle.Mode != "direct" && bundle.Mode != "autonomous" {
		return fmt.Errorf("%w: unsupported mode %q", ErrInvalidBundle, bundle.Mode)
	}
	if bundle.OpenCheckoutMandate != "" && strings.TrimSpace(bundle.OpenCheckoutMandate) == "" {
		return fmt.Errorf("%w: open_checkout_mandate must not be whitespace-only", ErrInvalidBundle)
	}
	if bundle.OpenPaymentMandate != "" && strings.TrimSpace(bundle.OpenPaymentMandate) == "" {
		return fmt.Errorf("%w: open_payment_mandate must not be whitespace-only", ErrInvalidBundle)
	}
	if bundle.ClosedCheckoutMandate != "" && strings.TrimSpace(bundle.ClosedCheckoutMandate) == "" {
		return fmt.Errorf("%w: closed_checkout_mandate must not be whitespace-only", ErrInvalidBundle)
	}
	if bundle.ClosedPaymentMandate != "" && strings.TrimSpace(bundle.ClosedPaymentMandate) == "" {
		return fmt.Errorf("%w: closed_payment_mandate must not be whitespace-only", ErrInvalidBundle)
	}
	if len(bundle.CheckoutPayload) > 0 && !json.Valid(bundle.CheckoutPayload) {
		return fmt.Errorf("%w: checkout_payload is not valid JSON", ErrInvalidBundle)
	}
	return nil
}

func validateReceiptBundle(bundle ReceiptBundle) error {
	if strings.TrimSpace(bundle.CheckoutReceipt) == "" && strings.TrimSpace(bundle.PaymentReceipt) == "" {
		return fmt.Errorf("%w: receipt bundle contains no receipts", ErrInvalidBundle)
	}
	if bundle.CheckoutReceipt != "" && strings.TrimSpace(bundle.CheckoutReceipt) == "" {
		return fmt.Errorf("%w: checkout_receipt must not be whitespace-only", ErrInvalidBundle)
	}
	if bundle.PaymentReceipt != "" && strings.TrimSpace(bundle.PaymentReceipt) == "" {
		return fmt.Errorf("%w: payment_receipt must not be whitespace-only", ErrInvalidBundle)
	}
	return nil
}

func mandateBundleToMap(bundle MandateBundle) (map[string]any, error) {
	m := make(map[string]any, 6)
	if bundle.Mode != "" {
		m["mode"] = bundle.Mode
	}
	if bundle.OpenCheckoutMandate != "" {
		m["open_checkout_mandate"] = bundle.OpenCheckoutMandate
	}
	if bundle.OpenPaymentMandate != "" {
		m["open_payment_mandate"] = bundle.OpenPaymentMandate
	}
	if bundle.ClosedCheckoutMandate != "" {
		m["closed_checkout_mandate"] = bundle.ClosedCheckoutMandate
	}
	if bundle.ClosedPaymentMandate != "" {
		m["closed_payment_mandate"] = bundle.ClosedPaymentMandate
	}
	if len(bundle.CheckoutPayload) > 0 {
		var cp any
		if err := json.Unmarshal(bundle.CheckoutPayload, &cp); err != nil {
			return nil, fmt.Errorf("checkout_payload: %w", err)
		}
		m["checkout_payload"] = cp
	}
	return m, nil
}

func receiptBundleToMap(bundle ReceiptBundle) map[string]any {
	m := make(map[string]any, 2)
	if bundle.CheckoutReceipt != "" {
		m["checkout_receipt"] = bundle.CheckoutReceipt
	}
	if bundle.PaymentReceipt != "" {
		m["payment_receipt"] = bundle.PaymentReceipt
	}
	return m
}

func decodeMandateBundleValue(v any) (MandateBundle, error) {
	m, ok := v.(map[string]any)
	if !ok {
		var bundle MandateBundle
		if err := mapToStructStrict(v, &bundle); err != nil {
			return MandateBundle{}, err
		}
		return bundle, nil
	}
	var bundle MandateBundle
	for k, val := range m {
		switch k {
		case "mode":
			s, ok := val.(string)
			if !ok {
				return MandateBundle{}, fmt.Errorf("field %q must be a string", k)
			}
			bundle.Mode = s
		case "open_checkout_mandate":
			s, ok := val.(string)
			if !ok {
				return MandateBundle{}, fmt.Errorf("field %q must be a string", k)
			}
			bundle.OpenCheckoutMandate = s
		case "open_payment_mandate":
			s, ok := val.(string)
			if !ok {
				return MandateBundle{}, fmt.Errorf("field %q must be a string", k)
			}
			bundle.OpenPaymentMandate = s
		case "closed_checkout_mandate":
			s, ok := val.(string)
			if !ok {
				return MandateBundle{}, fmt.Errorf("field %q must be a string", k)
			}
			bundle.ClosedCheckoutMandate = s
		case "closed_payment_mandate":
			s, ok := val.(string)
			if !ok {
				return MandateBundle{}, fmt.Errorf("field %q must be a string", k)
			}
			bundle.ClosedPaymentMandate = s
		case "checkout_payload":
			if val == nil {
				continue
			}
			if raw, isRaw := val.(json.RawMessage); isRaw {
				if !json.Valid(raw) {
					return MandateBundle{}, errors.New("checkout_payload is not valid JSON")
				}
				bundle.CheckoutPayload = bytes.Clone(raw)
				continue
			}
			raw, err := json.Marshal(val)
			if err != nil {
				return MandateBundle{}, fmt.Errorf("checkout_payload: %w", err)
			}
			bundle.CheckoutPayload = raw
		default:
			return MandateBundle{}, fmt.Errorf("unknown field %q", k)
		}
	}
	return bundle, nil
}

func decodeReceiptBundleValue(v any) (ReceiptBundle, error) {
	m, ok := v.(map[string]any)
	if !ok {
		var bundle ReceiptBundle
		if err := mapToStructStrict(v, &bundle); err != nil {
			return ReceiptBundle{}, err
		}
		return bundle, nil
	}
	var bundle ReceiptBundle
	for k, val := range m {
		switch k {
		case "checkout_receipt":
			s, ok := val.(string)
			if !ok {
				return ReceiptBundle{}, fmt.Errorf("field %q must be a string", k)
			}
			bundle.CheckoutReceipt = s
		case "payment_receipt":
			s, ok := val.(string)
			if !ok {
				return ReceiptBundle{}, fmt.Errorf("field %q must be a string", k)
			}
			bundle.PaymentReceipt = s
		default:
			return ReceiptBundle{}, fmt.Errorf("unknown field %q", k)
		}
	}
	return bundle, nil
}

func mapToStructStrict(v any, dst any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return errors.New("expected JSON object")
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	return nil
}
