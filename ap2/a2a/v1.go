package a2a

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
)

// Canonical upstream AP2 v1 A2A extension URI and DataPart keys matching
// `google-agentic-commerce/AP2` Python, Go, and Android references.
const (
	ExtensionURIV1 = "https://github.com/google-agentic-commerce/ap2/v1"

	DataKeyCheckoutMandateSDJWT = "ap2.mandates.CheckoutMandateSdJwt"
	DataKeyPaymentMandateSDJWT  = "ap2.mandates.PaymentMandateSdJwt"
	DataKeyCheckoutReceipt      = "ap2.CheckoutReceipt"
	DataKeyPaymentReceipt       = "ap2.PaymentReceipt"
)

// V1Mandates holds serialized `dSD-JWT` Checkout and Payment Mandate chains
// extracted from AP2 v1 flat DataParts or v0.2 `mandate_bundle` envelopes.
type V1Mandates struct {
	CheckoutMandateSDJWT string          `json:"ap2.mandates.CheckoutMandateSdJwt,omitzero"`
	PaymentMandateSDJWT  string          `json:"ap2.mandates.PaymentMandateSdJwt,omitzero"`
	CheckoutPayload      json.RawMessage `json:"checkout_payload,omitzero"`
}

// V1Receipts holds serialized CheckoutReceipt and PaymentReceipt JWS strings
// extracted from AP2 v1 flat DataParts or v0.2 `receipt_bundle` envelopes.
type V1Receipts struct {
	CheckoutReceipt string `json:"ap2.CheckoutReceipt,omitzero"`
	PaymentReceipt  string `json:"ap2.PaymentReceipt,omitzero"`
}

// EncodeV1MandateDataParts serializes m into canonical AP2 v1 A2A [DataPart] entries
// using `ap2.mandates.CheckoutMandateSdJwt` and `ap2.mandates.PaymentMandateSdJwt`
// while preserving `~~`-joined `dSD-JWT` strings byte-for-byte.
func EncodeV1MandateDataParts(m V1Mandates) ([]*DataPart, error) {
	if m.CheckoutMandateSDJWT == "" && m.PaymentMandateSDJWT == "" {
		return nil, fmt.Errorf("%w: no mandate SD-JWTs supplied", ErrInvalidBundle)
	}
	parts := make([]*DataPart, 0, 2)
	if m.CheckoutMandateSDJWT != "" {
		parts = append(parts, &DataPart{
			Type: PartTypeData,
			Data: map[string]any{
				DataKeyCheckoutMandateSDJWT: m.CheckoutMandateSDJWT,
			},
			Metadata: map[string]any{
				MetadataExtensionKey: ExtensionURIV1,
				"kind":               DataKeyCheckoutMandateSDJWT,
			},
		})
	}
	if m.PaymentMandateSDJWT != "" {
		parts = append(parts, &DataPart{
			Type: PartTypeData,
			Data: map[string]any{
				DataKeyPaymentMandateSDJWT: m.PaymentMandateSDJWT,
			},
			Metadata: map[string]any{
				MetadataExtensionKey: ExtensionURIV1,
				"kind":               DataKeyPaymentMandateSDJWT,
			},
		})
	}
	return parts, nil
}

// ExtractMandatesFromDataParts extracts Checkout and Payment mandate chains
// across both AP2 v1 flat DataPart keys and legacy v0.2 `mandate_bundle` maps,
// failing closed if conflicting duplicate values appear.
func ExtractMandatesFromDataParts(parts []*DataPart) (*V1Mandates, error) {
	var out V1Mandates
	found := false

	for _, part := range parts {
		if part == nil || part.Data == nil {
			continue
		}
		if part.Type != "" && part.Type != PartTypeData {
			continue
		}
		if err := validateV1OptionalMetadata(part.Metadata); err != nil {
			return nil, err
		}

		if rawChk, ok := part.Data[DataKeyCheckoutMandateSDJWT]; ok {
			s, err := stringValue(rawChk, DataKeyCheckoutMandateSDJWT)
			if err != nil {
				return nil, err
			}
			if err := mergeUniqueString(&out.CheckoutMandateSDJWT, s, DataKeyCheckoutMandateSDJWT); err != nil {
				return nil, err
			}
			found = true
		}
		if rawPay, ok := part.Data[DataKeyPaymentMandateSDJWT]; ok {
			s, err := stringValue(rawPay, DataKeyPaymentMandateSDJWT)
			if err != nil {
				return nil, err
			}
			if err := mergeUniqueString(&out.PaymentMandateSDJWT, s, DataKeyPaymentMandateSDJWT); err != nil {
				return nil, err
			}
			found = true
		}
		if _, hasBundle := part.Data[dataKeyMandateBundle]; hasBundle {
			if !hasAP2ExtensionMetadata(part.Metadata) {
				return nil, fmt.Errorf("%w: mandate_bundle DataPart missing AP2 extension metadata", ErrInvalidDataPart)
			}
			bundle, err := decodeMandateBundleValue(part.Data[dataKeyMandateBundle])
			if err != nil {
				return nil, fmt.Errorf("%w: decoding legacy mandate_bundle: %w", ErrInvalidBundle, err)
			}
			if bundle.Mode != "" && bundle.Mode != "direct" && bundle.Mode != "autonomous" {
				return nil, fmt.Errorf("%w: unsupported mode %q", ErrInvalidBundle, bundle.Mode)
			}
			if bundle.ClosedCheckoutMandate != "" {
				if strings.TrimSpace(bundle.ClosedCheckoutMandate) == "" {
					return nil, fmt.Errorf("%w: closed_checkout_mandate must not be whitespace-only", ErrInvalidBundle)
				}
				if err := mergeUniqueString(&out.CheckoutMandateSDJWT, bundle.ClosedCheckoutMandate, DataKeyCheckoutMandateSDJWT); err != nil {
					return nil, err
				}
				found = true
			}
			if bundle.ClosedPaymentMandate != "" {
				if strings.TrimSpace(bundle.ClosedPaymentMandate) == "" {
					return nil, fmt.Errorf("%w: closed_payment_mandate must not be whitespace-only", ErrInvalidBundle)
				}
				if err := mergeUniqueString(&out.PaymentMandateSDJWT, bundle.ClosedPaymentMandate, DataKeyPaymentMandateSDJWT); err != nil {
					return nil, err
				}
				found = true
			}
			if len(bundle.CheckoutPayload) > 0 {
				trimmed := bytes.TrimSpace(bundle.CheckoutPayload)
				if !json.Valid(trimmed) {
					return nil, fmt.Errorf("%w: checkout_payload is not valid JSON", ErrInvalidBundle)
				}
				if len(out.CheckoutPayload) == 0 {
					out.CheckoutPayload = bytes.Clone(trimmed)
				} else if !bytes.Equal(out.CheckoutPayload, trimmed) {
					return nil, fmt.Errorf("%w: conflicting duplicate DataPart values for checkout_payload", ErrInvalidBundle)
				}
			}
		}
	}

	if !found {
		return nil, fmt.Errorf("%w: no AP2 mandate DataParts found", ErrInvalidBundle)
	}
	return &out, nil
}

// EncodeV1ReceiptDataParts serializes r into canonical AP2 v1 A2A [DataPart] entries
// using `ap2.CheckoutReceipt` and `ap2.PaymentReceipt`.
func EncodeV1ReceiptDataParts(r V1Receipts) ([]*DataPart, error) {
	if r.CheckoutReceipt == "" && r.PaymentReceipt == "" {
		return nil, fmt.Errorf("%w: no receipts supplied", ErrInvalidBundle)
	}
	parts := make([]*DataPart, 0, 2)
	if r.CheckoutReceipt != "" {
		parts = append(parts, &DataPart{
			Type: PartTypeData,
			Data: map[string]any{
				DataKeyCheckoutReceipt: r.CheckoutReceipt,
			},
			Metadata: map[string]any{
				MetadataExtensionKey: ExtensionURIV1,
				"kind":               DataKeyCheckoutReceipt,
			},
		})
	}
	if r.PaymentReceipt != "" {
		parts = append(parts, &DataPart{
			Type: PartTypeData,
			Data: map[string]any{
				DataKeyPaymentReceipt: r.PaymentReceipt,
			},
			Metadata: map[string]any{
				MetadataExtensionKey: ExtensionURIV1,
				"kind":               DataKeyPaymentReceipt,
			},
		})
	}
	return parts, nil
}

// ExtractReceiptsFromDataParts extracts signed CheckoutReceipt and PaymentReceipt
// strings across both AP2 v1 flat keys and legacy v0.2 `receipt_bundle` envelopes,
// rejecting conflicting duplicates.
func ExtractReceiptsFromDataParts(parts []*DataPart) (*V1Receipts, error) {
	var out V1Receipts
	found := false

	for _, part := range parts {
		if part == nil || part.Data == nil {
			continue
		}
		if part.Type != "" && part.Type != PartTypeData {
			continue
		}
		if err := validateV1OptionalMetadata(part.Metadata); err != nil {
			return nil, err
		}

		if rawChk, ok := part.Data[DataKeyCheckoutReceipt]; ok {
			s, err := stringValue(rawChk, DataKeyCheckoutReceipt)
			if err != nil {
				return nil, err
			}
			if err := mergeUniqueString(&out.CheckoutReceipt, s, DataKeyCheckoutReceipt); err != nil {
				return nil, err
			}
			found = true
		}
		if rawPay, ok := part.Data[DataKeyPaymentReceipt]; ok {
			s, err := stringValue(rawPay, DataKeyPaymentReceipt)
			if err != nil {
				return nil, err
			}
			if err := mergeUniqueString(&out.PaymentReceipt, s, DataKeyPaymentReceipt); err != nil {
				return nil, err
			}
			found = true
		}
		if _, hasBundle := part.Data[dataKeyReceiptBundle]; hasBundle {
			if !hasAP2ExtensionMetadata(part.Metadata) {
				return nil, fmt.Errorf("%w: receipt_bundle DataPart missing AP2 extension metadata", ErrInvalidDataPart)
			}
			bundle, err := decodeReceiptBundleValue(part.Data[dataKeyReceiptBundle])
			if err != nil {
				return nil, fmt.Errorf("%w: decoding legacy receipt_bundle: %w", ErrInvalidBundle, err)
			}
			if bundle.CheckoutReceipt != "" {
				if strings.TrimSpace(bundle.CheckoutReceipt) == "" {
					return nil, fmt.Errorf("%w: checkout_receipt must not be whitespace-only", ErrInvalidBundle)
				}
				if err := mergeUniqueString(&out.CheckoutReceipt, bundle.CheckoutReceipt, DataKeyCheckoutReceipt); err != nil {
					return nil, err
				}
				found = true
			}
			if bundle.PaymentReceipt != "" {
				if strings.TrimSpace(bundle.PaymentReceipt) == "" {
					return nil, fmt.Errorf("%w: payment_receipt must not be whitespace-only", ErrInvalidBundle)
				}
				if err := mergeUniqueString(&out.PaymentReceipt, bundle.PaymentReceipt, DataKeyPaymentReceipt); err != nil {
					return nil, err
				}
				found = true
			}
		}
	}

	if !found {
		return nil, fmt.Errorf("%w: no AP2 receipt DataParts found", ErrInvalidBundle)
	}
	return &out, nil
}

func validateV1OptionalMetadata(meta map[string]any) error {
	if meta == nil {
		return nil
	}
	rawURI, hasKey := meta[MetadataExtensionKey]
	if !hasKey {
		return nil
	}
	uri, ok := rawURI.(string)
	if !ok {
		return fmt.Errorf("%w: %s metadata must be a string", ErrInvalidDataPart, MetadataExtensionKey)
	}
	if uri != "" && uri != ExtensionURI && uri != ExtensionURIV1 {
		return fmt.Errorf("%w: conflicting extension_uri %q", ErrInvalidDataPart, uri)
	}
	return nil
}

func stringValue(v any, key string) (string, error) {
	s, ok := v.(string)
	if !ok || strings.TrimSpace(s) == "" {
		return "", fmt.Errorf("%w: %s must be a non-empty string", ErrInvalidBundle, key)
	}
	return s, nil
}

func mergeUniqueString(dst *string, val, key string) error {
	if *dst != "" && *dst != val {
		return fmt.Errorf("%w: conflicting duplicate DataPart values for %s", ErrInvalidBundle, key)
	}
	*dst = val
	return nil
}
