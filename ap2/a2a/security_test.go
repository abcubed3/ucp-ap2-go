package a2a_test

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/abcubed3/ucp-ap2-go/ap2/a2a"
)

func TestA2ASecurityRegressions(t *testing.T) {
	t.Parallel()

	validMeta := map[string]any{a2a.MetadataExtensionKey: a2a.ExtensionURI}

	// Conflicting extension_uri must NOT be bypassed by also setting ExtensionURI key to true.
	if _, err := a2a.ExtractMandateBundle(&a2a.DataPart{
		Type: a2a.PartTypeData,
		Metadata: map[string]any{
			a2a.MetadataExtensionKey: "https://evil.example",
			a2a.ExtensionURI:         true,
		},
		Data: map[string]any{"mandate_bundle": map[string]any{"closed_checkout_mandate": "tok"}},
	}); !errors.Is(err, a2a.ErrInvalidDataPart) {
		t.Fatalf("conflicting extension_uri bypass: got %v, want ErrInvalidDataPart", err)
	}

	// ExtensionURI: false must be rejected.
	if _, err := a2a.ExtractReceiptBundle(&a2a.DataPart{
		Type:     a2a.PartTypeData,
		Metadata: map[string]any{a2a.ExtensionURI: false},
		Data:     map[string]any{"receipt_bundle": map[string]any{"checkout_receipt": "tok"}},
	}); !errors.Is(err, a2a.ErrInvalidDataPart) {
		t.Fatalf("ExtensionURI=false: got %v, want ErrInvalidDataPart", err)
	}

	// Non-string extension_uri in v1 optional metadata must fail closed.
	if _, err := a2a.ExtractMandatesFromDataParts([]*a2a.DataPart{{
		Type:     a2a.PartTypeData,
		Metadata: map[string]any{a2a.MetadataExtensionKey: 123},
		Data:     map[string]any{a2a.DataKeyCheckoutMandateSDJWT: "hdr.pay.sig~"},
	}}); !errors.Is(err, a2a.ErrInvalidDataPart) {
		t.Fatalf("non-string extension_uri: got %v, want ErrInvalidDataPart", err)
	}

	// Unknown key in mandate_bundle / receipt_bundle (cross-bundle confusion) fails closed.
	if _, err := a2a.ExtractMandateBundle(&a2a.DataPart{
		Type:     a2a.PartTypeData,
		Metadata: validMeta,
		Data: map[string]any{
			"mandate_bundle": map[string]any{
				"closed_checkout_mandate": "tok",
				"checkout_receipt":        "evil",
			},
		},
	}); !errors.Is(err, a2a.ErrInvalidBundle) {
		t.Fatalf("unknown key in mandate_bundle: got %v, want ErrInvalidBundle", err)
	}
	if _, err := a2a.ExtractReceiptBundle(&a2a.DataPart{
		Type:     a2a.PartTypeData,
		Metadata: validMeta,
		Data: map[string]any{
			"receipt_bundle": map[string]any{
				"checkout_receipt":        "tok",
				"closed_checkout_mandate": "evil",
			},
		},
	}); !errors.Is(err, a2a.ErrInvalidBundle) {
		t.Fatalf("unknown key in receipt_bundle: got %v, want ErrInvalidBundle", err)
	}

	// Invalid mode and whitespace-only mandate strings fail ExtractMandateBundle.
	if _, err := a2a.ExtractMandateBundle(&a2a.DataPart{
		Type:     a2a.PartTypeData,
		Metadata: validMeta,
		Data:     map[string]any{"mandate_bundle": map[string]any{"mode": "bogus", "closed_checkout_mandate": "tok"}},
	}); !errors.Is(err, a2a.ErrInvalidBundle) {
		t.Fatalf("invalid mode on extract: got %v, want ErrInvalidBundle", err)
	}
	if _, err := a2a.ExtractMandateBundle(&a2a.DataPart{
		Type:     a2a.PartTypeData,
		Metadata: validMeta,
		Data:     map[string]any{"mandate_bundle": map[string]any{"closed_checkout_mandate": "   "}},
	}); !errors.Is(err, a2a.ErrInvalidBundle) {
		t.Fatalf("whitespace mandate on extract: got %v, want ErrInvalidBundle", err)
	}

	// Invalid JSON checkout_payload rejected on EmbedMandateBundle.
	if _, err := a2a.EmbedMandateBundle(a2a.MandateBundle{
		ClosedCheckoutMandate: "tok",
		CheckoutPayload:       json.RawMessage(`{bad`),
	}); !errors.Is(err, a2a.ErrInvalidBundle) {
		t.Fatalf("invalid checkout_payload JSON: got %v, want ErrInvalidBundle", err)
	}

	// Conflicting duplicate checkout_payload across legacy mandate_bundle DataParts fails closed.
	p1, err := a2a.EmbedMandateBundle(a2a.MandateBundle{
		Mode:                  "autonomous",
		ClosedCheckoutMandate: "tok",
		CheckoutPayload:       json.RawMessage(`{"id":"1"}`),
	})
	if err != nil {
		t.Fatalf("EmbedMandateBundle p1: %v", err)
	}
	p2, err := a2a.EmbedMandateBundle(a2a.MandateBundle{
		Mode:                  "autonomous",
		ClosedCheckoutMandate: "tok",
		CheckoutPayload:       json.RawMessage(`{"id":"2"}`),
	})
	if err != nil {
		t.Fatalf("EmbedMandateBundle p2: %v", err)
	}
	if _, err := a2a.ExtractMandatesFromDataParts([]*a2a.DataPart{p1, p2}); !errors.Is(err, a2a.ErrInvalidBundle) {
		t.Fatalf("conflicting checkout_payload: got %v, want ErrInvalidBundle", err)
	}
}
