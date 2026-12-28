package a2a

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"strings"

	ap2a2a "github.com/abcubed3/ucp-ap2-go/ap2/a2a"
	"github.com/abcubed3/ucp-ap2-go/ucp/ap2bridge"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport"
)

// EncodeUCPDataPart builds an A2A structured DataPart carrying payload under key
// while preserving raw JSON bytes untouched.
func EncodeUCPDataPart(key string, payload json.RawMessage, extURI string) (Part, error) {
	if strings.TrimSpace(key) == "" {
		return Part{}, fmt.Errorf("%w: empty DataPart key", ErrInvalidDataPart)
	}
	trimmed := bytes.TrimSpace(payload)
	if len(trimmed) == 0 {
		trimmed = []byte("{}")
	}
	if !json.Valid(trimmed) {
		return Part{}, fmt.Errorf("%w: invalid JSON payload for %q", ErrInvalidDataPart, key)
	}
	uri := cmp.Or(strings.TrimSpace(extURI), DefaultExtensionURI)
	return Part{
		Kind: PartKindData,
		Data: map[string]json.RawMessage{
			key: bytes.Clone(trimmed),
		},
		Metadata: map[string]any{
			MetadataExtensionKey: uri,
		},
	}, nil
}

// DecodeUCPDataPart validates part as a data part (accepting both "kind": "data"
// and legacy "type": "data") and extracts the untouched raw JSON bytes for key
// (falling back to the unprefixed key without "a2a." if present).
func DecodeUCPDataPart(part Part, key string) (json.RawMessage, bool, error) {
	kind, err := part.EffectiveKind()
	if err != nil {
		return nil, false, err
	}
	if kind != PartKindData {
		return nil, false, nil
	}
	if len(part.Data) == 0 {
		return nil, false, nil
	}
	if raw, ok := part.Data[key]; ok && len(bytes.TrimSpace(raw)) > 0 {
		return bytes.Clone(bytes.TrimSpace(raw)), true, nil
	}
	if alt, trimmed := strings.CutPrefix(key, "a2a."); trimmed {
		if raw, ok := part.Data[alt]; ok && len(bytes.TrimSpace(raw)) > 0 {
			return bytes.Clone(bytes.TrimSpace(raw)), true, nil
		}
	}
	return nil, false, nil
}

// EncodeUCPActionPart constructs a canonical UCP A2A request DataPart combining
// a2a.ucp.action, the operation's domain payload key (a2a.ucp.*), and optional
// a2a.ucp.meta while preserving rawPayload bytes untouched.
func EncodeUCPActionPart(op, resourceID string, rawPayload json.RawMessage, meta *RequestMetaData, extURI string) (Part, error) {
	op = strings.TrimSpace(op)
	if op == "" {
		return Part{}, fmt.Errorf("%w: operation is required", ErrInvalidDataPart)
	}
	actionBytes, err := json.Marshal(op)
	if err != nil {
		return Part{}, fmt.Errorf("%w: marshaling action: %w", ErrInvalidDataPart, err)
	}
	data := map[string]json.RawMessage{
		DataKeyAction: actionBytes,
	}
	reqKey, _ := DataKeyForOperation(op)
	if trimmed := bytes.TrimSpace(rawPayload); len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("null")) {
		if !json.Valid(trimmed) {
			return Part{}, fmt.Errorf("%w: invalid JSON payload for %s", ErrInvalidDataPart, op)
		}
		data[reqKey] = bytes.Clone(trimmed)
	}
	var mergedMeta RequestMetaData
	if meta != nil {
		mergedMeta = *meta
	}
	if mergedMeta.ID == "" && resourceID != "" {
		mergedMeta.ID = resourceID
	}
	if mergedMeta.ID != "" || mergedMeta.IdempotencyKey != "" ||
		(mergedMeta.UCPAgent != nil && (mergedMeta.UCPAgent.Profile != "" || mergedMeta.UCPAgent.Version != "")) {
		metaBytes, err := json.Marshal(mergedMeta)
		if err != nil {
			return Part{}, fmt.Errorf("%w: marshaling meta: %w", ErrInvalidDataPart, err)
		}
		data[DataKeyMeta] = metaBytes
	}
	uri := cmp.Or(strings.TrimSpace(extURI), DefaultExtensionURI)
	return Part{
		Kind: PartKindData,
		Data: data,
		Metadata: map[string]any{
			MetadataExtensionKey: uri,
		},
	}, nil
}

// PartFromAP2DataPart converts an [*ap2a2a.DataPart] into a canonical A2A [Part]
// preserving its AP2 extension URI metadata and structured data entries.
func PartFromAP2DataPart(ap2Part *ap2a2a.DataPart) (Part, error) {
	if ap2Part == nil {
		return Part{}, fmt.Errorf("%w: nil AP2 DataPart", ErrInvalidDataPart)
	}
	data := make(map[string]json.RawMessage, len(ap2Part.Data))
	for k, v := range ap2Part.Data {
		raw, err := json.Marshal(v)
		if err != nil {
			return Part{}, fmt.Errorf("%w: marshaling AP2 DataPart[%q]: %w", ErrInvalidDataPart, k, err)
		}
		data[k] = raw
	}
	meta := make(map[string]any, len(ap2Part.Metadata)+1)
	for k, v := range ap2Part.Metadata {
		meta[k] = v
	}
	if _, ok := meta[MetadataExtensionKey]; !ok {
		meta[MetadataExtensionKey] = AP2ExtensionURI
	}
	return Part{
		Kind:     PartKindData,
		Data:     data,
		Metadata: meta,
	}, nil
}

// ToAP2DataPart converts a data [Part] (accepting both "kind": "data" and
// "type": "data") into an [*ap2a2a.DataPart] for extraction via ap2/a2a.
func (p Part) ToAP2DataPart() (*ap2a2a.DataPart, error) {
	kind, err := p.EffectiveKind()
	if err != nil {
		return nil, err
	}
	if kind != PartKindData {
		return nil, fmt.Errorf("%w: part is not a data part (%q)", ErrInvalidDataPart, kind)
	}
	data := make(map[string]any, len(p.Data))
	for k, raw := range p.Data {
		var val any
		if err := json.Unmarshal(raw, &val); err != nil {
			return nil, fmt.Errorf("%w: decoding data[%q]: %w", ErrInvalidDataPart, k, err)
		}
		data[k] = val
	}
	var meta map[string]any
	if len(p.Metadata) > 0 {
		meta = make(map[string]any, len(p.Metadata))
		for k, v := range p.Metadata {
			meta[k] = v
		}
	}
	return &ap2a2a.DataPart{
		Type:     ap2a2a.PartTypeData,
		Data:     data,
		Metadata: meta,
	}, nil
}

// EmbedAP2MandateBundle serializes bundle into a canonical A2A [Part] using
// [ap2a2a.EmbedMandateBundle].
func EmbedAP2MandateBundle(bundle ap2a2a.MandateBundle) (Part, error) {
	ap2Part, err := ap2a2a.EmbedMandateBundle(bundle)
	if err != nil {
		return Part{}, err
	}
	return PartFromAP2DataPart(ap2Part)
}

// ExtractAP2MandateBundle searches parts for an AP2 v0.2 mandate bundle DataPart
// or AP2 v1 DataPart keys (ap2.mandates.CheckoutMandateSdJwt / PaymentMandateSdJwt)
// and decodes them cleanly.
func ExtractAP2MandateBundle(parts []Part) (*ap2a2a.MandateBundle, bool, error) {
	var ap2Parts []*ap2a2a.DataPart
	for _, p := range parts {
		if isAP2DataPart(p, "mandate_bundle") ||
			isAP2DataPart(p, ap2a2a.DataKeyCheckoutMandateSDJWT) ||
			isAP2DataPart(p, ap2a2a.DataKeyPaymentMandateSDJWT) {
			ap2Part, err := p.ToAP2DataPart()
			if err != nil {
				return nil, true, err
			}
			ap2Parts = append(ap2Parts, ap2Part)
		}
	}
	if len(ap2Parts) == 0 {
		return nil, false, nil
	}
	if len(ap2Parts) == 1 {
		if _, isLegacy := ap2Parts[0].Data["mandate_bundle"]; isLegacy {
			bundle, err := ap2a2a.ExtractMandateBundle(ap2Parts[0])
			if err != nil {
				return nil, true, err
			}
			return bundle, true, nil
		}
	}
	v1, err := ap2a2a.ExtractMandatesFromDataParts(ap2Parts)
	if err != nil {
		return nil, true, err
	}
	mode := "direct"
	if strings.Contains(v1.CheckoutMandateSDJWT, "~~") || strings.Contains(v1.PaymentMandateSDJWT, "~~") {
		mode = "autonomous"
	}
	return &ap2a2a.MandateBundle{
		Mode:                  mode,
		ClosedCheckoutMandate: v1.CheckoutMandateSDJWT,
		ClosedPaymentMandate:  v1.PaymentMandateSDJWT,
		CheckoutPayload:       v1.CheckoutPayload,
	}, true, nil
}

// EmbedAP2V1MandateParts encodes m using canonical AP2 v1 DataPart keys
// (ap2.mandates.CheckoutMandateSdJwt and ap2.mandates.PaymentMandateSdJwt).
func EmbedAP2V1MandateParts(m ap2a2a.V1Mandates) ([]Part, error) {
	ap2Parts, err := ap2a2a.EncodeV1MandateDataParts(m)
	if err != nil {
		return nil, err
	}
	out := make([]Part, 0, len(ap2Parts))
	for _, ap := range ap2Parts {
		p, err := PartFromAP2DataPart(ap)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, nil
}

// EmbedAP2V1ReceiptParts encodes r using canonical AP2 v1 DataPart keys
// (ap2.CheckoutReceipt and ap2.PaymentReceipt).
func EmbedAP2V1ReceiptParts(r ap2a2a.V1Receipts) ([]Part, error) {
	ap2Parts, err := ap2a2a.EncodeV1ReceiptDataParts(r)
	if err != nil {
		return nil, err
	}
	out := make([]Part, 0, len(ap2Parts))
	for _, ap := range ap2Parts {
		p, err := PartFromAP2DataPart(ap)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, nil
}

// EmbedAP2ReceiptBundle serializes bundle into a canonical A2A [Part] using
// [ap2a2a.EmbedReceiptBundle].
func EmbedAP2ReceiptBundle(bundle ap2a2a.ReceiptBundle) (Part, error) {
	ap2Part, err := ap2a2a.EmbedReceiptBundle(bundle)
	if err != nil {
		return Part{}, err
	}
	return PartFromAP2DataPart(ap2Part)
}

// ExtractAP2ReceiptBundle searches parts for an AP2 v0.2 receipt bundle DataPart
// or AP2 v1 DataPart keys (ap2.CheckoutReceipt / ap2.PaymentReceipt).
func ExtractAP2ReceiptBundle(parts []Part) (*ap2a2a.ReceiptBundle, bool, error) {
	var ap2Parts []*ap2a2a.DataPart
	for _, p := range parts {
		if isAP2DataPart(p, "receipt_bundle") ||
			isAP2DataPart(p, ap2a2a.DataKeyCheckoutReceipt) ||
			isAP2DataPart(p, ap2a2a.DataKeyPaymentReceipt) {
			ap2Part, err := p.ToAP2DataPart()
			if err != nil {
				return nil, true, err
			}
			ap2Parts = append(ap2Parts, ap2Part)
		}
	}
	if len(ap2Parts) == 0 {
		return nil, false, nil
	}
	if len(ap2Parts) == 1 {
		if _, isLegacy := ap2Parts[0].Data["receipt_bundle"]; isLegacy {
			bundle, err := ap2a2a.ExtractReceiptBundle(ap2Parts[0])
			if err != nil {
				return nil, true, err
			}
			return bundle, true, nil
		}
	}
	v1, err := ap2a2a.ExtractReceiptsFromDataParts(ap2Parts)
	if err != nil {
		return nil, true, err
	}
	return &ap2a2a.ReceiptBundle{
		CheckoutReceipt: v1.CheckoutReceipt,
		PaymentReceipt:  v1.PaymentReceipt,
	}, true, nil
}

func isAP2DataPart(p Part, dataKey string) bool {
	kind, err := p.EffectiveKind()
	if err != nil || kind != PartKindData {
		return false
	}
	if _, ok := p.Data[dataKey]; !ok {
		return false
	}
	if p.Metadata == nil {
		return false
	}
	if uri, ok := p.Metadata[MetadataExtensionKey].(string); ok && (uri == AP2ExtensionURI || uri == AP2ExtensionURIV1) {
		return true
	}
	if v, hasURIKey := p.Metadata[AP2ExtensionURI]; hasURIKey {
		if v == nil {
			return false
		}
		if b, isBool := v.(bool); isBool && !b {
			return false
		}
		return true
	}
	if v, hasV1Key := p.Metadata[AP2ExtensionURIV1]; hasV1Key {
		if v == nil {
			return false
		}
		if b, isBool := v.(bool); isBool && !b {
			return false
		}
		return true
	}
	return false
}

type decodedActionRequest struct {
	Operation  string
	ResourceID string
	RawPayload json.RawMessage
	Meta       *RequestMetaData
	AP2Bundle  *ap2a2a.MandateBundle
}

func decodeInboundMessageAction(msg Message) (*decodedActionRequest, error) {
	out := &decodedActionRequest{}
	var fallbackPayload json.RawMessage

	var v1MandateParts []*ap2a2a.DataPart
	for _, part := range msg.Parts {
		kind, err := part.EffectiveKind()
		if err != nil {
			return nil, fmt.Errorf("%w: %w", transport.ErrInvalidRequest, err)
		}
		if kind != PartKindData || len(part.Data) == 0 {
			continue
		}

		// Check for AP2 v1 flat mandate DataParts or mixed mandate_bundle + v1 keys in same Part.
		hasV1 := isAP2DataPart(part, ap2a2a.DataKeyCheckoutMandateSDJWT) || isAP2DataPart(part, ap2a2a.DataKeyPaymentMandateSDJWT)
		hasBundle := isAP2DataPart(part, "mandate_bundle")
		if hasV1 && hasBundle {
			return nil, fmt.Errorf("%w: mixed AP2 mandate_bundle and v1 mandate keys in same DataPart", transport.ErrInvalidRequest)
		}
		if hasV1 {
			ap2Part, err := part.ToAP2DataPart()
			if err != nil {
				return nil, fmt.Errorf("%w: %w", transport.ErrInvalidRequest, err)
			}
			v1MandateParts = append(v1MandateParts, ap2Part)
			continue
		}

		// Check for AP2 mandate bundle part.
		if hasBundle {
			if out.AP2Bundle != nil {
				return nil, fmt.Errorf("%w: duplicate AP2 mandate_bundle DataPart", transport.ErrInvalidRequest)
			}
			ap2Part, err := part.ToAP2DataPart()
			if err != nil {
				return nil, fmt.Errorf("%w: %w", transport.ErrInvalidRequest, err)
			}
			bundle, err := ap2a2a.ExtractMandateBundle(ap2Part)
			if err != nil {
				return nil, fmt.Errorf("%w: %w", transport.ErrInvalidRequest, err)
			}
			out.AP2Bundle = bundle
			continue
		}

		// Extract a2a.ucp.action (string or {"operation":"...","id":"..."}).
		if rawAction, ok, err := DecodeUCPDataPart(part, DataKeyAction); err != nil {
			return nil, fmt.Errorf("%w: %w", transport.ErrInvalidRequest, err)
		} else if ok {
			op, id, err := parseActionValue(rawAction)
			if err != nil {
				return nil, err
			}
			if out.Operation != "" && out.Operation != op {
				return nil, fmt.Errorf("%w: conflicting a2a.ucp.action values %q and %q", transport.ErrInvalidRequest, out.Operation, op)
			}
			out.Operation = op
			if id != "" {
				if out.ResourceID != "" && out.ResourceID != id {
					return nil, fmt.Errorf("%w: conflicting resource id values", transport.ErrInvalidRequest)
				}
				out.ResourceID = id
			}
		}

		// Extract a2a.ucp.meta.
		if rawMeta, ok, err := DecodeUCPDataPart(part, DataKeyMeta); err != nil {
			return nil, fmt.Errorf("%w: %w", transport.ErrInvalidRequest, err)
		} else if ok {
			var m RequestMetaData
			if err := json.Unmarshal(rawMeta, &m); err != nil {
				return nil, fmt.Errorf("%w: invalid %s: %w", transport.ErrInvalidRequest, DataKeyMeta, err)
			}
			if out.Meta != nil {
				return nil, fmt.Errorf("%w: duplicate %s DataPart", transport.ErrInvalidRequest, DataKeyMeta)
			}
			out.Meta = &m
			if m.ID != "" {
				if out.ResourceID != "" && out.ResourceID != m.ID {
					return nil, fmt.Errorf("%w: conflicting resource id values", transport.ErrInvalidRequest)
				}
				out.ResourceID = m.ID
			}
		}

		// Capture domain payload if present in this part.
		for _, candidateKey := range []string{
			DataKeyCheckoutPayment,
			DataKeyCheckout,
			DataKeyCart,
			DataKeyCatalog,
			DataKeyLocation,
			DataKeyAsk,
			DataKeyOrder,
		} {
			if raw, ok, err := DecodeUCPDataPart(part, candidateKey); err != nil {
				return nil, fmt.Errorf("%w: %w", transport.ErrInvalidRequest, err)
			} else if ok && len(fallbackPayload) == 0 {
				fallbackPayload = raw
			}
		}
	}

	if len(v1MandateParts) > 0 {
		if out.AP2Bundle != nil {
			return nil, fmt.Errorf("%w: mixed AP2 mandate_bundle and v1 mandate DataParts", transport.ErrInvalidRequest)
		}
		v1, err := ap2a2a.ExtractMandatesFromDataParts(v1MandateParts)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", transport.ErrInvalidRequest, err)
		}
		mode := "direct"
		if strings.Contains(v1.CheckoutMandateSDJWT, "~~") || strings.Contains(v1.PaymentMandateSDJWT, "~~") {
			mode = "autonomous"
		}
		out.AP2Bundle = &ap2a2a.MandateBundle{
			Mode:                  mode,
			ClosedCheckoutMandate: v1.CheckoutMandateSDJWT,
			ClosedPaymentMandate:  v1.PaymentMandateSDJWT,
			CheckoutPayload:       v1.CheckoutPayload,
		}
	}

	if out.Operation == "" {
		return nil, fmt.Errorf("%w: missing %s in message DataParts", transport.ErrInvalidRequest, DataKeyAction)
	}

	// Prefer the canonical payload key for the resolved operation, falling back to
	// alternate checkout/domain keys when present.
	reqKey, _ := DataKeyForOperation(out.Operation)
	for _, part := range msg.Parts {
		if raw, ok, _ := DecodeUCPDataPart(part, reqKey); ok {
			out.RawPayload = raw
			break
		}
	}
	if len(out.RawPayload) == 0 && out.Operation == transport.OpCompleteCheckout {
		for _, part := range msg.Parts {
			if raw, ok, _ := DecodeUCPDataPart(part, DataKeyCheckout); ok {
				out.RawPayload = raw
				break
			}
		}
	}
	if len(out.RawPayload) == 0 && len(fallbackPayload) > 0 {
		out.RawPayload = fallbackPayload
	}

	// Extract resource ID from payload if still empty (e.g. update_order, get_product, or id-only payloads).
	if out.ResourceID == "" && len(out.RawPayload) > 0 {
		if top, err := schema.ParseTopLevelEnvelope(out.RawPayload); err == nil {
			if rawID, ok := top["id"]; ok {
				var id string
				if err := json.Unmarshal(rawID, &id); err == nil && strings.TrimSpace(id) != "" {
					out.ResourceID = strings.TrimSpace(id)
				}
			}
		}
	}

	// Fall back to taskId/contextId correlation for checkout follow-ups when resource ID is omitted.
	if out.ResourceID == "" && isCheckoutFollowUpOp(out.Operation) {
		if id, ok := checkoutIDFromTaskID(msg.TaskID); ok {
			out.ResourceID = id
		} else if strings.TrimSpace(msg.ContextID) != "" {
			out.ResourceID = strings.TrimSpace(msg.ContextID)
		}
	}

	// For ID-only operations, clear RawPayload so EnvelopeEngine wire validation matches GET/POST-empty semantics.
	if isIDOnlyOperation(out.Operation) {
		out.RawPayload = nil
	} else if (out.Operation == transport.OpUpdateCart || out.Operation == transport.OpUpdateCheckout || out.Operation == transport.OpCompleteCheckout) && len(out.RawPayload) > 0 {
		// Strip top-level "id" if a caller placed it inside the update/complete body.
		if top, err := schema.ParseTopLevelEnvelope(out.RawPayload); err == nil {
			if _, hasID := top["id"]; hasID {
				if stripped, sErr := schema.SpliceTopLevelFields(out.RawPayload, nil, "id"); sErr == nil {
					out.RawPayload = stripped
				}
			}
		}
	}

	// Merge any AP2 MandateBundle DataPart cleanly into the raw JSON request
	// envelope via shallow top-level splicing without disturbing untouched fields.
	if out.AP2Bundle != nil {
		spliced, err := spliceMandateBundleIntoPayload(out.RawPayload, out.AP2Bundle)
		if err != nil {
			return nil, err
		}
		out.RawPayload = spliced
	}

	return out, nil
}

func parseActionValue(raw json.RawMessage) (string, string, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return "", "", fmt.Errorf("%w: empty %s", transport.ErrInvalidRequest, DataKeyAction)
	}
	if trimmed[0] == '"' {
		var op string
		if err := json.Unmarshal(trimmed, &op); err != nil || strings.TrimSpace(op) == "" {
			return "", "", fmt.Errorf("%w: invalid %s string", transport.ErrInvalidRequest, DataKeyAction)
		}
		return strings.TrimSpace(op), "", nil
	}
	if trimmed[0] == '{' {
		var obj struct {
			Operation string `json:"operation"`
			Action    string `json:"action"`
			ID        string `json:"id"`
		}
		if err := json.Unmarshal(trimmed, &obj); err != nil {
			return "", "", fmt.Errorf("%w: invalid %s object: %w", transport.ErrInvalidRequest, DataKeyAction, err)
		}
		op := cmp.Or(strings.TrimSpace(obj.Operation), strings.TrimSpace(obj.Action))
		if op == "" {
			return "", "", fmt.Errorf("%w: missing operation in %s", transport.ErrInvalidRequest, DataKeyAction)
		}
		return op, strings.TrimSpace(obj.ID), nil
	}
	return "", "", fmt.Errorf("%w: %s must be a string or object", transport.ErrInvalidRequest, DataKeyAction)
}

func spliceMandateBundleIntoPayload(rawPayload json.RawMessage, bundle *ap2a2a.MandateBundle) (json.RawMessage, error) {
	base := bytes.TrimSpace(rawPayload)
	if len(base) == 0 || bytes.Equal(base, []byte("null")) {
		base = []byte("{}")
	}

	var block ap2bridge.AP2CheckoutBlock
	if existing, ok, err := ap2bridge.ExtractAP2BlockFromJSON(base); err != nil {
		return nil, fmt.Errorf("%w: %w", transport.ErrInvalidRequest, err)
	} else if ok && existing != nil {
		block = *existing
	}

	mergeField := func(name string, dst *string, src string) error {
		if src == "" {
			return nil
		}
		if *dst != "" && *dst != src {
			return fmt.Errorf("%w: conflicting AP2 %s between UCP payload and AP2 DataPart", transport.ErrInvalidRequest, name)
		}
		*dst = src
		return nil
	}
	if err := mergeField("checkout_mandate", &block.CheckoutMandate, bundle.ClosedCheckoutMandate); err != nil {
		return nil, err
	}
	if err := mergeField("payment_mandate", &block.PaymentMandate, bundle.ClosedPaymentMandate); err != nil {
		return nil, err
	}
	if err := mergeField("open_checkout_mandate", &block.OpenCheckoutMandate, bundle.OpenCheckoutMandate); err != nil {
		return nil, err
	}
	if err := mergeField("open_payment_mandate", &block.OpenPaymentMandate, bundle.OpenPaymentMandate); err != nil {
		return nil, err
	}

	ap2Bytes, err := json.Marshal(block)
	if err != nil {
		return nil, fmt.Errorf("%w: marshaling merged AP2 block: %w", transport.ErrInvalidRequest, err)
	}
	spliced, err := schema.SpliceTopLevelFields(base, map[string]json.RawMessage{
		ap2bridge.AP2BlockKey: ap2Bytes,
	})
	if err != nil {
		return nil, fmt.Errorf("%w: splicing AP2 block: %w", transport.ErrInvalidRequest, err)
	}
	return spliced, nil
}

func extractMandateBundleFromCompleteRequest(req *schema.CompleteCheckoutRequest) (*ap2a2a.MandateBundle, bool, error) {
	if req == nil {
		return nil, false, nil
	}
	var block ap2bridge.AP2CheckoutBlock
	found := false
	if ok, err := schema.DecodeExtension(req.Extensions, ap2bridge.AP2BlockKey, &block); err != nil {
		return nil, false, err
	} else if ok {
		found = true
	}
	if !found && req.PaymentData != nil {
		if ok, err := schema.DecodeExtension(req.PaymentData.Extensions, ap2bridge.AP2BlockKey, &block); err != nil {
			return nil, false, err
		} else if ok {
			found = true
		}
	}
	if !found {
		return nil, false, nil
	}
	if block.CheckoutMandate == "" && block.PaymentMandate == "" &&
		block.OpenCheckoutMandate == "" && block.OpenPaymentMandate == "" {
		return nil, false, nil
	}
	mode := "direct"
	if block.OpenCheckoutMandate != "" || block.OpenPaymentMandate != "" {
		mode = "autonomous"
	}
	return &ap2a2a.MandateBundle{
		Mode:                  mode,
		OpenCheckoutMandate:   block.OpenCheckoutMandate,
		OpenPaymentMandate:    block.OpenPaymentMandate,
		ClosedCheckoutMandate: block.CheckoutMandate,
		ClosedPaymentMandate:  block.PaymentMandate,
	}, true, nil
}

func extractTaskPayload(task *Task, expectedKey string) (rawPayload json.RawMessage, isRecoverable bool, receipts *ap2a2a.ReceiptBundle, err error) {
	if task == nil {
		return nil, false, nil, fmt.Errorf("%w: nil A2A task", transport.ErrInvalidResponse)
	}

	var allParts []Part
	for _, art := range task.Artifacts {
		allParts = append(allParts, art.Parts...)
	}
	if task.Status.Message != nil {
		allParts = append(allParts, task.Status.Message.Parts...)
	}

	if recBundle, ok, rErr := ExtractAP2ReceiptBundle(allParts); rErr != nil {
		return nil, false, nil, fmt.Errorf("%w: invalid AP2 receipt DataPart: %w", transport.ErrInvalidResponse, rErr)
	} else if ok {
		receipts = recBundle
	}

	for _, part := range allParts {
		if rawErr, ok, dErr := DecodeUCPDataPart(part, DataKeyError); dErr != nil {
			return nil, false, receipts, fmt.Errorf("%w: %w", transport.ErrInvalidResponse, dErr)
		} else if ok {
			return rawErr, true, receipts, nil
		}
	}

	if expectedKey != "" {
		for _, part := range allParts {
			if raw, ok, dErr := DecodeUCPDataPart(part, expectedKey); dErr != nil {
				return nil, false, receipts, fmt.Errorf("%w: %w", transport.ErrInvalidResponse, dErr)
			} else if ok {
				return raw, false, receipts, nil
			}
		}
	}

	for _, key := range []string{DataKeyCheckout, DataKeyCart, DataKeyCatalog, DataKeyLocation, DataKeyAsk, DataKeyOrder} {
		for _, part := range allParts {
			if raw, ok, dErr := DecodeUCPDataPart(part, key); dErr != nil {
				return nil, false, receipts, fmt.Errorf("%w: %w", transport.ErrInvalidResponse, dErr)
			} else if ok {
				return raw, false, receipts, nil
			}
		}
	}

	return nil, false, receipts, fmt.Errorf("%w: A2A task %q contains no UCP DataPart", transport.ErrInvalidResponse, task.ID)
}

func isIDOnlyOperation(op string) bool {
	switch op {
	case transport.OpLookupCatalogItem,
		transport.OpLookupLocation,
		transport.OpGetCart,
		transport.OpCancelCart,
		transport.OpGetCheckout,
		transport.OpCancelCheckout,
		transport.OpGetOrder,
		transport.OpCancelOrder:
		return true
	default:
		return false
	}
}

func isCheckoutFollowUpOp(op string) bool {
	switch op {
	case transport.OpGetCheckout, transport.OpUpdateCheckout, transport.OpCompleteCheckout, transport.OpCancelCheckout:
		return true
	default:
		return false
	}
}

const checkoutTaskPrefix = "ucp-checkout-"

func taskIDForCheckout(checkoutID string) string {
	return checkoutTaskPrefix + checkoutID
}

func checkoutIDFromTaskID(taskID string) (string, bool) {
	id, ok := strings.CutPrefix(strings.TrimSpace(taskID), checkoutTaskPrefix)
	if !ok || id == "" {
		return "", false
	}
	if err := transport.ValidateResourceID(id); err != nil {
		return "", false
	}
	return id, true
}
