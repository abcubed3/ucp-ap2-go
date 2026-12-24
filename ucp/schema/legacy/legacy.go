// Package legacy implements deterministic [schema.VersionCodec] and
// [schema.RawVersionCodec] adapters translating down-level UCP wire formats
// ("2026-04-08", "2026-01-23", and "2026-01-11") to and from canonical UCP
// "2026-08-25" Go structs and JSON envelopes while preserving unrecognized
// extension fields.
package legacy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
)

const (
	// Version20260408 is the UCP 2026-04-08 specification version identifier.
	Version20260408 = "2026-04-08"
	// Version20260123 is the UCP 2026-01-23 specification version identifier.
	Version20260123 = "2026-01-23"
	// Version20260111 is the UCP 2026-01-11 specification version identifier.
	Version20260111 = "2026-01-11"
)

// Register registers [Codec20260408], [Codec20260123], and [Codec20260111] into reg.
func Register(reg *schema.CodecRegistry) {
	if reg == nil {
		return
	}
	reg.Register(Codec20260408{})
	reg.Register(Codec20260123{})
	reg.Register(Codec20260111{})
}

// RegisterDefault registers [Codec20260408], [Codec20260123], and [Codec20260111]
// into [schema.DefaultCodecRegistry].
func RegisterDefault() {
	Register(schema.DefaultCodecRegistry())
}

// NewCodecRegistry returns a new [*schema.CodecRegistry] populated with the
// canonical "2026-08-25" codec plus [Codec20260408], [Codec20260123], and
// [Codec20260111].
func NewCodecRegistry() *schema.CodecRegistry {
	reg := schema.DefaultCodecRegistry().Clone()
	Register(reg)
	return reg
}

// Codec20260408 translates UCP "2026-04-08" wire JSON payloads to and from
// canonical UCP "2026-08-25" structs and envelopes.
type Codec20260408 struct{}

// Codec20260123 translates UCP "2026-01-23" wire JSON payloads to and from
// canonical UCP "2026-08-25" structs and envelopes.
type Codec20260123 struct{}

// Codec20260111 translates UCP "2026-01-11" wire JSON payloads (array-shaped
// ucp.capabilities / ucp.payment_handlers, flat line_items, signing_keys) to
// and from canonical UCP "2026-08-25" structs and envelopes.
type Codec20260111 struct{}

var (
	_ schema.VersionCodec    = Codec20260408{}
	_ schema.RawVersionCodec = Codec20260408{}
	_ schema.VersionCodec    = Codec20260123{}
	_ schema.RawVersionCodec = Codec20260123{}
	_ schema.VersionCodec    = Codec20260111{}
	_ schema.RawVersionCodec = Codec20260111{}
)

// Version returns "2026-04-08".
func (Codec20260408) Version() string { return Version20260408 }

// DecodeRequest normalizes a UCP 2026-04-08 wire request payload into canonical
// 2026-08-25 Go struct dst while preserving unrecognized fields in Extensions.
func (c Codec20260408) DecodeRequest(op string, raw []byte, dst any) error {
	return decodeLegacyRequest(c, op, raw, dst)
}

// EncodeResponse marshals canonical 2026-08-25 value src and down-converts it
// into UCP 2026-04-08 wire JSON.
func (c Codec20260408) EncodeResponse(op string, src any) ([]byte, error) {
	return encodeLegacyResponse(c, op, src)
}

// NormalizeRequestJSON translates a raw UCP 2026-04-08 JSON object into
// canonical 2026-08-25 JSON while preserving unrecognized fields.
func (Codec20260408) NormalizeRequestJSON(op string, raw []byte) ([]byte, error) {
	return normalizeLegacyPayload(Version20260408, op, raw)
}

// DownconvertResponseJSON down-converts canonical 2026-08-25 JSON into UCP
// 2026-04-08 wire JSON while preserving unrecognized fields (including "ap2").
func (Codec20260408) DownconvertResponseJSON(_ string, canonicalRaw []byte) ([]byte, error) {
	return downconvertPayload(Version20260408, canonicalRaw)
}

// Version returns "2026-01-23".
func (Codec20260123) Version() string { return Version20260123 }

// DecodeRequest normalizes a UCP 2026-01-23 wire request payload into canonical
// 2026-08-25 Go struct dst while preserving unrecognized fields in Extensions.
func (c Codec20260123) DecodeRequest(op string, raw []byte, dst any) error {
	return decodeLegacyRequest(c, op, raw, dst)
}

// EncodeResponse marshals canonical 2026-08-25 value src and down-converts it
// into UCP 2026-01-23 wire JSON.
func (c Codec20260123) EncodeResponse(op string, src any) ([]byte, error) {
	return encodeLegacyResponse(c, op, src)
}

// NormalizeRequestJSON translates a raw UCP 2026-01-23 JSON object into
// canonical 2026-08-25 JSON while preserving unrecognized fields.
func (Codec20260123) NormalizeRequestJSON(op string, raw []byte) ([]byte, error) {
	return normalizeLegacyPayload(Version20260123, op, raw)
}

// DownconvertResponseJSON down-converts canonical 2026-08-25 JSON into UCP
// 2026-01-23 wire JSON while preserving unrecognized fields (including "ap2").
func (Codec20260123) DownconvertResponseJSON(_ string, canonicalRaw []byte) ([]byte, error) {
	return downconvertPayload(Version20260123, canonicalRaw)
}

// Version returns "2026-01-11".
func (Codec20260111) Version() string { return Version20260111 }

// DecodeRequest normalizes a UCP 2026-01-11 wire request payload into canonical
// 2026-08-25 Go struct dst while preserving unrecognized fields in Extensions.
func (c Codec20260111) DecodeRequest(op string, raw []byte, dst any) error {
	return decodeLegacyRequest(c, op, raw, dst)
}

// EncodeResponse marshals canonical 2026-08-25 value src and down-converts it
// into UCP 2026-01-11 wire JSON.
func (c Codec20260111) EncodeResponse(op string, src any) ([]byte, error) {
	return encodeLegacyResponse(c, op, src)
}

// NormalizeRequestJSON translates a raw UCP 2026-01-11 JSON object into
// canonical 2026-08-25 JSON while preserving unrecognized fields.
func (Codec20260111) NormalizeRequestJSON(op string, raw []byte) ([]byte, error) {
	return normalizeLegacyPayload(Version20260111, op, raw)
}

// DownconvertResponseJSON down-converts canonical 2026-08-25 JSON into UCP
// 2026-01-11 wire JSON (array ucp.capabilities / ucp.payment_handlers, flat
// line_items, signing_keys) while preserving unrecognized fields (including "ap2").
func (Codec20260111) DownconvertResponseJSON(_ string, canonicalRaw []byte) ([]byte, error) {
	return downconvertPayload(Version20260111, canonicalRaw)
}

func decodeLegacyRequest(c schema.RawVersionCodec, op string, raw []byte, dst any) error {
	if dst == nil {
		return errors.New("legacy: nil decode target")
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil
	}
	normalized, err := c.NormalizeRequestJSON(op, raw)
	if err != nil {
		return err
	}
	return json.Unmarshal(normalized, dst)
}

func encodeLegacyResponse(c schema.RawVersionCodec, op string, src any) ([]byte, error) {
	if src == nil {
		return nil, nil
	}
	switch v := src.(type) {
	case json.RawMessage:
		return c.DownconvertResponseJSON(op, v)
	case []byte:
		return c.DownconvertResponseJSON(op, v)
	default:
		raw, err := json.Marshal(src)
		if err != nil {
			return nil, fmt.Errorf("legacy: marshaling canonical response: %w", err)
		}
		return c.DownconvertResponseJSON(op, raw)
	}
}

func normalizeLegacyPayload(version, _ string, raw []byte) ([]byte, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, nil
	}
	top, err := schema.ParseTopLevelEnvelope(trimmed)
	if err != nil {
		return nil, fmt.Errorf("legacy(%s): parsing JSON object: %w", version, err)
	}

	updates := make(map[string]json.RawMessage)
	deletes := make(map[string]struct{})

	if rawUCP, ok := top["ucp"]; ok && isNonNull(rawUCP) {
		normUCP, changed, err := normalizeUCPBlock(rawUCP)
		if err != nil {
			return nil, fmt.Errorf("legacy(%s): normalizing ucp block: %w", version, err)
		}
		if changed {
			updates["ucp"] = normUCP
		}
	}

	if rawSigningKeys, hasSigningKeys := top["signing_keys"]; hasSigningKeys {
		// Always delete top-level "signing_keys" (even when null or alongside "keys")
		// to satisfy canonical 2026-08-25 profile.schema.json.
		deletes["signing_keys"] = struct{}{}
		if isNonNull(rawSigningKeys) {
			if rawKeys, hasKeys := top["keys"]; !hasKeys || !isNonNull(rawKeys) {
				updates["keys"] = rawSigningKeys
			} else {
				mergedKeys, merged, err := mergeSigningKeysIntoKeys(rawKeys, rawSigningKeys)
				if err != nil {
					return nil, fmt.Errorf("legacy(%s): merging signing_keys into keys: %w", version, err)
				}
				if merged {
					updates["keys"] = mergedKeys
				}
			}
		}
	}

	if rawItems, ok := top["line_items"]; ok && isNonNull(rawItems) {
		normItems, changed, err := normalizeLineItems(rawItems)
		if err != nil {
			return nil, fmt.Errorf("legacy(%s): normalizing line_items: %w", version, err)
		}
		if changed {
			updates["line_items"] = normItems
		}
	}

	if rawBuyer, ok := top["buyer"]; ok && isNonNull(rawBuyer) {
		normBuyer, changed, err := normalizeBuyer(rawBuyer)
		if err != nil {
			return nil, fmt.Errorf("legacy(%s): normalizing buyer: %w", version, err)
		}
		if changed {
			updates["buyer"] = normBuyer
		}
	}

	if rawFulfillment, ok := top["fulfillment"]; ok && isNonNull(rawFulfillment) {
		normFulfillment, changed, err := normalizeFulfillment(rawFulfillment)
		if err != nil {
			return nil, fmt.Errorf("legacy(%s): normalizing fulfillment: %w", version, err)
		}
		if changed {
			updates["fulfillment"] = normFulfillment
		}
	}

	if rawPaymentData, ok := top["payment_data"]; ok && isNonNull(rawPaymentData) {
		normPD, changed, err := normalizePaymentInstrument(rawPaymentData)
		if err != nil {
			return nil, fmt.Errorf("legacy(%s): normalizing payment_data: %w", version, err)
		}
		if changed {
			updates["payment_data"] = normPD
		}
	}

	if rawPayment, ok := top["payment"]; ok && isNonNull(rawPayment) {
		normPay, changed, err := normalizePaymentBlock(rawPayment)
		if err != nil {
			return nil, fmt.Errorf("legacy(%s): normalizing payment: %w", version, err)
		}
		if changed {
			updates["payment"] = normPay
		}
	}

	if rawTotals, ok := top["totals"]; ok && isNonNull(rawTotals) {
		normTotals, changed, err := normalizeTotals(rawTotals)
		if err != nil {
			return nil, fmt.Errorf("legacy(%s): normalizing totals: %w", version, err)
		}
		if changed {
			updates["totals"] = normTotals
		}
	}

	if rawCodes, hasCodes := top["discount_codes"]; hasCodes && isNonNull(rawCodes) {
		if _, hasDiscounts := top["discounts"]; !hasDiscounts {
			var codes []string
			if err := json.Unmarshal(rawCodes, &codes); err == nil {
				discBytes, mErr := json.Marshal(map[string]any{"codes": codes})
				if mErr != nil {
					return nil, mErr
				}
				updates["discounts"] = discBytes
				deletes["discount_codes"] = struct{}{}
			}
		}
	}

	if rawMsgs, hasMsgs := top["messages"]; hasMsgs && isNonNull(rawMsgs) {
		normMsgs, changed, err := normalizeMessages(rawMsgs)
		if err != nil {
			return nil, fmt.Errorf("legacy(%s): normalizing messages: %w", version, err)
		}
		if changed {
			updates["messages"] = normMsgs
		}
	}

	if len(updates) == 0 && len(deletes) == 0 {
		return slices.Clone(trimmed), nil
	}
	return applyTopLevelEdits(trimmed, updates, deletes)
}

func downconvertPayload(version string, canonicalRaw []byte) ([]byte, error) {
	trimmed := bytes.TrimSpace(canonicalRaw)
	if len(trimmed) == 0 {
		return nil, nil
	}
	top, err := schema.ParseTopLevelEnvelope(trimmed)
	if err != nil {
		return nil, fmt.Errorf("legacy(%s): parsing canonical JSON object: %w", version, err)
	}

	updates := make(map[string]json.RawMessage)
	deletes := make(map[string]struct{})

	if rawUCP, ok := top["ucp"]; ok && isNonNull(rawUCP) {
		downUCP, changed, err := downconvertUCPBlock(version, rawUCP)
		if err != nil {
			return nil, fmt.Errorf("legacy(%s): down-converting ucp block: %w", version, err)
		}
		if changed {
			updates["ucp"] = downUCP
		}
	}

	if version == Version20260408 || version == Version20260123 {
		if rawKeys, hasKeys := top["keys"]; hasKeys && isNonNull(rawKeys) {
			if _, hasSigningKeys := top["signing_keys"]; !hasSigningKeys {
				sigKeys, err := filterSigningKeys(rawKeys)
				if err != nil {
					return nil, fmt.Errorf("legacy(%s): filtering signing_keys: %w", version, err)
				}
				if len(sigKeys) > 0 {
					updates["signing_keys"] = sigKeys
				}
			}
		}
	}

	if version == Version20260111 {
		if rawKeys, hasKeys := top["keys"]; hasKeys && isNonNull(rawKeys) {
			if _, hasSigningKeys := top["signing_keys"]; !hasSigningKeys {
				updates["signing_keys"] = rawKeys
				deletes["keys"] = struct{}{}
			}
		}
		if rawItems, ok := top["line_items"]; ok && isNonNull(rawItems) {
			downItems, changed, err := downconvertLineItems20260111(rawItems)
			if err != nil {
				return nil, fmt.Errorf("legacy(%s): down-converting line_items: %w", version, err)
			}
			if changed {
				updates["line_items"] = downItems
			}
		}
	}

	if rawMsgs, hasMsgs := top["messages"]; hasMsgs && isNonNull(rawMsgs) {
		downMsgs, changed, err := downconvertMessages(rawMsgs)
		if err != nil {
			return nil, fmt.Errorf("legacy(%s): down-converting messages: %w", version, err)
		}
		if changed {
			updates["messages"] = downMsgs
		}
	}

	if len(updates) == 0 && len(deletes) == 0 {
		return slices.Clone(trimmed), nil
	}
	return applyTopLevelEdits(trimmed, updates, deletes)
}

func normalizeUCPBlock(raw json.RawMessage) (json.RawMessage, bool, error) {
	obj, err := schema.ParseTopLevelEnvelope(raw)
	if err != nil {
		return nil, false, err
	}
	updates := make(map[string]json.RawMessage)

	if rawCaps, ok := obj["capabilities"]; ok && isNonNull(rawCaps) {
		normCaps, changed, err := normalizeCapabilities(rawCaps)
		if err != nil {
			return nil, false, err
		}
		if changed {
			updates["capabilities"] = normCaps
		}
	}
	if rawPH, ok := obj["payment_handlers"]; ok && isNonNull(rawPH) {
		normPH, changed, err := normalizePaymentHandlers(rawPH)
		if err != nil {
			return nil, false, err
		}
		if changed {
			updates["payment_handlers"] = normPH
		}
	}
	if rawSvcs, ok := obj["services"]; ok && isNonNull(rawSvcs) {
		normSvcs, changed, err := normalizeServices(rawSvcs)
		if err != nil {
			return nil, false, err
		}
		if changed {
			updates["services"] = normSvcs
		}
	}

	if len(updates) == 0 {
		return raw, false, nil
	}
	out, err := schema.SpliceTopLevelFields(raw, updates)
	if err != nil {
		return nil, false, err
	}
	return out, true, nil
}

func normalizeCapabilities(raw json.RawMessage) (json.RawMessage, bool, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return raw, false, nil
	}
	switch trimmed[0] {
	case '[':
		var list []json.RawMessage
		if err := json.Unmarshal(trimmed, &list); err != nil {
			return nil, false, err
		}
		out := make(map[string][]json.RawMessage, len(list))
		for _, elem := range list {
			itemObj, err := schema.ParseTopLevelEnvelope(elem)
			if err != nil {
				return nil, false, err
			}
			name := strings.ToLower(strings.TrimSpace(decodeJSONString(itemObj["name"])))
			if name == "" {
				continue
			}
			itemUpdates := make(map[string]json.RawMessage)
			itemDeletes := map[string]struct{}{"name": {}}
			if rawExt, hasExt := itemObj["extends"]; hasExt && isNonNull(rawExt) {
				if normExt, extChanged, err := normalizeExtends(rawExt); err != nil {
					return nil, false, err
				} else if extChanged {
					itemUpdates["extends"] = normExt
				}
			}
			cleaned, err := applyTopLevelEdits(elem, itemUpdates, itemDeletes)
			if err != nil {
				return nil, false, err
			}
			out[name] = append(out[name], cleaned)
		}
		b, err := marshalSortedMapOfSlices(out)
		return b, true, err

	case '{':
		m, err := schema.ParseTopLevelEnvelope(trimmed)
		if err != nil {
			return nil, false, err
		}
		changed := false
		out := make(map[string][]json.RawMessage, len(m))
		for _, k := range slices.Sorted(maps.Keys(m)) {
			lowerK := strings.ToLower(strings.TrimSpace(k))
			if lowerK != k {
				changed = true
			}
			val := bytes.TrimSpace(m[k])
			if len(val) == 0 || bytes.Equal(val, []byte("null")) {
				continue
			}
			var entries []json.RawMessage
			switch val[0] {
			case '[':
				if err := json.Unmarshal(val, &entries); err != nil {
					return nil, false, err
				}
			case '{':
				entries = []json.RawMessage{val}
				changed = true
			default:
				return nil, false, fmt.Errorf("unexpected capabilities[%q] JSON value", k)
			}
			for _, elem := range entries {
				itemObj, err := schema.ParseTopLevelEnvelope(elem)
				if err != nil {
					return nil, false, err
				}
				itemUpdates := make(map[string]json.RawMessage)
				itemDeletes := make(map[string]struct{})
				if _, hasName := itemObj["name"]; hasName {
					itemDeletes["name"] = struct{}{}
					changed = true
				}
				if rawExt, hasExt := itemObj["extends"]; hasExt && isNonNull(rawExt) {
					if normExt, extChanged, err := normalizeExtends(rawExt); err != nil {
						return nil, false, err
					} else if extChanged {
						itemUpdates["extends"] = normExt
						changed = true
					}
				}
				if len(itemUpdates) > 0 || len(itemDeletes) > 0 {
					elem, err = applyTopLevelEdits(elem, itemUpdates, itemDeletes)
					if err != nil {
						return nil, false, err
					}
				}
				out[lowerK] = append(out[lowerK], elem)
			}
		}
		if !changed {
			return raw, false, nil
		}
		b, err := marshalSortedMapOfSlices(out)
		return b, true, err

	default:
		return raw, false, nil
	}
}

func normalizeExtends(raw json.RawMessage) (json.RawMessage, bool, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return raw, false, nil
	}
	if trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(trimmed, &s); err != nil {
			return nil, false, err
		}
		b, err := json.Marshal([]string{strings.ToLower(strings.TrimSpace(s))})
		return b, true, err
	}
	if trimmed[0] == '[' {
		var arr []string
		if err := json.Unmarshal(trimmed, &arr); err != nil {
			return raw, false, nil
		}
		changed := false
		for i := range arr {
			lower := strings.ToLower(strings.TrimSpace(arr[i]))
			if lower != arr[i] {
				arr[i] = lower
				changed = true
			}
		}
		if !changed {
			return raw, false, nil
		}
		b, err := json.Marshal(arr)
		return b, true, err
	}
	return raw, false, nil
}

func normalizePaymentHandlers(raw json.RawMessage) (json.RawMessage, bool, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return raw, false, nil
	}
	switch trimmed[0] {
	case '[':
		var list []json.RawMessage
		if err := json.Unmarshal(trimmed, &list); err != nil {
			return nil, false, err
		}
		out := make(map[string][]json.RawMessage, len(list))
		for _, elem := range list {
			itemObj, err := schema.ParseTopLevelEnvelope(elem)
			if err != nil {
				return nil, false, err
			}
			name := strings.ToLower(strings.TrimSpace(decodeJSONString(itemObj["name"])))
			id := strings.TrimSpace(decodeJSONString(itemObj["id"]))
			if name == "" {
				name = strings.ToLower(id)
			}
			if name == "" {
				continue
			}
			itemDeletes := map[string]struct{}{"name": {}}
			itemUpdates := make(map[string]json.RawMessage)
			if id == "" {
				idBytes, _ := json.Marshal(name)
				itemUpdates["id"] = idBytes
			}
			applyPaymentHandlerAvailableInstruments(itemObj, itemUpdates, itemDeletes)
			cleaned, err := applyTopLevelEdits(elem, itemUpdates, itemDeletes)
			if err != nil {
				return nil, false, err
			}
			out[name] = append(out[name], cleaned)
		}
		b, err := marshalSortedMapOfSlices(out)
		return b, true, err

	case '{':
		m, err := schema.ParseTopLevelEnvelope(trimmed)
		if err != nil {
			return nil, false, err
		}
		changed := false
		out := make(map[string][]json.RawMessage, len(m))
		for _, k := range slices.Sorted(maps.Keys(m)) {
			lowerK := strings.ToLower(strings.TrimSpace(k))
			if lowerK != k {
				changed = true
			}
			val := bytes.TrimSpace(m[k])
			if len(val) == 0 || bytes.Equal(val, []byte("null")) {
				continue
			}
			var entries []json.RawMessage
			switch val[0] {
			case '[':
				if err := json.Unmarshal(val, &entries); err != nil {
					return nil, false, err
				}
			case '{':
				entries = []json.RawMessage{val}
				changed = true
			default:
				continue
			}
			for _, elem := range entries {
				itemObj, err := schema.ParseTopLevelEnvelope(elem)
				if err != nil {
					out[lowerK] = append(out[lowerK], elem)
					continue
				}
				itemUpdates := make(map[string]json.RawMessage)
				itemDeletes := make(map[string]struct{})
				if applyPaymentHandlerAvailableInstruments(itemObj, itemUpdates, itemDeletes) {
					elem, err = applyTopLevelEdits(elem, itemUpdates, itemDeletes)
					if err != nil {
						return nil, false, err
					}
					changed = true
				}
				out[lowerK] = append(out[lowerK], elem)
			}
		}
		if !changed {
			return raw, false, nil
		}
		b, err := marshalSortedMapOfSlices(out)
		return b, true, err

	default:
		return raw, false, nil
	}
}

func normalizeServices(raw json.RawMessage) (json.RawMessage, bool, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return raw, false, nil
	}
	m, err := schema.ParseTopLevelEnvelope(trimmed)
	if err != nil {
		return nil, false, err
	}
	changed := false
	out := make(map[string][]json.RawMessage, len(m))
	for _, k := range slices.Sorted(maps.Keys(m)) {
		lowerK := strings.ToLower(strings.TrimSpace(k))
		if lowerK != k {
			changed = true
		}
		val := bytes.TrimSpace(m[k])
		if len(val) == 0 || bytes.Equal(val, []byte("null")) {
			continue
		}
		if val[0] == '[' {
			var entries []json.RawMessage
			if err := json.Unmarshal(val, &entries); err != nil {
				return nil, false, err
			}
			out[lowerK] = append(out[lowerK], entries...)
			continue
		}
		if val[0] != '{' {
			continue
		}
		// Legacy 2026-01-11 service object shape: {"version": "...", "spec": "...", "rest": {"endpoint": "...", "schema": "..."}, "mcp": {...}}
		svcObj, err := schema.ParseTopLevelEnvelope(val)
		if err != nil {
			return nil, false, err
		}
		ver := decodeJSONString(svcObj["version"])
		specURL := decodeJSONString(svcObj["spec"])
		var bindings []json.RawMessage
		for _, trName := range []string{"rest", "mcp", "a2a", "embedded"} {
			rawTr, hasTr := svcObj[trName]
			if !hasTr || !isNonNull(rawTr) {
				continue
			}
			trObj, err := schema.ParseTopLevelEnvelope(rawTr)
			if err != nil {
				continue
			}
			binding := schema.ServiceBinding{
				Version:     ver,
				Spec:        specURL,
				Transport:   trName,
				Schema:      decodeJSONString(trObj["schema"]),
				Endpoint:    decodeJSONString(trObj["endpoint"]),
				ContinueURL: decodeJSONString(trObj["continue_url"]),
			}
			if rawOrigins, ok := trObj["allowed_origins"]; ok && isNonNull(rawOrigins) {
				_ = json.Unmarshal(rawOrigins, &binding.AllowedOrigins)
			}
			if rawCfg, ok := trObj["config"]; ok && isNonNull(rawCfg) {
				binding.Config = rawCfg
			}
			b, err := json.Marshal(binding)
			if err != nil {
				return nil, false, err
			}
			bindings = append(bindings, b)
		}
		if len(bindings) > 0 {
			out[lowerK] = bindings
			changed = true
		} else {
			out[lowerK] = []json.RawMessage{val}
			changed = true
		}
	}
	if !changed {
		return raw, false, nil
	}
	b, err := marshalSortedMapOfSlices(out)
	return b, true, err
}

func normalizeLineItems(raw json.RawMessage) (json.RawMessage, bool, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '[' {
		return raw, false, nil
	}
	var items []json.RawMessage
	if err := json.Unmarshal(trimmed, &items); err != nil {
		return nil, false, err
	}
	changed := false
	out := make([]json.RawMessage, len(items))
	for i, elem := range items {
		normElem, elemChanged, err := normalizeSingleLineItem(elem)
		if err != nil {
			return nil, false, err
		}
		if elemChanged {
			changed = true
		}
		out[i] = normElem
	}
	if !changed {
		return raw, false, nil
	}
	b, err := json.Marshal(out)
	return b, true, err
}

func normalizeSingleLineItem(raw json.RawMessage) (json.RawMessage, bool, error) {
	obj, err := schema.ParseTopLevelEnvelope(raw)
	if err != nil {
		return raw, false, nil
	}

	rawItem, hasItem := obj["item"]
	hasFlat := hasNonNull(obj, "item_id") || hasNonNull(obj, "sku") ||
		hasNonNull(obj, "title") || hasNonNull(obj, "price") ||
		hasNonNull(obj, "unit_price") || hasNonNull(obj, "image_url")
	if !hasFlat {
		return raw, false, nil
	}

	var itemFields map[string]json.RawMessage
	if hasItem && isNonNull(rawItem) {
		parsed, err := schema.ParseTopLevelEnvelope(rawItem)
		if err != nil {
			return nil, false, err
		}
		itemFields = parsed
	} else {
		itemFields = make(map[string]json.RawMessage, 4)
	}

	deletes := make(map[string]struct{}, 6)
	if !hasNonNull(itemFields, "id") {
		if v, ok := obj["item_id"]; ok && isNonNull(v) {
			itemFields["id"] = v
			deletes["item_id"] = struct{}{}
		} else if v, ok := obj["sku"]; ok && isNonNull(v) {
			itemFields["id"] = v
			deletes["sku"] = struct{}{}
		}
	} else {
		if hasNonNull(obj, "item_id") {
			deletes["item_id"] = struct{}{}
		}
		if hasNonNull(obj, "sku") {
			deletes["sku"] = struct{}{}
		}
	}
	if !hasNonNull(itemFields, "title") {
		if v, ok := obj["title"]; ok && isNonNull(v) {
			itemFields["title"] = v
			deletes["title"] = struct{}{}
		}
	} else if hasNonNull(obj, "title") {
		deletes["title"] = struct{}{}
	}
	if !hasNonNull(itemFields, "price") {
		if v, ok := obj["price"]; ok && isNonNull(v) {
			itemFields["price"] = v
			deletes["price"] = struct{}{}
		} else if v, ok := obj["unit_price"]; ok && isNonNull(v) {
			itemFields["price"] = v
			deletes["unit_price"] = struct{}{}
		}
	} else {
		if hasNonNull(obj, "price") {
			deletes["price"] = struct{}{}
		}
		if hasNonNull(obj, "unit_price") {
			deletes["unit_price"] = struct{}{}
		}
	}
	if !hasNonNull(itemFields, "image_url") {
		if v, ok := obj["image_url"]; ok && isNonNull(v) {
			itemFields["image_url"] = v
			deletes["image_url"] = struct{}{}
		}
	} else if hasNonNull(obj, "image_url") {
		deletes["image_url"] = struct{}{}
	}

	itemBytes, err := marshalSortedRawMap(itemFields)
	if err != nil {
		return nil, false, err
	}
	edited, err := applyTopLevelEdits(raw, map[string]json.RawMessage{"item": itemBytes}, deletes)
	if err != nil {
		return nil, false, err
	}
	return edited, true, nil
}

func normalizeBuyer(raw json.RawMessage) (json.RawMessage, bool, error) {
	obj, err := schema.ParseTopLevelEnvelope(raw)
	if err != nil {
		return raw, false, nil
	}
	updates := make(map[string]json.RawMessage)
	deletes := make(map[string]struct{})

	if v, ok := obj["phone"]; ok && isNonNull(v) && !hasNonNull(obj, "phone_number") {
		updates["phone_number"] = v
		deletes["phone"] = struct{}{}
	}
	if fullName := strings.TrimSpace(decodeJSONString(obj["full_name"])); fullName != "" &&
		!hasNonNull(obj, "first_name") && !hasNonNull(obj, "last_name") {
		first, last, hasLast := strings.Cut(fullName, " ")
		if b, err := json.Marshal(strings.TrimSpace(first)); err == nil {
			updates["first_name"] = b
		}
		if hasLast && strings.TrimSpace(last) != "" {
			if b, err := json.Marshal(strings.TrimSpace(last)); err == nil {
				updates["last_name"] = b
			}
		}
		deletes["full_name"] = struct{}{}
	}

	if len(updates) == 0 && len(deletes) == 0 {
		return raw, false, nil
	}
	out, err := applyTopLevelEdits(raw, updates, deletes)
	return out, true, err
}

func normalizeFulfillment(raw json.RawMessage) (json.RawMessage, bool, error) {
	obj, err := schema.ParseTopLevelEnvelope(raw)
	if err != nil {
		return raw, false, nil
	}
	updates := make(map[string]json.RawMessage)
	deletes := make(map[string]struct{})

	if v, ok := obj["shipping_address"]; ok && isNonNull(v) && !hasNonNull(obj, "destination") {
		if normAddr, _, err := normalizePostalAddress(v); err == nil {
			updates["destination"] = normAddr
		} else {
			updates["destination"] = v
		}
		deletes["shipping_address"] = struct{}{}
	} else if v, ok := obj["destination"]; ok && isNonNull(v) {
		if normAddr, addrChanged, err := normalizePostalAddress(v); err == nil && addrChanged {
			updates["destination"] = normAddr
		}
	}

	if rawMethods, ok := obj["methods"]; ok && isNonNull(rawMethods) {
		var elems []json.RawMessage
		if err := json.Unmarshal(rawMethods, &elems); err == nil && len(elems) > 0 {
			hasObjMethod := false
			for _, el := range elems {
				if tr := bytes.TrimSpace(el); len(tr) > 0 && tr[0] == '{' {
					hasObjMethod = true
					break
				}
			}
			if hasObjMethod {
				methodNames := make([]string, 0, len(elems))
				for _, el := range elems {
					tr := bytes.TrimSpace(el)
					if len(tr) == 0 {
						continue
					}
					if tr[0] == '"' {
						var s string
						if err := json.Unmarshal(tr, &s); err == nil && s != "" {
							methodNames = append(methodNames, s)
						}
						continue
					}
					mObj, err := schema.ParseTopLevelEnvelope(tr)
					if err != nil {
						continue
					}
					if t := decodeJSONString(mObj["type"]); t != "" {
						methodNames = append(methodNames, t)
					}
					if v, ok := mObj["selected_option_id"]; ok && isNonNull(v) && !hasNonNull(obj, "selected_option_id") {
						updates["selected_option_id"] = v
					}
					if v, ok := mObj["options"]; ok && isNonNull(v) && !hasNonNull(obj, "options") {
						updates["options"] = v
					}
					if v, ok := mObj["destination"]; ok && isNonNull(v) && !hasNonNull(obj, "destination") {
						if _, already := updates["destination"]; !already {
							if normAddr, _, err := normalizePostalAddress(v); err == nil {
								updates["destination"] = normAddr
							} else {
								updates["destination"] = v
							}
						}
					}
					if !hasNonNull(obj, "destination") {
						if _, already := updates["destination"]; !already {
							if rawDests, ok := mObj["destinations"]; ok && isNonNull(rawDests) {
								if picked, found := pickSelectedDestination(rawDests, decodeJSONString(mObj["selected_destination_id"])); found {
									if normAddr, _, err := normalizePostalAddress(picked); err == nil {
										updates["destination"] = normAddr
									} else {
										updates["destination"] = picked
									}
								}
							}
						}
					}
					if v, ok := mObj["location_id"]; ok && isNonNull(v) && !hasNonNull(obj, "location_id") {
						updates["location_id"] = v
					}
					if rawGroups, ok := mObj["groups"]; ok && isNonNull(rawGroups) {
						var groups []json.RawMessage
						if err := json.Unmarshal(rawGroups, &groups); err == nil {
							for _, g := range groups {
								gObj, gErr := schema.ParseTopLevelEnvelope(g)
								if gErr != nil {
									continue
								}
								if v, ok := gObj["selected_option_id"]; ok && isNonNull(v) && !hasNonNull(obj, "selected_option_id") {
									if _, already := updates["selected_option_id"]; !already {
										updates["selected_option_id"] = v
									}
								}
								if v, ok := gObj["options"]; ok && isNonNull(v) && !hasNonNull(obj, "options") {
									if _, already := updates["options"]; !already {
										updates["options"] = v
									}
								}
							}
						}
					}
				}
				if b, err := json.Marshal(methodNames); err == nil {
					updates["methods"] = b
				}
			}
		}
	}

	if len(updates) == 0 && len(deletes) == 0 {
		return raw, false, nil
	}
	out, err := applyTopLevelEdits(raw, updates, deletes)
	return out, true, err
}

func normalizePaymentInstrument(raw json.RawMessage) (json.RawMessage, bool, error) {
	obj, err := schema.ParseTopLevelEnvelope(raw)
	if err != nil {
		return raw, false, nil
	}
	v, hasHandler := obj["handler"]
	if !hasHandler || !isNonNull(v) || hasNonNull(obj, "handler_id") {
		return raw, false, nil
	}
	out, err := applyTopLevelEdits(raw, map[string]json.RawMessage{"handler_id": v}, map[string]struct{}{"handler": {}})
	return out, true, err
}

func normalizePaymentBlock(raw json.RawMessage) (json.RawMessage, bool, error) {
	obj, err := schema.ParseTopLevelEnvelope(raw)
	if err != nil {
		return raw, false, nil
	}
	updates := make(map[string]json.RawMessage)

	if rawInstrs, ok := obj["instruments"]; ok && isNonNull(rawInstrs) {
		var list []json.RawMessage
		if err := json.Unmarshal(rawInstrs, &list); err == nil {
			changed := false
			for i, el := range list {
				normEl, elChanged, err := normalizePaymentInstrument(el)
				if err != nil {
					return nil, false, err
				}
				if elChanged {
					list[i] = normEl
					changed = true
				}
			}
			if changed {
				b, err := json.Marshal(list)
				if err != nil {
					return nil, false, err
				}
				updates["instruments"] = b
			}
		}
	}
	if rawHandlers, ok := obj["handlers"]; ok && isNonNull(rawHandlers) {
		var list []json.RawMessage
		if err := json.Unmarshal(rawHandlers, &list); err == nil {
			changed := false
			for i, el := range list {
				hObj, hErr := schema.ParseTopLevelEnvelope(el)
				if hErr != nil {
					continue
				}
				if hid, hasHID := hObj["handler_id"]; hasHID && isNonNull(hid) && !hasNonNull(hObj, "id") {
					edited, eErr := applyTopLevelEdits(el, map[string]json.RawMessage{"id": hid}, map[string]struct{}{"handler_id": {}})
					if eErr != nil {
						return nil, false, eErr
					}
					list[i] = edited
					changed = true
				}
			}
			if changed {
				b, err := json.Marshal(list)
				if err != nil {
					return nil, false, err
				}
				updates["handlers"] = b
			}
		}
	}

	if len(updates) == 0 {
		return raw, false, nil
	}
	out, err := schema.SpliceTopLevelFields(raw, updates)
	return out, true, err
}

func normalizeTotals(raw json.RawMessage) (json.RawMessage, bool, error) {
	var list []json.RawMessage
	if err := json.Unmarshal(raw, &list); err != nil {
		return raw, false, nil
	}
	changed := false
	for i, el := range list {
		tObj, err := schema.ParseTopLevelEnvelope(el)
		if err != nil {
			continue
		}
		if decodeJSONString(tObj["type"]) == "shipping" {
			edited, err := schema.SpliceTopLevelFields(el, map[string]json.RawMessage{"type": json.RawMessage(`"fulfillment"`)})
			if err != nil {
				return nil, false, err
			}
			list[i] = edited
			changed = true
		}
	}
	if !changed {
		return raw, false, nil
	}
	b, err := json.Marshal(list)
	return b, true, err
}

func downconvertUCPBlock(version string, raw json.RawMessage) (json.RawMessage, bool, error) {
	obj, err := schema.ParseTopLevelEnvelope(raw)
	if err != nil {
		return nil, false, err
	}
	updates := make(map[string]json.RawMessage)
	deletes := make(map[string]struct{})

	verBytes, _ := json.Marshal(version)
	if decodeJSONString(obj["version"]) != version {
		updates["version"] = verBytes
	}

	if version == Version20260408 || version == Version20260123 {
		if _, hasMapOrder := obj["map_order"]; hasMapOrder {
			deletes["map_order"] = struct{}{}
		}
		if rawCaps, ok := obj["capabilities"]; ok && isNonNull(rawCaps) {
			if tr := bytes.TrimSpace(rawCaps); len(tr) > 0 && tr[0] == '{' {
				collapsed, capsChanged, err := collapseSingleExtendsInMap(tr)
				if err != nil {
					return nil, false, err
				}
				if capsChanged {
					updates["capabilities"] = collapsed
				}
			}
		}
	}

	if version == Version20260111 {
		if _, hasMapOrder := obj["map_order"]; hasMapOrder {
			deletes["map_order"] = struct{}{}
		}
		if rawCaps, ok := obj["capabilities"]; ok && isNonNull(rawCaps) {
			if tr := bytes.TrimSpace(rawCaps); len(tr) > 0 && tr[0] == '{' {
				arrBytes, err := downconvertCapabilitiesToArray(version, tr)
				if err != nil {
					return nil, false, err
				}
				updates["capabilities"] = arrBytes
			}
		}
		if rawPH, ok := obj["payment_handlers"]; ok && isNonNull(rawPH) {
			if tr := bytes.TrimSpace(rawPH); len(tr) > 0 && tr[0] == '{' {
				arrBytes, err := downconvertPaymentHandlersToArray(version, tr)
				if err != nil {
					return nil, false, err
				}
				updates["payment_handlers"] = arrBytes
			}
		}
	}

	if len(updates) == 0 && len(deletes) == 0 {
		return raw, false, nil
	}
	out, err := applyTopLevelEdits(raw, updates, deletes)
	return out, true, err
}

func downconvertCapabilitiesToArray(version string, rawMap []byte) (json.RawMessage, error) {
	m, err := schema.ParseTopLevelEnvelope(rawMap)
	if err != nil {
		return nil, err
	}
	verBytes, _ := json.Marshal(version)
	var out []json.RawMessage
	for _, name := range slices.Sorted(maps.Keys(m)) {
		val := bytes.TrimSpace(m[name])
		if len(val) == 0 || bytes.Equal(val, []byte("null")) {
			continue
		}
		var entries []json.RawMessage
		switch val[0] {
		case '[':
			if err := json.Unmarshal(val, &entries); err != nil {
				return nil, err
			}
		case '{':
			entries = []json.RawMessage{val}
		}
		nameBytes, _ := json.Marshal(name)
		for _, elem := range entries {
			itemObj, err := schema.ParseTopLevelEnvelope(elem)
			if err != nil {
				return nil, err
			}
			itemUpdates := map[string]json.RawMessage{
				"name": nameBytes,
			}
			if !hasNonNull(itemObj, "version") {
				itemUpdates["version"] = verBytes
			}
			if rawExt, ok := itemObj["extends"]; ok && isNonNull(rawExt) {
				var exts []string
				if err := json.Unmarshal(rawExt, &exts); err == nil && len(exts) == 1 {
					singleExt, _ := json.Marshal(exts[0])
					itemUpdates["extends"] = singleExt
				}
			}
			spliced, err := schema.SpliceTopLevelFields(elem, itemUpdates)
			if err != nil {
				return nil, err
			}
			out = append(out, spliced)
		}
	}
	if out == nil {
		out = []json.RawMessage{}
	}
	return json.Marshal(out)
}

func downconvertPaymentHandlersToArray(version string, rawMap []byte) (json.RawMessage, error) {
	m, err := schema.ParseTopLevelEnvelope(rawMap)
	if err != nil {
		return nil, err
	}
	verBytes, _ := json.Marshal(version)
	var out []json.RawMessage
	for _, name := range slices.Sorted(maps.Keys(m)) {
		val := bytes.TrimSpace(m[name])
		if len(val) == 0 || bytes.Equal(val, []byte("null")) {
			continue
		}
		var entries []json.RawMessage
		switch val[0] {
		case '[':
			if err := json.Unmarshal(val, &entries); err != nil {
				return nil, err
			}
		case '{':
			entries = []json.RawMessage{val}
		}
		nameBytes, _ := json.Marshal(name)
		for _, elem := range entries {
			itemObj, err := schema.ParseTopLevelEnvelope(elem)
			if err != nil {
				return nil, err
			}
			itemUpdates := map[string]json.RawMessage{
				"name": nameBytes,
			}
			if !hasNonNull(itemObj, "version") {
				itemUpdates["version"] = verBytes
			}
			spliced, err := schema.SpliceTopLevelFields(elem, itemUpdates)
			if err != nil {
				return nil, err
			}
			out = append(out, spliced)
		}
	}
	if out == nil {
		out = []json.RawMessage{}
	}
	return json.Marshal(out)
}

func downconvertLineItems20260111(raw json.RawMessage) (json.RawMessage, bool, error) {
	var items []json.RawMessage
	if err := json.Unmarshal(raw, &items); err != nil {
		return raw, false, nil
	}
	changed := false
	out := make([]json.RawMessage, len(items))
	for i, el := range items {
		obj, err := schema.ParseTopLevelEnvelope(el)
		if err != nil {
			out[i] = el
			continue
		}
		rawItem, hasItem := obj["item"]
		if !hasItem || !isNonNull(rawItem) {
			out[i] = el
			continue
		}
		itemObj, err := schema.ParseTopLevelEnvelope(rawItem)
		if err != nil {
			out[i] = el
			continue
		}
		updates := make(map[string]json.RawMessage, 4)
		if v, ok := itemObj["id"]; ok && isNonNull(v) {
			updates["item_id"] = v
		}
		if v, ok := itemObj["title"]; ok && isNonNull(v) {
			updates["title"] = v
		}
		if v, ok := itemObj["price"]; ok && isNonNull(v) {
			updates["unit_price"] = v
		}
		if v, ok := itemObj["image_url"]; ok && isNonNull(v) {
			updates["image_url"] = v
		}
		edited, err := applyTopLevelEdits(el, updates, map[string]struct{}{"item": {}})
		if err != nil {
			return nil, false, err
		}
		out[i] = edited
		changed = true
	}
	if !changed {
		return raw, false, nil
	}
	b, err := json.Marshal(out)
	return b, true, err
}

func applyTopLevelEdits(raw []byte, updates map[string]json.RawMessage, deletes map[string]struct{}) ([]byte, error) {
	if len(deletes) == 0 {
		if len(updates) == 0 {
			return slices.Clone(raw), nil
		}
		return schema.SpliceTopLevelFields(raw, updates)
	}

	// Preserve existing key order and untouched raw byte formatting while
	// removing deleted keys and applying updates.
	dec := json.NewDecoder(bytes.NewReader(raw))
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '{' {
		return nil, errors.New("legacy: expected top-level JSON object")
	}

	type kv struct {
		key string
		val json.RawMessage
	}
	var ordered []kv
	seen := make(map[string]struct{})
	for dec.More() {
		ktok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		k, ok := ktok.(string)
		if !ok {
			return nil, errors.New("legacy: expected string object key")
		}
		var v json.RawMessage
		if err := dec.Decode(&v); err != nil {
			return nil, err
		}
		if _, del := deletes[k]; del {
			continue
		}
		if upd, hasUpd := updates[k]; hasUpd {
			v = upd
		}
		seen[k] = struct{}{}
		ordered = append(ordered, kv{key: k, val: v})
	}
	for _, k := range slices.Sorted(maps.Keys(updates)) {
		if _, already := seen[k]; already {
			continue
		}
		if _, del := deletes[k]; del {
			continue
		}
		ordered = append(ordered, kv{key: k, val: updates[k]})
	}

	var buf bytes.Buffer
	buf.WriteByte('{')
	for i, item := range ordered {
		if i > 0 {
			buf.WriteByte(',')
		}
		kb, err := json.Marshal(item.key)
		if err != nil {
			return nil, err
		}
		buf.Write(kb)
		buf.WriteByte(':')
		buf.Write(bytes.TrimSpace(item.val))
	}
	buf.WriteByte('}')
	return buf.Bytes(), nil
}

func marshalSortedRawMap(m map[string]json.RawMessage) (json.RawMessage, error) {
	var buf bytes.Buffer
	buf.WriteByte('{')
	for i, k := range slices.Sorted(maps.Keys(m)) {
		if i > 0 {
			buf.WriteByte(',')
		}
		kb, err := json.Marshal(k)
		if err != nil {
			return nil, err
		}
		buf.Write(kb)
		buf.WriteByte(':')
		buf.Write(bytes.TrimSpace(m[k]))
	}
	buf.WriteByte('}')
	return buf.Bytes(), nil
}

func marshalSortedMapOfSlices(m map[string][]json.RawMessage) (json.RawMessage, error) {
	var buf bytes.Buffer
	buf.WriteByte('{')
	for i, k := range slices.Sorted(maps.Keys(m)) {
		if i > 0 {
			buf.WriteByte(',')
		}
		kb, err := json.Marshal(k)
		if err != nil {
			return nil, err
		}
		buf.Write(kb)
		buf.WriteByte(':')
		arrBytes, err := json.Marshal(m[k])
		if err != nil {
			return nil, err
		}
		buf.Write(arrBytes)
	}
	buf.WriteByte('}')
	return buf.Bytes(), nil
}

func isNonNull(raw json.RawMessage) bool {
	tr := bytes.TrimSpace(raw)
	return len(tr) > 0 && !bytes.Equal(tr, []byte("null"))
}

func hasNonNull(m map[string]json.RawMessage, k string) bool {
	v, ok := m[k]
	return ok && isNonNull(v)
}

func decodeJSONString(raw json.RawMessage) string {
	if !isNonNull(raw) {
		return ""
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return ""
	}
	return s
}

func mergeSigningKeysIntoKeys(rawKeys, rawSigningKeys json.RawMessage) (json.RawMessage, bool, error) {
	var keys []json.RawMessage
	if err := json.Unmarshal(bytes.TrimSpace(rawKeys), &keys); err != nil {
		return nil, false, err
	}
	var sigKeys []json.RawMessage
	if err := json.Unmarshal(bytes.TrimSpace(rawSigningKeys), &sigKeys); err != nil {
		return nil, false, err
	}
	seenKids := make(map[string]struct{}, len(keys))
	seenRaw := make(map[string]struct{}, len(keys))
	for _, k := range keys {
		trimmed := string(bytes.TrimSpace(k))
		seenRaw[trimmed] = struct{}{}
		if obj, err := schema.ParseTopLevelEnvelope(k); err == nil {
			if kid := decodeJSONString(obj["kid"]); kid != "" {
				seenKids[kid] = struct{}{}
			}
		}
	}
	merged := false
	for _, sk := range sigKeys {
		trimmed := string(bytes.TrimSpace(sk))
		var kid string
		if obj, err := schema.ParseTopLevelEnvelope(sk); err == nil {
			kid = decodeJSONString(obj["kid"])
		}
		if kid != "" {
			if _, exists := seenKids[kid]; exists {
				continue
			}
			seenKids[kid] = struct{}{}
		} else {
			if _, exists := seenRaw[trimmed]; exists {
				continue
			}
		}
		seenRaw[trimmed] = struct{}{}
		keys = append(keys, sk)
		merged = true
	}
	if !merged {
		return rawKeys, false, nil
	}
	b, err := json.Marshal(keys)
	return b, true, err
}

func filterSigningKeys(rawKeys json.RawMessage) (json.RawMessage, error) {
	var keys []json.RawMessage
	if err := json.Unmarshal(bytes.TrimSpace(rawKeys), &keys); err != nil {
		return nil, err
	}
	var out []json.RawMessage
	for _, k := range keys {
		obj, err := schema.ParseTopLevelEnvelope(k)
		if err != nil {
			continue
		}
		use := decodeJSONString(obj["use"])
		if use != "" && use != "sig" {
			continue
		}
		out = append(out, k)
	}
	if len(out) == 0 {
		return nil, nil
	}
	return json.Marshal(out)
}

func applyPaymentHandlerAvailableInstruments(itemObj map[string]json.RawMessage, itemUpdates map[string]json.RawMessage, itemDeletes map[string]struct{}) bool {
	rawAI, hasAI := itemObj["available_instruments"]
	if !hasAI {
		return false
	}
	itemDeletes["available_instruments"] = struct{}{}
	if !isNonNull(rawAI) {
		return true
	}
	rawCfg, hasCfg := itemObj["config"]
	if !hasCfg || !isNonNull(rawCfg) {
		if b, err := marshalSortedRawMap(map[string]json.RawMessage{"available_instruments": rawAI}); err == nil {
			itemUpdates["config"] = b
		}
		return true
	}
	trimmedCfg := bytes.TrimSpace(rawCfg)
	if len(trimmedCfg) > 0 && trimmedCfg[0] == '{' {
		cfgObj, err := schema.ParseTopLevelEnvelope(trimmedCfg)
		if err == nil {
			if _, exists := cfgObj["available_instruments"]; !exists {
				if spliced, sErr := schema.SpliceTopLevelFields(trimmedCfg, map[string]json.RawMessage{"available_instruments": rawAI}); sErr == nil {
					itemUpdates["config"] = spliced
				}
			}
		}
	}
	return true
}

func pickSelectedDestination(rawDests json.RawMessage, selectedID string) (json.RawMessage, bool) {
	var dests []json.RawMessage
	if err := json.Unmarshal(bytes.TrimSpace(rawDests), &dests); err != nil || len(dests) == 0 {
		return nil, false
	}
	if selectedID != "" {
		for _, d := range dests {
			obj, err := schema.ParseTopLevelEnvelope(d)
			if err != nil {
				continue
			}
			if decodeJSONString(obj["id"]) == selectedID {
				return d, true
			}
		}
	}
	return dests[0], true
}

var canonicalPostalAddressKeys = map[string]struct{}{
	"street_address": {},
	"locality":       {},
	"region":         {},
	"postal_code":    {},
	"country":        {},
}

func normalizePostalAddress(raw json.RawMessage) (json.RawMessage, bool, error) {
	obj, err := schema.ParseTopLevelEnvelope(raw)
	if err != nil {
		return raw, false, err
	}
	changed := false
	out := make(map[string]json.RawMessage, len(canonicalPostalAddressKeys))
	for k, v := range obj {
		if _, ok := canonicalPostalAddressKeys[k]; ok {
			out[k] = v
			continue
		}
		changed = true
		switch k {
		case "address_country":
			if !hasNonNull(obj, "country") && isNonNull(v) {
				out["country"] = v
			}
		case "address_locality":
			if !hasNonNull(obj, "locality") && isNonNull(v) {
				out["locality"] = v
			}
		case "address_region":
			if !hasNonNull(obj, "region") && isNonNull(v) {
				out["region"] = v
			}
		}
	}
	if !changed {
		return raw, false, nil
	}
	b, err := marshalSortedRawMap(out)
	return b, true, err
}

func collapseSingleExtendsInMap(rawMap []byte) (json.RawMessage, bool, error) {
	m, err := schema.ParseTopLevelEnvelope(rawMap)
	if err != nil {
		return nil, false, err
	}
	changed := false
	out := make(map[string]json.RawMessage, len(m))
	for _, name := range slices.Sorted(maps.Keys(m)) {
		val := bytes.TrimSpace(m[name])
		if len(val) == 0 || bytes.Equal(val, []byte("null")) || val[0] != '[' {
			out[name] = val
			continue
		}
		var entries []json.RawMessage
		if err := json.Unmarshal(val, &entries); err != nil {
			return nil, false, err
		}
		entryChanged := false
		for i, elem := range entries {
			itemObj, err := schema.ParseTopLevelEnvelope(elem)
			if err != nil {
				continue
			}
			rawExt, ok := itemObj["extends"]
			if !ok || !isNonNull(rawExt) {
				continue
			}
			var exts []string
			if err := json.Unmarshal(rawExt, &exts); err == nil && len(exts) == 1 {
				singleExt, _ := json.Marshal(exts[0])
				spliced, err := schema.SpliceTopLevelFields(elem, map[string]json.RawMessage{"extends": singleExt})
				if err != nil {
					return nil, false, err
				}
				entries[i] = spliced
				entryChanged = true
			}
		}
		if entryChanged {
			b, err := json.Marshal(entries)
			if err != nil {
				return nil, false, err
			}
			out[name] = b
			changed = true
		} else {
			out[name] = val
		}
	}
	if !changed {
		return rawMap, false, nil
	}
	b, err := marshalSortedRawMap(out)
	return b, true, err
}

func normalizeMessages(raw json.RawMessage) (json.RawMessage, bool, error) {
	return renameMessageFieldInArray(raw, "content", "message")
}

func downconvertMessages(raw json.RawMessage) (json.RawMessage, bool, error) {
	return renameMessageFieldInArray(raw, "message", "content")
}

func renameMessageFieldInArray(raw json.RawMessage, fromKey, toKey string) (json.RawMessage, bool, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '[' {
		return raw, false, nil
	}
	var elems []json.RawMessage
	if err := json.Unmarshal(trimmed, &elems); err != nil {
		return nil, false, err
	}
	changed := false
	for i, elem := range elems {
		obj, err := schema.ParseTopLevelEnvelope(elem)
		if err != nil {
			continue
		}
		fromVal, hasFrom := obj[fromKey]
		if !hasFrom {
			continue
		}
		if _, hasTo := obj[toKey]; hasTo {
			continue
		}
		spliced, err := applyTopLevelEdits(elem, map[string]json.RawMessage{toKey: fromVal}, map[string]struct{}{fromKey: {}})
		if err != nil {
			return nil, false, err
		}
		elems[i] = spliced
		changed = true
	}
	if !changed {
		return raw, false, nil
	}
	out, err := json.Marshal(elems)
	return out, true, err
}
