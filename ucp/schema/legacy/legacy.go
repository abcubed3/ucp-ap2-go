// Package legacy implements deterministic [schema.VersionCodec] and
// [schema.RawVersionCodec] adapters translating down-level UCP wire formats
// ("2026-04-08", "2026-01-23", and "2026-01-11") to and from canonical UCP
// "2026-08-25" Go structs and JSON envelopes while preserving unrecognized
// extension fields.
package legacy

import (
	"bytes"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"ucp.abcubed3.dev/schema"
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
	top, err := schema.ParseOrderedTopLevelEnvelope(trimmed)
	if err != nil {
		return nil, fmt.Errorf("legacy(%s): parsing JSON object: %w", version, err)
	}

	if rawUCP, ok := top.Get("ucp"); ok && isNonNull(rawUCP) {
		normUCP, changed, err := normalizeUCPBlock(rawUCP)
		if err != nil {
			return nil, fmt.Errorf("legacy(%s): normalizing ucp block: %w", version, err)
		}
		if changed {
			top.SetRaw("ucp", normUCP)
		}
	}

	if rawSigningKeys, hasSigningKeys := top.Get("signing_keys"); hasSigningKeys {
		// Always delete top-level "signing_keys" (even when null or alongside "keys")
		// to satisfy canonical 2026-08-25 profile.schema.json.
		top.Delete("signing_keys")
		if isNonNull(rawSigningKeys) {
			if rawKeys, hasKeys := top.Get("keys"); !hasKeys || !isNonNull(rawKeys) {
				top.SetRaw("keys", rawSigningKeys)
			} else {
				mergedKeys, merged, err := mergeSigningKeysIntoKeys(rawKeys, rawSigningKeys)
				if err != nil {
					return nil, fmt.Errorf("legacy(%s): merging signing_keys into keys: %w", version, err)
				}
				if merged {
					top.SetRaw("keys", mergedKeys)
				}
			}
		}
	}

	if rawItems, ok := top.Get("line_items"); ok && isNonNull(rawItems) {
		normItems, changed, err := normalizeLineItems(rawItems)
		if err != nil {
			return nil, fmt.Errorf("legacy(%s): normalizing line_items: %w", version, err)
		}
		if changed {
			top.SetRaw("line_items", normItems)
		}
	}

	if rawBuyer, ok := top.Get("buyer"); ok && isNonNull(rawBuyer) {
		normBuyer, changed, err := normalizeBuyer(rawBuyer)
		if err != nil {
			return nil, fmt.Errorf("legacy(%s): normalizing buyer: %w", version, err)
		}
		if changed {
			top.SetRaw("buyer", normBuyer)
		}
	}

	if rawFulfillment, ok := top.Get("fulfillment"); ok && isNonNull(rawFulfillment) {
		normFulfillment, changed, err := normalizeFulfillment(rawFulfillment)
		if err != nil {
			return nil, fmt.Errorf("legacy(%s): normalizing fulfillment: %w", version, err)
		}
		if changed {
			top.SetRaw("fulfillment", normFulfillment)
		}
	}

	if rawPaymentData, ok := top.Get("payment_data"); ok && isNonNull(rawPaymentData) {
		normPD, changed, err := normalizePaymentInstrument(rawPaymentData)
		if err != nil {
			return nil, fmt.Errorf("legacy(%s): normalizing payment_data: %w", version, err)
		}
		if changed {
			top.SetRaw("payment_data", normPD)
		}
	}

	if rawPayment, ok := top.Get("payment"); ok && isNonNull(rawPayment) {
		normPay, changed, err := normalizePaymentBlock(rawPayment)
		if err != nil {
			return nil, fmt.Errorf("legacy(%s): normalizing payment: %w", version, err)
		}
		if changed {
			top.SetRaw("payment", normPay)
		}
	}

	if rawTotals, ok := top.Get("totals"); ok && isNonNull(rawTotals) {
		normTotals, changed, err := normalizeTotals(rawTotals)
		if err != nil {
			return nil, fmt.Errorf("legacy(%s): normalizing totals: %w", version, err)
		}
		if changed {
			top.SetRaw("totals", normTotals)
		}
	}

	if rawCodes, hasCodes := top.Get("discount_codes"); hasCodes && isNonNull(rawCodes) {
		if !top.Has("discounts") {
			var codes []string
			if err := json.Unmarshal(rawCodes, &codes); err == nil {
				discBytes, mErr := json.Marshal(map[string]any{"codes": codes})
				if mErr != nil {
					return nil, mErr
				}
				top.SetRaw("discounts", discBytes)
				top.Delete("discount_codes")
			}
		}
	}

	if rawMsgs, hasMsgs := top.Get("messages"); hasMsgs && isNonNull(rawMsgs) {
		normMsgs, changed, err := normalizeMessages(rawMsgs)
		if err != nil {
			return nil, fmt.Errorf("legacy(%s): normalizing messages: %w", version, err)
		}
		if changed {
			top.SetRaw("messages", normMsgs)
		}
	}

	return top.Bytes()
}

func downconvertPayload(version string, canonicalRaw []byte) ([]byte, error) {
	trimmed := bytes.TrimSpace(canonicalRaw)
	if len(trimmed) == 0 {
		return nil, nil
	}
	top, err := schema.ParseOrderedTopLevelEnvelope(trimmed)
	if err != nil {
		return nil, fmt.Errorf("legacy(%s): parsing canonical JSON object: %w", version, err)
	}

	if rawUCP, ok := top.Get("ucp"); ok && isNonNull(rawUCP) {
		downUCP, changed, err := downconvertUCPBlock(version, rawUCP)
		if err != nil {
			return nil, fmt.Errorf("legacy(%s): down-converting ucp block: %w", version, err)
		}
		if changed {
			top.SetRaw("ucp", downUCP)
		}
	}

	if version == Version20260408 || version == Version20260123 {
		if rawKeys, hasKeys := top.Get("keys"); hasKeys && isNonNull(rawKeys) {
			if !top.Has("signing_keys") {
				sigKeys, err := filterSigningKeys(rawKeys)
				if err != nil {
					return nil, fmt.Errorf("legacy(%s): filtering signing_keys: %w", version, err)
				}
				if len(sigKeys) > 0 {
					top.SetRaw("signing_keys", sigKeys)
				}
			}
		}
	}

	if version == Version20260111 {
		if rawKeys, hasKeys := top.Get("keys"); hasKeys && isNonNull(rawKeys) {
			if !top.Has("signing_keys") {
				sigKeys, err := filterSigningKeys(rawKeys)
				if err != nil {
					return nil, fmt.Errorf("legacy(%s): filtering signing_keys: %w", version, err)
				}
				if len(sigKeys) > 0 {
					top.SetRaw("signing_keys", sigKeys)
				}
				top.Delete("keys")
			}
		}
		if rawItems, ok := top.Get("line_items"); ok && isNonNull(rawItems) {
			downItems, changed, err := downconvertLineItems20260111(rawItems)
			if err != nil {
				return nil, fmt.Errorf("legacy(%s): down-converting line_items: %w", version, err)
			}
			if changed {
				top.SetRaw("line_items", downItems)
			}
		}
	}

	if rawBuyer, ok := top.Get("buyer"); ok && isNonNull(rawBuyer) {
		downBuyer, changed, err := downconvertBuyer(rawBuyer)
		if err != nil {
			return nil, fmt.Errorf("legacy(%s): down-converting buyer: %w", version, err)
		}
		if changed {
			top.SetRaw("buyer", downBuyer)
		}
	}

	if rawFulfillment, ok := top.Get("fulfillment"); ok && isNonNull(rawFulfillment) {
		downFul, changed, err := downconvertFulfillment(rawFulfillment)
		if err != nil {
			return nil, fmt.Errorf("legacy(%s): down-converting fulfillment: %w", version, err)
		}
		if changed {
			top.SetRaw("fulfillment", downFul)
		}
	}

	if rawMsgs, hasMsgs := top.Get("messages"); hasMsgs && isNonNull(rawMsgs) {
		downMsgs, changed, err := downconvertMessages(rawMsgs)
		if err != nil {
			return nil, fmt.Errorf("legacy(%s): down-converting messages: %w", version, err)
		}
		if changed {
			top.SetRaw("messages", downMsgs)
		}
	}

	return top.Bytes()
}

func normalizeUCPBlock(raw json.RawMessage) (json.RawMessage, bool, error) {
	obj, err := schema.ParseOrderedTopLevelEnvelope(raw)
	if err != nil {
		return nil, false, err
	}

	if rawCaps, ok := obj.Get("capabilities"); ok && isNonNull(rawCaps) {
		normCaps, changed, err := normalizeCapabilities(rawCaps)
		if err != nil {
			return nil, false, err
		}
		if changed {
			obj.SetRaw("capabilities", normCaps)
		}
	}
	if rawPH, ok := obj.Get("payment_handlers"); ok && isNonNull(rawPH) {
		normPH, changed, err := normalizePaymentHandlers(rawPH)
		if err != nil {
			return nil, false, err
		}
		if changed {
			obj.SetRaw("payment_handlers", normPH)
		}
	}
	if rawSvcs, ok := obj.Get("services"); ok && isNonNull(rawSvcs) {
		normSvcs, changed, err := normalizeServices(rawSvcs)
		if err != nil {
			return nil, false, err
		}
		if changed {
			obj.SetRaw("services", normSvcs)
		}
	}

	if !obj.Dirty() {
		return raw, false, nil
	}
	out, err := obj.Bytes()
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
		list, err := schema.SplitJSONArray(trimmed)
		if err != nil {
			return nil, false, err
		}
		out := make(map[string][]json.RawMessage, len(list))
		for _, elem := range list {
			itemObj, err := schema.ParseOrderedTopLevelEnvelope(elem)
			if err != nil {
				return nil, false, err
			}
			rawName, _ := itemObj.Get("name")
			name := strings.ToLower(strings.TrimSpace(decodeJSONString(rawName)))
			if name == "" {
				continue
			}
			itemObj.Delete("name")
			if rawExt, hasExt := itemObj.Get("extends"); hasExt && isNonNull(rawExt) {
				if normExt, extChanged, err := normalizeExtends(rawExt); err != nil {
					return nil, false, err
				} else if extChanged {
					itemObj.SetRaw("extends", normExt)
				}
			}
			cleaned, err := itemObj.Bytes()
			if err != nil {
				return nil, false, err
			}
			out[name] = append(out[name], cleaned)
		}
		b, err := marshalSortedMapOfSlices(out)
		return b, true, err

	case '{':
		m, err := schema.ParseOrderedTopLevelEnvelope(trimmed)
		if err != nil {
			return nil, false, err
		}
		changed := false
		out := make(map[string][]json.RawMessage, m.Len())
		for _, field := range m.Fields() {
			k := field.Key
			lowerK := strings.ToLower(strings.TrimSpace(k))
			if lowerK != k {
				changed = true
			}
			val := bytes.TrimSpace(field.RawValue)
			if len(val) == 0 || bytes.Equal(val, []byte("null")) {
				continue
			}
			var entries []json.RawMessage
			switch val[0] {
			case '[':
				entries, err = schema.SplitJSONArray(val)
				if err != nil {
					return nil, false, err
				}
			case '{':
				entries = []json.RawMessage{val}
				changed = true
			default:
				return nil, false, fmt.Errorf("unexpected capabilities[%q] JSON value", k)
			}
			for _, elem := range entries {
				itemObj, err := schema.ParseOrderedTopLevelEnvelope(elem)
				if err != nil {
					return nil, false, err
				}
				if itemObj.Delete("name") {
					changed = true
				}
				if rawExt, hasExt := itemObj.Get("extends"); hasExt && isNonNull(rawExt) {
					if normExt, extChanged, err := normalizeExtends(rawExt); err != nil {
						return nil, false, err
					} else if extChanged {
						itemObj.SetRaw("extends", normExt)
						changed = true
					}
				}
				if itemObj.Dirty() {
					elem, err = itemObj.Bytes()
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
			return nil, false, err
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
		list, err := schema.SplitJSONArray(trimmed)
		if err != nil {
			return nil, false, err
		}
		out := make(map[string][]json.RawMessage, len(list))
		for _, elem := range list {
			itemObj, err := schema.ParseOrderedTopLevelEnvelope(elem)
			if err != nil {
				return nil, false, err
			}
			rawName, _ := itemObj.Get("name")
			rawID, _ := itemObj.Get("id")
			name := strings.ToLower(strings.TrimSpace(decodeJSONString(rawName)))
			id := strings.TrimSpace(decodeJSONString(rawID))
			if name == "" {
				name = strings.ToLower(id)
			}
			if name == "" {
				continue
			}
			itemObj.Delete("name")
			if id == "" {
				idBytes, _ := jsontext.AppendQuote(nil, name)
				itemObj.SetRaw("id", idBytes)
			}
			applyPaymentHandlerLegacyFields(itemObj)
			cleaned, err := itemObj.Bytes()
			if err != nil {
				return nil, false, err
			}
			out[name] = append(out[name], cleaned)
		}
		b, err := marshalSortedMapOfSlices(out)
		return b, true, err

	case '{':
		m, err := schema.ParseOrderedTopLevelEnvelope(trimmed)
		if err != nil {
			return nil, false, err
		}
		changed := false
		out := make(map[string][]json.RawMessage, m.Len())
		for _, field := range m.Fields() {
			k := field.Key
			lowerK := strings.ToLower(strings.TrimSpace(k))
			if lowerK != k {
				changed = true
			}
			val := bytes.TrimSpace(field.RawValue)
			if len(val) == 0 || bytes.Equal(val, []byte("null")) {
				continue
			}
			var entries []json.RawMessage
			switch val[0] {
			case '[':
				entries, err = schema.SplitJSONArray(val)
				if err != nil {
					return nil, false, err
				}
			case '{':
				entries = []json.RawMessage{val}
				changed = true
			default:
				continue
			}
			for _, elem := range entries {
				itemObj, err := schema.ParseOrderedTopLevelEnvelope(elem)
				if err != nil {
					return nil, false, err
				}
				if applyPaymentHandlerLegacyFields(itemObj) {
					elem, err = itemObj.Bytes()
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
	m, err := schema.ParseOrderedTopLevelEnvelope(trimmed)
	if err != nil {
		return nil, false, err
	}
	changed := false
	out := make(map[string][]json.RawMessage, m.Len())
	for _, field := range m.Fields() {
		k := field.Key
		lowerK := strings.ToLower(strings.TrimSpace(k))
		if lowerK != k {
			changed = true
		}
		val := bytes.TrimSpace(field.RawValue)
		if len(val) == 0 || bytes.Equal(val, []byte("null")) {
			continue
		}
		if val[0] == '[' {
			entries, err := schema.SplitJSONArray(val)
			if err != nil {
				return nil, false, err
			}
			out[lowerK] = append(out[lowerK], entries...)
			continue
		}
		if val[0] != '{' {
			continue
		}
		// Legacy 2026-01-11 service object shape: {"version": "...", "spec": "...", "rest": {"endpoint": "...", "schema": "..."}, "mcp": {...}}
		svcObj, err := schema.ParseOrderedTopLevelEnvelope(val)
		if err != nil {
			return nil, false, err
		}
		rawVer, _ := svcObj.Get("version")
		rawSpec, _ := svcObj.Get("spec")
		ver := decodeJSONString(rawVer)
		specURL := decodeJSONString(rawSpec)
		var bindings []json.RawMessage
		for _, trName := range []string{"rest", "mcp", "a2a", "embedded"} {
			rawTr, hasTr := svcObj.Get(trName)
			if !hasTr || !isNonNull(rawTr) {
				continue
			}
			trObj, err := schema.ParseOrderedTopLevelEnvelope(rawTr)
			if err != nil {
				continue
			}
			rawSchema, _ := trObj.Get("schema")
			rawEndpoint, _ := trObj.Get("endpoint")
			rawContinue, _ := trObj.Get("continue_url")
			binding := schema.ServiceBinding{
				Version:     ver,
				Spec:        specURL,
				Transport:   trName,
				Schema:      decodeJSONString(rawSchema),
				Endpoint:    decodeJSONString(rawEndpoint),
				ContinueURL: decodeJSONString(rawContinue),
			}
			if rawOrigins, ok := trObj.Get("allowed_origins"); ok && isNonNull(rawOrigins) {
				_ = json.Unmarshal(rawOrigins, &binding.AllowedOrigins)
			}
			if rawCfg, ok := trObj.Get("config"); ok && isNonNull(rawCfg) {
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
	items, err := schema.SplitJSONArray(trimmed)
	if err != nil {
		return nil, false, err
	}
	var buf []byte
	for i, elem := range items {
		editedObj, elemChanged, err := normalizeSingleLineItem(elem)
		if err != nil {
			return nil, false, err
		}
		if !elemChanged {
			if buf != nil {
				buf = append(buf, ',')
				buf = append(buf, elem...)
			}
			continue
		}
		if buf == nil {
			buf = make([]byte, 0, len(trimmed)+len(items)*24)
			buf = append(buf, '[')
			for j := range i {
				if j > 0 {
					buf = append(buf, ',')
				}
				buf = append(buf, items[j]...)
			}
		}
		if i > 0 {
			buf = append(buf, ',')
		}
		buf, err = editedObj.AppendJSON(buf)
		if err != nil {
			return nil, false, err
		}
	}
	if buf == nil {
		return raw, false, nil
	}
	buf = append(buf, ']')
	return buf, true, nil
}

func normalizeSingleLineItem(raw json.RawMessage) (*schema.TopLevelEnvelope, bool, error) {
	obj, err := schema.ParseOrderedTopLevelEnvelope(raw)
	if err != nil {
		return nil, false, nil
	}

	rawItem, hasItem := obj.Get("item")
	hasFlat := hasNonNullEnv(obj, "item_id") || hasNonNullEnv(obj, "sku") ||
		hasNonNullEnv(obj, "title") || hasNonNullEnv(obj, "price") ||
		hasNonNullEnv(obj, "unit_price") || hasNonNullEnv(obj, "image_url")
	if !hasFlat {
		return nil, false, nil
	}

	var itemFields map[string]json.RawMessage
	if hasItem && isNonNull(rawItem) {
		parsed, err := schema.ParseOrderedTopLevelEnvelope(rawItem)
		if err != nil {
			return nil, false, err
		}
		itemFields = make(map[string]json.RawMessage, parsed.Len()+4)
		for _, f := range parsed.Fields() {
			itemFields[f.Key] = f.RawValue
		}
	} else {
		itemFields = make(map[string]json.RawMessage, 4)
	}

	if !hasNonNull(itemFields, "id") {
		if v, ok := obj.Get("item_id"); ok && isNonNull(v) {
			itemFields["id"] = v
			obj.Delete("item_id")
		} else if v, ok := obj.Get("sku"); ok && isNonNull(v) {
			itemFields["id"] = v
			obj.Delete("sku")
		}
	} else {
		if hasNonNullEnv(obj, "item_id") {
			obj.Delete("item_id")
		}
		if hasNonNullEnv(obj, "sku") {
			obj.Delete("sku")
		}
	}
	if !hasNonNull(itemFields, "title") {
		if v, ok := obj.Get("title"); ok && isNonNull(v) {
			itemFields["title"] = v
			obj.Delete("title")
		}
	} else if hasNonNullEnv(obj, "title") {
		obj.Delete("title")
	}
	if !hasNonNull(itemFields, "price") {
		if v, ok := obj.Get("price"); ok && isNonNull(v) {
			itemFields["price"] = v
			obj.Delete("price")
		} else if v, ok := obj.Get("unit_price"); ok && isNonNull(v) {
			itemFields["price"] = v
			obj.Delete("unit_price")
		}
	} else {
		if hasNonNullEnv(obj, "price") {
			obj.Delete("price")
		}
		if hasNonNullEnv(obj, "unit_price") {
			obj.Delete("unit_price")
		}
	}
	if !hasNonNull(itemFields, "image_url") {
		if v, ok := obj.Get("image_url"); ok && isNonNull(v) {
			itemFields["image_url"] = v
			obj.Delete("image_url")
		}
	} else if hasNonNullEnv(obj, "image_url") {
		obj.Delete("image_url")
	}

	itemBytes, err := marshalSortedRawMap(itemFields)
	if err != nil {
		return nil, false, err
	}
	obj.SetRaw("item", itemBytes)
	return obj, true, nil
}

func normalizeBuyer(raw json.RawMessage) (json.RawMessage, bool, error) {
	obj, err := schema.ParseOrderedTopLevelEnvelope(raw)
	if err != nil {
		return raw, false, nil
	}

	if v, ok := obj.Get("phone"); ok && isNonNull(v) && !hasNonNullEnv(obj, "phone_number") {
		obj.SetRaw("phone_number", v)
		obj.Delete("phone")
	}
	rawFullName, _ := obj.Get("full_name")
	if fullName := strings.TrimSpace(decodeJSONString(rawFullName)); fullName != "" &&
		!hasNonNullEnv(obj, "first_name") && !hasNonNullEnv(obj, "last_name") {
		first, last, hasLast := strings.Cut(fullName, " ")
		if b, err := jsontext.AppendQuote(nil, strings.TrimSpace(first)); err == nil {
			obj.SetRaw("first_name", b)
		}
		if hasLast && strings.TrimSpace(last) != "" {
			if b, err := jsontext.AppendQuote(nil, strings.TrimSpace(last)); err == nil {
				obj.SetRaw("last_name", b)
			}
		}
		obj.Delete("full_name")
	}

	if rawConsent, ok := obj.Get("consent"); ok && isNonNull(rawConsent) {
		if normConsent, cChanged, err := normalizeBuyerConsent(rawConsent); err == nil && cChanged {
			obj.SetRaw("consent", normConsent)
		}
	}

	if !obj.Dirty() {
		return raw, false, nil
	}
	out, err := obj.Bytes()
	return out, true, err
}

var legacyConsentKeyToCanonical = []struct {
	legacy    string
	canonical string
}{
	{"analytics", schema.ConsentPurposeAnalytics},
	{"preferences", schema.ConsentPurposePreferences},
	{"marketing", schema.ConsentPurposeMarketing},
	{"sale_of_data", schema.ConsentPurposeSaleOrSharing},
}

func normalizeBuyerConsent(raw json.RawMessage) (json.RawMessage, bool, error) {
	obj, err := schema.ParseOrderedTopLevelEnvelope(raw)
	if err != nil {
		return raw, false, nil
	}
	hasReverseDNS := false
	hasLegacyBool := false
	for _, f := range obj.Fields() {
		if schema.IsValidReverseDomainName(f.Key) {
			hasReverseDNS = true
			continue
		}
		switch f.Key {
		case "analytics", "preferences", "marketing", "sale_of_data":
			hasLegacyBool = true
		}
	}
	if !hasLegacyBool || hasReverseDNS {
		return raw, false, nil
	}
	out := make(map[string]json.RawMessage, len(legacyConsentKeyToCanonical))
	for _, mapping := range legacyConsentKeyToCanonical {
		val, ok := obj.Get(mapping.legacy)
		if !ok || !isNonNull(val) {
			continue
		}
		var granted bool
		if err := json.Unmarshal(val, &granted); err != nil {
			continue
		}
		b, err := json.Marshal(schema.ConsentEntry{
			Granted: granted,
			Source:  "platform",
		})
		if err != nil {
			return nil, false, err
		}
		out[mapping.canonical] = b
	}
	if len(out) == 0 {
		return raw, false, nil
	}
	b, err := marshalSortedRawMap(out)
	return b, true, err
}

func downconvertBuyer(raw json.RawMessage) (json.RawMessage, bool, error) {
	obj, err := schema.ParseOrderedTopLevelEnvelope(raw)
	if err != nil {
		return raw, false, nil
	}
	rawConsent, ok := obj.Get("consent")
	if !ok || !isNonNull(rawConsent) {
		return raw, false, nil
	}
	downConsent, changed, err := downconvertBuyerConsent(rawConsent)
	if err != nil || !changed {
		return raw, false, err
	}
	obj.SetRaw("consent", downConsent)
	out, err := obj.Bytes()
	return out, true, err
}

func downconvertBuyerConsent(raw json.RawMessage) (json.RawMessage, bool, error) {
	obj, err := schema.ParseOrderedTopLevelEnvelope(raw)
	if err != nil {
		return raw, false, nil
	}
	out := make(map[string]json.RawMessage, len(legacyConsentKeyToCanonical))
	for _, mapping := range legacyConsentKeyToCanonical {
		rawEntry, ok := obj.Get(mapping.canonical)
		if !ok || !isNonNull(rawEntry) {
			continue
		}
		var entry schema.ConsentEntry
		if err := json.Unmarshal(rawEntry, &entry); err != nil {
			continue
		}
		if entry.Granted {
			out[mapping.legacy] = json.RawMessage("true")
		} else {
			out[mapping.legacy] = json.RawMessage("false")
		}
	}
	if len(out) == 0 {
		return raw, false, nil
	}
	b, err := marshalSortedRawMap(out)
	return b, true, err
}

func downconvertFulfillment(raw json.RawMessage) (json.RawMessage, bool, error) {
	obj, err := schema.ParseOrderedTopLevelEnvelope(raw)
	if err != nil {
		return raw, false, nil
	}
	rawMethods, hasMethods := obj.Get("methods")
	if hasMethods && isNonNull(rawMethods) {
		if elems, err := schema.SplitJSONArray(rawMethods); err == nil && len(elems) > 0 {
			if tr := bytes.TrimSpace(elems[0]); len(tr) > 0 && tr[0] == '{' {
				var methods []schema.FulfillmentMethod
				if err := json.Unmarshal(rawMethods, &methods); err != nil {
					return raw, false, nil
				}
				changed := false
				for i := range methods {
					for j := range methods[i].Destinations {
						if downconvertDestinationAddressKeys(methods[i].Destinations[j]) {
							changed = true
						}
					}
				}
				if !changed {
					return raw, false, nil
				}
				b, err := json.Marshal(methods)
				if err != nil {
					return nil, false, err
				}
				obj.SetRaw("methods", b)
				out, err := obj.Bytes()
				return out, true, err
			}
		}
	}

	var f schema.Fulfillment
	if err := json.Unmarshal(raw, &f); err != nil {
		return raw, false, nil
	}
	var lineItemIDs []string
	for _, g := range f.Groups {
		lineItemIDs = append(lineItemIDs, g.LineItemIDs...)
	}
	methods := f.ToStructuredMethods(lineItemIDs)
	if len(methods) == 0 {
		return raw, false, nil
	}
	methodsBytes, err := json.Marshal(methods)
	if err != nil {
		return nil, false, err
	}
	out, err := json.Marshal(map[string]json.RawMessage{
		"methods": methodsBytes,
	})
	return out, true, err
}

func downconvertDestinationAddressKeys(d map[string]any) bool {
	if d == nil {
		return false
	}
	changed := false
	for shortKey, longKey := range map[string]string{
		"country":  "address_country",
		"locality": "address_locality",
		"region":   "address_region",
	} {
		if v, ok := d[shortKey]; ok {
			if _, exists := d[longKey]; !exists {
				d[longKey] = v
			}
			delete(d, shortKey)
			changed = true
		}
	}
	return changed
}

func normalizeFulfillment(raw json.RawMessage) (json.RawMessage, bool, error) {
	obj, err := schema.ParseOrderedTopLevelEnvelope(raw)
	if err != nil {
		return raw, false, nil
	}

	hasOrigDest := hasNonNullEnv(obj, "destination")
	hasOrigSelectedOpt := hasNonNullEnv(obj, "selected_option_id")
	hasOrigOptions := hasNonNullEnv(obj, "options")
	hasOrigLocationID := hasNonNullEnv(obj, "location_id")
	setDest := false
	setSelectedOpt := false
	setOptions := false

	if v, ok := obj.Get("shipping_address"); ok && isNonNull(v) && !hasOrigDest {
		if normAddr, _, err := normalizePostalAddress(v); err == nil {
			obj.SetRaw("destination", normAddr)
		} else {
			obj.SetRaw("destination", v)
		}
		setDest = true
		obj.Delete("shipping_address")
	} else if v, ok := obj.Get("destination"); ok && isNonNull(v) {
		if normAddr, addrChanged, err := normalizePostalAddress(v); err == nil && addrChanged {
			obj.SetRaw("destination", normAddr)
		}
	}

	if rawMethods, ok := obj.Get("methods"); ok && isNonNull(rawMethods) {
		if elems, err := schema.SplitJSONArray(rawMethods); err == nil && len(elems) > 0 {
			hasObjMethod := false
			for _, el := range elems {
				if tr := bytes.TrimSpace(el); len(tr) > 0 && tr[0] == '{' {
					hasObjMethod = true
					break
				}
			}
			if hasObjMethod {
				for _, el := range elems {
					tr := bytes.TrimSpace(el)
					if len(tr) == 0 || tr[0] == '"' {
						continue
					}
					mObj, err := schema.ParseOrderedTopLevelEnvelope(tr)
					if err != nil {
						continue
					}
					if v, ok := mObj.Get("selected_option_id"); ok && isNonNull(v) && !hasOrigSelectedOpt {
						obj.SetRaw("selected_option_id", v)
						setSelectedOpt = true
					}
					if v, ok := mObj.Get("options"); ok && isNonNull(v) && !hasOrigOptions {
						obj.SetRaw("options", v)
						setOptions = true
					}
					if v, ok := mObj.Get("destination"); ok && isNonNull(v) && !hasOrigDest && !setDest {
						if normAddr, _, err := normalizePostalAddress(v); err == nil {
							obj.SetRaw("destination", normAddr)
						} else {
							obj.SetRaw("destination", v)
						}
						setDest = true
					}
					if !hasOrigDest && !setDest {
						if rawDests, ok := mObj.Get("destinations"); ok && isNonNull(rawDests) {
							rawSelDestID, _ := mObj.Get("selected_destination_id")
							if picked, found := pickSelectedDestination(rawDests, decodeJSONString(rawSelDestID)); found {
								if normAddr, _, err := normalizePostalAddress(picked); err == nil {
									obj.SetRaw("destination", normAddr)
								} else {
									obj.SetRaw("destination", picked)
								}
								setDest = true
							}
						}
					}
					if v, ok := mObj.Get("location_id"); ok && isNonNull(v) && !hasOrigLocationID {
						obj.SetRaw("location_id", v)
					}
					if rawGroups, ok := mObj.Get("groups"); ok && isNonNull(rawGroups) {
						if groups, err := schema.SplitJSONArray(rawGroups); err == nil {
							for _, g := range groups {
								gObj, gErr := schema.ParseOrderedTopLevelEnvelope(g)
								if gErr != nil {
									continue
								}
								if v, ok := gObj.Get("selected_option_id"); ok && isNonNull(v) && !hasOrigSelectedOpt && !setSelectedOpt {
									obj.SetRaw("selected_option_id", v)
									setSelectedOpt = true
								}
								if v, ok := gObj.Get("options"); ok && isNonNull(v) && !hasOrigOptions && !setOptions {
									obj.SetRaw("options", v)
									setOptions = true
								}
							}
						}
					}
				}
				// Preserve structured methods[] losslessly instead of overwriting with strings.
			}
		}
	}

	if !obj.Dirty() {
		return raw, false, nil
	}
	out, err := obj.Bytes()
	return out, true, err
}

func normalizePaymentInstrument(raw json.RawMessage) (json.RawMessage, bool, error) {
	obj, err := schema.ParseOrderedTopLevelEnvelope(raw)
	if err != nil {
		return raw, false, nil
	}
	v, hasHandler := obj.Get("handler")
	if !hasHandler || !isNonNull(v) || hasNonNullEnv(obj, "handler_id") {
		return raw, false, nil
	}
	obj.SetRaw("handler_id", v)
	obj.Delete("handler")
	out, err := obj.Bytes()
	return out, true, err
}

func normalizePaymentBlock(raw json.RawMessage) (json.RawMessage, bool, error) {
	obj, err := schema.ParseOrderedTopLevelEnvelope(raw)
	if err != nil {
		return raw, false, nil
	}

	if rawInstrs, ok := obj.Get("instruments"); ok && isNonNull(rawInstrs) {
		if list, err := schema.SplitJSONArray(rawInstrs); err == nil {
			var buf []byte
			for i, el := range list {
				normEl, elChanged, err := normalizePaymentInstrument(el)
				if err != nil {
					return nil, false, err
				}
				if !elChanged {
					if buf != nil {
						buf = append(buf, ',')
						buf = append(buf, el...)
					}
					continue
				}
				if buf == nil {
					buf = make([]byte, 0, len(rawInstrs)+len(list)*16)
					buf = append(buf, '[')
					for j := range i {
						if j > 0 {
							buf = append(buf, ',')
						}
						buf = append(buf, list[j]...)
					}
				}
				if i > 0 {
					buf = append(buf, ',')
				}
				buf = append(buf, normEl...)
			}
			if buf != nil {
				buf = append(buf, ']')
				obj.SetRaw("instruments", buf)
			}
		}
	}
	if rawHandlers, ok := obj.Get("handlers"); ok && isNonNull(rawHandlers) {
		if list, err := schema.SplitJSONArray(rawHandlers); err == nil {
			var buf []byte
			for i, el := range list {
				hObj, hErr := schema.ParseOrderedTopLevelEnvelope(el)
				if hErr != nil {
					if buf != nil {
						buf = append(buf, ',')
						buf = append(buf, el...)
					}
					continue
				}
				if hid, hasHID := hObj.Get("handler_id"); hasHID && isNonNull(hid) && !hasNonNullEnv(hObj, "id") {
					hObj.SetRaw("id", hid)
					hObj.Delete("handler_id")
					if buf == nil {
						buf = make([]byte, 0, len(rawHandlers)+len(list)*16)
						buf = append(buf, '[')
						for j := range i {
							if j > 0 {
								buf = append(buf, ',')
							}
							buf = append(buf, list[j]...)
						}
					}
					if i > 0 {
						buf = append(buf, ',')
					}
					var aErr error
					buf, aErr = hObj.AppendJSON(buf)
					if aErr != nil {
						return nil, false, aErr
					}
				} else if buf != nil {
					buf = append(buf, ',')
					buf = append(buf, el...)
				}
			}
			if buf != nil {
				buf = append(buf, ']')
				obj.SetRaw("handlers", buf)
			}
		}
	}

	if !obj.Dirty() {
		return raw, false, nil
	}
	out, err := obj.Bytes()
	return out, true, err
}

func normalizeTotals(raw json.RawMessage) (json.RawMessage, bool, error) {
	list, err := schema.SplitJSONArray(raw)
	if err != nil {
		return raw, false, nil
	}
	var buf []byte
	for i, el := range list {
		tObj, err := schema.ParseOrderedTopLevelEnvelope(el)
		if err != nil {
			if buf != nil {
				buf = append(buf, ',')
				buf = append(buf, el...)
			}
			continue
		}
		rawType, _ := tObj.Get("type")
		if decodeJSONString(rawType) == "shipping" {
			tObj.SetRaw("type", json.RawMessage(`"fulfillment"`))
			if buf == nil {
				buf = make([]byte, 0, len(raw)+len(list)*8)
				buf = append(buf, '[')
				for j := range i {
					if j > 0 {
						buf = append(buf, ',')
					}
					buf = append(buf, list[j]...)
				}
			}
			if i > 0 {
				buf = append(buf, ',')
			}
			var aErr error
			buf, aErr = tObj.AppendJSON(buf)
			if aErr != nil {
				return nil, false, aErr
			}
		} else if buf != nil {
			buf = append(buf, ',')
			buf = append(buf, el...)
		}
	}
	if buf == nil {
		return raw, false, nil
	}
	buf = append(buf, ']')
	return buf, true, nil
}

func versionJSONBytes(version string) json.RawMessage {
	switch version {
	case Version20260408:
		return json.RawMessage(`"2026-04-08"`)
	case Version20260123:
		return json.RawMessage(`"2026-01-23"`)
	case Version20260111:
		return json.RawMessage(`"2026-01-11"`)
	default:
		b, _ := jsontext.AppendQuote(nil, version)
		return b
	}
}

func downconvertUCPBlock(version string, raw json.RawMessage) (json.RawMessage, bool, error) {
	obj, err := schema.ParseOrderedTopLevelEnvelope(raw)
	if err != nil {
		return nil, false, err
	}

	verBytes := versionJSONBytes(version)
	rawVer, _ := obj.Get("version")
	if decodeJSONString(rawVer) != version {
		obj.SetRaw("version", verBytes)
	}

	if version == Version20260408 || version == Version20260123 {
		obj.Delete("map_order")
		if rawCaps, ok := obj.Get("capabilities"); ok && isNonNull(rawCaps) {
			if tr := bytes.TrimSpace(rawCaps); len(tr) > 0 && tr[0] == '{' {
				collapsed, capsChanged, err := collapseSingleExtendsInMap(tr)
				if err != nil {
					return nil, false, err
				}
				if capsChanged {
					obj.SetRaw("capabilities", collapsed)
				}
			}
		}
	}

	if version == Version20260111 {
		obj.Delete("map_order")
		if rawCaps, ok := obj.Get("capabilities"); ok && isNonNull(rawCaps) {
			if tr := bytes.TrimSpace(rawCaps); len(tr) > 0 && tr[0] == '{' {
				arrBytes, err := downconvertCapabilitiesToArray(version, tr)
				if err != nil {
					return nil, false, err
				}
				obj.SetRaw("capabilities", arrBytes)
			}
		}
		if rawPH, ok := obj.Get("payment_handlers"); ok && isNonNull(rawPH) {
			if tr := bytes.TrimSpace(rawPH); len(tr) > 0 && tr[0] == '{' {
				arrBytes, err := downconvertPaymentHandlersToArray(version, tr)
				if err != nil {
					return nil, false, err
				}
				obj.SetRaw("payment_handlers", arrBytes)
			}
		}
	}

	if !obj.Dirty() {
		return raw, false, nil
	}
	out, err := obj.Bytes()
	return out, true, err
}

func downconvertCapabilitiesToArray(version string, rawMap []byte) (json.RawMessage, error) {
	m, err := schema.ParseOrderedTopLevelEnvelope(rawMap)
	if err != nil {
		return nil, err
	}
	fields := m.Fields()
	if len(fields) == 0 {
		return json.RawMessage(`[]`), nil
	}
	sortedFields := slices.Clone(fields)
	if len(sortedFields) > 1 {
		slices.SortFunc(sortedFields, func(a, b schema.TopLevelField) int {
			return strings.Compare(a.Key, b.Key)
		})
	}
	verBytes := versionJSONBytes(version)
	buf := make([]byte, 0, len(rawMap)+len(sortedFields)*32)
	buf = append(buf, '[')
	wrote := false
	for _, field := range sortedFields {
		val := bytes.TrimSpace(field.RawValue)
		if len(val) == 0 || bytes.Equal(val, []byte("null")) {
			continue
		}
		var entries []json.RawMessage
		switch val[0] {
		case '[':
			entries, err = schema.SplitJSONArray(val)
			if err != nil {
				return nil, err
			}
		case '{':
			entries = []json.RawMessage{val}
		}
		nameBytes, _ := jsontext.AppendQuote(nil, field.Key)
		for _, elem := range entries {
			itemObj, err := schema.ParseOrderedTopLevelEnvelope(elem)
			if err != nil {
				return nil, err
			}
			itemObj.SetRaw("name", nameBytes)
			if !hasNonNullEnv(itemObj, "version") {
				itemObj.SetRaw("version", verBytes)
			}
			if rawExt, ok := itemObj.Get("extends"); ok && isNonNull(rawExt) {
				var exts []string
				if err := json.Unmarshal(rawExt, &exts); err == nil && len(exts) == 1 {
					singleExt, _ := jsontext.AppendQuote(nil, exts[0])
					itemObj.SetRaw("extends", singleExt)
				}
			}
			if wrote {
				buf = append(buf, ',')
			}
			wrote = true
			buf, err = itemObj.AppendJSON(buf)
			if err != nil {
				return nil, err
			}
		}
	}
	buf = append(buf, ']')
	return buf, nil
}

func downconvertPaymentHandlersToArray(version string, rawMap []byte) (json.RawMessage, error) {
	m, err := schema.ParseOrderedTopLevelEnvelope(rawMap)
	if err != nil {
		return nil, err
	}
	fields := m.Fields()
	if len(fields) == 0 {
		return json.RawMessage(`[]`), nil
	}
	sortedFields := slices.Clone(fields)
	if len(sortedFields) > 1 {
		slices.SortFunc(sortedFields, func(a, b schema.TopLevelField) int {
			return strings.Compare(a.Key, b.Key)
		})
	}
	verBytes := versionJSONBytes(version)
	buf := make([]byte, 0, len(rawMap)+len(sortedFields)*32)
	buf = append(buf, '[')
	wrote := false
	for _, field := range sortedFields {
		val := bytes.TrimSpace(field.RawValue)
		if len(val) == 0 || bytes.Equal(val, []byte("null")) {
			continue
		}
		var entries []json.RawMessage
		switch val[0] {
		case '[':
			entries, err = schema.SplitJSONArray(val)
			if err != nil {
				return nil, err
			}
		case '{':
			entries = []json.RawMessage{val}
		}
		nameBytes, _ := jsontext.AppendQuote(nil, field.Key)
		for _, elem := range entries {
			itemObj, err := schema.ParseOrderedTopLevelEnvelope(elem)
			if err != nil {
				return nil, err
			}
			itemObj.SetRaw("name", nameBytes)
			if !hasNonNullEnv(itemObj, "version") {
				itemObj.SetRaw("version", verBytes)
			}
			if wrote {
				buf = append(buf, ',')
			}
			wrote = true
			buf, err = itemObj.AppendJSON(buf)
			if err != nil {
				return nil, err
			}
		}
	}
	buf = append(buf, ']')
	return buf, nil
}

func downconvertLineItems20260111(raw json.RawMessage) (json.RawMessage, bool, error) {
	items, err := schema.SplitJSONArray(raw)
	if err != nil {
		return raw, false, nil
	}
	var buf []byte
	for i, el := range items {
		obj, err := schema.ParseOrderedTopLevelEnvelope(el)
		if err != nil {
			if buf != nil {
				buf = append(buf, ',')
				buf = append(buf, el...)
			}
			continue
		}
		rawItem, hasItem := obj.Get("item")
		if !hasItem || !isNonNull(rawItem) {
			if buf != nil {
				buf = append(buf, ',')
				buf = append(buf, el...)
			}
			continue
		}
		itemObj, err := schema.ParseOrderedTopLevelEnvelope(rawItem)
		if err != nil {
			if buf != nil {
				buf = append(buf, ',')
				buf = append(buf, el...)
			}
			continue
		}
		obj.Delete("item")
		for _, f := range itemObj.Fields() {
			if !isNonNull(f.RawValue) {
				continue
			}
			switch f.Key {
			case "id":
				obj.SetRaw("item_id", f.RawValue)
			case "title":
				obj.SetRaw("title", f.RawValue)
			case "price":
				obj.SetRaw("unit_price", f.RawValue)
			case "image_url":
				obj.SetRaw("image_url", f.RawValue)
			default:
				if !obj.Has(f.Key) {
					obj.SetRaw(f.Key, f.RawValue)
				}
			}
		}
		if buf == nil {
			buf = make([]byte, 0, len(raw)+len(items)*16)
			buf = append(buf, '[')
			for j := range i {
				if j > 0 {
					buf = append(buf, ',')
				}
				buf = append(buf, items[j]...)
			}
		}
		if i > 0 {
			buf = append(buf, ',')
		}
		buf, err = obj.AppendJSON(buf)
		if err != nil {
			return nil, false, err
		}
	}
	if buf == nil {
		return raw, false, nil
	}
	buf = append(buf, ']')
	return buf, true, nil
}

func marshalSortedRawMap(m map[string]json.RawMessage) (json.RawMessage, error) {
	est := 2
	for k, v := range m {
		est += len(k) + len(v) + 4
	}
	buf := make([]byte, 0, est)
	buf = append(buf, '{')
	for i, k := range slices.Sorted(maps.Keys(m)) {
		if i > 0 {
			buf = append(buf, ',')
		}
		var err error
		buf, err = jsontext.AppendQuote(buf, k)
		if err != nil {
			return nil, err
		}
		buf = append(buf, ':')
		buf = append(buf, bytes.TrimSpace(m[k])...)
	}
	buf = append(buf, '}')
	return buf, nil
}

func marshalSortedMapOfSlices(m map[string][]json.RawMessage) (json.RawMessage, error) {
	est := 2
	for k, slice := range m {
		est += len(k) + 6
		for _, v := range slice {
			est += len(v) + 1
		}
	}
	buf := make([]byte, 0, est)
	buf = append(buf, '{')
	for i, k := range slices.Sorted(maps.Keys(m)) {
		if i > 0 {
			buf = append(buf, ',')
		}
		var err error
		buf, err = jsontext.AppendQuote(buf, k)
		if err != nil {
			return nil, err
		}
		buf = append(buf, ':', '[')
		for j, v := range m[k] {
			if j > 0 {
				buf = append(buf, ',')
			}
			buf = append(buf, bytes.TrimSpace(v)...)
		}
		buf = append(buf, ']')
	}
	buf = append(buf, '}')
	return buf, nil
}

func isNonNull(raw json.RawMessage) bool {
	tr := bytes.TrimSpace(raw)
	return len(tr) > 0 && !bytes.Equal(tr, []byte("null"))
}

func hasNonNull(m map[string]json.RawMessage, k string) bool {
	v, ok := m[k]
	return ok && isNonNull(v)
}

func hasNonNullEnv(env *schema.TopLevelEnvelope, k string) bool {
	v, ok := env.Get(k)
	return ok && isNonNull(v)
}

func decodeJSONString(raw json.RawMessage) string {
	tr := bytes.TrimSpace(raw)
	if len(tr) < 2 || tr[0] != '"' || tr[len(tr)-1] != '"' {
		return ""
	}
	inner := tr[1 : len(tr)-1]
	if bytes.IndexByte(inner, '\\') < 0 {
		return string(inner)
	}
	var s string
	if err := json.Unmarshal(tr, &s); err != nil {
		return ""
	}
	return s
}

func mergeSigningKeysIntoKeys(rawKeys, rawSigningKeys json.RawMessage) (json.RawMessage, bool, error) {
	keys, err := schema.SplitJSONArray(rawKeys)
	if err != nil {
		return nil, false, err
	}
	sigKeys, err := schema.SplitJSONArray(rawSigningKeys)
	if err != nil {
		return nil, false, err
	}
	type kidUse struct {
		kid string
		use string
	}
	seenKids := make(map[kidUse]struct{}, len(keys))
	seenRaw := make(map[string]struct{}, len(keys))
	for _, k := range keys {
		trimmed := string(bytes.TrimSpace(k))
		seenRaw[trimmed] = struct{}{}
		if obj, err := schema.ParseOrderedTopLevelEnvelope(k); err == nil {
			rawKid, _ := obj.Get("kid")
			if kid := decodeJSONString(rawKid); kid != "" {
				rawUse, _ := obj.Get("use")
				use := decodeJSONString(rawUse)
				if use == "" {
					use = "sig"
				}
				seenKids[kidUse{kid: kid, use: use}] = struct{}{}
			}
		}
	}
	merged := false
	for _, sk := range sigKeys {
		trimmed := string(bytes.TrimSpace(sk))
		var kid, use string
		if obj, err := schema.ParseOrderedTopLevelEnvelope(sk); err == nil {
			rawKid, _ := obj.Get("kid")
			rawUse, _ := obj.Get("use")
			kid = decodeJSONString(rawKid)
			use = decodeJSONString(rawUse)
		}
		if use == "" {
			use = "sig"
		}
		if kid != "" {
			key := kidUse{kid: kid, use: use}
			if _, exists := seenKids[key]; exists {
				continue
			}
			seenKids[key] = struct{}{}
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
	est := len(rawKeys) + len(rawSigningKeys) + 4
	buf := make([]byte, 0, est)
	buf = append(buf, '[')
	for i, k := range keys {
		if i > 0 {
			buf = append(buf, ',')
		}
		buf = append(buf, bytes.TrimSpace(k)...)
	}
	buf = append(buf, ']')
	return buf, true, nil
}

func filterSigningKeys(rawKeys json.RawMessage) (json.RawMessage, error) {
	keys, err := schema.SplitJSONArray(rawKeys)
	if err != nil {
		return nil, err
	}
	var buf []byte
	for _, k := range keys {
		obj, err := schema.ParseOrderedTopLevelEnvelope(k)
		if err != nil {
			continue
		}
		rawUse, _ := obj.Get("use")
		use := decodeJSONString(rawUse)
		if use != "" && use != "sig" {
			continue
		}
		if buf == nil {
			buf = make([]byte, 0, len(rawKeys))
			buf = append(buf, '[')
		} else {
			buf = append(buf, ',')
		}
		buf = append(buf, bytes.TrimSpace(k)...)
	}
	if buf == nil {
		return nil, nil
	}
	buf = append(buf, ']')
	return buf, nil
}

func applyPaymentHandlerLegacyFields(itemObj *schema.TopLevelEnvelope) bool {
	changed := itemObj.Delete("name")
	if rawCS, hasCS := itemObj.Get("config_schema"); hasCS {
		itemObj.Delete("config_schema")
		changed = true
		if rawS, hasS := itemObj.Get("schema"); (!hasS || !isNonNull(rawS)) && isNonNull(rawCS) {
			itemObj.SetRaw("schema", rawCS)
		}
	}
	if itemObj.Delete("instrument_schemas") {
		changed = true
	}
	if applyPaymentHandlerAvailableInstruments(itemObj) {
		changed = true
	}
	return changed
}

func applyPaymentHandlerAvailableInstruments(itemObj *schema.TopLevelEnvelope) bool {
	rawAI, hasAI := itemObj.Get("available_instruments")
	if !hasAI {
		return false
	}
	itemObj.Delete("available_instruments")
	if !isNonNull(rawAI) {
		return true
	}
	rawCfg, hasCfg := itemObj.Get("config")
	if !hasCfg || !isNonNull(rawCfg) {
		if b, err := marshalSortedRawMap(map[string]json.RawMessage{"available_instruments": rawAI}); err == nil {
			itemObj.SetRaw("config", b)
		}
		return true
	}
	trimmedCfg := bytes.TrimSpace(rawCfg)
	if len(trimmedCfg) > 0 && trimmedCfg[0] == '{' {
		cfgObj, err := schema.ParseOrderedTopLevelEnvelope(trimmedCfg)
		if err == nil {
			if !cfgObj.Has("available_instruments") {
				cfgObj.SetRaw("available_instruments", rawAI)
				if spliced, sErr := cfgObj.Bytes(); sErr == nil {
					itemObj.SetRaw("config", spliced)
				}
			}
		}
	}
	return true
}

func pickSelectedDestination(rawDests json.RawMessage, selectedID string) (json.RawMessage, bool) {
	dests, err := schema.SplitJSONArray(rawDests)
	if err != nil || len(dests) == 0 {
		return nil, false
	}
	if selectedID != "" {
		for _, d := range dests {
			obj, err := schema.ParseOrderedTopLevelEnvelope(d)
			if err != nil {
				continue
			}
			rawID, _ := obj.Get("id")
			if decodeJSONString(rawID) == selectedID {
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
	obj, err := schema.ParseOrderedTopLevelEnvelope(raw)
	if err != nil {
		return raw, false, err
	}
	changed := false
	out := make(map[string]json.RawMessage, len(canonicalPostalAddressKeys))
	for _, f := range obj.Fields() {
		if _, ok := canonicalPostalAddressKeys[f.Key]; ok {
			out[f.Key] = f.RawValue
			continue
		}
		changed = true
		switch f.Key {
		case "address_country":
			if !hasNonNullEnv(obj, "country") && isNonNull(f.RawValue) {
				out["country"] = f.RawValue
			}
		case "address_locality":
			if !hasNonNullEnv(obj, "locality") && isNonNull(f.RawValue) {
				out["locality"] = f.RawValue
			}
		case "address_region":
			if !hasNonNullEnv(obj, "region") && isNonNull(f.RawValue) {
				out["region"] = f.RawValue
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
	m, err := schema.ParseOrderedTopLevelEnvelope(rawMap)
	if err != nil {
		return nil, false, err
	}
	changed := false
	for _, field := range m.Fields() {
		val := bytes.TrimSpace(field.RawValue)
		if len(val) == 0 || bytes.Equal(val, []byte("null")) || val[0] != '[' {
			continue
		}
		entries, err := schema.SplitJSONArray(val)
		if err != nil {
			return nil, false, err
		}
		var buf []byte
		for i, elem := range entries {
			itemObj, err := schema.ParseOrderedTopLevelEnvelope(elem)
			if err != nil {
				if buf != nil {
					buf = append(buf, ',')
					buf = append(buf, elem...)
				}
				continue
			}
			rawExt, ok := itemObj.Get("extends")
			if !ok || !isNonNull(rawExt) {
				if buf != nil {
					buf = append(buf, ',')
					buf = append(buf, elem...)
				}
				continue
			}
			var exts []string
			if err := json.Unmarshal(rawExt, &exts); err == nil && len(exts) == 1 {
				singleExt, _ := jsontext.AppendQuote(nil, exts[0])
				itemObj.SetRaw("extends", singleExt)
				if buf == nil {
					buf = make([]byte, 0, len(val))
					buf = append(buf, '[')
					for j := range i {
						if j > 0 {
							buf = append(buf, ',')
						}
						buf = append(buf, entries[j]...)
					}
				}
				if i > 0 {
					buf = append(buf, ',')
				}
				buf, err = itemObj.AppendJSON(buf)
				if err != nil {
					return nil, false, err
				}
			} else if buf != nil {
				buf = append(buf, ',')
				buf = append(buf, elem...)
			}
		}
		if buf != nil {
			buf = append(buf, ']')
			m.SetRaw(field.Key, buf)
			changed = true
		}
	}
	if !changed {
		return rawMap, false, nil
	}
	b, err := m.Bytes()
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
	elems, err := schema.SplitJSONArray(trimmed)
	if err != nil {
		return nil, false, err
	}
	var buf []byte
	for i, elem := range elems {
		obj, err := schema.ParseOrderedTopLevelEnvelope(elem)
		if err != nil {
			if buf != nil {
				buf = append(buf, ',')
				buf = append(buf, elem...)
			}
			continue
		}
		fromVal, hasFrom := obj.Get(fromKey)
		if !hasFrom || obj.Has(toKey) {
			if buf != nil {
				buf = append(buf, ',')
				buf = append(buf, elem...)
			}
			continue
		}
		obj.Delete(fromKey)
		obj.SetRaw(toKey, fromVal)
		if buf == nil {
			buf = make([]byte, 0, len(trimmed)+len(elems)*8)
			buf = append(buf, '[')
			for j := range i {
				if j > 0 {
					buf = append(buf, ',')
				}
				buf = append(buf, elems[j]...)
			}
		}
		if i > 0 {
			buf = append(buf, ',')
		}
		buf, err = obj.AppendJSON(buf)
		if err != nil {
			return nil, false, err
		}
	}
	if buf == nil {
		return raw, false, nil
	}
	buf = append(buf, ']')
	return buf, true, nil
}
