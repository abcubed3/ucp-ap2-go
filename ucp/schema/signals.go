package schema

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"strings"
)

// Standard UCP 2026-08-25 reverse-DNS signal keys.
const (
	SignalBuyerIPKey    = "dev.ucp.buyer_ip"
	SignalDeviceTypeKey = "dev.ucp.device_type"
)

// ValidateSignalKey verifies that key uses valid reverse-DNS signal naming
// (at least two dot-separated lowercase segments, e.g., "dev.ucp.buyer_ip" or
// "com.vendor.custom_risk"). Producers should call this when populating
// request signals; receivers must ignore unrecognized keys without failing.
func ValidateSignalKey(key string) error {
	if key == "" {
		return errors.New("schema: signal key must not be empty")
	}
	if len(key) > 255 {
		return fmt.Errorf("schema: signal key %q exceeds maximum length 255", key)
	}
	segCount := 0
	for seg := range strings.SplitSeq(key, ".") {
		if seg == "" {
			return fmt.Errorf("schema: signal key %q contains empty segment", key)
		}
		for i := range len(seg) {
			c := seg[i]
			if i == 0 {
				if c < 'a' || c > 'z' {
					return fmt.Errorf("schema: signal key %q segment %q must start with a lowercase ASCII letter", key, seg)
				}
				continue
			}
			isLower := c >= 'a' && c <= 'z'
			isDigit := c >= '0' && c <= '9'
			isSep := c == '-' || (segCount > 0 && c == '_')
			if !isLower && !isDigit && !isSep {
				return fmt.Errorf("schema: signal key %q segment %q contains invalid character %q", key, seg, c)
			}
		}
		segCount++
	}
	if segCount < 2 {
		return fmt.Errorf("schema: signal key %q must be reverse-DNS qualified (at least two segments)", key)
	}
	return nil
}

// EncodeSignal marshals val into *signals under key, initializing the map when
// needed. A nil val deletes key from *signals.
func EncodeSignal(signals *map[string]json.RawMessage, key string, val any) error {
	if signals == nil {
		return errors.New("schema: nil signals map pointer")
	}
	if key == "" {
		return errors.New("schema: signal key must not be empty")
	}
	if val == nil {
		if *signals != nil {
			delete(*signals, key)
		}
		return nil
	}
	raw, err := json.Marshal(val)
	if err != nil {
		return fmt.Errorf("encoding signal %q: %w", key, err)
	}
	if *signals == nil {
		*signals = make(map[string]json.RawMessage)
	}
	(*signals)[key] = raw
	return nil
}

// DecodeSignal unmarshals the signal stored under key into out.
func DecodeSignal(signals map[string]json.RawMessage, key string, out any) (bool, error) {
	raw, ok := signals[key]
	if !ok || len(bytes.TrimSpace(raw)) == 0 {
		return false, nil
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return true, fmt.Errorf("decoding signal %q: %w", key, err)
	}
	return true, nil
}

// SetSignal validates key with [ValidateSignalKey] and encodes val into *signals.
func SetSignal(signals *map[string]json.RawMessage, key string, val any) error {
	if err := ValidateSignalKey(key); err != nil {
		return err
	}
	return EncodeSignal(signals, key, val)
}

// GetSignal decodes the signal stored under key into a typed value T.
func GetSignal[T any](signals map[string]json.RawMessage, key string) (T, bool, error) {
	var out T
	ok, err := DecodeSignal(signals, key, &out)
	if !ok || err != nil {
		var zero T
		return zero, ok, err
	}
	return out, true, nil
}

// CloneSignals returns a deep copy of a signals map.
func CloneSignals(signals map[string]json.RawMessage) map[string]json.RawMessage {
	if len(signals) == 0 {
		return nil
	}
	out := maps.Clone(signals)
	for k, v := range out {
		out[k] = bytes.Clone(v)
	}
	return out
}
