package google

import (
	"bytes"
	"encoding/json"
	"maps"
	"math"
	"net/netip"
	"strconv"
	"strings"

	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
)

// Risk signal keys used by Google UCP across 2026-04-08+ and 2026-01-23 payloads.
const (
	SignalGoogleIPAddress                 = "com.google.ip_address"
	SignalGoogleSessionStartTime          = "com.google.session_start_time"
	SignalGoogleDeviceType                = "com.google.device_type"
	SignalGoogleDeviceTimezone            = "com.google.device_timezone"
	SignalGoogleUserCountry               = "com.google.user_country"
	SignalGoogleUserState                 = "com.google.user_state"
	SignalUserAgent                       = "dev.ucp.user_agent"
	SignalGoogleLocale                    = "com.google.locale"
	SignalGoogleViewportHeightPx          = "com.google.viewport_height_px"
	SignalGoogleViewportWidthPx           = "com.google.viewport_width_px"
	SignalGoogleAVSFullResult             = "com.google.avs_full_result"
	SignalGoogleCVVResult                 = "com.google.cvv_result"
	SignalGoogleAuthenticationTriggered = "com.google.authentication_triggered"
	SignalGoogleAuthProcessedWith3DS    = "com.google.authorization_processed_with_3ds"
	SignalGoogleUserAgent               = "com.google.user_agent"

	SignalLegacyIPAddress        = "ip_address"
	SignalLegacySessionStartTime = "session_start_time"
	SignalLegacyDeviceType       = "device_type"
	SignalLegacyDeviceTimezone   = "device_timezone"
	SignalLegacyUserCountry      = "user_country"
	SignalLegacyUserState        = "user_state"
	SignalLegacyUserAgent        = "user_agent"
	SignalLegacyLocale           = "locale"
	SignalLegacyViewportHeightPx = "viewport_height_px"
	SignalLegacyViewportWidthPx  = "viewport_width_px"
)

// RiskSignals holds parsed Google and UCP risk signals from a complete_checkout
// request, supporting both 2026-04-08+ (com.google.* / dev.ucp.*) and legacy
// 2026-01-23 (user_country / user_state) keys while preserving all raw entries.
type RiskSignals struct {
	IPAddress                     string         `json:"ip_address,omitzero"`
	SessionStartTime              int64          `json:"session_start_time,omitzero"`
	DeviceType                    string         `json:"device_type,omitzero"`
	DeviceTimezone                string         `json:"device_timezone,omitzero"`
	UserCountry                   string         `json:"user_country,omitzero"`
	UserState                     string         `json:"user_state,omitzero"`
	UserAgent                     string         `json:"user_agent,omitzero"`
	Locale                        string         `json:"locale,omitzero"`
	ViewportHeightPx              int            `json:"viewport_height_px,omitzero"`
	ViewportWidthPx               int            `json:"viewport_width_px,omitzero"`
	AVSFullResult                 string         `json:"avs_full_result,omitzero"`
	CVVResult                     string         `json:"cvv_result,omitzero"`
	AuthenticationTriggered       *bool          `json:"authentication_triggered,omitzero"`
	AuthorizationProcessedWith3DS *bool          `json:"authorization_processed_with_3ds,omitzero"`
	Raw                           map[string]any `json:"raw,omitzero"`
}

// ParseRiskSignals extracts known Google and UCP risk signals from raw while
// gracefully ignoring unknown keys or mismatched value types and preserving a
// shallow copy in Raw.
func ParseRiskSignals(raw map[string]any) RiskSignals {
	return parseRiskSignals(raw, true)
}

func parseRiskSignals(raw map[string]any, clone bool) RiskSignals {
	if len(raw) == 0 {
		return RiskSignals{}
	}
	rsRaw := raw
	if clone {
		rsRaw = maps.Clone(raw)
	}
	rs := RiskSignals{
		Raw: rsRaw,
	}

	rawIP := firstSignalString(raw, SignalGoogleIPAddress, schema.SignalBuyerIPKey, SignalLegacyIPAddress)
	if rawIP != "" {
		if addr, err := netip.ParseAddr(rawIP); err == nil {
			rs.IPAddress = addr.String()
		}
	}
	rs.SessionStartTime = signalInt64(raw, SignalGoogleSessionStartTime, SignalLegacySessionStartTime)
	rs.DeviceType = firstSignalString(raw, SignalGoogleDeviceType, schema.SignalDeviceTypeKey, SignalLegacyDeviceType)
	rs.DeviceTimezone = firstSignalString(raw, SignalGoogleDeviceTimezone, SignalLegacyDeviceTimezone)
	rs.UserCountry = firstSignalString(raw, SignalGoogleUserCountry, SignalLegacyUserCountry)
	rs.UserState = firstSignalString(raw, SignalGoogleUserState, SignalLegacyUserState)
	rs.UserAgent = firstSignalString(raw, SignalUserAgent, SignalGoogleUserAgent, SignalLegacyUserAgent)
	rs.Locale = firstSignalString(raw, SignalGoogleLocale, SignalLegacyLocale)
	if vh := signalInt(raw, SignalGoogleViewportHeightPx, SignalLegacyViewportHeightPx); vh >= 0 {
		rs.ViewportHeightPx = vh
	}
	if vw := signalInt(raw, SignalGoogleViewportWidthPx, SignalLegacyViewportWidthPx); vw >= 0 {
		rs.ViewportWidthPx = vw
	}
	rs.AVSFullResult = firstSignalString(raw, SignalGoogleAVSFullResult)
	rs.CVVResult = firstSignalString(raw, SignalGoogleCVVResult)
	rs.AuthenticationTriggered = signalBoolPtr(raw, SignalGoogleAuthenticationTriggered)
	rs.AuthorizationProcessedWith3DS = signalBoolPtr(raw, SignalGoogleAuthProcessedWith3DS)
	return rs
}

// ExtractCheckoutRiskSignals extracts [RiskSignals] from a
// [*schema.CompleteCheckoutRequest], reading both canonical req.Signals and
// legacy req.Extensions["risk_signals"] (with req.Signals taking precedence).
func ExtractCheckoutRiskSignals(req *schema.CompleteCheckoutRequest) RiskSignals {
	if req == nil {
		return RiskSignals{}
	}
	return extractSignalsFromMaps(req.Signals, req.Extensions)
}

// ExtractCreateCheckoutRiskSignals extracts [RiskSignals] from a
// [*schema.CreateCheckoutRequest], reading both canonical req.Signals and
// legacy req.Extensions["risk_signals"] (with req.Signals taking precedence).
func ExtractCreateCheckoutRiskSignals(req *schema.CreateCheckoutRequest) RiskSignals {
	if req == nil {
		return RiskSignals{}
	}
	return extractSignalsFromMaps(req.Signals, req.Extensions)
}

// ExtractUpdateCheckoutRiskSignals extracts [RiskSignals] from a
// [*schema.UpdateCheckoutRequest], reading both canonical req.Signals and
// legacy req.Extensions["risk_signals"] (with req.Signals taking precedence).
func ExtractUpdateCheckoutRiskSignals(req *schema.UpdateCheckoutRequest) RiskSignals {
	if req == nil {
		return RiskSignals{}
	}
	return extractSignalsFromMaps(req.Signals, req.Extensions)
}

func extractSignalsFromMaps(signals, extensions map[string]json.RawMessage) RiskSignals {
	if len(signals) == 0 && len(extensions["risk_signals"]) == 0 {
		return RiskSignals{}
	}
	merged := make(map[string]any, len(signals))

	// Legacy 2026-01-23 / 2026-04-08 payloads may carry top-level "risk_signals".
	if rawBlock, ok := extensions["risk_signals"]; ok {
		trimmed := bytes.TrimSpace(rawBlock)
		if len(trimmed) > 0 && trimmed[0] == '{' {
			var legacyMap map[string]any
			dec := json.NewDecoder(bytes.NewReader(trimmed))
			dec.UseNumber()
			if err := dec.Decode(&legacyMap); err == nil {
				maps.Copy(merged, legacyMap)
			}
		}
	}

	for k, rawVal := range signals {
		trimmed := bytes.TrimSpace(rawVal)
		if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
			continue
		}
		if trimmed[0] == '-' || (trimmed[0] >= '0' && trimmed[0] <= '9') {
			merged[k] = json.Number(trimmed)
			continue
		}
		var val any
		if err := json.Unmarshal(trimmed, &val); err == nil {
			merged[k] = val
		}
	}

	return parseRiskSignals(merged, false)
}

func firstSignalString(raw map[string]any, keys ...string) string {
	for _, k := range keys {
		v, ok := raw[k]
		if !ok || v == nil {
			continue
		}
		if s, ok := v.(string); ok {
			if trimmed := strings.TrimSpace(s); trimmed != "" {
				hasCtrl := false
				for i := range len(trimmed) {
					if trimmed[i] < 0x20 || trimmed[i] == 0x7f {
						hasCtrl = true
						break
					}
				}
				if hasCtrl {
					continue
				}
				return trimmed
			}
		}
	}
	return ""
}

func signalInt64(raw map[string]any, keys ...string) int64 {
	for _, key := range keys {
		v, ok := raw[key]
		if !ok || v == nil {
			continue
		}
		switch n := v.(type) {
		case int64:
			return n
		case int:
			return int64(n)
		case int32:
			return int64(n)
		case uint64:
			if n <= math.MaxInt64 {
				return int64(n)
			}
		case uint:
			if uint64(n) <= math.MaxInt64 {
				return int64(n)
			}
		case float64:
			if !math.IsNaN(n) && !math.IsInf(n, 0) && math.Trunc(n) == n && n >= math.MinInt64 && n < float64(math.MaxInt64) {
				return int64(n)
			}
		case json.Number:
			if i, err := n.Int64(); err == nil {
				return i
			}
			if f, err := n.Float64(); err == nil && !math.IsNaN(f) && !math.IsInf(f, 0) && math.Trunc(f) == f && f >= math.MinInt64 && f < float64(math.MaxInt64) {
				return int64(f)
			}
		case string:
			if i, err := strconv.ParseInt(strings.TrimSpace(n), 10, 64); err == nil {
				return i
			}
		}
	}
	return 0
}

func signalInt(raw map[string]any, keys ...string) int {
	v := signalInt64(raw, keys...)
	if v < math.MinInt || v > math.MaxInt {
		return 0
	}
	return int(v)
}

func signalBoolPtr(raw map[string]any, key string) *bool {
	v, ok := raw[key]
	if !ok || v == nil {
		return nil
	}
	b, ok := v.(bool)
	if !ok {
		return nil
	}
	return &b
}
