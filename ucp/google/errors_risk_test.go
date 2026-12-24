package google

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
)

func TestCanonicalErrorAndWarningCodes(t *testing.T) {
	allErrors := []string{
		ErrCodeOutOfStock,
		ErrCodeItemUnavailable,
		ErrCodeItemIneligible,
		ErrCodeQuantityInvalidLimitExceeded,
		ErrCodeQuantityInvalidMinimumNotMet,
		ErrCodeTotalsInvalidMinimumNotMet,
		ErrCodeMissingBuyerInfo,
		ErrCodeAddressUndeliverable,
		ErrCodeAddressUnverifiable,
		ErrCodeMissingFulfillmentInfo,
		ErrCodeEligibilityInvalid,
		ErrCodeMissingBillingInfo,
		ErrCodeIdentityRequired,
		ErrCodeInsufficientScope,
		ErrCodePaymentDeclined,
		ErrCodePaymentFailed,
		ErrCodePaymentIneligible,
		ErrCodeRejectedForFraud,
	}
	if len(allErrors) != 18 {
		t.Fatalf("expected 18 error codes, got %d", len(allErrors))
	}
	for _, code := range allErrors {
		if !IsCanonicalErrorCode(code) {
			t.Errorf("IsCanonicalErrorCode(%q) = false, want true", code)
		}
		if IsWarningCode(code) {
			t.Errorf("IsWarningCode(%q) = true, want false", code)
		}
	}

	allWarnings := []string{
		WarnCodeTotalsChanged,
		WarnCodeDiscountCodeInvalid,
		WarnCodeDiscountCodeExpired,
		WarnCodeDiscountCodeAlreadyApplied,
		WarnCodeDiscountCodeCombinationDisallowed,
		WarnCodeDiscountCodeUserNotLoggedIn,
		WarnCodeDiscountCodeUserIneligible,
	}
	if len(allWarnings) != 7 {
		t.Fatalf("expected 7 warning codes, got %d", len(allWarnings))
	}
	for _, code := range allWarnings {
		if !IsWarningCode(code) {
			t.Errorf("IsWarningCode(%q) = false, want true", code)
		}
		if IsCanonicalErrorCode(code) {
			t.Errorf("IsCanonicalErrorCode(%q) = true, want false", code)
		}
	}

	if IsCanonicalErrorCode("unknown_code") || IsWarningCode("unknown_code") {
		t.Fatal("unknown_code should not match canonical sets")
	}
}

func TestMessageConstructorsSanitizePII(t *testing.T) {
	rec := NewRecoverableError(ErrCodePaymentDeclined, "Declined for ada@example.com phone 555-867-5309", "$.payment")
	if rec.Type != "error" || rec.Code != ErrCodePaymentDeclined || rec.Severity != SeverityRecoverable || rec.Path != "$.payment" {
		t.Fatalf("unexpected recoverable message: %+v", rec)
	}
	if strings.Contains(rec.Message, "ada@example.com") || strings.Contains(rec.Message, "555-867-5309") {
		t.Fatalf("PII leaked in message: %q", rec.Message)
	}

	unrec := NewUnrecoverableError(ErrCodeRejectedForFraud, "Order rejected", "")
	if unrec.Severity != SeverityUnrecoverable || unrec.Type != "error" {
		t.Fatalf("unexpected unrecoverable message: %+v", unrec)
	}

	esc := NewEscalationError(ErrCodeMissingBuyerInfo, "Complete details for bob@example.com", "$.buyer", "https://shop.example.com/checkout/1")
	if esc.Severity != SeverityRequiresBuyerInput || esc.ContinueURL != "https://shop.example.com/checkout/1" {
		t.Fatalf("unexpected escalation message: %+v", esc)
	}
	if strings.Contains(esc.Message, "bob@example.com") {
		t.Fatalf("PII leaked in escalation message: %q", esc.Message)
	}

	warn := NewDiscountWarning(WarnCodeDiscountCodeExpired, "Promo expired for user@example.com")
	if warn.Type != "warning" || warn.Code != WarnCodeDiscountCodeExpired || warn.Severity != "" {
		t.Fatalf("unexpected discount warning: %+v", warn)
	}
	if strings.Contains(warn.Message, "user@example.com") {
		t.Fatalf("PII leaked in warning: %q", warn.Message)
	}

	// Default severity when empty.
	def := NewErrorMessage(ErrCodeOutOfStock, "", "", "$.line_items[0]")
	if def.Severity != SeverityRecoverable || def.Message != ErrCodeOutOfStock {
		t.Fatalf("unexpected default error message: %+v", def)
	}
}

func TestParseAndExtractRiskSignals(t *testing.T) {
	// 2026-04-08+ canonical + Google-prefixed keys.
	rs := ParseRiskSignals(map[string]any{
		SignalGoogleIPAddress:               "198.51.100.42",
		SignalGoogleSessionStartTime:        int64(1744000000),
		SignalGoogleDeviceType:              "DESKTOP",
		SignalGoogleDeviceTimezone:          "America/Los_Angeles",
		SignalGoogleUserCountry:             "United States",
		SignalGoogleUserState:               "California",
		SignalUserAgent:                     "GoogleUCP/1.0",
		SignalGoogleLocale:                  "en-US",
		SignalGoogleViewportHeightPx:        900,
		SignalGoogleViewportWidthPx:         1440,
		SignalGoogleAVSFullResult:           "Y",
		SignalGoogleCVVResult:               "M",
		SignalGoogleAuthenticationTriggered: true,
		SignalGoogleAuthProcessedWith3DS:    false,
		"com.unknown.extra":                 map[string]any{"nested": 123},
	})
	if rs.IPAddress != "198.51.100.42" || rs.SessionStartTime != 1744000000 ||
		rs.DeviceType != "DESKTOP" || rs.DeviceTimezone != "America/Los_Angeles" ||
		rs.UserCountry != "United States" || rs.UserState != "California" ||
		rs.UserAgent != "GoogleUCP/1.0" || rs.Locale != "en-US" ||
		rs.ViewportHeightPx != 900 || rs.ViewportWidthPx != 1440 ||
		rs.AVSFullResult != "Y" || rs.CVVResult != "M" ||
		rs.AuthenticationTriggered == nil || !*rs.AuthenticationTriggered ||
		rs.AuthorizationProcessedWith3DS == nil || *rs.AuthorizationProcessedWith3DS {
		t.Fatalf("unexpected parsed risk signals: %+v", rs)
	}
	if _, ok := rs.Raw["com.unknown.extra"]; !ok {
		t.Fatal("expected unknown key to be preserved in Raw")
	}

	// Legacy 2026-01-23 fallback + wrong types ignored gracefully.
	legacyRS := ParseRiskSignals(map[string]any{
		schema.SignalBuyerIPKey:      "203.0.113.5",
		schema.SignalDeviceTypeKey:   "MOBILE",
		SignalLegacyUserCountry:      "Canada",
		SignalLegacyUserState:        "Ontario",
		SignalGoogleSessionStartTime: "not-a-number",
		SignalGoogleViewportWidthPx:  "bad",
	})
	if legacyRS.IPAddress != "203.0.113.5" || legacyRS.DeviceType != "MOBILE" ||
		legacyRS.UserCountry != "Canada" || legacyRS.UserState != "Ontario" ||
		legacyRS.SessionStartTime != 0 || legacyRS.ViewportWidthPx != 0 {
		t.Fatalf("unexpected legacy parsed signals: %+v", legacyRS)
	}

	// ExtractCheckoutRiskSignals merges legacy Extensions["risk_signals"] with canonical Signals.
	var req schema.CompleteCheckoutRequest
	rawJSON := `{
		"signals": {
			"com.google.ip_address": "198.51.100.99",
			"com.google.session_start_time": 1744123456,
			"com.google.viewport_width_px": 1280,
			"com.google.authentication_triggered": true
		},
		"risk_signals": {
			"user_country": "United Kingdom",
			"user_state": "London",
			"com.google.ip_address": "198.51.100.1"
		}
	}`
	if err := json.Unmarshal([]byte(rawJSON), &req); err != nil {
		t.Fatalf("unmarshal CompleteCheckoutRequest: %v", err)
	}
	extracted := ExtractCheckoutRiskSignals(&req)
	if extracted.IPAddress != "198.51.100.99" {
		t.Fatalf("expected req.Signals to take precedence over risk_signals, got IP=%q", extracted.IPAddress)
	}
	if extracted.UserCountry != "United Kingdom" || extracted.UserState != "London" ||
		extracted.SessionStartTime != 1744123456 || extracted.ViewportWidthPx != 1280 ||
		extracted.AuthenticationTriggered == nil || !*extracted.AuthenticationTriggered {
		t.Fatalf("unexpected extracted checkout signals: %+v", extracted)
	}

	// Nil request returns empty RiskSignals cleanly.
	if empty := ExtractCheckoutRiskSignals(nil); empty.IPAddress != "" || len(empty.Raw) != 0 {
		t.Fatalf("expected empty RiskSignals for nil request, got %+v", empty)
	}

	// All 10 unprefixed 2026-01-23 risk signal keys map cleanly.
	unprefixed := ParseRiskSignals(map[string]any{
		SignalLegacyIPAddress:        "198.51.100.42",
		SignalLegacySessionStartTime: json.Number("1744129999"),
		SignalLegacyDeviceType:       "TABLET",
		SignalLegacyDeviceTimezone:   "UTC",
		SignalLegacyUserCountry:      "US",
		SignalLegacyUserState:        "NY",
		SignalLegacyUserAgent:        "TestAgent/1.0",
		SignalLegacyLocale:           "en-US",
		SignalLegacyViewportHeightPx: json.Number("900"),
		SignalLegacyViewportWidthPx:  json.Number("1440"),
	})
	if unprefixed.IPAddress != "198.51.100.42" || unprefixed.SessionStartTime != 1744129999 ||
		unprefixed.DeviceType != "TABLET" || unprefixed.DeviceTimezone != "UTC" ||
		unprefixed.UserCountry != "US" || unprefixed.UserState != "NY" ||
		unprefixed.UserAgent != "TestAgent/1.0" || unprefixed.Locale != "en-US" ||
		unprefixed.ViewportHeightPx != 900 || unprefixed.ViewportWidthPx != 1440 {
		t.Fatalf("unprefixed 2026-01-23 risk signals mismatch: %+v", unprefixed)
	}

	// json.Number overflowing int64 yields 0 safely.
	overflow := ParseRiskSignals(map[string]any{
		SignalGoogleSessionStartTime: json.Number("99999999999999999999999999"),
	})
	if overflow.SessionStartTime != 0 {
		t.Fatalf("expected 0 on int64 overflow, got %d", overflow.SessionStartTime)
	}

	// Create/Update checkout request helpers.
	var createReq schema.CreateCheckoutRequest
	if err := json.Unmarshal([]byte(`{"currency":"USD","signals":{"com.google.device_type":"MOBILE"}}`), &createReq); err != nil {
		t.Fatal(err)
	}
	if ExtractCreateCheckoutRiskSignals(&createReq).DeviceType != "MOBILE" {
		t.Fatal("ExtractCreateCheckoutRiskSignals failed")
	}
	var updateReq schema.UpdateCheckoutRequest
	if err := json.Unmarshal([]byte(`{"signals":{"com.google.locale":"fr-FR"}}`), &updateReq); err != nil {
		t.Fatal(err)
	}
	if ExtractUpdateCheckoutRiskSignals(&updateReq).Locale != "fr-FR" {
		t.Fatal("ExtractUpdateCheckoutRiskSignals failed")
	}

	// Escalation error URL safety checks.
	safeEsc := NewEscalationError(ErrCodeAddressUnverifiable, "verify", "$.fulfillment", "javascript:alert(1)")
	if safeEsc.ContinueURL != "" {
		t.Fatalf("expected invalid escalation continue_url dropped, got %q", safeEsc.ContinueURL)
	}
	if _, err := NewEscalationErrorChecked(ErrCodeAddressUnverifiable, "verify", "$.fulfillment", "http://insecure.example/x"); err == nil {
		t.Fatal("expected NewEscalationErrorChecked to reject non-HTTPS URL")
	}
	checked, err := NewEscalationErrorChecked(ErrCodeAddressUnverifiable, "verify", "$.fulfillment", "https://shop.example.com/verify")
	if err != nil || checked.ContinueURL != "https://shop.example.com/verify" {
		t.Fatalf("unexpected checked escalation error: %+v err=%v", checked, err)
	}
}
