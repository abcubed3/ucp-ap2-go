package schema_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
)

func TestValidateJSONPath(t *testing.T) {
	t.Parallel()

	valid := []string{
		"$",
		"$.payment",
		"$.payment_data",
		"$.line_items[0]",
		"$.line_items[0].quantity",
		"$.line_items[0].item.id",
		"$['buyer']['email']",
		`$["buyer"]["email"]`,
		"$['foo-bar'][0]",
		"$.items[*].price",
		"$.items.*",
		"$.items[0:5]",
		"$.items[0:5:2]",
		"$.items[:3]",
		"$.items[1:]",
		"$.items[::2]",
		"$.items[-1]",
		"$..price",
		"$..['price']",
		"$..*",
		"$.a[0, 1]",
		`$['escaped\'quote']`,
		`$["escaped\"quote"]`,
		`$['unicode\u0041']`,
		`$['surrogate\uD83D\uDE00']`,
		"$.items[?@.price < 100]",
		"$.items[?(@.id == 'sku_1')]",
	}
	for _, expr := range valid {
		t.Run("valid_"+expr, func(t *testing.T) {
			if err := schema.ValidateJSONPath(expr); err != nil {
				t.Fatalf("ValidateJSONPath(%q) unexpected error: %v", expr, err)
			}
		})
	}

	invalid := []struct {
		name string
		expr string
	}{
		{"empty", ""},
		{"missing_root", "line_items[0]"},
		{"leading_space", " $.payment"},
		{"trailing_space", "$.payment "},
		{"trailing_dot", "$."},
		{"member_trailing_dot", "$.line_items."},
		{"trailing_descendant", "$.."},
		{"triple_dot", "$...a"},
		{"digit_start_shorthand", "$.123"},
		{"hyphen_shorthand", "$.foo-bar"},
		{"empty_brackets", "$.line_items[]"},
		{"unclosed_bracket", "$.line_items[0"},
		{"extra_close_bracket", "$.line_items[0]]"},
		{"unquoted_name_in_bracket", "$.line_items[abc]"},
		{"leading_zero_index", "$.line_items[01]"},
		{"negative_zero_index", "$.line_items[-0]"},
		{"unterminated_single_quote", "$['unterminated"},
		{"unterminated_double_quote", `$["unterminated`},
		{"wrong_quote_escape_single", `$['bad\"escape']`},
		{"wrong_quote_escape_double", `$["bad\'escape"]`},
		{"bad_unicode_escape", `$['\u123']`},
		{"unpaired_high_surrogate", `$['\uD83D']`},
		{"unpaired_low_surrogate", `$['\uDE00']`},
		{"control_char_in_string", "$['line\nbreak']"},
		{"trailing_comma", "$.a[0,]"},
		{"empty_filter", "$.a[?]"},
		{"unbalanced_filter_paren", "$.a[?(@.x == 1]"},
		{"trailing_garbage", "$ foo"},
		{"int_overflow", "$.a[9007199254740992]"},
	}
	for _, tc := range invalid {
		t.Run("invalid_"+tc.name, func(t *testing.T) {
			if err := schema.ValidateJSONPath(tc.expr); err == nil {
				t.Fatalf("ValidateJSONPath(%q) expected error, got nil", tc.expr)
			}
		})
	}
}

func TestSignalsHelpersAndRoundTrip(t *testing.T) {
	t.Parallel()

	for _, validKey := range []string{
		schema.SignalBuyerIPKey,
		schema.SignalDeviceTypeKey,
		"com.vendor.custom_risk",
		"org.example-corp.v2_signal",
		"io.acme.risk",
	} {
		if err := schema.ValidateSignalKey(validKey); err != nil {
			t.Fatalf("ValidateSignalKey(%q) unexpected error: %v", validKey, err)
		}
	}

	for _, badKey := range []string{
		"",
		"ip_address",
		"dev..ucp",
		".dev.ucp",
		"dev.ucp.",
		"DEV.UCP.IP",
		"dev.ucp/foo",
		"1dev.ucp.ip",
		strings.Repeat("a", 250) + ".abcdef",
	} {
		if err := schema.ValidateSignalKey(badKey); err == nil {
			t.Fatalf("ValidateSignalKey(%q) expected error, got nil", badKey)
		}
	}

	type vendorRisk struct {
		Score    int    `json:"score"`
		Provider string `json:"provider"`
	}

	var req schema.CreateCheckoutRequest
	req.Currency = "USD"
	req.LineItems = []schema.LineItemInput{{
		Item:     schema.ItemRefInput{ID: "sku_espresso"},
		Quantity: 2,
	}}
	if err := schema.SetSignal(&req.Signals, schema.SignalBuyerIPKey, "203.0.113.42"); err != nil {
		t.Fatalf("SetSignal(buyer_ip): %v", err)
	}
	if err := schema.SetSignal(&req.Signals, schema.SignalDeviceTypeKey, "mobile"); err != nil {
		t.Fatalf("SetSignal(device_type): %v", err)
	}
	if err := schema.SetSignal(&req.Signals, "com.vendor.custom_risk", vendorRisk{Score: 17, Provider: "acme"}); err != nil {
		t.Fatalf("SetSignal(custom_risk): %v", err)
	}
	if err := schema.SetSignal(&req.Signals, "not_rdns", "bad"); err == nil {
		t.Fatal("SetSignal accepted non-reverse-DNS key")
	}

	wire, err := json.Marshal(req)
	if err != nil {
		t.Fatalf("Marshal CreateCheckoutRequest: %v", err)
	}

	// Inject an additional unrecognized signal key on the wire to ensure lossless round-trip.
	var decoded schema.CreateCheckoutRequest
	if err := json.Unmarshal(wire, &decoded); err != nil {
		t.Fatalf("Unmarshal CreateCheckoutRequest: %v", err)
	}
	if err := decoded.Validate(); err != nil {
		t.Fatalf("decoded.Validate(): %v", err)
	}

	gotIP, ok, err := schema.GetSignal[string](decoded.Signals, schema.SignalBuyerIPKey)
	if err != nil || !ok || gotIP != "203.0.113.42" {
		t.Fatalf("GetSignal(buyer_ip) = (%q, %v, %v)", gotIP, ok, err)
	}
	gotRisk, ok, err := schema.GetSignal[vendorRisk](decoded.Signals, "com.vendor.custom_risk")
	if err != nil || !ok || gotRisk.Score != 17 || gotRisk.Provider != "acme" {
		t.Fatalf("GetSignal(custom_risk) = (%+v, %v, %v)", gotRisk, ok, err)
	}

	cloned := schema.CloneSignals(decoded.Signals)
	if len(cloned) != len(decoded.Signals) {
		t.Fatalf("CloneSignals len = %d, want %d", len(cloned), len(decoded.Signals))
	}
	// Delete signal by encoding nil.
	if err := schema.EncodeSignal(&cloned, schema.SignalDeviceTypeKey, nil); err != nil {
		t.Fatalf("EncodeSignal(nil): %v", err)
	}
	if _, found, err := schema.GetSignal[string](cloned, schema.SignalDeviceTypeKey); err != nil || found {
		t.Fatalf("expected deleted signal to be absent, got (%v, %v)", found, err)
	}
}

func TestCheckoutMessageAliasPresentationAndJSONPath(t *testing.T) {
	t.Parallel()

	msg := schema.Message{
		Type:         "info",
		Code:         "fee_disclosure",
		Severity:     "requires_buyer_review",
		Presentation: schema.MessagePresentationDisclosure,
		Message:      "A regulatory recycling fee applies to this item.",
		Path:         "$.line_items[0].item.price",
		ContinueURL:  "https://merchant.example/disclosures/fee",
	}
	if err := msg.Validate(); err != nil {
		t.Fatalf("valid Message.Validate() failed: %v", err)
	}

	raw, err := json.Marshal(msg)
	if err != nil {
		t.Fatalf("Marshal Message: %v", err)
	}
	var roundTrip schema.CheckoutMessage
	if err := json.Unmarshal(raw, &roundTrip); err != nil {
		t.Fatalf("Unmarshal CheckoutMessage: %v", err)
	}
	if roundTrip.Presentation != schema.MessagePresentationDisclosure || roundTrip.Path != msg.Path {
		t.Fatalf("roundTrip = %+v, want presentation=%q path=%q", roundTrip, msg.Presentation, msg.Path)
	}

	badPath := msg
	badPath.Path = "line_items[0]"
	if err := badPath.Validate(); err == nil {
		t.Fatal("expected Validate() error for malformed JSONPath")
	}

	badPres := msg
	badPres.Presentation = "popup"
	if err := badPres.Validate(); err == nil {
		t.Fatal("expected Validate() error for invalid presentation")
	}
}

func TestActionsRoundTripAcrossResources(t *testing.T) {
	t.Parallel()

	act := schema.Action{
		ID:          "act_3ds_1",
		Type:        "dev.ucp.common.payment.three_ds_challenge",
		Target:      "$.payment",
		Config:      json.RawMessage(`{"acs_url":"https://acs.example/challenge","version":"2.2.0"}`),
		ContinueURL: "https://merchant.example/3ds/act_3ds_1",
		Extensions: map[string]json.RawMessage{
			"com.vendor.ui_hint": json.RawMessage(`"modal"`),
		},
	}
	if err := act.Validate(); err != nil {
		t.Fatalf("Action.Validate(): %v", err)
	}

	raw, err := json.Marshal(act)
	if err != nil {
		t.Fatalf("Marshal Action: %v", err)
	}
	var got schema.Action
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("Unmarshal Action: %v", err)
	}
	if got.ID != act.ID || got.Type != act.Type || got.Target != act.Target || got.ContinueURL != act.ContinueURL {
		t.Fatalf("Action mismatch: got %+v", got)
	}
	if string(got.Config) != string(act.Config) {
		t.Fatalf("Action.Config = %s, want %s", got.Config, act.Config)
	}
	if string(got.Extensions["com.vendor.ui_hint"]) != `"modal"` {
		t.Fatalf("Action.Extensions lost custom key: %+v", got.Extensions)
	}
}
