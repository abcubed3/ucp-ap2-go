package google

import (
	"bytes"
	"strings"
	"testing"
)

func TestFeedWriteAndParseRoundTrip(t *testing.T) {
	if got := FormatNativeCommerceValue(true, true); got != "TRUE:TRUE" {
		t.Fatalf("got %q, want TRUE:TRUE", got)
	}
	if got := FormatNativeCommerceValue(true, false); got != "TRUE:FALSE" {
		t.Fatalf("got %q, want TRUE:FALSE", got)
	}
	if got := FormatNativeCommerceValue(false, true); got != "FALSE:TRUE" {
		t.Fatalf("got %q, want FALSE:TRUE", got)
	}
	if got := FormatNativeCommerceValue(false, false); got != "FALSE:FALSE" {
		t.Fatalf("got %q, want FALSE:FALSE", got)
	}

	// Without merchant_item_id -> 2-column TSV.
	rows2 := []FeedEligibilityRow{
		{ID: "offer_1", CheckoutEligibility: true, CartEligibility: true},
		{ID: "offer_2", CheckoutEligibility: false, CartEligibility: true},
	}
	var buf2 bytes.Buffer
	if err := WriteNativeCommerceFeedTSV(&buf2, rows2); err != nil {
		t.Fatalf("WriteNativeCommerceFeedTSV(2-col): %v", err)
	}
	if strings.Contains(buf2.String(), FeedColumnMerchantItemID) {
		t.Fatalf("unexpected merchant_item_id column when unused:\n%s", buf2.String())
	}
	parsed2, issues2, err := ParseNativeCommerceFeedTSV(&buf2)
	if err != nil || len(issues2) != 0 {
		t.Fatalf("ParseNativeCommerceFeedTSV(2-col) = (%+v, %v, %v)", parsed2, issues2, err)
	}
	if len(parsed2) != 2 || parsed2[0] != rows2[0] || parsed2[1] != rows2[1] {
		t.Fatalf("2-col roundtrip mismatch: got %+v, want %+v", parsed2, rows2)
	}

	// With merchant_item_id -> 3-column TSV.
	rows3 := []FeedEligibilityRow{
		{ID: "offer_1", MerchantItemID: "SKU-001", CheckoutEligibility: true, CartEligibility: false},
		{ID: "offer_2", MerchantItemID: "", CheckoutEligibility: false, CartEligibility: false},
	}
	var buf3 bytes.Buffer
	if err := WriteNativeCommerceFeedTSV(&buf3, rows3); err != nil {
		t.Fatalf("WriteNativeCommerceFeedTSV(3-col): %v", err)
	}
	parsed3, issues3, err := ParseNativeCommerceFeedTSV(&buf3)
	if err != nil || len(issues3) != 0 {
		t.Fatalf("ParseNativeCommerceFeedTSV(3-col) = (%+v, %v, %v)", parsed3, issues3, err)
	}
	if len(parsed3) != 2 || parsed3[0] != rows3[0] || parsed3[1] != rows3[1] {
		t.Fatalf("3-col roundtrip mismatch: got %+v, want %+v", parsed3, rows3)
	}
}

func TestFeedValidationAndInjectionRejection(t *testing.T) {
	// Write rejects duplicates, empty ID, tab/newline injection.
	badWrites := [][]FeedEligibilityRow{
		{{ID: ""}},
		{{ID: "dup"}, {ID: "dup"}},
		{{ID: "bad\tid"}},
		{{ID: "bad\nid"}},
		{{ID: "ok", MerchantItemID: "sku\r\ninjected"}},
	}
	for i, rows := range badWrites {
		var buf bytes.Buffer
		if err := WriteNativeCommerceFeedTSV(&buf, rows); err == nil {
			t.Errorf("case %d: expected error for invalid rows %+v", i, rows)
		}
	}

	// Parse handles UTF-8 BOM, CRLF, arbitrary column order, and reports row-level issues.
	raw := "\uFEFFnative_commerce(checkout_eligibility:cart_eligibility)\tid\tmerchant_item_id\r\n" +
		"TRUE:TRUE\toffer_1\tSKU-1\r\n" +
		"TRUE:FALSE\toffer_1\tSKU-DUP\r\n" + // duplicate ID
		"YES:NO\toffer_2\tSKU-2\r\n" + // invalid native_commerce
		"TRUE:TRUE\t\tSKU-3\r\n" + // empty ID
		"ONLY_TWO_COLS\toffer_4\r\n" // wrong column count

	rows, issues, err := ParseNativeCommerceFeedTSV(strings.NewReader(raw))
	if err != nil {
		t.Fatalf("ParseNativeCommerceFeedTSV unexpected hard error: %v", err)
	}
	if len(rows) != 1 || rows[0].ID != "offer_1" || rows[0].MerchantItemID != "SKU-1" {
		t.Fatalf("unexpected valid rows: %+v", rows)
	}
	if len(issues) != 4 {
		t.Fatalf("expected 4 validation issues, got %d: %v", len(issues), issues)
	}
	wantCodes := map[string]bool{
		"duplicate_id":            false,
		"invalid_native_commerce": false,
		"invalid_id":              false,
		"column_count":            false,
	}
	for _, iss := range issues {
		if _, ok := wantCodes[iss.Code]; ok {
			wantCodes[iss.Code] = true
		}
	}
	for code, seen := range wantCodes {
		if !seen {
			t.Errorf("expected issue code %q not found in %v", code, issues)
		}
	}

	// Missing required headers return hard error.
	if _, _, err := ParseNativeCommerceFeedTSV(strings.NewReader("id\tother\n1\t2\n")); err == nil {
		t.Fatal("expected error for missing native_commerce header")
	}
	if _, _, err := ParseNativeCommerceFeedTSV(strings.NewReader("")); err == nil {
		t.Fatal("expected error for empty feed")
	}
	if _, _, err := ParseNativeCommerceFeedTSV(nil); err == nil {
		t.Fatal("expected error for nil reader")
	}
	if err := WriteNativeCommerceFeedTSV(nil, nil); err == nil {
		t.Fatal("expected error for nil writer")
	}
	var emptyBuf strings.Builder
	if err := WriteNativeCommerceFeedTSV(&emptyBuf, nil); err != nil {
		t.Fatalf("empty rows should still write header: %v", err)
	}
	if !strings.Contains(emptyBuf.String(), FeedColumnNativeCommerce) {
		t.Fatalf("expected header in empty feed output, got %q", emptyBuf.String())
	}
	if err := WriteNativeCommerceFeedTSV(&emptyBuf, []FeedEligibilityRow{{ID: " bad "}}); err == nil {
		t.Fatal("expected error for leading/trailing whitespace in ID")
	}
	if err := WriteNativeCommerceFeedTSV(&emptyBuf, []FeedEligibilityRow{{ID: "bad\x7fid"}}); err == nil {
		t.Fatal("expected error for DEL control char in ID")
	}
	if _, _, err := ParseNativeCommerceFeedTSV(strings.NewReader("id\tid\tnative_commerce(checkout_eligibility:cart_eligibility)\n1\t2\tTRUE:TRUE\n")); err == nil {
		t.Fatal("expected error for duplicate header columns")
	}
}
