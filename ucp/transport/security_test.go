package transport

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestValidateResourceIDAndIdempotencyKey(t *testing.T) {
	for _, bad := range []string{"", ".", "..", "a/../b", "a/b", "a\\b", "a%2fb", "a?b", "a#b", "a b", "a\nb", strings.Repeat("x", 257)} {
		if err := ValidateResourceID(bad); err == nil {
			t.Errorf("ValidateResourceID(%q) = nil, want error", bad)
		}
	}
	for _, good := range []string{"chk_123", "ord-abc.1", "cart~v2"} {
		if err := ValidateResourceID(good); err != nil {
			t.Errorf("ValidateResourceID(%q) unexpected error: %v", good, err)
		}
	}

	for _, bad := range []string{"key with space", "key\r\n", strings.Repeat("k", 257)} {
		if err := ValidateIdempotencyKey(bad); err == nil {
			t.Errorf("ValidateIdempotencyKey(%q) = nil, want error", bad)
		}
	}
	if err := ValidateIdempotencyKey(""); err != nil {
		t.Errorf("ValidateIdempotencyKey(empty) = %v, want nil", err)
	}
}

func TestBuildSafeHTTPClientClonedDefaultTransportRetainsSSRF(t *testing.T) {
	clonedTr := http.DefaultTransport.(*http.Transport).Clone()
	safe := BuildSafeHTTPClientWithOptions(&http.Client{Transport: clonedTr}, false, false)
	safeTr, ok := safe.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("expected *http.Transport, got %T", safe.Transport)
	}
	if safeTr == clonedTr {
		t.Fatal("expected cloned default transport to be replaced with SSRF-guarded transport")
	}
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://127.0.0.1:1/", nil)
	if _, err := safe.Do(req); err == nil {
		t.Fatal("expected SSRF dial control to block loopback")
	}
}

func TestParseRetryAfterOverflow(t *testing.T) {
	d, ok := ParseRetryAfter("999999999999999999", time.Now())
	if !ok || d != 30*time.Second {
		t.Fatalf("ParseRetryAfter overflow = (%v, %v), want (30s, true)", d, ok)
	}
}

func TestWriteJSONErrorGeneric500(t *testing.T) {
	rec := httptest.NewRecorder()
	WriteJSONError(rec, errors.New("secret sql password failed"))
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", rec.Code)
	}
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatal("missing nosniff header")
	}
	if strings.Contains(rec.Body.String(), "secret") {
		t.Fatalf("internal 500 error leaked: %s", rec.Body.String())
	}
}

func TestRawHasAP2PayloadNested(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		want bool
	}{
		{"top_level", `{"ap2":{}}`, true},
		{"payment_data_nested", `{"payment_data":{"ap2":{"x":1}}}`, true},
		{"instruments_array", `{"instruments":[{"id":"1","ap2":{"x":1}}]}`, true},
		{"payment_instruments", `{"payment":{"instruments":[{"ap2":{"x":1}}]}}`, true},
		{"none", `{"payment":{"instruments":[{"id":"1"}]}}`, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := rawHasAP2Payload(json.RawMessage(tc.raw)); got != tc.want {
				t.Fatalf("rawHasAP2Payload(%s) = %v, want %v", tc.raw, got, tc.want)
			}
		})
	}
}

func TestReadLimitedWithHint(t *testing.T) {
	data, err := ReadLimitedWithHint(bytes.NewReader([]byte("hello")), 10, 5)
	if err != nil || string(data) != "hello" {
		t.Fatalf("ReadLimitedWithHint = (%q, %v), want (\"hello\", nil)", data, err)
	}
}
