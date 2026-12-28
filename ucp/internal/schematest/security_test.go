package schematest

import (
	"strings"
	"testing"
	"time"
)

func TestSecurityBigRatExponentDoS(t *testing.T) {
	s, err := Compile([]byte(`{
		"type": "object",
		"properties": {
			"x": {"enum": [1, 2, 3]},
			"u": {"type": "array", "uniqueItems": true},
			"m": {"type": "number", "multipleOf": 0.5}
		}
	}`))
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	_ = s.ValidateJSON([]byte(`{"x": 1e99999999, "u": [1e99999999, 1e99999998]}`))
	if time.Since(start) > time.Second {
		t.Fatalf("giant exponent took %v", time.Since(start))
	}
	if err := s.ValidateJSON([]byte(`{"m": 1e99999999}`)); err == nil {
		t.Fatal("expected multipleOf to reject huge exponent")
	}
}

func TestSecurityExponentialObjectValidationDoS(t *testing.T) {
	var b strings.Builder
	b.WriteString(`{"type":"object","properties":{"a":`)
	const depth = 26
	for range depth {
		b.WriteString(`{"type":"object","properties":{"a":`)
	}
	b.WriteString(`{"type":"string"}`)
	for range depth {
		b.WriteString(`,"b":{"type":"integer"}}}`)
	}
	b.WriteString(`,"b":{"type":"integer"}}}`)
	s, err := Compile([]byte(b.String()))
	if err != nil {
		t.Fatal(err)
	}
	var doc strings.Builder
	for range depth + 1 {
		doc.WriteString(`{"b":1,"a":`)
	}
	doc.WriteString(`123`)
	for range depth + 1 {
		doc.WriteByte('}')
	}
	start := time.Now()
	if err := s.ValidateJSON([]byte(doc.String())); err == nil {
		t.Fatal("expected validation failure")
	}
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("nested invalid object validation took %v (exponential regression?)", elapsed)
	}
}

func TestSecurityIntegerPrecisionAndSubnormal(t *testing.T) {
	s, err := Compile([]byte(`{
		"type": "object",
		"properties": {
			"i": {"type": "integer"},
			"n": {"type": "number", "minimum": 0},
			"m": {"type": "number", "maximum": 9007199254740992}
		}
	}`))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.ValidateJSON([]byte(`{"i": 9007199254740992.5}`)); err == nil {
		t.Fatal("9007199254740992.5 must not pass type:integer")
	}
	if err := s.ValidateJSON([]byte(`{"i": 9007199254740992.0}`)); err != nil {
		t.Fatalf("9007199254740992.0 should pass type:integer: %v", err)
	}
	if err := s.ValidateJSON([]byte(`{"n": -1e-325}`)); err == nil {
		t.Fatal("-1e-325 must not pass minimum:0")
	}
	if err := s.ValidateJSON([]byte(`{"m": 9007199254740992.5}`)); err == nil {
		t.Fatal("9007199254740992.5 must not pass maximum:9007199254740992")
	}
}

func TestSecurityFormatsAndKeywords(t *testing.T) {
	s, err := Compile([]byte(`{
		"type": "object",
		"minProperties": 1,
		"maxProperties": 5,
		"properties": {
			"email": {"type": "string", "format": "email"},
			"uri": {"type": "string", "format": "uri"},
			"arr": {"type": "array", "prefixItems": [{"type": "string"}], "unevaluatedItems": false}
		}
	}`))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.ValidateJSON([]byte(`{"email": "Evil <a@b.com>"}`)); err == nil {
		t.Fatal("display-name email must be rejected")
	}
	if err := s.ValidateJSON([]byte(`{"uri": "https://example.com/a b"}`)); err == nil {
		t.Fatal("uri with space must be rejected")
	}
	if err := s.ValidateJSON([]byte(`{"arr": ["ok", 42]}`)); err == nil {
		t.Fatal("unevaluatedItems:false must reject extra item")
	}
	if err := s.ValidateJSON([]byte(`{}`)); err == nil {
		t.Fatal("minProperties:1 must reject empty object")
	}
	if err := s.ValidateJSON([]byte(`{"email": "alice@example.com", "uri": "https://example.com/ok", "arr": ["ok"]}`)); err != nil {
		t.Fatalf("valid payload rejected: %v", err)
	}
}
