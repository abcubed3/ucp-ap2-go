package schematest

import (
	"fmt"
	"strings"
	"testing"
)

func BenchmarkValidateJSONEndToEnd(b *testing.B) {
	s, err := Compile([]byte(`{
		"type": "object",
		"required": ["id", "currency", "totals"],
		"properties": {
			"id": {"type": "string", "minLength": 1},
			"currency": {"type": "string", "pattern": "^[A-Z]{3}$"},
			"totals": {
				"type": "array",
				"items": {
					"type": "object",
					"required": ["type", "amount"],
					"properties": {
						"type": {"type": "string"},
						"amount": {"type": "integer", "minimum": 0}
					}
				}
			}
		}
	}`))
	if err != nil {
		b.Fatal(err)
	}
	payload := []byte(`{"id":"chk_1","currency":"USD","totals":[{"type":"subtotal","amount":1900},{"type":"tax","amount":150},{"type":"total","amount":2050}]}`)
	b.ReportAllocs()
	for b.Loop() {
		if err := s.ValidateJSON(payload); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkValidateObjectErrorPath(b *testing.B) {
	var sb strings.Builder
	sb.WriteString(`{"type":"object","properties":{"a":`)
	const depth = 12
	for range depth {
		sb.WriteString(`{"type":"object","properties":{"a":`)
	}
	sb.WriteString(`{"type":"string"}`)
	for range depth {
		sb.WriteString(`,"b":{"type":"integer"}}}`)
	}
	sb.WriteString(`,"b":{"type":"integer"}}}`)
	s, err := Compile([]byte(sb.String()))
	if err != nil {
		b.Fatal(err)
	}
	var doc strings.Builder
	for range depth + 1 {
		doc.WriteString(`{"b":1,"a":`)
	}
	doc.WriteString(`123`)
	for range depth + 1 {
		doc.WriteByte('}')
	}
	raw := []byte(doc.String())
	b.ReportAllocs()
	for b.Loop() {
		_ = s.ValidateJSON(raw)
	}
}

func BenchmarkValidateUniqueItemsAndNumbers(b *testing.B) {
	s, err := Compile([]byte(`{
		"type": "object",
		"properties": {
			"items": {"type": "array", "uniqueItems": true, "items": {"type": "string"}},
			"nums": {"type": "array", "uniqueItems": true, "items": {"type": "number", "minimum": 0}}
		}
	}`))
	if err != nil {
		b.Fatal(err)
	}
	var items, nums strings.Builder
	for i := range 32 {
		if i > 0 {
			items.WriteByte(',')
			nums.WriteByte(',')
		}
		fmt.Fprintf(&items, `"item_%d"`, i)
		fmt.Fprintf(&nums, `%d.5`, i)
	}
	raw := fmt.Appendf(nil, `{"items":[%s],"nums":[%s]}`, items.String(), nums.String())
	b.ReportAllocs()
	for b.Loop() {
		if err := s.ValidateJSON(raw); err != nil {
			b.Fatal(err)
		}
	}
}
