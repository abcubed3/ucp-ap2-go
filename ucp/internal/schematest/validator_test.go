package schematest

import (
	"strings"
	"testing"
)

func TestDraft202012Validator(t *testing.T) {
	schema := []byte(`{
		"$schema": "https://json-schema.org/draft/2020-12/schema",
		"$ref": "#/$defs/Item",
		"$defs": {
			"Item": {
				"type": "object",
				"additionalProperties": false,
				"required": ["id", "amount"],
				"properties": {
					"id": { "type": "string", "minLength": 2 },
					"amount": { "type": "integer", "minimum": 0 },
					"currency": { "type": "string", "pattern": "^[A-Z]{3}$" }
				}
			}
		}
	}`)

	if err := Validate(schema, []byte(`{"id":"ab","amount":100,"currency":"USD"}`)); err != nil {
		t.Fatalf("expected valid payload, got: %v", err)
	}

	invalidCases := []struct {
		name string
		json string
	}{
		{"missing required", `{"id":"ab"}`},
		{"float for integer", `{"id":"ab","amount":10.5}`},
		{"negative minimum", `{"id":"ab","amount":-1}`},
		{"short string", `{"id":"a","amount":1}`},
		{"bad pattern", `{"id":"ab","amount":1,"currency":"usd"}`},
		{"additional property rejected", `{"id":"ab","amount":1,"extra":true}`},
	}

	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			if err := Validate(schema, []byte(tc.json)); err == nil {
				t.Fatalf("expected validation error for %s, got nil", tc.name)
			}
		})
	}
}

func TestCompileInvalidPatternAndSchemaErrorPrefix(t *testing.T) {
	badPatternSchema := []byte(`{
		"type": "object",
		"properties": {
			"code": { "type": "string", "pattern": "[unclosed" }
		}
	}`)
	_, err := Compile(badPatternSchema)
	if err == nil || !strings.HasPrefix(err.Error(), "schema:") {
		t.Fatalf("Compile(badPattern) err = %v, want schema: prefix", err)
	}

	_, err = Compile([]byte(`{not-json`))
	if err == nil || !strings.HasPrefix(err.Error(), "schema:") {
		t.Fatalf("Compile(invalidJSON) err = %v, want schema: prefix", err)
	}

	compiled, err := Compile([]byte(`{"type":"object"}`))
	if err != nil {
		t.Fatalf("Compile(valid): %v", err)
	}
	err = compiled.ValidateJSON([]byte(`{}`))
	if err != nil {
		t.Fatalf("ValidateJSON({}): %v", err)
	}
	err = compiled.ValidateJSON([]byte(`{bad`))
	if err == nil || !strings.HasPrefix(err.Error(), "schema:") {
		t.Fatalf("ValidateJSON(bad) err = %v, want schema: prefix", err)
	}
}

func TestCompileEdgeCasesAndDecodeJSON(t *testing.T) {
	if _, err := Compile([]byte(`null`)); err == nil {
		t.Fatal("Compile(null) expected error, got nil")
	}

	nestedBadPattern := []byte(`{
		"allOf": [
			{"type": "string", "pattern": "[unclosed"}
		]
	}`)
	if _, err := Compile(nestedBadPattern); err == nil {
		t.Fatal("Compile(nestedBadPattern in array) expected error, got nil")
	}

	if err := Validate([]byte(`{bad`), []byte(`{}`)); err == nil {
		t.Fatal("Validate(invalidSchema) expected error, got nil")
	}

	s, err := Compile([]byte(`{
		"$defs": {
			"Tag": {"type": "string", "minLength": 2}
		}
	}`))
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	if err := s.ValidateDefJSON("Tag", []byte(`"ok"`)); err != nil {
		t.Fatalf("ValidateDefJSON(valid): %v", err)
	}
	if err := s.ValidateDefJSON("Tag", []byte(`"x"`)); err == nil {
		t.Fatal("ValidateDefJSON(too short) expected error, got nil")
	}
	if err := s.ValidateDefJSON("Tag", []byte(`{bad`)); err == nil {
		t.Fatal("ValidateDefJSON(invalid JSON) expected error, got nil")
	}
	if err := s.ValidateDefJSON("Missing", []byte(`"ok"`)); err == nil {
		t.Fatal("ValidateDefJSON(missing def) expected error, got nil")
	}

	// Trailing JSON tokens/data rejected.
	if err := s.ValidateJSON([]byte(`{} {}`)); err == nil {
		t.Fatal("ValidateJSON(trailing object) expected error, got nil")
	}
	if err := s.ValidateJSON([]byte(`{} 123`)); err == nil {
		t.Fatal("ValidateJSON(trailing number) expected error, got nil")
	}
}

func TestRefsPointersAndRecursion(t *testing.T) {
	escapedSchema := []byte(`{
		"$defs": {
			"a/b~c": {"type": "string", "const": "ok"},
			"NotObj": "string",
			"Loop": {"$ref": "#/$defs/Loop"}
		},
		"type": "object",
		"properties": {
			"escaped": {"$ref": "#/$defs/a~1b~0c"}
		}
	}`)
	s, err := Compile(escapedSchema)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	if err := s.ValidateJSON([]byte(`{"escaped":"ok"}`)); err != nil {
		t.Fatalf("escaped pointer valid failed: %v", err)
	}
	if err := s.ValidateJSON([]byte(`{"escaped":"nope"}`)); err == nil {
		t.Fatal("escaped pointer const mismatch expected error")
	}
	if err := s.ValidateDefJSON("Loop", []byte(`{}`)); err == nil || !strings.Contains(err.Error(), "recursion") {
		t.Fatalf("expected recursion error for self-ref Loop, got: %v", err)
	}
	if err := s.ValidateDefJSON("NotObj", []byte(`"x"`)); err == nil {
		t.Fatal("expected error resolving non-object $ref target")
	}

	for _, badRefSchema := range []string{
		`{"$ref": "https://example.com/other.json"}`,
		`{"$ref": "#/properties/x"}`,
		`{"$ref": "#/type/nested", "type": "string"}`,
	} {
		bs, err := Compile([]byte(badRefSchema))
		if err != nil {
			t.Fatalf("Compile(%s): %v", badRefSchema, err)
		}
		if err := bs.ValidateJSON([]byte(`{}`)); err == nil {
			t.Fatalf("expected $ref resolution error for %s", badRefSchema)
		}
	}
}

func TestCombinatorsConstEnumAndTypes(t *testing.T) {
	combSchema := []byte(`{
		"allOf": [
			"ignored-non-map",
			{"type": "object", "required": ["a"]}
		],
		"anyOf": [
			"ignored-non-map",
			{"properties": {"a": {"type": "integer"}}},
			{"properties": {"a": {"type": "boolean"}}}
		],
		"oneOf": [
			"ignored-non-map",
			{"properties": {"b": {"const": 1}}},
			{"properties": {"b": {"enum": [2, {"nested": [1, 2]}]}}}
		],
		"not": {"required": ["forbidden"]}
	}`)
	s, err := Compile(combSchema)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	if err := s.ValidateJSON([]byte(`{"a":1,"b":1}`)); err != nil {
		t.Fatalf("combinators valid failed: %v", err)
	}
	if err := s.ValidateJSON([]byte(`{"a":true,"b":{"nested":[1,2]}}`)); err != nil {
		t.Fatalf("combinators enum object valid failed: %v", err)
	}
	for _, invalid := range []string{
		`{}`,
		`{"a":"str","b":1}`,
		`{"a":1,"b":99}`,
		`{"a":1,"b":1,"forbidden":true}`,
	} {
		if err := s.ValidateJSON([]byte(invalid)); err == nil {
			t.Fatalf("expected combinator failure for %s", invalid)
		}
	}

	// oneOf matching 2 schemas fails.
	twoOneOf, err := Compile([]byte(`{"oneOf":[{"type":"number"},{"minimum":0}]}`))
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	if err := twoOneOf.ValidateJSON([]byte(`5`)); err == nil {
		t.Fatal("expected oneOf matching 2 schemas to fail")
	}

	// Multi-type and primitive types including null, boolean, number, integer (including large float integer), array, unknown.
	typeSchema := []byte(`{
		"type": "object",
		"properties": {
			"nilOrBool": {"type": ["null", "boolean"]},
			"num": {"type": "number"},
			"intVal": {"type": "integer"},
			"arr": {"type": "array"},
			"obj": {"type": "object"},
			"unknown": {"type": "custom_unknown"}
		}
	}`)
	ts, err := Compile(typeSchema)
	if err != nil {
		t.Fatalf("Compile(typeSchema): %v", err)
	}
	if err := ts.ValidateJSON([]byte(`{"nilOrBool":null,"num":1.5,"intVal":42,"arr":[],"obj":{}}`)); err != nil {
		t.Fatalf("typeSchema valid failed: %v", err)
	}
	if err := ts.ValidateJSON([]byte(`{"nilOrBool":true,"intVal":1e20}`)); err != nil {
		t.Fatalf("typeSchema float-int valid failed: %v", err)
	}
	for _, bad := range []string{
		`{"nilOrBool":123}`,
		`{"num":"abc"}`,
		`{"intVal":"abc"}`,
		`{"intVal":1.25}`,
		`{"arr":{}}`,
		`{"obj":[]}`,
		`{"unknown":1}`,
	} {
		if err := ts.ValidateJSON([]byte(bad)); err == nil {
			t.Fatalf("expected type failure for %s", bad)
		}
	}
}

func TestStringFormatNumberArrayAndObjectConstraints(t *testing.T) {
	schema := []byte(`{
		"type": "object",
		"required": [123, "uri", "email", "dt", "str", "num", "arr", "dynObj"],
		"properties": {
			"uri": {"type": "string", "format": "uri"},
			"email": {"type": "string", "format": "email"},
			"dt": {"type": "string", "format": "date-time"},
			"str": {"type": "string", "minLength": 2, "maxLength": 4, "pattern": "^[a-z]+$"},
			"num": {"type": "number", "minimum": 0, "maximum": 10, "exclusiveMinimum": -1, "exclusiveMaximum": 11},
			"exNum": {"type": "number", "exclusiveMinimum": 0, "exclusiveMaximum": 10},
			"arr": {
				"type": "array",
				"minItems": 1,
				"maxItems": 2,
				"items": {"type": "integer", "minimum": 1}
			},
			"dynObj": {
				"type": "object",
				"properties": {"fixed": {"type": "boolean"}},
				"additionalProperties": {"type": "string", "minLength": 1}
			}
		}
	}`)
	s, err := Compile(schema)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	valid := `{
		"uri": "https://example.com/path",
		"email": "ada@example.com",
		"dt": "2026-08-25T12:00:00Z",
		"str": "abc",
		"num": 5,
		"exNum": 5,
		"arr": [1, 2],
		"dynObj": {"fixed": true, "extra": "ok"}
	}`
	if err := s.ValidateJSON([]byte(valid)); err != nil {
		t.Fatalf("valid payload failed: %v", err)
	}

	invalidCases := []struct {
		name string
		json string
	}{
		{"bad uri", `{"uri":"no-scheme","email":"a@b.com","dt":"2026-08-25T12:00:00Z","str":"ab","num":1,"arr":[1],"dynObj":{}}`},
		{"bad email", `{"uri":"https://a.b","email":"not-email","dt":"2026-08-25T12:00:00Z","str":"ab","num":1,"arr":[1],"dynObj":{}}`},
		{"bad date-time", `{"uri":"https://a.b","email":"a@b.com","dt":"not-rfc3339","str":"ab","num":1,"arr":[1],"dynObj":{}}`},
		{"str maxLength", `{"uri":"https://a.b","email":"a@b.com","dt":"2026-08-25T12:00:00Z","str":"abcde","num":1,"arr":[1],"dynObj":{}}`},
		{"num > maximum", `{"uri":"https://a.b","email":"a@b.com","dt":"2026-08-25T12:00:00Z","str":"ab","num":11,"arr":[1],"dynObj":{}}`},
		{"exNum <= exclusiveMinimum", `{"uri":"https://a.b","email":"a@b.com","dt":"2026-08-25T12:00:00Z","str":"ab","num":1,"exNum":0,"arr":[1],"dynObj":{}}`},
		{"exNum >= exclusiveMaximum", `{"uri":"https://a.b","email":"a@b.com","dt":"2026-08-25T12:00:00Z","str":"ab","num":1,"exNum":10,"arr":[1],"dynObj":{}}`},
		{"arr < minItems", `{"uri":"https://a.b","email":"a@b.com","dt":"2026-08-25T12:00:00Z","str":"ab","num":1,"arr":[],"dynObj":{}}`},
		{"arr > maxItems", `{"uri":"https://a.b","email":"a@b.com","dt":"2026-08-25T12:00:00Z","str":"ab","num":1,"arr":[1,2,3],"dynObj":{}}`},
		{"arr item invalid", `{"uri":"https://a.b","email":"a@b.com","dt":"2026-08-25T12:00:00Z","str":"ab","num":1,"arr":[0],"dynObj":{}}`},
		{"prop invalid", `{"uri":"https://a.b","email":"a@b.com","dt":"2026-08-25T12:00:00Z","str":"ab","num":1,"arr":[1],"dynObj":{"fixed":"notbool"}}`},
		{"additionalProperties schema invalid", `{"uri":"https://a.b","email":"a@b.com","dt":"2026-08-25T12:00:00Z","str":"ab","num":1,"arr":[1],"dynObj":{"extra":""}}`},
	}
	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			if err := s.ValidateJSON([]byte(tc.json)); err == nil {
				t.Fatalf("expected validation error for %s, got nil", tc.name)
			}
		})
	}
}
