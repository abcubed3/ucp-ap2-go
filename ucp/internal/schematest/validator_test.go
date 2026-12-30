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

func TestMultiDocumentBundleCrossRefResolution(t *testing.T) {
	docs := map[string][]byte{
		"common": []byte(`{
			"$schema": "https://json-schema.org/draft/2020-12/schema",
			"$id": "https://ucp.dev/2026-10-01/schemas/common.schema.json",
			"$defs": {
				"Currency": {
					"type": "string",
					"pattern": "^[A-Z]{3}$"
				},
				"Money": {
					"type": "object",
					"required": ["amount", "currency"],
					"properties": {
						"amount": { "type": "integer", "minimum": 0 },
						"currency": { "$ref": "#/$defs/Currency" }
					},
					"additionalProperties": false
				}
			}
		}`),
		"order": []byte(`{
			"$schema": "https://json-schema.org/draft/2020-12/schema",
			"$id": "https://ucp.dev/2026-10-01/schemas/order.schema.json",
			"type": "object",
			"required": ["id", "total", "tax"],
			"properties": {
				"id": { "type": "string", "format": "uuid" },
				"total": { "$ref": "common.schema.json#/$defs/Money" },
				"tax": { "$ref": "https://ucp.dev/2026-10-01/schemas/common.schema.json#/$defs/Money" }
			},
			"additionalProperties": false
		}`),
	}

	bundle, err := CompileBundle(docs)
	if err != nil {
		t.Fatalf("CompileBundle: %v", err)
	}
	orderSchema, ok := bundle.Schema("order")
	if !ok {
		t.Fatal("missing order schema in bundle")
	}

	valid := `{"id":"550e8400-e29b-41d4-a716-446655440000","total":{"amount":1500,"currency":"USD"},"tax":{"amount":120,"currency":"USD"}}`
	if err := orderSchema.ValidateJSON([]byte(valid)); err != nil {
		t.Fatalf("valid cross-document payload failed: %v", err)
	}

	// Chained local $ref inside target document must enforce Currency pattern.
	badCurrency := `{"id":"550e8400-e29b-41d4-a716-446655440000","total":{"amount":1500,"currency":"usd"},"tax":{"amount":120,"currency":"USD"}}`
	if err := orderSchema.ValidateJSON([]byte(badCurrency)); err == nil {
		t.Fatal("expected error for invalid currency via chained cross-doc $ref")
	}

	// Unresolved remote $ref must fail closed without network calls.
	remoteBundle, err := CompileBundle(map[string][]byte{
		"remote": []byte(`{"$ref": "https://example.invalid/never-fetched.json"}`),
	})
	if err != nil {
		t.Fatalf("CompileBundle(remote): %v", err)
	}
	remoteSchema, _ := remoteBundle.Schema("remote")
	if err := remoteSchema.ValidateJSON([]byte(`{}`)); err == nil {
		t.Fatal("expected unresolved external $ref to fail")
	}
}

func TestDraft202012Keywords(t *testing.T) {
	t.Run("if_then_else", func(t *testing.T) {
		s, err := Compile([]byte(`{
			"type": "object",
			"properties": {
				"kind": { "type": "string" },
				"card_last4": { "type": "string", "pattern": "^[0-9]{4}$" },
				"wallet_id": { "type": "string", "minLength": 1 }
			},
			"if": {
				"properties": { "kind": { "const": "card" } },
				"required": ["kind"]
			},
			"then": { "required": ["card_last4"] },
			"else": { "required": ["wallet_id"] }
		}`))
		if err != nil {
			t.Fatalf("Compile: %v", err)
		}
		if err := s.ValidateJSON([]byte(`{"kind":"card","card_last4":"4242"}`)); err != nil {
			t.Fatalf("then branch valid failed: %v", err)
		}
		if err := s.ValidateJSON([]byte(`{"kind":"card"}`)); err == nil {
			t.Fatal("expected then branch failure")
		}
		if err := s.ValidateJSON([]byte(`{"kind":"wallet","wallet_id":"w_1"}`)); err != nil {
			t.Fatalf("else branch valid failed: %v", err)
		}
		if err := s.ValidateJSON([]byte(`{"kind":"wallet"}`)); err == nil {
			t.Fatal("expected else branch failure")
		}
	})

	t.Run("dependentRequired", func(t *testing.T) {
		s, err := Compile([]byte(`{
			"type": "object",
			"dependentRequired": {
				"credit_card": ["billing_address"]
			}
		}`))
		if err != nil {
			t.Fatalf("Compile: %v", err)
		}
		if err := s.ValidateJSON([]byte(`{"name":"Ada"}`)); err != nil {
			t.Fatalf("trigger absent should pass: %v", err)
		}
		if err := s.ValidateJSON([]byte(`{"credit_card":"4242","billing_address":"123 Main"}`)); err != nil {
			t.Fatalf("dependent present should pass: %v", err)
		}
		if err := s.ValidateJSON([]byte(`{"credit_card":"4242"}`)); err == nil {
			t.Fatal("expected dependentRequired failure")
		}
	})

	t.Run("patternProperties", func(t *testing.T) {
		s, err := Compile([]byte(`{
			"type": "object",
			"properties": { "id": { "type": "string" } },
			"patternProperties": {
				"^x-": { "type": "integer", "minimum": 1 }
			},
			"additionalProperties": false
		}`))
		if err != nil {
			t.Fatalf("Compile: %v", err)
		}
		if err := s.ValidateJSON([]byte(`{"id":"1","x-score":5}`)); err != nil {
			t.Fatalf("patternProperties valid failed: %v", err)
		}
		if err := s.ValidateJSON([]byte(`{"id":"1","x-score":0}`)); err == nil {
			t.Fatal("expected patternProperties constraint failure")
		}
		if err := s.ValidateJSON([]byte(`{"id":"1","other":1}`)); err == nil {
			t.Fatal("expected additionalProperties failure for non-matching key")
		}
		if _, err := Compile([]byte(`{"patternProperties":{"[unclosed":{"type":"string"}}}`)); err == nil {
			t.Fatal("expected Compile error for invalid patternProperties regex")
		}
	})

	t.Run("unevaluatedProperties", func(t *testing.T) {
		s, err := Compile([]byte(`{
			"type": "object",
			"allOf": [
				{ "properties": { "a": { "type": "string" } } },
				{ "properties": { "b": { "type": "integer" } } }
			],
			"if": { "properties": { "a": { "const": "special" } }, "required": ["a"] },
			"then": { "properties": { "c": { "type": "boolean" } } },
			"unevaluatedProperties": false
		}`))
		if err != nil {
			t.Fatalf("Compile: %v", err)
		}
		if err := s.ValidateJSON([]byte(`{"a":"ok","b":2}`)); err != nil {
			t.Fatalf("allOf evaluated props should pass: %v", err)
		}
		if err := s.ValidateJSON([]byte(`{"a":"special","b":2,"c":true}`)); err != nil {
			t.Fatalf("if/then evaluated prop c should pass: %v", err)
		}
		if err := s.ValidateJSON([]byte(`{"a":"ok","b":2,"c":true}`)); err == nil {
			t.Fatal("expected unevaluatedProperties failure when if branch did not match")
		}
		if err := s.ValidateJSON([]byte(`{"a":"ok","b":2,"extra":1}`)); err == nil {
			t.Fatal("expected unevaluatedProperties failure for extra key")
		}
	})

	t.Run("prefixItems_and_items", func(t *testing.T) {
		s, err := Compile([]byte(`{
			"type": "array",
			"prefixItems": [
				{ "type": "string" },
				{ "type": "integer" }
			],
			"items": { "type": "boolean" }
		}`))
		if err != nil {
			t.Fatalf("Compile: %v", err)
		}
		if err := s.ValidateJSON([]byte(`["a", 1, true, false]`)); err != nil {
			t.Fatalf("prefixItems + trailing items valid failed: %v", err)
		}
		if err := s.ValidateJSON([]byte(`[1, 1]`)); err == nil {
			t.Fatal("expected prefixItems[0] type failure")
		}
		if err := s.ValidateJSON([]byte(`["a", 1, "not-bool"]`)); err == nil {
			t.Fatal("expected trailing items type failure")
		}

		closedTuple, err := Compile([]byte(`{
			"type": "array",
			"prefixItems": [{ "type": "string" }],
			"items": false
		}`))
		if err != nil {
			t.Fatalf("Compile(closedTuple): %v", err)
		}
		if err := closedTuple.ValidateJSON([]byte(`["only"]`)); err != nil {
			t.Fatalf("closedTuple valid failed: %v", err)
		}
		if err := closedTuple.ValidateJSON([]byte(`["only", "extra"]`)); err == nil {
			t.Fatal("expected closedTuple items:false failure")
		}
	})

	t.Run("contains_uniqueItems_multipleOf", func(t *testing.T) {
		s, err := Compile([]byte(`{
			"type": "object",
			"properties": {
				"tags": {
					"type": "array",
					"contains": { "type": "string", "const": "primary" },
					"minContains": 1,
					"maxContains": 2,
					"uniqueItems": true
				},
				"step": {
					"type": "number",
					"multipleOf": 0.1
				}
			}
		}`))
		if err != nil {
			t.Fatalf("Compile: %v", err)
		}
		if err := s.ValidateJSON([]byte(`{"tags":["a","primary"],"step":0.3}`)); err != nil {
			t.Fatalf("contains/uniqueItems/multipleOf valid failed: %v", err)
		}
		if err := s.ValidateJSON([]byte(`{"tags":["a","b"]}`)); err == nil {
			t.Fatal("expected contains failure")
		}
		if err := s.ValidateJSON([]byte(`{"tags":["primary","primary"]}`)); err == nil {
			t.Fatal("expected uniqueItems failure")
		}
		if err := s.ValidateJSON([]byte(`{"step":0.35}`)); err == nil {
			t.Fatal("expected multipleOf failure")
		}
	})

	t.Run("string_formats_date_uuid_uri_reference", func(t *testing.T) {
		s, err := Compile([]byte(`{
			"type": "object",
			"properties": {
				"d": { "type": "string", "format": "date" },
				"u": { "type": "string", "format": "uuid" },
				"r": { "type": "string", "format": "uri-reference" }
			}
		}`))
		if err != nil {
			t.Fatalf("Compile: %v", err)
		}
		if err := s.ValidateJSON([]byte(`{"d":"2026-08-25","u":"550e8400-e29b-41d4-a716-446655440000","r":"../schemas/order.schema.json#/$defs/Order"}`)); err != nil {
			t.Fatalf("valid formats failed: %v", err)
		}
		for _, bad := range []string{
			`{"d":"2026-13-01"}`,
			`{"d":"2026-08-25T00:00:00Z"}`,
			`{"u":"not-a-uuid"}`,
			`{"u":"550e8400-e29b-41d4-a716-44665544000g"}`,
			`{"r":"http://bad uri with spaces"}`,
		} {
			if err := s.ValidateJSON([]byte(bad)); err == nil {
				t.Fatalf("expected format failure for %s", bad)
			}
		}
	})

	t.Run("string_format_jsonpath", func(t *testing.T) {
		s, err := Compile([]byte(`{
			"type": "object",
			"properties": {
				"p": { "type": "string", "format": "jsonpath" }
			}
		}`))
		if err != nil {
			t.Fatalf("Compile: %v", err)
		}
		for _, good := range []string{
			`{"p":"$"}`,
			`{"p":"$.line_items[0]"}`,
			`{"p":"$.payment.instruments[*].id"}`,
			`{"p":"$['totals'][-1]"}`,
		} {
			if err := s.ValidateJSON([]byte(good)); err != nil {
				t.Fatalf("valid jsonpath %s rejected: %v", good, err)
			}
		}
		for _, bad := range []string{
			`{"p":""}`,
			`{"p":"not-jsonpath"}`,
			`{"p":"line_items[0]"}`,
			`{"p":"$.line_items["}`,
			`{"p":"$.."}`,
		} {
			if err := s.ValidateJSON([]byte(bad)); err == nil {
				t.Fatalf("expected jsonpath format failure for %s", bad)
			}
		}
	})
}

func TestUnevaluatedPropertiesAcrossApplicators(t *testing.T) {
	bundle, err := CompileBundle(map[string][]byte{
		"base": []byte(`{
			"$schema": "https://json-schema.org/draft/2020-12/schema",
			"$id": "https://example.test/schemas/base.schema.json",
			"$defs": {
				"RefProps": {
					"type": "object",
					"properties": {
						"ref_id": { "type": "string" }
					}
				}
			}
		}`),
		"root": []byte(`{
			"$schema": "https://json-schema.org/draft/2020-12/schema",
			"$id": "https://example.test/schemas/root.schema.json",
			"type": "object",
			"$ref": "base.schema.json#/$defs/RefProps",
			"allOf": [
				{ "properties": { "all_a": { "type": "string" } } }
			],
			"anyOf": [
				{ "properties": { "any_x": { "type": "integer" } }, "required": ["any_x"] },
				{ "properties": { "any_y": { "type": "boolean" } }, "required": ["any_y"] }
			],
			"oneOf": [
				{ "properties": { "kind": { "const": "alpha" }, "alpha_val": { "type": "string" } }, "required": ["kind"] },
				{ "properties": { "kind": { "const": "beta" }, "beta_val": { "type": "integer" } }, "required": ["kind"] }
			],
			"if": {
				"properties": { "flag": { "const": true } },
				"required": ["flag"]
			},
			"then": {
				"properties": { "then_only": { "type": "string" } }
			},
			"else": {
				"properties": { "else_only": { "type": "string" } }
			},
			"properties": {
				"flag": { "type": "boolean" },
				"nested": {
					"type": "object",
					"allOf": [
						{ "properties": { "inner_ok": { "type": "string" } } }
					],
					"unevaluatedProperties": false
				}
			},
			"unevaluatedProperties": false
		}`),
	})
	if err != nil {
		t.Fatalf("CompileBundle: %v", err)
	}
	s, ok := bundle.Schema("root")
	if !ok {
		t.Fatal("missing root schema in bundle")
	}

	validCases := []struct {
		name string
		json string
	}{
		{
			"then branch with alpha and any_x",
			`{"ref_id":"r1","all_a":"ok","any_x":1,"kind":"alpha","alpha_val":"v","flag":true,"then_only":"yes","nested":{"inner_ok":"ok"}}`,
		},
		{
			"else branch with beta and any_y",
			`{"ref_id":"r2","all_a":"ok","any_y":true,"kind":"beta","beta_val":2,"flag":false,"else_only":"no"}`,
		},
		{
			"both anyOf branches matched",
			`{"any_x":1,"any_y":true,"kind":"alpha","alpha_val":"v"}`,
		},
	}
	for _, tc := range validCases {
		t.Run("valid/"+tc.name, func(t *testing.T) {
			if err := s.ValidateJSON([]byte(tc.json)); err != nil {
				t.Fatalf("expected valid payload, got: %v", err)
			}
		})
	}

	invalidCases := []struct {
		name    string
		json    string
		wantSub string
	}{
		{
			"unknown top-level property",
			`{"ref_id":"r1","any_x":1,"kind":"alpha","unexpected":true}`,
			`unexpected unevaluated property "unexpected"`,
		},
		{
			"property from unmatched oneOf branch",
			`{"any_x":1,"kind":"alpha","beta_val":2}`,
			`unexpected unevaluated property "beta_val"`,
		},
		{
			"property from unmatched else branch when if matched",
			`{"any_x":1,"kind":"alpha","flag":true,"else_only":"nope"}`,
			`unexpected unevaluated property "else_only"`,
		},
		{
			"property from unmatched then branch when if failed",
			`{"any_x":1,"kind":"alpha","flag":false,"then_only":"nope"}`,
			`unexpected unevaluated property "then_only"`,
		},
		{
			"unexpected property inside nested unevaluatedProperties object",
			`{"any_x":1,"kind":"alpha","nested":{"inner_ok":"ok","inner_extra":1}}`,
			`$.nested: unexpected unevaluated property "inner_extra"`,
		},
	}
	for _, tc := range invalidCases {
		t.Run("invalid/"+tc.name, func(t *testing.T) {
			err := s.ValidateJSON([]byte(tc.json))
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantSub)
			}
			if !strings.Contains(err.Error(), tc.wantSub) {
				t.Fatalf("error = %q, want substring %q", err.Error(), tc.wantSub)
			}
		})
	}
}

func TestDeterministicErrorPathsForMultipleInvalidProperties(t *testing.T) {
	t.Run("multiple invalid properties and nested objects", func(t *testing.T) {
		s, err := Compile([]byte(`{
			"type": "object",
			"additionalProperties": false,
			"properties": {
				"alpha": {
					"type": "object",
					"properties": {
						"a_inner": { "type": "integer" },
						"z_inner": { "type": "integer" }
					}
				},
				"beta": { "type": "string" },
				"gamma": { "type": "boolean" },
				"zeta": { "type": "integer" }
			}
		}`))
		if err != nil {
			t.Fatalf("Compile: %v", err)
		}

		// Multiple invalid top-level keys plus multiple invalid nested keys inside "alpha".
		payload := []byte(`{
			"zeta": "bad",
			"gamma": "bad",
			"beta": 123,
			"alpha": {"z_inner": "bad", "a_inner": "bad"},
			"extra_z": true,
			"extra_a": true
		}`)

		var firstErr string
		for i := range 50 {
			err := s.ValidateJSON(payload)
			if err == nil {
				t.Fatal("expected validation error, got nil")
			}
			if !strings.HasPrefix(err.Error(), "$.alpha.a_inner:") {
				t.Fatalf("iter %d: got error %q, want prefix $.alpha.a_inner:", i, err.Error())
			}
			if i == 0 {
				firstErr = err.Error()
			} else if err.Error() != firstErr {
				t.Fatalf("iter %d: non-deterministic error %q != %q", i, err.Error(), firstErr)
			}
		}
	})

	t.Run("multiple unexpected unevaluated properties", func(t *testing.T) {
		s, err := Compile([]byte(`{
			"type": "object",
			"allOf": [
				{ "properties": { "ok": { "type": "string" } } }
			],
			"unevaluatedProperties": false
		}`))
		if err != nil {
			t.Fatalf("Compile: %v", err)
		}

		payload := []byte(`{"ok":"yes","z_extra":1,"m_extra":2,"a_extra":3}`)
		for i := range 50 {
			err := s.ValidateJSON(payload)
			if err == nil {
				t.Fatal("expected unevaluatedProperties error, got nil")
			}
			want := `$: unexpected unevaluated property "a_extra"`
			if err.Error() != want {
				t.Fatalf("iter %d: got error %q, want %q", i, err.Error(), want)
			}
		}
	})
}

func buildValidFastPathFixture(tb testing.TB) (*Schema, []byte) {
	tb.Helper()

	rawSchema := []byte(`{
		"$schema": "https://json-schema.org/draft/2020-12/schema",
		"$ref": "#/$defs/Response",
		"$defs": {
			"Money": {
				"type": "object",
				"additionalProperties": false,
				"required": ["amount", "currency"],
				"properties": {
					"amount": { "type": "integer", "minimum": 0 },
					"currency": { "type": "string", "minLength": 3, "maxLength": 3, "pattern": "^[A-Z]{3}$" }
				}
			},
			"LineItem": {
				"type": "object",
				"additionalProperties": true,
				"required": ["id", "title", "quantity", "price"],
				"properties": {
					"id": { "type": "string", "minLength": 1 },
					"title": { "type": "string", "minLength": 1 },
					"quantity": { "type": "integer", "minimum": 1 },
					"price": { "$ref": "#/$defs/Money" }
				}
			},
			"Response": {
				"type": "object",
				"additionalProperties": true,
				"required": ["id", "status", "items"],
				"properties": {
					"id": { "type": "string", "minLength": 1 },
					"status": { "type": "string", "enum": ["ready", "completed"] },
					"items": {
						"type": "array",
						"items": { "$ref": "#/$defs/LineItem" }
					}
				}
			}
		}
	}`)
	s, err := Compile(rawSchema)
	if err != nil {
		tb.Fatalf("Compile: %v", err)
	}

	var b strings.Builder
	b.WriteString(`{"id":"resp_1","status":"ready","items":[`)
	for i := range 25 {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(`{"id":"li_1","title":"Widget","quantity":2,"price":{"amount":1999,"currency":"USD"}}`)
	}
	b.WriteString(`]}`)

	return s, []byte(b.String())
}

func TestValidateNodeValidPathAllocs(t *testing.T) {
	s, raw := buildValidFastPathFixture(t)

	// Sanity check that the fixture validates cleanly before measuring allocations.
	if err := s.ValidateJSON(raw); err != nil {
		t.Fatalf("ValidateJSON failed on valid fixture: %v", err)
	}

	// Non-race runs achieve 0 allocs/run; -race intentionally discards 25% of
	// sync.Pool entries and adds fixed runtime allocations. Any per-item or
	// per-node allocation regression across the 25-item fixture will still
	// exceed this threshold immediately.
	const maxAllowedAllocs = 24.0
	allocs := testing.AllocsPerRun(100, func() {
		if err := s.ValidateJSON(raw); err != nil {
			t.Fatalf("ValidateJSON: %v", err)
		}
	})
	if allocs > maxAllowedAllocs {
		t.Fatalf("ValidateJSON valid-path allocations regressed: got %.1f allocs/run, want <= %.1f", allocs, maxAllowedAllocs)
	}
}

func BenchmarkValidateNodeFastPath(b *testing.B) {
	s, raw := buildValidFastPathFixture(b)
	b.ReportAllocs()
	for b.Loop() {
		if err := s.ValidateJSON(raw); err != nil {
			b.Fatalf("ValidateJSON: %v", err)
		}
	}
}

func TestStreamingAllOfExtensionComposition(t *testing.T) {
	s, err := Compile([]byte(`{
		"$defs": {
			"Base": {
				"type": "object",
				"required": ["id", "totals"],
				"properties": {
					"id": { "type": "string", "minLength": 1 },
					"totals": {
						"type": "array",
						"items": {
							"type": "object",
							"required": ["amount"],
							"properties": { "amount": { "type": "integer", "minimum": 0 } }
						}
					}
				}
			},
			"DiscountExt": {
				"type": "object",
				"properties": {
					"discounts": {
						"type": "object",
						"required": ["codes"],
						"properties": {
							"codes": { "type": "array", "items": { "type": "string", "minLength": 1 } }
						}
					}
				}
			},
			"FulfillmentExt": {
				"type": "object",
				"properties": {
					"fulfillment": {
						"type": "object",
						"required": ["method"],
						"properties": {
							"method": { "type": "string", "enum": ["shipping", "pickup"] }
						}
					}
				}
			}
		},
		"allOf": [
			{ "$ref": "#/$defs/Base" },
			{ "$ref": "#/$defs/DiscountExt" },
			{ "$ref": "#/$defs/FulfillmentExt" }
		]
	}`))
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}

	valid := []byte(`{
		"id": "chk_1",
		"totals": [{"amount": 1000}],
		"discounts": {"codes": ["SAVE10"]},
		"fulfillment": {"method": "shipping"},
		"unvalidated_meta": {"deep": [1, 2, {"nested": true}]}
	}`)
	if err := s.ValidateJSON(valid); err != nil {
		t.Fatalf("valid composed payload failed: %v", err)
	}

	badExt := []byte(`{
		"id": "chk_1",
		"totals": [{"amount": 1000}],
		"discounts": {},
		"fulfillment": {"method": "shipping"}
	}`)
	if err := s.ValidateJSON(badExt); err == nil || !strings.Contains(err.Error(), `$.discounts: missing required property "codes"`) {
		t.Fatalf("expected missing codes error, got: %v", err)
	}

	badEnum := []byte(`{
		"id": "chk_1",
		"totals": [{"amount": 1000}],
		"fulfillment": {"method": "drone"}
	}`)
	if err := s.ValidateJSON(badEnum); err == nil || !strings.Contains(err.Error(), "$.fulfillment.method:") {
		t.Fatalf("expected enum error at $.fulfillment.method, got: %v", err)
	}
}

func TestStreamingOneOfBacktracking(t *testing.T) {
	s, err := Compile([]byte(`{
		"oneOf": [
			{
				"type": "object",
				"required": ["kind", "payload"],
				"properties": {
					"kind": { "const": "card" },
					"payload": {
						"type": "object",
						"required": ["last4"],
						"properties": { "last4": { "type": "string", "pattern": "^[0-9]{4}$" } }
					}
				}
			},
			{
				"type": "object",
				"required": ["kind", "payload"],
				"properties": {
					"kind": { "const": "card" },
					"payload": {
						"type": "object",
						"required": ["token"],
						"properties": { "token": { "type": "string", "minLength": 4 } }
					}
				}
			}
		]
	}`))
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}

	// Branch 0 matches "kind":"card" and enters "payload" before failing on missing "last4";
	// branch 1 must cleanly re-stream and match.
	if err := s.ValidateJSON([]byte(`{"kind":"card","payload":{"token":"tok_1234"}}`)); err != nil {
		t.Fatalf("oneOf backtracking to branch 1 failed: %v", err)
	}

	// Matching both branches must fail.
	if err := s.ValidateJSON([]byte(`{"kind":"card","payload":{"last4":"4242","token":"tok_1234"}}`)); err == nil {
		t.Fatal("expected oneOf matching 2 branches to fail")
	}

	// Matching zero branches must fail.
	if err := s.ValidateJSON([]byte(`{"kind":"card","payload":{"last4":"bad"}}`)); err == nil {
		t.Fatal("expected oneOf matching 0 branches to fail")
	}
}

func TestStreamingUnevaluatedPropertiesWithDependentSchemas(t *testing.T) {
	s, err := Compile([]byte(`{
		"type": "object",
		"properties": {
			"credit_card": { "type": "string" }
		},
		"dependentSchemas": {
			"credit_card": {
				"properties": {
					"billing_address": { "type": "string" }
				},
				"required": ["billing_address"]
			}
		},
		"unevaluatedProperties": false
	}`))
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}

	if err := s.ValidateJSON([]byte(`{"credit_card":"4242","billing_address":"123 Main"}`)); err != nil {
		t.Fatalf("valid dependentSchemas + unevaluatedProperties failed: %v", err)
	}
	if err := s.ValidateJSON([]byte(`{"billing_address":"123 Main"}`)); err == nil || !strings.Contains(err.Error(), `unexpected unevaluated property "billing_address"`) {
		t.Fatalf("expected unevaluated billing_address error when trigger absent, got: %v", err)
	}
	if err := s.ValidateJSON([]byte(`{"credit_card":"4242","billing_address":"123 Main","extra":true}`)); err == nil || !strings.Contains(err.Error(), `unexpected unevaluated property "extra"`) {
		t.Fatalf("expected unevaluated extra error, got: %v", err)
	}
}

func TestStreamingDuplicateKeysRejected(t *testing.T) {
	s, err := Compile([]byte(`{
		"type": "object",
		"properties": {
			"a": { "type": "integer" },
			"nested": {
				"type": "object",
				"properties": { "x": { "type": "string" } }
			}
		}
	}`))
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}

	cases := []struct {
		name string
		raw  string
	}{
		{"top_level_duplicate", `{"a":1,"a":2}`},
		{"nested_duplicate", `{"nested":{"x":"one","x":"two"}}`},
		{"skipped_subtree_duplicate", `{"a":1,"unvalidated":{"dup":1,"dup":2}}`},
		{"duplicate_after_schema_error", `{"a":"not_int","b":1,"b":2}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := s.ValidateJSON([]byte(tc.raw))
			if err == nil {
				t.Fatalf("expected duplicate key error for %s, got nil", tc.raw)
			}
			if !strings.HasPrefix(err.Error(), "schema:") {
				t.Fatalf("expected schema: prefix error for duplicate key, got: %v", err)
			}
		})
	}
}

func TestStreamingDeterministicErrorOrdering(t *testing.T) {
	s, err := Compile([]byte(`{
		"type": "object",
		"required": ["a_req"],
		"properties": {
			"a_req": { "type": "string" },
			"m_prop": { "type": "integer" },
			"z_prop": { "type": "integer" }
		}
	}`))
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}

	// Missing required key must be reported deterministically even if an earlier wire key fails type validation.
	err1 := s.ValidateJSON([]byte(`{"z_prop":"bad","m_prop":"bad"}`))
	err2 := s.ValidateJSON([]byte(`{"m_prop":"bad","z_prop":"bad"}`))
	if err1 == nil || err2 == nil || err1.Error() != err2.Error() {
		t.Fatalf("non-deterministic errors: %v vs %v", err1, err2)
	}
	if !strings.Contains(err1.Error(), `missing required property "a_req"`) {
		t.Fatalf("got %v, want missing required property a_req", err1)
	}

	// When required key is present, lexicographically smallest failing property wins regardless of wire order.
	p1 := s.ValidateJSON([]byte(`{"a_req":"ok","z_prop":"bad","m_prop":"bad"}`))
	p2 := s.ValidateJSON([]byte(`{"m_prop":"bad","z_prop":"bad","a_req":"ok"}`))
	if p1 == nil || p2 == nil || p1.Error() != p2.Error() {
		t.Fatalf("non-deterministic property errors: %v vs %v", p1, p2)
	}
	if !strings.HasPrefix(p1.Error(), "$.m_prop:") {
		t.Fatalf("got %v, want prefix $.m_prop:", p1)
	}
}

func TestStreamingEscapedStringsAndCompoundEquality(t *testing.T) {
	s, err := Compile([]byte(`{
		"type": "object",
		"required": ["k\"ey"],
		"properties": {
			"k\"ey": { "type": "string", "minLength": 2, "maxLength": 5, "const": "a\"b" },
			"meta": { "const": {"x": 1, "y": [true, 2.0]} },
			"uniq": { "type": "array", "uniqueItems": true }
		}
	}`))
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}

	// Escaped key + escaped value + reordered compound const with numeric 1.0 == 1 and 2 == 2.0.
	valid := []byte(`{"k\u0022ey":"a\u0022b","meta":{"y":[true,2],"x":1.0},"uniq":[{"a":1,"b":2},{"a":1,"b":3},[1,2]]}`)
	if err := s.ValidateJSON(valid); err != nil {
		t.Fatalf("valid escaped/compound payload failed: %v", err)
	}

	// Duplicate compound objects with different key order and equivalent numeric representations.
	dupObj := []byte(`{"k\"ey":"a\"b","uniq":[{"a":1,"b":2},{"b":2.0,"a":1e0}]}`)
	if err := s.ValidateJSON(dupObj); err == nil || !strings.Contains(err.Error(), "duplicate array items") {
		t.Fatalf("expected uniqueItems duplicate compound object error, got: %v", err)
	}
}

func TestStreamingConcurrentValidation(t *testing.T) {
	s, raw := buildValidFastPathFixture(t)
	invalid := []byte(`{"id":"resp_1","status":"invalid","items":[]}`)

	const workers = 16
	const iters = 50
	errCh := make(chan error, workers)
	for range workers {
		go func() {
			for range iters {
				if err := s.ValidateJSON(raw); err != nil {
					errCh <- err
					return
				}
				if err := s.ValidateJSON(invalid); err == nil {
					errCh <- err
					return
				}
			}
			errCh <- nil
		}()
	}
	for range workers {
		if err := <-errCh; err != nil {
			t.Fatalf("concurrent validation failed: %v", err)
		}
	}
}
