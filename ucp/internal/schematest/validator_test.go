package schematest

import "testing"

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
