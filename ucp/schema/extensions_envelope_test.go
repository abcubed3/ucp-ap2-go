package schema_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"testing"

	"ucp.abcubed3.dev/schema"
)

func TestParseOrderedTopLevelEnvelopeAndSpliceEquivalence(t *testing.T) {
	raw := []byte(` { "z": 1, "a": {"nested": [true, false, null, -12.34e+5]}, "keep": "hello \"world\"" } `)

	env, err := schema.ParseOrderedTopLevelEnvelope(raw)
	if err != nil {
		t.Fatalf("ParseOrderedTopLevelEnvelope: %v", err)
	}
	if env.Len() != 3 {
		t.Fatalf("Len() = %d, want 3", env.Len())
	}
	if env.Dirty() {
		t.Fatal("freshly parsed envelope should not be dirty")
	}

	// Verify source order is preserved.
	fields := env.Fields()
	wantOrder := []string{"z", "a", "keep"}
	for i, w := range wantOrder {
		if fields[i].Key != w {
			t.Fatalf("fields[%d].Key = %q, want %q", i, fields[i].Key, w)
		}
	}

	// Untouched Bytes() returns trimmed source bytes.
	unchanged, err := env.Bytes()
	if err != nil {
		t.Fatalf("Bytes() untouched: %v", err)
	}
	if !bytes.Equal(unchanged, bytes.TrimSpace(raw)) {
		t.Fatalf("unchanged Bytes() = %s, want %s", unchanged, bytes.TrimSpace(raw))
	}

	// Apply update, delete, and add — must match SpliceTopLevelFields byte-for-byte.
	env.Delete("z")
	if env.Has("z") {
		t.Fatal("Has(z) = true after Delete")
	}
	if err := env.Set("a", json.RawMessage(`{"replaced":true}`)); err != nil {
		t.Fatalf("Set(a): %v", err)
	}
	env.SetRaw("c_new", json.RawMessage(`3`))
	env.SetRaw("b_new", json.RawMessage(`2`))
	if env.Len() != 4 {
		t.Fatalf("Len() after edits = %d, want 4", env.Len())
	}

	got, err := env.Bytes()
	if err != nil {
		t.Fatalf("Bytes() after edits: %v", err)
	}
	want, err := schema.SpliceTopLevelFields(
		raw,
		map[string]json.RawMessage{
			"a":     json.RawMessage(`{"replaced":true}`),
			"c_new": json.RawMessage(`3`),
			"b_new": json.RawMessage(`2`),
		},
		"z",
	)
	if err != nil {
		t.Fatalf("SpliceTopLevelFields: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("TopLevelEnvelope.Bytes() = %s, want %s", got, want)
	}

	// Re-setting a deleted key restores it in its original position.
	env.SetRaw("z", json.RawMessage(`99`))
	gotRestored, err := env.Bytes()
	if err != nil {
		t.Fatalf("Bytes() after restore: %v", err)
	}
	wantRestored := `{"z":99,"a":{"replaced":true},"keep":"hello \"world\"","b_new":2,"c_new":3}`
	if string(gotRestored) != wantRestored {
		t.Fatalf("restored = %s, want %s", gotRestored, wantRestored)
	}
}

func TestParseOrderedTopLevelEnvelopeLargeObjectAndStrictRejection(t *testing.T) {
	// Exercise map index promotion (> 16 top-level fields).
	var buf bytes.Buffer
	buf.WriteByte('{')
	for i := range 25 {
		if i > 0 {
			buf.WriteByte(',')
		}
		fmt.Fprintf(&buf, `"k%02d":%d`, i, i)
	}
	buf.WriteByte('}')

	env, err := schema.ParseOrderedTopLevelEnvelope(buf.Bytes())
	if err != nil {
		t.Fatalf("ParseOrderedTopLevelEnvelope(25 keys): %v", err)
	}
	if env.Len() != 25 {
		t.Fatalf("Len() = %d, want 25", env.Len())
	}
	if v, ok := env.Get("k24"); !ok || string(v) != "24" {
		t.Fatalf("Get(k24) = (%s, %v), want (24, true)", v, ok)
	}

	// NoOp SpliceTopLevelFields on > 16 keys must also succeed and detect duplicates.
	if _, err := schema.SpliceTopLevelFields(buf.Bytes(), nil); err != nil {
		t.Fatalf("SpliceTopLevelFields(NoOp, 25 keys): %v", err)
	}
	dupLarge := append(bytes.TrimSuffix(buf.Bytes(), []byte("}")), []byte(`,"k00":999}`)...)
	if _, err := schema.SpliceTopLevelFields(dupLarge, nil); err == nil {
		t.Fatal("SpliceTopLevelFields(NoOp, 25 keys) accepted duplicate key")
	}
	if _, err := schema.ParseOrderedTopLevelEnvelope(dupLarge); err == nil {
		t.Fatal("ParseOrderedTopLevelEnvelope(25 keys) accepted duplicate key")
	}

	// Unicode-escaped duplicate top-level key must be rejected.
	escapedDup := []byte(`{"id":"1","\u0069d":"2"}`)
	if _, err := schema.ParseOrderedTopLevelEnvelope(escapedDup); err == nil {
		t.Fatal("ParseOrderedTopLevelEnvelope accepted unicode-escaped duplicate key")
	}
	if _, err := schema.SpliceTopLevelFields(escapedDup, nil); err == nil {
		t.Fatal("SpliceTopLevelFields(NoOp) accepted unicode-escaped duplicate key")
	}

	// Malformed JSON and trailing tokens must be rejected.
	badInputs := []string{
		"",
		"[]",
		"{",
		`{"a":1,}`,
		`{"a":01}`,
		`{"a":1.}`,
		`{"a":1e}`,
		`{"a":tru}`,
		`{"a":"\x20"}`,
		"{\"a\":\"\x01\"}",
		`{"a":1} extra`,
		`{"a":1} 2`,
	}
	for _, in := range badInputs {
		if _, err := schema.ParseOrderedTopLevelEnvelope([]byte(in)); err == nil {
			t.Errorf("ParseOrderedTopLevelEnvelope(%q) expected error", in)
		}
		if _, err := schema.SpliceTopLevelFields([]byte(in), nil); err == nil {
			t.Errorf("SpliceTopLevelFields(%q, nil) expected error", in)
		}
	}

	// Update takes precedence over removal for the same key.
	spliced, err := schema.SpliceTopLevelFields(
		[]byte(`{"a":1,"b":2}`),
		map[string]json.RawMessage{"a": json.RawMessage(`10`)},
		"a", "b",
	)
	if err != nil {
		t.Fatalf("SpliceTopLevelFields precedence: %v", err)
	}
	if string(spliced) != `{"a":10}` {
		t.Fatalf("SpliceTopLevelFields precedence = %s, want {\"a\":10}", spliced)
	}
}

func TestSplitJSONArray(t *testing.T) {
	elems, err := schema.SplitJSONArray([]byte(` [ {"a":1}, [2, 3], "x", null, true ] `))
	if err != nil {
		t.Fatalf("SplitJSONArray: %v", err)
	}
	want := []string{`{"a":1}`, `[2, 3]`, `"x"`, `null`, `true`}
	if len(elems) != len(want) {
		t.Fatalf("len(elems) = %d, want %d", len(elems), len(want))
	}
	for i, w := range want {
		if string(elems[i]) != w {
			t.Fatalf("elems[%d] = %s, want %s", i, elems[i], w)
		}
	}

	empty, err := schema.SplitJSONArray([]byte(` [ ] `))
	if err != nil || len(empty) != 0 {
		t.Fatalf("SplitJSONArray(empty) = (%v, %v)", empty, err)
	}

	for _, bad := range []string{"", "{}", "[", "[1,]", "[1] trailing"} {
		if _, err := schema.SplitJSONArray([]byte(bad)); err == nil {
			t.Errorf("SplitJSONArray(%q) expected error", bad)
		}
	}
}
