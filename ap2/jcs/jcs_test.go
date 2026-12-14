package jcs_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"runtime/debug"
	"strings"
	"sync"
	"testing"

	"github.com/abcubed3/ucp-ap2-go/ap2/jcs"
)

func TestCanonicalizeRFC8785Vectors(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		input   string
		want    string
		wantErr error
	}{
		{
			name:  "rfc8785_key_ordering_and_utf16",
			input: "{\"\uE000\":1,\"\U00010000\":2,\"b\":3,\"a\":4,\"\u0061_2\":5}",
			want:  "{\"a\":4,\"a_2\":5,\"b\":3,\"\U00010000\":2,\"\uE000\":1}",
		},
		{
			name:  "rfc8785_numbers_ecmascript",
			input: `{"negzero":-0.0,"zero":0.00,"small1":1e-6,"small2":1e-7,"big20":1e20,"big21":1e21,"frac":333333333.33333329,"tiny":5e-324,"int":1e0,"neg":-1.500}`,
			want:  `{"big20":100000000000000000000,"big21":1e+21,"frac":333333333.3333333,"int":1,"neg":-1.5,"negzero":0,"small1":0.000001,"small2":1e-7,"tiny":5e-324,"zero":0}`,
		},
		{
			name:  "rfc8785_strings_and_escapes",
			input: "{\"ctrl\":\"\\u0000\\u0008\\u0009\\u000a\\u000c\\u000d\\u001f\",\"slash\":\"a\\/b\",\"html\":\"<tag>&\",\"emoji\":\"\\uD83D\\uDE00\",\"quote\":\"\\\"\\\\\"}",
			want:  "{\"ctrl\":\"\\u0000\\b\\t\\n\\f\\r\\u001f\",\"emoji\":\"😀\",\"html\":\"<tag>&\",\"quote\":\"\\\"\\\\\",\"slash\":\"a/b\"}",
		},
		{
			name:  "rfc8785_nested_arrays_and_objects",
			input: `{"z": [true, false, null, {"b": 2, "a": 1}], "a": {}}`,
			want:  `{"a":{},"z":[true,false,null,{"a":1,"b":2}]}`,
		},
		{
			name:  "rfc8785_appendix_b_sort_keys",
			input: "{\"\\r\":\"cr\",\"\\u0080\":\"u80\",\"\u00f6\":\"o-umlaut\",\"\ufb33\":\"hebrew\",\"\U0001f600\":\"grin\",\"1\":\"one\"}",
			want:  "{\"\\r\":\"cr\",\"1\":\"one\",\"\u0080\":\"u80\",\"\u00f6\":\"o-umlaut\",\"\U0001f600\":\"grin\",\"\ufb33\":\"hebrew\"}",
		},
		{
			name:    "reject_duplicate_key_literal",
			input:   `{"a":1,"a":2}`,
			wantErr: jcs.ErrDuplicateKey,
		},
		{
			name:    "reject_duplicate_key_escaped",
			input:   `{"a":1,"\u0061":2}`,
			wantErr: jcs.ErrDuplicateKey,
		},
		{
			name:    "reject_trailing_garbage",
			input:   `{"a":1} trailing`,
			wantErr: jcs.ErrInvalidJSON,
		},
		{
			name:    "reject_leading_zero_number",
			input:   `{"n":01}`,
			wantErr: jcs.ErrInvalidNumber,
		},
		{
			name:    "reject_overflow_number",
			input:   `{"n":1e400}`,
			wantErr: jcs.ErrInvalidNumber,
		},
		{
			name:    "reject_lone_surrogate",
			input:   `{"s":"\uD800"}`,
			wantErr: jcs.ErrInvalidJSON,
		},
		{
			name:    "reject_invalid_utf8",
			input:   "{\"s\":\"\xff\"}",
			wantErr: jcs.ErrInvalidJSON,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := jcs.Canonicalize([]byte(tc.input))
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("Canonicalize() error = %v, want %v", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("Canonicalize() unexpected error = %v", err)
			}
			if string(got) != tc.want {
				t.Fatalf("Canonicalize() = %s, want %s", got, tc.want)
			}

			gotDigest, err := jcs.DigestSHA256Base64URL([]byte(tc.input))
			if err != nil {
				t.Fatalf("DigestSHA256Base64URL() unexpected error = %v", err)
			}
			sum := sha256.Sum256([]byte(tc.want))
			wantDigest := base64.RawURLEncoding.EncodeToString(sum[:])
			if gotDigest != wantDigest {
				t.Fatalf("DigestSHA256Base64URL() = %q, want %q", gotDigest, wantDigest)
			}
		})
	}
}

func TestCanonicalizeExcludingTopLevelOnly(t *testing.T) {
	t.Parallel()

	input := []byte(`{"z":1,"ap2":{"sig":"strip-me"},"nested":{"ap2":"keep-me","b":2,"a":1}}`)
	got, err := jcs.CanonicalizeExcluding(input, "ap2")
	if err != nil {
		t.Fatalf("CanonicalizeExcluding() error = %v", err)
	}
	want := `{"nested":{"a":1,"ap2":"keep-me","b":2},"z":1}`
	if string(got) != want {
		t.Fatalf("CanonicalizeExcluding() = %s, want %s", got, want)
	}

	gotDigest, err := jcs.DigestSHA256Base64URLExcluding(input, "ap2")
	if err != nil {
		t.Fatalf("DigestSHA256Base64URLExcluding() error = %v", err)
	}
	sum := sha256.Sum256([]byte(want))
	wantDigest := base64.RawURLEncoding.EncodeToString(sum[:])
	if gotDigest != wantDigest {
		t.Fatalf("DigestSHA256Base64URLExcluding() = %q, want %q", gotDigest, wantDigest)
	}

	// Duplicate excluded keys must still be rejected (literal and escaped).
	if _, err := jcs.CanonicalizeExcluding([]byte(`{"ap2":1,"ap2":2}`), "ap2"); !errors.Is(err, jcs.ErrDuplicateKey) {
		t.Fatalf("duplicate excluded key: got %v, want ErrDuplicateKey", err)
	}
	if _, err := jcs.CanonicalizeExcluding([]byte(`{"ap2":1,"\u0061p2":2}`), "ap2"); !errors.Is(err, jcs.ErrDuplicateKey) {
		t.Fatalf("escaped duplicate excluded key: got %v, want ErrDuplicateKey", err)
	}

	// Non-object root must be rejected.
	if _, err := jcs.CanonicalizeExcluding([]byte(`[1,2,3]`), "ap2"); !errors.Is(err, jcs.ErrInvalidJSON) {
		t.Fatalf("array root: got %v, want ErrInvalidJSON", err)
	}
}

func TestCanonicalizeDepthLimit(t *testing.T) {
	t.Parallel()

	okArray := []byte(strings.Repeat("[", 512) + strings.Repeat("]", 512))
	if _, err := jcs.Canonicalize(okArray); err != nil {
		t.Fatalf("depth 512 array failed: %v", err)
	}
	tooDeepArray := []byte(strings.Repeat("[", 513) + strings.Repeat("]", 513))
	if _, err := jcs.Canonicalize(tooDeepArray); !errors.Is(err, jcs.ErrMaxDepthExceeded) {
		t.Fatalf("depth 513 array: got %v, want ErrMaxDepthExceeded", err)
	}

	okObj := []byte(strings.Repeat(`{"a":`, 512) + "1" + strings.Repeat("}", 512))
	if _, err := jcs.Canonicalize(okObj); err != nil {
		t.Fatalf("depth 512 object failed: %v", err)
	}
	tooDeepObj := []byte(strings.Repeat(`{"a":`, 513) + "1" + strings.Repeat("}", 513))
	if _, err := jcs.Canonicalize(tooDeepObj); !errors.Is(err, jcs.ErrMaxDepthExceeded) {
		t.Fatalf("depth 513 object: got %v, want ErrMaxDepthExceeded", err)
	}
}

func TestCanonicalizeConcurrentRaceSafe(t *testing.T) {
	t.Parallel()

	inputs := []struct {
		raw  string
		want string
	}{
		{
			raw:  `{"z":1,"a":{"d":4,"c":[1.500,-0.0,true,null]}}`,
			want: `{"a":{"c":[1.5,0,true,null],"d":4},"z":1}`,
		},
		{
			raw:  `{"merchant":"m_123","amount_minor":4999,"currency":"USD","items":[{"sku":"A1","qty":2}]}`,
			want: `{"amount_minor":4999,"currency":"USD","items":[{"qty":2,"sku":"A1"}],"merchant":"m_123"}`,
		},
	}

	const goroutines = 32
	const iterations = 100

	var wg sync.WaitGroup
	for g := range goroutines {
		wg.Go(func() {
			for i := range iterations {
				tc := inputs[(g+i)%len(inputs)]
				got, err := jcs.Canonicalize([]byte(tc.raw))
				if err != nil {
					t.Errorf("Canonicalize() error = %v", err)
					return
				}
				if string(got) != tc.want {
					t.Errorf("Canonicalize() = %s, want %s", got, tc.want)
					return
				}
				// Mutate returned slice aggressively to catch any sync.Pool aliasing.
				clear(got)
				if !bytes.Equal(got, make([]byte, len(tc.want))) {
					t.Errorf("cleared slice mutated unexpectedly")
					return
				}
			}
		})
	}
	wg.Wait()
}

var benchmarkPayload = []byte(`{"mandate_id":"mnd_01","merchant_id":"merchant-xyz","total":{"amount_minor":12990,"currency":"USD"},"constraints":{"allowed_merchants":["merchant-xyz"],"max_amount":{"amount_minor":20000,"currency":"USD"}},"items":[{"sku":"sku-1","qty":2,"unit_price":{"amount_minor":6495,"currency":"USD"}}]}`)

func TestCanonicalizeAllocs(t *testing.T) {
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, setting := range info.Settings {
			if setting.Key == "-race" && setting.Value == "true" {
				t.Skip("skipping allocation count assertion under -race (sync.Pool drops entries)")
			}
		}
	}

	// Warm up sync.Pool entries before measuring steady-state allocations.
	if _, err := jcs.Canonicalize(benchmarkPayload); err != nil {
		t.Fatalf("warmup Canonicalize() error = %v", err)
	}

	allocs := testing.AllocsPerRun(100, func() {
		out, err := jcs.Canonicalize(benchmarkPayload)
		if err != nil {
			t.Fatalf("Canonicalize() error = %v", err)
		}
		if len(out) == 0 {
			t.Fatal("empty output")
		}
	})
	if allocs > 2 {
		t.Fatalf("Canonicalize() allocs/run = %.1f, want <= 2 (near 1 allocation for returned slice)", allocs)
	}
}

func BenchmarkCanonicalize(b *testing.B) {
	b.ReportAllocs()
	for b.Loop() {
		out, err := jcs.Canonicalize(benchmarkPayload)
		if err != nil {
			b.Fatal(err)
		}
		if len(out) == 0 {
			b.Fatal("empty output")
		}
	}
}
