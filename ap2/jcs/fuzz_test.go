package jcs_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/abcubed3/ucp-ap2-go/ap2/jcs"
)

func FuzzCanonicalize(f *testing.F) {
	f.Add([]byte(`{"\uE000":1,"\U00010000":2,"b":3,"a":4,"a_2":5}`))
	f.Add([]byte("{\"\\r\":\"cr\",\"\\u0080\":\"u80\",\"\u00f6\":\"o-umlaut\",\"\ufb33\":\"hebrew\",\"\U0001f600\":\"grin\",\"1\":\"one\"}"))
	f.Add([]byte(`{"negzero":-0.0,"zero":0.00,"small1":1e-6,"small2":1e-7,"big20":1e20,"big21":1e21,"tiny":5e-324}`))
	f.Add([]byte(`{"a":1,"a":2}`))
	f.Add([]byte(`{"a":1,"\u0061":2}`))
	f.Add([]byte(`{"ap2":{"sig":"1"},"ap2":{"sig":"2"}}`))
	f.Add([]byte(`{"z":1,"ap2":{"sig":"strip"},"nested":{"ap2":"keep","b":2,"a":1}}`))
	f.Add([]byte(`{"emoji":"\uD83D\uDE00"}`))
	f.Add([]byte(`{"s":"\uD800"}`))
	f.Add([]byte(`{"s":"\uDC00"}`))
	f.Add([]byte(strings.Repeat("[", 515) + strings.Repeat("]", 515)))
	f.Add([]byte(strings.Repeat(`{"a":`, 515) + "1" + strings.Repeat("}", 515)))
	f.Add([]byte(`{}`))
	f.Add([]byte(`[]`))
	f.Add([]byte(``))

	f.Fuzz(func(t *testing.T, data []byte) {
		got, err := jcs.Canonicalize(data)
		if err == nil {
			snapshot := slices.Clone(got)

			// Canonicalization must be idempotent.
			roundTrip, err := jcs.Canonicalize(got)
			if err != nil {
				t.Fatalf("Canonicalize(Canonicalize(data)) failed: %v", err)
			}
			if !bytes.Equal(roundTrip, snapshot) {
				t.Fatalf("non-idempotent canonicalize:\n first:  %q\n second: %q", snapshot, roundTrip)
			}

			// Digest must match SHA-256 base64url of canonical bytes.
			digest, err := jcs.DigestSHA256Base64URL(data)
			if err != nil {
				t.Fatalf("DigestSHA256Base64URL() failed after Canonicalize succeeded: %v", err)
			}
			sum := sha256.Sum256(snapshot)
			wantDigest := base64.RawURLEncoding.EncodeToString(sum[:])
			if digest != wantDigest {
				t.Fatalf("digest mismatch: got %q, want %q", digest, wantDigest)
			}

			// Pooled buffer non-aliasing across concurrent calls and caller mutation.
			var wg sync.WaitGroup
			for range 2 {
				wg.Go(func() {
					other, err := jcs.Canonicalize([]byte(`{"b":2,"a":1,"ap2":{"k":"v"}}`))
					if err != nil {
						t.Errorf("concurrent Canonicalize failed: %v", err)
						return
					}
					clear(other)
				})
			}
			wg.Wait()
			if !bytes.Equal(got, snapshot) {
				t.Fatalf("returned buffer aliased across concurrent Canonicalize calls")
			}
			clear(got)
			fresh, err := jcs.Canonicalize(data)
			if err != nil || !bytes.Equal(fresh, snapshot) {
				t.Fatalf("clearing previous slice affected subsequent Canonicalize: err=%v", err)
			}
		}

		// Exercise top-level "ap2" exclusion path as well.
		excl, err := jcs.CanonicalizeExcluding(data, "ap2")
		if err == nil {
			excl2, err := jcs.CanonicalizeExcluding(excl, "ap2")
			if err != nil {
				t.Fatalf("CanonicalizeExcluding(CanonicalizeExcluding(data)) failed: %v", err)
			}
			if !bytes.Equal(excl, excl2) {
				t.Fatalf("non-idempotent CanonicalizeExcluding")
			}
			exclDigest, err := jcs.DigestSHA256Base64URLExcluding(data, "ap2")
			if err != nil {
				t.Fatalf("DigestSHA256Base64URLExcluding() failed: %v", err)
			}
			sum := sha256.Sum256(excl)
			if want := base64.RawURLEncoding.EncodeToString(sum[:]); exclDigest != want {
				t.Fatalf("excluded digest mismatch: got %q, want %q", exclDigest, want)
			}
		}
	})
}
