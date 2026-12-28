package jcs_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/abcubed3/ucp-ap2-go/ap2/jcs"
)

var (
	benchSmallJSON = []byte(`{"z":1,"a":2,"m":"hello","ok":true,"n":null}`)

	benchMediumJSON = []byte(`{"mandate_id":"mnd_01JXYZ","merchant_id":"merchant-xyz","currency":"USD","total":{"amount_minor":12990,"currency":"USD"},"ap2":{"merchant_authorization":"eyJhbGciOiJFUzI1NiJ9..c2ln"},"constraints":{"allowed_merchants":["merchant-xyz","merchant-abc"],"max_amount":{"amount_minor":20000,"currency":"USD"}},"items":[{"sku":"sku-1","qty":2,"unit_price":{"amount_minor":6495,"currency":"USD"}},{"sku":"sku-2","qty":1,"unit_price":{"amount_minor":0,"currency":"USD"}}]}`)

	benchLargeJSON = buildLargeBenchmarkJSON(128)

	benchNestedJSON = buildNestedBenchmarkJSON(16)

	benchUnicodeKeysJSON = []byte("{\"\uE000\":1,\"\U00010000\":2,\"\U0001f600\":\"grin\",\"\ufb33\":\"hebrew\",\"\u00f6\":\"o-umlaut\",\"\u0080\":\"u80\",\"\\r\":\"cr\",\"b\":3,\"a\":4,\"a_2\":5,\"1\":\"one\"}")
)

func buildLargeBenchmarkJSON(itemCount int) []byte {
	var sb strings.Builder
	sb.Grow(itemCount * 140)
	sb.WriteString(`{"id":"chk_large","currency":"USD","ap2":{"merchant_authorization":"eyJhbGciOiJFUzI1NiJ9..c2ln"},"items":[`)
	for i := range itemCount {
		if i > 0 {
			sb.WriteByte(',')
		}
		fmt.Fprintf(&sb, `{"id":"item_%03d","title":"Product %d","qty":%d,"unit_price":{"amount_minor":%d,"currency":"USD"},"metadata":{"color":"blue","size":"L"}}`,
			i, i, (i%5)+1, 1000+i*17)
	}
	sb.WriteString(`],"totals":[{"type":"subtotal","amount_minor":500000},{"type":"tax","amount_minor":40000},{"type":"total","amount_minor":540000}]}`)
	return []byte(sb.String())
}

func buildNestedBenchmarkJSON(depth int) []byte {
	var sb strings.Builder
	for i := range depth {
		fmt.Fprintf(&sb, `{"z_%d":%d,"a_%d":`, i, i, i)
	}
	sb.WriteString(`{"val":3.14159,"flag":true,"empty":null,"arr":[1,2,3]}`)
	for range depth {
		sb.WriteByte('}')
	}
	return []byte(sb.String())
}

func BenchmarkCanonicalizeSmall(b *testing.B) {
	b.ReportAllocs()
	for b.Loop() {
		out, err := jcs.Canonicalize(benchSmallJSON)
		if err != nil {
			b.Fatal(err)
		}
		if len(out) == 0 {
			b.Fatal("empty output")
		}
	}
}

func BenchmarkCanonicalizeMedium(b *testing.B) {
	b.ReportAllocs()
	for b.Loop() {
		out, err := jcs.Canonicalize(benchMediumJSON)
		if err != nil {
			b.Fatal(err)
		}
		if len(out) == 0 {
			b.Fatal("empty output")
		}
	}
}

func BenchmarkCanonicalizeLarge(b *testing.B) {
	b.ReportAllocs()
	b.SetBytes(int64(len(benchLargeJSON)))
	for b.Loop() {
		out, err := jcs.Canonicalize(benchLargeJSON)
		if err != nil {
			b.Fatal(err)
		}
		if len(out) == 0 {
			b.Fatal("empty output")
		}
	}
}

func BenchmarkCanonicalizeNested(b *testing.B) {
	b.ReportAllocs()
	for b.Loop() {
		out, err := jcs.Canonicalize(benchNestedJSON)
		if err != nil {
			b.Fatal(err)
		}
		if len(out) == 0 {
			b.Fatal("empty output")
		}
	}
}

func BenchmarkCanonicalizeUnicodeKeys(b *testing.B) {
	b.ReportAllocs()
	for b.Loop() {
		out, err := jcs.Canonicalize(benchUnicodeKeysJSON)
		if err != nil {
			b.Fatal(err)
		}
		if len(out) == 0 {
			b.Fatal("empty output")
		}
	}
}

func BenchmarkCanonicalizeExcluding(b *testing.B) {
	b.ReportAllocs()
	for b.Loop() {
		out, err := jcs.CanonicalizeExcluding(benchMediumJSON, "ap2")
		if err != nil {
			b.Fatal(err)
		}
		if len(out) == 0 {
			b.Fatal("empty output")
		}
	}
}

func BenchmarkDigestSHA256Base64URL(b *testing.B) {
	b.ReportAllocs()
	for b.Loop() {
		digest, err := jcs.DigestSHA256Base64URL(benchMediumJSON)
		if err != nil {
			b.Fatal(err)
		}
		if len(digest) == 0 {
			b.Fatal("empty digest")
		}
	}
}

func BenchmarkDigestSHA256Base64URLExcluding(b *testing.B) {
	b.ReportAllocs()
	for b.Loop() {
		digest, err := jcs.DigestSHA256Base64URLExcluding(benchMediumJSON, "ap2")
		if err != nil {
			b.Fatal(err)
		}
		if len(digest) == 0 {
			b.Fatal("empty digest")
		}
	}
}
