package catalogfeed

import (
	"bytes"
	"fmt"
	"iter"
	"testing"

	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
)

func sampleFeedItems(n int) iter.Seq[*schema.CatalogItem] {
	return func(yield func(*schema.CatalogItem, ) bool) {
		for i := range n {
			if !yield(&schema.CatalogItem{
				ID:    fmt.Sprintf("sku_%d", i),
				Title: "Sample Product",
				Price: schema.Money{Amount: 1999, Currency: "USD"},
			}) {
				return
			}
		}
	}
}

func BenchmarkWriteAndStreamJSONL(b *testing.B) {
	var buf bytes.Buffer
	if err := WriteJSONL(&buf, false, sampleFeedItems(100)); err != nil {
		b.Fatal(err)
	}
	raw := buf.Bytes()

	b.Run("WritePlain", func(b *testing.B) {
		b.ReportAllocs()
		var out bytes.Buffer
		for b.Loop() {
			out.Reset()
			if err := WriteJSONL(&out, false, sampleFeedItems(100)); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("StreamPlain", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			for _, err := range StreamJSONL(bytes.NewReader(raw), false) {
				if err != nil {
					b.Fatal(err)
				}
			}
		}
	})
}
