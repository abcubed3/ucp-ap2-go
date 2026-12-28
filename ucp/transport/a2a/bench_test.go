package a2a

import (
	"testing"

	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
)

func BenchmarkClassifyA2ADeclineJSONFastPath(b *testing.B) {
	body := []byte(`{"jsonrpc":"2.0","id":1,"result":{"kind":"task","id":"t1","status":{"state":"completed"}}}`)
	opts := discovery.URLValidationOptions{}
	b.ReportAllocs()
	for b.Loop() {
		if ok, _ := classifyA2ADeclineJSON(body, opts); ok {
			b.Fatal("unexpected decline")
		}
	}
}
