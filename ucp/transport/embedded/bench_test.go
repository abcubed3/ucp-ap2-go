package embedded

import (
	"context"
	"testing"
)

func BenchmarkHostRouterDispatchReadyAndResize(b *testing.B) {
	r := NewHostRouter(Handlers{}, WithAllowedOrigins("https://merchant.example"))
	ctx := context.Background()
	resizeMsg := []byte(`{"jsonrpc":"2.0","id":2,"method":"ec.resize","params":{"width":400,"height":600}}`)
	b.ReportAllocs()
	for b.Loop() {
		if _, err := r.Dispatch(ctx, "https://merchant.example", resizeMsg); err != nil {
			b.Fatal(err)
		}
	}
}
