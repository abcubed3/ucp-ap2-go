package discovery_test

import (
	"fmt"

	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
)

func ExampleVerifyAuthority() {
	err := discovery.VerifyAuthority("dev.ucp.shopping.checkout", "https://ucp.dev/2026-08-25/specification/checkout")
	scrubbed := discovery.ScrubURLForTelemetry("https://user:secret@merchant.example/ucp?token=abc")

	fmt.Printf("authority_ok=%v scrubbed=%s\n", err == nil, scrubbed)
	// Output:
	// authority_ok=true scrubbed=https://merchant.example/ucp?token=abc
}
