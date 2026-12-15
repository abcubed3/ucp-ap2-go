package transport_test

import (
	"fmt"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ucp"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport"
	"github.com/abcubed3/ucp-ap2-go/ucp/ucpcheck"
)

func ExampleBuildMerchantProfile() {
	fixedClock := func() time.Time { return time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC) }
	merchant := ucpcheck.NewMerchant("https://merchant.example", fixedClock)

	prof, err := transport.BuildMerchantProfile(
		"https://merchant.example",
		ucp.SpecVersion,
		transport.Handlers{Checkout: merchant},
		transport.WithProfileRESTEndpoint("https://merchant.example/ucp"),
	)
	if err != nil {
		fmt.Println("profile error:", err)
		return
	}

	sanitized := transport.SanitizeMessage("contact buyer@example.com for details")
	fmt.Printf("version=%s caps=%d sanitized=%q\n", prof.UCP.Version, len(prof.UCP.Capabilities), sanitized)
	// Output:
	// version=2026-08-25 caps=1 sanitized="contact [REDACTED] for details"
}
