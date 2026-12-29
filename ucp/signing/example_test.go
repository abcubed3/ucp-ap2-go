package signing_test

import (
	"fmt"

	"ucp.abcubed3.dev/signing"
)

func ExampleFormatUCPAgentWithVersion() {
	header, err := signing.FormatUCPAgentWithVersion("https://agent.example/.well-known/ucp", "2026-08-25")
	if err != nil {
		fmt.Println("format error:", err)
		return
	}

	parsed, err := signing.ParseUCPAgent(header)
	if err != nil {
		fmt.Println("parse error:", err)
		return
	}

	body := []byte(`{"currency":"USD"}`)
	digest := signing.ComputeContentDigest(body)
	digestOK := signing.VerifyContentDigest(digest, body) == nil

	fmt.Printf("profile=%s version=%s digest_ok=%v\n", parsed.Profile, parsed.Version, digestOK)
	// Output:
	// profile=https://agent.example/.well-known/ucp version=2026-08-25 digest_ok=true
}
