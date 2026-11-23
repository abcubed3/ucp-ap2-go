//go:build integration

package ucpcheck_test

import (
	"os"
	"testing"

	"github.com/abcubed3/ucp-ap2-go/ucp/ucpcheck"
)

func TestLiveSmokeDiscovery(t *testing.T) {
	smokeURL := os.Getenv("UCP_SMOKE_URL")
	if smokeURL == "" {
		t.Skip("UCP_SMOKE_URL not set; skipping live integration test")
	}
	if err := ucpcheck.RunLiveSmoke(t.Context(), smokeURL); err != nil {
		t.Fatalf("RunLiveSmoke(%q): %v", smokeURL, err)
	}
}
