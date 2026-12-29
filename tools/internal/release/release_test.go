package release

import (
	"slices"
	"testing"
)

func TestReleasePathsForTarget(t *testing.T) {
	t.Parallel()
	allPaths := releasePathsForTarget("all", true)
	if !slices.Contains(allPaths, "VERSION") || !slices.Contains(allPaths, "connect/README.md") || !slices.Contains(allPaths, "ap2/README.md") {
		t.Fatalf("unexpected allPaths: %v", allPaths)
	}
	ap2Paths := releasePathsForTarget("ap2", false)
	if slices.Contains(ap2Paths, "VERSION") || slices.Contains(ap2Paths, "ucp/README.md") {
		t.Fatalf("unexpected ap2Paths: %v", ap2Paths)
	}
	ucpPaths := releasePathsForTarget("ucp", false)
	if slices.Contains(ucpPaths, "VERSION") || slices.Contains(ucpPaths, "ap2/README.md") {
		t.Fatalf("unexpected ucpPaths: %v", ucpPaths)
	}
}
