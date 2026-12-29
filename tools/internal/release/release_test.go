package release

import (
	"slices"
	"testing"
)

func TestReleasePathsForTarget(t *testing.T) {
	t.Parallel()
	allPaths := releasePathsForTarget("all")
	if slices.Contains(allPaths, "VERSION") {
		t.Fatalf("VERSION should not be in releasePathsForTarget: %v", allPaths)
	}
	if !slices.Contains(allPaths, "CHANGELOG.md") || !slices.Contains(allPaths, "connect/README.md") || !slices.Contains(allPaths, "ap2/README.md") {
		t.Fatalf("unexpected allPaths: %v", allPaths)
	}
	ap2Paths := releasePathsForTarget("ap2")
	if slices.Contains(ap2Paths, "ucp/README.md") || !slices.Contains(ap2Paths, "otel/ap2/README.md") {
		t.Fatalf("unexpected ap2Paths: %v", ap2Paths)
	}
	ucpPaths := releasePathsForTarget("ucp")
	if slices.Contains(ucpPaths, "ap2/README.md") || !slices.Contains(ucpPaths, "connect/README.md") {
		t.Fatalf("unexpected ucpPaths: %v", ucpPaths)
	}
}
