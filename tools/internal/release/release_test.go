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
	for _, want := range []string{
		"CHANGELOG.md",
		"connect/README.md",
		"ap2/README.md",
		"examples/go.mod",
		"examples/go.sum",
		"conformance/go.mod",
		"conformance/go.sum",
		"samples/go.mod",
		"samples/go.sum",
	} {
		if !slices.Contains(allPaths, want) {
			t.Fatalf("allPaths missing %q: %v", want, allPaths)
		}
	}
	ap2Paths := releasePathsForTarget("ap2")
	if slices.Contains(ap2Paths, "ucp/README.md") || !slices.Contains(ap2Paths, "otel/ap2/README.md") || !slices.Contains(ap2Paths, "conformance/go.mod") || !slices.Contains(ap2Paths, "samples/go.mod") {
		t.Fatalf("unexpected ap2Paths: %v", ap2Paths)
	}
	ucpPaths := releasePathsForTarget("ucp")
	if slices.Contains(ucpPaths, "ap2/README.md") || !slices.Contains(ucpPaths, "connect/README.md") || !slices.Contains(ucpPaths, "conformance/go.mod") || !slices.Contains(ucpPaths, "samples/go.mod") {
		t.Fatalf("unexpected ucpPaths: %v", ucpPaths)
	}
}

func TestWavePinPathsIncludeLocalModules(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		wave   string
		target string
		want   []string
	}{
		{
			wave:   "wave2",
			target: "all",
			want:   []string{"ucp/go.mod", "otel/ap2/go.mod", "examples/go.mod", "examples/go.sum", "conformance/go.mod", "conformance/go.sum", "samples/go.mod", "samples/go.sum"},
		},
		{
			wave:   "wave2",
			target: "ap2",
			want:   []string{"otel/ap2/go.mod", "conformance/go.mod", "conformance/go.sum", "samples/go.mod", "samples/go.sum"},
		},
		{
			wave:   "wave3",
			target: "all",
			want:   []string{"otel/ucp/go.mod", "connect/go.mod", "examples/go.mod", "conformance/go.mod", "samples/go.mod"},
		},
	} {
		got := wavePinPaths(tc.wave, tc.target)
		for _, want := range tc.want {
			if !slices.Contains(got, want) {
				t.Fatalf("wavePinPaths(%q, %q) missing %q: %v", tc.wave, tc.target, want, got)
			}
		}
	}
}
