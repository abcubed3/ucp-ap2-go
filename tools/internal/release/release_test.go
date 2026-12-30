package release

import (
	"slices"
	"testing"
)

func TestReleasePathsForTarget(t *testing.T) {
	t.Parallel()
	allPaths := releasePathsForTarget("all")
	if len(allPaths) == 0 || allPaths[0] != "CHANGELOG.md" {
		t.Fatalf("CHANGELOG.md must be first entry in releasePathsForTarget: %v", allPaths)
	}
	if slices.Contains(allPaths, "VERSION") {
		t.Fatalf("VERSION should not be in releasePathsForTarget: %v", allPaths)
	}
	for _, want := range []string{
		"CHANGELOG.md", "README.md", "SECURITY.md",
		"ap2/README.md", "ucp/README.md", "otel/ap2/README.md", "otel/ucp/README.md", "connect/README.md",
		"sites/ap2/index.html", "sites/ucp/index.html", "sites/ucp/script.js",
		"examples/go.mod", "examples/go.sum",
		"conformance/go.mod", "conformance/go.sum",
		"samples/go.mod", "samples/go.sum",
	} {
		if !slices.Contains(allPaths, want) {
			t.Fatalf("allPaths missing %q: %v", want, allPaths)
		}
	}

	ap2Paths := releasePathsForTarget("ap2")
	if len(ap2Paths) == 0 || ap2Paths[0] != "CHANGELOG.md" {
		t.Fatalf("CHANGELOG.md must be first entry in ap2Paths: %v", ap2Paths)
	}
	for _, want := range []string{
		"SECURITY.md", "ap2/README.md", "otel/ap2/README.md", "sites/ap2/index.html",
		"examples/go.mod", "examples/go.sum", "conformance/go.mod", "conformance/go.sum", "samples/go.mod", "samples/go.sum",
	} {
		if !slices.Contains(ap2Paths, want) {
			t.Fatalf("ap2Paths missing %q: %v", want, ap2Paths)
		}
	}
	for _, forbid := range []string{"ucp/README.md", "sites/ucp/index.html", "sites/ucp/script.js"} {
		if slices.Contains(ap2Paths, forbid) {
			t.Fatalf("ap2Paths should not contain %q: %v", forbid, ap2Paths)
		}
	}

	ucpPaths := releasePathsForTarget("ucp")
	if len(ucpPaths) == 0 || ucpPaths[0] != "CHANGELOG.md" {
		t.Fatalf("CHANGELOG.md must be first entry in ucpPaths: %v", ucpPaths)
	}
	for _, want := range []string{
		"SECURITY.md", "ucp/README.md", "otel/ucp/README.md", "connect/README.md",
		"sites/ucp/index.html", "sites/ucp/script.js",
		"examples/go.mod", "examples/go.sum", "conformance/go.mod", "conformance/go.sum", "samples/go.mod", "samples/go.sum",
	} {
		if !slices.Contains(ucpPaths, want) {
			t.Fatalf("ucpPaths missing %q: %v", want, ucpPaths)
		}
	}
	for _, forbid := range []string{"ap2/README.md", "sites/ap2/index.html"} {
		if slices.Contains(ucpPaths, forbid) {
			t.Fatalf("ucpPaths should not contain %q: %v", forbid, ucpPaths)
		}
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
