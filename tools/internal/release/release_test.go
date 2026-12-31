package release

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/abcubed3/ucp-ap2-go/tools/internal/repoctx"
	"github.com/abcubed3/ucp-ap2-go/tools/internal/version"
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
		"sites/ap2/index.html", "sites/ap2/script.js", "sites/ucp/index.html", "sites/ucp/script.js",
		"ucp/transport/mcp/protocol.go",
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
		"SECURITY.md", "ap2/README.md", "otel/ap2/README.md", "sites/ap2/index.html", "sites/ap2/script.js",
		"examples/go.mod", "examples/go.sum", "conformance/go.mod", "conformance/go.sum", "samples/go.mod", "samples/go.sum",
	} {
		if !slices.Contains(ap2Paths, want) {
			t.Fatalf("ap2Paths missing %q: %v", want, ap2Paths)
		}
	}
	for _, forbid := range []string{"ucp/README.md", "sites/ucp/index.html", "sites/ucp/script.js", "ucp/transport/mcp/protocol.go"} {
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
		"sites/ucp/index.html", "sites/ucp/script.js", "ucp/transport/mcp/protocol.go",
		"examples/go.mod", "examples/go.sum", "conformance/go.mod", "conformance/go.sum", "samples/go.mod", "samples/go.sum",
	} {
		if !slices.Contains(ucpPaths, want) {
			t.Fatalf("ucpPaths missing %q: %v", want, ucpPaths)
		}
	}
	for _, forbid := range []string{"ap2/README.md", "sites/ap2/index.html", "sites/ap2/script.js"} {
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

func TestOpenPRAndWaitMergeNoWaitPR(t *testing.T) {
	t.Parallel()

	t.Run("opens new PR and exits without checks or polling", func(t *testing.T) {
		t.Parallel()
		var calls []string
		e := &engine{
			root: t.TempDir(),
			vcs:  &repoctx.VCS{DefaultBranch: "main"},
			opts: Options{PRMode: true, NoWaitPR: true},
			checkGH: func(context.Context) error {
				return nil
			},
			outputCmd: func(_ context.Context, _ string, _ []string, name string, args ...string) (string, error) {
				calls = append(calls, name+" "+strings.Join(args, " "))
				if len(args) >= 2 && args[0] == "pr" && args[1] == "list" {
					return "", nil
				}
				if len(args) >= 2 && args[0] == "pr" && args[1] == "create" {
					return "https://github.com/abcubed3/ucp-ap2-go/pull/101\n", nil
				}
				if len(args) >= 2 && args[0] == "pr" && args[1] == "view" {
					return "101\n", nil
				}
				t.Fatalf("unexpected output command: %s %v", name, args)
				return "", nil
			},
			runCmd: func(_ context.Context, _ string, _ []string, name string, args ...string) error {
				t.Fatalf("runCmd should not be called in NoWaitPR mode: %s %v", name, args)
				return nil
			},
		}

		body := FormatWavePRBody("Wave 2 pin", "all", "v0.7.0", "wave2")
		err := e.openPRAndWaitMerge(t.Context(), "release/v0.7.0-wave2", "chore(release): pin wave2", body)
		if !errors.Is(err, errPRWavePending) {
			t.Fatalf("expected errPRWavePending, got %v", err)
		}
		if len(calls) != 3 {
			t.Fatalf("expected 3 gh output calls (list, create, view), got %d: %v", len(calls), calls)
		}
	})

	t.Run("reuses existing open PR without creating duplicate or polling", func(t *testing.T) {
		t.Parallel()
		var calls []string
		e := &engine{
			root: t.TempDir(),
			vcs:  &repoctx.VCS{DefaultBranch: "main"},
			opts: Options{PRMode: true, NoWaitPR: true},
			checkGH: func(context.Context) error {
				return nil
			},
			outputCmd: func(_ context.Context, _ string, _ []string, name string, args ...string) (string, error) {
				calls = append(calls, name+" "+strings.Join(args, " "))
				if len(args) >= 2 && args[0] == "pr" && args[1] == "list" {
					return "42\n", nil
				}
				t.Fatalf("unexpected output command when PR already exists: %s %v", name, args)
				return "", nil
			},
			runCmd: func(_ context.Context, _ string, _ []string, name string, args ...string) error {
				t.Fatalf("runCmd should not be called in NoWaitPR mode: %s %v", name, args)
				return nil
			},
		}

		err := e.openPRAndWaitMerge(t.Context(), "release/v0.7.0-wave2", "chore(release): pin wave2", "body")
		if !errors.Is(err, errPRWavePending) {
			t.Fatalf("expected errPRWavePending, got %v", err)
		}
		if len(calls) != 1 {
			t.Fatalf("expected 1 gh output call (list), got %d: %v", len(calls), calls)
		}
	})
}

func TestOpenPRAndWaitMergePropagatesCheckErrors(t *testing.T) {
	t.Parallel()

	checkErr := errors.New("exit status 1: ci failed")
	pollCalls := 0
	e := &engine{
		root:       t.TempDir(),
		vcs:        &repoctx.VCS{DefaultBranch: "main"},
		opts:       Options{PRMode: true, NoWaitPR: false},
		prPollMax:  5,
		prPollWait: time.Millisecond,
		checkGH: func(context.Context) error {
			return nil
		},
		outputCmd: func(_ context.Context, _ string, _ []string, _ string, args ...string) (string, error) {
			if len(args) >= 2 && args[0] == "pr" && args[1] == "list" {
				return "77\n", nil
			}
			pollCalls++
			return `{"state":"OPEN"}`, nil
		},
		runCmd: func(_ context.Context, _ string, _ []string, name string, args ...string) error {
			if name == "gh" && len(args) >= 4 && args[0] == "pr" && args[1] == "checks" && args[2] == "77" && args[3] == "--watch" {
				return checkErr
			}
			t.Fatalf("unexpected run command: %s %v", name, args)
			return nil
		},
	}

	err := e.openPRAndWaitMerge(t.Context(), "release/v0.7.0-wave2", "chore(release): pin wave2", "body")
	if !errors.Is(err, checkErr) {
		t.Fatalf("expected wrapped check error, got %v", err)
	}
	if !strings.Contains(err.Error(), "PR #77") {
		t.Fatalf("expected error to mention PR #77, got %v", err)
	}
	if pollCalls != 0 {
		t.Fatalf("expected 0 merge poll calls after failed checks, got %d", pollCalls)
	}
}

func TestOpenPRAndWaitMergeStopsOnClosedPR(t *testing.T) {
	t.Parallel()

	checksCalled := false
	pollCalls := 0
	e := &engine{
		root:       t.TempDir(),
		vcs:        &repoctx.VCS{DefaultBranch: "main"},
		opts:       Options{PRMode: true, NoWaitPR: false},
		prPollMax:  3,
		prPollWait: time.Millisecond,
		checkGH: func(context.Context) error {
			return nil
		},
		outputCmd: func(_ context.Context, _ string, _ []string, _ string, args ...string) (string, error) {
			if len(args) >= 2 && args[0] == "pr" && args[1] == "list" {
				return "88\n", nil
			}
			pollCalls++
			if pollCalls == 1 {
				return `{"state":"OPEN"}`, nil
			}
			return `{"state":"CLOSED"}`, nil
		},
		runCmd: func(_ context.Context, _ string, _ []string, name string, args ...string) error {
			if name == "gh" && len(args) >= 4 && args[0] == "pr" && args[1] == "checks" {
				checksCalled = true
				return nil
			}
			t.Fatalf("unexpected run command: %s %v", name, args)
			return nil
		},
	}

	err := e.openPRAndWaitMerge(t.Context(), "release/v0.7.0-wave2", "title", "body")
	if err == nil || !strings.Contains(err.Error(), "closed without merging") {
		t.Fatalf("expected closed-without-merging error, got %v", err)
	}
	if !checksCalled {
		t.Fatal("expected gh pr checks --watch to be called")
	}
	if pollCalls != 2 {
		t.Fatalf("expected 2 poll calls (OPEN then CLOSED), got %d", pollCalls)
	}
}

func TestFormatAndParseWavePRMetadata(t *testing.T) {
	t.Parallel()

	validCases := []struct {
		name   string
		branch string
		want   WavePRMetadata
	}{
		{
			name:   "all wave2",
			branch: "release/v0.7.0-wave2",
			want:   WavePRMetadata{Target: "all", Version: "v0.7.0", Wave: "wave2"},
		},
		{
			name:   "ap2 wave2",
			branch: "release/v0.7.0-wave2-ap2",
			want:   WavePRMetadata{Target: "ap2", Version: "v0.7.0", Wave: "wave2"},
		},
		{
			name:   "all wave3",
			branch: "release/v0.7.0-wave3",
			want:   WavePRMetadata{Target: "all", Version: "v0.7.0", Wave: "wave3"},
		},
		{
			name:   "ucp wave3",
			branch: "release/v0.7.0-wave3-ucp",
			want:   WavePRMetadata{Target: "ucp", Version: "v0.7.0", Wave: "wave3"},
		},
		{
			name:   "prerelease ap2 wave2",
			branch: "release/v0.7.0-rc.1-wave2-ap2",
			want:   WavePRMetadata{Target: "ap2", Version: "v0.7.0-rc.1", Wave: "wave2"},
		},
	}

	for _, tc := range validCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			body := FormatWavePRBody("Wave pin body", tc.want.Target, tc.want.Version, tc.want.Wave)

			// Both branch and body present.
			got, err := ParseWavePRMetadata(tc.branch, body)
			if err != nil {
				t.Fatalf("ParseWavePRMetadata(%q, body) error: %v", tc.branch, err)
			}
			if got != tc.want {
				t.Fatalf("ParseWavePRMetadata(%q, body) = %+v, want %+v", tc.branch, got, tc.want)
			}

			// Branch-only fallback.
			gotBranch, err := ParseWavePRMetadata(tc.branch, "Plain body without metadata")
			if err != nil {
				t.Fatalf("ParseWavePRMetadata(%q, plain) error: %v", tc.branch, err)
			}
			if gotBranch != tc.want {
				t.Fatalf("ParseWavePRMetadata(%q, plain) = %+v, want %+v", tc.branch, gotBranch, tc.want)
			}

			// Body-only fallback.
			gotBody, err := ParseWavePRMetadata("", body)
			if err != nil {
				t.Fatalf("ParseWavePRMetadata(\"\", body) error: %v", err)
			}
			if gotBody != tc.want {
				t.Fatalf("ParseWavePRMetadata(\"\", body) = %+v, want %+v", gotBody, tc.want)
			}
		})
	}

	invalidCases := []struct {
		name   string
		branch string
		body   string
	}{
		{
			name:   "prepare-pr branch without wave",
			branch: "release/v0.7.0",
			body:   "Prepares release metadata",
		},
		{
			name:   "non-release branch",
			branch: "feat/add-something",
			body:   "",
		},
		{
			name:   "mismatched target between branch and body",
			branch: "release/v0.7.0-wave2-ap2",
			body:   FormatWavePRBody("body", "all", "v0.7.0", "wave2"),
		},
		{
			name:   "mismatched version between branch and body",
			branch: "release/v0.7.0-wave2",
			body:   FormatWavePRBody("body", "all", "v0.8.0", "wave2"),
		},
		{
			name:   "unclosed metadata comment",
			branch: "release/v0.7.0-wave2",
			body:   `<!-- ucp-ap2-release-meta: {"target":"all","version":"v0.7.0","wave":"wave2"}`,
		},
		{
			name:   "invalid json metadata",
			branch: "release/v0.7.0-wave2",
			body:   `<!-- ucp-ap2-release-meta: {bad-json} -->`,
		},
		{
			name:   "invalid target in metadata",
			branch: "",
			body:   `<!-- ucp-ap2-release-meta: {"target":"unknown","version":"v0.7.0","wave":"wave2"} -->`,
		},
	}

	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got, err := ParseWavePRMetadata(tc.branch, tc.body); err == nil {
				t.Fatalf("expected error for %s, got %+v", tc.name, got)
			}
		})
	}
}

func TestNewEngineRejectsNoWaitWithoutPRMode(t *testing.T) {
	t.Parallel()

	_, err := newEngine(t.Context(), t.TempDir(), Options{
		Target:   "all",
		Version:  "v0.7.0",
		NoWaitPR: true,
	}, version.ModePublish)
	if err == nil || !strings.Contains(err.Error(), "--no-wait-pr requires --pr-mode") {
		t.Fatalf("expected --no-wait-pr requires --pr-mode error, got %v", err)
	}
}
