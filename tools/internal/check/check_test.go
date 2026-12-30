package check

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDriftHelpers(t *testing.T) {
	t.Parallel()
	if classifyTrackingPolicy("main") != "branch" || classifyTrackingPolicy("v1.2.3") != "release-tag" {
		t.Fatal("unexpected tracking policy classification")
	}
	slug, err := parseRepoSlug("https://github.com/Universal-Commerce-Protocol/ucp.git")
	if err != nil || slug != "Universal-Commerce-Protocol/ucp" {
		t.Fatalf("parseRepoSlug = (%q, %v)", slug, err)
	}
	latestRef := "v1.2.0"
	latestSHA := "abcdef123456"
	md := RenderDriftMarkdown(DriftReport{
		Lockfile:    "conformance/upstream-lock.json",
		GeneratedAt: "2026-12-29T00:00:00Z",
		Summary:     DriftSummary{Total: 1, Drifted: 1, HasDrift: true},
		Targets: []DriftTarget{{
			Name:           "ucp",
			TrackingPolicy: "release-tag",
			PinnedRef:      "v1.1.0",
			PinnedSHA:      "1234567890",
			LatestRef:      &latestRef,
			LatestSHA:      &latestSHA,
			Status:         "drifted",
			Drifted:        true,
		}},
	})
	if !strings.Contains(md, "1 drifted") || !strings.Contains(md, "`abcdef1`") {
		t.Fatalf("unexpected drift markdown:\n%s", md)
	}
}

func TestReadUCPSchemaVersion(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	lockDir := filepath.Join(root, "conformance")
	if err := os.MkdirAll(lockDir, 0o750); err != nil {
		t.Fatal(err)
	}
	content := `{"targets":{"ucp_schema":{"spec_version":"0.8.2"}}}`
	if err := os.WriteFile(filepath.Join(lockDir, "upstream-lock.json"), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	ver, err := ReadUCPSchemaVersion(root)
	if err != nil || ver != "0.8.2" {
		t.Fatalf("ReadUCPSchemaVersion = (%q, %v)", ver, err)
	}
}

func TestSchemaLintDirsIncludesDraft(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	versioned := filepath.Join(root, "ucp", "spec", "2026-08-25", "schemas")
	draft := filepath.Join(root, "ucp", "spec", "draft", "schemas")
	if err := os.MkdirAll(versioned, 0o750); err != nil {
		t.Fatal(err)
	}
	if _, err := schemaLintDirs(root, "2026-08-25"); err == nil {
		t.Fatal("expected error when ucp/spec/draft/schemas is missing")
	}
	if err := os.MkdirAll(draft, 0o750); err != nil {
		t.Fatal(err)
	}
	dirs, err := schemaLintDirs(root, "2026-08-25")
	if err != nil {
		t.Fatalf("schemaLintDirs() error: %v", err)
	}
	if len(dirs) != 2 || dirs[0] != versioned || dirs[1] != draft {
		t.Fatalf("schemaLintDirs() = %v, want [%s %s]", dirs, versioned, draft)
	}
}

func TestDiscoverFuzzTargets(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	write := func(rel, content string) {
		t.Helper()
		full := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	write("go.work", "go 1.27.5\n\nuse (\n\t./modA\n\t./modB\n)\n")
	write("modA/fuzz_test.go", "package moda\nimport \"testing\"\nfunc FuzzRoot(f *testing.F) {}\nfunc TestNotFuzz(t *testing.T) {}\n")
	write("modA/sub/fuzz_test.go", "package sub\nimport \"testing\"\nfunc FuzzSubB(f *testing.F) {}\nfunc FuzzSubA(f *testing.F) {}\n")
	write("modB/ignored_test.go", "//go:build ignore\npackage modb\nimport \"testing\"\nfunc FuzzIgnored(f *testing.F) {}\n")

	targets, err := DiscoverFuzzTargets(root)
	if err != nil {
		t.Fatalf("DiscoverFuzzTargets() error: %v", err)
	}
	want := []FuzzTarget{
		{ModuleDir: "modA", PkgPath: ".", Name: "FuzzRoot"},
		{ModuleDir: "modA", PkgPath: "./sub", Name: "FuzzSubA"},
		{ModuleDir: "modA", PkgPath: "./sub", Name: "FuzzSubB"},
	}
	if len(targets) != len(want) {
		t.Fatalf("DiscoverFuzzTargets() = %+v, want %+v", targets, want)
	}
	for i := range want {
		if targets[i] != want[i] {
			t.Fatalf("targets[%d] = %+v, want %+v", i, targets[i], want[i])
		}
	}
}
