package check

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestScanWorkflows(t *testing.T) {
	t.Parallel()

	writeWorkflow := func(t *testing.T, root, name, content string) {
		t.Helper()
		dir := filepath.Join(root, ".github", "workflows")
		if err := os.MkdirAll(dir, 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("passes for pinned SHAs, local reusable workflows, docker digests, and comments", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		writeWorkflow(t, root, "ci.yml", strings.Join([]string{
			"name: CI",
			"on: [push]",
			"jobs:",
			"  verify:",
			"    uses: ./.github/workflows/verify.yml",
			"  build:",
			"    runs-on: ubuntu-latest",
			"    steps:",
			"      # uses: actions/setup-node@v7",
			"      - name: Checkout",
			"        uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1",
			"      - uses: 'actions/setup-node@8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce' # v7.2.0",
			`      - uses: "owner/repo/subpath@0123456789abcdef0123456789abcdef01234567"`,
			"      - uses: docker://alpine@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
			"      - name: Local action",
			"        uses: ./.github/actions/my-action",
			"      - name: Script with uses text in block scalar",
			"        run: |",
			"          echo 'uses: actions/setup-node@v7'",
			"          uses: actions/checkout@v4",
		}, "\n")+"\n")

		violations, err := ScanWorkflows(root)
		if err != nil {
			t.Fatalf("ScanWorkflows() error: %v", err)
		}
		if len(violations) != 0 {
			t.Fatalf("expected 0 violations, got %d: %+v", len(violations), violations)
		}
	})

	t.Run("detects mutable tags, branch refs, short/uppercase SHAs, and unpinned docker refs across yml and yaml", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		writeWorkflow(t, root, "bad.yml", strings.Join([]string{
			"name: Bad",
			"jobs:",
			"  test:",
			"    runs-on: ubuntu-latest",
			"    steps:",
			"      - uses: actions/setup-node@v7",
			"      - uses: actions/checkout@main # branch ref",
			"      - uses: actions/setup-go@d8cbb80",
			"      - uses: actions/cache@55CC8345863C7CC4C66A329AEC7E433D2D1C52A9",
			"      - uses: docker://alpine:3.19",
		}, "\n")+"\n")
		writeWorkflow(t, root, "reusable.yaml", strings.Join([]string{
			"name: Reusable",
			"jobs:",
			"  call:",
			"    uses: other-org/repo/.github/workflows/ci.yml@v1.2.3",
		}, "\n")+"\n")

		violations, err := ScanWorkflows(root)
		if err != nil {
			t.Fatalf("ScanWorkflows() error: %v", err)
		}
		want := []struct {
			file string
			line int
			uses string
		}{
			{".github/workflows/bad.yml", 6, "actions/setup-node@v7"},
			{".github/workflows/bad.yml", 7, "actions/checkout@main"},
			{".github/workflows/bad.yml", 8, "actions/setup-go@d8cbb80"},
			{".github/workflows/bad.yml", 9, "actions/cache@55CC8345863C7CC4C66A329AEC7E433D2D1C52A9"},
			{".github/workflows/bad.yml", 10, "docker://alpine:3.19"},
			{".github/workflows/reusable.yaml", 4, "other-org/repo/.github/workflows/ci.yml@v1.2.3"},
		}
		if len(violations) != len(want) {
			t.Fatalf("got %d violations (%+v), want %d", len(violations), violations, len(want))
		}
		for i, w := range want {
			v := violations[i]
			if v.File != w.file || v.Line != w.line || v.Uses != w.uses {
				t.Errorf("violation[%d] = (%s:%d %q), want (%s:%d %q)", i, v.File, v.Line, v.Uses, w.file, w.line, w.uses)
			}
			formatted := v.String()
			if !strings.Contains(formatted, w.file) || !strings.Contains(formatted, w.uses) {
				t.Errorf("violation[%d].String() = %q, missing file or uses value", i, formatted)
			}
		}
	})

	t.Run("RunWorkflows returns error when violations exist", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		writeWorkflow(t, root, "unpinned.yml", "jobs:\n  j:\n    steps:\n      - uses: actions/setup-node@v7\n")
		err := RunWorkflows(root)
		if err == nil || !strings.Contains(err.Error(), "1 unpinned") {
			t.Fatalf("expected RunWorkflows() to fail with 1 unpinned violation, got: %v", err)
		}
	})

	t.Run("errors when workflows directory has no workflow files", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		if err := os.MkdirAll(filepath.Join(root, ".github", "workflows"), 0o750); err != nil {
			t.Fatal(err)
		}
		if _, err := ScanWorkflows(root); err == nil {
			t.Fatal("expected error when .github/workflows has no workflow files")
		}
	})

	t.Run("passes on current repository workflows", func(t *testing.T) {
		t.Parallel()
		repoRoot, err := filepath.Abs(filepath.Join("..", "..", ".."))
		if err != nil {
			t.Fatal(err)
		}
		violations, err := ScanWorkflows(repoRoot)
		if err != nil {
			t.Fatalf("ScanWorkflows(%s) error: %v", repoRoot, err)
		}
		if len(violations) != 0 {
			t.Fatalf("repository has unpinned workflow references: %+v", violations)
		}
	})
}
