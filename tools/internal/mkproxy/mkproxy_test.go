package mkproxy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWriteModules(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	modDir := filepath.Join(root, "ucp")
	if err := os.MkdirAll(modDir, 0o750); err != nil {
		t.Fatal(err)
	}
	goMod := "module ucp.abcubed3.dev\n\ngo 1.27\n\nrequire ap2.abcubed3.dev v0.3.0\n"
	if err := os.WriteFile(filepath.Join(modDir, "go.mod"), []byte(goMod), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(modDir, "LICENSE"), []byte("Apache-2.0\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	outDir := filepath.Join(root, "proxy")
	if err := WriteModules(outDir, []string{modDir}, []string{"v0.4.0", "v0.4.0"}); err != nil {
		t.Fatal(err)
	}
	rewritten, err := os.ReadFile(filepath.Join(outDir, "ucp.abcubed3.dev", "@v", "v0.4.0.mod"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(rewritten), "ap2.abcubed3.dev v0.4.0") {
		t.Fatalf("expected rewritten require in v0.4.0.mod, got:\n%s", rewritten)
	}
}
