package version

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSyncTargetScoping(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	write := func(rel, content string) {
		t.Helper()
		full := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	read := func(rel string) string {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(root, rel))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}

	write("README.md", "go get ap2.abcubed3.dev@v0.4.0\ngo get ap2.abcubed3.dev/otel@v0.4.0\ngo get ucp.abcubed3.dev@v0.4.0\n")
	write("ap2/README.md", "go get ap2.abcubed3.dev@v0.4.0\n")
	write("otel/ap2/README.md", "go get ap2.abcubed3.dev/otel@v0.4.0\nap2otel.WithInstrumentationVersion(\"0.4.0\")\n")
	write("ucp/README.md", "go get ucp.abcubed3.dev@v0.4.0\n* `ap2.abcubed3.dev v0.4.0`\n")
	write("examples/go.mod", "require (\n\tap2.abcubed3.dev v0.4.0\n\tucp.abcubed3.dev v0.4.0\n)\nreplace ap2.abcubed3.dev => ../ap2\n")

	if err := Sync(root, "ap2", "v0.4.1"); err != nil {
		t.Fatal(err)
	}
	rm := read("README.md")
	if !strings.Contains(rm, "ap2.abcubed3.dev@v0.4.1") || !strings.Contains(rm, "ucp.abcubed3.dev@v0.4.0") {
		t.Fatalf("unexpected README.md after ap2 sync:\n%s", rm)
	}
	if !strings.Contains(read("otel/ap2/README.md"), `"0.4.1"`) {
		t.Fatal("otel/ap2 instrumentation version was not updated")
	}
	if !strings.Contains(read("ucp/README.md"), "ap2.abcubed3.dev v0.4.0") {
		t.Fatal("ucp/README.md ap2 ref should not change during ap2-only sync")
	}
	ex := read("examples/go.mod")
	if !strings.Contains(ex, "ap2.abcubed3.dev v0.4.1") || !strings.Contains(ex, "ucp.abcubed3.dev v0.4.0") {
		t.Fatalf("unexpected examples/go.mod:\n%s", ex)
	}
}
