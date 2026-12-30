package version

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/abcubed3/ucp-ap2-go/tools/internal/repoctx"
)

func TestInferBump(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name    string
		current string
		commits []repoctx.CommitEntry
		want    string
	}{
		{
			name:    "default patch for fix/refactor",
			current: "v0.4.0",
			commits: []repoctx.CommitEntry{
				{Subject: "fix(ap2): clamp value"},
				{Subject: "refactor(tools): simplify"},
			},
			want: "patch",
		},
		{
			name:    "feat bumps minor",
			current: "v0.4.0",
			commits: []repoctx.CommitEntry{
				{Subject: "feat(ucp): add batch cart"},
			},
			want: "minor",
		},
		{
			name:    "breaking bang on v0 bumps minor",
			current: "v0.4.0",
			commits: []repoctx.CommitEntry{
				{Subject: "refactor(otel,connect)!: migrate paths"},
			},
			want: "minor",
		},
		{
			name:    "breaking bang on v1 bumps major",
			current: "v1.2.3",
			commits: []repoctx.CommitEntry{
				{Subject: "feat(api)!: remove field"},
			},
			want: "major",
		},
		{
			name:    "breaking change footer in body on v1 bumps major",
			current: "v1.2.3",
			commits: []repoctx.CommitEntry{
				{Subject: "feat(api): update response", Body: "feat(api): update response\n\nBREAKING CHANGE: renamed id"},
			},
			want: "major",
		},
		{
			name:    "ignores pin and prepare commits",
			current: "v0.4.0",
			commits: []repoctx.CommitEntry{
				{Subject: "chore(release): prepare v0.4.0"},
				{Subject: "chore(connect): pin ap2@v0.4.0 and ucp@v0.4.0"},
			},
			want: "patch",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, _ := InferBump(tc.commits, tc.current)
			if got != tc.want {
				t.Fatalf("InferBump() = %q, want %q", got, tc.want)
			}
		})
	}
}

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
	write("conformance/go.mod", "require (\n\tap2.abcubed3.dev v0.4.0\n\tucp.abcubed3.dev v0.0.0\n)\nreplace (\n\tap2.abcubed3.dev => ../ap2\n\tucp.abcubed3.dev => ../ucp\n)\n")
	write("samples/go.mod", "require (\n\tap2.abcubed3.dev v0.4.0\n\tucp.abcubed3.dev v0.0.0-00010101000000-000000000000\n)\nreplace (\n\tap2.abcubed3.dev => ../ap2\n\tucp.abcubed3.dev => ../ucp\n)\n")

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
	for _, relMod := range []string{"examples/go.mod", "conformance/go.mod", "samples/go.mod"} {
		got := read(relMod)
		if !strings.Contains(got, "ap2.abcubed3.dev v0.4.1") {
			t.Fatalf("%s did not update ap2 version:\n%s", relMod, got)
		}
		if strings.Contains(got, "ucp.abcubed3.dev v0.4.1") {
			t.Fatalf("%s should not update ucp version during ap2-only sync:\n%s", relMod, got)
		}
		if !strings.Contains(got, "ap2.abcubed3.dev => ../ap2") {
			t.Fatalf("%s replace directive was corrupted:\n%s", relMod, got)
		}
	}

	if err := Sync(root, "all", "v0.6.0"); err != nil {
		t.Fatal(err)
	}
	for _, relMod := range []string{"examples/go.mod", "conformance/go.mod", "samples/go.mod"} {
		got := read(relMod)
		if !strings.Contains(got, "ap2.abcubed3.dev v0.6.0") || !strings.Contains(got, "ucp.abcubed3.dev v0.6.0") {
			t.Fatalf("%s did not sync both ap2 and ucp to v0.6.0:\n%s", relMod, got)
		}
	}
}
