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

func TestSyncThirdPartyDependencies(t *testing.T) {
	t.Parallel()

	writeFile := func(t *testing.T, root, rel, content string) {
		t.Helper()
		full := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	readFile := func(t *testing.T, root, rel string) string {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}

	t.Run("syncs ucp and connect third-party versions on all and ucp targets", func(t *testing.T) {
		t.Parallel()
		for _, target := range []string{"all", "ucp"} {
			root := t.TempDir()
			writeFile(t, root, "README.md", "go get ap2.abcubed3.dev@v0.5.0\ngo get ucp.abcubed3.dev@v0.5.0\ngo get ucp.abcubed3.dev/otel@v0.5.0\ngo get ucp.abcubed3.dev/connect@v0.5.0\n")
			writeFile(t, root, "ucp/go.mod", "module ucp.abcubed3.dev\nrequire (\n\tap2.abcubed3.dev v0.6.0\n\tgithub.com/modelcontextprotocol/go-sdk v1.9.1\n)\n")
			writeFile(t, root, "ucp/README.md", "go get ucp.abcubed3.dev@v0.5.0\n* `ap2.abcubed3.dev v0.5.0`\n* `github.com/modelcontextprotocol/go-sdk v1.9.0`\n")
			writeFile(t, root, "connect/go.mod", "module ucp.abcubed3.dev/connect\nrequire (\n\tap2.abcubed3.dev v0.6.0\n\tconnectrpc.com/connect v1.21.1\n\tgoogle.golang.org/protobuf v1.36.12\n\tucp.abcubed3.dev v0.6.0\n)\n")
			writeFile(t, root, "connect/README.md", "go get ucp.abcubed3.dev/connect@v0.5.0\n* `ap2.abcubed3.dev v0.5.0`\n* `ucp.abcubed3.dev v0.5.0`\n* `connectrpc.com/connect v1.20.0`\n* `google.golang.org/protobuf v1.36.0`\n")
			writeFile(t, root, "otel/ucp/README.md", "go get ucp.abcubed3.dev/otel@v0.5.0\nucpotel.WithInstrumentationVersion(\"0.5.0\")\n")
			writeFile(t, root, "examples/go.mod", "require (\n\tucp.abcubed3.dev v0.5.0\n\tucp.abcubed3.dev/otel v0.5.0\n\tucp.abcubed3.dev/connect v0.5.0\n)\n")

			if err := Sync(root, target, "v0.6.0"); err != nil {
				t.Fatalf("Sync(%q) failed: %v", target, err)
			}

			ucpRM := readFile(t, root, "ucp/README.md")
			if !strings.Contains(ucpRM, "github.com/modelcontextprotocol/go-sdk v1.9.1") {
				t.Fatalf("target=%s: ucp/README.md go-sdk not synced:\n%s", target, ucpRM)
			}
			connRM := readFile(t, root, "connect/README.md")
			if !strings.Contains(connRM, "connectrpc.com/connect v1.21.1") || !strings.Contains(connRM, "google.golang.org/protobuf v1.36.12") {
				t.Fatalf("target=%s: connect/README.md third-party deps not synced:\n%s", target, connRM)
			}
		}
	})

	t.Run("fails with clear error when go.mod entry is missing", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		writeFile(t, root, "README.md", "go get ucp.abcubed3.dev@v0.5.0\n")
		writeFile(t, root, "ucp/go.mod", "module ucp.abcubed3.dev\nrequire ap2.abcubed3.dev v0.6.0\n")
		writeFile(t, root, "connect/go.mod", "module ucp.abcubed3.dev/connect\nrequire (\n\tconnectrpc.com/connect v1.21.1\n\tgoogle.golang.org/protobuf v1.36.12\n)\n")

		err := Sync(root, "ucp", "v0.6.0")
		if err == nil || !strings.Contains(err.Error(), "ucp/go.mod is missing required dependency github.com/modelcontextprotocol/go-sdk") {
			t.Fatalf("expected missing dependency error, got: %v", err)
		}
	})
}
