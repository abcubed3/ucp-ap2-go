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

	write("README.md", "go get ap2.abcubed3.dev@v0.4.0\ngo get ap2.abcubed3.dev/otel@v0.4.0\ngo get ucp.abcubed3.dev@v0.4.0\ngo get ucp.abcubed3.dev/otel@v0.4.0\ngo get ucp.abcubed3.dev/connect@v0.4.0\n")
	write("ap2/README.md", "go get ap2.abcubed3.dev@v0.4.0\n")
	write("otel/ap2/README.md", "go get ap2.abcubed3.dev/otel@v0.4.0\nap2otel.WithInstrumentationVersion(\"0.4.0\")\n")
	write("ucp/go.mod", "module ucp.abcubed3.dev\nrequire (\n\tap2.abcubed3.dev v0.4.0\n\tgithub.com/modelcontextprotocol/go-sdk v1.9.1\n)\n")
	write("ucp/README.md", "go get ucp.abcubed3.dev@v0.4.0\n* `ap2.abcubed3.dev v0.4.0`\n")
	write("otel/ucp/README.md", "go get ucp.abcubed3.dev/otel@v0.4.0\nucpotel.WithInstrumentationVersion(\"0.4.0\")\n")
	write("connect/go.mod", "module ucp.abcubed3.dev/connect\nrequire (\n\tap2.abcubed3.dev v0.4.0\n\tconnectrpc.com/connect v1.21.1\n\tgoogle.golang.org/protobuf v1.36.12\n\tucp.abcubed3.dev v0.4.0\n)\n")
	write("connect/README.md", "go get ucp.abcubed3.dev/connect@v0.4.0\n* `ucp.abcubed3.dev v0.4.0`\n* `ap2.abcubed3.dev v0.4.0`\n")
	write("examples/go.mod", "require (\n\tap2.abcubed3.dev v0.4.0\n\tap2.abcubed3.dev/otel v0.4.0\n\tucp.abcubed3.dev v0.4.0\n\tucp.abcubed3.dev/otel v0.4.0\n\tucp.abcubed3.dev/connect v0.4.0\n)\nreplace ap2.abcubed3.dev => ../ap2\n")
	write("conformance/go.mod", "require (\n\tap2.abcubed3.dev v0.4.0\n\tucp.abcubed3.dev v0.0.0\n)\nreplace (\n\tap2.abcubed3.dev => ../ap2\n\tucp.abcubed3.dev => ../ucp\n)\n")
	write("samples/go.mod", "require (\n\tap2.abcubed3.dev v0.4.0\n\tucp.abcubed3.dev v0.0.0-00010101000000-000000000000\n)\nreplace (\n\tap2.abcubed3.dev => ../ap2\n\tucp.abcubed3.dev => ../ucp\n)\n")
	write("sites/ap2/index.html", `<code id="install-command">go get ap2.abcubed3.dev@v0.4.0</code><span>AP2 v0.2</span>`)
	write("sites/ap2/script.js", "const moduleOptions = {\n  ap2: { command: \"go get ap2.abcubed3.dev@v0.4.0\" },\n  otel: { command: \"go get ap2.abcubed3.dev/otel@v0.4.0\" },\n};\n")
	write("sites/ucp/index.html", `<code id="install-command">go get ucp.abcubed3.dev@v0.4.0</code>`)
	write("sites/ucp/script.js", "const opts = {\n  ucp: { command: \"go get ucp.abcubed3.dev@v0.4.0\" },\n  otel: { command: \"go get ucp.abcubed3.dev/otel@v0.4.0\" },\n};\n")
	write("ucp/transport/mcp/protocol.go", "package mcp\n\nconst (\n\tSDKImplementationVersion = \"0.4.0\"\n)\n")
	write("SECURITY.md", strings.Join([]string{
		"# Security Policy",
		"`ucp-ap2-go` is pre-1.0 (`v0.x`).",
		"| Module | Import Path | Supported Versions | Notes |",
		"| --- | --- | --- | --- |",
		"| `ap2` | `ap2.abcubed3.dev` | `v0.4.x` | Stdlib-only |",
		"| `otel/ap2` | `ap2.abcubed3.dev/otel` | `v0.4.x` | Lockstep with `ap2` |",
		"| `ucp` | `ucp.abcubed3.dev` | `v0.4.x` | Core |",
		"| `otel/ucp` | `ucp.abcubed3.dev/otel` | `v0.4.x` | Lockstep with `ucp` |",
		"| `connect` | `ucp.abcubed3.dev/connect` | `v0.4.x` | Lockstep with `ucp` |",
		"",
		"Security advisories and patches are backported only to the active `v0.4.x` line until the next minor release supersedes it.",
		"AP2 `v0.2` vectors.",
		"",
	}, "\n"))

	// 1. AP2-only sync updates AP2 files, AP2 requires, AP2 site, and AP2 SECURITY rows only.
	if err := Sync(root, "ap2", "v0.5.1"); err != nil {
		t.Fatal(err)
	}
	rm := read("README.md")
	if !strings.Contains(rm, "ap2.abcubed3.dev@v0.5.1") || !strings.Contains(rm, "ucp.abcubed3.dev@v0.4.0") {
		t.Fatalf("unexpected README.md after ap2 sync:\n%s", rm)
	}
	if !strings.Contains(read("otel/ap2/README.md"), `"0.5.1"`) {
		t.Fatal("otel/ap2 instrumentation version was not updated")
	}
	if !strings.Contains(read("ucp/README.md"), "ap2.abcubed3.dev v0.4.0") {
		t.Fatal("ucp/README.md ap2 ref should not change during ap2-only sync")
	}
	for _, goMod := range []string{"examples/go.mod", "conformance/go.mod", "samples/go.mod"} {
		got := read(goMod)
		if !strings.Contains(got, "ap2.abcubed3.dev v0.5.1") {
			t.Fatalf("%s missing ap2 v0.5.1:\n%s", goMod, got)
		}
		if strings.Contains(got, "ucp.abcubed3.dev v0.5.1") {
			t.Fatalf("%s should not update ucp during ap2 sync:\n%s", goMod, got)
		}
		if !strings.Contains(got, "ap2.abcubed3.dev => ../ap2") {
			t.Fatalf("%s lost local replace directive:\n%s", goMod, got)
		}
	}
	if !strings.Contains(read("sites/ap2/index.html"), "go get ap2.abcubed3.dev@v0.5.1") || !strings.Contains(read("sites/ap2/index.html"), "AP2 v0.2") {
		t.Fatalf("unexpected sites/ap2/index.html:\n%s", read("sites/ap2/index.html"))
	}
	ap2JS := read("sites/ap2/script.js")
	if !strings.Contains(ap2JS, "go get ap2.abcubed3.dev@v0.5.1") || !strings.Contains(ap2JS, "go get ap2.abcubed3.dev/otel@v0.5.1") {
		t.Fatalf("unexpected sites/ap2/script.js:\n%s", ap2JS)
	}
	if !strings.Contains(read("sites/ucp/index.html"), "go get ucp.abcubed3.dev@v0.4.0") || !strings.Contains(read("sites/ucp/script.js"), "go get ucp.abcubed3.dev@v0.4.0") {
		t.Fatal("UCP site files should not change during ap2-only sync")
	}
	if !strings.Contains(read("ucp/transport/mcp/protocol.go"), `SDKImplementationVersion = "0.4.0"`) {
		t.Fatalf("ucp/transport/mcp/protocol.go should not change during ap2-only sync:\n%s", read("ucp/transport/mcp/protocol.go"))
	}
	sec := read("SECURITY.md")
	if !strings.Contains(sec, "| `ap2` | `ap2.abcubed3.dev` | `v0.5.x` |") ||
		!strings.Contains(sec, "| `otel/ap2` | `ap2.abcubed3.dev/otel` | `v0.5.x` |") ||
		!strings.Contains(sec, "| `ucp` | `ucp.abcubed3.dev` | `v0.4.x` |") ||
		!strings.Contains(sec, "the active `v0.4.x` line") {
		t.Fatalf("unexpected SECURITY.md after ap2 sync:\n%s", sec)
	}

	// 2. UCP-only sync updates UCP files, UCP requires, UCP site/script, and UCP SECURITY rows.
	if err := Sync(root, "ucp", "v0.5.2"); err != nil {
		t.Fatal(err)
	}
	for _, goMod := range []string{"examples/go.mod", "conformance/go.mod", "samples/go.mod"} {
		got := read(goMod)
		if !strings.Contains(got, "ap2.abcubed3.dev v0.5.1") || !strings.Contains(got, "ucp.abcubed3.dev v0.5.2") {
			t.Fatalf("unexpected %s after ucp sync:\n%s", goMod, got)
		}
	}
	if !strings.Contains(read("sites/ucp/index.html"), "go get ucp.abcubed3.dev@v0.5.2") {
		t.Fatalf("unexpected sites/ucp/index.html:\n%s", read("sites/ucp/index.html"))
	}
	ucpJS := read("sites/ucp/script.js")
	if !strings.Contains(ucpJS, "go get ucp.abcubed3.dev@v0.5.2") || !strings.Contains(ucpJS, "go get ucp.abcubed3.dev/otel@v0.5.2") {
		t.Fatalf("unexpected sites/ucp/script.js:\n%s", ucpJS)
	}
	if !strings.Contains(read("ucp/transport/mcp/protocol.go"), `SDKImplementationVersion = "0.5.2"`) {
		t.Fatalf("unexpected ucp/transport/mcp/protocol.go after ucp sync:\n%s", read("ucp/transport/mcp/protocol.go"))
	}
	if !strings.Contains(read("sites/ap2/script.js"), "go get ap2.abcubed3.dev@v0.5.1") || !strings.Contains(read("sites/ap2/script.js"), "go get ap2.abcubed3.dev/otel@v0.5.1") {
		t.Fatalf("sites/ap2/script.js should not change during ucp-only sync:\n%s", read("sites/ap2/script.js"))
	}
	sec = read("SECURITY.md")
	if !strings.Contains(sec, "| `ucp` | `ucp.abcubed3.dev` | `v0.5.x` |") ||
		!strings.Contains(sec, "| `otel/ucp` | `ucp.abcubed3.dev/otel` | `v0.5.x` |") ||
		!strings.Contains(sec, "| `connect` | `ucp.abcubed3.dev/connect` | `v0.5.x` |") ||
		!strings.Contains(sec, "the active `v0.5.x` line") {
		t.Fatalf("unexpected SECURITY.md after ucp sync converged minor series:\n%s", sec)
	}

	// 3. Lockstep "all" sync updates every module, site, consumer go.mod, and SECURITY.md.
	if err := Sync(root, "all", "v0.6.0"); err != nil {
		t.Fatal(err)
	}
	for _, goMod := range []string{"examples/go.mod", "conformance/go.mod", "samples/go.mod"} {
		got := read(goMod)
		if !strings.Contains(got, "ap2.abcubed3.dev v0.6.0") || !strings.Contains(got, "ucp.abcubed3.dev v0.6.0") {
			t.Fatalf("unexpected %s after all sync:\n%s", goMod, got)
		}
	}
	if !strings.Contains(read("sites/ap2/index.html"), "go get ap2.abcubed3.dev@v0.6.0") ||
		!strings.Contains(read("sites/ap2/script.js"), "go get ap2.abcubed3.dev@v0.6.0") ||
		!strings.Contains(read("sites/ap2/script.js"), "go get ap2.abcubed3.dev/otel@v0.6.0") ||
		!strings.Contains(read("sites/ucp/index.html"), "go get ucp.abcubed3.dev@v0.6.0") ||
		!strings.Contains(read("sites/ucp/script.js"), "go get ucp.abcubed3.dev@v0.6.0") ||
		!strings.Contains(read("sites/ucp/script.js"), "go get ucp.abcubed3.dev/otel@v0.6.0") ||
		!strings.Contains(read("ucp/transport/mcp/protocol.go"), `SDKImplementationVersion = "0.6.0"`) {
		t.Fatal("site files or MCP SDKImplementationVersion were not synced to v0.6.0")
	}
	sec = read("SECURITY.md")
	for _, want := range []string{
		"| `ap2` | `ap2.abcubed3.dev` | `v0.6.x` |",
		"| `otel/ap2` | `ap2.abcubed3.dev/otel` | `v0.6.x` |",
		"| `ucp` | `ucp.abcubed3.dev` | `v0.6.x` |",
		"| `otel/ucp` | `ucp.abcubed3.dev/otel` | `v0.6.x` |",
		"| `connect` | `ucp.abcubed3.dev/connect` | `v0.6.x` |",
		"the active `v0.6.x` line",
		"(`v0.x`)",
		"AP2 `v0.2`",
	} {
		if !strings.Contains(sec, want) {
			t.Fatalf("SECURITY.md missing %q after all sync:\n%s", want, sec)
		}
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
