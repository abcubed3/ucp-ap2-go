package check

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/abcubed3/ucp-ap2-go/tools/internal/repoctx"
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
func TestCheckSecurityMDVersions(t *testing.T) {
	t.Parallel()

	writeSecurity := func(t *testing.T, content string) string {
		t.Helper()
		root := t.TempDir()
		if err := os.WriteFile(filepath.Join(root, "SECURITY.md"), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return root
	}

	valid := `# Security Policy

## Supported Versions

| Module | Import Path | Supported Versions | Notes |
| --- | --- | --- | --- |
| ` + "`ap2`" + ` | ` + "`ap2.abcubed3.dev`" + ` | ` + "`v0.6.x`" + ` | Stdlib-only |
| ` + "`otel/ap2`" + ` | ` + "`ap2.abcubed3.dev/otel`" + ` | ` + "`v0.6.x`" + ` | Lockstep |
| ` + "`ucp`" + ` | ` + "`ucp.abcubed3.dev`" + ` | ` + "`v0.6.x`" + ` | Core |
| ` + "`otel/ucp`" + ` | ` + "`ucp.abcubed3.dev/otel`" + ` | ` + "`v0.6.x`" + ` | Lockstep |
| ` + "`connect`" + ` | ` + "`ucp.abcubed3.dev/connect`" + ` | ` + "`v0.6.x`" + ` | Lockstep |

Backported only to the active ` + "`v0.6.x`" + ` line.

## Reporting a Vulnerability
`

	t.Run("passes when all five modules and policy line match active minor series", func(t *testing.T) {
		t.Parallel()
		root := writeSecurity(t, valid)
		if errs := checkSecurityMDVersions(root, "all", "v0.6.0", "v0.6.0"); len(errs) != 0 {
			t.Fatalf("unexpected errors: %v", errs)
		}
	})

	t.Run("fails when module rows are stale", func(t *testing.T) {
		t.Parallel()
		stale := strings.ReplaceAll(valid, "v0.6.x", "v0.4.x")
		root := writeSecurity(t, stale)
		errs := checkSecurityMDVersions(root, "all", "v0.6.0", "v0.6.0")
		if len(errs) == 0 || !strings.Contains(strings.Join(errs, "\n"), `want "v0.6.x"`) {
			t.Fatalf("expected stale version errors, got: %v", errs)
		}
	})

	t.Run("fails when backport prose line is stale", func(t *testing.T) {
		t.Parallel()
		staleProse := strings.Replace(valid, "active `v0.6.x` line", "active `v0.4.x` line", 1)
		root := writeSecurity(t, staleProse)
		errs := checkSecurityMDVersions(root, "all", "v0.6.0", "v0.6.0")
		if len(errs) != 1 || !strings.Contains(errs[0], "stale version series `v0.4.x`") {
			t.Fatalf("expected stale prose error, got: %v", errs)
		}
	})
}

func writeSyncedRepoFixture(t *testing.T, ap2Ver, ucpVer string) string {
	t.Helper()
	root := t.TempDir()
	ap2NoV := strings.TrimPrefix(ap2Ver, "v")
	ucpNoV := strings.TrimPrefix(ucpVer, "v")
	ap2Parts := strings.Split(ap2NoV, ".")
	ucpParts := strings.Split(ucpNoV, ".")
	ap2Series := "v" + ap2Parts[0] + "." + ap2Parts[1] + ".x"
	ucpSeries := "v" + ucpParts[0] + "." + ucpParts[1] + ".x"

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

	write("README.md", strings.Join([]string{
		"go get ap2.abcubed3.dev@" + ap2Ver,
		"go get ap2.abcubed3.dev/otel@" + ap2Ver,
		"go get ucp.abcubed3.dev@" + ucpVer,
		"go get ucp.abcubed3.dev/otel@" + ucpVer,
		"go get ucp.abcubed3.dev/connect@" + ucpVer,
	}, "\n")+"\n")
	write("ap2/README.md", "go get ap2.abcubed3.dev@"+ap2Ver+"\n")
	write("otel/ap2/README.md", "go get ap2.abcubed3.dev/otel@"+ap2Ver+"\nap2otel.WithInstrumentationVersion(\""+ap2NoV+"\")\n")
	write("ucp/README.md", strings.Join([]string{
		"go get ucp.abcubed3.dev@" + ucpVer,
		"* `ap2.abcubed3.dev " + ap2Ver + "`",
		"* `github.com/modelcontextprotocol/go-sdk v1.9.1`",
	}, "\n")+"\n")
	write("ucp/go.mod", strings.Join([]string{
		"module ucp.abcubed3.dev",
		"require (",
		"\tap2.abcubed3.dev " + ap2Ver,
		"\tgithub.com/modelcontextprotocol/go-sdk v1.9.1",
		")",
	}, "\n")+"\n")
	write("otel/ucp/README.md", "go get ucp.abcubed3.dev/otel@"+ucpVer+"\nucpotel.WithInstrumentationVersion(\""+ucpNoV+"\")\n")
	write("connect/README.md", strings.Join([]string{
		"go get ucp.abcubed3.dev/connect@" + ucpVer,
		"* `ap2.abcubed3.dev " + ap2Ver + "`",
		"* `ucp.abcubed3.dev " + ucpVer + "`",
		"* `connectrpc.com/connect v1.21.1`",
		"* `google.golang.org/protobuf v1.36.12`",
	}, "\n")+"\n")
	write("connect/go.mod", strings.Join([]string{
		"module ucp.abcubed3.dev/connect",
		"require (",
		"\tap2.abcubed3.dev " + ap2Ver,
		"\tconnectrpc.com/connect v1.21.1",
		"\tgoogle.golang.org/protobuf v1.36.12",
		"\tucp.abcubed3.dev " + ucpVer,
		")",
	}, "\n")+"\n")
	write("examples/go.mod", "module example.com/examples\n\ngo 1.27\n\nrequire (\n\tap2.abcubed3.dev "+ap2Ver+"\n\tap2.abcubed3.dev/otel "+ap2Ver+"\n\tucp.abcubed3.dev "+ucpVer+"\n\tucp.abcubed3.dev/otel "+ucpVer+"\n\tucp.abcubed3.dev/connect "+ucpVer+"\n)\n")
	write("conformance/go.mod", "module example.com/conformance\n\ngo 1.27\n\nrequire (\n\tap2.abcubed3.dev "+ap2Ver+"\n\tucp.abcubed3.dev "+ucpVer+"\n)\n")
	write("samples/go.mod", "module example.com/samples\n\ngo 1.27\n\nrequire (\n\tap2.abcubed3.dev "+ap2Ver+"\n\tucp.abcubed3.dev "+ucpVer+"\n)\n")
	write("sites/ap2/index.html", `<code>go get ap2.abcubed3.dev@`+ap2Ver+`</code>`)
	write("sites/ap2/script.js", "const moduleOptions = {\n  ap2: { command: \"go get ap2.abcubed3.dev@"+ap2Ver+"\" },\n  otel: { command: \"go get ap2.abcubed3.dev/otel@"+ap2Ver+"\" },\n};\n")
	write("sites/ucp/index.html", `<code>go get ucp.abcubed3.dev@`+ucpVer+`</code>`)
	write("sites/ucp/script.js", "const m = {\n  ucp: \"go get ucp.abcubed3.dev@"+ucpVer+"\",\n  otel: \"go get ucp.abcubed3.dev/otel@"+ucpVer+"\",\n};\n")
	write("ucp/transport/mcp/protocol.go", "package mcp\n\nconst (\n\tSDKImplementationVersion = \""+ucpNoV+"\"\n)\n")
	write("SECURITY.md", strings.Join([]string{
		"| `ap2` | `ap2.abcubed3.dev` | `" + ap2Series + "` |",
		"| `otel/ap2` | `ap2.abcubed3.dev/otel` | `" + ap2Series + "` |",
		"| `ucp` | `ucp.abcubed3.dev` | `" + ucpSeries + "` |",
		"| `otel/ucp` | `ucp.abcubed3.dev/otel` | `" + ucpSeries + "` |",
		"| `connect` | `ucp.abcubed3.dev/connect` | `" + ucpSeries + "` |",
		"",
		"Security advisories and patches are backported only to the active `" + ap2Series + "` line until the next minor release supersedes it.",
	}, "\n")+"\n")
	return root
}

func applyFixtureOverrides(t *testing.T, root string, overrides map[string]string) {
	t.Helper()
	for rel, content := range overrides {
		full := filepath.Join(root, filepath.FromSlash(rel))
		if content == "" {
			if err := os.Remove(full); err != nil && !os.IsNotExist(err) {
				t.Fatal(err)
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestAssertReadmeAndExamplesVersionsThirdParty(t *testing.T) {
	t.Parallel()

	t.Run("matching all", func(t *testing.T) {
		t.Parallel()
		root := writeSyncedRepoFixture(t, "v0.6.0", "v0.6.0")
		if err := assertReadmeAndExamplesVersions(root, "all", "v0.6.0", "v0.6.0", "v0.6.0", "v0.6.0"); err != nil {
			t.Fatalf("expected matching versions to pass, got: %v", err)
		}
	})

	t.Run("matching ucp target", func(t *testing.T) {
		t.Parallel()
		root := writeSyncedRepoFixture(t, "v0.6.0", "v0.6.0")
		if err := assertReadmeAndExamplesVersions(root, "ucp", "v0.6.0", "v0.6.0", "v0.6.0", "v0.6.0"); err != nil {
			t.Fatalf("expected ucp target with matching versions to pass, got: %v", err)
		}
	})

	t.Run("drifted ucp go-sdk", func(t *testing.T) {
		t.Parallel()
		root := writeSyncedRepoFixture(t, "v0.6.0", "v0.6.0")
		applyFixtureOverrides(t, root, map[string]string{
			"ucp/README.md": "go get ucp.abcubed3.dev@v0.6.0\n* `ap2.abcubed3.dev v0.6.0`\n* `github.com/modelcontextprotocol/go-sdk v1.9.0`\n",
		})
		err := assertReadmeAndExamplesVersions(root, "all", "v0.6.0", "v0.6.0", "v0.6.0", "v0.6.0")
		if err == nil || !strings.Contains(err.Error(), "github.com/modelcontextprotocol/go-sdk v1.9.1") {
			t.Fatalf("expected drifted go-sdk error, got: %v", err)
		}
	})

	t.Run("prefix collision ucp go-sdk", func(t *testing.T) {
		t.Parallel()
		root := writeSyncedRepoFixture(t, "v0.6.0", "v0.6.0")
		applyFixtureOverrides(t, root, map[string]string{
			"ucp/README.md": "go get ucp.abcubed3.dev@v0.6.0\n* `ap2.abcubed3.dev v0.6.0`\n* `github.com/modelcontextprotocol/go-sdk v1.9.10`\n",
		})
		err := assertReadmeAndExamplesVersions(root, "ucp", "v0.6.0", "v0.6.0", "v0.6.0", "v0.6.0")
		if err == nil || !strings.Contains(err.Error(), "github.com/modelcontextprotocol/go-sdk v1.9.10") {
			t.Fatalf("expected mismatched go-sdk error for v1.9.10 vs v1.9.1, got: %v", err)
		}
	})

	t.Run("drifted connect third-party deps", func(t *testing.T) {
		t.Parallel()
		root := writeSyncedRepoFixture(t, "v0.6.0", "v0.6.0")
		applyFixtureOverrides(t, root, map[string]string{
			"connect/README.md": strings.Join([]string{
				"go get ucp.abcubed3.dev/connect@v0.6.0",
				"* `ap2.abcubed3.dev v0.6.0`",
				"* `ucp.abcubed3.dev v0.6.0`",
				"* `connectrpc.com/connect v1.20.0`",
				"* `google.golang.org/protobuf v1.36.0`",
			}, "\n") + "\n",
		})
		err := assertReadmeAndExamplesVersions(root, "all", "v0.6.0", "v0.6.0", "v0.6.0", "v0.6.0")
		if err == nil || !strings.Contains(err.Error(), "connectrpc.com/connect v1.21.1") || !strings.Contains(err.Error(), "google.golang.org/protobuf v1.36.12") {
			t.Fatalf("expected drifted connect deps error, got: %v", err)
		}
	})

	t.Run("missing entry in go.mod", func(t *testing.T) {
		t.Parallel()
		root := writeSyncedRepoFixture(t, "v0.6.0", "v0.6.0")
		applyFixtureOverrides(t, root, map[string]string{
			"ucp/go.mod": "module ucp.abcubed3.dev\nrequire ap2.abcubed3.dev v0.6.0\n",
		})
		err := assertReadmeAndExamplesVersions(root, "ucp", "v0.6.0", "v0.6.0", "v0.6.0", "v0.6.0")
		if err == nil || !strings.Contains(err.Error(), "ucp/go.mod is missing required dependency github.com/modelcontextprotocol/go-sdk") {
			t.Fatalf("expected missing dependency error, got: %v", err)
		}
	})

	t.Run("ap2 target skips ucp and connect third-party checks", func(t *testing.T) {
		t.Parallel()
		root := writeSyncedRepoFixture(t, "v0.6.0", "v0.6.0")
		applyFixtureOverrides(t, root, map[string]string{
			"ucp/go.mod":        "",
			"connect/go.mod":    "",
			"ucp/README.md":     "go get ucp.abcubed3.dev@v0.6.0\n* `github.com/modelcontextprotocol/go-sdk v0.0.1`\n",
			"connect/README.md": "go get ucp.abcubed3.dev/connect@v0.6.0\n* `connectrpc.com/connect v0.0.1`\n",
		})
		if err := assertReadmeAndExamplesVersions(root, "ap2", "v0.6.0", "v0.6.0", "v0.6.0", "v0.6.0"); err != nil {
			t.Fatalf("expected ap2 target to skip ucp/connect third-party checks, got: %v", err)
		}
	})
}

func TestAssertVersionAlignmentTargetsAndDrift(t *testing.T) {
	t.Parallel()

	t.Run("all aligned", func(t *testing.T) {
		t.Parallel()
		root := writeSyncedRepoFixture(t, "v0.6.0", "v0.6.0")
		if err := assertReadmeAndExamplesVersions(root, "all", "v0.6.0", "v0.6.0", "v0.6.0", "v0.6.0"); err != nil {
			t.Fatalf("expected aligned fixture to pass: %v", err)
		}
	})

	t.Run("ap2 target ignores ucp version", func(t *testing.T) {
		t.Parallel()
		root := writeSyncedRepoFixture(t, "v0.6.1", "v0.5.0")
		if err := assertReadmeAndExamplesVersions(root, "ap2", "v0.6.1", "v0.6.1", "v0.5.0", "v0.5.0"); err != nil {
			t.Fatalf("expected ap2 target to pass: %v", err)
		}
	})

	t.Run("ucp target ignores ap2 version", func(t *testing.T) {
		t.Parallel()
		root := writeSyncedRepoFixture(t, "v0.5.0", "v0.6.1")
		if err := assertReadmeAndExamplesVersions(root, "ucp", "v0.6.1", "v0.5.0", "v0.6.1", "v0.5.0"); err != nil {
			t.Fatalf("expected ucp target to pass: %v", err)
		}
	})

	driftCases := []struct {
		name        string
		target      string
		file        string
		oldSubstr   string
		newSubstr   string
		wantErrPart string
	}{
		{
			name:        "conformance ap2 drift",
			target:      "all",
			file:        "conformance/go.mod",
			oldSubstr:   "ap2.abcubed3.dev v0.6.0",
			newSubstr:   "ap2.abcubed3.dev v0.5.0",
			wantErrPart: "conformance/go.mod must require ap2.abcubed3.dev v0.6.0",
		},
		{
			name:        "conformance ucp drift",
			target:      "ucp",
			file:        "conformance/go.mod",
			oldSubstr:   "ucp.abcubed3.dev v0.6.0",
			newSubstr:   "ucp.abcubed3.dev v0.0.0",
			wantErrPart: "conformance/go.mod must require ucp.abcubed3.dev v0.6.0",
		},
		{
			name:        "samples ap2 drift",
			target:      "ap2",
			file:        "samples/go.mod",
			oldSubstr:   "ap2.abcubed3.dev v0.6.0",
			newSubstr:   "ap2.abcubed3.dev v0.5.0",
			wantErrPart: "samples/go.mod must require ap2.abcubed3.dev v0.6.0",
		},
		{
			name:        "samples ucp drift",
			target:      "all",
			file:        "samples/go.mod",
			oldSubstr:   "ucp.abcubed3.dev v0.6.0",
			newSubstr:   "ucp.abcubed3.dev v0.0.0-00010101000000-000000000000",
			wantErrPart: "samples/go.mod must require ucp.abcubed3.dev v0.6.0",
		},
		{
			name:        "sites ap2 index drift",
			target:      "ap2",
			file:        "sites/ap2/index.html",
			oldSubstr:   "ap2.abcubed3.dev@v0.6.0",
			newSubstr:   "ap2.abcubed3.dev@v0.5.0",
			wantErrPart: "sites/ap2/index.html",
		},
		{
			name:        "sites ap2 script ap2 pin drift",
			target:      "ap2",
			file:        "sites/ap2/script.js",
			oldSubstr:   "ap2.abcubed3.dev@v0.6.0",
			newSubstr:   "ap2.abcubed3.dev@v0.5.0",
			wantErrPart: "sites/ap2/script.js",
		},
		{
			name:        "sites ap2 script otel pin drift",
			target:      "all",
			file:        "sites/ap2/script.js",
			oldSubstr:   "ap2.abcubed3.dev/otel@v0.6.0",
			newSubstr:   "ap2.abcubed3.dev/otel@v0.5.0",
			wantErrPart: "sites/ap2/script.js",
		},
		{
			name:        "sites ucp index drift",
			target:      "ucp",
			file:        "sites/ucp/index.html",
			oldSubstr:   "ucp.abcubed3.dev@v0.6.0",
			newSubstr:   "ucp.abcubed3.dev@v0.5.0",
			wantErrPart: "sites/ucp/index.html",
		},
		{
			name:        "sites ucp script drift",
			target:      "all",
			file:        "sites/ucp/script.js",
			oldSubstr:   "ucp.abcubed3.dev/otel@v0.6.0",
			newSubstr:   "ucp.abcubed3.dev/otel@v0.5.0",
			wantErrPart: "sites/ucp/script.js",
		},
		{
			name:        "ucp mcp sdk implementation version drift on ucp target",
			target:      "ucp",
			file:        "ucp/transport/mcp/protocol.go",
			oldSubstr:   `SDKImplementationVersion = "0.6.0"`,
			newSubstr:   `SDKImplementationVersion = "0.1.0"`,
			wantErrPart: "ucp/transport/mcp/protocol.go",
		},
		{
			name:        "ucp mcp sdk implementation version drift on all target",
			target:      "all",
			file:        "ucp/transport/mcp/protocol.go",
			oldSubstr:   `SDKImplementationVersion = "0.6.0"`,
			newSubstr:   `SDKImplementationVersion = "0.1.0"`,
			wantErrPart: "ucp/transport/mcp/protocol.go",
		},
		{
			name:        "security policy ap2 row drift",
			target:      "ap2",
			file:        "SECURITY.md",
			oldSubstr:   "| `ap2` | `ap2.abcubed3.dev` | `v0.6.x` |",
			newSubstr:   "| `ap2` | `ap2.abcubed3.dev` | `v0.4.x` |",
			wantErrPart: "SECURITY.md row for ap2 must list `v0.6.x`",
		},
		{
			name:        "security policy ucp row drift",
			target:      "ucp",
			file:        "SECURITY.md",
			oldSubstr:   "| `connect` | `ucp.abcubed3.dev/connect` | `v0.6.x` |",
			newSubstr:   "| `connect` | `ucp.abcubed3.dev/connect` | `v0.4.x` |",
			wantErrPart: "SECURITY.md row for connect must list `v0.6.x`",
		},
		{
			name:        "security policy active line drift",
			target:      "all",
			file:        "SECURITY.md",
			oldSubstr:   "the active `v0.6.x` line",
			newSubstr:   "the active `v0.4.x` line",
			wantErrPart: "SECURITY.md must contain \"the active `v0.6.x` line\"",
		},
	}

	for _, tc := range driftCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			root := writeSyncedRepoFixture(t, "v0.6.0", "v0.6.0")
			path := filepath.Join(root, filepath.FromSlash(tc.file))
			b, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			replaced := strings.Replace(string(b), tc.oldSubstr, tc.newSubstr, 1)
			if replaced == string(b) {
				t.Fatalf("fixture did not contain %q", tc.oldSubstr)
			}
			if err := os.WriteFile(path, []byte(replaced), 0o600); err != nil {
				t.Fatal(err)
			}
			err = assertReadmeAndExamplesVersions(root, tc.target, "v0.6.0", "v0.6.0", "v0.6.0", "v0.6.0")
			if err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
			if !strings.Contains(err.Error(), tc.wantErrPart) {
				t.Fatalf("error %q does not contain %q", err.Error(), tc.wantErrPart)
			}
		})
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

func TestResolveFuzzParallelism(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name           string
		jobs           int
		numTargets     int
		maxProcs       int
		wantJobs       int
		wantPerTarget  int
	}{
		{name: "jobs zero is sequential", jobs: 0, numTargets: 8, maxProcs: 4, wantJobs: 1, wantPerTarget: 0},
		{name: "jobs one is sequential", jobs: 1, numTargets: 8, maxProcs: 4, wantJobs: 1, wantPerTarget: 0},
		{name: "single target is sequential", jobs: 4, numTargets: 1, maxProcs: 4, wantJobs: 1, wantPerTarget: 0},
		{name: "jobs clamped to target count", jobs: 8, numTargets: 3, maxProcs: 6, wantJobs: 3, wantPerTarget: 2},
		{name: "jobs 2 on 4 cpus", jobs: 2, numTargets: 8, maxProcs: 4, wantJobs: 2, wantPerTarget: 2},
		{name: "jobs 4 on 2 cpus floors parallel to 1", jobs: 4, numTargets: 8, maxProcs: 2, wantJobs: 4, wantPerTarget: 1},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			gotJobs, gotParallel := resolveFuzzParallelism(tc.jobs, tc.numTargets, tc.maxProcs)
			if gotJobs != tc.wantJobs || gotParallel != tc.wantPerTarget {
				t.Fatalf("resolveFuzzParallelism(%d, %d, %d) = (%d, %d), want (%d, %d)",
					tc.jobs, tc.numTargets, tc.maxProcs, gotJobs, gotParallel, tc.wantJobs, tc.wantPerTarget)
			}
		})
	}
}

func TestResolveGoreleaseVersion(t *testing.T) {
	t.Parallel()

	runGit := func(t *testing.T, dir string, args ...string) {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), "git", args...)
		cmd.Dir = dir
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, out)
		}
	}

	initRepo := func(t *testing.T, changelogVer string, tags ...string) (string, *repoctx.VCS) {
		t.Helper()
		root := t.TempDir()
		runGit(t, root, "init", "-b", "main")
		runGit(t, root, "config", "user.name", "Test User")
		runGit(t, root, "config", "user.email", "test@example.com")

		cl := "# Changelog\n\n## [" + strings.TrimPrefix(changelogVer, "v") + "] - 2026-12-30\n\n### Changed\n\n- initial\n"
		if err := os.WriteFile(filepath.Join(root, "CHANGELOG.md"), []byte(cl), 0o600); err != nil {
			t.Fatal(err)
		}
		runGit(t, root, "add", "CHANGELOG.md")
		runGit(t, root, "commit", "-m", "chore: initial release")
		for _, tag := range tags {
			runGit(t, root, "tag", tag)
		}
		return root, &repoctx.VCS{Root: root, UseJJ: false, DefaultBranch: "main"}
	}

	commitFile := func(t *testing.T, root, name, content, msg string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(root, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		runGit(t, root, "add", name)
		runGit(t, root, "commit", "-m", msg)
	}

	allMods := []string{"ap2", "ucp", "otel/ap2", "otel/ucp", "connect"}

	t.Run("tagged v0.6.0 with feat commit infers v0.7.0", func(t *testing.T) {
		t.Parallel()
		root, vcs := initRepo(t, "v0.6.0", "v0.6.0", "ap2/v0.6.0", "ucp/v0.6.0")
		commitFile(t, root, "feature.txt", "x", "feat(ucp): add client")

		ver, note, err := resolveGoreleaseVersion(t.Context(), root, vcs, allMods, "")
		if err != nil {
			t.Fatalf("resolveGoreleaseVersion() error: %v", err)
		}
		if ver != "v0.7.0" {
			t.Fatalf("ver = %q, want v0.7.0", ver)
		}
		if note == "" {
			t.Fatal("expected non-empty note when inferring next version")
		}
	})

	t.Run("tagged v0.6.0 with only fix commit infers v0.6.1", func(t *testing.T) {
		t.Parallel()
		root, vcs := initRepo(t, "v0.6.0", "v0.6.0", "ap2/v0.6.0", "ucp/v0.6.0")
		commitFile(t, root, "fix.txt", "x", "fix(ucp): handle empty total")

		ver, note, err := resolveGoreleaseVersion(t.Context(), root, vcs, allMods, "")
		if err != nil {
			t.Fatalf("resolveGoreleaseVersion() error: %v", err)
		}
		if ver != "v0.6.1" {
			t.Fatalf("ver = %q, want v0.6.1", ver)
		}
		if note == "" {
			t.Fatal("expected non-empty note when inferring next version")
		}
	})

	t.Run("prepared untagged CHANGELOG version is kept", func(t *testing.T) {
		t.Parallel()
		root, vcs := initRepo(t, "v0.6.0", "v0.6.0", "ap2/v0.6.0", "ucp/v0.6.0")
		cl := "# Changelog\n\n## [0.7.0] - 2026-12-30\n\n### Added\n\n- prepared\n"
		commitFile(t, root, "CHANGELOG.md", cl, "chore(release): prepare v0.7.0")

		ver, note, err := resolveGoreleaseVersion(t.Context(), root, vcs, allMods, "")
		if err != nil {
			t.Fatalf("resolveGoreleaseVersion() error: %v", err)
		}
		if ver != "v0.7.0" {
			t.Fatalf("ver = %q, want v0.7.0", ver)
		}
		if note != "" {
			t.Fatalf("expected empty note for untagged prepared version, got %q", note)
		}
	})

	t.Run("explicit tagged version is preserved verbatim", func(t *testing.T) {
		t.Parallel()
		root, vcs := initRepo(t, "v0.6.0", "v0.6.0", "ap2/v0.6.0", "ucp/v0.6.0")
		commitFile(t, root, "feature.txt", "x", "feat(ucp): add client")

		ver, note, err := resolveGoreleaseVersion(t.Context(), root, vcs, allMods, "v0.6.0")
		if err != nil {
			t.Fatalf("resolveGoreleaseVersion() error: %v", err)
		}
		if ver != "v0.6.0" {
			t.Fatalf("ver = %q, want v0.6.0", ver)
		}
		if note != "" {
			t.Fatalf("expected empty note for explicit version, got %q", note)
		}
	})

	t.Run("targeted ucp modules keep v0.6.1 when only ap2/v0.6.1 is tagged", func(t *testing.T) {
		t.Parallel()
		root, vcs := initRepo(t, "v0.6.0", "ap2/v0.6.0", "ucp/v0.6.0")
		commitFile(t, root, "ap2.txt", "x", "fix(ap2): patch")
		runGit(t, root, "tag", "ap2/v0.6.1")

		ucpMods := []string{"ucp", "otel/ucp", "connect"}
		ver, note, err := resolveGoreleaseVersion(t.Context(), root, vcs, ucpMods, "")
		if err != nil {
			t.Fatalf("resolveGoreleaseVersion() error: %v", err)
		}
		if ver != "v0.6.1" {
			t.Fatalf("ver = %q, want v0.6.1", ver)
		}
		if note != "" {
			t.Fatalf("expected empty note when target modules are untagged at v0.6.1, got %q", note)
		}
	})
}
