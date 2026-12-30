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

func writeTestRepoFixture(t *testing.T, root string, overrides map[string]string) {
	t.Helper()
	files := map[string]string{
		"README.md": strings.Join([]string{
			"go get ap2.abcubed3.dev@v0.6.0",
			"go get ap2.abcubed3.dev/otel@v0.6.0",
			"go get ucp.abcubed3.dev@v0.6.0",
			"go get ucp.abcubed3.dev/otel@v0.6.0",
			"go get ucp.abcubed3.dev/connect@v0.6.0",
		}, "\n") + "\n",
		"ap2/README.md":      "go get ap2.abcubed3.dev@v0.6.0\n",
		"otel/ap2/README.md": "go get ap2.abcubed3.dev/otel@v0.6.0\nap2otel.WithInstrumentationVersion(\"0.6.0\")\n",
		"otel/ucp/README.md": "go get ucp.abcubed3.dev/otel@v0.6.0\nucpotel.WithInstrumentationVersion(\"0.6.0\")\n",
		"ucp/README.md": strings.Join([]string{
			"go get ucp.abcubed3.dev@v0.6.0",
			"* `ap2.abcubed3.dev v0.6.0`",
			"* `github.com/modelcontextprotocol/go-sdk v1.9.1`",
		}, "\n") + "\n",
		"ucp/go.mod": strings.Join([]string{
			"module ucp.abcubed3.dev",
			"require (",
			"\tap2.abcubed3.dev v0.6.0",
			"\tgithub.com/modelcontextprotocol/go-sdk v1.9.1",
			")",
		}, "\n") + "\n",
		"connect/README.md": strings.Join([]string{
			"go get ucp.abcubed3.dev/connect@v0.6.0",
			"* `ap2.abcubed3.dev v0.6.0`",
			"* `ucp.abcubed3.dev v0.6.0`",
			"* `connectrpc.com/connect v1.21.1`",
			"* `google.golang.org/protobuf v1.36.12`",
		}, "\n") + "\n",
		"connect/go.mod": strings.Join([]string{
			"module ucp.abcubed3.dev/connect",
			"require (",
			"\tap2.abcubed3.dev v0.6.0",
			"\tconnectrpc.com/connect v1.21.1",
			"\tgoogle.golang.org/protobuf v1.36.12",
			"\tucp.abcubed3.dev v0.6.0",
			")",
		}, "\n") + "\n",
		"examples/go.mod": strings.Join([]string{
			"module examples",
			"require (",
			"\tap2.abcubed3.dev v0.6.0",
			"\tap2.abcubed3.dev/otel v0.6.0",
			"\tucp.abcubed3.dev v0.6.0",
			"\tucp.abcubed3.dev/otel v0.6.0",
			"\tucp.abcubed3.dev/connect v0.6.0",
			")",
		}, "\n") + "\n",
	}
	for k, v := range overrides {
		if v == "" {
			delete(files, k)
			continue
		}
		files[k] = v
	}
	for rel, content := range files {
		full := filepath.Join(root, filepath.FromSlash(rel))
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
		root := t.TempDir()
		writeTestRepoFixture(t, root, nil)
		if err := assertReadmeAndExamplesVersions(root, "all", "v0.6.0", "v0.6.0", "v0.6.0", "v0.6.0"); err != nil {
			t.Fatalf("expected matching versions to pass, got: %v", err)
		}
	})

	t.Run("matching ucp target", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		writeTestRepoFixture(t, root, nil)
		if err := assertReadmeAndExamplesVersions(root, "ucp", "v0.6.0", "v0.6.0", "v0.6.0", "v0.6.0"); err != nil {
			t.Fatalf("expected ucp target with matching versions to pass, got: %v", err)
		}
	})

	t.Run("drifted ucp go-sdk", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		writeTestRepoFixture(t, root, map[string]string{
			"ucp/README.md": "go get ucp.abcubed3.dev@v0.6.0\n* `ap2.abcubed3.dev v0.6.0`\n* `github.com/modelcontextprotocol/go-sdk v1.9.0`\n",
		})
		err := assertReadmeAndExamplesVersions(root, "all", "v0.6.0", "v0.6.0", "v0.6.0", "v0.6.0")
		if err == nil || !strings.Contains(err.Error(), "github.com/modelcontextprotocol/go-sdk v1.9.1") {
			t.Fatalf("expected drifted go-sdk error, got: %v", err)
		}
	})

	t.Run("prefix collision ucp go-sdk", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		writeTestRepoFixture(t, root, map[string]string{
			"ucp/README.md": "go get ucp.abcubed3.dev@v0.6.0\n* `ap2.abcubed3.dev v0.6.0`\n* `github.com/modelcontextprotocol/go-sdk v1.9.10`\n",
		})
		err := assertReadmeAndExamplesVersions(root, "ucp", "v0.6.0", "v0.6.0", "v0.6.0", "v0.6.0")
		if err == nil || !strings.Contains(err.Error(), "github.com/modelcontextprotocol/go-sdk v1.9.10") {
			t.Fatalf("expected mismatched go-sdk error for v1.9.10 vs v1.9.1, got: %v", err)
		}
	})

	t.Run("drifted connect third-party deps", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		writeTestRepoFixture(t, root, map[string]string{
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
		root := t.TempDir()
		writeTestRepoFixture(t, root, map[string]string{
			"ucp/go.mod": "module ucp.abcubed3.dev\nrequire ap2.abcubed3.dev v0.6.0\n",
		})
		err := assertReadmeAndExamplesVersions(root, "ucp", "v0.6.0", "v0.6.0", "v0.6.0", "v0.6.0")
		if err == nil || !strings.Contains(err.Error(), "ucp/go.mod is missing required dependency github.com/modelcontextprotocol/go-sdk") {
			t.Fatalf("expected missing dependency error, got: %v", err)
		}
	})

	t.Run("ap2 target skips ucp and connect third-party checks", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		writeTestRepoFixture(t, root, map[string]string{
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
