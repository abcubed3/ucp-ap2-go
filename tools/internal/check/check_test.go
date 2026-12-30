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
