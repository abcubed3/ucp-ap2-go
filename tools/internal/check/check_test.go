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
