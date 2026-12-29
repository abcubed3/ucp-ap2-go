package changelog

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidateAndExtractNotes(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	content := `# Changelog

## [Unreleased]

## [0.4.0] - 2026-12-29

### Added

- Added something.

## [0.3.0] - 2026-12-28

### Fixed

- Fixed something.
`
	if err := os.WriteFile(filepath.Join(root, "CHANGELOG.md"), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := Validate(root, "v0.4.0"); err != nil {
		t.Fatalf("Validate failed: %v", err)
	}
	if got := LatestVersion(root); got != "v0.4.0" {
		t.Fatalf("LatestVersion = %q, want v0.4.0", got)
	}
	notes, err := ExtractNotes(root, "v0.4.0", "ap2", true)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(notes, "ap2.abcubed3.dev/otel") || strings.Contains(notes, "ucp.abcubed3.dev") {
		t.Fatalf("unexpected AP2 notes table:\n%s", notes)
	}
	if strings.Contains(notes, "0.3.0") {
		t.Fatalf("notes leaked previous version:\n%s", notes)
	}
}
