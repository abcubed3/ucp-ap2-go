// Package changelog validates CHANGELOG.md, extracts release notes, and
// generates Keep a Changelog sections from Conventional Commit history.
package changelog

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/abcubed3/ucp-ap2-go/tools/internal/repoctx"
)

var (
	unreleasedRe   = regexp.MustCompile(`^## \[Unreleased\]\s*$`)
	releaseHeadRe  = regexp.MustCompile(`^## \[([0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?)\] - ([0-9]{4})-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])$`)
	docsPathRe     = regexp.MustCompile(`docs/[A-Za-z0-9_./-]+\.md`)
	skipCommitRe   = regexp.MustCompile(`^chore\((ucp|ap2-otel|ucp-otel|otel|connect|release)\): (pin |prepare )`)
	featCommitRe   = regexp.MustCompile(`^feat(\([^)]*\))?!?:`)
	fixCommitRe    = regexp.MustCompile(`^fix(\([^)]*\))?!?:`)
	defaultHeader  = "# Changelog\n\nAll notable changes to this project will be documented in this file.\n\nThe format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html) across its published Go submodules (`ap2/v0.x.y`, `ucp/v0.x.y`, `otel/ap2/v0.x.y`, `otel/ucp/v0.x.y`, `connect/v0.x.y`).\n"
)

// Validate checks CHANGELOG.md structure, ISO-8601 release dates, VERSION coverage,
// and local docs/ path references.
func Validate(root, version string) error {
	if !repoctx.IsValidSemver(version) {
		return fmt.Errorf("invalid version %q (expected semver with leading 'v', e.g. v0.5.0)", version)
	}
	path := filepath.Join(root, "CHANGELOG.md")
	data, err := os.ReadFile(path) //nolint:gosec // repo-relative path
	if err != nil {
		return fmt.Errorf("CHANGELOG.md not found: %w", err)
	}
	content := string(data)

	var errs []string
	hasUnreleased := false
	for line := range strings.SplitSeq(content, "\n") {
		if strings.HasPrefix(line, "## [") {
			if unreleasedRe.MatchString(line) {
				hasUnreleased = true
				continue
			}
			if !releaseHeadRe.MatchString(line) {
				errs = append(errs, fmt.Sprintf("malformed CHANGELOG.md release heading (expected '## [X.Y.Z] - YYYY-MM-DD'): %s", line))
			}
		}
	}
	if !hasUnreleased {
		errs = append(errs, "CHANGELOG.md must contain a '## [Unreleased]' heading")
	}

	verNoV := strings.TrimPrefix(version, "v")
	if !hasSection(content, verNoV) {
		errs = append(errs, fmt.Sprintf("CHANGELOG.md is missing section '## [%s]' matching target version %s", verNoV, version))
	}

	matches := docsPathRe.FindAllString(content, -1)
	seen := make(map[string]bool, len(matches))
	var docPaths []string
	for _, m := range matches {
		if !seen[m] {
			seen[m] = true
			docPaths = append(docPaths, m)
		}
	}
	sort.Strings(docPaths)
	for _, rel := range docPaths {
		if _, err := os.Stat(filepath.Join(root, filepath.FromSlash(rel))); err != nil { //nolint:gosec // repo-relative docs link check
			errs = append(errs, fmt.Sprintf("CHANGELOG.md references nonexistent path '%s'", rel))
		}
	}

	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "\n"))
	}
	return nil
}

// LatestVersion returns the first released version heading (v-prefixed) in CHANGELOG.md, or "".
func LatestVersion(root string) string {
	data, err := os.ReadFile(filepath.Join(root, "CHANGELOG.md")) //nolint:gosec // repo-relative path
	if err != nil {
		return ""
	}
	for line := range strings.SplitSeq(string(data), "\n") {
		if after, ok := strings.CutPrefix(line, "## ["); ok {
			ver, _, _ := strings.Cut(after, "]")
			if ver != "" && ver != "Unreleased" {
				return "v" + ver
			}
		}
	}
	return ""
}

// ExtractNotes returns the CHANGELOG.md section for version, optionally prepended
// with a Published Go Modules markdown table scoped to target.
func ExtractNotes(root, version, target string, withModules bool) (string, error) {
	if !repoctx.IsValidSemver(version) {
		return "", fmt.Errorf("invalid version %q (expected semver with leading 'v')", version)
	}
	if err := repoctx.ValidateTarget(target); err != nil {
		return "", err
	}
	data, err := os.ReadFile(filepath.Join(root, "CHANGELOG.md")) //nolint:gosec // repo-relative path
	if err != nil {
		return "", fmt.Errorf("read CHANGELOG.md: %w", err)
	}
	verNoV := strings.TrimPrefix(version, "v")
	section := extractSection(string(data), verNoV)
	if section == "" {
		return "", fmt.Errorf("could not find CHANGELOG.md section '## [%s]'", verNoV)
	}

	if !withModules {
		return section + "\n", nil
	}

	var b strings.Builder
	b.WriteString("### Published Go Modules\n\n")
	b.WriteString("| Module | Tag | Install |\n")
	b.WriteString("| --- | --- | --- |\n")
	writeRow := func(modPath, tagPrefix string) {
		fmt.Fprintf(&b, "| `%s` | `%s/%s` | `go get %s@%s` |\n", modPath, tagPrefix, version, modPath, version)
	}
	switch target {
	case "all":
		writeRow(repoctx.AP2Module, "ap2")
		writeRow(repoctx.AP2OtelModule, "otel/ap2")
		writeRow(repoctx.UCPModule, "ucp")
		writeRow(repoctx.UCPOtelModule, "otel/ucp")
		writeRow(repoctx.ConnectModule, "connect")
	case "ap2":
		writeRow(repoctx.AP2Module, "ap2")
		writeRow(repoctx.AP2OtelModule, "otel/ap2")
	case "ucp":
		writeRow(repoctx.UCPModule, "ucp")
		writeRow(repoctx.UCPOtelModule, "otel/ucp")
		writeRow(repoctx.ConnectModule, "connect")
	}
	b.WriteByte('\n')
	b.WriteString(section)
	b.WriteByte('\n')
	return b.String(), nil
}

// Add generates and prepends a CHANGELOG.md section for version from VCS commit history.
func Add(ctx context.Context, root string, v *repoctx.VCS, version, fromRef string, dryRun bool) (string, error) {
	if !repoctx.IsValidSemver(version) {
		return "", fmt.Errorf("invalid version %q (expected semver with leading 'v')", version)
	}
	path := filepath.Join(root, "CHANGELOG.md")
	verNoV := strings.TrimPrefix(version, "v")

	var existing string
	if data, err := os.ReadFile(path); err == nil { //nolint:gosec // repo-relative path
		existing = string(data)
		if hasSection(existing, verNoV) {
			fmt.Printf("CHANGELOG.md already contains section '## [%s]'; skipping.\n", verNoV)
			return "", nil
		}
	}

	subjects, err := v.LogSubjects(ctx, fromRef)
	if err != nil {
		return "", err
	}

	var added, changed, fixed []string
	for _, msg := range subjects {
		if skipCommitRe.MatchString(msg) {
			continue
		}
		switch {
		case featCommitRe.MatchString(msg):
			added = append(added, "- "+msg)
		case fixCommitRe.MatchString(msg):
			fixed = append(fixed, "- "+msg)
		default:
			changed = append(changed, "- "+msg)
		}
	}

	var sec strings.Builder
	fmt.Fprintf(&sec, "## [%s] - %s\n", verNoV, time.Now().Format("2006-01-02"))
	hasEntries := false
	if len(added) > 0 {
		hasEntries = true
		sec.WriteString("\n### Added\n\n")
		sec.WriteString(strings.Join(added, "\n") + "\n")
	}
	if len(changed) > 0 {
		hasEntries = true
		sec.WriteString("\n### Changed\n\n")
		sec.WriteString(strings.Join(changed, "\n") + "\n")
	}
	if len(fixed) > 0 {
		hasEntries = true
		sec.WriteString("\n### Fixed\n\n")
		sec.WriteString(strings.Join(fixed, "\n") + "\n")
	}
	if !hasEntries {
		sec.WriteString("\n### Changed\n\n- Maintenance release.\n")
	}
	sectionText := strings.TrimRight(sec.String(), "\n")

	if dryRun {
		fmt.Println(sectionText)
		fmt.Println()
		fmt.Println("(dry run; CHANGELOG.md not modified)")
		return sectionText, nil
	}

	if existing == "" {
		existing = defaultHeader
	}
	updated := insertSection(existing, sectionText)
	if err := os.WriteFile(path, []byte(updated), 0o600); err != nil { //nolint:gosec // repo-relative path
		return "", err
	}
	fmt.Printf("Updated CHANGELOG.md with section '## [%s]':\n%s\n", verNoV, sectionText)
	return sectionText, nil
}

func hasSection(content, verNoV string) bool {
	target := "## [" + verNoV + "]"
	for line := range strings.SplitSeq(content, "\n") {
		if strings.HasPrefix(line, target) {
			if len(line) == len(target) || line[len(target)] == ' ' || line[len(target)] == '\t' {
				return true
			}
		}
	}
	return false
}

func extractSection(content, verNoV string) string {
	target := "## [" + verNoV + "]"
	var out []string
	capturing := false
	for line := range strings.SplitSeq(content, "\n") {
		if !capturing {
			if strings.HasPrefix(line, target) && (len(line) == len(target) || line[len(target)] == ' ' || line[len(target)] == '\t') {
				capturing = true
				out = append(out, line)
			}
		} else {
			if strings.HasPrefix(line, "## [") {
				break
			}
			out = append(out, line)
		}
	}
	return strings.TrimRight(strings.Join(out, "\n"), "\n")
}

func insertSection(existing, section string) string {
	lines := strings.Split(existing, "\n")
	inserted := false
	var out []string
	for _, line := range lines {
		if !inserted && strings.HasPrefix(line, "## [") {
			out = append(out, section, "")
			inserted = true
		}
		out = append(out, line)
	}
	if !inserted {
		out = append(out, "", section)
	}
	return strings.Join(out, "\n")
}
