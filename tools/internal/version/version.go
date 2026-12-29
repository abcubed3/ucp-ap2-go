// Package version manages ./VERSION, tag inspection, semver bumping, and
// target-scoped README / examples/go.mod version synchronization.
package version

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/abcubed3/ucp-ap2-go/tools/internal/changelog"
	"github.com/abcubed3/ucp-ap2-go/tools/internal/repoctx"
)

const semverPattern = `v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?`

var (
	reAP2At         = regexp.MustCompile(`ap2\.abcubed3\.dev@` + semverPattern)
	reAP2OtelAt     = regexp.MustCompile(`ap2\.abcubed3\.dev/otel@` + semverPattern)
	reAP2Space      = regexp.MustCompile(`ap2\.abcubed3\.dev ` + semverPattern)
	reAP2OtelSpace  = regexp.MustCompile(`ap2\.abcubed3\.dev/otel ` + semverPattern)
	reUCPAt         = regexp.MustCompile(`ucp\.abcubed3\.dev@` + semverPattern)
	reUCPOtelAt     = regexp.MustCompile(`ucp\.abcubed3\.dev/otel@` + semverPattern)
	reConnectAt     = regexp.MustCompile(`ucp\.abcubed3\.dev/connect@` + semverPattern)
	reUCPSpace      = regexp.MustCompile(`ucp\.abcubed3\.dev ` + semverPattern)
	reUCPOtelSpace  = regexp.MustCompile(`ucp\.abcubed3\.dev/otel ` + semverPattern)
	reConnectSpace  = regexp.MustCompile(`ucp\.abcubed3\.dev/connect ` + semverPattern)
	reAP2OtelInstr  = regexp.MustCompile(`ap2otel\.WithInstrumentationVersion\("[^"]*"\)`)
	reUCPOtelInstr  = regexp.MustCompile(`ucpotel\.WithInstrumentationVersion\("[^"]*"\)`)
)

// Show prints ./VERSION, latest CHANGELOG.md section, and latest local tags.
func Show(ctx context.Context, root string, v *repoctx.VCS, w io.Writer) error {
	fileVer := repoctx.ReadVersionFile(root)
	if fileVer == "" {
		fileVer = "(not set)"
	}
	clVer := changelog.LatestVersion(root)
	if clVer == "" {
		clVer = "(none)"
	}
	_, _ = fmt.Fprintf(w, "%-16s %s\n", "VERSION file:", fileVer)
	_, _ = fmt.Fprintf(w, "%-16s %s\n", "CHANGELOG.md:", clVer)
	_, _ = fmt.Fprintln(w, "Latest tags:")

	rootTags := v.ListLocalTags(ctx, "v*")
	rootLatest := "(none)"
	if len(rootTags) > 0 {
		rootLatest = rootTags[0]
	}
	_, _ = fmt.Fprintf(w, "  %-10s %s\n", "root:", rootLatest)
	for _, m := range repoctx.AllModules {
		latest := v.LatestModTagVer(ctx, m.Dir)
		if latest == "" {
			latest = "(none)"
		} else {
			latest = m.Dir + "/" + latest
		}
		_, _ = fmt.Fprintf(w, "  %-10s %s\n", m.Dir+":", latest)
	}
	return nil
}

// Sync updates module version references across READMEs and examples/go.mod
// scoped to target ("all", "ap2", or "ucp").
func Sync(root, target, ver string) error {
	if err := repoctx.ValidateTarget(target); err != nil {
		return err
	}
	if !repoctx.IsValidSemver(ver) {
		return fmt.Errorf("invalid version %q (expected semver with leading 'v', e.g. v0.5.0)", ver)
	}
	verNoV := strings.TrimPrefix(ver, "v")

	syncAP2 := target == "all" || target == "ap2"
	syncUCP := target == "all" || target == "ucp"

	if err := rewriteFile(root, "README.md", ver, func(s string) string {
		if syncAP2 {
			s = reAP2At.ReplaceAllString(s, repoctx.AP2Module+"@"+ver)
			s = reAP2OtelAt.ReplaceAllString(s, repoctx.AP2OtelModule+"@"+ver)
		}
		if syncUCP {
			s = reUCPAt.ReplaceAllString(s, repoctx.UCPModule+"@"+ver)
			s = reUCPOtelAt.ReplaceAllString(s, repoctx.UCPOtelModule+"@"+ver)
			s = reConnectAt.ReplaceAllString(s, repoctx.ConnectModule+"@"+ver)
		}
		return s
	}); err != nil {
		return err
	}

	if syncAP2 {
		if err := rewriteFile(root, "ap2/README.md", ver, func(s string) string {
			return reAP2At.ReplaceAllString(s, repoctx.AP2Module+"@"+ver)
		}); err != nil {
			return err
		}
		if err := rewriteFile(root, "otel/ap2/README.md", ver, func(s string) string {
			s = reAP2OtelAt.ReplaceAllString(s, repoctx.AP2OtelModule+"@"+ver)
			return reAP2OtelInstr.ReplaceAllString(s, fmt.Sprintf(`ap2otel.WithInstrumentationVersion(%q)`, verNoV))
		}); err != nil {
			return err
		}
	}

	if syncUCP {
		if err := rewriteFile(root, "ucp/README.md", ver, func(s string) string {
			s = reUCPAt.ReplaceAllString(s, repoctx.UCPModule+"@"+ver)
			if target == "all" {
				s = reAP2Space.ReplaceAllString(s, repoctx.AP2Module+" "+ver)
			}
			return s
		}); err != nil {
			return err
		}
		if err := rewriteFile(root, "connect/README.md", ver, func(s string) string {
			s = reConnectAt.ReplaceAllString(s, repoctx.ConnectModule+"@"+ver)
			s = reUCPSpace.ReplaceAllString(s, repoctx.UCPModule+" "+ver)
			if target == "all" {
				s = reAP2Space.ReplaceAllString(s, repoctx.AP2Module+" "+ver)
			}
			return s
		}); err != nil {
			return err
		}
		if err := rewriteFile(root, "otel/ucp/README.md", ver, func(s string) string {
			s = reUCPOtelAt.ReplaceAllString(s, repoctx.UCPOtelModule+"@"+ver)
			return reUCPOtelInstr.ReplaceAllString(s, fmt.Sprintf(`ucpotel.WithInstrumentationVersion(%q)`, verNoV))
		}); err != nil {
			return err
		}
	}

	return rewriteFile(root, "examples/go.mod", ver, func(s string) string {
		lines := strings.Split(s, "\n")
		for i, line := range lines {
			if strings.Contains(line, "=>") {
				continue
			}
			if syncAP2 {
				line = reAP2Space.ReplaceAllString(line, repoctx.AP2Module+" "+ver)
				line = reAP2OtelSpace.ReplaceAllString(line, repoctx.AP2OtelModule+" "+ver)
			}
			if syncUCP {
				line = reUCPSpace.ReplaceAllString(line, repoctx.UCPModule+" "+ver)
				line = reUCPOtelSpace.ReplaceAllString(line, repoctx.UCPOtelModule+" "+ver)
				line = reConnectSpace.ReplaceAllString(line, repoctx.ConnectModule+" "+ver)
			}
			lines[i] = line
		}
		return strings.Join(lines, "\n")
	})
}

// Set writes ver to ./VERSION and syncs all READMEs and examples/go.mod.
func Set(root, ver string) error {
	if !repoctx.IsValidSemver(ver) {
		return fmt.Errorf("invalid version %q (expected semver with leading 'v', e.g. v0.5.0)", ver)
	}
	if err := os.WriteFile(filepath.Join(root, "VERSION"), []byte(ver+"\n"), 0o600); err != nil { //nolint:gosec // repo-relative path
		return err
	}
	if err := Sync(root, "all", ver); err != nil {
		return err
	}
	fmt.Printf("Set VERSION to %s\n", ver)
	return nil
}

// CurrentOrHighestTag returns ./VERSION if set, otherwise the highest local tag across all modules.
func CurrentOrHighestTag(ctx context.Context, root string, v *repoctx.VCS) string {
	if cur := repoctx.ReadVersionFile(root); cur != "" {
		return cur
	}
	best := ""
	for _, t := range v.ListLocalTags(ctx, "v*") {
		if repoctx.IsValidSemver(t) {
			best = repoctx.MaxSemver(best, t)
		}
	}
	for _, m := range repoctx.AllModules {
		if ver := v.LatestModTagVer(ctx, m.Dir); repoctx.IsValidSemver(ver) {
			best = repoctx.MaxSemver(best, ver)
		}
	}
	if best == "" {
		return "v0.0.0"
	}
	return best
}

// Bump computes the next semver for bump ("patch", "minor", or "major").
// When dryRun is false, it writes ./VERSION and calls Sync("all", next).
func Bump(ctx context.Context, root string, v *repoctx.VCS, bump string, dryRun bool) (string, error) {
	current := CurrentOrHighestTag(ctx, root, v)
	next, err := repoctx.BumpSemver(current, bump)
	if err != nil {
		return "", err
	}
	fmt.Printf("Version bump (%s): %s -> %s\n", bump, current, next)
	if dryRun {
		fmt.Println("(dry run; VERSION file not modified)")
		return next, nil
	}
	if err := os.WriteFile(filepath.Join(root, "VERSION"), []byte(next+"\n"), 0o600); err != nil { //nolint:gosec // repo-relative path
		return "", err
	}
	if err := Sync(root, "all", next); err != nil {
		return "", err
	}
	return next, nil
}

func rewriteFile(root, relPath, ver string, fn func(string) string) error {
	full := filepath.Join(root, filepath.FromSlash(relPath))
	data, err := os.ReadFile(full) //nolint:gosec // repo-relative path
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	updated := []byte(fn(string(data)))
	if bytes.Equal(data, updated) {
		return nil
	}
	if err := os.WriteFile(full, updated, 0o600); err != nil { //nolint:gosec // repo-relative path
		return err
	}
	fmt.Printf("Updated %s to %s\n", relPath, ver)
	return nil
}
