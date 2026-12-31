// Package version derives the active release version from CHANGELOG.md and VCS
// tags, infers Conventional Commit semver bumps, prompts interactively on TTYs,
// and synchronizes target-scoped README, consumer go.mod, public site, and
// SECURITY.md version references.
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

const semverPattern = `v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?`

var (
	reAP2At           = regexp.MustCompile(`ap2\.abcubed3\.dev@` + semverPattern)
	reAP2OtelAt       = regexp.MustCompile(`ap2\.abcubed3\.dev/otel@` + semverPattern)
	reAP2Space        = regexp.MustCompile(`ap2\.abcubed3\.dev ` + semverPattern)
	reAP2OtelSpace    = regexp.MustCompile(`ap2\.abcubed3\.dev/otel ` + semverPattern)
	reUCPAt           = regexp.MustCompile(`ucp\.abcubed3\.dev@` + semverPattern)
	reUCPOtelAt       = regexp.MustCompile(`ucp\.abcubed3\.dev/otel@` + semverPattern)
	reConnectAt       = regexp.MustCompile(`ucp\.abcubed3\.dev/connect@` + semverPattern)
	reUCPSpace        = regexp.MustCompile(`ucp\.abcubed3\.dev ` + semverPattern)
	reUCPOtelSpace    = regexp.MustCompile(`ucp\.abcubed3\.dev/otel ` + semverPattern)
	reConnectSpace    = regexp.MustCompile(`ucp\.abcubed3\.dev/connect ` + semverPattern)
	reMCPSDKSpace     = regexp.MustCompile(`github\.com/modelcontextprotocol/go-sdk ` + semverPattern)
	reConnectRPCSpace = regexp.MustCompile(`connectrpc\.com/connect ` + semverPattern)
	reProtobufSpace   = regexp.MustCompile(`google\.golang\.org/protobuf ` + semverPattern)
	reAP2OtelInstr    = regexp.MustCompile(`ap2otel\.WithInstrumentationVersion\("[^"]*"\)`)
	reUCPOtelInstr    = regexp.MustCompile(`ucpotel\.WithInstrumentationVersion\("[^"]*"\)`)
	reMCPSDKImplVer   = regexp.MustCompile(`(SDKImplementationVersion\s*=\s*)"[^"]*"`)
	reMinorSeries     = regexp.MustCompile("`v[0-9]+\\.[0-9]+\\.x`")
	reActiveLine      = regexp.MustCompile("the active `v[0-9]+\\.[0-9]+\\.x` line")
	reSkipCommit      = regexp.MustCompile(`^chore\((ucp|ap2-otel|ucp-otel|otel|connect|release)\): (pin |prepare )`)
	reBreakingSubj    = regexp.MustCompile(`^[a-zA-Z]+(\([^)]*\))?!:`)
	reBreakingBody    = regexp.MustCompile(`(?m)^BREAKING[ -]CHANGE:`)
	reFeatCommit      = regexp.MustCompile(`^feat(\([^)]*\))?:`)
)

// ResolveMode controls how ResolveTarget selects a version when none is passed explicitly.
type ResolveMode int

const (
	// ModeExisting resolves the active prepared/released version without prompting.
	ModeExisting ResolveMode = iota
	// ModeNext resolves the next release version (auto-inferred or prompted on TTY).
	ModeNext
	// ModePublish resolves the version to tag/publish (auto or prompted on TTY).
	ModePublish
)

// ResolveOptions configures ResolveTarget.
type ResolveOptions struct {
	Mode     ResolveMode
	Target   string
	Explicit string
	Bump     string
	FromRef  string
	Auto     bool
	DryRun   bool
	Resume   bool
}

// Current returns the active repository version derived from CHANGELOG.md and VCS tags,
// falling back to ucp/go.mod's ap2 requirement or "v0.0.0".
func Current(ctx context.Context, root string, v *repoctx.VCS) string {
	best := repoctx.MaxSemver(changelog.LatestVersion(root), repoctx.HighestTagVersion(ctx, v))
	if best == "" {
		if reqVer, err := repoctx.ReadGoModRequire(filepath.Join(root, "ucp", "go.mod"), repoctx.AP2Module); err == nil && repoctx.IsValidSemver(reqVer) {
			return reqVer
		}
		return "v0.0.0"
	}
	return best
}

// ResolveExisting validates explicit if provided, otherwise returns Current.
func ResolveExisting(ctx context.Context, root string, v *repoctx.VCS, explicit string) (string, error) {
	if ver := strings.TrimSpace(explicit); ver != "" {
		if !repoctx.IsValidSemver(ver) {
			return "", fmt.Errorf("invalid version %q (expected semver with leading 'v', e.g. v0.5.0)", ver)
		}
		return ver, nil
	}
	return Current(ctx, root, v), nil
}

// InferBump determines the recommended semver bump ("patch", "minor", or "major")
// from Conventional Commits, honoring v0.x semantics (breaking changes bump minor on v0.x).
func InferBump(commits []repoctx.CommitEntry, currentVer string) (bump, reason string) {
	isV0 := repoctx.SemverMajor(currentVer) == "0"
	hasFeat := false
	for _, c := range commits {
		if reSkipCommit.MatchString(c.Subject) {
			continue
		}
		if reBreakingSubj.MatchString(c.Subject) || reBreakingBody.MatchString(c.Body) {
			if isV0 {
				return "minor", "breaking change on v0.x (" + c.Subject + ")"
			}
			return "major", "breaking change (" + c.Subject + ")"
		}
		if reFeatCommit.MatchString(c.Subject) {
			hasFeat = true
		}
	}
	if hasFeat {
		return "minor", "new feature commit(s)"
	}
	return "patch", "default patch bump"
}

// Next computes the next semver from Current using bump ("", "auto", "patch", "minor", or "major").
func Next(ctx context.Context, root string, v *repoctx.VCS, bump, fromRef string) (nextVer, resolvedBump, reason string, err error) {
	current := Current(ctx, root, v)
	resolvedBump = strings.TrimSpace(bump)
	switch resolvedBump {
	case "", "auto":
		commits, logErr := v.LogCommits(ctx, fromRef)
		if logErr != nil {
			resolvedBump = "patch"
			reason = "fallback patch bump (commit history unavailable)"
		} else {
			resolvedBump, reason = InferBump(commits, current)
		}
	case "patch", "minor", "major":
		reason = "explicit bump"
	default:
		return "", "", "", fmt.Errorf("invalid bump %q (expected auto, patch, minor, or major)", bump)
	}
	nextVer, err = repoctx.BumpSemver(current, resolvedBump)
	if err != nil {
		return "", "", "", err
	}
	return nextVer, resolvedBump, reason, nil
}

// ResolveTarget resolves a target version according to opts.Mode, supporting
// explicit versions, Conventional Commit auto-increment, and TTY prompting.
func ResolveTarget(ctx context.Context, root string, v *repoctx.VCS, opts ResolveOptions) (string, error) {
	if exp := strings.TrimSpace(opts.Explicit); exp != "" {
		if !repoctx.IsValidSemver(exp) {
			return "", fmt.Errorf("invalid version %q (expected semver with leading 'v', e.g. v0.5.0)", exp)
		}
		return exp, nil
	}

	target := opts.Target
	if target == "" {
		target = "all"
	}
	current := Current(ctx, root, v)
	highestTag := repoctx.HighestTagVersion(ctx, v)
	clVer := changelog.LatestVersion(root)
	hasPrepared := clVer != "" && (highestTag == "" || repoctx.CompareSemver(clVer, highestTag) > 0)

	switch opts.Mode {
	case ModeExisting:
		return current, nil

	case ModeNext:
		if opts.Bump != "" {
			nextVer, resolvedBump, reason, err := Next(ctx, root, v, opts.Bump, opts.FromRef)
			if err != nil {
				return "", err
			}
			fmt.Printf("Version bump (%s — %s): %s -> %s\n", resolvedBump, reason, current, nextVer)
			return nextVer, nil
		}
		// Keep an already-prepared untagged CHANGELOG.md version for lockstep prepare runs.
		if target == "all" && hasPrepared {
			if opts.Auto || opts.DryRun || !repoctx.IsInteractiveTTY() {
				return clVer, nil
			}
			prompt := fmt.Sprintf("Target version [%s] (already in CHANGELOG.md; Enter to keep, or patch/minor/major/vX.Y.Z): ", clVer)
			return repoctx.PromptVersion(os.Stdin, os.Stdout, prompt, clVer, current)
		}
		nextVer, resolvedBump, reason, err := Next(ctx, root, v, "auto", opts.FromRef)
		if err != nil {
			return "", err
		}
		if opts.Auto || opts.DryRun || !repoctx.IsInteractiveTTY() {
			fmt.Printf("Auto-inferred version (%s — %s): %s -> %s\n", resolvedBump, reason, current, nextVer)
			return nextVer, nil
		}
		prompt := fmt.Sprintf("Target version [%s] (auto %s — %s; or patch/minor/major/vX.Y.Z): ", nextVer, resolvedBump, reason)
		return repoctx.PromptVersion(os.Stdin, os.Stdout, prompt, nextVer, current)

	case ModePublish:
		if opts.Auto || opts.Resume || !repoctx.IsInteractiveTTY() {
			return current, nil
		}
		if hasPrepared || !isVersionTagged(ctx, v, target, current) {
			prompt := fmt.Sprintf("Release version [%s] (or patch/minor/major/vX.Y.Z): ", current)
			return repoctx.PromptVersion(os.Stdin, os.Stdout, prompt, current, current)
		}
		nextVer, resolvedBump, reason, err := Next(ctx, root, v, "auto", opts.FromRef)
		if err != nil {
			return "", err
		}
		prompt := fmt.Sprintf("Latest version %s is already tagged. Target version [%s] (auto %s — %s; or patch/minor/major/vX.Y.Z): ", current, nextVer, resolvedBump, reason)
		return repoctx.PromptVersion(os.Stdin, os.Stdout, prompt, nextVer, current)

	default:
		return current, nil
	}
}

func isVersionTagged(ctx context.Context, v *repoctx.VCS, target, ver string) bool {
	tags, err := repoctx.TargetAllTags(target, ver)
	if err != nil {
		return false
	}
	for _, t := range tags {
		if v.TagExistsLocal(ctx, t) {
			return true
		}
	}
	return false
}

// Show prints the active derived version, auto-inferred next version, CHANGELOG.md
// heading, and latest local tags across all five modules.
func Show(ctx context.Context, root string, v *repoctx.VCS, w io.Writer) error {
	current := Current(ctx, root, v)
	clVer := changelog.LatestVersion(root)
	if clVer == "" {
		clVer = "(none)"
	}
	nextStr := "(unavailable)"
	if nextVer, bump, reason, err := Next(ctx, root, v, "auto", ""); err == nil {
		nextStr = fmt.Sprintf("%s (%s — %s)", nextVer, bump, reason)
	}
	_, _ = fmt.Fprintf(w, "%-16s %s\n", "Current version:", current)
	_, _ = fmt.Fprintf(w, "%-16s %s\n", "Next (auto):", nextStr)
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

// LocalGoModPaths lists the unpublished local go.mod files that track published
// module versions via require + local replace directives.
var LocalGoModPaths = []string{
	"examples/go.mod",
	"conformance/go.mod",
	"samples/go.mod",
}

// SyncLocalGoMods updates module version references across examples/go.mod,
// conformance/go.mod, and samples/go.mod scoped to target ("all", "ap2", or "ucp").
func SyncLocalGoMods(root, target, ver string) error {
	if err := repoctx.ValidateTarget(target); err != nil {
		return err
	}
	if !repoctx.IsValidSemver(ver) {
		return fmt.Errorf("invalid version %q (expected semver with leading 'v', e.g. v0.5.0)", ver)
	}
	syncAP2 := target == "all" || target == "ap2"
	syncUCP := target == "all" || target == "ucp"

	for _, relPath := range LocalGoModPaths {
		if err := rewriteFile(root, relPath, ver, func(s string) string {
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
		}); err != nil {
			return err
		}
	}
	return nil
}

// Sync updates module version references across READMEs, consumer go.mod files
// (examples, conformance, samples), public marketing sites, and SECURITY.md,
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
		if err := rewriteFile(root, "sites/ap2/index.html", ver, func(s string) string {
			s = reAP2At.ReplaceAllString(s, repoctx.AP2Module+"@"+ver)
			return reAP2OtelAt.ReplaceAllString(s, repoctx.AP2OtelModule+"@"+ver)
		}); err != nil {
			return err
		}
		if err := rewriteFile(root, "sites/ap2/script.js", ver, func(s string) string {
			s = reAP2At.ReplaceAllString(s, repoctx.AP2Module+"@"+ver)
			return reAP2OtelAt.ReplaceAllString(s, repoctx.AP2OtelModule+"@"+ver)
		}); err != nil {
			return err
		}
	}

	if syncUCP {
		mcpSDKVer, err := readRequiredDep(root, "ucp/go.mod", "github.com/modelcontextprotocol/go-sdk")
		if err != nil {
			return err
		}
		connectRPCVer, err := readRequiredDep(root, "connect/go.mod", "connectrpc.com/connect")
		if err != nil {
			return err
		}
		protobufVer, err := readRequiredDep(root, "connect/go.mod", "google.golang.org/protobuf")
		if err != nil {
			return err
		}

		if err := rewriteFile(root, "ucp/README.md", ver, func(s string) string {
			s = reUCPAt.ReplaceAllString(s, repoctx.UCPModule+"@"+ver)
			if target == "all" {
				s = reAP2Space.ReplaceAllString(s, repoctx.AP2Module+" "+ver)
			}
			s = reMCPSDKSpace.ReplaceAllString(s, "github.com/modelcontextprotocol/go-sdk "+mcpSDKVer)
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
			s = reConnectRPCSpace.ReplaceAllString(s, "connectrpc.com/connect "+connectRPCVer)
			s = reProtobufSpace.ReplaceAllString(s, "google.golang.org/protobuf "+protobufVer)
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
		if err := rewriteFile(root, "sites/ucp/index.html", ver, func(s string) string {
			s = reUCPAt.ReplaceAllString(s, repoctx.UCPModule+"@"+ver)
			s = reUCPOtelAt.ReplaceAllString(s, repoctx.UCPOtelModule+"@"+ver)
			return reConnectAt.ReplaceAllString(s, repoctx.ConnectModule+"@"+ver)
		}); err != nil {
			return err
		}
		if err := rewriteFile(root, "sites/ucp/script.js", ver, func(s string) string {
			s = reUCPAt.ReplaceAllString(s, repoctx.UCPModule+"@"+ver)
			s = reUCPOtelAt.ReplaceAllString(s, repoctx.UCPOtelModule+"@"+ver)
			return reConnectAt.ReplaceAllString(s, repoctx.ConnectModule+"@"+ver)
		}); err != nil {
			return err
		}
		if err := rewriteFile(root, "ucp/transport/mcp/protocol.go", ver, func(s string) string {
			return reMCPSDKImplVer.ReplaceAllString(s, fmt.Sprintf(`${1}%q`, verNoV))
		}); err != nil {
			return err
		}
	}

	if err := syncSecurityPolicy(root, target, ver, syncAP2, syncUCP); err != nil {
		return err
	}

	return SyncLocalGoMods(root, target, ver)
}

func readRequiredDep(root, goModRel, dep string) (string, error) {
	goModPath := filepath.Join(root, filepath.FromSlash(goModRel))
	ver, err := repoctx.ReadGoModRequire(goModPath, dep)
	if err != nil {
		return "", fmt.Errorf("failed to read %s require for %s: %w", goModRel, dep, err)
	}
	if ver == "" {
		return "", fmt.Errorf("%s is missing required dependency %s", goModRel, dep)
	}
	return ver, nil
}

func syncSecurityPolicy(root, target, ver string, syncAP2, syncUCP bool) error {
	minorSeries := "v" + repoctx.SemverMajorMinor(ver) + ".x"
	quotedSeries := "`" + minorSeries + "`"
	return rewriteFile(root, "SECURITY.md", minorSeries, func(s string) string {
		lines := strings.Split(s, "\n")
		var rowSeries []string
		for i, line := range lines {
			switch {
			case strings.HasPrefix(line, "| `ap2` | `ap2.abcubed3.dev` |"),
				strings.HasPrefix(line, "| `otel/ap2` | `ap2.abcubed3.dev/otel` |"):
				if syncAP2 {
					line = reMinorSeries.ReplaceAllString(line, quotedSeries)
				}
				if m := reMinorSeries.FindString(line); m != "" {
					rowSeries = append(rowSeries, m)
				}
			case strings.HasPrefix(line, "| `ucp` | `ucp.abcubed3.dev` |"),
				strings.HasPrefix(line, "| `otel/ucp` | `ucp.abcubed3.dev/otel` |"),
				strings.HasPrefix(line, "| `connect` | `ucp.abcubed3.dev/connect` |"):
				if syncUCP {
					line = reMinorSeries.ReplaceAllString(line, quotedSeries)
				}
				if m := reMinorSeries.FindString(line); m != "" {
					rowSeries = append(rowSeries, m)
				}
			}
			lines[i] = line
		}

		updated := strings.Join(lines, "\n")
		if target == "all" {
			updated = reActiveLine.ReplaceAllString(updated, "the active "+quotedSeries+" line")
		} else if len(rowSeries) == 5 && allEqual(rowSeries) {
			updated = reActiveLine.ReplaceAllString(updated, "the active "+rowSeries[0]+" line")
		}
		return updated
	})
}

func allEqual(items []string) bool {
	if len(items) == 0 {
		return false
	}
	for _, item := range items[1:] {
		if item != items[0] {
			return false
		}
	}
	return true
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
