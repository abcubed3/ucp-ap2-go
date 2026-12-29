// Package repoctx provides shared repository metadata, semver helpers,
// go.mod inspection, subprocess execution, and Jujutsu/Git VCS operations
// for the ucp-ap2-go repository tooling CLI.
package repoctx

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Published Go module import paths.
const (
	AP2Module     = "ap2.abcubed3.dev"
	AP2OtelModule = "ap2.abcubed3.dev/otel"
	UCPModule     = "ucp.abcubed3.dev"
	UCPOtelModule = "ucp.abcubed3.dev/otel"
	ConnectModule = "ucp.abcubed3.dev/connect"

	// PinnedGoreleaseVersion is the recommended gorelease version when missing.
	PinnedGoreleaseVersion = "v0.0.0-20261221221335-b60be12c2001"
	// DefaultGoProxy is the public Go module proxy used for indexing checks and smoke tests.
	DefaultGoProxy = "https://proxy.golang.org"
)

// ModuleInfo describes a published module in the workspace.
type ModuleInfo struct {
	Dir        string
	ImportPath string
}

// AllModules lists all five published Go modules in topological order.
var AllModules = []ModuleInfo{
	{Dir: "ap2", ImportPath: AP2Module},
	{Dir: "ucp", ImportPath: UCPModule},
	{Dir: "otel/ap2", ImportPath: AP2OtelModule},
	{Dir: "otel/ucp", ImportPath: UCPOtelModule},
	{Dir: "connect", ImportPath: ConnectModule},
}

// ModulePath returns the canonical Go import path for a module directory.
func ModulePath(dir string) (string, error) {
	for _, m := range AllModules {
		if m.Dir == dir {
			return m.ImportPath, nil
		}
	}
	return "", fmt.Errorf("unknown module %q", dir)
}

// ValidateTarget checks that target is one of "all", "ap2", or "ucp".
func ValidateTarget(target string) error {
	switch target {
	case "all", "ap2", "ucp":
		return nil
	default:
		return fmt.Errorf("invalid target %q (expected all, ap2, or ucp)", target)
	}
}

// TargetModules returns the module directories belonging to target.
func TargetModules(target string) ([]string, error) {
	switch target {
	case "all":
		return []string{"ap2", "ucp", "otel/ap2", "otel/ucp", "connect"}, nil
	case "ap2":
		return []string{"ap2", "otel/ap2"}, nil
	case "ucp":
		return []string{"ucp", "otel/ucp", "connect"}, nil
	default:
		return nil, fmt.Errorf("invalid target %q (expected all, ap2, or ucp)", target)
	}
}

// TargetAllTags returns all VCS tags associated with target at version
// (including the root umbrella tag when target is "all").
func TargetAllTags(target, version string) ([]string, error) {
	switch target {
	case "all":
		return []string{
			"ap2/" + version,
			"ucp/" + version,
			"otel/ap2/" + version,
			"otel/ucp/" + version,
			"connect/" + version,
			version,
		}, nil
	case "ap2":
		return []string{"ap2/" + version, "otel/ap2/" + version}, nil
	case "ucp":
		return []string{"ucp/" + version, "otel/ucp/" + version, "connect/" + version}, nil
	default:
		return nil, fmt.Errorf("invalid target %q (expected all, ap2, or ucp)", target)
	}
}

var semverRe = regexp.MustCompile(`^v([0-9]+)\.([0-9]+)\.([0-9]+)(-[0-9A-Za-z.-]+)?$`)

// IsValidSemver reports whether s is a valid v-prefixed semantic version.
func IsValidSemver(s string) bool {
	return semverRe.MatchString(s)
}

// ParsedSemver holds the numeric and prerelease components of a tag or version.
type ParsedSemver struct {
	Major      int
	Minor      int
	Patch      int
	Prerelease string
}

// ParseSemver parses a v-prefixed semver string or tag suffix (e.g. "ap2/v0.4.0").
func ParseSemver(tagOrVer string) (ParsedSemver, bool) {
	ver := tagOrVer
	if idx := strings.LastIndex(ver, "/"); idx >= 0 {
		ver = ver[idx+1:]
	}
	m := semverRe.FindStringSubmatch(ver)
	if m == nil {
		return ParsedSemver{}, false
	}
	maj, _ := strconv.Atoi(m[1])
	minV, _ := strconv.Atoi(m[2])
	pat, _ := strconv.Atoi(m[3])
	pre := strings.TrimPrefix(m[4], "-")
	return ParsedSemver{
		Major:      maj,
		Minor:      minV,
		Patch:      pat,
		Prerelease: pre,
	}, true
}

// CompareSemver compares two v-prefixed semver strings (or tags).
// It returns -1 if a < b, 0 if equal, and +1 if a > b.
func CompareSemver(a, b string) int {
	pa, okA := ParseSemver(a)
	pb, okB := ParseSemver(b)
	switch {
	case okA && !okB:
		return 1
	case !okA && okB:
		return -1
	case !okA && !okB:
		return strings.Compare(a, b)
	}
	if pa.Major != pb.Major {
		return cmpInt(pa.Major, pb.Major)
	}
	if pa.Minor != pb.Minor {
		return cmpInt(pa.Minor, pb.Minor)
	}
	if pa.Patch != pb.Patch {
		return cmpInt(pa.Patch, pb.Patch)
	}
	if pa.Prerelease == pb.Prerelease {
		return 0
	}
	if pa.Prerelease == "" {
		return 1
	}
	if pb.Prerelease == "" {
		return -1
	}
	return strings.Compare(pa.Prerelease, pb.Prerelease)
}

func cmpInt(a, b int) int {
	if a < b {
		return -1
	}
	if a > b {
		return 1
	}
	return 0
}

// SortTagsDesc returns a copy of tags sorted in descending semver order.
func SortTagsDesc(tags []string) []string {
	out := slices.Clone(tags)
	slices.SortStableFunc(out, func(a, b string) int {
		if c := CompareSemver(b, a); c != 0 {
			return c
		}
		return strings.Compare(b, a)
	})
	return out
}

// MaxSemver returns the higher of two semver strings, ignoring empty inputs.
func MaxSemver(a, b string) string {
	if b == "" {
		return a
	}
	if a == "" {
		return b
	}
	if CompareSemver(b, a) > 0 {
		return b
	}
	return a
}

// BumpSemver bumps a valid v-prefixed semver by "patch", "minor", or "major".
func BumpSemver(current, bump string) (string, error) {
	p, ok := ParseSemver(current)
	if !ok {
		return "", fmt.Errorf("invalid current version %q (expected semver with leading 'v')", current)
	}
	switch bump {
	case "patch":
		return fmt.Sprintf("v%d.%d.%d", p.Major, p.Minor, p.Patch+1), nil
	case "minor":
		return fmt.Sprintf("v%d.%d.0", p.Major, p.Minor+1), nil
	case "major":
		return fmt.Sprintf("v%d.0.0", p.Major+1), nil
	default:
		return "", fmt.Errorf("invalid bump %q (expected patch, minor, or major)", bump)
	}
}

// SemverMajor returns the major version number string (without "v").
func SemverMajor(ver string) string {
	p, ok := ParseSemver(ver)
	if !ok {
		return ""
	}
	return strconv.Itoa(p.Major)
}

// SemverMajorMinor returns "MAJOR.MINOR" (without "v").
func SemverMajorMinor(ver string) string {
	p, ok := ParseSemver(ver)
	if !ok {
		return ""
	}
	return fmt.Sprintf("%d.%d", p.Major, p.Minor)
}

// FindRoot locates the repository root using jj, git, or walking up to go.work.
func FindRoot() (string, error) {
	if out, err := Output(context.Background(), "", nil, "jj", "--no-pager", "root"); err == nil {
		if r := strings.TrimSpace(out); r != "" {
			return r, nil
		}
	}
	if out, err := Output(context.Background(), "", nil, "git", "rev-parse", "--show-toplevel"); err == nil {
		if r := strings.TrimSpace(out); r != "" {
			return r, nil
		}
	}
	dir, err := os.Getwd()
	if err != nil {
		return "", err
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.work")); err == nil {
			return dir, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", errors.New("could not determine repository root (go.work not found)")
		}
		dir = parent
	}
}

// ReadGoVersion reads the Go version directive from go.work, defaulting to "1.27".
func ReadGoVersion(root string) string {
	data, err := os.ReadFile(filepath.Join(root, "go.work")) //nolint:gosec // repo-relative path
	if err != nil {
		return "1.27"
	}
	for line := range strings.SplitSeq(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] == "go" {
			return fields[1]
		}
	}
	return "1.27"
}

// IsInteractiveTTY reports whether stdin is connected to an interactive terminal.
func IsInteractiveTTY() bool {
	info, err := os.Stdin.Stat()
	if err != nil {
		return false
	}
	return info.Mode()&os.ModeCharDevice != 0
}

// PromptVersion prompts the user for a target semver, accepting Enter (defaultVer),
// "patch"/"minor"/"major" (bumped from baseVer), or an explicit v-prefixed semver.
func PromptVersion(r io.Reader, w io.Writer, promptText, defaultVer, baseVer string) (string, error) {
	scanner := bufio.NewScanner(r)
	for {
		_, _ = fmt.Fprint(w, promptText)
		if !scanner.Scan() {
			if err := scanner.Err(); err != nil {
				return "", err
			}
			return "", errors.New("version prompt aborted (EOF)")
		}
		ans := strings.TrimSpace(scanner.Text())
		switch ans {
		case "":
			if IsValidSemver(defaultVer) {
				return defaultVer, nil
			}
			_, _ = fmt.Fprintf(w, "No valid default version (%q); enter patch, minor, major, or vX.Y.Z.\n", defaultVer)
		case "patch", "minor", "major":
			next, err := BumpSemver(baseVer, ans)
			if err != nil {
				_, _ = fmt.Fprintf(w, "Error: %v\n", err)
				continue
			}
			return next, nil
		default:
			if IsValidSemver(ans) {
				return ans, nil
			}
			_, _ = fmt.Fprintf(w, "Invalid input %q; press Enter for %s, or enter patch, minor, major, or vX.Y.Z.\n", ans, defaultVer)
		}
	}
}

// ReadGoModModulePath extracts the module path from go.mod file contents.
func ReadGoModModulePath(data []byte) string {
	for line := range strings.SplitSeq(string(data), "\n") {
		if idx := strings.Index(line, "//"); idx >= 0 {
			line = line[:idx]
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] == "module" {
			return fields[1]
		}
	}
	return ""
}

// ReadGoModRequire returns the required version of dep in goModPath (ignoring replace lines).
func ReadGoModRequire(goModPath, dep string) (string, error) {
	data, err := os.ReadFile(goModPath) //nolint:gosec // repo-relative path
	if err != nil {
		return "", err
	}
	inRequire := false
	for line := range strings.SplitSeq(string(data), "\n") {
		if idx := strings.Index(line, "//"); idx >= 0 {
			line = line[:idx]
		}
		if strings.Contains(line, "=>") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if fields[0] == "require" && len(fields) >= 2 && fields[1] == "(" {
			inRequire = true
			continue
		}
		if inRequire && fields[0] == ")" {
			inRequire = false
			continue
		}
		if inRequire && len(fields) >= 2 && fields[0] == dep {
			return fields[1], nil
		}
		if !inRequire && len(fields) >= 3 && fields[0] == "require" && fields[1] == dep {
			return fields[2], nil
		}
	}
	return "", nil
}

// AssertGoModPins verifies that goModPath requires dep at expectedVer.
func AssertGoModPins(goModPath, dep, expectedVer string) error {
	got, err := ReadGoModRequire(goModPath, dep)
	if err != nil {
		return err
	}
	if got != expectedVer {
		return fmt.Errorf("%s must require %s %s (got %q)", goModPath, dep, expectedVer, got)
	}
	return nil
}

// GoBin returns the absolute path to the active Go binary (falling back to "go").
func GoBin(ctx context.Context) string {
	out, err := Output(ctx, "", nil, "go", "env", "GOROOT")
	if err == nil {
		candidate := filepath.Join(strings.TrimSpace(out), "bin", "go")
		if info, statErr := os.Stat(candidate); statErr == nil && !info.IsDir() {
			return candidate
		}
	}
	return "go"
}

// RunGoProxyURL returns GOPROXY_PUBLIC (without trailing slash) or DefaultGoProxy.
func RunGoProxyURL() string {
	raw := strings.TrimSpace(os.Getenv("GOPROXY_PUBLIC"))
	if raw == "" {
		raw = DefaultGoProxy
	}
	return strings.TrimRight(raw, "/")
}

// Run executes name with args in dir, streaming stdout and stderr.
func Run(ctx context.Context, dir string, env []string, name string, args ...string) error {
	cmd := exec.CommandContext(ctx, name, args...) //nolint:gosec // repo tooling executes trusted commands
	if dir != "" {
		cmd.Dir = dir
	}
	if env != nil {
		cmd.Env = env
	}
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Stdin = os.Stdin
	return cmd.Run()
}

// Output executes name with args in dir and returns combined stdout (stderr on error).
func Output(ctx context.Context, dir string, env []string, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...) //nolint:gosec // repo tooling executes trusted commands
	if dir != "" {
		cmd.Dir = dir
	}
	if env != nil {
		cmd.Env = env
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		errText := strings.TrimSpace(stderr.String())
		if errText == "" {
			return stdout.String(), err
		}
		return stdout.String(), fmt.Errorf("%w: %s", err, errText)
	}
	return stdout.String(), nil
}

// MergeEnv returns a copy of os.Environ() with overrides applied (empty value unsets).
func MergeEnv(overrides map[string]string) []string {
	m := make(map[string]string)
	for _, kv := range os.Environ() {
		if k, v, ok := strings.Cut(kv, "="); ok {
			m[k] = v
		}
	}
	for k, v := range overrides {
		m[k] = v
	}
	out := make([]string, 0, len(m))
	for k, v := range m {
		out = append(out, k+"="+v)
	}
	return out
}

// MergeEnvWithUnset returns os.Environ() with overrides applied and unsetKeys removed.
func MergeEnvWithUnset(overrides map[string]string, unsetKeys ...string) []string {
	m := make(map[string]string)
	for _, kv := range os.Environ() {
		if k, v, ok := strings.Cut(kv, "="); ok {
			m[k] = v
		}
	}
	for _, k := range unsetKeys {
		delete(m, k)
	}
	for k, v := range overrides {
		m[k] = v
	}
	out := make([]string, 0, len(m))
	for k, v := range m {
		out = append(out, k+"="+v)
	}
	return out
}

// VCS abstracts Jujutsu (jj) and Git operations for release and verification commands.
type VCS struct {
	Root          string
	UseJJ         bool
	Remote        string
	DefaultBranch string
}

// DetectVCS detects jj (when .jj/ and jj binary exist) or falls back to git.
// VCS_BACKEND=jj|git overrides automatic detection.
func DetectVCS(root string) (*VCS, error) {
	backend := strings.TrimSpace(os.Getenv("VCS_BACKEND"))
	remote := strings.TrimSpace(os.Getenv("RELEASE_REMOTE"))
	if remote == "" {
		remote = "origin"
	}
	defaultBranch := strings.TrimSpace(os.Getenv("DEFAULT_BRANCH"))
	if defaultBranch == "" {
		defaultBranch = "main"
	}

	var useJJ bool
	switch backend {
	case "":
		_, lookErr := exec.LookPath("jj")
		info, statErr := os.Stat(filepath.Join(root, ".jj"))
		useJJ = lookErr == nil && statErr == nil && info.IsDir()
	case "jj":
		if _, err := exec.LookPath("jj"); err != nil {
			return nil, errors.New("VCS_BACKEND=jj requested, but 'jj' is not installed on PATH")
		}
		if info, err := os.Stat(filepath.Join(root, ".jj")); err != nil || !info.IsDir() {
			return nil, fmt.Errorf("VCS_BACKEND=jj requested, but no .jj/ directory exists in %s", root)
		}
		useJJ = true
	case "git":
		useJJ = false
	default:
		return nil, fmt.Errorf("invalid VCS_BACKEND %q (expected 'jj' or 'git')", backend)
	}

	return &VCS{
		Root:          root,
		UseJJ:         useJJ,
		Remote:        remote,
		DefaultBranch: defaultBranch,
	}, nil
}

// TargetRev returns "@-" when jj's working copy is empty and undescribed, else "@".
func (v *VCS) TargetRev(ctx context.Context) (string, error) {
	if !v.UseJJ {
		return "HEAD", nil
	}
	out, err := Output(ctx, v.Root, nil, "jj", "--no-pager", "log", "--no-graph", "-r", "@", "-T", `if(empty && description == "", "empty")`)
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(out) == "empty" {
		return "@-", nil
	}
	return "@", nil
}

// AssertCleanTree fails if there are uncommitted working-copy changes.
func (v *VCS) AssertCleanTree(ctx context.Context) error {
	if v.UseJJ {
		out, err := Output(ctx, v.Root, nil, "jj", "--no-pager", "diff", "--summary")
		if err != nil {
			return err
		}
		if strings.TrimSpace(out) != "" {
			status, _ := Output(ctx, v.Root, nil, "jj", "--no-pager", "status")
			return fmt.Errorf("jj working copy is not clean; commit or abandon changes before releasing:\n%s", strings.TrimSpace(status))
		}
		return nil
	}
	out, err := Output(ctx, v.Root, nil, "git", "status", "--porcelain")
	if err != nil {
		return err
	}
	if strings.TrimSpace(out) != "" {
		return fmt.Errorf("git working tree is not clean; commit or stash changes before releasing:\n%s", strings.TrimSpace(out))
	}
	return nil
}

// PathsDirty reports whether any of the given repo-relative paths are modified or untracked.
func (v *VCS) PathsDirty(ctx context.Context, paths ...string) (bool, error) {
	if v.UseJJ {
		args := append([]string{"--no-pager", "diff", "--summary", "--"}, paths...)
		out, err := Output(ctx, v.Root, nil, "jj", args...)
		if err != nil {
			return false, err
		}
		return strings.TrimSpace(out) != "", nil
	}
	args := append([]string{"status", "--porcelain", "--"}, paths...)
	out, err := Output(ctx, v.Root, nil, "git", args...)
	if err != nil {
		return false, err
	}
	return strings.TrimSpace(out) != "", nil
}

// PathsStatus returns a short diff/status summary for the given paths.
func (v *VCS) PathsStatus(ctx context.Context, paths ...string) string {
	if v.UseJJ {
		args := append([]string{"--no-pager", "diff", "--summary", "--"}, paths...)
		out, _ := Output(ctx, v.Root, nil, "jj", args...)
		return strings.TrimSpace(out)
	}
	args := append([]string{"status", "--short", "--"}, paths...)
	out, _ := Output(ctx, v.Root, nil, "git", args...)
	return strings.TrimSpace(out)
}

// ListLocalTags returns local tags matching globPattern (e.g. "ap2/v*" or "v*"), sorted descending.
func (v *VCS) ListLocalTags(ctx context.Context, globPattern string) []string {
	var out string
	var err error
	if v.UseJJ {
		out, err = Output(ctx, v.Root, nil, "jj", "--no-pager", "tag", "list", "-T", `if(!remote, name ++ "\n")`, "glob:"+globPattern)
	} else {
		out, err = Output(ctx, v.Root, nil, "git", "tag", "-l", globPattern)
	}
	if err != nil {
		return nil
	}
	var tags []string
	for line := range strings.SplitSeq(out, "\n") {
		if t := strings.TrimSpace(line); t != "" {
			tags = append(tags, t)
		}
	}
	return SortTagsDesc(tags)
}

// LatestModTagVer returns the highest local tag version (without "<mod>/") for mod.
func (v *VCS) LatestModTagVer(ctx context.Context, mod string) string {
	tags := v.ListLocalTags(ctx, mod+"/v*")
	if len(tags) == 0 {
		return ""
	}
	return strings.TrimPrefix(tags[0], mod+"/")
}

// TagModulePath reads the module path from <mod>/go.mod at tag.
func (v *VCS) TagModulePath(ctx context.Context, tag, mod string) string {
	var out string
	var err error
	if v.UseJJ {
		out, err = Output(ctx, v.Root, nil, "jj", "--no-pager", "file", "show", "-r", tag, mod+"/go.mod")
	} else {
		out, err = Output(ctx, v.Root, nil, "git", "show", tag+":"+mod+"/go.mod")
	}
	if err != nil {
		return ""
	}
	return ReadGoModModulePath([]byte(out))
}

// TagExistsLocal reports whether tag exists locally.
func (v *VCS) TagExistsLocal(ctx context.Context, tag string) bool {
	if v.UseJJ {
		out, err := Output(ctx, v.Root, nil, "jj", "--no-pager", "tag", "list", "-T", `if(!remote, name ++ "\n")`, "exact:"+tag)
		return err == nil && strings.TrimSpace(out) != ""
	}
	_, err := Output(ctx, v.Root, nil, "git", "rev-parse", "-q", "--verify", "refs/tags/"+tag)
	return err == nil
}

// TagExistsRemote reports whether tag exists on v.Remote.
func (v *VCS) TagExistsRemote(ctx context.Context, tag string) (bool, error) {
	if v.UseJJ {
		if _, err := Output(ctx, v.Root, nil, "jj", "--no-pager", "git", "fetch", "--remote", "exact:"+v.Remote, "--tag", "exact:"+tag); err != nil {
			return false, fmt.Errorf("failed to query remote %q for tag %s: %w", v.Remote, tag, err)
		}
		tmpl := fmt.Sprintf(`if(remote == %q, name ++ "\n")`, v.Remote)
		out, err := Output(ctx, v.Root, nil, "jj", "--no-pager", "tag", "list", "--remote", "exact:"+v.Remote, "-T", tmpl, "exact:"+tag)
		if err != nil {
			return false, err
		}
		return strings.TrimSpace(out) != "", nil
	}
	_, err := Output(ctx, v.Root, nil, "git", "ls-remote", "--exit-code", "--tags", v.Remote, "refs/tags/"+tag)
	if err == nil {
		return true, nil
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) && exitErr.ExitCode() == 2 {
		return false, nil
	}
	return false, fmt.Errorf("failed to query remote %q for tag %s: %w", v.Remote, tag, err)
}

// AssertTagAbsent fails if tag exists locally or on v.Remote.
func (v *VCS) AssertTagAbsent(ctx context.Context, tag string) error {
	if v.TagExistsLocal(ctx, tag) {
		return fmt.Errorf("local tag %s already exists (never overwrite published Go module tags)", tag)
	}
	exists, err := v.TagExistsRemote(ctx, tag)
	if err != nil {
		return err
	}
	if exists {
		return fmt.Errorf("remote tag %s already exists on %s (never overwrite published Go module tags)", tag, v.Remote)
	}
	return nil
}

// AssertOnDefaultBranchAndPush ensures the current target commit matches DefaultBranch and pushes it.
func (v *VCS) AssertOnDefaultBranchAndPush(ctx context.Context) error {
	if v.UseJJ {
		targetRev, err := v.TargetRev(ctx)
		if err != nil {
			return err
		}
		targetID, err := Output(ctx, v.Root, nil, "jj", "--no-pager", "log", "--no-graph", "-r", targetRev, "-T", "commit_id")
		if err != nil {
			return err
		}
		targetID = strings.TrimSpace(targetID)
		mainID, _ := Output(ctx, v.Root, nil, "jj", "--no-pager", "log", "--no-graph", "-r", fmt.Sprintf("bookmarks(exact:%q)", v.DefaultBranch), "-T", "commit_id")
		mainID = strings.TrimSpace(mainID)
		if mainID == "" || targetID != mainID {
			return fmt.Errorf("target revision (%s = %s) does not match bookmark %q (%s); run 'jj --no-pager bookmark set %s -r %s' or use --pr-mode", targetRev, targetID, v.DefaultBranch, fallback(mainID, "missing"), v.DefaultBranch, targetRev)
		}
		return Run(ctx, v.Root, nil, "jj", "--no-pager", "git", "push", "--remote", "exact:"+v.Remote, "--bookmark", "exact:"+v.DefaultBranch)
	}

	branchOut, err := Output(ctx, v.Root, nil, "git", "symbolic-ref", "--quiet", "--short", "HEAD")
	branch := strings.TrimSpace(branchOut)
	if err != nil || branch != v.DefaultBranch {
		headSHA, _ := Output(ctx, v.Root, nil, "git", "rev-parse", "HEAD")
		_, _ = Output(ctx, v.Root, nil, "git", "fetch", v.Remote, v.DefaultBranch)
		remoteSHA, _ := Output(ctx, v.Root, nil, "git", "rev-parse", v.Remote+"/"+v.DefaultBranch)
		if branch == "" && strings.TrimSpace(remoteSHA) != "" && strings.TrimSpace(headSHA) == strings.TrimSpace(remoteSHA) {
			return nil
		}
		return fmt.Errorf("direct release requires branch %q (current: %q); pass --pr-mode for branch-protected repos", v.DefaultBranch, fallback(branch, "detached HEAD"))
	}
	return Run(ctx, v.Root, nil, "git", "push", v.Remote, "HEAD:"+v.DefaultBranch)
}

// CommitAndPushMain commits dirty paths directly onto DefaultBranch and pushes before tagging.
func (v *VCS) CommitAndPushMain(ctx context.Context, msg string, paths ...string) error {
	dirty, err := v.PathsDirty(ctx, paths...)
	if err != nil {
		return err
	}
	if !dirty {
		fmt.Printf("No pin changes needed; verifying %s is pushed.\n", v.DefaultBranch)
		return v.AssertOnDefaultBranchAndPush(ctx)
	}
	if v.UseJJ {
		descOut, err := Output(ctx, v.Root, nil, "jj", "--no-pager", "log", "--no-graph", "-r", "@", "-T", `if(description != "", "described")`)
		if err != nil {
			return err
		}
		if strings.TrimSpace(descOut) == "described" {
			if err := Run(ctx, v.Root, nil, "jj", "--no-pager", "new"); err != nil {
				return err
			}
		}
		commitArgs := append([]string{"--no-pager", "commit", "-m", msg}, paths...)
		if err := Run(ctx, v.Root, nil, "jj", commitArgs...); err != nil {
			return err
		}
		if err := Run(ctx, v.Root, nil, "jj", "--no-pager", "bookmark", "set", v.DefaultBranch, "-r", "@-"); err != nil {
			return err
		}
		return Run(ctx, v.Root, nil, "jj", "--no-pager", "git", "push", "--remote", "exact:"+v.Remote, "--bookmark", "exact:"+v.DefaultBranch)
	}
	addArgs := append([]string{"add"}, paths...)
	if err := Run(ctx, v.Root, nil, "git", addArgs...); err != nil {
		return err
	}
	if err := Run(ctx, v.Root, nil, "git", "commit", "-m", msg); err != nil {
		return err
	}
	return Run(ctx, v.Root, nil, "git", "push", v.Remote, "HEAD:"+v.DefaultBranch)
}

// CommitFiles commits the specified dirty paths locally (without pushing).
func (v *VCS) CommitFiles(ctx context.Context, msg string, paths ...string) (bool, error) {
	dirty, err := v.PathsDirty(ctx, paths...)
	if err != nil {
		return false, err
	}
	if !dirty {
		return false, nil
	}
	if v.UseJJ {
		args := append([]string{"--no-pager", "commit", "-m", msg}, paths...)
		if err := Run(ctx, v.Root, nil, "jj", args...); err != nil {
			return false, err
		}
		return true, nil
	}
	addArgs := append([]string{"add"}, paths...)
	if err := Run(ctx, v.Root, nil, "git", addArgs...); err != nil {
		return false, err
	}
	if err := Run(ctx, v.Root, nil, "git", "commit", "-m", msg); err != nil {
		return false, err
	}
	return true, nil
}

// PreparePRBranch prepares a non-protected branch/revision for PR-gated commits.
func (v *VCS) PreparePRBranch(ctx context.Context, branch string) error {
	if v.isProtectedBranch(branch) {
		return fmt.Errorf("refusing to use protected branch %q as a release PR branch", branch)
	}
	if v.UseJJ {
		descOut, err := Output(ctx, v.Root, nil, "jj", "--no-pager", "log", "--no-graph", "-r", "@", "-T", `if(description != "", "described")`)
		if err != nil {
			return err
		}
		if strings.TrimSpace(descOut) == "described" {
			return Run(ctx, v.Root, nil, "jj", "--no-pager", "new")
		}
		return nil
	}
	return Run(ctx, v.Root, nil, "git", "checkout", "-B", branch)
}

// CommitPRPaths commits paths on a PR branch and moves the jj bookmark.
// It returns true when a new commit was created.
func (v *VCS) CommitPRPaths(ctx context.Context, branch, msg string, paths ...string) (bool, error) {
	dirty, err := v.PathsDirty(ctx, paths...)
	if err != nil {
		return false, err
	}
	if dirty {
		if v.UseJJ {
			args := append([]string{"--no-pager", "commit", "-m", msg}, paths...)
			if err := Run(ctx, v.Root, nil, "jj", args...); err != nil {
				return false, err
			}
			if err := Run(ctx, v.Root, nil, "jj", "--no-pager", "bookmark", "set", branch, "-r", "@-"); err != nil {
				return false, err
			}
			return true, nil
		}
		addArgs := append([]string{"add"}, paths...)
		if err := Run(ctx, v.Root, nil, "git", addArgs...); err != nil {
			return false, err
		}
		if err := Run(ctx, v.Root, nil, "git", "commit", "-m", msg); err != nil {
			return false, err
		}
		return true, nil
	}
	if v.UseJJ {
		rev, err := v.TargetRev(ctx)
		if err != nil {
			return false, err
		}
		if err := Run(ctx, v.Root, nil, "jj", "--no-pager", "bookmark", "set", branch, "-r", rev); err != nil {
			return false, err
		}
	}
	return false, nil
}

// PushPRBranch pushes a non-protected PR branch/bookmark to v.Remote.
func (v *VCS) PushPRBranch(ctx context.Context, branch string) error {
	if v.isProtectedBranch(branch) {
		return fmt.Errorf("refusing to push commits directly to protected branch %q", branch)
	}
	if v.UseJJ {
		return Run(ctx, v.Root, nil, "jj", "--no-pager", "git", "push", "--remote", "exact:"+v.Remote, "--bookmark", "exact:"+branch)
	}
	return Run(ctx, v.Root, nil, "git", "push", "-u", v.Remote, branch)
}

// CheckoutMergedCommit fetches and checks out sha after a PR merges.
func (v *VCS) CheckoutMergedCommit(ctx context.Context, sha string) error {
	if v.UseJJ {
		if err := Run(ctx, v.Root, nil, "jj", "--no-pager", "git", "fetch", "--remote", "exact:"+v.Remote); err != nil {
			return err
		}
		return Run(ctx, v.Root, nil, "jj", "--no-pager", "new", sha)
	}
	if err := Run(ctx, v.Root, nil, "git", "fetch", v.Remote, v.DefaultBranch); err != nil {
		return err
	}
	return Run(ctx, v.Root, nil, "git", "checkout", sha)
}

// CreateAndPushTags creates tags on TargetRev and pushes them together to v.Remote.
func (v *VCS) CreateAndPushTags(ctx context.Context, tags ...string) error {
	if v.UseJJ {
		targetRev, err := v.TargetRev(ctx)
		if err != nil {
			return err
		}
		pushArgs := []string{"--no-pager", "git", "push", "--remote", "exact:" + v.Remote}
		for _, tag := range tags {
			if err := Run(ctx, v.Root, nil, "jj", "--no-pager", "tag", "set", tag, "-r", targetRev); err != nil {
				return err
			}
			fmt.Printf("Created tag %s at %s\n", tag, targetRev)
			pushArgs = append(pushArgs, "--tag", "exact:"+tag)
		}
		return Run(ctx, v.Root, nil, "jj", pushArgs...)
	}
	for _, tag := range tags {
		if err := Run(ctx, v.Root, nil, "git", "tag", "-a", tag, "-m", tag); err != nil {
			return err
		}
		fmt.Printf("Created annotated tag %s\n", tag)
	}
	pushArgs := append([]string{"push", v.Remote}, tags...)
	return Run(ctx, v.Root, nil, "git", pushArgs...)
}

// SetTags creates tags on rev (auto-detected if empty) and optionally pushes them.
func (v *VCS) SetTags(ctx context.Context, rev string, push bool, tags ...string) error {
	targetRev := rev
	if targetRev == "" {
		var err error
		targetRev, err = v.TargetRev(ctx)
		if err != nil {
			return err
		}
	}
	for _, tag := range tags {
		if v.TagExistsLocal(ctx, tag) {
			return fmt.Errorf("local tag %s already exists (never overwrite published Go module tags)", tag)
		}
		if push {
			exists, err := v.TagExistsRemote(ctx, tag)
			if err != nil {
				return err
			}
			if exists {
				return fmt.Errorf("remote tag %s already exists on %s", tag, v.Remote)
			}
		}
	}

	var pushArgs []string
	for _, tag := range tags {
		if v.UseJJ {
			if err := Run(ctx, v.Root, nil, "jj", "--no-pager", "tag", "set", tag, "-r", targetRev); err != nil {
				return err
			}
			fmt.Printf("Created tag %s at %s\n", tag, targetRev)
			pushArgs = append(pushArgs, "--tag", "exact:"+tag)
			if push {
				if err := Run(ctx, v.Root, nil, "jj", "--no-pager", "git", "push", "--remote", "exact:"+v.Remote, "--tag", "exact:"+tag); err != nil {
					return err
				}
			}
		} else {
			if err := Run(ctx, v.Root, nil, "git", "tag", "-a", tag, "-m", tag, targetRev); err != nil {
				return err
			}
			fmt.Printf("Created annotated tag %s at %s\n", tag, targetRev)
			pushArgs = append(pushArgs, tag)
			if push {
				if err := Run(ctx, v.Root, nil, "git", "push", v.Remote, tag); err != nil {
					return err
				}
			}
		}
	}
	if !push {
		if v.UseJJ {
			fmt.Printf("Push when ready with: jj --no-pager git push --remote %s %s\n", v.Remote, strings.Join(pushArgs, " "))
		} else {
			fmt.Printf("Push when ready with: git push %s %s\n", v.Remote, strings.Join(pushArgs, " "))
		}
	}
	return nil
}

// HighestTagVersion returns the highest valid semver tag across root and all five modules.
func HighestTagVersion(ctx context.Context, v *VCS) string {
	best := ""
	for _, t := range v.ListLocalTags(ctx, "v*") {
		if IsValidSemver(t) {
			best = MaxSemver(best, t)
		}
	}
	for _, m := range AllModules {
		if ver := v.LatestModTagVer(ctx, m.Dir); IsValidSemver(ver) {
			best = MaxSemver(best, ver)
		}
	}
	return best
}

// CommitEntry represents a single VCS commit's short SHA, subject, and full body.
type CommitEntry struct {
	ShortSHA string
	Subject  string
	Body     string
}

// LogCommits returns commits since fromRef (or latest reachable tag), excluding merges and root.
func (v *VCS) LogCommits(ctx context.Context, fromRef string) ([]CommitEntry, error) {
	headRev, err := v.TargetRev(ctx)
	if err != nil {
		return nil, err
	}
	var out string
	if v.UseJJ {
		var revRange string
		if fromRef != "" {
			if _, checkErr := Output(ctx, v.Root, nil, "jj", "--no-pager", "log", "--no-graph", "-r", fmt.Sprintf("%q", fromRef), "-T", "commit_id"); checkErr == nil {
				revRange = fmt.Sprintf("%q..%s", fromRef, headRev)
			} else {
				revRange = fmt.Sprintf("(%s)..%s", fromRef, headRev)
			}
		} else {
			revRange = fmt.Sprintf("(heads(::%s & tags()))..%s", headRev, headRev)
		}
		revset := fmt.Sprintf("(%s) & ~merges() & ~root()", revRange)
		tmpl := `if(description.first_line() != "", commit_id.short(7) ++ "\x1f" ++ description.first_line() ++ "\x1f" ++ description ++ "\x1e")`
		out, err = Output(ctx, v.Root, nil, "jj", "--no-pager", "log", "--no-graph", "-r", revset, "-T", tmpl)
	} else {
		revRange := headRev
		if fromRef != "" {
			revRange = fromRef + ".." + headRev
		} else if tagOut, tagErr := Output(ctx, v.Root, nil, "git", "describe", "--tags", "--abbrev=0", headRev); tagErr == nil {
			if t := strings.TrimSpace(tagOut); t != "" {
				revRange = t + ".." + headRev
			}
		}
		out, err = Output(ctx, v.Root, nil, "git", "log", "--no-merges", "--format=%h%x1f%s%x1f%B%x1e", revRange)
	}
	if err != nil {
		return nil, err
	}
	return ParseCommitEntries(out), nil
}

// ParseCommitEntries parses unit/record-separated commit log output into CommitEntry slices.
func ParseCommitEntries(raw string) []CommitEntry {
	var entries []CommitEntry
	for rec := range strings.SplitSeq(raw, "\x1e") {
		rec = strings.TrimLeft(rec, "\r\n")
		if rec == "" {
			continue
		}
		parts := strings.SplitN(rec, "\x1f", 3)
		if len(parts) < 2 {
			continue
		}
		sha := strings.TrimSpace(parts[0])
		subj := strings.TrimSpace(parts[1])
		body := ""
		if len(parts) == 3 {
			body = strings.TrimSpace(parts[2])
		}
		if subj == "" {
			continue
		}
		entries = append(entries, CommitEntry{
			ShortSHA: sha,
			Subject:  subj,
			Body:     body,
		})
	}
	return entries
}

// LogSubjects returns commit subject lines with short SHA since fromRef (or latest reachable tag).
func (v *VCS) LogSubjects(ctx context.Context, fromRef string) ([]string, error) {
	commits, err := v.LogCommits(ctx, fromRef)
	if err != nil {
		return nil, err
	}
	lines := make([]string, 0, len(commits))
	for _, c := range commits {
		lines = append(lines, fmt.Sprintf("%s (%s)", c.Subject, c.ShortSHA))
	}
	return lines, nil
}

func (v *VCS) isProtectedBranch(branch string) bool {
	return branch == v.DefaultBranch || branch == "main" || branch == "master"
}

func fallback(s, def string) string {
	if s == "" {
		return def
	}
	return s
}
