// Package release implements the 3-wave grouped Go module release engine,
// pre-release preparation, tagging, proxy polling, external smoke tests, and
// umbrella GitHub Release publishing for ucp-ap2-go.
package release

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/abcubed3/ucp-ap2-go/tools/internal/changelog"
	"github.com/abcubed3/ucp-ap2-go/tools/internal/check"
	"github.com/abcubed3/ucp-ap2-go/tools/internal/repoctx"
	"github.com/abcubed3/ucp-ap2-go/tools/internal/version"
)

// Options configures release commands.
type Options struct {
	Target        string
	Version       string
	Bump          string
	Auto          bool
	Commit        bool
	DryRun        bool
	PRMode        bool
	NoWaitPR      bool
	PinOnly       bool
	TagOnly       bool
	Branch        string
	PushBranch    bool
	Resume        bool
	GitHubRelease bool
	Draft         bool
	Prerelease    bool
	SkipPreflight bool
	SkipSmoke     bool
}

type engine struct {
	root       string
	vcs        *repoctx.VCS
	opts       Options
	ver        string
	ap2DepVer  string
	targetTags []string
	proxyURL   string
	goVersion  string
	goBin      string
	pollMax    int
	pollWait   time.Duration
	prPollMax  int
	prPollWait time.Duration
	httpClient *http.Client
	runCmd     func(ctx context.Context, dir string, env []string, name string, args ...string) error
	outputCmd  func(ctx context.Context, dir string, env []string, name string, args ...string) (string, error)
	checkGH    func(ctx context.Context) error
}

// errPRWavePending signals that a wave pin PR was opened in --no-wait-pr mode
// and the pipeline should exit cleanly until the PR merges and triggers --resume.
var errPRWavePending = errors.New("wave pull request opened; awaiting merge")

const wavePRMetaPrefix = "<!-- ucp-ap2-release-meta: "
const wavePRMetaSuffix = " -->"

var (
	waveBranchRe = regexp.MustCompile(`^release/(v[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?)-(wave[1-9][0-9]*)(?:-(ap2|ucp))?$`)
	waveNameRe   = regexp.MustCompile(`^wave[1-9][0-9]*$`)
)

// WavePRMetadata holds structured release continuation metadata encoded in a
// wave pull request body and/or branch name.
type WavePRMetadata struct {
	Target  string `json:"target"`
	Version string `json:"version"`
	Wave    string `json:"wave"`
}

// FormatWavePRBody appends a structured HTML metadata comment to a wave PR body
// so merge-triggered workflows can resume the exact release target and version.
func FormatWavePRBody(baseBody, target, ver, wave string) string {
	meta := WavePRMetadata{
		Target:  target,
		Version: ver,
		Wave:    wave,
	}
	encoded, err := json.Marshal(meta)
	if err != nil {
		return baseBody
	}
	return fmt.Sprintf("%s\n\n%s%s%s", strings.TrimSpace(baseBody), wavePRMetaPrefix, string(encoded), wavePRMetaSuffix)
}

// ParseWavePRMetadata extracts and validates release continuation metadata from
// a merged wave pull request's structured body comment and/or head branch name.
func ParseWavePRMetadata(branch, body string) (WavePRMetadata, error) {
	var bodyMeta, branchMeta WavePRMetadata
	var hasBody, hasBranch bool

	if start := strings.Index(body, wavePRMetaPrefix); start >= 0 {
		rest := body[start+len(wavePRMetaPrefix):]
		end := strings.Index(rest, wavePRMetaSuffix)
		if end < 0 {
			return WavePRMetadata{}, errors.New("malformed release metadata comment in PR body: missing closing marker")
		}
		rawJSON := strings.TrimSpace(rest[:end])
		if err := json.Unmarshal([]byte(rawJSON), &bodyMeta); err != nil {
			return WavePRMetadata{}, fmt.Errorf("invalid release metadata JSON in PR body: %w", err)
		}
		if err := validateWavePRMetadata(bodyMeta); err != nil {
			return WavePRMetadata{}, fmt.Errorf("invalid release metadata in PR body: %w", err)
		}
		hasBody = true
	}

	if trimmedBranch := strings.TrimSpace(branch); trimmedBranch != "" {
		m := waveBranchRe.FindStringSubmatch(trimmedBranch)
		if m != nil {
			target := m[3]
			if target == "" {
				target = "all"
			}
			branchMeta = WavePRMetadata{
				Target:  target,
				Version: m[1],
				Wave:    m[2],
			}
			if err := validateWavePRMetadata(branchMeta); err != nil {
				return WavePRMetadata{}, fmt.Errorf("invalid release metadata in branch %q: %w", trimmedBranch, err)
			}
			hasBranch = true
		} else if !hasBody {
			return WavePRMetadata{}, fmt.Errorf("branch %q does not match release/<version>-wave<N>[-<target>] pattern", trimmedBranch)
		}
	}

	switch {
	case hasBody && hasBranch:
		if bodyMeta != branchMeta {
			return WavePRMetadata{}, fmt.Errorf("PR body metadata (%+v) does not match branch metadata (%+v)", bodyMeta, branchMeta)
		}
		return bodyMeta, nil
	case hasBody:
		return bodyMeta, nil
	case hasBranch:
		return branchMeta, nil
	default:
		return WavePRMetadata{}, errors.New("could not extract release metadata from PR branch or body")
	}
}

func validateWavePRMetadata(meta WavePRMetadata) error {
	if err := repoctx.ValidateTarget(meta.Target); err != nil {
		return err
	}
	if !repoctx.IsValidSemver(meta.Version) {
		return fmt.Errorf("invalid semver version %q", meta.Version)
	}
	if !waveNameRe.MatchString(meta.Wave) {
		return fmt.Errorf("invalid wave %q (expected wave<N>)", meta.Wave)
	}
	return nil
}

func (e *engine) run(ctx context.Context, dir string, env []string, name string, args ...string) error {
	if e.runCmd != nil {
		return e.runCmd(ctx, dir, env, name, args...)
	}
	return repoctx.Run(ctx, dir, env, name, args...)
}

func (e *engine) output(ctx context.Context, dir string, env []string, name string, args ...string) (string, error) {
	if e.outputCmd != nil {
		return e.outputCmd(ctx, dir, env, name, args...)
	}
	return repoctx.Output(ctx, dir, env, name, args...)
}

func (e *engine) requireGH(ctx context.Context) error {
	if e.checkGH != nil {
		return e.checkGH(ctx)
	}
	return requireGH(ctx)
}

func newEngine(ctx context.Context, root string, opts Options, mode version.ResolveMode) (*engine, error) {
	if opts.Target == "" {
		opts.Target = "all"
	}
	if err := repoctx.ValidateTarget(opts.Target); err != nil {
		return nil, err
	}
	if opts.PinOnly && opts.TagOnly {
		return nil, errors.New("--pin-only and --tag-only cannot be used together")
	}
	if opts.NoWaitPR && !opts.PRMode {
		return nil, errors.New("--no-wait-pr requires --pr-mode")
	}
	vcs, err := repoctx.DetectVCS(root)
	if err != nil {
		return nil, err
	}
	ver, err := version.ResolveTarget(ctx, root, vcs, version.ResolveOptions{
		Mode:     mode,
		Target:   opts.Target,
		Explicit: opts.Version,
		Bump:     opts.Bump,
		Auto:     opts.Auto,
		DryRun:   opts.DryRun,
		Resume:   opts.Resume,
	})
	if err != nil {
		return nil, err
	}
	targetTags, err := repoctx.TargetAllTags(opts.Target, ver)
	if err != nil {
		return nil, err
	}
	ap2DepVer := ver
	if opts.Target == "ucp" {
		ap2DepVer, err = repoctx.ReadGoModRequire(filepath.Join(root, "ucp", "go.mod"), repoctx.AP2Module)
		if err != nil || ap2DepVer == "" {
			return nil, errors.New("could not determine pinned ap2.abcubed3.dev version from ucp/go.mod")
		}
	}

	return &engine{
		root:       root,
		vcs:        vcs,
		opts:       opts,
		ver:        ver,
		ap2DepVer:  ap2DepVer,
		targetTags: targetTags,
		proxyURL:   repoctx.RunGoProxyURL(),
		goVersion:  repoctx.ReadGoVersion(root),
		goBin:      repoctx.GoBin(ctx),
		pollMax:    envInt("PROXY_POLL_ATTEMPTS", 60),
		pollWait:   time.Duration(envInt("PROXY_POLL_INTERVAL", 5)) * time.Second,
		prPollMax:  envInt("PR_MERGE_POLL_ATTEMPTS", 120),
		prPollWait: time.Duration(envInt("PR_MERGE_POLL_INTERVAL", 15)) * time.Second,
		httpClient: &http.Client{Timeout: 15 * time.Second},
	}, nil
}

// Prepare automates pre-release version inference/prompting, README sync,
// CHANGELOG generation, verification, and optional commit.
func Prepare(ctx context.Context, root string, opts Options) error {
	target := opts.Target
	if target == "" {
		target = "all"
	}
	if err := repoctx.ValidateTarget(target); err != nil {
		return err
	}
	vcs, err := repoctx.DetectVCS(root)
	if err != nil {
		return err
	}

	nextVer, err := version.ResolveTarget(ctx, root, vcs, version.ResolveOptions{
		Mode:     version.ModeNext,
		Target:   target,
		Explicit: opts.Version,
		Bump:     opts.Bump,
		Auto:     opts.Auto,
		DryRun:   opts.DryRun,
	})
	if err != nil {
		return err
	}

	if target != "all" {
		fmt.Printf("Preparing targeted %s release %s\n", target, nextVer)
		if opts.DryRun {
			if _, err := changelog.Add(ctx, root, vcs, nextVer, "", true); err != nil {
				return err
			}
			fmt.Println("(dry run; skipped sync, verify, and commit)")
			return nil
		}
		if err := version.Sync(root, target, nextVer); err != nil {
			return err
		}
		if err := tidyLocalModules(ctx, root); err != nil {
			return err
		}
		if _, err := changelog.Add(ctx, root, vcs, nextVer, "", false); err != nil {
			return err
		}
		if err := check.RunStandalone(ctx, root, check.StandaloneOptions{Target: target, Version: nextVer}); err != nil {
			return err
		}
		if opts.Commit {
			paths := releasePathsForTarget(target)
			committed, err := vcs.CommitFiles(ctx, fmt.Sprintf("chore(release): prepare %s %s", target, nextVer), paths...)
			if err != nil {
				return err
			}
			if !committed {
				fmt.Println("No release preparation changes to commit.")
			}
		} else {
			fmt.Printf("Prepared %s %s. Review changes, commit, then run 'task release:publish TARGET=%s VERSION=%s'.\n", target, nextVer, target, nextVer)
		}
		return nil
	}

	if opts.DryRun {
		if _, err := changelog.Add(ctx, root, vcs, nextVer, "", true); err != nil {
			return err
		}
		fmt.Println("(dry run; skipped release:verify and commit)")
		return nil
	}
	if err := version.Sync(root, "all", nextVer); err != nil {
		return err
	}
	if err := tidyLocalModules(ctx, root); err != nil {
		return err
	}
	if _, err := changelog.Add(ctx, root, vcs, nextVer, "", false); err != nil {
		return err
	}
	if err := verifySchemaCodegen(ctx, root, vcs); err != nil {
		return err
	}
	if err := check.RunStandalone(ctx, root, check.StandaloneOptions{Target: "all", Version: nextVer}); err != nil {
		return err
	}
	if err := repoctx.Run(ctx, root, nil, "go", "test", "-race", "./ap2/...", "./ucp/...", "./otel/ap2/...", "./otel/ucp/...", "./connect/...", "./examples/...", "./tools/..."); err != nil {
		return err
	}
	if opts.Commit {
		paths := releasePathsForTarget("all")
		committed, err := vcs.CommitFiles(ctx, "chore(release): prepare "+nextVer, paths...)
		if err != nil {
			return err
		}
		if !committed {
			fmt.Println("No release preparation changes to commit.")
		}
	} else {
		fmt.Printf("Prepared %s. Review CHANGELOG.md, READMEs, consumer go.mod/go.sum files, sites/, and SECURITY.md, commit changes (or re-run with COMMIT=true), then run 'task release:publish' or 'task release:workflow'.\n", nextVer)
	}
	return nil
}

// Preflight runs clean-tree, changelog, tag, invariant, sync, standalone, and gorelease checks.
func Preflight(ctx context.Context, root string, opts Options) error {
	e, err := newEngine(ctx, root, opts, version.ModeExisting)
	if err != nil {
		return err
	}
	return e.preflight(ctx)
}

// PreparePR updates release metadata and CHANGELOG.md on a non-protected PR branch.
func PreparePR(ctx context.Context, root string, opts Options) error {
	e, err := newEngine(ctx, root, opts, version.ModeNext)
	if err != nil {
		return err
	}
	fmt.Printf("=== Preparing release PR branch for %s (target=%s) ===\n", e.ver, e.opts.Target)
	if err := e.vcs.AssertCleanTree(ctx); err != nil {
		return err
	}
	branch := e.opts.Branch
	if branch == "" {
		suffix := ""
		if e.opts.Target != "all" {
			suffix = "-" + e.opts.Target
		}
		branch = "release/" + e.ver + suffix
	}
	if err := e.vcs.PreparePRBranch(ctx, branch); err != nil {
		return err
	}
	if err := version.Sync(e.root, e.opts.Target, e.ver); err != nil {
		return err
	}
	if err := tidyLocalModules(ctx, e.root); err != nil {
		return err
	}
	if _, err := changelog.Add(ctx, e.root, e.vcs, e.ver, "", false); err != nil {
		return err
	}
	if err := changelog.Validate(e.root, e.ver); err != nil {
		return err
	}
	if err := check.AssertModuleInvariants(e.root); err != nil {
		return err
	}
	commitPaths := releasePathsForTarget(e.opts.Target)
	committed, err := e.vcs.CommitPRPaths(ctx, branch, fmt.Sprintf("chore(release): prepare %s %s", e.opts.Target, e.ver), commitPaths...)
	if err != nil {
		return err
	}
	if !committed {
		fmt.Printf("No release preparation changes to commit on %s.\n", branch)
	}
	if e.opts.PushBranch {
		return e.vcs.PushPRBranch(ctx, branch)
	}
	return nil
}

// Wave1 executes Wave 1 (ap2).
func Wave1(ctx context.Context, root string, opts Options) error {
	e, err := newEngine(ctx, root, opts, version.ModePublish)
	if err != nil {
		return err
	}
	return e.wave1(ctx)
}

// Wave2 executes Wave 2 (ucp + otel/ap2; family-scoped for ap2/ucp).
func Wave2(ctx context.Context, root string, opts Options) error {
	e, err := newEngine(ctx, root, opts, version.ModePublish)
	if err != nil {
		return err
	}
	if err := e.wave2(ctx); err != nil && !errors.Is(err, errPRWavePending) {
		return err
	}
	return nil
}

// Wave3 executes Wave 3 (otel/ucp + connect + umbrella root tag for all).
func Wave3(ctx context.Context, root string, opts Options) error {
	e, err := newEngine(ctx, root, opts, version.ModePublish)
	if err != nil {
		return err
	}
	if err := e.wave3(ctx); err != nil && !errors.Is(err, errPRWavePending) {
		return err
	}
	return nil
}

// Smoke runs an external GOWORK=off go get smoke test against proxy.golang.org.
func Smoke(ctx context.Context, root string, opts Options) error {
	e, err := newEngine(ctx, root, opts, version.ModeExisting)
	if err != nil {
		return err
	}
	return e.smoke(ctx)
}

// GitHubRelease creates one umbrella GitHub Release for target.
func GitHubRelease(ctx context.Context, root string, opts Options) error {
	e, err := newEngine(ctx, root, opts, version.ModePublish)
	if err != nil {
		return err
	}
	return e.githubRelease(ctx)
}

// Publish runs the end-to-end 3-wave release pipeline.
func Publish(ctx context.Context, root string, opts Options) error {
	e, err := newEngine(ctx, root, opts, version.ModePublish)
	if err != nil {
		return err
	}
	if !e.opts.SkipPreflight {
		if err := e.preflight(ctx); err != nil {
			return err
		}
	} else {
		if err := e.vcs.AssertCleanTree(ctx); err != nil {
			return err
		}
		if err := changelog.Validate(e.root, e.ver); err != nil {
			return err
		}
		if err := check.AssertModuleInvariants(e.root); err != nil {
			return err
		}
		if !e.opts.Resume {
			for _, tag := range e.targetTags {
				if err := e.vcs.AssertTagAbsent(ctx, tag); err != nil {
					return err
				}
			}
		}
	}

	if e.opts.GitHubRelease {
		if err := requireGH(ctx); err != nil {
			return err
		}
	}
	if !e.opts.PRMode {
		if err := e.vcs.AssertOnDefaultBranchAndPush(ctx); err != nil {
			return err
		}
	}
	if err := e.wave1(ctx); err != nil {
		return err
	}
	if err := e.wave2(ctx); err != nil {
		if errors.Is(err, errPRWavePending) {
			return nil
		}
		return err
	}
	if err := e.wave3(ctx); err != nil {
		if errors.Is(err, errPRWavePending) {
			return nil
		}
		return err
	}
	if !e.opts.SkipSmoke {
		if err := e.smoke(ctx); err != nil {
			return err
		}
	}
	if e.opts.GitHubRelease {
		return e.githubRelease(ctx)
	}
	return nil
}

// TagList prints existing local tags across root and all five published modules.
func TagList(ctx context.Context, root string) error {
	vcs, err := repoctx.DetectVCS(root)
	if err != nil {
		return err
	}
	groups := []string{"root", "ap2", "ucp", "otel/ap2", "otel/ucp", "connect"}
	for _, mod := range groups {
		pat := mod + "/v*"
		if mod == "root" {
			pat = "v*"
		}
		for _, t := range vcs.ListLocalTags(ctx, pat) {
			fmt.Println(t)
		}
	}
	return nil
}

// TagAdd creates (and optionally pushes) tag(s) for mod at rev.
func TagAdd(ctx context.Context, root, mod, ver, rev string, push, auto bool) error {
	vcs, err := repoctx.DetectVCS(root)
	if err != nil {
		return err
	}
	target := "all"
	switch mod {
	case "ap2", "otel/ap2":
		target = "ap2"
	case "ucp", "otel/ucp", "connect":
		target = "ucp"
	}
	resolved, err := version.ResolveTarget(ctx, root, vcs, version.ResolveOptions{
		Mode:     version.ModePublish,
		Target:   target,
		Explicit: ver,
		Auto:     auto,
	})
	if err != nil {
		return err
	}
	var tags []string
	switch mod {
	case "root":
		tags = []string{resolved}
	case "ap2", "ucp", "otel/ap2", "otel/ucp", "connect":
		tags = []string{mod + "/" + resolved}
	case "all":
		tags = []string{
			"ap2/" + resolved,
			"ucp/" + resolved,
			"otel/ap2/" + resolved,
			"otel/ucp/" + resolved,
			"connect/" + resolved,
		}
		fmt.Println("Note: for published Go module releases, prefer 'task release:publish' (or 'task tag:release') so wave2 and wave3 pin upstream versions in go.mod.")
	default:
		return fmt.Errorf("invalid mod %q (expected root, ap2, ucp, otel/ap2, otel/ucp, connect, or all)", mod)
	}
	return vcs.SetTags(ctx, rev, push, tags...)
}

func (e *engine) preflight(ctx context.Context) error {
	fmt.Printf("=== Pre-flight checks for release %s (target=%s) ===\n", e.ver, e.opts.Target)
	if err := e.vcs.AssertCleanTree(ctx); err != nil {
		return err
	}
	if err := changelog.Validate(e.root, e.ver); err != nil {
		return err
	}
	if !e.opts.Resume {
		for _, tag := range e.targetTags {
			if err := e.vcs.AssertTagAbsent(ctx, tag); err != nil {
				return err
			}
		}
	}
	if _, err := check.FindGorelease(ctx, e.goBin); err != nil {
		return err
	}
	if err := check.AssertModuleInvariants(e.root); err != nil {
		return err
	}

	syncPaths := releasePathsForTarget(e.opts.Target)
	syncPaths = syncPaths[1:] // exclude CHANGELOG.md from sync drift check
	fmt.Printf("=== Verifying README, consumer module, site, and SECURITY.md version references (target=%s, version=%s) ===\n", e.opts.Target, e.ver)
	if err := version.Sync(e.root, e.opts.Target, e.ver); err != nil {
		return err
	}
	if err := tidyLocalModules(ctx, e.root); err != nil {
		return err
	}
	dirty, err := e.vcs.PathsDirty(ctx, syncPaths...)
	if err != nil {
		return err
	}
	if dirty {
		status := e.vcs.PathsStatus(ctx, syncPaths...)
		return fmt.Errorf("release metadata files (READMEs, consumer go.mod/go.sum, sites/, or SECURITY.md) were out of sync with %s (target=%s); run 'task version:sync TARGET=%s VERSION=%s' and commit before releasing:\n%s", e.ver, e.opts.Target, e.opts.Target, e.ver, status)
	}

	fmt.Println("=== Running standalone verification ===")
	if err := check.RunStandalone(ctx, e.root, check.StandaloneOptions{Target: e.opts.Target, Version: e.ver}); err != nil {
		return err
	}
	fmt.Println("=== Running gorelease API compatibility checks ===")
	return check.RunGorelease(ctx, e.root, check.GoreleaseOptions{Target: e.opts.Target, Version: e.ver})
}

func (e *engine) checkWaveTags(ctx context.Context, waveName string, tags []string) (bool, error) {
	var present, missing []string
	for _, tag := range tags {
		exists, err := e.vcs.TagExistsRemote(ctx, tag)
		if err != nil {
			return false, err
		}
		if exists {
			present = append(present, tag)
		} else {
			missing = append(missing, tag)
		}
	}

	if e.opts.Resume {
		if len(present) == len(tags) {
			fmt.Printf("=== %s: all tags already exist on %s (%s); skipping under --resume ===\n", waveName, e.vcs.Remote, strings.Join(present, " "))
			return false, nil
		}
		if len(present) > 0 {
			return false, fmt.Errorf("%s is partially tagged on %s (present: %s; missing: %s); resolve manually before resuming", waveName, e.vcs.Remote, strings.Join(present, " "), strings.Join(missing, " "))
		}
	} else if len(present) > 0 {
		return false, fmt.Errorf("%s tag(s) already exist on %s: %s (never overwrite published tags; pass --resume to skip completed waves)", waveName, e.vcs.Remote, strings.Join(present, " "))
	}

	for _, tag := range tags {
		if e.vcs.TagExistsLocal(ctx, tag) {
			return false, fmt.Errorf("local tag %s already exists (never overwrite published tags)", tag)
		}
	}
	return true, nil
}

func (e *engine) wave1(ctx context.Context) error {
	if e.opts.Target == "ucp" {
		fmt.Printf("=== Wave 1: skipped for target=ucp (using published ap2@%s) ===\n", e.ap2DepVer)
		return e.pollProxy(ctx, "ap2", e.ap2DepVer)
	}
	shouldRun, err := e.checkWaveTags(ctx, "Wave 1", []string{"ap2/" + e.ver})
	if err != nil {
		return err
	}
	if !shouldRun {
		return e.pollProxy(ctx, "ap2", e.ver)
	}
	fmt.Printf("=== Wave 1: Tagging and pushing ap2/%s ===\n", e.ver)
	if err := check.AssertModuleInvariants(e.root); err != nil {
		return err
	}
	if err := e.vcs.CreateAndPushTags(ctx, "ap2/"+e.ver); err != nil {
		return err
	}
	return e.pollProxy(ctx, "ap2", e.ver)
}

func (e *engine) wave2(ctx context.Context) error {
	var waveTags, waveMods, pinPaths []string
	var commitMsg, defaultBranch, prTitle, prBody string

	switch e.opts.Target {
	case "all":
		waveTags = []string{"ucp/" + e.ver, "otel/ap2/" + e.ver}
		waveMods = []string{"ucp", "otel/ap2"}
		pinPaths = wavePinPaths("wave2", "all")
		commitMsg = fmt.Sprintf("chore(release): pin wave2 modules to ap2@%s", e.ver)
		defaultBranch = fmt.Sprintf("release/%s-wave2", e.ver)
		prTitle = commitMsg
		prBody = FormatWavePRBody(
			fmt.Sprintf("Wave 2 dependency pin: updates `ucp/go.mod`, `otel/ap2/go.mod`, and local modules (`examples/`, `conformance/`, `samples/`) to require published `ap2@%s`.", e.ver),
			e.opts.Target, e.ver, "wave2",
		)
	case "ap2":
		waveTags = []string{"otel/ap2/" + e.ver}
		waveMods = []string{"otel/ap2"}
		pinPaths = wavePinPaths("wave2", "ap2")
		commitMsg = fmt.Sprintf("chore(ap2-otel): pin ap2@%s", e.ver)
		defaultBranch = fmt.Sprintf("release/%s-wave2-ap2", e.ver)
		prTitle = commitMsg
		prBody = FormatWavePRBody(
			fmt.Sprintf("Wave 2 dependency pin: updates `otel/ap2/go.mod` and local modules (`examples/`, `conformance/`, `samples/`) to require published `ap2@%s`.", e.ver),
			e.opts.Target, e.ver, "wave2",
		)
	case "ucp":
		waveTags = []string{"ucp/" + e.ver}
		waveMods = []string{"ucp"}
	}

	if !e.opts.TagOnly {
		shouldRun, err := e.checkWaveTags(ctx, "Wave 2", waveTags)
		if err != nil {
			return err
		}
		if !shouldRun {
			for _, m := range waveMods {
				if err := e.pollProxy(ctx, m, e.ver); err != nil {
					return err
				}
			}
			return nil
		}
	}

	if e.opts.Target == "ucp" {
		if e.opts.PinOnly {
			fmt.Printf("=== Wave 2: no pin changes required for target=ucp (ap2@%s) ===\n", e.ap2DepVer)
			return nil
		}
		fmt.Printf("=== Wave 2: Verifying ucp/go.mod pins ap2@%s and tagging ucp/%s ===\n", e.ap2DepVer, e.ver)
		if err := e.vcs.AssertCleanTree(ctx); err != nil {
			return err
		}
		if err := e.pollProxy(ctx, "ap2", e.ap2DepVer); err != nil {
			return err
		}
		if err := repoctx.AssertGoModPins(filepath.Join(e.root, "ucp", "go.mod"), repoctx.AP2Module, e.ap2DepVer); err != nil {
			return err
		}
		if err := check.AssertModuleInvariants(e.root); err != nil {
			return err
		}
		if err := e.testModuleStandalone(ctx, "ucp"); err != nil {
			return err
		}
		if err := e.vcs.CreateAndPushTags(ctx, "ucp/"+e.ver); err != nil {
			return err
		}
		return e.pollProxy(ctx, "ucp", e.ver)
	}

	return e.runPinAndTagWave(ctx, "Wave 2", waveMods, waveTags, pinPaths, []string{repoctx.AP2Module + "@" + e.ver}, commitMsg, defaultBranch, prTitle, prBody, func(m string) error {
		return repoctx.AssertGoModPins(filepath.Join(e.root, filepath.FromSlash(m), "go.mod"), repoctx.AP2Module, e.ver)
	}, func(ctx context.Context) error {
		return e.pollProxy(ctx, "ap2", e.ver)
	})
}

func (e *engine) wave3(ctx context.Context) error {
	if e.opts.Target == "ap2" {
		fmt.Println("=== Wave 3: skipped for target=ap2 ===")
		return nil
	}
	waveMods := []string{"otel/ucp", "connect"}
	waveTags := []string{"otel/ucp/" + e.ver, "connect/" + e.ver}
	if e.opts.Target == "all" {
		waveTags = append(waveTags, e.ver)
	}
	pinPaths := wavePinPaths("wave3", e.opts.Target)
	commitMsg := fmt.Sprintf("chore(release): pin wave3 modules to ucp@%s", e.ver)
	defaultBranch := fmt.Sprintf("release/%s-wave3", e.ver)
	if e.opts.Target == "ucp" {
		defaultBranch = fmt.Sprintf("release/%s-wave3-ucp", e.ver)
	}
	prBody := FormatWavePRBody(
		fmt.Sprintf("Wave 3 dependency pin: updates `otel/ucp/go.mod`, `connect/go.mod`, and local modules (`examples/`, `conformance/`, `samples/`) to require published `ap2@%s` and `ucp@%s`.", e.ap2DepVer, e.ver),
		e.opts.Target, e.ver, "wave3",
	)

	if !e.opts.TagOnly {
		shouldRun, err := e.checkWaveTags(ctx, "Wave 3", waveTags)
		if err != nil {
			return err
		}
		if !shouldRun {
			for _, m := range waveMods {
				if err := e.pollProxy(ctx, m, e.ver); err != nil {
					return err
				}
			}
			return nil
		}
	}

	return e.runPinAndTagWave(ctx, "Wave 3", waveMods, waveTags, pinPaths, []string{repoctx.AP2Module + "@" + e.ap2DepVer, repoctx.UCPModule + "@" + e.ver}, commitMsg, defaultBranch, commitMsg, prBody, func(m string) error {
		gomod := filepath.Join(e.root, filepath.FromSlash(m), "go.mod")
		if err := repoctx.AssertGoModPins(gomod, repoctx.AP2Module, e.ap2DepVer); err != nil {
			return err
		}
		return repoctx.AssertGoModPins(gomod, repoctx.UCPModule, e.ver)
	}, func(ctx context.Context) error {
		if err := e.pollProxy(ctx, "ap2", e.ap2DepVer); err != nil {
			return err
		}
		return e.pollProxy(ctx, "ucp", e.ver)
	})
}

func (e *engine) runPinAndTagWave(
	ctx context.Context,
	waveName string,
	waveMods, waveTags, pinPaths, depSpecs []string,
	commitMsg, defaultBranch, prTitle, prBody string,
	assertPins func(mod string) error,
	waitUpstream func(ctx context.Context) error,
) error {
	needPin := !e.opts.TagOnly
	branch := e.opts.Branch
	if branch == "" {
		branch = defaultBranch
	}

	if needPin {
		fmt.Printf("=== %s: Pinning %s to %s ===\n", waveName, strings.Join(waveMods, " "), strings.Join(depSpecs, " "))
		if err := e.vcs.AssertCleanTree(ctx); err != nil {
			return err
		}
		if err := waitUpstream(ctx); err != nil {
			return err
		}

		if e.opts.PRMode || e.opts.PinOnly {
			if err := e.vcs.PreparePRBranch(ctx, branch); err != nil {
				return err
			}
			for _, m := range waveMods {
				if err := e.pinModule(ctx, m, depSpecs); err != nil {
					return err
				}
			}
			if err := version.SyncLocalGoMods(e.root, e.opts.Target, e.ver); err != nil {
				return err
			}
			if err := tidyLocalModules(ctx, e.root); err != nil {
				return err
			}
			if err := check.AssertModuleInvariants(e.root); err != nil {
				return err
			}
			committed, err := e.vcs.CommitPRPaths(ctx, branch, commitMsg, pinPaths...)
			if err != nil {
				return err
			}
			if committed && (e.opts.PushBranch || e.opts.PRMode) {
				if err := e.vcs.PushPRBranch(ctx, branch); err != nil {
					return err
				}
			}
			if e.opts.PinOnly {
				return nil
			}
			if committed {
				if err := e.openPRAndWaitMerge(ctx, branch, prTitle, prBody); err != nil {
					return err
				}
			}
		} else {
			for _, m := range waveMods {
				if err := e.pinModule(ctx, m, depSpecs); err != nil {
					return err
				}
			}
			if err := version.SyncLocalGoMods(e.root, e.opts.Target, e.ver); err != nil {
				return err
			}
			if err := tidyLocalModules(ctx, e.root); err != nil {
				return err
			}
			if err := check.AssertModuleInvariants(e.root); err != nil {
				return err
			}
			if err := e.vcs.CommitAndPushMain(ctx, commitMsg, pinPaths...); err != nil {
				return err
			}
		}
	}

	fmt.Printf("=== %s: Verifying pins and tagging %s ===\n", waveName, strings.Join(waveTags, " "))
	if err := e.vcs.AssertCleanTree(ctx); err != nil {
		return err
	}
	for _, m := range waveMods {
		if err := assertPins(m); err != nil {
			return err
		}
	}
	if err := check.AssertModuleInvariants(e.root); err != nil {
		return err
	}
	if !needPin || e.opts.PRMode {
		for _, m := range waveMods {
			if err := e.testModuleStandalone(ctx, m); err != nil {
				return err
			}
		}
	}
	if err := e.vcs.CreateAndPushTags(ctx, waveTags...); err != nil {
		return err
	}
	for _, m := range waveMods {
		if err := e.pollProxy(ctx, m, e.ver); err != nil {
			return err
		}
	}
	return nil
}

func (e *engine) pinModule(ctx context.Context, dir string, depSpecs []string) error {
	fmt.Printf("Pinning %s/go.mod -> %s\n", dir, strings.Join(depSpecs, " "))
	modDir := filepath.Join(e.root, filepath.FromSlash(dir))
	editArgs := []string{"mod", "edit"}
	for _, s := range depSpecs {
		editArgs = append(editArgs, "-require="+s)
	}
	getArgs := append([]string{"get"}, depSpecs...)
	env := repoctx.MergeEnvWithUnset(map[string]string{
		"GOWORK":  "off",
		"GOPROXY": e.proxyURL + ",direct",
	}, "GOSUMDB")
	testEnv := repoctx.MergeEnv(map[string]string{"GOWORK": "off"})

	if err := repoctx.Run(ctx, modDir, env, e.goBin, editArgs...); err != nil {
		return err
	}
	if err := repoctx.Run(ctx, modDir, env, e.goBin, getArgs...); err != nil {
		return err
	}
	if err := repoctx.Run(ctx, modDir, env, e.goBin, "mod", "tidy"); err != nil {
		return err
	}
	return repoctx.Run(ctx, modDir, testEnv, e.goBin, "test", "./...")
}

func (e *engine) testModuleStandalone(ctx context.Context, dir string) error {
	fmt.Printf("Testing standalone %s (GOWORK=off)...\n", dir)
	env := repoctx.MergeEnv(map[string]string{"GOWORK": "off"})
	return repoctx.Run(ctx, filepath.Join(e.root, filepath.FromSlash(dir)), env, e.goBin, "test", "./...")
}

func (e *engine) pollProxy(ctx context.Context, mod, ver string) error {
	modPath, err := repoctx.ModulePath(mod)
	if err != nil {
		return err
	}
	infoURL := fmt.Sprintf("%s/%s/@v/%s.info", e.proxyURL, modPath, ver)
	fmt.Printf("Polling %s until %s@%s resolves...\n", infoURL, mod, ver)
	for attempt := 1; attempt <= e.pollMax; attempt++ {
		req, reqErr := http.NewRequestWithContext(ctx, http.MethodGet, infoURL, nil)
		if reqErr != nil {
			return reqErr
		}
		resp, doErr := e.httpClient.Do(req) //nolint:gosec // configured Go module proxy URL
		code := 0
		if doErr == nil {
			code = resp.StatusCode
			_ = resp.Body.Close()
		}
		if code == http.StatusOK {
			fmt.Printf("Confirmed %s@%s is indexed on %s.\n", mod, ver, e.proxyURL)
			return nil
		}
		fmt.Printf("  attempt %d/%d: HTTP %03d; waiting %s...\n", attempt, e.pollMax, code, e.pollWait)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(e.pollWait):
		}
	}
	return fmt.Errorf("timed out waiting for %s to return HTTP 200", infoURL)
}

func (e *engine) openPRAndWaitMerge(ctx context.Context, branch, title, body string) error {
	if err := e.requireGH(ctx); err != nil {
		return err
	}
	prNumOut, _ := e.output(ctx, e.root, nil, "gh", "pr", "list", "--state", "open", "--base", e.vcs.DefaultBranch, "--head", branch, "--json", "number", "--jq", ".[0].number")
	prNumber := strings.TrimSpace(prNumOut)
	if prNumber == "" {
		urlOut, err := e.output(ctx, e.root, nil, "gh", "pr", "create", "--base", e.vcs.DefaultBranch, "--head", branch, "--title", title, "--body", body)
		if err != nil {
			return err
		}
		numOut, err := e.output(ctx, e.root, nil, "gh", "pr", "view", strings.TrimSpace(urlOut), "--json", "number", "--jq", ".number")
		if err != nil {
			return err
		}
		prNumber = strings.TrimSpace(numOut)
	}

	if e.opts.NoWaitPR {
		fmt.Printf("Opened PR #%s for %s into %s; exiting cleanly without waiting for merge (--no-wait-pr).\n", prNumber, branch, e.vcs.DefaultBranch)
		return errPRWavePending
	}

	fmt.Printf("Waiting for required checks and merge of PR #%s into %s...\n", prNumber, e.vcs.DefaultBranch)
	if err := e.run(ctx, e.root, nil, "gh", "pr", "checks", prNumber, "--watch"); err != nil {
		return fmt.Errorf("required checks failed for PR #%s: %w", prNumber, err)
	}

	for attempt := 1; attempt <= e.prPollMax; attempt++ {
		out, err := e.output(ctx, e.root, nil, "gh", "pr", "view", prNumber, "--json", "state,mergeCommit")
		if err != nil {
			return err
		}
		var doc struct {
			State       string `json:"state"`
			MergeCommit struct {
				OID string `json:"oid"`
			} `json:"mergeCommit"`
		}
		if err := json.Unmarshal([]byte(out), &doc); err != nil {
			return err
		}
		switch doc.State {
		case "MERGED":
			if doc.MergeCommit.OID == "" {
				return fmt.Errorf("PR #%s is merged but missing mergeCommit.oid", prNumber)
			}
			return e.vcs.CheckoutMergedCommit(ctx, doc.MergeCommit.OID)
		case "CLOSED":
			return fmt.Errorf("PR #%s was closed without merging", prNumber)
		}
		fmt.Printf("  attempt %d/%d: PR #%s state is %s; waiting %s for merge...\n", attempt, e.prPollMax, prNumber, doc.State, e.prPollWait)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(e.prPollWait):
		}
	}
	return fmt.Errorf("timed out waiting for PR #%s to merge into %s; merge it and re-run with --resume", prNumber, e.vcs.DefaultBranch)
}

func (e *engine) smoke(ctx context.Context) error {
	fmt.Printf("=== Running external go get smoke test (target=%s, version=%s) ===\n", e.opts.Target, e.ver)
	smokeDir, err := os.MkdirTemp("", "ucp-ap2-smoke-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(smokeDir) }()

	modCacheDir, err := os.MkdirTemp("", "ucp-ap2-smoke-modcache-*")
	if err != nil {
		return err
	}
	env := repoctx.MergeEnv(map[string]string{
		"GOWORK":     "off",
		"GOMODCACHE": modCacheDir,
		"GOPROXY":    e.proxyURL + ",direct",
	})
	defer func() {
		_, _ = repoctx.Output(context.Background(), e.root, env, e.goBin, "clean", "-modcache")
		_ = os.RemoveAll(modCacheDir)
	}()

	var imports []string
	var getArgs []string
	var expectMods []string
	switch e.opts.Target {
	case "all":
		imports = []string{
			repoctx.AP2Module,
			repoctx.AP2OtelModule,
			repoctx.ConnectModule,
			repoctx.ConnectModule + "/a2agrpc",
			repoctx.ConnectModule + "/backend",
			repoctx.ConnectModule + "/ucprpc",
			repoctx.UCPModule,
			repoctx.UCPOtelModule,
		}
		getArgs = []string{
			repoctx.AP2Module + "@" + e.ver,
			repoctx.AP2OtelModule + "@" + e.ver,
			repoctx.UCPModule + "@" + e.ver,
			repoctx.UCPOtelModule + "@" + e.ver,
			repoctx.ConnectModule + "@" + e.ver,
		}
		expectMods = []string{
			repoctx.AP2Module + " " + e.ver,
			repoctx.AP2OtelModule + " " + e.ver,
			repoctx.UCPModule + " " + e.ver,
			repoctx.UCPOtelModule + " " + e.ver,
			repoctx.ConnectModule + " " + e.ver,
		}
	case "ap2":
		imports = []string{repoctx.AP2Module, repoctx.AP2OtelModule}
		getArgs = []string{
			repoctx.AP2Module + "@" + e.ver,
			repoctx.AP2OtelModule + "@" + e.ver,
		}
		expectMods = []string{
			repoctx.AP2Module + " " + e.ver,
			repoctx.AP2OtelModule + " " + e.ver,
		}
	case "ucp":
		imports = []string{
			repoctx.ConnectModule,
			repoctx.ConnectModule + "/a2agrpc",
			repoctx.ConnectModule + "/backend",
			repoctx.ConnectModule + "/ucprpc",
			repoctx.UCPModule,
			repoctx.UCPOtelModule,
		}
		getArgs = []string{
			repoctx.UCPModule + "@" + e.ver,
			repoctx.UCPOtelModule + "@" + e.ver,
			repoctx.ConnectModule + "@" + e.ver,
		}
		expectMods = []string{
			repoctx.AP2Module + " " + e.ap2DepVer,
			repoctx.UCPModule + " " + e.ver,
			repoctx.UCPOtelModule + " " + e.ver,
			repoctx.ConnectModule + " " + e.ver,
		}
	}

	var mainGo strings.Builder
	mainGo.WriteString("package main\n\nimport (\n")
	for _, imp := range imports {
		fmt.Fprintf(&mainGo, "\t_ %q\n", imp)
	}
	mainGo.WriteString(")\n\nfunc main() {}\n")
	if err := os.WriteFile(filepath.Join(smokeDir, "main.go"), []byte(mainGo.String()), 0o600); err != nil {
		return err
	}

	if err := repoctx.Run(ctx, smokeDir, env, e.goBin, "mod", "init", "example.com/ucp-ap2-smoke"); err != nil {
		return err
	}
	if err := repoctx.Run(ctx, smokeDir, env, e.goBin, "mod", "edit", "-go="+e.goVersion); err != nil {
		return err
	}
	if err := repoctx.Run(ctx, smokeDir, env, e.goBin, append([]string{"get"}, getArgs...)...); err != nil {
		return err
	}
	if err := repoctx.Run(ctx, smokeDir, env, e.goBin, "mod", "tidy"); err != nil {
		return err
	}
	if err := repoctx.Run(ctx, smokeDir, env, e.goBin, "build", "./..."); err != nil {
		return err
	}
	modList, err := repoctx.Output(ctx, smokeDir, env, e.goBin, "list", "-m", "all")
	if err != nil {
		return err
	}
	fmt.Print(modList)

	var errs []string
	lines := strings.Split(modList, "\n")
	hasExact := func(want string) bool {
		for _, l := range lines {
			if strings.TrimSpace(l) == want {
				return true
			}
		}
		return false
	}
	for _, entry := range expectMods {
		if !hasExact(entry) {
			errs = append(errs, fmt.Sprintf("expected %q in smoke module list", entry))
		}
	}
	for _, l := range lines {
		t := strings.TrimSpace(l)
		if (strings.HasPrefix(t, repoctx.AP2Module) || strings.HasPrefix(t, repoctx.UCPModule)) && strings.Contains(t, "v0.0.0") {
			errs = append(errs, "unexpected v0.0.0 pseudo-version leaked: "+t)
		}
		if strings.HasPrefix(t, "go.opentelemetry.io/otel/sdk") {
			errs = append(errs, "go.opentelemetry.io/otel/sdk leaked into external consumer graph: "+t)
		}
		if e.opts.Target == "ap2" {
			if strings.HasPrefix(t, repoctx.UCPModule) {
				errs = append(errs, "ucp.abcubed3.dev leaked into AP2-only consumer graph: "+t)
			}
			if strings.HasPrefix(t, "github.com/modelcontextprotocol/go-sdk") {
				errs = append(errs, "github.com/modelcontextprotocol/go-sdk leaked into AP2-only consumer graph: "+t)
			}
		}
	}
	goModBytes, err := os.ReadFile(filepath.Join(smokeDir, "go.mod")) //nolint:gosec // temp dir path
	if err == nil {
		for line := range strings.SplitSeq(string(goModBytes), "\n") {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "replace ") || strings.HasPrefix(trimmed, "replace(") {
				errs = append(errs, "unexpected replace directive in smoke go.mod")
				break
			}
		}
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "\n"))
	}
	fmt.Printf("OK: external smoke test passed (target=%s, version=%s).\n", e.opts.Target, e.ver)
	return nil
}

func (e *engine) githubRelease(ctx context.Context) error {
	if err := requireGH(ctx); err != nil {
		return err
	}
	for _, tag := range e.targetTags {
		exists, err := e.vcs.TagExistsRemote(ctx, tag)
		if err != nil {
			return err
		}
		if !exists {
			return fmt.Errorf("remote tag %s does not exist on %s; tag and push first", tag, e.vcs.Remote)
		}
	}

	var relTag, relTitle string
	switch e.opts.Target {
	case "all":
		relTag = e.ver
		relTitle = e.ver
	case "ap2":
		relTag = "ap2/" + e.ver
		relTitle = "AP2 " + e.ver
	case "ucp":
		relTag = "ucp/" + e.ver
		relTitle = "UCP " + e.ver
	}

	if _, err := repoctx.Output(ctx, e.root, nil, "gh", "release", "view", relTag); err == nil {
		fmt.Printf("GitHub Release %s already exists; skipping.\n", relTag)
		return nil
	}

	notes, err := changelog.ExtractNotes(e.root, e.ver, e.opts.Target, true)
	if err != nil {
		return err
	}
	tmpFile, err := os.CreateTemp("", "ucp-ap2-notes-*.md")
	if err != nil {
		return err
	}
	notesPath := tmpFile.Name()
	defer func() { _ = os.Remove(notesPath) }()
	if _, err := tmpFile.WriteString(notes); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if err := tmpFile.Close(); err != nil {
		return err
	}

	args := []string{"release", "create", relTag, "--title", relTitle, "--notes-file", notesPath}
	if e.opts.Draft {
		args = append(args, "--draft")
	}
	if e.opts.Prerelease || strings.Contains(e.ver, "-") {
		args = append(args, "--prerelease")
	}
	if err := repoctx.Run(ctx, e.root, nil, "gh", args...); err != nil {
		return err
	}
	fmt.Printf("Created GitHub Release %s (%s).\n", relTag, relTitle)
	return nil
}

var localModuleDirs = []string{"examples", "conformance", "samples"}

func localModulePaths() []string {
	paths := make([]string, 0, len(localModuleDirs)*2)
	for _, dir := range localModuleDirs {
		paths = append(paths, dir+"/go.mod", dir+"/go.sum")
	}
	return paths
}

func wavePinPaths(wave, target string) []string {
	var paths []string
	switch wave {
	case "wave2":
		switch target {
		case "all":
			paths = []string{"ucp/go.mod", "ucp/go.sum", "otel/ap2/go.mod", "otel/ap2/go.sum"}
		case "ap2":
			paths = []string{"otel/ap2/go.mod", "otel/ap2/go.sum"}
		}
	case "wave3":
		paths = []string{"otel/ucp/go.mod", "otel/ucp/go.sum", "connect/go.mod", "connect/go.sum"}
	}
	return append(paths, localModulePaths()...)
}

func releasePathsForTarget(target string) []string {
	paths := []string{"CHANGELOG.md", "README.md", "SECURITY.md"}
	switch target {
	case "all":
		paths = append(paths,
			"ap2/README.md", "ucp/README.md", "otel/ap2/README.md", "otel/ucp/README.md", "connect/README.md",
			"sites/ap2/index.html", "sites/ap2/script.js", "sites/ucp/index.html", "sites/ucp/script.js",
			"ucp/transport/mcp/protocol.go",
		)
	case "ap2":
		paths = append(paths, "ap2/README.md", "otel/ap2/README.md", "sites/ap2/index.html", "sites/ap2/script.js")
	case "ucp":
		paths = append(paths, "ucp/README.md", "otel/ucp/README.md", "connect/README.md", "sites/ucp/index.html", "sites/ucp/script.js", "ucp/transport/mcp/protocol.go")
	}
	paths = append(paths, localModulePaths()...)
	return paths
}

func tidyLocalModules(ctx context.Context, root string) error {
	env := repoctx.MergeEnv(map[string]string{"GOWORK": "off"})
	goBin := repoctx.GoBin(ctx)
	for _, dir := range localModuleDirs {
		modDir := filepath.Join(root, filepath.FromSlash(dir))
		if _, err := os.Stat(filepath.Join(modDir, "go.mod")); err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return err
		}
		if err := repoctx.Run(ctx, modDir, env, goBin, "mod", "tidy"); err != nil {
			return fmt.Errorf("tidy %s: %w", dir, err)
		}
	}
	return nil
}

func verifySchemaCodegen(ctx context.Context, root string, vcs *repoctx.VCS) error {
	env := repoctx.MergeEnv(map[string]string{"GOWORK": "off"})
	if err := repoctx.Run(ctx, filepath.Join(root, "ucp"), env, "go", "generate", "./schema/..."); err != nil {
		return err
	}
	dirty, err := vcs.PathsDirty(ctx, "ucp/schema")
	if err != nil {
		return err
	}
	if dirty {
		return fmt.Errorf("ucp/schema codegen produced untracked or modified files:\n%s", vcs.PathsStatus(ctx, "ucp/schema"))
	}
	return nil
}

func requireGH(ctx context.Context) error {
	if _, err := exec.LookPath("gh"); err != nil {
		return errors.New("gh CLI is required (https://cli.github.com/)")
	}
	if os.Getenv("GH_TOKEN") == "" {
		if _, err := repoctx.Output(ctx, "", nil, "gh", "auth", "status"); err != nil {
			return errors.New("gh CLI is not authenticated; run 'gh auth login' or set GH_TOKEN")
		}
	}
	return nil
}

func envInt(key string, def int) int {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return def
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n <= 0 {
		return def
	}
	return n
}
