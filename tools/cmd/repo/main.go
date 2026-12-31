// Command repo consolidates repository verification, versioning, changelog,
// tagging, and 3-wave release tasks for ucp-ap2-go.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"time"

	"github.com/abcubed3/ucp-ap2-go/tools/internal/changelog"
	"github.com/abcubed3/ucp-ap2-go/tools/internal/check"
	"github.com/abcubed3/ucp-ap2-go/tools/internal/release"
	"github.com/abcubed3/ucp-ap2-go/tools/internal/repoctx"
	"github.com/abcubed3/ucp-ap2-go/tools/internal/version"
)

func main() {
	os.Exit(mainExit())
}

func mainExit() int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	code, err := run(ctx, os.Args[1:])
	if err != nil {
		fmt.Fprintf(os.Stderr, "ERROR: %v\n", err)
		if code == 0 {
			code = 1
		}
	}
	return code
}

func run(ctx context.Context, args []string) (int, error) {
	if len(args) == 0 || isHelp(args[0]) {
		printRootUsage()
		return 0, nil
	}

	root, err := repoctx.FindRoot()
	if err != nil {
		return 1, err
	}

	switch args[0] {
	case "version":
		return runVersion(ctx, root, args[1:])
	case "changelog":
		return runChangelog(ctx, root, args[1:])
	case "tag":
		return runTag(ctx, root, args[1:])
	case "check":
		return runCheck(ctx, root, args[1:])
	case "release":
		return runRelease(ctx, root, args[1:])
	default:
		printRootUsage()
		return 2, fmt.Errorf("unknown command %q", args[0])
	}
}

func printRootUsage() {
	fmt.Println(`Usage: go run ./tools/cmd/repo <group> <command> [flags] [args]

Groups:
  version    show | next | sync
  changelog  add
  tag        list | add
  check      changelog | standalone | gorelease | ucp-schema | drift | fuzz | workflows
  release    prepare | preflight | prepare-pr | wave1 | wave2 | wave3 | publish | smoke | notes | github-release | parse-pr-metadata

Run "<group> --help" for group commands and flags.`)
}

func runVersion(ctx context.Context, root string, args []string) (int, error) {
	if len(args) == 0 || isHelp(args[0]) {
		fmt.Println("Usage: repo version <show|next|sync> [flags] [v0.x.y]")
		return 0, nil
	}
	vcs, err := repoctx.DetectVCS(root)
	if err != nil {
		return 1, err
	}
	switch args[0] {
	case "show":
		return 0, version.Show(ctx, root, vcs, os.Stdout)
	case "next":
		fs := flag.NewFlagSet("version next", flag.ContinueOnError)
		bump := fs.String("bump", "auto", "Semver bump: auto|patch|minor|major")
		from := fs.String("from", "", "Optional starting revision/tag")
		if err := fs.Parse(reorderFlags(args[1:])); err != nil {
			return 2, err
		}
		nextVer, _, _, err := version.Next(ctx, root, vcs, *bump, *from)
		if err != nil {
			return 1, err
		}
		fmt.Println(nextVer)
		return 0, nil
	case "sync":
		fs := flag.NewFlagSet("version sync", flag.ContinueOnError)
		target := fs.String("target", "all", "Module family to sync: all|ap2|ucp")
		if err := fs.Parse(reorderFlags(args[1:])); err != nil {
			return 2, err
		}
		ver, err := version.ResolveExisting(ctx, root, vcs, fs.Arg(0))
		if err != nil {
			return 2, err
		}
		return 0, version.Sync(root, *target, ver)
	default:
		return 2, fmt.Errorf("unknown version subcommand %q", args[0])
	}
}

func runChangelog(ctx context.Context, root string, args []string) (int, error) {
	if len(args) == 0 || isHelp(args[0]) {
		fmt.Println("Usage: repo changelog add [--bump auto|patch|minor|major] [--auto] [--from <ref>] [--dry-run] [v0.x.y]")
		return 0, nil
	}
	if args[0] != "add" {
		return 2, fmt.Errorf("unknown changelog subcommand %q", args[0])
	}
	fs := flag.NewFlagSet("changelog add", flag.ContinueOnError)
	from := fs.String("from", "", "Optional starting revision/tag")
	bump := fs.String("bump", "", "Semver bump: auto|patch|minor|major")
	auto := fs.Bool("auto", false, "Auto-infer version without prompting")
	dryRun := fs.Bool("dry-run", false, "Preview generated section without modifying CHANGELOG.md")
	if err := fs.Parse(reorderFlags(args[1:])); err != nil {
		return 2, err
	}
	vcs, err := repoctx.DetectVCS(root)
	if err != nil {
		return 1, err
	}
	ver, err := version.ResolveTarget(ctx, root, vcs, version.ResolveOptions{
		Mode:     version.ModeNext,
		Explicit: fs.Arg(0),
		Bump:     *bump,
		FromRef:  *from,
		Auto:     *auto,
		DryRun:   *dryRun,
	})
	if err != nil {
		return 2, err
	}
	_, err = changelog.Add(ctx, root, vcs, ver, *from, *dryRun)
	return 0, err
}

func runTag(ctx context.Context, root string, args []string) (int, error) {
	if len(args) == 0 || isHelp(args[0]) {
		fmt.Println("Usage: repo tag <list|add> [flags] [v0.x.y]")
		return 0, nil
	}
	switch args[0] {
	case "list":
		return 0, release.TagList(ctx, root)
	case "add":
		fs := flag.NewFlagSet("tag add", flag.ContinueOnError)
		mod := fs.String("mod", "root", "Target: root|ap2|ucp|otel/ap2|otel/ucp|connect|all")
		rev := fs.String("rev", "", "Optional revision/revset to tag")
		push := fs.Bool("push", false, "Push created tag(s) to remote")
		auto := fs.Bool("auto", false, "Accept default version without prompting")
		if err := fs.Parse(reorderFlags(args[1:])); err != nil {
			return 2, err
		}
		return 0, release.TagAdd(ctx, root, *mod, fs.Arg(0), *rev, *push, *auto)
	default:
		return 2, fmt.Errorf("unknown tag subcommand %q", args[0])
	}
}

func runCheck(ctx context.Context, root string, args []string) (int, error) {
	if len(args) == 0 || isHelp(args[0]) {
		fmt.Println("Usage: repo check <changelog|standalone|gorelease|ucp-schema|drift|fuzz|workflows> [flags]")
		return 0, nil
	}
	switch args[0] {
	case "changelog":
		fs := flag.NewFlagSet("check changelog", flag.ContinueOnError)
		if err := fs.Parse(reorderFlags(args[1:])); err != nil {
			return 2, err
		}
		vcs, err := repoctx.DetectVCS(root)
		if err != nil {
			return 1, err
		}
		ver, err := version.ResolveExisting(ctx, root, vcs, fs.Arg(0))
		if err != nil {
			return 2, err
		}
		if err := changelog.Validate(root, ver); err != nil {
			return 1, err
		}
		fmt.Printf("OK: CHANGELOG.md passed ISO date, version (%s), and docs/ link checks.\n", ver)
		return 0, nil
	case "standalone":
		fs := flag.NewFlagSet("check standalone", flag.ContinueOnError)
		writeProxy := fs.String("write-proxy-dir", "", "Write local GOPROXY archive and exit")
		ver := fs.String("version", "", "Module version override")
		target := fs.String("target", "all", "Module family: all|ap2|ucp")
		checkDocs := fs.Bool("check-docs", false, "Run only README/examples and GoDoc checks")
		if err := fs.Parse(reorderFlags(args[1:])); err != nil {
			return 2, err
		}
		return 0, check.RunStandalone(ctx, root, check.StandaloneOptions{
			WriteProxyDir: *writeProxy,
			Version:       *ver,
			Target:        *target,
			CheckDocsOnly: *checkDocs,
		})
	case "gorelease":
		fs := flag.NewFlagSet("check gorelease", flag.ContinueOnError)
		target := fs.String("target", "all", "Module family: all|ap2|ucp")
		if err := fs.Parse(reorderFlags(args[1:])); err != nil {
			return 2, err
		}
		return 0, check.RunGorelease(ctx, root, check.GoreleaseOptions{
			Target:  *target,
			Version: fs.Arg(0),
		})
	case "ucp-schema":
		fs := flag.NewFlagSet("check ucp-schema", flag.ContinueOnError)
		printVer := fs.Bool("print-version", false, "Print pinned ucp-schema CLI version and exit")
		if err := fs.Parse(reorderFlags(args[1:])); err != nil {
			return 2, err
		}
		return 0, check.RunUCPSchema(ctx, root, check.UCPSchemaOptions{PrintVersion: *printVer})
	case "drift":
		fs := flag.NewFlagSet("check drift", flag.ContinueOnError)
		lockfile := fs.String("lockfile", "", "Path to upstream lockfile JSON")
		format := fs.String("format", "markdown", "Stdout format: markdown|json")
		jsonOut := fs.String("json-out", "", "Write JSON report to file")
		mdOut := fs.String("markdown-out", "", "Write Markdown report to file")
		failOnDrift := fs.Bool("fail-on-drift", false, "Exit 3 when drift is detected")
		apiBase := fs.String("github-api-base", "", "GitHub REST API base URL")
		maxRetries := fs.Int("max-retries", 2, "Maximum retries for transient errors")
		retryDelay := fs.Float64("retry-delay", 1.0, "Base retry backoff in seconds")
		timeout := fs.Float64("timeout", 15.0, "Per-request HTTP timeout in seconds")
		if err := fs.Parse(reorderFlags(args[1:])); err != nil {
			return 2, err
		}
		return check.RunDrift(ctx, root, check.DriftOptions{
			Lockfile:      *lockfile,
			Format:        *format,
			JSONOut:       *jsonOut,
			MarkdownOut:   *mdOut,
			FailOnDrift:   *failOnDrift,
			GitHubAPIBase: *apiBase,
			MaxRetries:    *maxRetries,
			RetryDelay:    time.Duration(*retryDelay * float64(time.Second)),
			Timeout:       time.Duration(*timeout * float64(time.Second)),
		})
	case "fuzz":
		fs := flag.NewFlagSet("check fuzz", flag.ContinueOnError)
		fuzzTime := fs.String("fuzztime", "15s", "Duration or iteration budget passed to go test -fuzztime")
		jobs := fs.Int("jobs", 1, "Number of fuzz targets to run concurrently")
		listOnly := fs.Bool("list", false, "List discovered fuzz targets and exit")
		if err := fs.Parse(reorderFlags(args[1:])); err != nil {
			return 2, err
		}
		return 0, check.RunFuzz(ctx, root, check.FuzzOptions{
			FuzzTime: *fuzzTime,
			Jobs:     *jobs,
			ListOnly: *listOnly,
		})
	case "workflows":
		fs := flag.NewFlagSet("check workflows", flag.ContinueOnError)
		if err := fs.Parse(reorderFlags(args[1:])); err != nil {
			return 2, err
		}
		return 0, check.RunWorkflows(root)
	default:
		return 2, fmt.Errorf("unknown check subcommand %q", args[0])
	}
}

func runRelease(ctx context.Context, root string, args []string) (int, error) {
	if len(args) == 0 || isHelp(args[0]) {
		fmt.Println("Usage: repo release <prepare|preflight|prepare-pr|wave1|wave2|wave3|publish|smoke|notes|github-release|parse-pr-metadata> [flags] [v0.x.y]")
		return 0, nil
	}
	sub := args[0]
	fs := flag.NewFlagSet("release "+sub, flag.ContinueOnError)
	target := fs.String("target", "all", "Module family: all|ap2|ucp")
	bump := fs.String("bump", "", "Semver bump for prepare: auto|patch|minor|major")
	auto := fs.Bool("auto", false, "Auto-infer/accept target version without prompting")
	yes := fs.Bool("yes", false, "Alias for --auto")
	commit := fs.Bool("commit", false, "Commit prepared release metadata")
	dryRun := fs.Bool("dry-run", false, "Preview prepare without modifying files")
	prMode := fs.Bool("pr-mode", false, "Open 1 PR per pin wave via gh, wait for merge, then tag")
	noWaitPR := fs.Bool("no-wait-pr", false, "With --pr-mode: open the next pending wave PR and exit cleanly instead of polling for merge")
	pinOnly := fs.Bool("pin-only", false, "For wave2/wave3: only pin, test, commit, and optionally push")
	tagOnly := fs.Bool("tag-only", false, "For wave2/wave3: only verify pins, test, tag, and poll proxy")
	branch := fs.String("branch", "", "PR branch/bookmark name")
	body := fs.String("body", "", "PR body text (for parse-pr-metadata)")
	pushBranch := fs.Bool("push-branch", false, "Push PR branch to remote")
	resume := fs.Bool("resume", false, "Skip already-tagged remote waves after verifying proxy")
	ghRelease := fs.Bool("github-release", false, "Create umbrella GitHub Release after publish")
	withModules := fs.Bool("with-modules", false, "Prepend Published Go Modules table in notes output")
	draft := fs.Bool("draft", false, "Create GitHub Release as draft")
	prerelease := fs.Bool("prerelease", false, "Mark GitHub Release as prerelease")
	skipPreflight := fs.Bool("skip-preflight", false, "Skip standalone and gorelease preflight checks")
	skipSmoke := fs.Bool("skip-smoke", false, "Skip external proxy smoke test")

	if err := fs.Parse(reorderFlags(args[1:])); err != nil {
		return 2, err
	}
	opts := release.Options{
		Target:        *target,
		Version:       fs.Arg(0),
		Bump:          *bump,
		Auto:          *auto || *yes,
		Commit:        *commit,
		DryRun:        *dryRun,
		PRMode:        *prMode,
		NoWaitPR:      *noWaitPR,
		PinOnly:       *pinOnly,
		TagOnly:       *tagOnly,
		Branch:        *branch,
		PushBranch:    *pushBranch,
		Resume:        *resume,
		GitHubRelease: *ghRelease,
		Draft:         *draft,
		Prerelease:    *prerelease,
		SkipPreflight: *skipPreflight,
		SkipSmoke:     *skipSmoke,
	}

	switch sub {
	case "prepare":
		return 0, release.Prepare(ctx, root, opts)
	case "preflight":
		return 0, release.Preflight(ctx, root, opts)
	case "prepare-pr":
		return 0, release.PreparePR(ctx, root, opts)
	case "wave1":
		return 0, release.Wave1(ctx, root, opts)
	case "wave2":
		return 0, release.Wave2(ctx, root, opts)
	case "wave3":
		return 0, release.Wave3(ctx, root, opts)
	case "publish":
		return 0, release.Publish(ctx, root, opts)
	case "smoke":
		return 0, release.Smoke(ctx, root, opts)
	case "notes":
		vcs, err := repoctx.DetectVCS(root)
		if err != nil {
			return 1, err
		}
		ver, err := version.ResolveExisting(ctx, root, vcs, opts.Version)
		if err != nil {
			return 2, err
		}
		notes, err := changelog.ExtractNotes(root, ver, opts.Target, *withModules)
		if err != nil {
			return 1, err
		}
		fmt.Print(notes)
		return 0, nil
	case "github-release":
		return 0, release.GitHubRelease(ctx, root, opts)
	case "parse-pr-metadata":
		meta, err := release.ParseWavePRMetadata(*branch, *body)
		if err != nil {
			return 2, err
		}
		fmt.Printf("target=%s\nversion=%s\nwave=%s\n", meta.Target, meta.Version, meta.Wave)
		return 0, nil
	default:
		return 2, errors.New("unknown release subcommand: " + sub)
	}
}

// reorderFlags moves flags before positional arguments so Go's flag.FlagSet
// accepts flags both before and after a positional version argument.
func reorderFlags(args []string) []string {
	var flags, pos []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			pos = append(pos, args[i:]...)
			break
		}
		if strings.HasPrefix(a, "-") && a != "-" {
			flags = append(flags, a)
			if !strings.Contains(a, "=") && i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") && !isBoolFlagName(a) {
				i++
				flags = append(flags, args[i])
			}
			continue
		}
		pos = append(pos, a)
	}
	return append(flags, pos...)
}

func isBoolFlagName(flagArg string) bool {
	switch strings.TrimLeft(flagArg, "-") {
	case "dry-run", "commit", "auto", "yes", "pr-mode", "no-wait-pr", "pin-only", "tag-only", "push-branch",
		"resume", "github-release", "with-modules", "draft", "prerelease",
		"skip-preflight", "skip-smoke", "check-docs", "print-version",
		"fail-on-drift", "list", "push", "help", "h":
		return true
	default:
		return false
	}
}

func isHelp(s string) bool {
	return s == "-h" || s == "--help" || s == "help"
}
