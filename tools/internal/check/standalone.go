// Package check implements standalone module verification, gorelease API
// compatibility checks, UCP schema validation, and upstream lockfile drift detection.
package check

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"

	"github.com/abcubed3/ucp-ap2-go/tools/internal/doccheck"
	"github.com/abcubed3/ucp-ap2-go/tools/internal/mkproxy"
	"github.com/abcubed3/ucp-ap2-go/tools/internal/repoctx"
	"github.com/abcubed3/ucp-ap2-go/tools/internal/version"
)

const expectedApache2TermsSHA256 = "a6cba85bc92e0cff7a450b1d873c0eaa2e9fc96bf472df0247a26bec77bf3ff9"

var (
	reReplaceDirective = regexp.MustCompile(`(?m)^[ \t]*replace([ \t]|\()`)
	reRequireDirective = regexp.MustCompile(`(?m)^[ \t]*require([ \t]|\()`)
	reAP2ForbiddenImp  = regexp.MustCompile(`^(ucp\.abcubed3\.dev|ap2\.abcubed3\.dev/otel|github\.com/abcubed3/ucp-ap2-go/(ucp|otel|connect))(/|$)`)
	reUCPOrMCPImp      = regexp.MustCompile(`^(ucp\.abcubed3\.dev|github\.com/modelcontextprotocol/go-sdk)(/|$)`)
	reOtelSDKImp       = regexp.MustCompile(`^go\.opentelemetry\.io/otel/sdk(/|$)`)
	reAP2TagAt         = regexp.MustCompile(`ap2\.abcubed3\.dev(/otel)?@v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?`)
	reUCPTagAt         = regexp.MustCompile(`ucp\.abcubed3\.dev(/(otel|connect))?@v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?`)
	reMCPSDKSpace      = regexp.MustCompile(`github\.com/modelcontextprotocol/go-sdk v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?`)
	reConnectRPCSpace  = regexp.MustCompile(`connectrpc\.com/connect v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?`)
	reProtobufSpace    = regexp.MustCompile(`google\.golang\.org/protobuf v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?`)
	reGoSumFilter      = regexp.MustCompile(`^(ap2\.abcubed3\.dev(/otel)? |ucp\.abcubed3\.dev(/(otel|connect))? |github\.com/abcubed3/ucp-ap2-go/)`)
	reMinorSeriesToken = regexp.MustCompile("`v[0-9]+\\.[0-9]+\\.x`")
)

// StandaloneOptions configures RunStandalone.
type StandaloneOptions struct {
	WriteProxyDir string
	Version       string
	Target        string
	CheckDocsOnly bool
}

// RunStandalone verifies standalone (GOWORK=off) module isolation, LICENSE/manifest
// hygiene, README/examples alignment, GoDoc checks, and isolated tests.
func RunStandalone(ctx context.Context, root string, opts StandaloneOptions) error {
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

	ver := strings.TrimSpace(opts.Version)
	if ver == "" {
		ver = strings.TrimSpace(os.Getenv("STANDALONE_VERSION"))
	}
	if ver == "" {
		ver = version.Current(ctx, root, vcs)
	}

	goBin := repoctx.GoBin(ctx)
	allModDirs := make([]string, 0, len(repoctx.AllModules))
	for _, m := range repoctx.AllModules {
		allModDirs = append(allModDirs, filepath.Join(root, filepath.FromSlash(m.Dir)))
	}

	if opts.WriteProxyDir != "" {
		if err := os.MkdirAll(opts.WriteProxyDir, 0o750); err != nil {
			return err
		}
		absProxyDir, err := filepath.Abs(opts.WriteProxyDir)
		if err != nil {
			return err
		}
		if err := mkproxy.WriteModules(absProxyDir, allModDirs, []string{ver}); err != nil {
			return err
		}
		fmt.Printf("Wrote standalone GOPROXY archive (%s) to %s\n", ver, absProxyDir)
		return nil
	}

	ap2Ver, ucpVer, ucpAP2Ver := resolveFamilyVersions(ctx, root, vcs, target, ver)
	if err := assertReadmeAndExamplesVersions(root, target, ver, ap2Ver, ucpVer, ucpAP2Ver); err != nil {
		return err
	}

	fmt.Println("=== Checking GoDoc Example* coverage and doc.go links ===")
	if err := doccheck.Run(root); err != nil {
		return err
	}

	if opts.CheckDocsOnly {
		fmt.Println("=== All docs and GoDoc checks passed ===")
		return nil
	}

	if err := AssertModuleHygiene(ctx, root, goBin); err != nil {
		return err
	}

	workTmp, err := os.MkdirTemp("", "ucp-ap2-standalone-*")
	if err != nil {
		return err
	}
	defer removeWritable(workTmp)

	proxyVersions := collectProxyVersions(root, ver, ap2Ver, ucpVer)
	proxyDir := filepath.Join(workTmp, "proxy")
	if err := os.MkdirAll(proxyDir, 0o750); err != nil {
		return err
	}
	if err := mkproxy.WriteModules(proxyDir, allModDirs, proxyVersions); err != nil {
		return err
	}

	origGoModCacheOut, _ := repoctx.Output(ctx, root, nil, goBin, "env", "GOMODCACHE")
	origGoModCache := strings.TrimSpace(origGoModCacheOut)
	isolatedGoModCache := filepath.Join(workTmp, "gomodcache")
	if err := os.MkdirAll(isolatedGoModCache, 0o750); err != nil {
		return err
	}

	proxyChain := buildStandaloneProxyChain(proxyDir, origGoModCache)
	scratchRoot := filepath.Join(workTmp, "src")
	if err := os.MkdirAll(scratchRoot, 0o750); err != nil {
		return err
	}

	isoEnv := repoctx.MergeEnv(map[string]string{
		"CGO_ENABLED": "0",
		"GOTOOLCHAIN": "local",
		"GOWORK":      "off",
		"GOSUMDB":     "off",
		"GOPROXY":     proxyChain,
		"GOMODCACHE":  isolatedGoModCache,
		"GOFLAGS":     "-modcacherw",
	})

	type standaloneTask struct {
		header string
		run    func(ctx context.Context) ([]byte, error)
	}
	type standaloneResult struct {
		header string
		output []byte
		err    error
	}

	// Copy all module directories up front so examples' relative replace directives
	// (e.g. ../ucp, ../connect) resolve immediately when tasks run in parallel.
	for _, m := range repoctx.AllModules {
		srcDir := filepath.Join(root, filepath.FromSlash(m.Dir))
		dstDir := filepath.Join(scratchRoot, filepath.FromSlash(m.Dir))
		if err := copyDir(srcDir, dstDir); err != nil {
			return err
		}
		filterGoSum(filepath.Join(dstDir, "go.sum"))
	}

	var tasks []standaloneTask
	for _, m := range repoctx.AllModules {
		mod := m
		tasks = append(tasks, standaloneTask{
			header: fmt.Sprintf("=== Verifying standalone %s (GOWORK=off) ===", mod.Dir),
			run: func(taskCtx context.Context) ([]byte, error) {
				srcDir := filepath.Join(root, filepath.FromSlash(mod.Dir))
				dstDir := filepath.Join(scratchRoot, filepath.FromSlash(mod.Dir))

				var buf bytes.Buffer
				out, err := runBuffered(taskCtx, dstDir, isoEnv, goBin, "test", "-mod=mod", "./...")
				buf.Write(out)
				if err != nil {
					return buf.Bytes(), fmt.Errorf("standalone test failed for %s: %w", mod.Dir, err)
				}
				if err := assertFilesIdentical(filepath.Join(srcDir, "go.mod"), filepath.Join(dstDir, "go.mod"), mod.Dir+"/go.mod"); err != nil {
					return buf.Bytes(), err
				}
				out, err = runBuffered(taskCtx, dstDir, isoEnv, goBin, "list", "-m", "all")
				buf.Write(out)
				return buf.Bytes(), err
			},
		})
	}

	tasks = append(tasks, standaloneTask{
		header: "=== Verifying standalone examples (GOWORK=off) ===",
		run: func(taskCtx context.Context) ([]byte, error) {
			exSrc := filepath.Join(root, "examples")
			exDst := filepath.Join(scratchRoot, "examples")
			if err := copyDir(exSrc, exDst); err != nil {
				return nil, err
			}
			var buf bytes.Buffer
			out, err := runBuffered(taskCtx, exDst, isoEnv, goBin, "build", "-mod=readonly", "./...")
			buf.Write(out)
			if err != nil {
				return buf.Bytes(), fmt.Errorf("standalone examples build failed: %w", err)
			}
			out, err = runBuffered(taskCtx, exDst, isoEnv, goBin, "test", "-mod=readonly", "./...")
			buf.Write(out)
			if err != nil {
				return buf.Bytes(), fmt.Errorf("standalone examples test failed: %w", err)
			}
			if err := assertFilesIdentical(filepath.Join(exSrc, "go.mod"), filepath.Join(exDst, "go.mod"), "examples/go.mod"); err != nil {
				return buf.Bytes(), err
			}
			return buf.Bytes(), nil
		},
	})

	manifestEnv := repoctx.MergeEnv(map[string]string{"GOWORK": "off"})
	for _, mod := range []string{"conformance", "samples"} {
		modDir := filepath.Join(root, mod)
		if _, err := os.Stat(filepath.Join(modDir, "go.mod")); os.IsNotExist(err) {
			continue
		}
		modName := mod
		tasks = append(tasks, standaloneTask{
			header: fmt.Sprintf("=== Verifying standalone %s manifest (GOWORK=off) ===", modName),
			run: func(taskCtx context.Context) ([]byte, error) {
				out, err := runBuffered(taskCtx, modDir, manifestEnv, goBin, "list", "-test", "-mod=readonly", "./...")
				if err != nil {
					return out, fmt.Errorf("standalone %s manifest check failed (run GOWORK=off go mod tidy in %s): %w", modName, modName, err)
				}
				return out, nil
			},
		})
	}

	results := make([]standaloneResult, len(tasks))
	maxWorkers := min(4, max(1, runtime.GOMAXPROCS(0)), len(tasks))
	taskCtx, cancelTasks := context.WithCancel(ctx)
	defer cancelTasks()

	sem := make(chan struct{}, maxWorkers)
	var (
		wg       sync.WaitGroup
		errMu    sync.Mutex
		firstErr error
	)
	for i, task := range tasks {
		wg.Go(func() {
			select {
			case sem <- struct{}{}:
			case <-taskCtx.Done():
				results[i] = standaloneResult{header: task.header, err: taskCtx.Err()}
				return
			}
			defer func() { <-sem }()

			out, taskErr := task.run(taskCtx)
			results[i] = standaloneResult{header: task.header, output: out, err: taskErr}
			if taskErr != nil {
				errMu.Lock()
				if firstErr == nil {
					firstErr = taskErr
					cancelTasks()
				}
				errMu.Unlock()
			}
		})
	}
	wg.Wait()

	for _, res := range results {
		fmt.Println(res.header)
		if len(res.output) > 0 {
			_, _ = os.Stdout.Write(res.output)
			if res.output[len(res.output)-1] != '\n' {
				fmt.Println()
			}
		}
	}
	if firstErr != nil {
		return firstErr
	}

	fmt.Println("=== All standalone module checks passed ===")
	return nil
}

func runBuffered(ctx context.Context, dir string, env []string, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...) //nolint:gosec // repo standalone verification command
	cmd.Dir = dir
	if len(env) > 0 {
		cmd.Env = env
	}
	return cmd.CombinedOutput()
}

// AssertModuleInvariants checks lightweight go.mod invariants across all five published modules.
func AssertModuleInvariants(root string) error {
	ap2Mod, err := os.ReadFile(filepath.Join(root, "ap2", "go.mod")) //nolint:gosec // repo-relative path
	if err != nil {
		return err
	}
	if reRequireDirective.Match(ap2Mod) {
		return errors.New("ap2/go.mod must contain zero require directives")
	}
	for _, m := range repoctx.AllModules {
		data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(m.Dir), "go.mod")) //nolint:gosec // repo-relative path
		if err != nil {
			return err
		}
		if reReplaceDirective.Match(data) {
			return fmt.Errorf("%s/go.mod must contain zero replace directives", m.Dir)
		}
	}
	for _, mod := range []string{"otel/ap2", "otel/ucp", "connect"} {
		data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(mod), "go.mod")) //nolint:gosec // repo-relative path
		if err != nil {
			return err
		}
		if strings.Contains(string(data), "go.opentelemetry.io/otel/sdk") {
			return fmt.Errorf("%s/go.mod must not depend on go.opentelemetry.io/otel/sdk", mod)
		}
	}
	ap2OtelMod, err := os.ReadFile(filepath.Join(root, "otel", "ap2", "go.mod")) //nolint:gosec // repo-relative path
	if err != nil {
		return err
	}
	s := string(ap2OtelMod)
	if strings.Contains(s, repoctx.UCPModule) || strings.Contains(s, "github.com/modelcontextprotocol/go-sdk") {
		return errors.New("otel/ap2/go.mod must not depend on ucp.abcubed3.dev or github.com/modelcontextprotocol/go-sdk")
	}
	return nil
}

// AssertModuleHygiene enforces LICENSE identity, canonical Apache-2.0 text,
// go.mod invariants, and Go package import isolation rules.
func AssertModuleHygiene(ctx context.Context, root, goBin string) error {
	fmt.Println("=== Checking published module manifest and LICENSE invariants ===")

	rootLic := filepath.Join(root, "LICENSE")
	info, err := os.Lstat(rootLic)
	if err != nil || !info.Mode().IsRegular() {
		return errors.New("root LICENSE must exist as a regular file (not a symlink)")
	}
	rootLicBytes, err := os.ReadFile(rootLic) //nolint:gosec // repo-relative path
	if err != nil {
		return err
	}
	lines := strings.SplitAfter(string(rootLicBytes), "\n")
	if len(lines) > 176 {
		lines = lines[:176]
	}
	sum := sha256.Sum256([]byte(strings.Join(lines, "")))
	actualSHA := hex.EncodeToString(sum[:])
	if actualSHA != expectedApache2TermsSHA256 {
		return fmt.Errorf("root LICENSE lines 1-176 do not match canonical Apache-2.0 text\n  expected sha256: %s\n  actual sha256:   %s", expectedApache2TermsSHA256, actualSHA)
	}

	for _, m := range repoctx.AllModules {
		modLic := filepath.Join(root, filepath.FromSlash(m.Dir), "LICENSE")
		mInfo, err := os.Lstat(modLic)
		if err != nil || !mInfo.Mode().IsRegular() {
			return fmt.Errorf("%s/LICENSE must exist as a regular file (symlinks are excluded from module zips)", m.Dir)
		}
		b, err := os.ReadFile(modLic) //nolint:gosec // repo-relative path
		if err != nil {
			return err
		}
		if !bytes.Equal(rootLicBytes, b) {
			return fmt.Errorf("%s/LICENSE must be byte-identical to root LICENSE", m.Dir)
		}
	}

	if err := AssertModuleInvariants(root); err != nil {
		return err
	}

	const listFmt = `{{range .Imports}}{{.}}{{"\n"}}{{end}}{{range .TestImports}}{{.}}{{"\n"}}{{end}}{{range .XTestImports}}{{.}}{{"\n"}}{{end}}`
	ap2Env := repoctx.MergeEnv(map[string]string{"GOWORK": "off"})
	ap2Imports, err := repoctx.Output(ctx, filepath.Join(root, "ap2"), ap2Env, goBin, "list", "-f", listFmt, "./...")
	if err != nil {
		return err
	}
	if matchLine(ap2Imports, reAP2ForbiddenImp) {
		return errors.New("./ap2/... must not import any ucp, otel, or connect packages")
	}

	ucpDirect, err := readDirectRequires(filepath.Join(root, "ucp", "go.mod"))
	if err != nil {
		return err
	}
	expectedUCP := []string{repoctx.AP2Module, "github.com/modelcontextprotocol/go-sdk"}
	if !slices.Equal(ucpDirect, expectedUCP) {
		return fmt.Errorf("ucp/go.mod direct requires must be ONLY %v; got %v", expectedUCP, ucpDirect)
	}

	ap2OtelImports, err := repoctx.Output(ctx, root, nil, goBin, "list", "-f", listFmt, "./otel/ap2/...")
	if err != nil {
		return err
	}
	if matchLine(ap2OtelImports, reUCPOrMCPImp) {
		return errors.New("./otel/ap2/... must not import ucp.abcubed3.dev or github.com/modelcontextprotocol/go-sdk")
	}

	for _, mod := range []string{"otel/ap2", "otel/ucp", "connect"} {
		imps, err := repoctx.Output(ctx, root, nil, goBin, "list", "-f", listFmt, "./"+mod+"/...")
		if err != nil {
			return err
		}
		if matchLine(imps, reOtelSDKImp) {
			return fmt.Errorf("./%s/... must not import go.opentelemetry.io/otel/sdk", mod)
		}
	}

	return nil
}

func resolveFamilyVersions(ctx context.Context, root string, v *repoctx.VCS, target, ver string) (ap2Ver, ucpVer, ucpAP2Ver string) {
	ap2Ver, ucpVer, ucpAP2Ver = ver, ver, ver
	if target == "all" {
		ap2Ver = repoctx.MaxSemver(ver, v.LatestModTagVer(ctx, "ap2"))
		ucpVer = repoctx.MaxSemver(ver, v.LatestModTagVer(ctx, "ucp"))
		if ap2Ver != ucpVer {
			if pinned, err := repoctx.ReadGoModRequire(filepath.Join(root, "ucp", "go.mod"), repoctx.AP2Module); err == nil && pinned != "" {
				ucpAP2Ver = pinned
			} else {
				ucpAP2Ver = ap2Ver
			}
		}
	}
	return ap2Ver, ucpVer, ucpAP2Ver
}

func assertReadmeAndExamplesVersions(root, target, ver, ap2Ver, ucpVer, ucpAP2Ver string) error {
	fmt.Printf("=== Checking README, consumer module, site, and SECURITY.md version alignment (target=%s, version=%s, ap2=%s, ucp=%s) ===\n", target, ver, ap2Ver, ucpVer)
	ap2NoV := strings.TrimPrefix(ap2Ver, "v")
	ucpNoV := strings.TrimPrefix(ucpVer, "v")
	ap2Series := "v" + repoctx.SemverMajorMinor(ap2Ver) + ".x"
	ucpSeries := "v" + repoctx.SemverMajorMinor(ucpVer) + ".x"
	var errs []string

	checkContains := func(rel, expected, expVer string) {
		b, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel))) //nolint:gosec // repo-relative path
		if err != nil || !strings.Contains(string(b), expected) {
			errs = append(errs, fmt.Sprintf("%s must contain %q (expected %s)", rel, expected, expVer))
		}
	}

	checkConsumerReq := func(modDir, pkg, expVer string) {
		got, err := repoctx.ReadGoModRequire(filepath.Join(root, modDir, "go.mod"), pkg)
		if err != nil || got != expVer {
			errs = append(errs, fmt.Sprintf("%s/go.mod must require %s %s (got %q)", modDir, pkg, expVer, got))
		}
	}

	checkThirdPartyReadmeDep := func(goModRel, readmeRel, dep string, re *regexp.Regexp) {
		goModPath := filepath.Join(root, filepath.FromSlash(goModRel))
		wantVer, err := repoctx.ReadGoModRequire(goModPath, dep)
		if err != nil {
			errs = append(errs, fmt.Sprintf("failed to read %s require for %s: %v", goModRel, dep, err))
			return
		}
		if wantVer == "" {
			errs = append(errs, fmt.Sprintf("%s is missing required dependency %s", goModRel, dep))
			return
		}
		checkContains(readmeRel, dep+" "+wantVer, wantVer)
		if bad := findMismatchedTags(filepath.Join(root, filepath.FromSlash(readmeRel)), re, " "+wantVer); len(bad) > 0 {
			errs = append(errs, fmt.Sprintf("%s contains mismatched dependency version(s) for %s (expected %s): %s", readmeRel, dep, wantVer, strings.Join(bad, ", ")))
		}
	}

	checkSecurityRow := func(modName, importPath, expSeries string) {
		b, err := os.ReadFile(filepath.Join(root, "SECURITY.md")) //nolint:gosec // repo-relative path
		if err != nil {
			errs = append(errs, fmt.Sprintf("SECURITY.md could not be read (expected %s %s)", modName, expSeries))
			return
		}
		prefix := fmt.Sprintf("| `%s` | `%s` |", modName, importPath)
		wantCell := "`" + expSeries + "`"
		for line := range strings.SplitSeq(string(b), "\n") {
			if strings.HasPrefix(line, prefix) {
				if !strings.Contains(line, wantCell) {
					errs = append(errs, fmt.Sprintf("SECURITY.md row for %s must list %s", modName, wantCell))
				}
				return
			}
		}
		errs = append(errs, fmt.Sprintf("SECURITY.md missing supported versions row for %s (%s)", modName, importPath))
	}

	if target == "all" || target == "ap2" {
		checkContains("README.md", "go get ap2.abcubed3.dev@"+ap2Ver, ap2Ver)
		checkContains("README.md", "go get ap2.abcubed3.dev/otel@"+ap2Ver, ap2Ver)
		checkContains("ap2/README.md", "go get ap2.abcubed3.dev@"+ap2Ver, ap2Ver)
		checkContains("otel/ap2/README.md", "go get ap2.abcubed3.dev/otel@"+ap2Ver, ap2Ver)
		checkContains("otel/ap2/README.md", fmt.Sprintf(`ap2otel.WithInstrumentationVersion(%q)`, ap2NoV), ap2Ver)
		checkContains("sites/ap2/index.html", "go get ap2.abcubed3.dev@"+ap2Ver, ap2Ver)
		checkContains("sites/ap2/script.js", "go get ap2.abcubed3.dev@"+ap2Ver, ap2Ver)
		checkContains("sites/ap2/script.js", "go get ap2.abcubed3.dev/otel@"+ap2Ver, ap2Ver)
		checkConsumerReq("examples", repoctx.AP2Module, ap2Ver)
		checkConsumerReq("examples", repoctx.AP2OtelModule, ap2Ver)
		checkConsumerReq("conformance", repoctx.AP2Module, ap2Ver)
		checkConsumerReq("samples", repoctx.AP2Module, ap2Ver)
		checkSecurityRow("ap2", repoctx.AP2Module, ap2Series)
		checkSecurityRow("otel/ap2", repoctx.AP2OtelModule, ap2Series)

		for _, file := range []string{"README.md", "ap2/README.md", "otel/ap2/README.md", "sites/ap2/index.html", "sites/ap2/script.js"} {
			if bad := findMismatchedTags(filepath.Join(root, filepath.FromSlash(file)), reAP2TagAt, "@"+ap2Ver); len(bad) > 0 {
				errs = append(errs, fmt.Sprintf("%s contains mismatched AP2 module version tag(s) (expected %s): %s", file, ap2Ver, strings.Join(bad, ", ")))
			}
		}
	}

	if target == "all" || target == "ucp" {
		checkContains("README.md", "go get ucp.abcubed3.dev@"+ucpVer, ucpVer)
		checkContains("README.md", "go get ucp.abcubed3.dev/otel@"+ucpVer, ucpVer)
		checkContains("README.md", "go get ucp.abcubed3.dev/connect@"+ucpVer, ucpVer)
		checkContains("ucp/README.md", "go get ucp.abcubed3.dev@"+ucpVer, ucpVer)
		if target == "all" {
			checkContains("ucp/README.md", "ap2.abcubed3.dev "+ucpAP2Ver, ucpAP2Ver)
		}
		checkContains("otel/ucp/README.md", "go get ucp.abcubed3.dev/otel@"+ucpVer, ucpVer)
		checkContains("otel/ucp/README.md", fmt.Sprintf(`ucpotel.WithInstrumentationVersion(%q)`, ucpNoV), ucpVer)
		checkContains("connect/README.md", "go get ucp.abcubed3.dev/connect@"+ucpVer, ucpVer)
		checkThirdPartyReadmeDep("ucp/go.mod", "ucp/README.md", "github.com/modelcontextprotocol/go-sdk", reMCPSDKSpace)
		checkThirdPartyReadmeDep("connect/go.mod", "connect/README.md", "connectrpc.com/connect", reConnectRPCSpace)
		checkThirdPartyReadmeDep("connect/go.mod", "connect/README.md", "google.golang.org/protobuf", reProtobufSpace)
		checkContains("sites/ucp/index.html", "go get ucp.abcubed3.dev@"+ucpVer, ucpVer)
		checkContains("sites/ucp/script.js", "go get ucp.abcubed3.dev@"+ucpVer, ucpVer)
		checkContains("sites/ucp/script.js", "go get ucp.abcubed3.dev/otel@"+ucpVer, ucpVer)
		checkContains("ucp/transport/mcp/protocol.go", fmt.Sprintf(`SDKImplementationVersion = %q`, ucpNoV), ucpVer)
		checkConsumerReq("examples", repoctx.UCPModule, ucpVer)
		checkConsumerReq("examples", repoctx.UCPOtelModule, ucpVer)
		checkConsumerReq("examples", repoctx.ConnectModule, ucpVer)
		checkConsumerReq("conformance", repoctx.UCPModule, ucpVer)
		checkConsumerReq("samples", repoctx.UCPModule, ucpVer)
		checkSecurityRow("ucp", repoctx.UCPModule, ucpSeries)
		checkSecurityRow("otel/ucp", repoctx.UCPOtelModule, ucpSeries)
		checkSecurityRow("connect", repoctx.ConnectModule, ucpSeries)

		for _, file := range []string{"README.md", "ucp/README.md", "otel/ucp/README.md", "connect/README.md", "sites/ucp/index.html", "sites/ucp/script.js"} {
			if bad := findMismatchedTags(filepath.Join(root, filepath.FromSlash(file)), reUCPTagAt, "@"+ucpVer); len(bad) > 0 {
				errs = append(errs, fmt.Sprintf("%s contains mismatched UCP module version tag(s) (expected %s): %s", file, ucpVer, strings.Join(bad, ", ")))
			}
		}
	}

	if target == "all" && ap2Series == ucpSeries {
		checkContains("SECURITY.md", fmt.Sprintf("the active `%s` line", ap2Series), ap2Series)
	}
	errs = append(errs, checkSecurityMDVersions(root, target, ap2Ver, ucpVer)...)

	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "\n"))
	}
	return nil
}

func minorSeries(ver string) string {
	trimmed := strings.TrimPrefix(strings.TrimSpace(ver), "v")
	parts := strings.Split(trimmed, ".")
	if len(parts) < 2 || parts[0] == "" || parts[1] == "" {
		return ""
	}
	return "v" + parts[0] + "." + parts[1] + ".x"
}

func checkSecurityMDVersions(root, target, ap2Ver, ucpVer string) []string {
	data, err := os.ReadFile(filepath.Join(root, "SECURITY.md")) //nolint:gosec // repo-relative path
	if err != nil {
		return []string{fmt.Sprintf("read SECURITY.md: %v", err)}
	}
	text := string(data)

	// Inspect the Supported Versions section up to the next level-2 heading.
	section := text
	if idx := strings.Index(section, "## Supported Versions"); idx >= 0 {
		section = section[idx+len("## Supported Versions"):]
		if nextIdx := strings.Index(section, "\n## "); nextIdx >= 0 {
			section = section[:nextIdx]
		}
	}

	found := make(map[string]string)
	for line := range strings.SplitSeq(section, "\n") {
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(trimmed, "|") {
			continue
		}
		cols := strings.Split(strings.Trim(trimmed, "|"), "|")
		if len(cols) < 3 {
			continue
		}
		mod := strings.Trim(strings.TrimSpace(cols[0]), "`")
		verCol := strings.Trim(strings.TrimSpace(cols[2]), "`")
		if mod == "" || mod == "Module" || strings.HasPrefix(mod, "-") {
			continue
		}
		found[mod] = verCol
	}

	ap2Series := minorSeries(ap2Ver)
	ucpSeries := minorSeries(ucpVer)

	type modExpect struct {
		mod    string
		series string
	}
	var expected []modExpect
	if target == "all" || target == "ap2" {
		expected = append(expected,
			modExpect{"ap2", ap2Series},
			modExpect{"otel/ap2", ap2Series},
		)
	}
	if target == "all" || target == "ucp" {
		expected = append(expected,
			modExpect{"ucp", ucpSeries},
			modExpect{"otel/ucp", ucpSeries},
			modExpect{"connect", ucpSeries},
		)
	}

	var errs []string
	for _, exp := range expected {
		if exp.series == "" {
			continue
		}
		got, ok := found[exp.mod]
		if !ok {
			errs = append(errs, fmt.Sprintf("SECURITY.md Supported Versions table is missing module row %q (expected %s)", exp.mod, exp.series))
			continue
		}
		if got != exp.series {
			errs = append(errs, fmt.Sprintf("SECURITY.md Supported Versions row for %q is %q, want %q (active minor release series)", exp.mod, got, exp.series))
		}
	}

	if target == "all" && ap2Series != "" && ap2Series == ucpSeries {
		wantToken := "`" + ap2Series + "`"
		for _, tok := range reMinorSeriesToken.FindAllString(section, -1) {
			if tok != wantToken {
				errs = append(errs, fmt.Sprintf("SECURITY.md Supported Versions section contains stale version series %s (expected %s)", tok, wantToken))
			}
		}
	}

	return errs
}

func findMismatchedTags(path string, re *regexp.Regexp, expectedSuffix string) []string {
	data, err := os.ReadFile(path) //nolint:gosec // repo-relative path
	if err != nil {
		return nil
	}
	var bad []string
	for _, m := range re.FindAllString(string(data), -1) {
		if !strings.HasSuffix(m, expectedSuffix) {
			bad = append(bad, m)
		}
	}
	return bad
}

func collectProxyVersions(root, ver, ap2Ver, ucpVer string) []string {
	versions := []string{ver, ap2Ver, ucpVer}
	for _, mod := range []string{"ucp", "otel/ap2", "otel/ucp", "connect"} {
		gomod := filepath.Join(root, filepath.FromSlash(mod), "go.mod")
		if v, err := repoctx.ReadGoModRequire(gomod, repoctx.AP2Module); err == nil && v != "" {
			versions = append(versions, v)
		}
		if v, err := repoctx.ReadGoModRequire(gomod, repoctx.UCPModule); err == nil && v != "" {
			versions = append(versions, v)
		}
	}
	return mkproxy.SplitVersions(strings.Join(versions, ","))
}

func buildStandaloneProxyChain(proxyDir, origGoModCache string) string {
	if fb := strings.TrimSpace(os.Getenv("GOPROXY_FALLBACK")); fb != "" {
		return "file://" + proxyDir + "," + fb
	}
	dlDir := filepath.Join(origGoModCache, "cache", "download")
	if info, err := os.Stat(dlDir); err == nil && info.IsDir() {
		return "file://" + proxyDir + ",file://" + dlDir + ",https://proxy.golang.org,direct"
	}
	return "file://" + proxyDir + ",https://proxy.golang.org,direct"
}

func readDirectRequires(goModPath string) ([]string, error) {
	data, err := os.ReadFile(goModPath) //nolint:gosec // repo-relative path
	if err != nil {
		return nil, err
	}
	var out []string
	inReq := false
	for line := range strings.SplitSeq(string(data), "\n") {
		if code, comment, hasComment := strings.Cut(line, "//"); hasComment {
			if strings.Contains(comment, "indirect") {
				continue
			}
			line = code
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if fields[0] == "require" && len(fields) >= 2 && fields[1] == "(" {
			inReq = true
			continue
		}
		if inReq && fields[0] == ")" {
			inReq = false
			continue
		}
		if inReq {
			out = append(out, fields[0])
		} else if fields[0] == "require" && len(fields) >= 2 {
			out = append(out, fields[1])
		}
	}
	slices.Sort(out)
	return out, nil
}

func matchLine(text string, re *regexp.Regexp) bool {
	for line := range strings.SplitSeq(text, "\n") {
		if re.MatchString(strings.TrimSpace(line)) {
			return true
		}
	}
	return false
}

func filterGoSum(goSumPath string) {
	data, err := os.ReadFile(goSumPath) //nolint:gosec // temp scratch path
	if err != nil {
		return
	}
	var kept []string
	for line := range strings.SplitSeq(string(data), "\n") {
		if line == "" || reGoSumFilter.MatchString(line) {
			continue
		}
		kept = append(kept, line)
	}
	out := ""
	if len(kept) > 0 {
		out = strings.Join(kept, "\n") + "\n"
	}
	_ = os.WriteFile(goSumPath, []byte(out), 0o600) //nolint:gosec // temp scratch path
}

func assertFilesIdentical(src, dst, label string) error {
	a, err := os.ReadFile(src) //nolint:gosec // repo path
	if err != nil {
		return err
	}
	b, err := os.ReadFile(dst) //nolint:gosec // scratch path
	if err != nil {
		return err
	}
	if !bytes.Equal(a, b) {
		return fmt.Errorf("standalone test/build modified %s (run go mod tidy)", label)
	}
	return nil
}

func copyDir(src, dst string) error {
	return filepath.WalkDir(src, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == ".git" || d.Name() == ".jj" {
				return filepath.SkipDir
			}
			return os.MkdirAll(filepath.Join(dst, rel), 0o750)
		}
		if d.Type()&os.ModeSymlink != 0 {
			target, err := os.Readlink(path)
			if err != nil {
				return err
			}
			return os.Symlink(target, filepath.Join(dst, rel)) //nolint:gosec // copying trusted repo tree to temp dir
		}
		if !d.Type().IsRegular() {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		return copyFile(path, filepath.Join(dst, rel), info.Mode().Perm())
	})
}

func copyFile(src, dst string, perm fs.FileMode) (retErr error) {
	in, err := os.Open(src) //nolint:gosec // repo/temp copy
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, perm) //nolint:gosec // repo/temp copy
	if err != nil {
		return err
	}
	defer func() {
		if cErr := out.Close(); cErr != nil && retErr == nil {
			retErr = cErr
		}
	}()
	_, err = io.Copy(out, in)
	return err
}

func removeWritable(dir string) {
	_ = filepath.WalkDir(dir, func(path string, d fs.DirEntry, _ error) error {
		if d == nil {
			return nil
		}
		if info, err := d.Info(); err == nil {
			_ = os.Chmod(path, info.Mode()|0o200) //nolint:gosec // making temp dir removable
		}
		return nil
	})
	_ = os.RemoveAll(dir)
}
