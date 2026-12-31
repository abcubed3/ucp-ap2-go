package check

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/abcubed3/ucp-ap2-go/tools/internal/mkproxy"
	"github.com/abcubed3/ucp-ap2-go/tools/internal/repoctx"
	"github.com/abcubed3/ucp-ap2-go/tools/internal/version"
)

// GoreleaseOptions configures RunGorelease.
type GoreleaseOptions struct {
	Target  string
	Version string
}

// FindGorelease locates the gorelease binary on PATH or under GOPATH/bin.
func FindGorelease(ctx context.Context, goBin string) (string, error) {
	if p, err := exec.LookPath("gorelease"); err == nil {
		return p, nil
	}
	gopathOut, err := repoctx.Output(ctx, "", nil, goBin, "env", "GOPATH")
	if err == nil {
		candidate := filepath.Join(strings.TrimSpace(gopathOut), "bin", "gorelease")
		if info, statErr := os.Stat(candidate); statErr == nil && !info.IsDir() {
			return candidate, nil
		}
	}
	return "", fmt.Errorf("gorelease not found; install with: go install golang.org/x/exp/cmd/gorelease@%s", repoctx.PinnedGoreleaseVersion)
}

func anyTargetModuleTagged(ctx context.Context, vcs *repoctx.VCS, targetMods []string, ver string) bool {
	for _, mod := range targetMods {
		if vcs.TagExistsLocal(ctx, mod+"/"+ver) {
			return true
		}
	}
	return false
}

func resolveGoreleaseVersion(ctx context.Context, root string, vcs *repoctx.VCS, targetMods []string, explicit string) (ver, note string, err error) {
	ver, err = version.ResolveExisting(ctx, root, vcs, explicit)
	if err != nil {
		return "", "", err
	}
	if strings.TrimSpace(explicit) != "" || !anyTargetModuleTagged(ctx, vcs, targetMods, ver) {
		return ver, "", nil
	}
	nextVer, bump, reason, err := version.Next(ctx, root, vcs, "auto", "")
	if err != nil {
		return "", "", err
	}
	note = fmt.Sprintf("Active version %s is already tagged; checking against auto-inferred next version %s (%s — %s)", ver, nextVer, bump, reason)
	return nextVer, note, nil
}

// RunGorelease runs gorelease API compatibility checks across the selected module family.
func RunGorelease(ctx context.Context, root string, opts GoreleaseOptions) error {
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
	targetMods, err := repoctx.TargetModules(target)
	if err != nil {
		return err
	}
	ver, verNote, err := resolveGoreleaseVersion(ctx, root, vcs, targetMods, opts.Version)
	if err != nil {
		return err
	}
	if verNote != "" {
		fmt.Println(verNote)
	}
	goBin := repoctx.GoBin(ctx)
	activeToolchainOut, err := repoctx.Output(ctx, root, nil, goBin, "env", "GOVERSION")
	if err != nil {
		return err
	}
	activeToolchain := strings.TrimSpace(activeToolchainOut)
	proxyURL := repoctx.RunGoProxyURL()

	goreleaseBin, err := FindGorelease(ctx, goBin)
	if err != nil {
		return err
	}

	tmpDir, err := os.MkdirTemp("", "ucp-ap2-gorelease-*")
	if err != nil {
		return err
	}
	defer removeWritable(tmpDir)

	preProxyDir := filepath.Join(tmpDir, "proxy")
	if err := os.MkdirAll(preProxyDir, 0o750); err != nil {
		return err
	}
	allModDirs := make([]string, 0, len(repoctx.AllModules))
	for _, m := range repoctx.AllModules {
		allModDirs = append(allModDirs, filepath.Join(root, filepath.FromSlash(m.Dir)))
	}
	if err := mkproxy.WriteModules(preProxyDir, allModDirs, []string{ver}); err != nil {
		return err
	}

	origGoModCacheOut, _ := repoctx.Output(ctx, root, nil, goBin, "env", "GOMODCACHE")
	origGoModCache := strings.TrimSpace(origGoModCacheOut)
	isolatedGoModCache := filepath.Join(tmpDir, "gomodcache")
	if err := os.MkdirAll(isolatedGoModCache, 0o750); err != nil {
		return err
	}

	dlDir := filepath.Join(origGoModCache, "cache", "download")
	baseFallback := proxyURL + ",direct"
	publishedChain := proxyURL + "|file://" + preProxyDir + ",direct"
	if info, statErr := os.Stat(dlDir); statErr == nil && info.IsDir() {
		baseFallback = "file://" + dlDir + "," + proxyURL + ",direct"
		publishedChain = proxyURL + "|file://" + dlDir + "|file://" + preProxyDir + ",direct"
	}

	ap2DepVer := ver
	if target == "ucp" {
		ap2DepVer, err = repoctx.ReadGoModRequire(filepath.Join(root, "ucp", "go.mod"), repoctx.AP2Module)
		if err != nil || ap2DepVer == "" {
			return errors.New("could not determine pinned ap2.abcubed3.dev version from ucp/go.mod")
		}
	}

	fmt.Printf("=== Running gorelease API compatibility checks (target=%s, version=%s, ap2_dep=%s) ===\n", target, ver, ap2DepVer)
	failed := false
	goDir := filepath.Dir(goBin)
	pathEnv := goDir + string(os.PathListSeparator) + os.Getenv("PATH")

	for _, mod := range targetMods {
		tags := vcs.ListLocalTags(ctx, mod+"/v*")
		latestTag := ""
		prevTag := ""
		if len(tags) > 0 {
			latestTag = tags[0]
		}
		for _, t := range tags {
			if t != mod+"/"+ver {
				prevTag = t
				break
			}
		}

		modSlug := strings.ReplaceAll(mod, "/", "-")
		scratchMod := filepath.Join(tmpDir, "src", filepath.FromSlash(mod))
		if err := os.MkdirAll(filepath.Dir(scratchMod), 0o750); err != nil {
			return err
		}
		if err := copyDir(filepath.Join(root, filepath.FromSlash(mod)), scratchMod); err != nil {
			return err
		}

		curModPath, err := repoctx.ModulePath(mod)
		if err != nil {
			return err
		}
		isPublished := latestTag == mod+"/"+ver
		publishedMigrated := false
		if isPublished {
			if tagPath := vcs.TagModulePath(ctx, latestTag, mod); tagPath != "" && tagPath != curModPath {
				publishedMigrated = true
			}
		}

		modUnreleasedProxy := baseFallback
		copyModToProxy := func(dstProxy string, modPath string) error {
			// Copy only <modPath>/@v so nested vanity modules (e.g. ap2.abcubed3.dev/otel,
			// ucp.abcubed3.dev/otel, ucp.abcubed3.dev/connect) are not shadowed at the target version.
			src := filepath.Join(preProxyDir, filepath.FromSlash(modPath), "@v")
			dst := filepath.Join(dstProxy, filepath.FromSlash(modPath), "@v")
			return copyDir(src, dst)
		}
		switch {
		case target == "ucp":
			if mod == "otel/ucp" || mod == "connect" {
				mpd := filepath.Join(tmpDir, "proxy-"+modSlug)
				if err := copyModToProxy(mpd, repoctx.UCPModule); err != nil {
					return err
				}
				modUnreleasedProxy = "file://" + mpd + "," + baseFallback
			}
		case mod == "ucp" || mod == "otel/ap2":
			mpd := filepath.Join(tmpDir, "proxy-"+modSlug)
			if err := copyModToProxy(mpd, repoctx.AP2Module); err != nil {
				return err
			}
			modUnreleasedProxy = "file://" + mpd + "," + baseFallback
		case mod == "otel/ucp" || mod == "connect":
			mpd := filepath.Join(tmpDir, "proxy-"+modSlug)
			if err := copyModToProxy(mpd, repoctx.AP2Module); err != nil {
				return err
			}
			if err := copyModToProxy(mpd, repoctx.UCPModule); err != nil {
				return err
			}
			modUnreleasedProxy = "file://" + mpd + "," + baseFallback
		}

		tidyProxy := modUnreleasedProxy
		if isPublished && !publishedMigrated {
			tidyProxy = publishedChain
		}

		tidyEnv := repoctx.MergeEnv(map[string]string{
			"GOWORK":      "off",
			"GOTOOLCHAIN": activeToolchain,
			"GOSUMDB":     "off",
			"GOMODCACHE":  isolatedGoModCache,
			"GOFLAGS":     "-modcacherw",
			"GOPROXY":     tidyProxy,
		})
		if (mod == "ucp" || mod == "otel/ap2") && target != "ucp" {
			if err := repoctx.Run(ctx, scratchMod, tidyEnv, goBin, "mod", "edit", "-require="+repoctx.AP2Module+"@"+ap2DepVer); err != nil {
				return err
			}
			if err := repoctx.Run(ctx, scratchMod, tidyEnv, goBin, "mod", "tidy"); err != nil {
				return err
			}
		} else if mod == "otel/ucp" || mod == "connect" {
			if err := repoctx.Run(ctx, scratchMod, tidyEnv, goBin, "mod", "edit", "-require="+repoctx.AP2Module+"@"+ap2DepVer, "-require="+repoctx.UCPModule+"@"+ver); err != nil {
				return err
			}
			if err := repoctx.Run(ctx, scratchMod, tidyEnv, goBin, "mod", "tidy"); err != nil {
				return err
			}
		}

		runGR := func(proxy string, args ...string) (string, error) {
			env := repoctx.MergeEnv(map[string]string{
				"PATH":        pathEnv,
				"GOWORK":      "off",
				"GOTOOLCHAIN": activeToolchain,
				"GOSUMDB":     "off",
				"GOMODCACHE":  isolatedGoModCache,
				"GOFLAGS":     "-modcacherw",
				"GOPROXY":     proxy,
			})
			return repoctx.Output(ctx, scratchMod, env, goreleaseBin, args...)
		}

		if isPublished && !publishedMigrated {
			fmt.Printf("Checking %s against published tag %s/%s (target version unchanged)...\n", mod, mod, ver)
			out, _ := runGR(publishedChain, "-base="+ver)
			if strings.Contains(out, "## errors in release version") {
				fmt.Print(out)
				fmt.Fprintf(os.Stderr, "ERROR: gorelease reported build errors for %s against published %s/%s.\n", mod, mod, ver)
				failed = true
				continue
			}
			if strings.Contains(out, "## incompatible changes") {
				fmt.Print(out)
				fmt.Fprintf(os.Stderr, "ERROR: %s has incompatible API changes relative to published %s/%s, but target version is still %s.\n", mod, mod, ver, ver)
				fmt.Fprintln(os.Stderr, "       Run 'task release:prepare' to bump the release version (at least a minor bump for v0.x breaking changes), sync READMEs, and update CHANGELOG.md.")
				failed = true
				continue
			}
			fmt.Printf("OK: %s has no incompatible API changes relative to published %s/%s.\n", mod, mod, ver)
			continue
		}

		baseVer := "none"
		if publishedMigrated {
			fmt.Printf("Note: %s module path migrated since %s; checking with -base=none.\n", mod, latestTag)
		} else if prevTag != "" {
			if prevPath := vcs.TagModulePath(ctx, prevTag, mod); prevPath != "" && prevPath != curModPath {
				fmt.Printf("Note: %s module path migrated since %s; checking with -base=none.\n", mod, prevTag)
			} else {
				baseVer = strings.TrimPrefix(prevTag, mod+"/")
			}
		}

		fmt.Printf("Checking %s with gorelease -base=%s -version=%s...\n", mod, baseVer, ver)
		out, grErr := runGR(modUnreleasedProxy, "-base="+baseVer, "-version="+ver)
		if grErr != nil {
			fmt.Print(out)
			fmt.Fprintf(os.Stderr, "ERROR: gorelease failed for %s (-base=%s -version=%s): %v\n", mod, baseVer, ver, grErr)
			failed = true
			continue
		}

		if baseVer != "none" && strings.Contains(out, "## incompatible changes") {
			if repoctx.SemverMajor(baseVer) == "0" && repoctx.SemverMajor(ver) == "0" && repoctx.SemverMajorMinor(baseVer) == repoctx.SemverMajorMinor(ver) {
				fmt.Print(out)
				fmt.Fprintf(os.Stderr, "ERROR: %s has incompatible API changes relative to %s; a v0.x patch bump (%s) is not allowed. Bump at least the minor version.\n", mod, baseVer, ver)
				failed = true
				continue
			}
		}
		fmt.Printf("OK: %s passed gorelease (-base=%s -version=%s).\n", mod, baseVer, ver)
	}

	if failed {
		return errors.New("one or more gorelease compatibility checks failed")
	}
	fmt.Printf("=== All gorelease compatibility checks passed (%s) ===\n", ver)
	return nil
}
