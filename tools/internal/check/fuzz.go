package check

import (
	"context"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"

	"github.com/abcubed3/ucp-ap2-go/tools/internal/repoctx"
)

// FuzzOptions configures RunFuzz.
type FuzzOptions struct {
	FuzzTime string
	Jobs     int
	ListOnly bool
}

func resolveFuzzParallelism(jobs, numTargets, maxProcs int) (effectiveJobs, perTargetParallel int) {
	if jobs <= 1 || numTargets <= 1 {
		return 1, 0
	}
	effectiveJobs = min(jobs, numTargets)
	perTargetParallel = max(1, maxProcs/effectiveJobs)
	return effectiveJobs, perTargetParallel
}

// FuzzTarget identifies a single Go fuzz test function within a workspace module.
type FuzzTarget struct {
	ModuleDir string // relative to repo root, e.g. "ucp"
	PkgPath   string // relative to ModuleDir, e.g. "./signing" or "."
	Name      string // e.g. "FuzzVerifyHTTPResponseSignature"
}

// DiscoverFuzzTargets parses go.work to enumerate workspace modules and walks
// each module's *_test.go files to find all top-level func Fuzz*(f *testing.F)
// definitions, sorted deterministically by (ModuleDir, PkgPath, Name).
func DiscoverFuzzTargets(root string) ([]FuzzTarget, error) {
	modDirs, err := readGoWorkModules(root)
	if err != nil {
		return nil, err
	}

	var targets []FuzzTarget
	fset := token.NewFileSet()

	for _, modDir := range modDirs {
		absModDir := filepath.Join(root, filepath.FromSlash(modDir))
		walkErr := filepath.WalkDir(absModDir, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			name := d.Name()
			if d.IsDir() {
				if path != absModDir && (strings.HasPrefix(name, ".") || name == "testdata" || name == "vendor") {
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(name, "_test.go") {
				return nil
			}

			file, parseErr := parser.ParseFile(fset, path, nil, parser.ParseComments)
			if parseErr != nil {
				return fmt.Errorf("parse %s: %w", path, parseErr)
			}
			if hasBuildIgnore(file) {
				return nil
			}

			relPkgDir, relErr := filepath.Rel(absModDir, filepath.Dir(path))
			if relErr != nil {
				return relErr
			}
			pkgPath := "."
			if relPkgDir != "." {
				pkgPath = "./" + filepath.ToSlash(relPkgDir)
			}

			for _, decl := range file.Decls {
				fn, ok := decl.(*ast.FuncDecl)
				if !ok || fn.Recv != nil {
					continue
				}
				if isFuzzFunc(fn) {
					targets = append(targets, FuzzTarget{
						ModuleDir: modDir,
						PkgPath:   pkgPath,
						Name:      fn.Name.Name,
					})
				}
			}
			return nil
		})
		if walkErr != nil {
			return nil, walkErr
		}
	}

	slices.SortFunc(targets, func(a, b FuzzTarget) int {
		if c := strings.Compare(a.ModuleDir, b.ModuleDir); c != 0 {
			return c
		}
		if c := strings.Compare(a.PkgPath, b.PkgPath); c != 0 {
			return c
		}
		return strings.Compare(a.Name, b.Name)
	})
	return targets, nil
}

// RunFuzz discovers all workspace fuzz targets and executes each one in its own
// single-package `go test -run=^$ -fuzz=^<Name>$ -fuzztime=<fuzztime> <pkg>` invocation.
func RunFuzz(ctx context.Context, root string, opts FuzzOptions) error {
	fuzzTime := strings.TrimSpace(opts.FuzzTime)
	if fuzzTime == "" {
		fuzzTime = "15s"
	}

	targets, err := DiscoverFuzzTargets(root)
	if err != nil {
		return err
	}
	if len(targets) == 0 {
		return errors.New("no Go fuzz targets discovered across workspace modules")
	}

	if opts.ListOnly {
		for _, t := range targets {
			fmt.Printf("%s %s %s\n", t.ModuleDir, t.PkgPath, t.Name)
		}
		return nil
	}

	goBin := repoctx.GoBin(ctx)
	effectiveJobs, perTargetParallel := resolveFuzzParallelism(opts.Jobs, len(targets), runtime.GOMAXPROCS(0))
	if effectiveJobs == 1 {
		fmt.Printf("=== Running %d discovered fuzz target(s) (-fuzztime=%s) ===\n", len(targets), fuzzTime)
		for _, t := range targets {
			fmt.Printf("=== Fuzzing %s (%s): %s ===\n", t.ModuleDir, t.PkgPath, t.Name)
			modDir := filepath.Join(root, filepath.FromSlash(t.ModuleDir))
			if err := repoctx.Run(ctx, modDir, nil, goBin,
				"test",
				"-run=^$",
				"-fuzz=^"+t.Name+"$",
				"-fuzztime="+fuzzTime,
				t.PkgPath,
			); err != nil {
				return fmt.Errorf("fuzz target %s (%s/%s) failed: %w", t.Name, t.ModuleDir, t.PkgPath, err)
			}
		}
		fmt.Printf("OK: all %d fuzz target(s) passed.\n", len(targets))
		return nil
	}

	fmt.Printf("=== Running %d discovered fuzz target(s) (-fuzztime=%s, -jobs=%d, -parallel=%d) ===\n",
		len(targets), fuzzTime, effectiveJobs, perTargetParallel)

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	sem := make(chan struct{}, effectiveJobs)
	var (
		wg       sync.WaitGroup
		outMu    sync.Mutex
		errMu    sync.Mutex
		firstErr error
	)

	for _, t := range targets {
		wg.Go(func() {
			select {
			case sem <- struct{}{}:
			case <-runCtx.Done():
				return
			}
			defer func() { <-sem }()

			modDir := filepath.Join(root, filepath.FromSlash(t.ModuleDir))
			args := []string{
				"test",
				"-run=^$",
				"-fuzz=^" + t.Name + "$",
				"-fuzztime=" + fuzzTime,
				fmt.Sprintf("-parallel=%d", perTargetParallel),
				t.PkgPath,
			}
			cmd := exec.CommandContext(runCtx, goBin, args...) //nolint:gosec // repo-discovered fuzz invocation
			cmd.Dir = modDir
			out, err := cmd.CombinedOutput()

			outMu.Lock()
			fmt.Printf("=== Fuzzing %s (%s): %s ===\n", t.ModuleDir, t.PkgPath, t.Name)
			if len(out) > 0 {
				_, _ = os.Stdout.Write(out)
				if out[len(out)-1] != '\n' {
					fmt.Println()
				}
			}
			outMu.Unlock()

			if err != nil {
				errMu.Lock()
				if firstErr == nil {
					firstErr = fmt.Errorf("fuzz target %s (%s/%s) failed: %w", t.Name, t.ModuleDir, t.PkgPath, err)
					cancel()
				} else if !errors.Is(err, context.Canceled) {
					// Keep the first failure recorded while logging already handled above.
					_ = err
				}
				errMu.Unlock()
			}
		})
	}

	wg.Wait()
	if firstErr != nil {
		return firstErr
	}
	fmt.Printf("OK: all %d fuzz target(s) passed.\n", len(targets))
	return nil
}

func readGoWorkModules(root string) ([]string, error) {
	data, err := os.ReadFile(filepath.Join(root, "go.work")) //nolint:gosec // repo-relative path
	if err != nil {
		return nil, fmt.Errorf("read go.work: %w", err)
	}
	var mods []string
	inUse := false
	for line := range strings.SplitSeq(string(data), "\n") {
		if idx := strings.Index(line, "//"); idx >= 0 {
			line = line[:idx]
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if fields[0] == "use" {
			if len(fields) >= 2 && fields[1] == "(" {
				inUse = true
				continue
			}
			if len(fields) >= 2 {
				mods = append(mods, normalizeModDir(fields[1]))
			}
			continue
		}
		if inUse {
			if fields[0] == ")" {
				inUse = false
				continue
			}
			mods = append(mods, normalizeModDir(fields[0]))
		}
	}
	if len(mods) == 0 {
		return nil, errors.New("no workspace modules found in go.work")
	}
	slices.Sort(mods)
	return slices.Compact(mods), nil
}

func normalizeModDir(raw string) string {
	trimmed := strings.Trim(raw, `"`)
	cleaned := filepath.ToSlash(filepath.Clean(trimmed))
	return strings.TrimPrefix(cleaned, "./")
}

func hasBuildIgnore(file *ast.File) bool {
	for _, cg := range file.Comments {
		if cg.Pos() >= file.Package {
			break
		}
		for _, c := range cg.List {
			text := strings.TrimSpace(strings.TrimPrefix(c.Text, "//"))
			if text == "go:build ignore" || text == "+build ignore" {
				return true
			}
		}
	}
	return false
}

func isFuzzFunc(fn *ast.FuncDecl) bool {
	name := fn.Name.Name
	if !strings.HasPrefix(name, "Fuzz") || len(name) == len("Fuzz") {
		return false
	}
	if fn.Type == nil || fn.Type.Params == nil || len(fn.Type.Params.List) != 1 {
		return false
	}
	param := fn.Type.Params.List[0]
	if len(param.Names) > 1 {
		return false
	}
	star, ok := param.Type.(*ast.StarExpr)
	if !ok {
		return false
	}
	switch x := star.X.(type) {
	case *ast.SelectorExpr:
		ident, ok := x.X.(*ast.Ident)
		return ok && ident.Name == "testing" && x.Sel.Name == "F"
	case *ast.Ident:
		return x.Name == "F"
	default:
		return false
	}
}
