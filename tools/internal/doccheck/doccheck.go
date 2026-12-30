// Package doccheck validates GoDoc Example* coverage, doc.go bracketed link
// resolution, and public package documentation coverage across READMEs, doc.go,
// and AGENTS.md.
package doccheck

import (
	"errors"
	"fmt"
	"go/ast"
	"go/doc/comment"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/abcubed3/ucp-ap2-go/tools/internal/repoctx"
)

const repoModuleRoot = "github.com/abcubed3/ucp-ap2-go"

var (
	outputCommentRe  = regexp.MustCompile(`(?i)^//\s*(unordered\s+)?output:`)
	unresolvedLinkRe = regexp.MustCompile(`\[([A-Za-z_][A-Za-z0-9_./-]*(?:\.[A-Za-z_][A-Za-z0-9_]*)?)\]`)
)

type pkgInfo struct {
	mod        string
	importPath string
	dir        string
	symbols    map[string]bool
	imports    map[string]string
}

// Run executes all GoDoc Example*, doc.go link, and public package doc checks against root.
func Run(root string) error {
	allModules := []string{"ap2", "ucp", "otel/ap2", "otel/ucp", "connect"}
	pkgs, err := indexPackages(root, allModules)
	if err != nil {
		return fmt.Errorf("doccheck: index packages: %w", err)
	}

	var failures []string

	sortedPaths := make([]string, 0, len(pkgs))
	for ip := range pkgs {
		sortedPaths = append(sortedPaths, ip)
	}
	sort.Strings(sortedPaths)

	for _, ip := range sortedPaths {
		info := pkgs[ip]
		if hasInternalSegment(ip) || isDirectiveOnlyPackage(ip) {
			continue
		}
		ok, err := hasRunnableExample(info.dir)
		if err != nil {
			failures = append(failures, fmt.Sprintf("example scan %s: %v", ip, err))
			continue
		}
		if !ok {
			failures = append(failures, fmt.Sprintf("missing runnable Example* test with // Output: in public package %s", ip))
		}
	}

	for _, ip := range sortedPaths {
		info := pkgs[ip]
		docFile := filepath.Join(info.dir, "doc.go")
		if _, err := os.Stat(docFile); err != nil {
			continue
		}
		docFailures, err := checkDocFile(docFile, info, pkgs)
		if err != nil {
			failures = append(failures, fmt.Sprintf("doc check %s: %v", docFile, err))
			continue
		}
		failures = append(failures, docFailures...)
	}

	failures = append(failures, checkPublicPackageDocs(root, sortedPaths, pkgs)...)
	failures = append(failures, checkStateStoreDocs(root, pkgs)...)

	if len(failures) > 0 {
		var b strings.Builder
		for _, f := range failures {
			fmt.Fprintf(&b, "ERROR: %s\n", f)
		}
		return errors.New(strings.TrimRight(b.String(), "\n"))
	}
	return nil
}

func moduleImportPath(mod string) string {
	if ip, err := repoctx.ModulePath(mod); err == nil {
		return ip
	}
	return repoModuleRoot + "/" + mod
}

func isRepoPackage(ip string) bool {
	return ip == repoctx.AP2Module ||
		strings.HasPrefix(ip, repoctx.AP2Module+"/") ||
		ip == repoctx.UCPModule ||
		strings.HasPrefix(ip, repoctx.UCPModule+"/") ||
		strings.HasPrefix(ip, repoModuleRoot+"/")
}

func isDirectiveOnlyPackage(importPath string) bool {
	return importPath == repoctx.ConnectModule+"/gen"
}

func hasInternalSegment(importPath string) bool {
	for seg := range strings.SplitSeq(importPath, "/") {
		if seg == "internal" {
			return true
		}
	}
	return false
}

func indexPackages(root string, modules []string) (map[string]*pkgInfo, error) {
	pkgs := make(map[string]*pkgInfo)
	fset := token.NewFileSet()

	for _, mod := range modules {
		modDir := filepath.Join(root, mod)
		err := filepath.WalkDir(modDir, func(p string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if !d.IsDir() {
				return nil
			}
			name := d.Name()
			if name == ".git" || name == ".jj" || name == "testdata" {
				return filepath.SkipDir
			}

			entries, err := os.ReadDir(p)
			if err != nil {
				return err
			}
			var goFiles []string
			for _, e := range entries {
				if e.IsDir() {
					continue
				}
				n := e.Name()
				if strings.HasSuffix(n, ".go") && !strings.HasSuffix(n, "_test.go") {
					goFiles = append(goFiles, filepath.Join(p, n))
				}
			}
			if len(goFiles) == 0 {
				return nil
			}

			rel, err := filepath.Rel(modDir, p)
			if err != nil {
				return err
			}
			importPath := moduleImportPath(mod)
			if rel != "." {
				importPath += "/" + filepath.ToSlash(rel)
			}
			info := &pkgInfo{
				mod:        mod,
				importPath: importPath,
				dir:        p,
				symbols:    make(map[string]bool),
				imports:    make(map[string]string),
			}

			for _, gf := range goFiles {
				f, err := parser.ParseFile(fset, gf, nil, 0)
				if err != nil {
					return fmt.Errorf("parse %s: %w", gf, err)
				}
				for _, imp := range f.Imports {
					ip, err := strconv.Unquote(imp.Path.Value)
					if err != nil {
						continue
					}
					var alias string
					if imp.Name != nil {
						alias = imp.Name.Name
					} else {
						alias = path.Base(ip)
					}
					if alias != "" && alias != "_" && alias != "." {
						info.imports[alias] = ip
					}
				}
				collectSymbols(f, info.symbols)
			}

			pkgs[importPath] = info
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	return pkgs, nil
}

func collectSymbols(f *ast.File, syms map[string]bool) {
	for _, decl := range f.Decls {
		switch d := decl.(type) {
		case *ast.FuncDecl:
			if d.Recv == nil {
				syms[d.Name.Name] = true
			} else if recv := recvTypeName(d.Recv); recv != "" {
				syms[recv+"."+d.Name.Name] = true
			}
		case *ast.GenDecl:
			for _, spec := range d.Specs {
				switch s := spec.(type) {
				case *ast.TypeSpec:
					syms[s.Name.Name] = true
					if st, ok := s.Type.(*ast.StructType); ok && st.Fields != nil {
						for _, field := range st.Fields.List {
							for _, fn := range field.Names {
								syms[s.Name.Name+"."+fn.Name] = true
							}
						}
					}
					if it, ok := s.Type.(*ast.InterfaceType); ok && it.Methods != nil {
						for _, m := range it.Methods.List {
							for _, mn := range m.Names {
								syms[s.Name.Name+"."+mn.Name] = true
							}
						}
					}
				case *ast.ValueSpec:
					for _, n := range s.Names {
						syms[n.Name] = true
					}
				}
			}
		}
	}
}

func recvTypeName(fl *ast.FieldList) string {
	if fl == nil || len(fl.List) == 0 {
		return ""
	}
	expr := fl.List[0].Type
	if star, ok := expr.(*ast.StarExpr); ok {
		expr = star.X
	}
	if idx, ok := expr.(*ast.IndexExpr); ok {
		expr = idx.X
	}
	if idxList, ok := expr.(*ast.IndexListExpr); ok {
		expr = idxList.X
	}
	if ident, ok := expr.(*ast.Ident); ok {
		return ident.Name
	}
	return ""
}

func hasRunnableExample(dir string) (bool, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false, err
	}
	fset := token.NewFileSet()
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, filepath.Join(dir, e.Name()), nil, parser.ParseComments)
		if err != nil {
			return false, err
		}
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Recv != nil || fn.Body == nil || !strings.HasPrefix(fn.Name.Name, "Example") {
				continue
			}
			for _, cg := range f.Comments {
				if cg.Pos() < fn.Body.Pos() || cg.End() > fn.Body.End() {
					continue
				}
				for _, c := range cg.List {
					if outputCommentRe.MatchString(c.Text) {
						return true, nil
					}
				}
			}
		}
	}
	return false, nil
}

func checkDocFile(docFile string, info *pkgInfo, pkgs map[string]*pkgInfo) ([]string, error) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, docFile, nil, parser.ParseComments)
	if err != nil {
		return nil, err
	}
	if f.Doc == nil {
		return nil, nil
	}

	var p comment.Parser
	p.LookupPackage = func(name string) (string, bool) {
		ip, ok := info.imports[name]
		return ip, ok
	}
	p.LookupSym = func(recv, name string) bool {
		if recv != "" {
			return info.symbols[recv+"."+name]
		}
		return info.symbols[name]
	}

	doc := p.Parse(f.Doc.Text())
	var failures []string

	var checkText func(texts []comment.Text)
	checkText = func(texts []comment.Text) {
		for _, t := range texts {
			switch v := t.(type) {
			case comment.Plain:
				for _, m := range unresolvedLinkRe.FindAllStringSubmatch(string(v), -1) {
					failures = append(failures, fmt.Sprintf("%s: unresolved bracketed doc link [%s]", docFile, m[1]))
				}
			case *comment.DocLink:
				if v.ImportPath != "" && isRepoPackage(v.ImportPath) {
					target, ok := pkgs[v.ImportPath]
					if !ok {
						failures = append(failures, fmt.Sprintf("%s: doc link references unknown package %q", docFile, v.ImportPath))
						continue
					}
					if v.Name != "" {
						key := v.Name
						if v.Recv != "" {
							key = v.Recv + "." + v.Name
						}
						if !target.symbols[key] {
							failures = append(failures, fmt.Sprintf("%s: doc link references unknown symbol %s.%s", docFile, v.ImportPath, key))
						}
					}
				}
			case *comment.Link:
				checkText(v.Text)
			}
		}
	}

	var checkBlocks func(blocks []comment.Block)
	checkBlocks = func(blocks []comment.Block) {
		for _, b := range blocks {
			switch v := b.(type) {
			case *comment.Paragraph:
				checkText(v.Text)
			case *comment.Heading:
				checkText(v.Text)
			case *comment.List:
				for _, item := range v.Items {
					checkBlocks(item.Content)
				}
			}
		}
	}

	checkBlocks(doc.Content)
	return failures, nil
}

func checkPublicPackageDocs(root string, sortedPaths []string, pkgs map[string]*pkgInfo) []string {
	var failures []string

	agentsBytes, err := os.ReadFile(filepath.Join(root, "AGENTS.md")) //nolint:gosec // repo-relative path
	if err != nil {
		return []string{fmt.Sprintf("read AGENTS.md: %v", err)}
	}
	agentsText := string(agentsBytes)

	for _, mod := range []string{"ap2", "ucp", "otel/ap2", "otel/ucp", "connect"} {
		readmePath := filepath.Join(root, mod, "README.md")
		readmeBytes, err := os.ReadFile(readmePath) //nolint:gosec // repo-relative path
		if err != nil {
			failures = append(failures, fmt.Sprintf("read %s/README.md: %v", mod, err))
			continue
		}
		readmeText := string(readmeBytes)

		modRootIP := moduleImportPath(mod)
		docPath := filepath.Join(root, mod, "doc.go")
		hasRootDoc, docLinks, err := collectDocFilePackageLinks(docPath, pkgs[modRootIP])
		if err != nil {
			failures = append(failures, fmt.Sprintf("parse %s/doc.go: %v", mod, err))
			continue
		}

		modBulletLine := findAgentsModuleLine(agentsText, mod)

		for _, ip := range sortedPaths {
			if pkgs[ip].mod != mod {
				continue
			}
			if hasInternalSegment(ip) || isDirectiveOnlyPackage(ip) {
				continue
			}

			if !containsExactImportPath(readmeText, ip) {
				failures = append(failures, fmt.Sprintf("public package %s is not referenced in %s/README.md", ip, mod))
			}

			if ip == modRootIP {
				if !hasRootDoc {
					failures = append(failures, fmt.Sprintf("public package %s is missing package doc comment in %s/doc.go", ip, mod))
				}
				if modBulletLine == "" && !containsExactImportPath(agentsText, ip) {
					failures = append(failures, fmt.Sprintf("public package %s is not referenced in AGENTS.md", ip))
				}
			} else {
				if !docLinks[ip] {
					failures = append(failures, fmt.Sprintf("public package %s is not linked in %s/doc.go", ip, mod))
				}
				subpkg := strings.TrimPrefix(ip, modRootIP+"/")
				inBullet := modBulletLine != "" && strings.Contains(modBulletLine, "`"+subpkg+"`")
				inFull := containsExactImportPath(agentsText, ip) || strings.Contains(agentsText, "`"+mod+"/"+subpkg+"`")
				if !inBullet && !inFull {
					failures = append(failures, fmt.Sprintf("public package %s is not referenced in AGENTS.md", ip))
				}
			}
		}
	}

	return failures
}

func containsExactImportPath(text, importPath string) bool {
	re := regexp.MustCompile(`(?:^|[^A-Za-z0-9_/-])` + regexp.QuoteMeta(importPath) + `(?:$|[^A-Za-z0-9_/-])`)
	return re.MatchString(text)
}

func containsExactIdentifier(text, ident string) bool {
	re := regexp.MustCompile(`(?:^|[^A-Za-z0-9_])` + regexp.QuoteMeta(ident) + `(?:$|[^A-Za-z0-9_])`)
	return re.MatchString(text)
}

func checkStateStoreDocs(root string, pkgs map[string]*pkgInfo) []string {
	stateStoresPath := filepath.Join(root, "docs", "state-stores.md")
	data, err := os.ReadFile(stateStoresPath) //nolint:gosec // repo-relative path
	if err != nil {
		return []string{fmt.Sprintf("read docs/state-stores.md: %v", err)}
	}
	docText := string(data)

	var failures []string

	suitePkgs := []string{
		repoctx.UCPModule + "/ucpcheck",
		repoctx.AP2Module + "/ap2check",
	}
	for _, pkgPath := range suitePkgs {
		info, ok := pkgs[pkgPath]
		if !ok {
			failures = append(failures, fmt.Sprintf("state-stores doc check: package %s not indexed", pkgPath))
			continue
		}
		var suites []string
		for sym := range info.symbols {
			if strings.Contains(sym, ".") {
				continue
			}
			if strings.HasPrefix(sym, "Run") && strings.HasSuffix(sym, "StoreSuite") {
				suites = append(suites, sym)
			}
		}
		sort.Strings(suites)
		if len(suites) == 0 {
			failures = append(failures, fmt.Sprintf("state-stores doc check: no exported Run*StoreSuite symbols found in %s", pkgPath))
			continue
		}
		for _, suite := range suites {
			if !containsExactIdentifier(docText, suite) {
				failures = append(failures, fmt.Sprintf("docs/state-stores.md does not document exported contract suite %s (%s)", suite, pkgPath))
			}
		}
	}

	for _, removed := range []string{"CheckoutMandateHash", "PaymentMandateHash"} {
		if containsExactIdentifier(docText, removed) {
			failures = append(failures, fmt.Sprintf("docs/state-stores.md references removed identifier %q (use ClosedCheckoutReference / ClosedPaymentReference)", removed))
		}
	}

	return failures
}

func findAgentsModuleLine(agentsText, mod string) string {
	prefix := "- **`" + mod + "/`**:"
	for line := range strings.SplitSeq(agentsText, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), prefix) {
			return line
		}
	}
	return ""
}

func collectDocFilePackageLinks(docFile string, info *pkgInfo) (bool, map[string]bool, error) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, docFile, nil, parser.ParseComments)
	if err != nil {
		return false, nil, err
	}
	if f.Doc == nil || strings.TrimSpace(f.Doc.Text()) == "" {
		return false, map[string]bool{}, nil
	}

	var p comment.Parser
	if info != nil {
		p.LookupPackage = func(name string) (string, bool) {
			ip, ok := info.imports[name]
			return ip, ok
		}
		p.LookupSym = func(recv, name string) bool {
			if recv != "" {
				return info.symbols[recv+"."+name]
			}
			return info.symbols[name]
		}
	}

	doc := p.Parse(f.Doc.Text())
	links := make(map[string]bool)

	var scanText func(texts []comment.Text)
	scanText = func(texts []comment.Text) {
		for _, t := range texts {
			switch v := t.(type) {
			case *comment.DocLink:
				if v.ImportPath != "" {
					links[v.ImportPath] = true
				}
			case *comment.Link:
				scanText(v.Text)
			}
		}
	}
	var scanBlocks func(blocks []comment.Block)
	scanBlocks = func(blocks []comment.Block) {
		for _, b := range blocks {
			switch v := b.(type) {
			case *comment.Paragraph:
				scanText(v.Text)
			case *comment.Heading:
				scanText(v.Text)
			case *comment.List:
				for _, item := range v.Items {
					scanBlocks(item.Content)
				}
			}
		}
	}
	scanBlocks(doc.Content)
	return true, links, nil
}
