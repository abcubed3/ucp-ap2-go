package conformance

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

var (
	reGitHubRepo = regexp.MustCompile(`^https://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?/?$`)
	reSHA1Hex    = regexp.MustCompile(`^[0-9a-fA-F]{40}$`)
	reSHA256Hex  = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)
)

var allTargetNames = []string{"ucp", "conformance", "samples", "python_sdk", "ucp_schema", "ap2"}

var requiredTargetCmds = map[string][]string{
	"ucp":         {"server_cmd", "client_cmd"},
	"conformance": {"runner_cmd"},
	"samples":     {"seed_cmd", "server_cmd"},
	"python_sdk":  {},
	"ucp_schema":  {"lint_cmd", "validate_cmd"},
	"ap2":         {"verify_cmd"},
}

type upstreamLockfile struct {
	Targets map[string]upstreamTarget `json:"targets"`
}

type upstreamTarget struct {
	Repository    string   `json:"repository"`
	SpecVersion   string   `json:"spec_version"`
	GitRef        string   `json:"git_ref"`
	CommitSHA     string   `json:"commit_sha"`
	TarballSHA256 string   `json:"tarball_sha256"`
	RuntimeImage  string   `json:"runtime_image"`
	ServerCmd     []string `json:"server_cmd"`
	ClientCmd     []string `json:"client_cmd"`
	RunnerCmd     []string `json:"runner_cmd"`
	SeedCmd       []string `json:"seed_cmd"`
	LintCmd       []string `json:"lint_cmd"`
	ValidateCmd   []string `json:"validate_cmd"`
	VerifyCmd     []string `json:"verify_cmd"`
}

func (t upstreamTarget) cmdByKey(key string) []string {
	switch key {
	case "server_cmd":
		return t.ServerCmd
	case "client_cmd":
		return t.ClientCmd
	case "runner_cmd":
		return t.RunnerCmd
	case "seed_cmd":
		return t.SeedCmd
	case "lint_cmd":
		return t.LintCmd
	case "validate_cmd":
		return t.ValidateCmd
	case "verify_cmd":
		return t.VerifyCmd
	default:
		return nil
	}
}

type resolvedTarget struct {
	Name          string
	Org           string
	Repo          string
	SpecVersion   string
	GitRef        string
	CommitSHA     string
	TarballSHA256 string
	RuntimeImage  string
	CodeloadURL   string
	ServerCmd     []string
	ClientCmd     []string
	RunnerCmd     []string
	SeedCmd       []string
	LintCmd       []string
	ValidateCmd   []string
	VerifyCmd     []string
}

type vectorValidationPair struct {
	Field      string
	Filename   string
	SchemaFile string
}

func loadAndValidateLockfile(lockPath, confDir string) (map[string]resolvedTarget, error) {
	raw, err := os.ReadFile(lockPath) // #nosec G304 -- lockfile path from repo or explicit CONFORMANCE_LOCKFILE
	if err != nil {
		return nil, fmt.Errorf("read lockfile %s: %w", lockPath, err)
	}
	var lf upstreamLockfile
	if err := json.Unmarshal(raw, &lf); err != nil {
		return nil, fmt.Errorf("parse lockfile %s: %w", lockPath, err)
	}
	if len(lf.Targets) == 0 {
		return nil, fmt.Errorf("lockfile %s must contain an object 'targets'", lockPath)
	}

	resolved := make(map[string]resolvedTarget, len(allTargetNames))
	for _, name := range allTargetNames {
		t, ok := lf.Targets[name]
		if !ok {
			return nil, fmt.Errorf("targets.%s missing in %s", name, lockPath)
		}
		m := reGitHubRepo.FindStringSubmatch(t.Repository)
		if m == nil {
			return nil, fmt.Errorf("targets.%s.repository must be a GitHub HTTPS URL, got %q", name, t.Repository)
		}
		if !reSHA1Hex.MatchString(t.CommitSHA) {
			return nil, fmt.Errorf("targets.%s.commit_sha must be a 40-hex SHA, got %q", name, t.CommitSHA)
		}
		if !reSHA256Hex.MatchString(t.TarballSHA256) {
			return nil, fmt.Errorf("targets.%s.tarball_sha256 must be a 64-hex SHA-256, got %q", name, t.TarballSHA256)
		}
		runtimeImage := strings.TrimSpace(t.RuntimeImage)
		if runtimeImage == "" {
			return nil, fmt.Errorf("targets.%s.runtime_image must be non-empty", name)
		}
		for _, cmdKey := range requiredTargetCmds[name] {
			cmd := t.cmdByKey(cmdKey)
			if len(cmd) == 0 {
				return nil, fmt.Errorf("targets.%s.%s must be a non-empty string array", name, cmdKey)
			}
			for _, arg := range cmd {
				if arg == "" {
					return nil, fmt.Errorf("targets.%s.%s contains an empty argument", name, cmdKey)
				}
			}
		}
		commitLower := strings.ToLower(t.CommitSHA)
		resolved[name] = resolvedTarget{
			Name:          name,
			Org:           m[1],
			Repo:          m[2],
			SpecVersion:   t.SpecVersion,
			GitRef:        t.GitRef,
			CommitSHA:     commitLower,
			TarballSHA256: strings.ToLower(t.TarballSHA256),
			RuntimeImage:  runtimeImage,
			CodeloadURL:   fmt.Sprintf("https://codeload.github.com/%s/%s/tar.gz/%s", m[1], m[2], commitLower),
			ServerCmd:     slices.Clone(t.ServerCmd),
			ClientCmd:     slices.Clone(t.ClientCmd),
			RunnerCmd:     slices.Clone(t.RunnerCmd),
			SeedCmd:       slices.Clone(t.SeedCmd),
			LintCmd:       slices.Clone(t.LintCmd),
			ValidateCmd:   slices.Clone(t.ValidateCmd),
			VerifyCmd:     slices.Clone(t.VerifyCmd),
		}
	}

	if err := validateConformanceFixtures(confDir); err != nil {
		return nil, err
	}
	return resolved, nil
}

func validateConformanceFixtures(confDir string) error {
	confInputPath := filepath.Join(confDir, "conformance_input.json")
	fixturesPath := filepath.Join(confDir, "test_fixtures.json")
	piCSVPath := filepath.Join(confDir, "payment_instruments.csv")
	addrCSVPath := filepath.Join(confDir, "addresses.csv")

	for _, p := range []string{confInputPath, fixturesPath, piCSVPath, addrCSVPath} {
		info, err := os.Stat(p)
		if err != nil || !info.Mode().IsRegular() {
			return fmt.Errorf("required conformance fixture missing: %s", p)
		}
	}

	ciRaw, err := os.ReadFile(confInputPath) // #nosec G304 -- repo fixture path
	if err != nil {
		return err
	}
	var ci struct {
		UCPVersion           string `json:"ucp_version"`
		RequiredCapabilities []any  `json:"required_capabilities"`
		Items                []any  `json:"items"`
	}
	if err := json.Unmarshal(ciRaw, &ci); err != nil {
		return fmt.Errorf("parse %s: %w", confInputPath, err)
	}
	if ci.UCPVersion == "" || len(ci.RequiredCapabilities) == 0 || len(ci.Items) == 0 {
		return fmt.Errorf("%s missing required fields (ucp_version, required_capabilities, items)", confInputPath)
	}

	tfRaw, err := os.ReadFile(fixturesPath) // #nosec G304 -- repo fixture path
	if err != nil {
		return err
	}
	var tf struct {
		TestFixtures      map[string]any `json:"test_fixtures"`
		ShippingLocations map[string]any `json:"shipping_locations"`
	}
	if err := json.Unmarshal(tfRaw, &tf); err != nil {
		return fmt.Errorf("parse %s: %w", fixturesPath, err)
	}
	if tf.TestFixtures == nil || tf.ShippingLocations == nil {
		return fmt.Errorf("%s missing test_fixtures or shipping_locations objects", fixturesPath)
	}

	if err := validateCSVHeaders(piCSVPath, "id", "handler_id"); err != nil {
		return err
	}
	return validateCSVHeaders(addrCSVPath, "id", "street_address")
}

func validateCSVHeaders(path string, requiredCols ...string) error {
	f, err := os.Open(path) // #nosec G304 -- repo fixture path
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()

	rows, err := csv.NewReader(f).ReadAll()
	if err != nil {
		return fmt.Errorf("read csv %s: %w", path, err)
	}
	if len(rows) < 2 {
		return fmt.Errorf("%s missing required data rows", path)
	}
	header := rows[0]
	for _, col := range requiredCols {
		if !slices.Contains(header, col) {
			return fmt.Errorf("%s missing required column %q", path, col)
		}
	}
	return nil
}

func fetchAndExtractTargets(ctx context.Context, targets map[string]resolvedTarget, workDir, cacheDir string, logf func(string, ...any)) (map[string]string, error) {
	if cacheDir != "" {
		if err := os.MkdirAll(cacheDir, 0o750); err != nil {
			return nil, fmt.Errorf("create cache dir %s: %w", cacheDir, err)
		}
	}
	httpClient := &http.Client{Timeout: 2 * time.Minute}
	srcDirs := make(map[string]string, len(allTargetNames))
	errs := make([]error, len(allTargetNames))

	var (
		mu sync.Mutex
		wg sync.WaitGroup
	)
	for i, name := range allTargetNames {
		target := targets[name]
		wg.Add(1)
		go func(idx int, t resolvedTarget) {
			defer wg.Done()
			srcDir, err := fetchAndExtractOne(ctx, httpClient, t, workDir, cacheDir, logf)
			if err != nil {
				errs[idx] = fmt.Errorf("target %s: %w", t.Name, err)
				return
			}
			mu.Lock()
			srcDirs[t.Name] = srcDir
			mu.Unlock()
		}(i, target)
	}
	wg.Wait()
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	return srcDirs, nil
}

func fetchAndExtractOne(ctx context.Context, client *http.Client, target resolvedTarget, workDir, cacheDir string, logf func(string, ...any)) (string, error) {
	tarballPath := filepath.Join(workDir, target.Name+".tar.gz")
	var cachedPath string
	if cacheDir != "" {
		cachedPath = filepath.Join(cacheDir, target.Name+"-"+target.CommitSHA+".tar.gz")
	}

	if cachedPath != "" {
		if actualSHA, err := sha256File(cachedPath); err == nil {
			if actualSHA == target.TarballSHA256 {
				if err := copyFile(cachedPath, tarballPath, 0o600); err != nil {
					return "", err
				}
				if logf != nil {
					logf("Reused cached %s tarball (SHA-256 verified): %s", target.Name, actualSHA)
				}
			} else {
				_ = os.Remove(cachedPath)
			}
		}
	}

	if _, err := os.Stat(tarballPath); err != nil {
		if logf != nil {
			logf("Downloading %s...", target.CodeloadURL)
		}
		if err := downloadAndVerifyTarball(ctx, client, target.CodeloadURL, tarballPath, target.TarballSHA256); err != nil {
			return "", err
		}
		if logf != nil {
			logf("Verified %s tarball SHA-256: %s", target.Name, target.TarballSHA256)
		}
		if cachedPath != "" {
			if err := atomicCopyFile(tarballPath, cachedPath, 0o644); err != nil {
				return "", fmt.Errorf("cache tarball %s: %w", cachedPath, err)
			}
		}
	}

	srcDir := filepath.Join(workDir, "src", target.Name)
	if err := extractTarGzStripTopDir(tarballPath, srcDir); err != nil {
		return "", fmt.Errorf("extract %s: %w", tarballPath, err)
	}
	return srcDir, nil
}

func downloadAndVerifyTarball(ctx context.Context, client *http.Client, rawURL, dstPath, expectedSHA string) (retErr error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("download %s returned HTTP %d", rawURL, resp.StatusCode)
	}

	tmpPath := dstPath + ".part"
	out, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600) // #nosec G304 -- internal temp path
	if err != nil {
		return err
	}
	hasher := sha256.New()
	_, copyErr := io.Copy(io.MultiWriter(out, hasher), resp.Body)
	closeErr := out.Close()
	if copyErr != nil {
		_ = os.Remove(tmpPath)
		return copyErr
	}
	if closeErr != nil {
		_ = os.Remove(tmpPath)
		return closeErr
	}

	actualSHA := hex.EncodeToString(hasher.Sum(nil))
	if actualSHA != expectedSHA {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("SHA-256 mismatch for %s:\n  expected: %s\n  actual:   %s", rawURL, expectedSHA, actualSHA)
	}
	return os.Rename(tmpPath, dstPath)
}

func sha256File(path string) (string, error) {
	f, err := os.Open(path) // #nosec G304 -- internal cache path
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func atomicCopyFile(src, dst string, perm os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(dst), ".tmp-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	in, err := os.Open(src) // #nosec G304 -- internal temp path
	if err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	_, copyErr := io.Copy(tmp, in)
	_ = in.Close()
	if copyErr != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return copyErr
	}
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return os.Rename(tmpPath, dst)
}

func extractTarGzStripTopDir(tarballPath, destDir string) error {
	if err := os.MkdirAll(destDir, 0o750); err != nil {
		return err
	}
	cleanDest, err := filepath.Abs(destDir)
	if err != nil {
		return err
	}

	f, err := os.Open(tarballPath) // #nosec G304 -- internal temp path
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()

	gzr, err := gzip.NewReader(f)
	if err != nil {
		return fmt.Errorf("gzip reader: %w", err)
	}
	defer func() { _ = gzr.Close() }()

	tr := tar.NewReader(gzr)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("tar next: %w", err)
		}

		// Strip the top-level directory component (equivalent to tar --strip-components=1).
		cleanedName := strings.TrimPrefix(filepath.ToSlash(hdr.Name), "./")
		_, rel, hasSlash := strings.Cut(cleanedName, "/")
		if !hasSlash || rel == "" || rel == "." {
			continue
		}
		if filepath.IsAbs(rel) {
			return fmt.Errorf("tar entry escapes destination: %q", hdr.Name)
		}
		targetPath := filepath.Join(cleanDest, filepath.FromSlash(rel))
		if !strings.HasPrefix(targetPath, cleanDest+string(os.PathSeparator)) {
			return fmt.Errorf("tar entry escapes destination: %q", hdr.Name)
		}

		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(targetPath, 0o750); err != nil {
				return err
			}
		case tar.TypeReg:
			if err := os.MkdirAll(filepath.Dir(targetPath), 0o750); err != nil {
				return err
			}
			mode := os.FileMode(hdr.Mode).Perm() // #nosec G115 -- tar mode bits masked via Perm()
			if mode == 0 {
				mode = 0o644
			}
			out, err := os.OpenFile(targetPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, mode) // #nosec G304 -- path validated under cleanDest
			if err != nil {
				return err
			}
			if _, err := io.Copy(out, tr); err != nil { // #nosec G110 -- SHA-256 verified pinned upstream tarball
				_ = out.Close()
				return err
			}
			if err := out.Close(); err != nil {
				return err
			}
		case tar.TypeSymlink:
			if err := os.MkdirAll(filepath.Dir(targetPath), 0o750); err != nil {
				return err
			}
			if filepath.IsAbs(hdr.Linkname) {
				return fmt.Errorf("tar symlink has absolute target: %q -> %q", hdr.Name, hdr.Linkname)
			}
			resolvedLink := filepath.Clean(filepath.Join(filepath.Dir(targetPath), hdr.Linkname))
			if resolvedLink != cleanDest && !strings.HasPrefix(resolvedLink, cleanDest+string(os.PathSeparator)) {
				return fmt.Errorf("tar symlink escapes destination: %q -> %q", hdr.Name, hdr.Linkname)
			}
			_ = os.Remove(targetPath)
			if err := os.Symlink(hdr.Linkname, targetPath); err != nil {
				return err
			}
		case tar.TypeXHeader, tar.TypeXGlobalHeader:
			continue
		default:
			continue
		}
	}
	return nil
}

func extractGoldenVectors(vectorsPath, outDir string) ([]vectorValidationPair, error) {
	raw, err := os.ReadFile(vectorsPath) // #nosec G304 -- repo vector path
	if err != nil {
		return nil, fmt.Errorf("read vectors %s: %w", vectorsPath, err)
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("parse vectors %s: %w", vectorsPath, err)
	}
	if err := os.MkdirAll(outDir, 0o750); err != nil {
		return nil, err
	}

	mapping := []vectorValidationPair{
		{Field: "discovery_profile", Filename: "discovery_profile.json", SchemaFile: "profile.schema.json"},
		{Field: "catalog_item", Filename: "catalog_item.json", SchemaFile: "catalog.schema.json"},
		{Field: "cart", Filename: "cart.json", SchemaFile: "cart.schema.json"},
		{Field: "checkout_with_ap2", Filename: "checkout_with_ap2.json", SchemaFile: "checkout.schema.json"},
		{Field: "discount_extension", Filename: "discount_extension.json", SchemaFile: "discount.schema.json"},
		{Field: "loyalty_extension", Filename: "loyalty_extension.json", SchemaFile: "loyalty.schema.json"},
		{Field: "recoverable_decline", Filename: "recoverable_decline.json", SchemaFile: "error.schema.json"},
	}

	for _, pair := range mapping {
		val, ok := doc[pair.Field]
		if !ok {
			return nil, fmt.Errorf("missing vector field %q in %s", pair.Field, vectorsPath)
		}
		var pretty bytes.Buffer
		if err := json.Indent(&pretty, val, "", "  "); err != nil {
			return nil, fmt.Errorf("indent vector field %q: %w", pair.Field, err)
		}
		if err := os.WriteFile(filepath.Join(outDir, pair.Filename), pretty.Bytes(), 0o600); err != nil {
			return nil, err
		}
	}
	return mapping, nil
}

func TestValidateLockfileAndFixtures(t *testing.T) {
	confDir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	targets, err := loadAndValidateLockfile(filepath.Join(confDir, "upstream-lock.json"), confDir)
	if err != nil {
		t.Fatalf("loadAndValidateLockfile failed: %v", err)
	}
	if len(targets) != len(allTargetNames) {
		t.Fatalf("expected %d targets, got %d", len(allTargetNames), len(targets))
	}
	for _, name := range allTargetNames {
		if _, ok := targets[name]; !ok {
			t.Errorf("missing target %q", name)
		}
	}
}

func TestExtractTarGzStripTopDir(t *testing.T) {
	writeTarGz := func(t *testing.T, entries []struct {
		name     string
		body     string
		mode     int64
		typeflag byte
		linkname string
	}) string {
		t.Helper()
		var buf bytes.Buffer
		gzw := gzip.NewWriter(&buf)
		tw := tar.NewWriter(gzw)
		for _, e := range entries {
			tf := e.typeflag
			if tf == 0 {
				tf = tar.TypeReg
			}
			hdr := &tar.Header{
				Name:     e.name,
				Mode:     e.mode,
				Size:     int64(len(e.body)),
				Typeflag: tf,
				Linkname: e.linkname,
			}
			if tf == tar.TypeSymlink || tf == tar.TypeDir {
				hdr.Size = 0
			}
			if err := tw.WriteHeader(hdr); err != nil {
				t.Fatal(err)
			}
			if tf == tar.TypeReg {
				if _, err := tw.Write([]byte(e.body)); err != nil {
					t.Fatal(err)
				}
			}
		}
		if err := tw.Close(); err != nil {
			t.Fatal(err)
		}
		if err := gzw.Close(); err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(t.TempDir(), "archive.tar.gz")
		if err := os.WriteFile(p, buf.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}

	t.Run("strips top dir and preserves permissions", func(t *testing.T) {
		archive := writeTarGz(t, []struct {
			name     string
			body     string
			mode     int64
			typeflag byte
			linkname string
		}{
			{name: "repo-abc123/", mode: 0o755, typeflag: tar.TypeDir},
			{name: "repo-abc123/bin/run.sh", body: "#!/bin/sh\necho ok\n", mode: 0o755},
			{name: "repo-abc123/README.md", body: "hello\n", mode: 0o644},
			{name: "repo-abc123/link.md", mode: 0o777, typeflag: tar.TypeSymlink, linkname: "README.md"},
		})
		dst := filepath.Join(t.TempDir(), "out")
		if err := extractTarGzStripTopDir(archive, dst); err != nil {
			t.Fatalf("extractTarGzStripTopDir: %v", err)
		}
		info, err := os.Stat(filepath.Join(dst, "bin", "run.sh"))
		if err != nil {
			t.Fatalf("missing extracted executable: %v", err)
		}
		if info.Mode().Perm()&0o100 == 0 {
			t.Fatalf("expected executable bit to be preserved, got %v", info.Mode().Perm())
		}
		data, err := os.ReadFile(filepath.Join(dst, "link.md"))
		if err != nil || string(data) != "hello\n" {
			t.Fatalf("symlink read = (%q, %v), want (%q, nil)", data, err, "hello\n")
		}
	})

	t.Run("rejects path traversal", func(t *testing.T) {
		archive := writeTarGz(t, []struct {
			name     string
			body     string
			mode     int64
			typeflag byte
			linkname string
		}{
			{name: "repo-abc123/../../escape.txt", body: "nope", mode: 0o644},
		})
		dst := filepath.Join(t.TempDir(), "out")
		if err := extractTarGzStripTopDir(archive, dst); err == nil {
			t.Fatal("expected error on path traversal tar entry, got nil")
		}
	})

	t.Run("rejects escaping symlink", func(t *testing.T) {
		archive := writeTarGz(t, []struct {
			name     string
			body     string
			mode     int64
			typeflag byte
			linkname string
		}{
			{name: "repo-abc123/badlink", mode: 0o777, typeflag: tar.TypeSymlink, linkname: "../../etc/passwd"},
		})
		dst := filepath.Join(t.TempDir(), "out")
		if err := extractTarGzStripTopDir(archive, dst); err == nil {
			t.Fatal("expected error on escaping symlink tar entry, got nil")
		}
	})
}
