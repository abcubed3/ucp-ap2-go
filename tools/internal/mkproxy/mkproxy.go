// Package mkproxy builds ephemeral file-based GOPROXY @v module archives
// for standalone GOWORK=off testing and gorelease compatibility checks.
package mkproxy

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/abcubed3/ucp-ap2-go/tools/internal/repoctx"
)

type infoJSON struct {
	Version string `json:"Version"`
	Time    string `json:"Time"`
}

// WriteModules packages each module directory in modDirs into outDir for every
// version in versions, verifying each zip includes a matching top-level LICENSE.
func WriteModules(outDir string, modDirs, versions []string) error {
	if outDir == "" {
		return fmt.Errorf("mkproxy: output directory is required")
	}
	deduped := deduplicate(versions)
	if len(deduped) == 0 {
		return fmt.Errorf("mkproxy: at least one version is required")
	}
	for _, modDir := range modDirs {
		if err := writeModuleProxy(outDir, modDir, deduped); err != nil {
			return fmt.Errorf("mkproxy %s: %w", modDir, err)
		}
	}
	return nil
}

// SplitVersions splits a comma-separated list of versions and removes duplicates.
func SplitVersions(raw string) []string {
	var out []string
	for part := range strings.SplitSeq(raw, ",") {
		if v := strings.TrimSpace(part); v != "" {
			out = append(out, v)
		}
	}
	return deduplicate(out)
}

func deduplicate(versions []string) []string {
	seen := make(map[string]bool, len(versions))
	var out []string
	for _, raw := range versions {
		v := strings.TrimSpace(raw)
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	return out
}

func writeModuleProxy(outDir, modDir string, versions []string) error {
	absModDir, err := filepath.Abs(modDir)
	if err != nil {
		return err
	}
	modBytes, err := os.ReadFile(filepath.Join(absModDir, "go.mod")) //nolint:gosec // repo module directory
	if err != nil {
		return fmt.Errorf("read go.mod: %w", err)
	}
	modPath := repoctx.ReadGoModModulePath(modBytes)
	if modPath == "" {
		return fmt.Errorf("module directive not found in go.mod")
	}

	vDir := filepath.Join(outDir, filepath.FromSlash(escapeModulePath(modPath)), "@v")
	if err := os.MkdirAll(vDir, 0o750); err != nil {
		return err
	}

	if err := os.WriteFile(filepath.Join(vDir, "list"), []byte(strings.Join(versions, "\n")+"\n"), 0o600); err != nil {
		return err
	}

	for _, ver := range versions {
		infoBytes, err := json.Marshal(infoJSON{
			Version: ver,
			Time:    "2026-01-01T00:00:00Z",
		})
		if err != nil {
			return err
		}
		infoBytes = append(infoBytes, '\n')
		if err := os.WriteFile(filepath.Join(vDir, ver+".info"), infoBytes, 0o600); err != nil {
			return err
		}
		verModBytes := rewriteWorkspaceGoMod(modBytes, ver)
		if err := os.WriteFile(filepath.Join(vDir, ver+".mod"), verModBytes, 0o600); err != nil { //nolint:gosec // temp proxy dir output
			return err
		}
		zipPath := filepath.Join(vDir, ver+".zip")
		if err := writeModuleZip(zipPath, absModDir, modPath, ver, verModBytes); err != nil {
			return err
		}
		if err := verifyModuleZipLicense(zipPath, absModDir, modPath, ver); err != nil {
			return err
		}
	}
	return nil
}

func isWorkspaceModule(modPath string) bool {
	switch modPath {
	case repoctx.AP2Module,
		repoctx.AP2OtelModule,
		repoctx.UCPModule,
		repoctx.UCPOtelModule,
		repoctx.ConnectModule:
		return true
	default:
		return false
	}
}

func rewriteWorkspaceGoMod(modBytes []byte, ver string) []byte {
	lines := strings.Split(string(modBytes), "\n")
	inRequire := false
	for i, line := range lines {
		cr := ""
		if strings.HasSuffix(line, "\r") {
			cr = "\r"
			line = strings.TrimSuffix(line, "\r")
		}
		code := line
		comment := ""
		if idx := strings.Index(line, "//"); idx >= 0 {
			code = line[:idx]
			comment = line[idx:]
		}
		fields := strings.Fields(code)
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
		if strings.Contains(code, "=>") || fields[0] == "module" {
			continue
		}
		if inRequire && len(fields) == 2 && isWorkspaceModule(fields[0]) {
			lines[i] = replaceVersionToken(code, fields[0], fields[1], ver) + comment + cr
			continue
		}
		if !inRequire && len(fields) == 3 && fields[0] == "require" && isWorkspaceModule(fields[1]) {
			lines[i] = replaceVersionToken(code, fields[1], fields[2], ver) + comment + cr
		}
	}
	return []byte(strings.Join(lines, "\n"))
}

func replaceVersionToken(code, target, oldVer, newVer string) string {
	idx := strings.Index(code, target)
	if idx < 0 {
		return code
	}
	rest := code[idx+len(target):]
	vIdx := strings.Index(rest, oldVer)
	if vIdx < 0 {
		return code
	}
	return code[:idx+len(target)+vIdx] + newVer + rest[vIdx+len(oldVer):]
}

func writeModuleZip(zipPath, modDir, modPath, version string, modBytes []byte) (retErr error) {
	f, err := os.Create(zipPath) //nolint:gosec // temp proxy dir output
	if err != nil {
		return err
	}
	defer func() {
		if cErr := f.Close(); cErr != nil && retErr == nil {
			retErr = cErr
		}
	}()

	zw := zip.NewWriter(f)
	prefix := modPath + "@" + version + "/"

	walkErr := filepath.WalkDir(modDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if path == modDir {
			return nil
		}
		if d.IsDir() {
			if d.Name() == ".git" || d.Name() == ".jj" {
				return filepath.SkipDir
			}
			if _, statErr := os.Stat(filepath.Join(path, "go.mod")); statErr == nil {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		rel, err := filepath.Rel(modDir, path)
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		hdr, err := zip.FileInfoHeader(info)
		if err != nil {
			return err
		}
		hdr.Name = prefix + filepath.ToSlash(rel)
		hdr.Method = zip.Deflate

		var data []byte
		if filepath.ToSlash(rel) == "go.mod" {
			data = modBytes
			hdr.UncompressedSize64 = uint64(len(data))
		} else {
			data, err = os.ReadFile(path) //nolint:gosec // walking repo module dir
			if err != nil {
				return err
			}
		}
		w, err := zw.CreateHeader(hdr)
		if err != nil {
			return err
		}
		_, err = w.Write(data)
		return err
	})
	if walkErr != nil {
		_ = zw.Close()
		return walkErr
	}
	return zw.Close()
}

func verifyModuleZipLicense(zipPath, modDir, modPath, version string) error {
	expected, err := os.ReadFile(filepath.Join(modDir, "LICENSE")) //nolint:gosec // repo module dir
	if err != nil {
		return fmt.Errorf("read %s/LICENSE: %w", modDir, err)
	}
	if len(expected) == 0 {
		return fmt.Errorf("%s/LICENSE is empty", modDir)
	}

	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return fmt.Errorf("open module zip %s: %w", zipPath, err)
	}
	defer func() { _ = zr.Close() }()

	wantName := modPath + "@" + version + "/LICENSE"
	for _, zf := range zr.File {
		if zf.Name != wantName {
			continue
		}
		rc, err := zf.Open()
		if err != nil {
			return fmt.Errorf("open %s in %s: %w", wantName, zipPath, err)
		}
		got, readErr := io.ReadAll(rc) //nolint:gosec // bounded self-generated zip entry
		closeErr := rc.Close()
		if readErr != nil {
			return fmt.Errorf("read %s in %s: %w", wantName, zipPath, readErr)
		}
		if closeErr != nil {
			return fmt.Errorf("close %s in %s: %w", wantName, zipPath, closeErr)
		}
		if !bytes.Equal(got, expected) {
			return fmt.Errorf("%s in %s does not match %s/LICENSE", wantName, zipPath, modDir)
		}
		return nil
	}
	return fmt.Errorf("module zip %s is missing top-level %s entry", zipPath, wantName)
}

func escapeModulePath(p string) string {
	var b strings.Builder
	for i := range len(p) {
		c := p[i]
		if c >= 'A' && c <= 'Z' {
			b.WriteByte('!')
			b.WriteByte(c + ('a' - 'A'))
		} else {
			b.WriteByte(c)
		}
	}
	return b.String()
}
