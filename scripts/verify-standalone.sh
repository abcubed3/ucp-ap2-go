#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat <<'EOF'
Usage: ./scripts/verify-standalone.sh [--write-proxy-dir <dir>] [--version <semver>] [--target all|ap2|ucp] [--check-docs]

Verifies standalone (GOWORK=off) module isolation, dependency hygiene, docs and
GoDoc drift guards, builds, and tests for ./ap2, ./ucp, ./otel/ap2, ./otel/ucp,
./connect, and ./examples using an ephemeral stdlib-only GOPROXY file archive.

Options:
  --write-proxy-dir <dir>  Populate <dir> with local GOPROXY @v archives for
                           ./ap2, ./ucp, ./otel/ap2, ./otel/ucp, and ./connect,
                           then exit without running the isolated scratch tests.
  --version <semver>       Module version to publish into the local proxy
                           archive (defaults to ./VERSION, pinned ucp/go.mod
                           ap2 version, or v0.1.0).
  --target <all|ap2|ucp>   Module family to check during version alignment
                           (default: all).
  --check-docs             Run only README/examples version sync, GoDoc
                           Example* coverage, and doc.go link checks, then exit.
  -h, --help               Show this help message.
EOF
}

WRITE_PROXY_DIR=""
CHECK_DOCS_ONLY=0
TARGET="all"
VERSION="${STANDALONE_VERSION:-}"

while [ "$#" -gt 0 ]; do
  case "$1" in
    --write-proxy-dir)
      if [ "$#" -lt 2 ] || [ -z "${2:-}" ]; then
        echo "ERROR: --write-proxy-dir requires a directory argument" >&2
        exit 2
      fi
      WRITE_PROXY_DIR="$2"
      shift 2
      ;;
    --write-proxy-dir=*)
      WRITE_PROXY_DIR="${1#*=}"
      if [ -z "$WRITE_PROXY_DIR" ]; then
        echo "ERROR: --write-proxy-dir requires a directory argument" >&2
        exit 2
      fi
      shift
      ;;
    --version)
      if [ "$#" -lt 2 ] || [ -z "${2:-}" ]; then
        echo "ERROR: --version requires a semver argument" >&2
        exit 2
      fi
      VERSION="$2"
      shift 2
      ;;
    --version=*)
      VERSION="${1#*=}"
      if [ -z "$VERSION" ]; then
        echo "ERROR: --version requires a semver argument" >&2
        exit 2
      fi
      shift
      ;;
    --target)
      if [ "$#" -lt 2 ] || [ -z "${2:-}" ]; then
        echo "ERROR: --target requires one of: all, ap2, ucp" >&2
        exit 2
      fi
      TARGET="$2"
      shift 2
      ;;
    --target=*)
      TARGET="${1#*=}"
      shift
      ;;
    --check-docs)
      CHECK_DOCS_ONLY=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "ERROR: unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

case "$TARGET" in
  all|ap2|ucp) ;;
  *)
    echo "ERROR: invalid --target '$TARGET' (expected all, ap2, or ucp)" >&2
    exit 2
    ;;
esac

ROOT_DIR="$(jj --no-pager root 2>/dev/null || git rev-parse --show-toplevel 2>/dev/null || (cd "$(dirname "$0")/.." && pwd))"
cd "$ROOT_DIR"

USE_JJ=0
if command -v jj >/dev/null 2>&1 && [ -d "${ROOT_DIR}/.jj" ]; then
  USE_JJ=1
fi

sort_tags_desc() {
  awk '
    NF {
      tag = $0
      ver = tag
      sub(/^.*\//, "", ver)
      sub(/^v/, "", ver)
      pre = ""
      if (index(ver, "-") > 0) {
        pre = substr(ver, index(ver, "-") + 1)
        ver = substr(ver, 1, index(ver, "-") - 1)
        is_final = 0
      } else {
        is_final = 1
      }
      split(ver, p, ".")
      printf "%010d.%010d.%010d.%d.%s\t%s\n", p[1] + 0, p[2] + 0, p[3] + 0, is_final, pre, tag
    }
  ' | LC_ALL=C sort -r | cut -f2-
}

latest_mod_tag_ver() {
  local mod="$1"
  local tag=""
  if [ "$USE_JJ" -eq 1 ]; then
    tag="$(jj --no-pager tag list -T 'if(!remote, name ++ "\n")' "glob:${mod}/v*" 2>/dev/null | sort_tags_desc | head -n 1 || true)"
  else
    tag="$(git tag -l "${mod}/v*" | sort_tags_desc | head -n 1 || true)"
  fi
  if [ -n "$tag" ]; then
    printf '%s\n' "${tag#${mod}/}"
  fi
}

max_semver() {
  local a="$1"
  local b="$2"
  if [ -z "$b" ]; then
    printf '%s\n' "$a"
    return 0
  fi
  if [ -z "$a" ]; then
    printf '%s\n' "$b"
    return 0
  fi
  printf '%s\n%s\n' "$a" "$b" | sort_tags_desc | head -n 1
}

GO_VERSION="$(awk '/^go[[:space:]]+/ { print $2; exit }' go.work 2>/dev/null || true)"
GO_VERSION="${GO_VERSION:-1.27}"
GO_BIN="$(go env GOROOT)/bin/go"
if [ ! -x "$GO_BIN" ]; then
  GO_BIN="go"
fi

if [ -z "$VERSION" ] && [ -f VERSION ]; then
  VERSION="$(tr -d '[:space:]' < VERSION)"
fi
if [ -z "$VERSION" ] && [ -f ucp/go.mod ]; then
  VERSION="$(awk '$1 == "ap2.abcubed3.dev" { print $2; exit }' ucp/go.mod)"
fi
VERSION="${VERSION:-v0.1.0}"

AP2_VER="$VERSION"
UCP_VER="$VERSION"
UCP_AP2_VER="$VERSION"
if [ "$TARGET" = "all" ]; then
  AP2_VER="$(max_semver "$VERSION" "$(latest_mod_tag_ver ap2)")"
  UCP_VER="$(max_semver "$VERSION" "$(latest_mod_tag_ver ucp)")"
  if [ "$AP2_VER" != "$UCP_VER" ] && [ -f ucp/go.mod ]; then
    UCP_AP2_VER="$(awk '$0 !~ /=>/ && $1 == "ap2.abcubed3.dev" { print $2; exit }' ucp/go.mod)"
    UCP_AP2_VER="${UCP_AP2_VER:-$AP2_VER}"
  fi
fi

PROXY_VERSIONS="$(
  {
    printf '%s\n' "$VERSION" "$AP2_VER" "$UCP_VER"
    awk '$1 == "ap2.abcubed3.dev" || $1 == "ucp.abcubed3.dev" { print $2 }' ucp/go.mod otel/ap2/go.mod otel/ucp/go.mod connect/go.mod 2>/dev/null || true
  } | awk 'NF && !seen[$0]++' | paste -sd, -
)"

WORK_TMP="$(mktemp -d)"
cleanup() {
  if [ -d "$WORK_TMP" ]; then
    chmod -R u+w "$WORK_TMP" 2>/dev/null || true
    rm -rf "$WORK_TMP"
  fi
}
trap cleanup EXIT

generate_mkproxy() {
  local mkproxy_dir="$WORK_TMP/mkproxy"
  mkdir -p "$mkproxy_dir"

  cat >"$mkproxy_dir/go.mod" <<EOF
module mkproxy

go ${GO_VERSION}
EOF

  cat >"$mkproxy_dir/main.go" <<'EOF'
package main

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

type infoJSON struct {
	Version string `json:"Version"`
	Time    string `json:"Time"`
}

func main() {
	outDir := flag.String("out", "", "output GOPROXY directory")
	version := flag.String("version", "v0.1.0", "module version to emit")
	flag.Parse()

	if *outDir == "" || flag.NArg() == 0 {
		fmt.Fprintln(os.Stderr, "usage: mkproxy -out <dir> [-version v0.1.0] <moddir>...")
		os.Exit(2)
	}

	for _, modDir := range flag.Args() {
		if err := writeModuleProxy(*outDir, modDir, splitVersions(*version)); err != nil {
			fmt.Fprintf(os.Stderr, "mkproxy %s: %v\n", modDir, err)
			os.Exit(1)
		}
	}
}

func splitVersions(raw string) []string {
	var out []string
	seen := make(map[string]bool)
	for part := range strings.SplitSeq(raw, ",") {
		v := strings.TrimSpace(part)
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
	modBytes, err := os.ReadFile(filepath.Join(absModDir, "go.mod"))
	if err != nil {
		return fmt.Errorf("read go.mod: %w", err)
	}
	modPath, err := parseModulePath(modBytes)
	if err != nil {
		return err
	}
	if len(versions) == 0 {
		return fmt.Errorf("no versions specified for %s", modPath)
	}

	vDir := filepath.Join(outDir, filepath.FromSlash(escapeModulePath(modPath)), "@v")
	if err := os.MkdirAll(vDir, 0o755); err != nil {
		return err
	}

	if err := os.WriteFile(filepath.Join(vDir, "list"), []byte(strings.Join(versions, "\n")+"\n"), 0o644); err != nil {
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
		if err := os.WriteFile(filepath.Join(vDir, ver+".info"), infoBytes, 0o644); err != nil {
			return err
		}
		verModBytes := rewriteWorkspaceGoMod(modBytes, ver)
		if err := os.WriteFile(filepath.Join(vDir, ver+".mod"), verModBytes, 0o644); err != nil {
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

func parseModulePath(modBytes []byte) (string, error) {
	var modPath string
	for line := range strings.SplitSeq(string(modBytes), "\n") {
		if idx := strings.Index(line, "//"); idx >= 0 {
			line = line[:idx]
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] == "module" {
			modPath = fields[1]
			break
		}
	}
	if modPath == "" {
		return "", fmt.Errorf("module directive not found in go.mod")
	}
	return modPath, nil
}

func isWorkspaceModule(modPath string) bool {
	switch modPath {
	case "ap2.abcubed3.dev",
		"ap2.abcubed3.dev/otel",
		"ucp.abcubed3.dev",
		"ucp.abcubed3.dev/otel",
		"ucp.abcubed3.dev/connect":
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
			target := fields[0]
			oldVer := fields[1]
			if idx := strings.Index(code, target); idx >= 0 {
				rest := code[idx+len(target):]
				if vIdx := strings.Index(rest, oldVer); vIdx >= 0 {
					lines[i] = code[:idx+len(target)+vIdx] + ver + rest[vIdx+len(oldVer):] + comment + cr
				}
			}
			continue
		}
		if !inRequire && len(fields) == 3 && fields[0] == "require" && isWorkspaceModule(fields[1]) {
			target := fields[1]
			oldVer := fields[2]
			if idx := strings.Index(code, target); idx >= 0 {
				rest := code[idx+len(target):]
				if vIdx := strings.Index(rest, oldVer); vIdx >= 0 {
					lines[i] = code[:idx+len(target)+vIdx] + ver + rest[vIdx+len(oldVer):] + comment + cr
				}
			}
		}
	}
	return []byte(strings.Join(lines, "\n"))
}

func writeModuleZip(zipPath, modDir, modPath, version string, modBytes []byte) error {
	f, err := os.Create(zipPath)
	if err != nil {
		return err
	}
	defer f.Close()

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
			data, err = os.ReadFile(path)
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
	expected, err := os.ReadFile(filepath.Join(modDir, "LICENSE"))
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
	defer zr.Close()

	wantName := modPath + "@" + version + "/LICENSE"
	for _, zf := range zr.File {
		if zf.Name != wantName {
			continue
		}
		rc, err := zf.Open()
		if err != nil {
			return fmt.Errorf("open %s in %s: %w", wantName, zipPath, err)
		}
		got, readErr := io.ReadAll(rc)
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
	for i := 0; i < len(p); i++ {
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
EOF
}

run_mkproxy() {
  local target_dir="$1"
  local versions="${2:-$PROXY_VERSIONS}"
  mkdir -p "$target_dir"
  generate_mkproxy
  (
    cd "$WORK_TMP/mkproxy"
    GOTOOLCHAIN=local GOWORK=off GOPROXY=off GOSUMDB=off "$GO_BIN" run . \
      -out "$target_dir" \
      -version "$versions" \
      "$ROOT_DIR/ap2" \
      "$ROOT_DIR/ucp" \
      "$ROOT_DIR/otel/ap2" \
      "$ROOT_DIR/otel/ucp" \
      "$ROOT_DIR/connect"
  )
}

sha256_stdin() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum | awk '{ print $1 }'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 | awk '{ print $1 }'
  else
    echo "ERROR: neither sha256sum nor shasum found on PATH" >&2
    exit 1
  fi
}

assert_module_hygiene() {
  echo "=== Checking published module manifest and LICENSE invariants ==="

  if [ -L LICENSE ] || [ ! -f LICENSE ]; then
    echo "ERROR: root LICENSE must exist as a regular file (not a symlink)" >&2
    exit 1
  fi
  local expected_apache2_terms_sha256="a6cba85bc92e0cff7a450b1d873c0eaa2e9fc96bf472df0247a26bec77bf3ff9"
  local actual_apache2_terms_sha256
  actual_apache2_terms_sha256="$(head -n 176 LICENSE | sha256_stdin)"
  if [ "$actual_apache2_terms_sha256" != "$expected_apache2_terms_sha256" ]; then
    echo "ERROR: root LICENSE lines 1-176 do not match canonical Apache-2.0 text" >&2
    echo "  expected sha256: ${expected_apache2_terms_sha256}" >&2
    echo "  actual sha256:   ${actual_apache2_terms_sha256}" >&2
    exit 1
  fi

  for mod in ap2 ucp otel/ap2 otel/ucp connect; do
    if [ -L "${mod}/LICENSE" ] || [ ! -f "${mod}/LICENSE" ]; then
      echo "ERROR: ${mod}/LICENSE must exist as a regular file (symlinks are excluded from module zips)" >&2
      exit 1
    fi
    if ! cmp -s LICENSE "${mod}/LICENSE"; then
      echo "ERROR: ${mod}/LICENSE must be byte-identical to root LICENSE" >&2
      exit 1
    fi
  done

  for mod in ap2 ucp otel/ap2 otel/ucp connect; do
    if grep -Eq '^[[:space:]]*replace([[:space:]]|\()' "${mod}/go.mod"; then
      echo "ERROR: ${mod}/go.mod must contain zero replace directives" >&2
      exit 1
    fi
  done

  if grep -Eq '^[[:space:]]*require([[:space:]]|\()' ap2/go.mod; then
    echo "ERROR: ap2/go.mod must contain zero require directives" >&2
    exit 1
  fi
  if (cd ap2 && GOWORK=off go list -f '{{range .Imports}}{{.}}{{"\n"}}{{end}}{{range .TestImports}}{{.}}{{"\n"}}{{end}}{{range .XTestImports}}{{.}}{{"\n"}}{{end}}' ./... | grep -Eq '^(ucp\.abcubed3\.dev|ap2\.abcubed3\.dev/otel|github\.com/abcubed3/ucp-ap2-go/(ucp|otel|connect))(/|$)'); then
    echo "ERROR: ./ap2/... must not import any ucp, otel, or connect packages" >&2
    exit 1
  fi

  local expected_ucp_requires
  expected_ucp_requires="$(printf '%s\n' 'ap2.abcubed3.dev' 'github.com/modelcontextprotocol/go-sdk')"
  local actual_ucp_requires
  actual_ucp_requires="$(awk '
    /^[[:space:]]*require[[:space:]]*\(/ { in_req = 1; next }
    in_req && /^[[:space:]]*\)/ { in_req = 0; next }
    in_req {
      if ($0 ~ /\/\/[[:space:]]*indirect/) next
      sub(/\/\/.*/, "")
      if (NF >= 1) print $1
      next
    }
    /^[[:space:]]*require[[:space:]]+[^[:space:](]/ {
      if ($0 ~ /\/\/[[:space:]]*indirect/) next
      sub(/\/\/.*/, "")
      print $2
    }
  ' ucp/go.mod | LC_ALL=C sort)"

  if [ "$actual_ucp_requires" != "$expected_ucp_requires" ]; then
    echo "ERROR: ucp/go.mod direct requires must be ONLY ap2 and github.com/modelcontextprotocol/go-sdk; got:" >&2
    echo "$actual_ucp_requires" >&2
    exit 1
  fi

  if grep -Eq 'ucp\.abcubed3\.dev|github\.com/modelcontextprotocol/go-sdk' otel/ap2/go.mod; then
    echo "ERROR: otel/ap2/go.mod must not depend on ucp.abcubed3.dev or github.com/modelcontextprotocol/go-sdk" >&2
    exit 1
  fi
  if go list -f '{{range .Imports}}{{.}}{{"\n"}}{{end}}{{range .TestImports}}{{.}}{{"\n"}}{{end}}{{range .XTestImports}}{{.}}{{"\n"}}{{end}}' ./otel/ap2/... | grep -Eq '^(ucp\.abcubed3\.dev|github\.com/modelcontextprotocol/go-sdk)(/|$)'; then
    echo "ERROR: ./otel/ap2/... must not import ucp.abcubed3.dev or github.com/modelcontextprotocol/go-sdk" >&2
    exit 1
  fi

  for mod in otel/ap2 otel/ucp connect; do
    if grep -Eq 'go\.opentelemetry\.io/otel/sdk' "${mod}/go.mod"; then
      echo "ERROR: ${mod}/go.mod must not depend on go.opentelemetry.io/otel/sdk" >&2
      exit 1
    fi
    if go list -f '{{range .Imports}}{{.}}{{"\n"}}{{end}}{{range .TestImports}}{{.}}{{"\n"}}{{end}}{{range .XTestImports}}{{.}}{{"\n"}}{{end}}' "./${mod}/..." | grep -Eq '^go\.opentelemetry\.io/otel/sdk(/|$)'; then
      echo "ERROR: ./${mod}/... must not import go.opentelemetry.io/otel/sdk" >&2
      exit 1
    fi
  done
}

assert_readme_and_examples_versions() {
  echo "=== Checking README and examples/go.mod version alignment (target=${TARGET}, version=${VERSION}, ap2=${AP2_VER}, ucp=${UCP_VER}) ==="
  local ap2_no_v="${AP2_VER#v}"
  local ucp_no_v="${UCP_VER#v}"
  local fail=0

  check_contains() {
    local file="$1"
    local expected="$2"
    local exp_ver="$3"
    if ! grep -Fq -- "$expected" "$file"; then
      echo "ERROR: ${file} must contain '${expected}' (expected ${exp_ver})" >&2
      fail=1
    fi
  }

  check_example_req() {
    local pkg="$1"
    local ver="$2"
    if ! awk -v pkg="$pkg" -v ver="$ver" '
      $0 !~ /=>/ && $1 == pkg && $2 == ver { found = 1 }
      END { exit(found ? 0 : 1) }
    ' examples/go.mod; then
      echo "ERROR: examples/go.mod must require ${pkg} ${ver}" >&2
      fail=1
    fi
  }

  if [ "$TARGET" = "all" ] || [ "$TARGET" = "ap2" ]; then
    check_contains "README.md" "go get ap2.abcubed3.dev@${AP2_VER}" "$AP2_VER"
    check_contains "README.md" "go get ap2.abcubed3.dev/otel@${AP2_VER}" "$AP2_VER"
    check_contains "ap2/README.md" "go get ap2.abcubed3.dev@${AP2_VER}" "$AP2_VER"
    check_contains "otel/ap2/README.md" "go get ap2.abcubed3.dev/otel@${AP2_VER}" "$AP2_VER"
    check_contains "otel/ap2/README.md" "ap2otel.WithInstrumentationVersion(\"${ap2_no_v}\")" "$AP2_VER"
    check_example_req "ap2.abcubed3.dev" "$AP2_VER"
    check_example_req "ap2.abcubed3.dev/otel" "$AP2_VER"

    for readme in README.md ap2/README.md otel/ap2/README.md; do
      local mismatched_ap2
      mismatched_ap2="$(grep -Eo 'ap2\.abcubed3\.dev(/otel)?@v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?' "$readme" | grep -Fv "@${AP2_VER}" || true)"
      if [ -n "$mismatched_ap2" ]; then
        echo "ERROR: ${readme} contains mismatched AP2 module version tag(s) (expected ${AP2_VER}):" >&2
        echo "$mismatched_ap2" >&2
        fail=1
      fi
    done
  fi

  if [ "$TARGET" = "all" ] || [ "$TARGET" = "ucp" ]; then
    check_contains "README.md" "go get ucp.abcubed3.dev@${UCP_VER}" "$UCP_VER"
    check_contains "README.md" "go get ucp.abcubed3.dev/otel@${UCP_VER}" "$UCP_VER"
    check_contains "README.md" "go get ucp.abcubed3.dev/connect@${UCP_VER}" "$UCP_VER"
    check_contains "ucp/README.md" "go get ucp.abcubed3.dev@${UCP_VER}" "$UCP_VER"
    if [ "$TARGET" = "all" ]; then
      check_contains "ucp/README.md" "ap2.abcubed3.dev ${UCP_AP2_VER}" "$UCP_AP2_VER"
    fi
    check_contains "otel/ucp/README.md" "go get ucp.abcubed3.dev/otel@${UCP_VER}" "$UCP_VER"
    check_contains "otel/ucp/README.md" "ucpotel.WithInstrumentationVersion(\"${ucp_no_v}\")" "$UCP_VER"
    check_contains "connect/README.md" "go get ucp.abcubed3.dev/connect@${UCP_VER}" "$UCP_VER"
    check_example_req "ucp.abcubed3.dev" "$UCP_VER"
    check_example_req "ucp.abcubed3.dev/otel" "$UCP_VER"
    check_example_req "ucp.abcubed3.dev/connect" "$UCP_VER"

    for readme in README.md ucp/README.md otel/ucp/README.md connect/README.md; do
      local mismatched_ucp
      mismatched_ucp="$(grep -Eo 'ucp\.abcubed3\.dev(/(otel|connect))?@v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?' "$readme" | grep -Fv "@${UCP_VER}" || true)"
      if [ -n "$mismatched_ucp" ]; then
        echo "ERROR: ${readme} contains mismatched UCP module version tag(s) (expected ${UCP_VER}):" >&2
        echo "$mismatched_ucp" >&2
        fail=1
      fi
    done
  fi

  if [ "$fail" -ne 0 ]; then
    exit 1
  fi
}

assert_godoc_examples_and_links() {
  echo "=== Checking GoDoc Example* coverage and doc.go links ==="
  local doccheck_dir="$WORK_TMP/doccheck"
  mkdir -p "$doccheck_dir"

  cat >"$doccheck_dir/go.mod" <<EOF
module doccheck

go ${GO_VERSION}
EOF

  cat >"$doccheck_dir/main.go" <<'EOF'
package main

import (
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
)

const (
	ap2ModuleRoot     = "ap2.abcubed3.dev"
	ap2OtelModuleRoot = "ap2.abcubed3.dev/otel"
	ucpModuleRoot     = "ucp.abcubed3.dev"
	ucpOtelModuleRoot = "ucp.abcubed3.dev/otel"
	connectModuleRoot = "ucp.abcubed3.dev/connect"
	repoModuleRoot    = "github.com/abcubed3/ucp-ap2-go"
)

func moduleImportPath(mod string) string {
	switch mod {
	case "ap2":
		return ap2ModuleRoot
	case "otel/ap2":
		return ap2OtelModuleRoot
	case "ucp":
		return ucpModuleRoot
	case "otel/ucp":
		return ucpOtelModuleRoot
	case "connect":
		return connectModuleRoot
	default:
		return repoModuleRoot + "/" + mod
	}
}

func isRepoPackage(ip string) bool {
	return ip == ap2ModuleRoot ||
		strings.HasPrefix(ip, ap2ModuleRoot+"/") ||
		ip == ucpModuleRoot ||
		strings.HasPrefix(ip, ucpModuleRoot+"/") ||
		strings.HasPrefix(ip, repoModuleRoot+"/")
}

var (
	outputCommentRe  = regexp.MustCompile(`(?i)^//\s*(unordered\s+)?output:`)
	unresolvedLinkRe = regexp.MustCompile(`\[([A-Za-z_][A-Za-z0-9_./-]*(?:\.[A-Za-z_][A-Za-z0-9_]*)?)\]`)
)

type pkgInfo struct {
	mod        string
	importPath string
	dir        string
	symbols    map[string]bool // "Name" or "Recv.Name"
	imports    map[string]string
}

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: doccheck <repo-root>")
		os.Exit(2)
	}
	root := os.Args[1]

	allModules := []string{"ap2", "ucp", "otel/ap2", "otel/ucp", "connect"}
	pkgs, err := indexPackages(root, allModules)
	if err != nil {
		fmt.Fprintf(os.Stderr, "doccheck: index packages: %v\n", err)
		os.Exit(1)
	}

	var failures []string

	// 1. Verify every non-internal public package defines at least one runnable Example*.
	var sortedPaths []string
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

	// 2. Verify all doc.go files across all modules have no unresolved bracketed links.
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

	// 3. Verify every non-internal public package is referenced in
	// <module>/README.md, <module>/doc.go, and AGENTS.md.
	failures = append(failures, checkPublicPackageDocs(root, sortedPaths, pkgs)...)

	if len(failures) > 0 {
		for _, f := range failures {
			fmt.Fprintf(os.Stderr, "ERROR: %s\n", f)
		}
		os.Exit(1)
	}
}

func isDirectiveOnlyPackage(importPath string) bool {
	return importPath == connectModuleRoot+"/gen"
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

	agentsBytes, err := os.ReadFile(filepath.Join(root, "AGENTS.md"))
	if err != nil {
		return []string{fmt.Sprintf("read AGENTS.md: %v", err)}
	}
	agentsText := string(agentsBytes)

	for _, mod := range []string{"ap2", "ucp", "otel/ap2", "otel/ucp", "connect"} {
		readmePath := filepath.Join(root, mod, "README.md")
		readmeBytes, err := os.ReadFile(readmePath)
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
EOF

  (
    cd "$doccheck_dir"
    GOTOOLCHAIN=local GOWORK=off GOPROXY=off GOSUMDB=off "$GO_BIN" run . "$ROOT_DIR"
  )
}

if [ -n "$WRITE_PROXY_DIR" ]; then
  ABS_PROXY_DIR="$(mkdir -p "$WRITE_PROXY_DIR" && cd "$WRITE_PROXY_DIR" && pwd)"
  run_mkproxy "$ABS_PROXY_DIR" "$VERSION"
  echo "Wrote standalone GOPROXY archive (${VERSION}) to ${ABS_PROXY_DIR}"
  exit 0
fi

assert_readme_and_examples_versions
assert_godoc_examples_and_links

if [ "$CHECK_DOCS_ONLY" -eq 1 ]; then
  echo "=== All docs and GoDoc checks passed ==="
  exit 0
fi

assert_module_hygiene

PROXY_DIR="$WORK_TMP/proxy"
run_mkproxy "$PROXY_DIR"

ORIG_GOMODCACHE="$(go env GOMODCACHE)"
ISOLATED_GOMODCACHE="$WORK_TMP/gomodcache"
mkdir -p "$ISOLATED_GOMODCACHE"

if [ -n "${GOPROXY_FALLBACK:-}" ]; then
  PROXY_CHAIN="file://${PROXY_DIR},${GOPROXY_FALLBACK}"
elif [ -d "${ORIG_GOMODCACHE}/cache/download" ]; then
  PROXY_CHAIN="file://${PROXY_DIR},file://${ORIG_GOMODCACHE}/cache/download,https://proxy.golang.org,direct"
else
  PROXY_CHAIN="file://${PROXY_DIR},https://proxy.golang.org,direct"
fi

SCRATCH_ROOT="$WORK_TMP/src"
mkdir -p "$SCRATCH_ROOT"

for mod in ap2 ucp otel/ap2 otel/ucp connect; do
  echo "=== Verifying standalone ${mod} (GOWORK=off) ==="
  mkdir -p "$(dirname "$SCRATCH_ROOT/$mod")"
  cp -R "$ROOT_DIR/$mod" "$SCRATCH_ROOT/$mod"
  rm -rf "$SCRATCH_ROOT/$mod/.git" "$SCRATCH_ROOT/$mod/.jj"

  (
    cd "$SCRATCH_ROOT/$mod"
    if [ -f go.sum ]; then
      grep -Ev '^(ap2\.abcubed3\.dev(/otel)? |ucp\.abcubed3\.dev(/(otel|connect))? |github\.com/abcubed3/ucp-ap2-go/)' go.sum > go.sum.tmp || true
      mv go.sum.tmp go.sum
    fi

    CGO_ENABLED=0 \
    GOTOOLCHAIN=local \
    GOWORK=off \
    GOSUMDB=off \
    GOPROXY="$PROXY_CHAIN" \
    GOMODCACHE="$ISOLATED_GOMODCACHE" \
    GOFLAGS="-modcacherw" \
    "$GO_BIN" test -mod=mod ./...

    if ! cmp -s "$ROOT_DIR/$mod/go.mod" "$SCRATCH_ROOT/$mod/go.mod"; then
      echo "ERROR: standalone test modified ${mod}/go.mod (run go mod tidy)" >&2
      exit 1
    fi

    CGO_ENABLED=0 \
    GOTOOLCHAIN=local \
    GOWORK=off \
    GOSUMDB=off \
    GOPROXY="$PROXY_CHAIN" \
    GOMODCACHE="$ISOLATED_GOMODCACHE" \
    GOFLAGS="-modcacherw" \
    "$GO_BIN" list -m all
  )
done

echo "=== Verifying standalone examples (GOWORK=off) ==="
cp -R "$ROOT_DIR/examples" "$SCRATCH_ROOT/examples"
rm -rf "$SCRATCH_ROOT/examples/.git" "$SCRATCH_ROOT/examples/.jj"

(
  cd "$SCRATCH_ROOT/examples"
  CGO_ENABLED=0 \
  GOTOOLCHAIN=local \
  GOWORK=off \
  GOSUMDB=off \
  GOPROXY="$PROXY_CHAIN" \
  GOMODCACHE="$ISOLATED_GOMODCACHE" \
  GOFLAGS="-modcacherw" \
  "$GO_BIN" build -mod=readonly ./...

  CGO_ENABLED=0 \
  GOTOOLCHAIN=local \
  GOWORK=off \
  GOSUMDB=off \
  GOPROXY="$PROXY_CHAIN" \
  GOMODCACHE="$ISOLATED_GOMODCACHE" \
  GOFLAGS="-modcacherw" \
  "$GO_BIN" test -mod=readonly ./...

  if ! cmp -s "$ROOT_DIR/examples/go.mod" "$SCRATCH_ROOT/examples/go.mod"; then
    echo "ERROR: standalone build/test modified examples/go.mod (run go mod tidy)" >&2
    exit 1
  fi
)

echo "=== All standalone module checks passed ==="
