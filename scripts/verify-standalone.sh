#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat <<'EOF'
Usage: ./scripts/verify-standalone.sh [--write-proxy-dir <dir>] [--version <semver>]

Verifies standalone (GOWORK=off) module isolation, dependency hygiene, builds,
and tests for ./ap2, ./ucp, and ./otel using an ephemeral stdlib-only GOPROXY
file archive.

Options:
  --write-proxy-dir <dir>  Populate <dir> with local GOPROXY @v archives for
                           ./ap2, ./ucp, and ./otel, then exit without running
                           the isolated scratch tests.
  --version <semver>       Module version to publish into the local proxy
                           archive (defaults to ./VERSION, pinned ucp/go.mod
                           ap2 version, or v0.1.0).
  -h, --help               Show this help message.
EOF
}

WRITE_PROXY_DIR=""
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

ROOT_DIR="$(git rev-parse --show-toplevel 2>/dev/null || (cd "$(dirname "$0")/.." && pwd))"
cd "$ROOT_DIR"

GO_VERSION="$(awk '/^go[[:space:]]+/ { print $2; exit }' go.work 2>/dev/null || true)"
GO_VERSION="${GO_VERSION:-1.27}"

if [ -z "$VERSION" ] && [ -f VERSION ]; then
  VERSION="$(tr -d '[:space:]' < VERSION)"
fi
if [ -z "$VERSION" ] && [ -f ucp/go.mod ]; then
  VERSION="$(awk '$1 == "github.com/abcubed3/ucp-ap2-go/ap2" { print $2; exit }' ucp/go.mod)"
fi
VERSION="${VERSION:-v0.1.0}"

PROXY_VERSIONS="$(
  {
    printf '%s\n' "$VERSION"
    awk '$1 ~ /^github\.com\/abcubed3\/ucp-ap2-go\/(ap2|ucp)$/ { print $2 }' ucp/go.mod otel/go.mod 2>/dev/null || true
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
	"encoding/json"
	"flag"
	"fmt"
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
		if err := os.WriteFile(filepath.Join(vDir, ver+".mod"), modBytes, 0o644); err != nil {
			return err
		}
		if err := writeModuleZip(filepath.Join(vDir, ver+".zip"), absModDir, modPath, ver); err != nil {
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

func writeModuleZip(zipPath, modDir, modPath, version string) error {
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
			if d.Name() == ".git" {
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

		w, err := zw.CreateHeader(hdr)
		if err != nil {
			return err
		}
		data, err := os.ReadFile(path)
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
  mkdir -p "$target_dir"
  generate_mkproxy
  (
    cd "$WORK_TMP/mkproxy"
    GOWORK=off GOPROXY=off GOSUMDB=off go run . \
      -out "$target_dir" \
      -version "$PROXY_VERSIONS" \
      "$ROOT_DIR/ap2" \
      "$ROOT_DIR/ucp" \
      "$ROOT_DIR/otel"
  )
}

assert_module_hygiene() {
  echo "=== Checking published module manifest invariants ==="

  for mod in ap2 ucp otel; do
    if grep -Eq '^[[:space:]]*replace([[:space:]]|\()' "${mod}/go.mod"; then
      echo "ERROR: ${mod}/go.mod must contain zero replace directives" >&2
      exit 1
    fi
  done

  if grep -Eq '^[[:space:]]*require([[:space:]]|\()' ap2/go.mod; then
    echo "ERROR: ap2/go.mod must contain zero require directives" >&2
    exit 1
  fi
  if (cd ap2 && GOWORK=off go list -f '{{range .Imports}}{{.}}{{"\n"}}{{end}}{{range .TestImports}}{{.}}{{"\n"}}{{end}}{{range .XTestImports}}{{.}}{{"\n"}}{{end}}' ./... | grep -Eq '^github\.com/abcubed3/ucp-ap2-go/(ucp|otel)(/|$)'); then
    echo "ERROR: ./ap2/... must not import any ucp or otel packages" >&2
    exit 1
  fi

  local expected_ucp_requires
  expected_ucp_requires="$(printf '%s\n' 'github.com/abcubed3/ucp-ap2-go/ap2' 'github.com/modelcontextprotocol/go-sdk')"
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

  if grep -Eq 'go\.opentelemetry\.io/otel/sdk' otel/go.mod; then
    echo "ERROR: otel/go.mod must not depend on go.opentelemetry.io/otel/sdk" >&2
    exit 1
  fi
  if go list -f '{{range .Imports}}{{.}}{{"\n"}}{{end}}{{range .TestImports}}{{.}}{{"\n"}}{{end}}{{range .XTestImports}}{{.}}{{"\n"}}{{end}}' ./otel/... | grep -Eq '^go\.opentelemetry\.io/otel/sdk(/|$)'; then
    echo "ERROR: ./otel/... must not import go.opentelemetry.io/otel/sdk" >&2
    exit 1
  fi
}

if [ -n "$WRITE_PROXY_DIR" ]; then
  ABS_PROXY_DIR="$(mkdir -p "$WRITE_PROXY_DIR" && cd "$WRITE_PROXY_DIR" && pwd)"
  run_mkproxy "$ABS_PROXY_DIR"
  echo "Wrote standalone GOPROXY archive (${VERSION}) to ${ABS_PROXY_DIR}"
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

for mod in ap2 ucp otel; do
  echo "=== Verifying standalone ${mod} (GOWORK=off) ==="
  cp -R "$ROOT_DIR/$mod" "$SCRATCH_ROOT/$mod"
  rm -rf "$SCRATCH_ROOT/$mod/.git"

  (
    cd "$SCRATCH_ROOT/$mod"
    if [ -f go.sum ]; then
      grep -v '^github\.com/abcubed3/ucp-ap2-go/' go.sum > go.sum.tmp || true
      mv go.sum.tmp go.sum
    fi

    CGO_ENABLED=0 \
    GOWORK=off \
    GOSUMDB=off \
    GOPROXY="$PROXY_CHAIN" \
    GOMODCACHE="$ISOLATED_GOMODCACHE" \
    GOFLAGS="-modcacherw" \
    go test -mod=mod ./...

    if ! cmp -s "$ROOT_DIR/$mod/go.mod" "$SCRATCH_ROOT/$mod/go.mod"; then
      echo "ERROR: standalone test modified ${mod}/go.mod (run go mod tidy)" >&2
      exit 1
    fi

    CGO_ENABLED=0 \
    GOWORK=off \
    GOSUMDB=off \
    GOPROXY="$PROXY_CHAIN" \
    GOMODCACHE="$ISOLATED_GOMODCACHE" \
    GOFLAGS="-modcacherw" \
    go list -m all
  )
done

echo "=== All standalone module checks passed ==="
