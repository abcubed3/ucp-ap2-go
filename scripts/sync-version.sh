#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat <<'EOF'
Usage: ./scripts/sync-version.sh [v0.x.y]

Synchronizes published module version references across:
  - README.md
  - ap2/README.md
  - ucp/README.md
  - otel/README.md
  - connect/README.md
  - examples/go.mod

Arguments:
  v0.x.y    Target semver tag (defaults to ./VERSION if omitted)
EOF
}

if [ "${1:-}" = "-h" ] || [ "${1:-}" = "--help" ]; then
  usage
  exit 0
fi

if [ "$#" -gt 1 ]; then
  usage >&2
  exit 2
fi

ROOT_DIR="$(jj --no-pager root 2>/dev/null || git rev-parse --show-toplevel 2>/dev/null || (cd "$(dirname "$0")/.." && pwd))"
cd "$ROOT_DIR"

VERSION="${1:-}"
if [ -z "$VERSION" ] && [ -f VERSION ]; then
  VERSION="$(tr -d '[:space:]' < VERSION)"
fi
if [ -z "$VERSION" ]; then
  echo "ERROR: version argument is required (or set ./VERSION)" >&2
  exit 2
fi
if ! printf '%s\n' "$VERSION" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$'; then
  echo "ERROR: invalid version '$VERSION' (expected semver with leading 'v', e.g. v0.1.3)" >&2
  exit 2
fi

VER_NO_V="${VERSION#v}"

TMP_DIR="$(mktemp -d)"
cleanup() {
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

rewrite_file() {
  local target="$1"
  local script="$2"
  if [ ! -f "$target" ]; then
    return 0
  fi
  local tmp_out="$TMP_DIR/out"
  awk -v ver="$VERSION" -v ver_no_v="$VER_NO_V" "$script" "$target" > "$tmp_out"
  if ! cmp -s "$target" "$tmp_out"; then
    mv "$tmp_out" "$target"
    echo "Updated ${target} to ${VERSION}"
  fi
}

rewrite_file "README.md" '
{
  gsub(/github\.com\/abcubed3\/ucp-ap2-go\/ap2@v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?/, "github.com/abcubed3/ucp-ap2-go/ap2@" ver)
  gsub(/github\.com\/abcubed3\/ucp-ap2-go\/ucp@v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?/, "github.com/abcubed3/ucp-ap2-go/ucp@" ver)
  gsub(/github\.com\/abcubed3\/ucp-ap2-go\/otel@v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?/, "github.com/abcubed3/ucp-ap2-go/otel@" ver)
  gsub(/github\.com\/abcubed3\/ucp-ap2-go\/connect@v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?/, "github.com/abcubed3/ucp-ap2-go/connect@" ver)
  print
}
'

rewrite_file "connect/README.md" '
{
  gsub(/github\.com\/abcubed3\/ucp-ap2-go\/connect@v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?/, "github.com/abcubed3/ucp-ap2-go/connect@" ver)
  gsub(/github\.com\/abcubed3\/ucp-ap2-go\/ap2 v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?/, "github.com/abcubed3/ucp-ap2-go/ap2 " ver)
  gsub(/github\.com\/abcubed3\/ucp-ap2-go\/ucp v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?/, "github.com/abcubed3/ucp-ap2-go/ucp " ver)
  print
}
'

rewrite_file "ap2/README.md" '
{
  gsub(/github\.com\/abcubed3\/ucp-ap2-go\/ap2@v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?/, "github.com/abcubed3/ucp-ap2-go/ap2@" ver)
  print
}
'

rewrite_file "ucp/README.md" '
{
  gsub(/github\.com\/abcubed3\/ucp-ap2-go\/ucp@v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?/, "github.com/abcubed3/ucp-ap2-go/ucp@" ver)
  gsub(/github\.com\/abcubed3\/ucp-ap2-go\/ap2 v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?/, "github.com/abcubed3/ucp-ap2-go/ap2 " ver)
  print
}
'

rewrite_file "otel/README.md" '
{
  gsub(/github\.com\/abcubed3\/ucp-ap2-go\/otel@v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?/, "github.com/abcubed3/ucp-ap2-go/otel@" ver)
  gsub(/ap2otel\.WithInstrumentationVersion\("[^"]*"\)/, "ap2otel.WithInstrumentationVersion(\"" ver_no_v "\")")
  gsub(/ucpotel\.WithInstrumentationVersion\("[^"]*"\)/, "ucpotel.WithInstrumentationVersion(\"" ver_no_v "\")")
  print
}
'

rewrite_file "examples/go.mod" '
{
  if ($0 !~ /=>/) {
    gsub(/github\.com\/abcubed3\/ucp-ap2-go\/ap2 v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?/, "github.com/abcubed3/ucp-ap2-go/ap2 " ver)
    gsub(/github\.com\/abcubed3\/ucp-ap2-go\/ucp v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?/, "github.com/abcubed3/ucp-ap2-go/ucp " ver)
    gsub(/github\.com\/abcubed3\/ucp-ap2-go\/otel v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?/, "github.com/abcubed3/ucp-ap2-go/otel " ver)
    gsub(/github\.com\/abcubed3\/ucp-ap2-go\/connect v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?/, "github.com/abcubed3/ucp-ap2-go/connect " ver)
  }
  print
}
'
