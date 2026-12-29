#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat <<'EOF'
Usage: ./scripts/sync-version.sh [--target all|ap2|ucp] [v0.x.y]

Synchronizes published module version references across:
  - all (default): README.md, ap2/README.md, ucp/README.md, otel/ap2/README.md,
    otel/ucp/README.md, connect/README.md, and examples/go.mod
  - ap2: ap2 & ap2/otel entries in README.md and examples/go.mod, plus
    ap2/README.md and otel/ap2/README.md
  - ucp: ucp, ucp/otel, & connect entries in README.md and examples/go.mod,
    plus ucp/README.md (ucp ref only), otel/ucp/README.md, and
    connect/README.md (connect & ucp refs only)

Options:
  --target <all|ap2|ucp>  Module family to sync (default: all)
  -h, --help              Show this help message

Arguments:
  v0.x.y    Target semver tag (defaults to ./VERSION if omitted)
EOF
}

TARGET="all"
POSITIONAL=()

while [ "$#" -gt 0 ]; do
  case "$1" in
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
    -h|--help)
      usage
      exit 0
      ;;
    -*)
      echo "ERROR: unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
    *)
      POSITIONAL+=("$1")
      shift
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

if [ "${#POSITIONAL[@]}" -gt 1 ]; then
  usage >&2
  exit 2
fi

ROOT_DIR="$(jj --no-pager root 2>/dev/null || git rev-parse --show-toplevel 2>/dev/null || (cd "$(dirname "$0")/.." && pwd))"
cd "$ROOT_DIR"

VERSION="${POSITIONAL[0]:-}"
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

if [ "$TARGET" = "all" ]; then
  rewrite_file "README.md" '
{
  gsub(/ap2\.abcubed3\.dev@v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?/, "ap2.abcubed3.dev@" ver)
  gsub(/ap2\.abcubed3\.dev\/otel@v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?/, "ap2.abcubed3.dev/otel@" ver)
  gsub(/ucp\.abcubed3\.dev@v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?/, "ucp.abcubed3.dev@" ver)
  gsub(/ucp\.abcubed3\.dev\/otel@v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?/, "ucp.abcubed3.dev/otel@" ver)
  gsub(/ucp\.abcubed3\.dev\/connect@v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?/, "ucp.abcubed3.dev/connect@" ver)
  print
}
'
elif [ "$TARGET" = "ap2" ]; then
  rewrite_file "README.md" '
{
  gsub(/ap2\.abcubed3\.dev@v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?/, "ap2.abcubed3.dev@" ver)
  gsub(/ap2\.abcubed3\.dev\/otel@v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?/, "ap2.abcubed3.dev/otel@" ver)
  print
}
'
else
  rewrite_file "README.md" '
{
  gsub(/ucp\.abcubed3\.dev@v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?/, "ucp.abcubed3.dev@" ver)
  gsub(/ucp\.abcubed3\.dev\/otel@v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?/, "ucp.abcubed3.dev/otel@" ver)
  gsub(/ucp\.abcubed3\.dev\/connect@v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?/, "ucp.abcubed3.dev/connect@" ver)
  print
}
'
fi

if [ "$TARGET" = "all" ] || [ "$TARGET" = "ap2" ]; then
  rewrite_file "ap2/README.md" '
{
  gsub(/ap2\.abcubed3\.dev@v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?/, "ap2.abcubed3.dev@" ver)
  print
}
'

  rewrite_file "otel/ap2/README.md" '
{
  gsub(/ap2\.abcubed3\.dev\/otel@v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?/, "ap2.abcubed3.dev/otel@" ver)
  gsub(/ap2otel\.WithInstrumentationVersion\("[^"]*"\)/, "ap2otel.WithInstrumentationVersion(\"" ver_no_v "\")")
  print
}
'
fi

if [ "$TARGET" = "all" ]; then
  rewrite_file "ucp/README.md" '
{
  gsub(/ucp\.abcubed3\.dev@v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?/, "ucp.abcubed3.dev@" ver)
  gsub(/ap2\.abcubed3\.dev v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?/, "ap2.abcubed3.dev " ver)
  print
}
'

  rewrite_file "connect/README.md" '
{
  gsub(/ucp\.abcubed3\.dev\/connect@v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?/, "ucp.abcubed3.dev/connect@" ver)
  gsub(/ap2\.abcubed3\.dev v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?/, "ap2.abcubed3.dev " ver)
  gsub(/ucp\.abcubed3\.dev v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?/, "ucp.abcubed3.dev " ver)
  print
}
'
elif [ "$TARGET" = "ucp" ]; then
  rewrite_file "ucp/README.md" '
{
  gsub(/ucp\.abcubed3\.dev@v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?/, "ucp.abcubed3.dev@" ver)
  print
}
'

  rewrite_file "connect/README.md" '
{
  gsub(/ucp\.abcubed3\.dev\/connect@v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?/, "ucp.abcubed3.dev/connect@" ver)
  gsub(/ucp\.abcubed3\.dev v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?/, "ucp.abcubed3.dev " ver)
  print
}
'
fi

if [ "$TARGET" = "all" ] || [ "$TARGET" = "ucp" ]; then
  rewrite_file "otel/ucp/README.md" '
{
  gsub(/ucp\.abcubed3\.dev\/otel@v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?/, "ucp.abcubed3.dev/otel@" ver)
  gsub(/ucpotel\.WithInstrumentationVersion\("[^"]*"\)/, "ucpotel.WithInstrumentationVersion(\"" ver_no_v "\")")
  print
}
'
fi

if [ "$TARGET" = "all" ]; then
  rewrite_file "examples/go.mod" '
{
  if ($0 !~ /=>/) {
    gsub(/ap2\.abcubed3\.dev v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?/, "ap2.abcubed3.dev " ver)
    gsub(/ap2\.abcubed3\.dev\/otel v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?/, "ap2.abcubed3.dev/otel " ver)
    gsub(/ucp\.abcubed3\.dev v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?/, "ucp.abcubed3.dev " ver)
    gsub(/ucp\.abcubed3\.dev\/otel v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?/, "ucp.abcubed3.dev/otel " ver)
    gsub(/ucp\.abcubed3\.dev\/connect v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?/, "ucp.abcubed3.dev/connect " ver)
  }
  print
}
'
elif [ "$TARGET" = "ap2" ]; then
  rewrite_file "examples/go.mod" '
{
  if ($0 !~ /=>/) {
    gsub(/ap2\.abcubed3\.dev v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?/, "ap2.abcubed3.dev " ver)
    gsub(/ap2\.abcubed3\.dev\/otel v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?/, "ap2.abcubed3.dev/otel " ver)
  }
  print
}
'
else
  rewrite_file "examples/go.mod" '
{
  if ($0 !~ /=>/) {
    gsub(/ucp\.abcubed3\.dev v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?/, "ucp.abcubed3.dev " ver)
    gsub(/ucp\.abcubed3\.dev\/otel v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?/, "ucp.abcubed3.dev/otel " ver)
    gsub(/ucp\.abcubed3\.dev\/connect v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?/, "ucp.abcubed3.dev/connect " ver)
  }
  print
}
'
fi
