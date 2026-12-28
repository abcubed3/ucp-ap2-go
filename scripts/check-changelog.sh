#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat <<'EOF'
Usage: ./scripts/check-changelog.sh [v0.x.y]

Validates CHANGELOG.md structure, ISO-8601 release dates, current VERSION
coverage, and local docs/ path references.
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
  echo "ERROR: invalid version '$VERSION' (expected semver with leading 'v', e.g. v0.2.0)" >&2
  exit 2
fi

if [ ! -f CHANGELOG.md ]; then
  echo "ERROR: CHANGELOG.md not found" >&2
  exit 1
fi

fail=0

# 1. Require an [Unreleased] heading.
if ! grep -Eq '^## \[Unreleased\][[:space:]]*$' CHANGELOG.md; then
  echo "ERROR: CHANGELOG.md must contain a '## [Unreleased]' heading" >&2
  fail=1
fi

# 2. Validate every release heading uses strict ISO YYYY-MM-DD dates.
while IFS= read -r heading; do
  if printf '%s\n' "$heading" | grep -Eq '^## \[Unreleased\][[:space:]]*$'; then
    continue
  fi
  if ! printf '%s\n' "$heading" | grep -Eq '^## \[[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?\] - [0-9]{4}-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])$'; then
    echo "ERROR: malformed CHANGELOG.md release heading (expected '## [X.Y.Z] - YYYY-MM-DD'): ${heading}" >&2
    fail=1
  fi
done < <(grep -E '^## \[' CHANGELOG.md || true)

# 3. Require a section matching ./VERSION.
ver_no_v="${VERSION#v}"
if ! awk -v ver="$ver_no_v" '
  BEGIN { target = "## [" ver "]"; found = 0 }
  {
    if (index($0, target) == 1 && (length($0) == length(target) || substr($0, length(target) + 1, 1) ~ /[ \t]/)) {
      found = 1
      exit 0
    }
  }
  END { if (!found) exit 1 }
' CHANGELOG.md; then
  echo "ERROR: CHANGELOG.md is missing section '## [${ver_no_v}]' matching VERSION=${VERSION}" >&2
  fail=1
fi

# 4. Reject dead references to nonexistent docs/ files.
while IFS= read -r doc_path; do
  [ -z "$doc_path" ] && continue
  if [ ! -e "$doc_path" ]; then
    echo "ERROR: CHANGELOG.md references nonexistent path '${doc_path}'" >&2
    fail=1
  fi
done < <(grep -Eo 'docs/[A-Za-z0-9_./-]+\.md' CHANGELOG.md | sort -u || true)

if [ "$fail" -ne 0 ]; then
  exit 1
fi

echo "OK: CHANGELOG.md passed ISO date, VERSION (${VERSION}), and docs/ link checks."
