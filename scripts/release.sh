#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat <<'EOF'
Usage: ./scripts/release.sh [v0.x.y]

Executes the two-wave topological Go module release for ucp-ap2-go:
  Wave 1:  ap2/<version>  -> push -> poll proxy.golang.org
  Wave 2a: ucp/<version>  (pin ap2@<version>, go mod tidy, test, tag, push, poll proxy)
  Wave 2b: otel/<version> (pin ap2@<version> & ucp@<version>, go mod tidy, test, tag, push)

Arguments:
  v0.x.y               Target semver tag (defaults to ./VERSION if omitted)

Environment overrides:
  RELEASE_REMOTE       Git remote to push commits and tags to (default: origin)
  GOPROXY_PUBLIC       Public Go module proxy URL (default: https://proxy.golang.org)
  PROXY_POLL_ATTEMPTS  Max proxy polling attempts per module (default: 60)
  PROXY_POLL_INTERVAL  Seconds between proxy poll attempts (default: 5)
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

ROOT_DIR="$(git rev-parse --show-toplevel 2>/dev/null || (cd "$(dirname "$0")/.." && pwd))"
cd "$ROOT_DIR"

VERSION="${1:-}"
if [ -z "$VERSION" ] && [ -f VERSION ]; then
  VERSION="$(tr -d '[:space:]' < VERSION)"
fi
if [ -z "$VERSION" ]; then
  echo "ERROR: version argument is required (or set ./VERSION)" >&2
  usage >&2
  exit 2
fi
if ! printf '%s\n' "$VERSION" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$'; then
  echo "ERROR: version must be valid semver with leading 'v' (e.g. v0.1.1), got: $VERSION" >&2
  exit 2
fi

MODULE_ROOT="github.com/abcubed3/ucp-ap2-go"
REMOTE="${RELEASE_REMOTE:-origin}"
PROXY_URL="${GOPROXY_PUBLIC:-https://proxy.golang.org}"
PROXY_URL="${PROXY_URL%/}"
PROXY_POLL_ATTEMPTS="${PROXY_POLL_ATTEMPTS:-60}"
PROXY_POLL_INTERVAL="${PROXY_POLL_INTERVAL:-5}"

TMP_DIR="$(mktemp -d)"
cleanup() {
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

find_gorelease() {
  if command -v gorelease >/dev/null 2>&1; then
    command -v gorelease
    return 0
  fi
  local gopath_bin
  gopath_bin="$(go env GOPATH)/bin/gorelease"
  if [ -x "$gopath_bin" ]; then
    printf '%s\n' "$gopath_bin"
    return 0
  fi
  return 1
}

assert_module_invariants() {
  if grep -Eq '^[[:space:]]*require([[:space:]]|\()' ap2/go.mod; then
    echo "ERROR: ap2/go.mod must contain zero require directives" >&2
    exit 1
  fi
  for mod in ap2 ucp otel; do
    if grep -Eq '^[[:space:]]*replace([[:space:]]|\()' "${mod}/go.mod"; then
      echo "ERROR: ${mod}/go.mod must contain zero replace directives" >&2
      exit 1
    fi
  done
  if grep -Eq 'go\.opentelemetry\.io/otel/sdk' otel/go.mod; then
    echo "ERROR: otel/go.mod must not depend on go.opentelemetry.io/otel/sdk" >&2
    exit 1
  fi
}

poll_proxy() {
  local mod="$1"
  local info_url="${PROXY_URL}/${MODULE_ROOT}/${mod}/@v/${VERSION}.info"
  local attempt=1
  echo "Polling ${info_url} until ${mod}@${VERSION} resolves..."
  while [ "$attempt" -le "$PROXY_POLL_ATTEMPTS" ]; do
    local code
    code="$(curl -sS -o /dev/null -w '%{http_code}' "$info_url" || true)"
    if [ "$code" = "200" ]; then
      echo "Confirmed ${mod}@${VERSION} is indexed on ${PROXY_URL}."
      return 0
    fi
    echo "  attempt ${attempt}/${PROXY_POLL_ATTEMPTS}: HTTP ${code:-000}; waiting ${PROXY_POLL_INTERVAL}s..."
    sleep "$PROXY_POLL_INTERVAL"
    attempt=$((attempt + 1))
  done
  echo "ERROR: timed out waiting for ${info_url} to return HTTP 200" >&2
  exit 1
}

push_branch_if_attached() {
  local branch
  branch="$(git symbolic-ref --short -q HEAD || true)"
  if [ -n "$branch" ]; then
    git push "$REMOTE" "$branch"
  fi
}

echo "=== Pre-flight checks for release ${VERSION} ==="

if [ -n "$(git status --porcelain)" ]; then
  echo "ERROR: git working tree is not clean; commit or stash changes before releasing." >&2
  git status --short >&2
  exit 1
fi

ver_no_v="${VERSION#v}"
if [ ! -f CHANGELOG.md ] || ! awk -v ver="$ver_no_v" '
  BEGIN { target = "## [" ver "]"; found = 0 }
  {
    if (index($0, target) == 1 && (length($0) == length(target) || substr($0, length(target) + 1, 1) ~ /[ \t]/)) {
      found = 1
      exit 0
    }
  }
  END { if (!found) exit 1 }
' CHANGELOG.md; then
  echo "ERROR: CHANGELOG.md must contain a '## [${ver_no_v}]' section before releasing ${VERSION}." >&2
  exit 1
fi

for mod in ap2 ucp otel; do
  tag="${mod}/${VERSION}"
  if git rev-parse -q --verify "refs/tags/${tag}" >/dev/null 2>&1; then
    echo "ERROR: local tag ${tag} already exists (never overwrite published Go module tags)." >&2
    exit 1
  fi
  if git ls-remote --exit-code --tags "$REMOTE" "refs/tags/${tag}" >/dev/null 2>&1; then
    echo "ERROR: remote tag ${tag} already exists on ${REMOTE} (never overwrite published Go module tags)." >&2
    exit 1
  fi
done

GORELEASE_BIN="$(find_gorelease || true)"
if [ -z "$GORELEASE_BIN" ]; then
  echo "ERROR: gorelease not found; install with: go install golang.org/x/exp/cmd/gorelease@latest" >&2
  exit 1
fi

assert_module_invariants

echo "=== Syncing README and examples/go.mod version references (${VERSION}) ==="
./scripts/sync-version.sh "$VERSION"
(
  cd examples
  GOWORK=off go mod tidy
)
if [ -n "$(git status --porcelain -- README.md ap2/README.md ucp/README.md otel/README.md examples/go.mod examples/go.sum)" ]; then
  echo "ERROR: READMEs or examples/go.mod were out of sync with ${VERSION}; run 'task version:sync VERSION=${VERSION}' and commit before releasing." >&2
  git status --short -- README.md ap2/README.md ucp/README.md otel/README.md examples/go.mod examples/go.sum >&2
  exit 1
fi

echo "=== Running standalone verification ==="
./scripts/verify-standalone.sh --version "$VERSION"

PRE_PROXY_DIR="$TMP_DIR/proxy"
mkdir -p "$PRE_PROXY_DIR"
./scripts/verify-standalone.sh --write-proxy-dir "$PRE_PROXY_DIR" --version "$VERSION"

echo "=== Running gorelease API compatibility checks ==="
ACTIVE_GOTOOLCHAIN="$(go env GOVERSION)"
for mod in ap2 ucp otel; do
  prev_tag="$(git tag -l "${mod}/v*" --sort=-v:refname | grep -Fxv "${mod}/${VERSION}" | head -n 1 || true)"
  if [ -n "$prev_tag" ]; then
    base_ver="${prev_tag#${mod}/}"
  else
    base_ver="none"
  fi
  echo "Checking ${mod} with gorelease -base=${base_ver} -version=${VERSION}..."
  (
    cd "$mod"
    GOWORK=off \
    GOTOOLCHAIN="$ACTIVE_GOTOOLCHAIN" \
    GOSUMDB=off \
    GOPROXY="${PROXY_URL}|file://${PRE_PROXY_DIR},direct" \
      "$GORELEASE_BIN" -base="$base_ver" -version="$VERSION"
  )
done

echo "=== Wave 1: Releasing ap2/${VERSION} ==="
git tag -a "ap2/${VERSION}" -m "ap2/${VERSION}"
git push "$REMOTE" "ap2/${VERSION}"
poll_proxy "ap2"

echo "=== Wave 2a: Releasing ucp/${VERSION} ==="
(
  cd ucp
  unset GOSUMDB
  GOWORK=off GOPROXY="${PROXY_URL},direct" go get "${MODULE_ROOT}/ap2@${VERSION}"
  GOWORK=off GOPROXY="${PROXY_URL},direct" go mod tidy
  GOWORK=off go test ./...
)
assert_module_invariants

ucp_committed=0
if [ -n "$(git status --porcelain -- ucp/go.mod ucp/go.sum)" ]; then
  git add ucp/go.mod ucp/go.sum
  git commit -m "chore(ucp): pin ap2@${VERSION}"
  ucp_committed=1
fi
if [ "$ucp_committed" -eq 1 ]; then
  push_branch_if_attached
fi

git tag -a "ucp/${VERSION}" -m "ucp/${VERSION}"
git push "$REMOTE" "ucp/${VERSION}"
poll_proxy "ucp"

echo "=== Wave 2b: Releasing otel/${VERSION} ==="
(
  cd otel
  unset GOSUMDB
  GOWORK=off GOPROXY="${PROXY_URL},direct" go get "${MODULE_ROOT}/ap2@${VERSION}" "${MODULE_ROOT}/ucp@${VERSION}"
  GOWORK=off GOPROXY="${PROXY_URL},direct" go mod tidy
)
assert_module_invariants

otel_committed=0
if [ -n "$(git status --porcelain -- otel/go.mod otel/go.sum)" ]; then
  git add otel/go.mod otel/go.sum
  git commit -m "chore(otel): pin ap2@${VERSION} and ucp@${VERSION}"
  otel_committed=1
fi

(
  cd otel
  GOWORK=off go test ./...
)

if [ "$otel_committed" -eq 1 ]; then
  push_branch_if_attached
fi

git tag -a "otel/${VERSION}" -m "otel/${VERSION}"
git push "$REMOTE" "otel/${VERSION}"
poll_proxy "otel"

echo "=== Release ${VERSION} complete: ap2/${VERSION}, ucp/${VERSION}, otel/${VERSION} ==="
