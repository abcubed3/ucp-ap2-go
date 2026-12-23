#!/usr/bin/env bash
set -euo pipefail

GORELEASE_VERSION="v0.0.0-20261221221335-b60be12c2001"
MODULE_ROOT="github.com/abcubed3/ucp-ap2-go"

usage() {
  cat <<'EOF'
Usage: ./scripts/release.sh --stage <stage> [options] [v0.x.y]

Executes branch-protection-safe, PR-gated two-wave Go module release stages
for ucp-ap2-go without ever pushing commits directly to main:

Stages:
  prepare-pr      Update VERSION, READMEs, and examples/go.mod on a release PR branch
  preflight       Run clean-tree, changelog, invariants, standalone, and gorelease checks
  wave1-ap2       Tag and push ap2/<version> on the current commit, then poll proxy.golang.org
  wave2a-ucp-pin  Pin ap2@<version> in ucp/go.mod, run GOWORK=off go test ./..., commit on PR branch
  wave2a-ucp-tag  Verify ucp/go.mod pins ap2@<version>, test, tag and push ucp/<version>, poll proxy
  wave2b-otel-pin Pin ap2@<version> & ucp@<version> in otel/go.mod, run GOWORK=off go test ./..., commit on PR branch
  wave2b-otel-tag Verify otel/go.mod pins ap2@<version> & ucp@<version>, test, tag and push otel/<version>, poll proxy

Options:
  --stage <stage>   Release stage to execute (required)
  --branch <name>   Target PR branch name for *-pin / prepare-pr stages
  --push-branch     Push the non-main PR branch to RELEASE_REMOTE after committing
  --skip-preflight  Skip preflight checks in wave1-ap2 (when CI verify already ran)
  -h, --help        Show this help message

Arguments:
  v0.x.y            Target semver tag (defaults to ./VERSION if omitted)

Environment overrides:
  RELEASE_REMOTE       Git remote to push PR branches and tags to (default: origin)
  DEFAULT_BRANCH       Protected default branch that must never be pushed to directly (default: main)
  GOPROXY_PUBLIC       Public Go module proxy URL (default: https://proxy.golang.org)
  PROXY_POLL_ATTEMPTS  Max proxy polling attempts per module (default: 60)
  PROXY_POLL_INTERVAL  Seconds between proxy poll attempts (default: 5)
EOF
}

STAGE=""
PR_BRANCH=""
PUSH_BRANCH=0
SKIP_PREFLIGHT=0
POSITIONAL=()

while [ "$#" -gt 0 ]; do
  case "$1" in
    --stage)
      if [ "$#" -lt 2 ] || [ -z "${2:-}" ]; then
        echo "ERROR: --stage requires a stage argument" >&2
        exit 2
      fi
      STAGE="$2"
      shift 2
      ;;
    --stage=*)
      STAGE="${1#*=}"
      shift
      ;;
    --branch)
      if [ "$#" -lt 2 ] || [ -z "${2:-}" ]; then
        echo "ERROR: --branch requires a branch name" >&2
        exit 2
      fi
      PR_BRANCH="$2"
      shift 2
      ;;
    --branch=*)
      PR_BRANCH="${1#*=}"
      shift
      ;;
    --push-branch)
      PUSH_BRANCH=1
      shift
      ;;
    --skip-preflight)
      SKIP_PREFLIGHT=1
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

if [ "${#POSITIONAL[@]}" -gt 1 ]; then
  usage >&2
  exit 2
fi

if [ -z "$STAGE" ]; then
  echo "ERROR: --stage is required (e.g. --stage wave1-ap2). Direct un-staged pushes to main are disabled." >&2
  usage >&2
  exit 2
fi

ROOT_DIR="$(git rev-parse --show-toplevel 2>/dev/null || (cd "$(dirname "$0")/.." && pwd))"
cd "$ROOT_DIR"

VERSION="${POSITIONAL[0]:-}"
if [ -z "$VERSION" ] && [ -f VERSION ]; then
  VERSION="$(tr -d '[:space:]' < VERSION)"
fi
if [ -z "$VERSION" ]; then
  echo "ERROR: version argument is required (or set ./VERSION)" >&2
  usage >&2
  exit 2
fi
if ! printf '%s\n' "$VERSION" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$'; then
  echo "ERROR: version must be valid semver with leading 'v' (e.g. v0.2.0), got: $VERSION" >&2
  exit 2
fi

REMOTE="${RELEASE_REMOTE:-origin}"
DEFAULT_BRANCH="${DEFAULT_BRANCH:-main}"
PROXY_URL="${GOPROXY_PUBLIC:-https://proxy.golang.org}"
PROXY_URL="${PROXY_URL%/}"
PROXY_POLL_ATTEMPTS="${PROXY_POLL_ATTEMPTS:-60}"
PROXY_POLL_INTERVAL="${PROXY_POLL_INTERVAL:-5}"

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

assert_clean_tree() {
  if [ -n "$(git status --porcelain)" ]; then
    echo "ERROR: git working tree is not clean; commit or stash changes before releasing." >&2
    git status --short >&2
    exit 1
  fi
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

assert_tag_absent() {
  local tag="$1"
  if git rev-parse -q --verify "refs/tags/${tag}" >/dev/null 2>&1; then
    echo "ERROR: local tag ${tag} already exists (never overwrite published Go module tags)." >&2
    exit 1
  fi
  if git ls-remote --exit-code --tags "$REMOTE" "refs/tags/${tag}" >/dev/null 2>&1; then
    echo "ERROR: remote tag ${tag} already exists on ${REMOTE} (never overwrite published Go module tags)." >&2
    exit 1
  fi
}

assert_gomod_pins() {
  local gomod="$1"
  local dep="$2"
  local expected_ver="$3"
  if ! awk -v dep="$dep" -v ver="$expected_ver" '
    $0 !~ /=>/ && $1 == dep && $2 == ver { found = 1 }
    END { exit(found ? 0 : 1) }
  ' "$gomod"; then
    echo "ERROR: ${gomod} must require ${dep} ${expected_ver} on the target commit before tagging." >&2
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

checkout_pr_branch() {
  local branch="$1"
  if [ "$branch" = "$DEFAULT_BRANCH" ] || [ "$branch" = "main" ] || [ "$branch" = "master" ]; then
    echo "ERROR: refusing to use protected branch '${branch}' as a release PR branch." >&2
    exit 1
  fi
  git checkout -B "$branch"
}

push_pr_branch() {
  local branch="$1"
  if [ "$branch" = "$DEFAULT_BRANCH" ] || [ "$branch" = "main" ] || [ "$branch" = "master" ]; then
    echo "ERROR: refusing to push commits directly to protected branch '${branch}'." >&2
    exit 1
  fi
  git push -u "$REMOTE" "$branch"
}

run_preflight() {
  echo "=== Pre-flight checks for release ${VERSION} ==="
  assert_clean_tree
  ./scripts/check-changelog.sh "$VERSION"

  for mod in ap2 ucp otel; do
    assert_tag_absent "${mod}/${VERSION}"
  done

  GORELEASE_BIN="$(find_gorelease || true)"
  if [ -z "$GORELEASE_BIN" ]; then
    echo "ERROR: gorelease not found; install with: go install golang.org/x/exp/cmd/gorelease@${GORELEASE_VERSION}" >&2
    exit 1
  fi

  assert_module_invariants

  echo "=== Verifying README and examples/go.mod version references (${VERSION}) ==="
  ./scripts/sync-version.sh "$VERSION"
  (
    cd examples
    GOWORK=off go mod tidy
  )
  if [ -n "$(git status --porcelain -- README.md ap2/README.md ucp/README.md otel/README.md examples/go.mod examples/go.sum)" ]; then
    echo "ERROR: READMEs or examples/go.mod were out of sync with ${VERSION}; run './scripts/sync-version.sh ${VERSION}' and commit via PR before releasing." >&2
    git status --short -- README.md ap2/README.md ucp/README.md otel/README.md examples/go.mod examples/go.sum >&2
    exit 1
  fi

  echo "=== Running standalone verification ==="
  ./scripts/verify-standalone.sh --version "$VERSION"

  echo "=== Running gorelease API compatibility checks ==="
  ./scripts/check-gorelease.sh "$VERSION"
}

case "$STAGE" in
  preflight)
    run_preflight
    ;;

  prepare-pr)
    echo "=== Preparing release PR branch for ${VERSION} ==="
    assert_clean_tree
    branch="${PR_BRANCH:-release/${VERSION}}"
    checkout_pr_branch "$branch"
    printf '%s\n' "$VERSION" > VERSION
    ./scripts/sync-version.sh "$VERSION"
    (
      cd examples
      GOWORK=off go mod tidy
    )
    ./scripts/check-changelog.sh "$VERSION"
    assert_module_invariants
    if [ -n "$(git status --porcelain -- VERSION CHANGELOG.md README.md ap2/README.md ucp/README.md otel/README.md examples/go.mod examples/go.sum)" ]; then
      git add VERSION CHANGELOG.md README.md ap2/README.md ucp/README.md otel/README.md examples/go.mod examples/go.sum
      git commit -m "chore(release): prepare ${VERSION}"
    else
      echo "No release preparation changes to commit on ${branch}."
    fi
    if [ "$PUSH_BRANCH" -eq 1 ]; then
      push_pr_branch "$branch"
    fi
    ;;

  wave1-ap2)
    if [ "$SKIP_PREFLIGHT" -eq 0 ]; then
      run_preflight
    else
      assert_clean_tree
      ./scripts/check-changelog.sh "$VERSION"
      assert_module_invariants
      assert_tag_absent "ap2/${VERSION}"
    fi
    echo "=== Wave 1: Tagging and pushing ap2/${VERSION} ==="
    git tag -a "ap2/${VERSION}" -m "ap2/${VERSION}"
    git push "$REMOTE" "ap2/${VERSION}"
    poll_proxy "ap2"
    ;;

  wave2a-ucp-pin)
    echo "=== Wave 2a (PR): Pinning ap2@${VERSION} in ucp/go.mod ==="
    assert_clean_tree
    poll_proxy "ap2"
    branch="${PR_BRANCH:-release/${VERSION}-wave2a-ucp}"
    checkout_pr_branch "$branch"
    (
      cd ucp
      unset GOSUMDB
      GOWORK=off GOPROXY="${PROXY_URL},direct" go get "${MODULE_ROOT}/ap2@${VERSION}"
      GOWORK=off GOPROXY="${PROXY_URL},direct" go mod tidy
      GOWORK=off go test ./...
    )
    assert_module_invariants
    if [ -n "$(git status --porcelain -- ucp/go.mod ucp/go.sum)" ]; then
      git add ucp/go.mod ucp/go.sum
      git commit -m "chore(ucp): pin ap2@${VERSION}"
    else
      echo "ucp/go.mod and ucp/go.sum already pin ap2@${VERSION}."
    fi
    if [ "$PUSH_BRANCH" -eq 1 ]; then
      push_pr_branch "$branch"
    fi
    ;;

  wave2a-ucp-tag)
    echo "=== Wave 2a (Tag): Tagging merged main commit as ucp/${VERSION} ==="
    assert_clean_tree
    assert_tag_absent "ucp/${VERSION}"
    assert_gomod_pins "ucp/go.mod" "${MODULE_ROOT}/ap2" "$VERSION"
    assert_module_invariants
    (
      cd ucp
      GOWORK=off go test ./...
    )
    git tag -a "ucp/${VERSION}" -m "ucp/${VERSION}"
    git push "$REMOTE" "ucp/${VERSION}"
    poll_proxy "ucp"
    ;;

  wave2b-otel-pin)
    echo "=== Wave 2b (PR): Pinning ap2@${VERSION} and ucp@${VERSION} in otel/go.mod ==="
    assert_clean_tree
    poll_proxy "ap2"
    poll_proxy "ucp"
    branch="${PR_BRANCH:-release/${VERSION}-wave2b-otel}"
    checkout_pr_branch "$branch"
    (
      cd otel
      unset GOSUMDB
      GOWORK=off GOPROXY="${PROXY_URL},direct" go get "${MODULE_ROOT}/ap2@${VERSION}" "${MODULE_ROOT}/ucp@${VERSION}"
      GOWORK=off GOPROXY="${PROXY_URL},direct" go mod tidy
      GOWORK=off go test ./...
    )
    assert_module_invariants
    if [ -n "$(git status --porcelain -- otel/go.mod otel/go.sum)" ]; then
      git add otel/go.mod otel/go.sum
      git commit -m "chore(otel): pin ap2@${VERSION} and ucp@${VERSION}"
    else
      echo "otel/go.mod and otel/go.sum already pin ap2@${VERSION} and ucp@${VERSION}."
    fi
    if [ "$PUSH_BRANCH" -eq 1 ]; then
      push_pr_branch "$branch"
    fi
    ;;

  wave2b-otel-tag)
    echo "=== Wave 2b (Tag): Tagging merged main commit as otel/${VERSION} ==="
    assert_clean_tree
    assert_tag_absent "otel/${VERSION}"
    assert_gomod_pins "otel/go.mod" "${MODULE_ROOT}/ap2" "$VERSION"
    assert_gomod_pins "otel/go.mod" "${MODULE_ROOT}/ucp" "$VERSION"
    assert_module_invariants
    (
      cd otel
      GOWORK=off go test ./...
    )
    git tag -a "otel/${VERSION}" -m "otel/${VERSION}"
    git push "$REMOTE" "otel/${VERSION}"
    poll_proxy "otel"
    ;;

  *)
    echo "ERROR: unknown stage '${STAGE}'" >&2
    usage >&2
    exit 2
    ;;
esac
