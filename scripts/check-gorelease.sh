#!/usr/bin/env bash
set -euo pipefail

GORELEASE_VERSION="v0.0.0-20261221221335-b60be12c2001"
MODULE_ROOT="github.com/abcubed3/ucp-ap2-go"

usage() {
  cat <<EOF
Usage: ./scripts/check-gorelease.sh [v0.x.y]

Runs gorelease API compatibility checks across ./ap2, ./ucp, ./otel, and
./connect using an ephemeral local GOPROXY archive for unreleased inter-module
dependencies.

Fails if:
  - gorelease reports errors for the target VERSION
  - VERSION matches an already-published module tag while incompatible API
    changes exist on the current branch
  - a v0.x patch bump contains incompatible API changes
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

USE_JJ=0
if command -v jj >/dev/null 2>&1 && [ -d "${ROOT_DIR}/.jj" ]; then
  USE_JJ=1
fi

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

GO_BIN="$(go env GOROOT)/bin/go"
if [ ! -x "$GO_BIN" ]; then
  GO_BIN="go"
fi
ACTIVE_GOTOOLCHAIN="$("$GO_BIN" env GOVERSION)"
PROXY_URL="${GOPROXY_PUBLIC:-https://proxy.golang.org}"
PROXY_URL="${PROXY_URL%/}"

find_gorelease() {
  if command -v gorelease >/dev/null 2>&1; then
    command -v gorelease
    return 0
  fi
  local gopath_bin
  gopath_bin="$("$GO_BIN" env GOPATH)/bin/gorelease"
  if [ -x "$gopath_bin" ]; then
    printf '%s\n' "$gopath_bin"
    return 0
  fi
  return 1
}

GORELEASE_BIN="$(find_gorelease || true)"
if [ -z "$GORELEASE_BIN" ]; then
  echo "ERROR: gorelease not found; install with: go install golang.org/x/exp/cmd/gorelease@${GORELEASE_VERSION}" >&2
  exit 1
fi

TMP_DIR="$(mktemp -d)"
cleanup() {
  if [ -d "$TMP_DIR" ]; then
    chmod -R u+w "$TMP_DIR" 2>/dev/null || true
    rm -rf "$TMP_DIR"
  fi
}
trap cleanup EXIT

PRE_PROXY_DIR="$TMP_DIR/proxy"
mkdir -p "$PRE_PROXY_DIR"
./scripts/verify-standalone.sh --write-proxy-dir "$PRE_PROXY_DIR" --version "$VERSION" >/dev/null

ORIG_GOMODCACHE="$("$GO_BIN" env GOMODCACHE)"
ISOLATED_GOMODCACHE="$TMP_DIR/gomodcache"
mkdir -p "$ISOLATED_GOMODCACHE"

if [ -d "${ORIG_GOMODCACHE}/cache/download" ]; then
  BASE_PROXY_FALLBACK="file://${ORIG_GOMODCACHE}/cache/download,${PROXY_URL},direct"
  PUBLISHED_PROXY_CHAIN="${PROXY_URL}|file://${ORIG_GOMODCACHE}/cache/download|file://${PRE_PROXY_DIR},direct"
else
  BASE_PROXY_FALLBACK="${PROXY_URL},direct"
  PUBLISHED_PROXY_CHAIN="${PROXY_URL}|file://${PRE_PROXY_DIR},direct"
fi

# Parse major.minor from semver string vX.Y.Z...
semver_major_minor() {
  local core="${1#v}"
  core="${core%%-*}"
  printf '%s\n' "${core%.*}"
}

semver_major() {
  local core="${1#v}"
  core="${core%%-*}"
  printf '%s\n' "${core%%.*}"
}

sort_tags_desc() {
  awk '
    NF {
      tag = $0
      ver = tag
      sub(/^[^\/]*\//, "", ver)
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

list_mod_tags_desc() {
  local mod="$1"
  if [ "$USE_JJ" -eq 1 ]; then
    jj --no-pager tag list -T 'if(!remote, name ++ "\n")' "glob:${mod}/v*" 2>/dev/null | sort_tags_desc || true
  else
    git tag -l "${mod}/v*" --sort=-v:refname || true
  fi
}

echo "=== Running gorelease API compatibility checks (${VERSION}) ==="
fail=0

for mod in ap2 ucp otel connect; do
  latest_tag="$(list_mod_tags_desc "$mod" | head -n 1 || true)"
  prev_tag="$(list_mod_tags_desc "$mod" | grep -Fxv "${mod}/${VERSION}" | head -n 1 || true)"

  scratch_mod="$TMP_DIR/src/$mod"
  mkdir -p "$TMP_DIR/src"
  cp -R "$ROOT_DIR/$mod" "$scratch_mod"
  rm -rf "$scratch_mod/.git" "$scratch_mod/.jj"

  is_published=0
  if [ -n "$latest_tag" ] && [ "$latest_tag" = "${mod}/${VERSION}" ]; then
    is_published=1
  fi
  mod_unreleased_proxy="$BASE_PROXY_FALLBACK"
  if [ "$mod" = "ucp" ]; then
    mod_proxy_dir="$TMP_DIR/proxy-${mod}"
    mkdir -p "$mod_proxy_dir/${MODULE_ROOT}"
    cp -R "$PRE_PROXY_DIR/${MODULE_ROOT}/ap2" "$mod_proxy_dir/${MODULE_ROOT}/ap2"
    mod_unreleased_proxy="file://${mod_proxy_dir},${BASE_PROXY_FALLBACK}"
  elif [ "$mod" = "otel" ] || [ "$mod" = "connect" ]; then
    mod_proxy_dir="$TMP_DIR/proxy-${mod}"
    mkdir -p "$mod_proxy_dir/${MODULE_ROOT}"
    cp -R "$PRE_PROXY_DIR/${MODULE_ROOT}/ap2" "$mod_proxy_dir/${MODULE_ROOT}/ap2"
    cp -R "$PRE_PROXY_DIR/${MODULE_ROOT}/ucp" "$mod_proxy_dir/${MODULE_ROOT}/ucp"
    mod_unreleased_proxy="file://${mod_proxy_dir},${BASE_PROXY_FALLBACK}"
  fi
  tidy_proxy="$mod_unreleased_proxy"
  if [ "$is_published" -eq 1 ]; then
    tidy_proxy="$PUBLISHED_PROXY_CHAIN"
  fi

  # Point inter-module requirements in the scratch copy to $VERSION so ucp,
  # otel, and connect compile against the target working-tree APIs without
  # shadowing published base versions or polluting the global GOMODCACHE.
  (
    cd "$scratch_mod"
    if [ "$mod" = "ucp" ]; then
      GOWORK=off "$GO_BIN" mod edit -require="${MODULE_ROOT}/ap2@${VERSION}"
      GOWORK=off GOTOOLCHAIN="$ACTIVE_GOTOOLCHAIN" GOSUMDB=off \
        GOMODCACHE="$ISOLATED_GOMODCACHE" GOFLAGS="-modcacherw" \
        GOPROXY="$tidy_proxy" \
        "$GO_BIN" mod tidy
    elif [ "$mod" = "otel" ] || [ "$mod" = "connect" ]; then
      GOWORK=off "$GO_BIN" mod edit \
        -require="${MODULE_ROOT}/ap2@${VERSION}" \
        -require="${MODULE_ROOT}/ucp@${VERSION}"
      GOWORK=off GOTOOLCHAIN="$ACTIVE_GOTOOLCHAIN" GOSUMDB=off \
        GOMODCACHE="$ISOLATED_GOMODCACHE" GOFLAGS="-modcacherw" \
        GOPROXY="$tidy_proxy" \
        "$GO_BIN" mod tidy
    fi
  )

  out_file="$TMP_DIR/gorelease-${mod}.out"

  if [ "$is_published" -eq 1 ]; then
    # VERSION is still pinned to an already-published tag. Check whether HEAD
    # introduced incompatible API changes relative to that published tag.
    echo "Checking ${mod} against published tag ${mod}/${VERSION} (VERSION unchanged)..."
    rc=0
    (
      cd "$scratch_mod"
      PATH="$(dirname "$GO_BIN"):$PATH" \
      GOWORK=off \
      GOTOOLCHAIN="$ACTIVE_GOTOOLCHAIN" \
      GOSUMDB=off \
      GOMODCACHE="$ISOLATED_GOMODCACHE" \
      GOFLAGS="-modcacherw" \
      GOPROXY="$PUBLISHED_PROXY_CHAIN" \
        "$GORELEASE_BIN" -base="$VERSION"
    ) >"$out_file" 2>&1 || rc=$?
    if grep -Fq '## incompatible changes' "$out_file"; then
      cat "$out_file"
      echo "ERROR: ${mod} has incompatible API changes relative to published ${mod}/${VERSION}, but VERSION is still ${VERSION}." >&2
      echo "       Bump VERSION (at least a minor bump for v0.x breaking changes), sync READMEs, and update CHANGELOG.md." >&2
      fail=1
      continue
    fi
    echo "OK: ${mod} has no incompatible API changes relative to published ${mod}/${VERSION}."
    continue
  fi

  if [ -n "$prev_tag" ]; then
    base_ver="${prev_tag#${mod}/}"
  else
    base_ver="none"
  fi

  echo "Checking ${mod} with gorelease -base=${base_ver} -version=${VERSION}..."
  rc=0
  (
    cd "$scratch_mod"
    PATH="$(dirname "$GO_BIN"):$PATH" \
    GOWORK=off \
    GOTOOLCHAIN="$ACTIVE_GOTOOLCHAIN" \
    GOSUMDB=off \
    GOMODCACHE="$ISOLATED_GOMODCACHE" \
    GOFLAGS="-modcacherw" \
    GOPROXY="$mod_unreleased_proxy" \
      "$GORELEASE_BIN" -base="$base_ver" -version="$VERSION"
  ) >"$out_file" 2>&1 || rc=$?

  if [ "$rc" -ne 0 ]; then
    cat "$out_file"
    echo "ERROR: gorelease failed for ${mod} (-base=${base_ver} -version=${VERSION}, exit ${rc})" >&2
    fail=1
    continue
  fi

  if [ "$base_ver" != "none" ] && grep -Fq '## incompatible changes' "$out_file"; then
    base_major="$(semver_major "$base_ver")"
    target_major="$(semver_major "$VERSION")"
    base_mm="$(semver_major_minor "$base_ver")"
    target_mm="$(semver_major_minor "$VERSION")"
    if [ "$base_major" = "0" ] && [ "$target_major" = "0" ] && [ "$base_mm" = "$target_mm" ]; then
      cat "$out_file"
      echo "ERROR: ${mod} has incompatible API changes relative to ${base_ver}; a v0.x patch bump (${VERSION}) is not allowed. Bump at least the minor version." >&2
      fail=1
      continue
    fi
  fi

  echo "OK: ${mod} passed gorelease (-base=${base_ver} -version=${VERSION})."
done

if [ "$fail" -ne 0 ]; then
  exit 1
fi

echo "=== All gorelease compatibility checks passed (${VERSION}) ==="
