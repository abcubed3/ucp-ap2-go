#!/usr/bin/env bash
set -euo pipefail

GORELEASE_VERSION="v0.0.0-20261221221335-b60be12c2001"
AP2_MODULE="ap2.abcubed3.dev"
UCP_MODULE="ucp.abcubed3.dev"
AP2_OTEL_MODULE="ap2.abcubed3.dev/otel"
UCP_OTEL_MODULE="ucp.abcubed3.dev/otel"
CONNECT_MODULE="ucp.abcubed3.dev/connect"

current_module_path() {
  case "$1" in
    ap2) printf '%s\n' "$AP2_MODULE" ;;
    ucp) printf '%s\n' "$UCP_MODULE" ;;
    otel/ap2) printf '%s\n' "$AP2_OTEL_MODULE" ;;
    otel/ucp) printf '%s\n' "$UCP_OTEL_MODULE" ;;
    connect) printf '%s\n' "$CONNECT_MODULE" ;;
    *) return 1 ;;
  esac
}

tag_module_path() {
  local tag="$1"
  local mod="$2"
  local gomod_content=""
  if [ "$USE_JJ" -eq 1 ]; then
    gomod_content="$(jj --no-pager file show -r "$tag" "${mod}/go.mod" 2>/dev/null || true)"
  else
    gomod_content="$(git show "${tag}:${mod}/go.mod" 2>/dev/null || true)"
  fi
  printf '%s\n' "$gomod_content" | awk '$1 == "module" { print $2; exit }'
}

usage() {
  cat <<EOF
Usage: ./scripts/check-gorelease.sh [--target all|ap2|ucp] [v0.x.y]

Runs gorelease API compatibility checks across the selected module family:
  - all (default): ./ap2, ./ucp, ./otel/ap2, ./otel/ucp, ./connect
  - ap2:           ./ap2, ./otel/ap2
  - ucp:           ./ucp, ./otel/ucp, ./connect

Uses an ephemeral local GOPROXY archive for unreleased inter-module dependencies.

Options:
  --target <all|ap2|ucp>  Module family to check (default: all)
  -h, --help              Show this help message

Fails if:
  - gorelease reports errors for the target VERSION
  - VERSION matches an already-published module tag while incompatible API
    changes exist on the current branch
  - a v0.x patch bump contains incompatible API changes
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

USE_JJ=0
if command -v jj >/dev/null 2>&1 && [ -d "${ROOT_DIR}/.jj" ]; then
  USE_JJ=1
fi

VERSION="${POSITIONAL[0]:-}"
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

list_mod_tags_desc() {
  local mod="$1"
  if [ "$USE_JJ" -eq 1 ]; then
    jj --no-pager tag list -T 'if(!remote, name ++ "\n")' "glob:${mod}/v*" 2>/dev/null | sort_tags_desc || true
  else
    git tag -l "${mod}/v*" --sort=-v:refname || true
  fi
}

case "$TARGET" in
  all) TARGET_MODULES="ap2 ucp otel/ap2 otel/ucp connect" ;;
  ap2) TARGET_MODULES="ap2 otel/ap2" ;;
  ucp) TARGET_MODULES="ucp otel/ucp connect" ;;
esac

AP2_DEP_VER="$VERSION"
if [ "$TARGET" = "ucp" ]; then
  AP2_DEP_VER="$(awk '$0 !~ /=>/ && $1 == "ap2.abcubed3.dev" { print $2; exit }' ucp/go.mod)"
  if [ -z "$AP2_DEP_VER" ]; then
    echo "ERROR: could not determine pinned ap2.abcubed3.dev version from ucp/go.mod" >&2
    exit 1
  fi
fi

echo "=== Running gorelease API compatibility checks (target=${TARGET}, version=${VERSION}, ap2_dep=${AP2_DEP_VER}) ==="
fail=0

for mod in $TARGET_MODULES; do
  latest_tag="$(list_mod_tags_desc "$mod" | head -n 1 || true)"
  prev_tag="$(list_mod_tags_desc "$mod" | grep -Fxv "${mod}/${VERSION}" | head -n 1 || true)"

  mod_slug="${mod//\//-}"
  scratch_mod="$TMP_DIR/src/$mod"
  mkdir -p "$(dirname "$scratch_mod")"
  cp -R "$ROOT_DIR/$mod" "$scratch_mod"
  rm -rf "$scratch_mod/.git" "$scratch_mod/.jj"

  cur_mod_path="$(current_module_path "$mod")"

  is_published=0
  published_migrated=0
  if [ -n "$latest_tag" ] && [ "$latest_tag" = "${mod}/${VERSION}" ]; then
    is_published=1
    tag_path="$(tag_module_path "$latest_tag" "$mod")"
    if [ -n "$tag_path" ] && [ "$tag_path" != "$cur_mod_path" ]; then
      published_migrated=1
    fi
  fi
  mod_unreleased_proxy="$BASE_PROXY_FALLBACK"
  if [ "$TARGET" = "ucp" ]; then
    if [ "$mod" = "otel/ucp" ] || [ "$mod" = "connect" ]; then
      mod_proxy_dir="$TMP_DIR/proxy-${mod_slug}"
      mkdir -p "$mod_proxy_dir"
      cp -R "$PRE_PROXY_DIR/${UCP_MODULE}" "$mod_proxy_dir/${UCP_MODULE}"
      mod_unreleased_proxy="file://${mod_proxy_dir},${BASE_PROXY_FALLBACK}"
    fi
  elif [ "$mod" = "ucp" ] || [ "$mod" = "otel/ap2" ]; then
    mod_proxy_dir="$TMP_DIR/proxy-${mod_slug}"
    mkdir -p "$mod_proxy_dir"
    cp -R "$PRE_PROXY_DIR/${AP2_MODULE}" "$mod_proxy_dir/${AP2_MODULE}"
    mod_unreleased_proxy="file://${mod_proxy_dir},${BASE_PROXY_FALLBACK}"
  elif [ "$mod" = "otel/ucp" ] || [ "$mod" = "connect" ]; then
    mod_proxy_dir="$TMP_DIR/proxy-${mod_slug}"
    mkdir -p "$mod_proxy_dir"
    cp -R "$PRE_PROXY_DIR/${AP2_MODULE}" "$mod_proxy_dir/${AP2_MODULE}"
    cp -R "$PRE_PROXY_DIR/${UCP_MODULE}" "$mod_proxy_dir/${UCP_MODULE}"
    mod_unreleased_proxy="file://${mod_proxy_dir},${BASE_PROXY_FALLBACK}"
  fi
  tidy_proxy="$mod_unreleased_proxy"
  if [ "$is_published" -eq 1 ] && [ "$published_migrated" -eq 0 ]; then
    tidy_proxy="$PUBLISHED_PROXY_CHAIN"
  fi

  # Point inter-module requirements in the scratch copy to $AP2_DEP_VER / $VERSION
  # so ucp, otel/ap2, otel/ucp, and connect compile against the target working-tree
  # APIs without shadowing published base versions or polluting the global GOMODCACHE.
  (
    cd "$scratch_mod"
    if [ "$mod" = "ucp" ] || [ "$mod" = "otel/ap2" ]; then
      if [ "$TARGET" != "ucp" ]; then
        GOWORK=off "$GO_BIN" mod edit -require="${AP2_MODULE}@${AP2_DEP_VER}"
        GOWORK=off GOTOOLCHAIN="$ACTIVE_GOTOOLCHAIN" GOSUMDB=off \
          GOMODCACHE="$ISOLATED_GOMODCACHE" GOFLAGS="-modcacherw" \
          GOPROXY="$tidy_proxy" \
          "$GO_BIN" mod tidy
      fi
    elif [ "$mod" = "otel/ucp" ] || [ "$mod" = "connect" ]; then
      GOWORK=off "$GO_BIN" mod edit \
        -require="${AP2_MODULE}@${AP2_DEP_VER}" \
        -require="${UCP_MODULE}@${VERSION}"
      GOWORK=off GOTOOLCHAIN="$ACTIVE_GOTOOLCHAIN" GOSUMDB=off \
        GOMODCACHE="$ISOLATED_GOMODCACHE" GOFLAGS="-modcacherw" \
        GOPROXY="$tidy_proxy" \
        "$GO_BIN" mod tidy
    fi
  )

  out_file="$TMP_DIR/gorelease-${mod_slug}.out"

  if [ "$is_published" -eq 1 ] && [ "$published_migrated" -eq 0 ]; then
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

  if [ "$published_migrated" -eq 1 ]; then
    base_ver="none"
    echo "Note: ${mod} module path migrated since ${latest_tag}; checking with -base=none."
  elif [ -n "$prev_tag" ]; then
    prev_path="$(tag_module_path "$prev_tag" "$mod")"
    if [ -n "$prev_path" ] && [ "$prev_path" != "$cur_mod_path" ]; then
      base_ver="none"
      echo "Note: ${mod} module path migrated since ${prev_tag}; checking with -base=none."
    else
      base_ver="${prev_tag#${mod}/}"
    fi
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
