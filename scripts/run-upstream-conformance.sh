#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(jj --no-pager root 2>/dev/null || git rev-parse --show-toplevel 2>/dev/null || (cd "$(dirname "$0")/.." && pwd))"
cd "$ROOT_DIR"

GO_VERSION="$(awk '/^go[[:space:]]+/ { print $2; exit }' go.work 2>/dev/null || true)"
GO_VERSION="${GO_VERSION:-1.27}"

LOCKFILE="${CONFORMANCE_LOCKFILE:-$ROOT_DIR/conformance/upstream-lock.json}"
CONFORMANCE_DIR="$ROOT_DIR/conformance"
CACHE_DIR="${CONFORMANCE_CACHE_DIR:-}"
STEP_SUMMARY_FILE="${GITHUB_STEP_SUMMARY:-}"

if [ ! -f "$LOCKFILE" ]; then
  echo "ERROR: upstream conformance lockfile not found at $LOCKFILE" >&2
  exit 1
fi

WORK_DIR="$(mktemp -d)"
UCP_CONTAINER_ID=""
FLOWER_CONTAINER_ID=""

cleanup() {
  if [ -n "$UCP_CONTAINER_ID" ]; then
    docker rm -f "$UCP_CONTAINER_ID" >/dev/null 2>&1 || true
  fi
  if [ -n "$FLOWER_CONTAINER_ID" ]; then
    docker rm -f "$FLOWER_CONTAINER_ID" >/dev/null 2>&1 || true
  fi
  rm -rf "$WORK_DIR"
}
trap cleanup EXIT

append_summary() {
  if [ -n "$STEP_SUMMARY_FILE" ]; then
    printf '%s\n' "$1" >> "$STEP_SUMMARY_FILE"
  fi
}

# 1. Validate lockfile schema and digests (40-hex commit_sha, 64-hex tarball_sha256)
#    plus committed conformance fixture files, and emit shell-safe metadata JSON.
python3 - "$LOCKFILE" "$CONFORMANCE_DIR" "$WORK_DIR" <<'PY'
import csv
import json
import os
import re
import sys

lock_path = sys.argv[1]
conf_dir = sys.argv[2]
work_dir = sys.argv[3]

with open(lock_path, "r", encoding="utf-8") as fh:
    data = json.load(fh)

targets = data.get("targets")
if not isinstance(targets, dict):
    raise SystemExit("ERROR: upstream-lock.json must contain an object 'targets'")

repo_re = re.compile(r"^https://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?/?$")
sha1_re = re.compile(r"^[0-9a-fA-F]{40}$")
sha256_re = re.compile(r"^[0-9a-fA-F]{64}$")

required_cmds = {
    "ucp": ("server_cmd", "client_cmd"),
    "conformance": ("runner_cmd",),
    "samples": ("seed_cmd", "server_cmd"),
    "python_sdk": (),
    "ucp_schema": ("lint_cmd", "validate_cmd"),
    "ap2": ("verify_cmd",),
}

for name, cmd_keys in required_cmds.items():
    t = targets.get(name)
    if not isinstance(t, dict):
        raise SystemExit(f"ERROR: targets.{name} missing in {lock_path}")

    repo = t.get("repository", "")
    m = repo_re.match(repo)
    if not m:
        raise SystemExit(f"ERROR: targets.{name}.repository must be a GitHub HTTPS URL, got {repo!r}")
    org, repo_name = m.group(1), m.group(2)

    commit_sha = t.get("commit_sha", "")
    if not isinstance(commit_sha, str) or not sha1_re.match(commit_sha):
        raise SystemExit(f"ERROR: targets.{name}.commit_sha must be a 40-hex SHA, got {commit_sha!r}")

    tarball_sha256 = t.get("tarball_sha256", "")
    if not isinstance(tarball_sha256, str) or not sha256_re.match(tarball_sha256):
        raise SystemExit(f"ERROR: targets.{name}.tarball_sha256 must be a 64-hex SHA-256, got {tarball_sha256!r}")

    runtime_image = t.get("runtime_image", "")
    if not isinstance(runtime_image, str) or not runtime_image.strip():
        raise SystemExit(f"ERROR: targets.{name}.runtime_image must be non-empty")

    meta = {
        "org": org,
        "repo": repo_name,
        "spec_version": t.get("spec_version", ""),
        "git_ref": t.get("git_ref", ""),
        "commit_sha": commit_sha.lower(),
        "tarball_sha256": tarball_sha256.lower(),
        "runtime_image": runtime_image.strip(),
        "codeload_url": f"https://codeload.github.com/{org}/{repo_name}/tar.gz/{commit_sha.lower()}",
    }
    for cmd_key in cmd_keys:
        cmd = t.get(cmd_key)
        if not isinstance(cmd, list) or not cmd or not all(isinstance(x, str) for x in cmd):
            raise SystemExit(f"ERROR: targets.{name}.{cmd_key} must be a non-empty string array")
        meta[cmd_key] = cmd

    with open(os.path.join(work_dir, f"{name}.meta.json"), "w", encoding="utf-8") as out:
        json.dump(meta, out)

# Validate committed conformance fixture files.
conf_input_path = os.path.join(conf_dir, "conformance_input.json")
fixtures_path = os.path.join(conf_dir, "test_fixtures.json")
pi_csv_path = os.path.join(conf_dir, "payment_instruments.csv")
addr_csv_path = os.path.join(conf_dir, "addresses.csv")

for path in (conf_input_path, fixtures_path, pi_csv_path, addr_csv_path):
    if not os.path.isfile(path):
        raise SystemExit(f"ERROR: required conformance fixture missing: {path}")

with open(conf_input_path, "r", encoding="utf-8") as fh:
    ci = json.load(fh)
if not ci.get("ucp_version") or not ci.get("items") or not ci.get("required_capabilities"):
    raise SystemExit(f"ERROR: {conf_input_path} missing required fields (ucp_version, required_capabilities, items)")

with open(fixtures_path, "r", encoding="utf-8") as fh:
    tf = json.load(fh)
if not isinstance(tf.get("test_fixtures"), dict) or not isinstance(tf.get("shipping_locations"), dict):
    raise SystemExit(f"ERROR: {fixtures_path} missing test_fixtures or shipping_locations objects")

with open(pi_csv_path, "r", encoding="utf-8") as fh:
    pi_rows = list(csv.DictReader(fh))
if not pi_rows or "id" not in pi_rows[0] or "handler_id" not in pi_rows[0]:
    raise SystemExit(f"ERROR: {pi_csv_path} missing required payment instrument rows")

with open(addr_csv_path, "r", encoding="utf-8") as fh:
    addr_rows = list(csv.DictReader(fh))
if not addr_rows or "id" not in addr_rows[0] or "street_address" not in addr_rows[0]:
    raise SystemExit(f"ERROR: {addr_csv_path} missing required address rows")

print(
    "Validated upstream-lock.json (6 targets: ucp, conformance, samples, python_sdk, ucp_schema, ap2) "
    "and conformance fixtures."
)
PY

write_go_harness_ap2_helper() { :; }

# 2. Check Docker availability early (or honor explicit SKIP_DOCKER_CONFORMANCE=1 locally).
if [ "${SKIP_DOCKER_CONFORMANCE:-0}" = "1" ]; then
  echo "NOTICE: SKIP_DOCKER_CONFORMANCE=1 set — running offline golden conformance vector and simulation checks."
  (cd "$ROOT_DIR/ap2" && go test -v -run '^TestConformance' .)
  (cd "$ROOT_DIR/ucp" && go test -v -run '^TestGolden' .)
  (cd "$ROOT_DIR/ucp" && go test -v -run '^TestConformanceSimulation' ./ucpcheck)
  if [ -n "${AP2_LOCAL_PYTHON:-}" ] && [ -x "${AP2_LOCAL_PYTHON}" ]; then
    echo "=== Running live Go <-> Python AP2 v0.2 conformance via AP2_LOCAL_PYTHON ==="
    LOCAL_HARNESS_DIR="$WORK_DIR/local-harness"
    LOCAL_AP2_FIXTURES="$WORK_DIR/local-ap2-fixtures"
    mkdir -p "$LOCAL_HARNESS_DIR" "$LOCAL_AP2_FIXTURES"
    cat > "$LOCAL_HARNESS_DIR/go.mod" <<EOF
module example.com/conformance-harness

go ${GO_VERSION}

require (
	github.com/abcubed3/ucp-ap2-go/ap2 v0.0.0
	github.com/abcubed3/ucp-ap2-go/ucp v0.0.0
)

replace (
	github.com/abcubed3/ucp-ap2-go/ap2 => ${ROOT_DIR}/ap2
	github.com/abcubed3/ucp-ap2-go/ucp => ${ROOT_DIR}/ucp
)
EOF
    awk '/^cat > "\$HARNESS_DIR\/main.go" <<'\''EOF'\''$/{flag=1;next}/^EOF$/{if(flag){flag=0}}flag' "$0" > "$LOCAL_HARNESS_DIR/main.go"
    (
      cd "$LOCAL_HARNESS_DIR"
      GOWORK=off go mod tidy
      GOWORK=off go run . \
        -ap2-only \
        -ap2-fixtures-dir="$LOCAL_AP2_FIXTURES" \
        -ap2-local-python="$AP2_LOCAL_PYTHON" \
        -ap2-local-script="$CONFORMANCE_DIR/ap2_verify.py" \
        -ap2-local-schema-root="${AP2_LOCAL_SCHEMA_ROOT:-}"
    )
  fi
  exit 0
fi

docker_ready=1
docker_diag=""
if ! command -v docker >/dev/null 2>&1; then
  docker_ready=0
  docker_diag="docker CLI is not installed or not in PATH"
elif ! docker info >/dev/null 2>&1; then
  docker_ready=0
  docker_diag="docker daemon is not running or unreachable"
fi

if [ "$docker_ready" -eq 0 ]; then
  echo "ERROR: ${docker_diag}. Containerized upstream conformance requires Docker (set SKIP_DOCKER_CONFORMANCE=1 locally to skip Docker checks)." >&2
  exit 1
fi

sha256_file() {
  local file="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$file" | awk '{print tolower($1)}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$file" | awk '{print tolower($1)}'
  else
    python3 -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest().lower())' "$file"
  fi
}

json_field() {
  python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); v=d[sys.argv[2]]; print(v if isinstance(v,str) else json.dumps(v))' "$1" "$2"
}

mapfile_cmd() {
  python3 - "$1" "$2" <<'PY'
import json, sys
for item in json.load(open(sys.argv[1]))[sys.argv[2]]:
    print(item)
PY
}

# 3. Download upstream tarballs from codeload.github.com and verify SHA-256 digests.
ALL_TARGETS=(ucp conformance samples python_sdk ucp_schema ap2)
for target in "${ALL_TARGETS[@]}"; do
  meta_file="$WORK_DIR/${target}.meta.json"
  url="$(json_field "$meta_file" codeload_url)"
  expected_sha="$(json_field "$meta_file" tarball_sha256)"
  commit_sha="$(json_field "$meta_file" commit_sha)"

  tarball="$WORK_DIR/${target}.tar.gz"
  cached_tarball=""
  if [ -n "$CACHE_DIR" ]; then
    mkdir -p "$CACHE_DIR"
    cached_tarball="$CACHE_DIR/${target}-${commit_sha}.tar.gz"
  fi

  if [ -n "$cached_tarball" ] && [ -f "$cached_tarball" ]; then
    actual_sha="$(sha256_file "$cached_tarball")"
    if [ "$actual_sha" = "$expected_sha" ]; then
      cp "$cached_tarball" "$tarball"
      echo "Reused cached ${target} tarball (SHA-256 verified): ${actual_sha}"
    else
      rm -f "$cached_tarball"
    fi
  fi

  if [ ! -f "$tarball" ]; then
    echo "Downloading ${url}..."
    curl -fsSL "$url" -o "$tarball"
    actual_sha="$(sha256_file "$tarball")"
    if [ "$actual_sha" != "$expected_sha" ]; then
      echo "ERROR: SHA-256 mismatch for ${target} tarball (${url})" >&2
      echo "  expected: ${expected_sha}" >&2
      echo "  actual:   ${actual_sha}" >&2
      exit 1
    fi
    echo "Verified ${target} tarball SHA-256: ${actual_sha}"
    if [ -n "$cached_tarball" ]; then
      cp "$tarball" "$cached_tarball"
    fi
  fi

  src_dir="$WORK_DIR/src/${target}"
  mkdir -p "$src_dir"
  tar -xzf "$tarball" -C "$src_dir" --strip-components=1
done

# 4. Build Docker images for all executable targets.
build_image() {
  local name="$1"
  local tag="$2"
  local dockerfile="$3"
  local context_dir="$4"
  echo "Building Docker image ${tag}..."
  if ! docker build -q -t "$tag" -f "$dockerfile" "$context_dir" >"$WORK_DIR/${name}-build.log" 2>&1; then
    echo "ERROR: Docker build failed for ${tag}:" >&2
    cat "$WORK_DIR/${name}-build.log" >&2
    exit 1
  fi
}

UCP_COMMIT="$(json_field "$WORK_DIR/ucp.meta.json" commit_sha)"
UCP_RUNTIME="$(json_field "$WORK_DIR/ucp.meta.json" runtime_image)"
UCP_IMAGE="ucp-ap2-conformance-ucp:${UCP_COMMIT:0:12}"

CONF_COMMIT="$(json_field "$WORK_DIR/conformance.meta.json" commit_sha)"
CONF_RUNTIME="$(json_field "$WORK_DIR/conformance.meta.json" runtime_image)"
CONF_IMAGE="ucp-ap2-conformance-suite:${CONF_COMMIT:0:12}"

SAMPLES_COMMIT="$(json_field "$WORK_DIR/samples.meta.json" commit_sha)"
SAMPLES_RUNTIME="$(json_field "$WORK_DIR/samples.meta.json" runtime_image)"
SAMPLES_IMAGE="ucp-ap2-conformance-samples:${SAMPLES_COMMIT:0:12}"

SCHEMA_COMMIT="$(json_field "$WORK_DIR/ucp_schema.meta.json" commit_sha)"
SCHEMA_RUNTIME="$(json_field "$WORK_DIR/ucp_schema.meta.json" runtime_image)"
SCHEMA_IMAGE="ucp-ap2-conformance-ucp-schema:${SCHEMA_COMMIT:0:12}"

AP2_COMMIT="$(json_field "$WORK_DIR/ap2.meta.json" commit_sha)"
AP2_RUNTIME="$(json_field "$WORK_DIR/ap2.meta.json" runtime_image)"
AP2_IMAGE="ucp-ap2-conformance-ap2:${AP2_COMMIT:0:12}"

# 4a. UCP RFC 9421 + MCP signed interop image
mkdir -p "$WORK_DIR/src/ucp/.conformance"
cp "$CONFORMANCE_DIR/ucp_interop.py" "$WORK_DIR/src/ucp/.conformance/"
cat > "$WORK_DIR/src/ucp/Dockerfile.conformance" <<EOF
FROM ${UCP_RUNTIME}
WORKDIR /workspace
COPY . /workspace
COPY .conformance /conformance
RUN pip install --no-cache-dir cryptography
EOF
build_image "ucp" "$UCP_IMAGE" "$WORK_DIR/src/ucp/Dockerfile.conformance" "$WORK_DIR/src/ucp"

# 4b. Official Universal-Commerce-Protocol/conformance image (with pinned python-sdk)
CONF_CTX="$WORK_DIR/ctx-conformance"
mkdir -p "$CONF_CTX/python-sdk" "$CONF_CTX/conformance" "$CONF_CTX/fixtures"
cp -R "$WORK_DIR/src/python_sdk/." "$CONF_CTX/python-sdk/"
cp -R "$WORK_DIR/src/conformance/." "$CONF_CTX/conformance/"
cp "$CONFORMANCE_DIR/conformance_input.json" \
   "$CONFORMANCE_DIR/test_fixtures.json" \
   "$CONFORMANCE_DIR/payment_instruments.csv" \
   "$CONFORMANCE_DIR/addresses.csv" \
   "$CONF_CTX/fixtures/"
cat > "$CONF_CTX/Dockerfile.conformance" <<EOF
FROM ${CONF_RUNTIME}
WORKDIR /workspace
COPY python-sdk /python-sdk
COPY conformance /workspace
COPY fixtures /fixtures
RUN pip install --no-cache-dir /python-sdk && pip install --no-cache-dir /workspace
EOF
build_image "conformance" "$CONF_IMAGE" "$CONF_CTX/Dockerfile.conformance" "$CONF_CTX"

# 4c. Official Universal-Commerce-Protocol/samples Flower Shop FastAPI image (with pinned python-sdk)
SAMPLES_CTX="$WORK_DIR/ctx-samples"
mkdir -p "$SAMPLES_CTX/python-sdk" "$SAMPLES_CTX/samples"
cp -R "$WORK_DIR/src/python_sdk/." "$SAMPLES_CTX/python-sdk/"
cp -R "$WORK_DIR/src/samples/." "$SAMPLES_CTX/samples/"
cat > "$SAMPLES_CTX/Dockerfile.conformance" <<EOF
FROM ${SAMPLES_RUNTIME}
WORKDIR /workspace/rest/python/server
COPY python-sdk /python-sdk
COPY samples /workspace
RUN pip install --no-cache-dir /python-sdk && \
    pip install --no-cache-dir /workspace/rest/python/server && \
    mkdir -p /tmp/ucp_flower && \
    python /workspace/rest/python/server/import_csv.py \
      --products_db_path=/tmp/ucp_flower/products.db \
      --transactions_db_path=/tmp/ucp_flower/transactions.db \
      --data_dir=/workspace/rest/python/test_data/flower_shop
EOF
build_image "samples" "$SAMPLES_IMAGE" "$SAMPLES_CTX/Dockerfile.conformance" "$SAMPLES_CTX"

# 4d. Official Universal-Commerce-Protocol/ucp-schema Rust CLI image
cat > "$WORK_DIR/src/ucp_schema/Dockerfile.conformance" <<EOF
FROM ${SCHEMA_RUNTIME}
WORKDIR /workspace
COPY . /workspace
RUN cargo install --path /workspace --locked
EOF
build_image "ucp_schema" "$SCHEMA_IMAGE" "$WORK_DIR/src/ucp_schema/Dockerfile.conformance" "$WORK_DIR/src/ucp_schema"

# 4e. Official google-agentic-commerce/AP2 verifier image
mkdir -p "$WORK_DIR/src/ap2/.conformance"
cp "$CONFORMANCE_DIR/ap2_verify.py" "$WORK_DIR/src/ap2/.conformance/"
cat > "$WORK_DIR/src/ap2/Dockerfile.conformance" <<EOF
FROM ${AP2_RUNTIME}
WORKDIR /workspace
COPY . /workspace
COPY .conformance /conformance
RUN if [ -f pyproject.toml ] || [ -f setup.py ]; then \
      pip install --no-cache-dir . jsonschema referencing; \
    elif [ -f requirements.txt ]; then \
      pip install --no-cache-dir -r requirements.txt jsonschema referencing; \
    fi
EOF
build_image "ap2" "$AP2_IMAGE" "$WORK_DIR/src/ap2/Dockerfile.conformance" "$WORK_DIR/src/ap2"

# 5. Run offline Go golden vector suites before live bidirectional container checks.
echo "=== Running offline Go golden conformance vectors ==="
(cd "$ROOT_DIR/ap2" && go test -v -run '^TestConformance' .)
(cd "$ROOT_DIR/ucp" && go test -v -run '^TestGolden' .)

# 6. Prepare shared directories and start upstream reference server containers.
HARNESS_DIR="$WORK_DIR/harness"
CERTS_DIR="$WORK_DIR/certs"
AP2_FIXTURES_DIR="$WORK_DIR/ap2-fixtures"
CAPTURED_DIR="$WORK_DIR/captured-responses"
VECTORS_DIR="$WORK_DIR/extracted-vectors"
mkdir -p "$HARNESS_DIR" "$CERTS_DIR" "$AP2_FIXTURES_DIR" "$CAPTURED_DIR" "$VECTORS_DIR"
chmod 0755 "$CERTS_DIR" "$AP2_FIXTURES_DIR" "$CAPTURED_DIR" "$VECTORS_DIR"

pick_free_port() {
  python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()'
}

UCP_HOST_PORT="$(pick_free_port)"
FLOWER_HOST_PORT="$(pick_free_port)"
SIMULATION_SECRET="ucp-go-conformance-sim-secret"

UCP_SERVER_CMD=()
while IFS= read -r line; do UCP_SERVER_CMD+=("$line"); done < <(mapfile_cmd "$WORK_DIR/ucp.meta.json" server_cmd)
FLOWER_SERVER_CMD=()
while IFS= read -r line; do FLOWER_SERVER_CMD+=("$line"); done < <(mapfile_cmd "$WORK_DIR/samples.meta.json" server_cmd)

echo "Starting upstream UCP RFC 9421 + MCP verifier container on 127.0.0.1:${UCP_HOST_PORT}..."
UCP_CONTAINER_ID="$(docker run -d \
  -p "127.0.0.1:${UCP_HOST_PORT}:8443" \
  -v "${CERTS_DIR}:/certs:ro" \
  -e "UCP_AGENT_PUB_JWK_FILE=/certs/go-agent-pub.jwk" \
  "$UCP_IMAGE" \
  "${UCP_SERVER_CMD[@]}")"

echo "Starting upstream Flower Shop FastAPI container on 127.0.0.1:${FLOWER_HOST_PORT}..."
FLOWER_CONTAINER_ID="$(docker run -d \
  -p "127.0.0.1:${FLOWER_HOST_PORT}:8182" \
  "$SAMPLES_IMAGE" \
  "${FLOWER_SERVER_CMD[@]}" \
  --allow_insecure_profile_urls \
  "--simulation_secret=${SIMULATION_SECRET}")"

wait_for_container_http() {
  local label="$1"
  local cid="$2"
  local port="$3"
  local ready=0
  echo "Waiting for ${label} readiness on 127.0.0.1:${port}..."
  for _ in $(seq 1 60); do
    running="$(docker inspect -f '{{.State.Running}}' "$cid" 2>/dev/null || echo false)"
    if [ "$running" != "true" ]; then
      echo "ERROR: ${label} container exited prematurely" >&2
      docker logs "$cid" >&2 || true
      exit 1
    fi
    if curl -kfsS "https://127.0.0.1:${port}/.well-known/ucp" >/dev/null 2>&1 || \
       curl -fsS "http://127.0.0.1:${port}/.well-known/ucp" >/dev/null 2>&1; then
      ready=1
      break
    fi
    sleep 0.5
  done
  if [ "$ready" -ne 1 ]; then
    echo "ERROR: ${label} failed to become ready on port ${port}" >&2
    docker logs "$cid" >&2 || true
    exit 1
  fi
}

wait_for_container_http "upstream UCP verifier" "$UCP_CONTAINER_ID" "$UCP_HOST_PORT"
wait_for_container_http "upstream Flower Shop sample server" "$FLOWER_CONTAINER_ID" "$FLOWER_HOST_PORT"

# 7. Build ephemeral Go four-target conformance harness.
cat > "$HARNESS_DIR/go.mod" <<EOF
module example.com/conformance-harness

go ${GO_VERSION}

require (
	github.com/abcubed3/ucp-ap2-go/ap2 v0.0.0
	github.com/abcubed3/ucp-ap2-go/ucp v0.0.0
)

replace (
	github.com/abcubed3/ucp-ap2-go/ap2 => ${ROOT_DIR}/ap2
	github.com/abcubed3/ucp-ap2-go/ucp => ${ROOT_DIR}/ucp
)
EOF

cat > "$HARNESS_DIR/main.go" <<'EOF'
package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ap2/mandate"
	"github.com/abcubed3/ucp-ap2-go/ap2/receipt"
	"github.com/abcubed3/ucp-ap2-go/ap2/vdc"
	"github.com/abcubed3/ucp-ap2-go/ap2/verify"
	"github.com/abcubed3/ucp-ap2-go/ucp/ap2bridge"
	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema/legacy"
	"github.com/abcubed3/ucp-ap2-go/ucp/signing"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport/mcp"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport/proxy"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport/rest"
	"github.com/abcubed3/ucp-ap2-go/ucp/ucpcheck"
)

func main() {
	upstreamPort := flag.Int("upstream-port", 0, "Host port for upstream UCP RFC 9421 verifier")
	flowerPort := flag.Int("flower-port", 0, "Host port for upstream Flower Shop sample server")
	certsDir := flag.String("certs-dir", "", "Directory to write ephemeral TLS CA certs and keys")
	ap2FixturesDir := flag.String("ap2-fixtures-dir", "", "Directory to write AP2 mandate/receipt conformance fixtures")
	capturedDir := flag.String("captured-dir", "", "Directory to write captured ucpcheck.Server responses for ucp-schema validation")
	ucpImage := flag.String("ucp-image", "", "Docker image for upstream UCP signed client")
	ucpClientCmdJSON := flag.String("ucp-client-cmd", "[]", "JSON array for upstream UCP signed client command")
	confImage := flag.String("conformance-image", "", "Docker image for Universal-Commerce-Protocol/conformance")
	confRunnerCmdJSON := flag.String("conformance-runner-cmd", "[]", "JSON array for ucp-conformance runner command")
	ap2Image := flag.String("ap2-image", "", "Docker image for upstream AP2 verifier")
	ap2VerifyCmdJSON := flag.String("ap2-verify-cmd", "[]", "JSON array for upstream AP2 verify command")
	ap2Only := flag.Bool("ap2-only", false, "Run only AP2 bidirectional conformance against ap2-local-python")
	ap2LocalPython := flag.String("ap2-local-python", "", "Optional local python executable for non-Docker AP2 verification")
	ap2LocalScript := flag.String("ap2-local-script", "", "Optional path to conformance/ap2_verify.py")
	ap2LocalSchemaRoot := flag.String("ap2-local-schema-root", "", "Optional path to upstream AP2 code/sdk/schemas")
	simSecret := flag.String("simulation-secret", "ucp-go-conformance-sim-secret", "Simulation secret for order-update webhook tests")
	flag.Parse()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()

	if *ap2Only {
		if *ap2FixturesDir == "" || *ap2LocalPython == "" || *ap2LocalScript == "" {
			log.Fatal("-ap2-only requires -ap2-fixtures-dir, -ap2-local-python, and -ap2-local-script")
		}
		if err := generateAndVerifyAP2Fixtures(ctx, *ap2FixturesDir); err != nil {
			log.Fatalf("AP2 fixture generation/Go verification failed: %v", err)
		}
		cmd := exec.CommandContext(ctx, *ap2LocalPython, *ap2LocalScript)
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		cmd.Env = append(os.Environ(),
			"AP2_FIXTURES_DIR="+*ap2FixturesDir,
			"AP2_FIXTURES_FILE="+filepath.Join(*ap2FixturesDir, "bundle.json"),
			"AP2_PY_OUT_FILE="+filepath.Join(*ap2FixturesDir, "py_bundle.json"),
			"AP2_SCHEMA_ROOT="+*ap2LocalSchemaRoot,
		)
		if err := cmd.Run(); err != nil {
			log.Fatalf("AP2 local python verification failed: %v", err)
		}
		if err := verifyPythonAP2Fixtures(*ap2FixturesDir); err != nil {
			log.Fatalf("Go verification of Python AP2 bundle failed: %v", err)
		}
		log.Println("Local bidirectional Go <-> Python AP2 v0.2 conformance passed.")
		return
	}

	if *upstreamPort == 0 || *flowerPort == 0 || *certsDir == "" || *ap2FixturesDir == "" || *capturedDir == "" {
		log.Fatal("missing required flags")
	}

	var ucpClientCmd, confRunnerCmd, ap2VerifyCmd []string
	if err := json.Unmarshal([]byte(*ucpClientCmdJSON), &ucpClientCmd); err != nil {
		log.Fatalf("parse ucp-client-cmd: %v", err)
	}
	if err := json.Unmarshal([]byte(*confRunnerCmdJSON), &confRunnerCmd); err != nil {
		log.Fatalf("parse conformance-runner-cmd: %v", err)
	}
	if err := json.Unmarshal([]byte(*ap2VerifyCmdJSON), &ap2VerifyCmd); err != nil {
		log.Fatalf("parse ap2-verify-cmd: %v", err)
	}

	// Target 3 Prep: Capture live JSON responses from ucpcheck.Server for ucp-schema validation.
	log.Println("=== Target 3 (Prep): Capturing live ucpcheck.Server wire responses for ucp-schema ===")
	if err := captureGoServerResponses(ctx, *capturedDir); err != nil {
		log.Fatalf("captureGoServerResponses failed: %v", err)
	}

	// Target 2a: Go client & proxy -> upstream Flower Shop FastAPI server (Universal-Commerce-Protocol/samples).
	flowerBase := detectUpstreamBase(*flowerPort)
	log.Printf("=== Target 2: Go client & proxy -> upstream Flower Shop (%s) ===", flowerBase)
	if err := checkGoToFlowerShop(ctx, flowerBase); err != nil {
		log.Fatalf("Target 2 (Go -> Flower Shop) failed: %v", err)
	}

	// Target 2b: Go client & proxy -> upstream UCP RFC 9421 + MCP verifier.
	upstreamBase := detectUpstreamBase(*upstreamPort)
	upstreamProxySrv := newEphemeralTLSReverseProxy(upstreamBase, nil)
	defer upstreamProxySrv.Close()
	if err := writeCertPEM(filepath.Join(*certsDir, "ca.pem"), upstreamProxySrv.Certificate()); err != nil {
		log.Fatalf("write upstream CA cert: %v", err)
	}
	log.Printf("=== Target 2b: Go client & proxy -> RFC 9421 + MCP verifier (%s via %s) ===", upstreamBase, upstreamProxySrv.URL)
	if err := checkGoToSignedVerifier(ctx, upstreamProxySrv.URL, upstreamProxySrv.Client(), *certsDir); err != nil {
		log.Fatalf("Target 2b (Go -> Signed Verifier) failed: %v", err)
	}

	// Target 1: Official Universal-Commerce-Protocol/conformance (ucp-conformance / pytest)
	// against BOTH Direct Go ucpcheck.Server AND Proxied Go Gateway (REST + MCP).
	directSrv, proxySrv, directBase, proxyBase, confCert, err := startGoConformanceTargets(*simSecret)
	if err != nil {
		log.Fatalf("startGoConformanceTargets: %v", err)
	}
	defer directSrv.Close()
	defer proxySrv.Close()
	if err := writeCertPEM(filepath.Join(*certsDir, "conf-ca.pem"), confCert); err != nil {
		log.Fatalf("write conformance CA cert: %v", err)
	}

	log.Printf("=== Target 1a: Official ucp-conformance -> Direct Go ucpcheck.Server (%s) ===", directBase)
	if err := runUpstreamConformanceSuite(*confImage, confRunnerCmd, directBase, *certsDir, *simSecret); err != nil {
		log.Fatalf("Target 1a (Direct Go ucpcheck.Server) failed: %v", err)
	}

	log.Printf("=== Target 1b: Official ucp-conformance -> Proxied Go Gateway (%s) ===", proxyBase)
	if err := runUpstreamConformanceSuite(*confImage, confRunnerCmd, proxyBase, *certsDir, *simSecret); err != nil {
		log.Fatalf("Target 1b (Proxied Go Gateway) failed: %v", err)
	}

	// Target 1c: Signed RFC 9421 + MCP interop (Python signed client -> Go server & proxy with RequireSignatures=true).
	pyClientKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		log.Fatalf("generate python client key: %v", err)
	}
	if err := writeECPrivateKeyPEM(filepath.Join(*certsDir, "client-key.pem"), pyClientKey); err != nil {
		log.Fatalf("write python client key: %v", err)
	}
	signedSrv, signedBase, signedCert, err := startGoSignedServerAndProxy("py-client-k1", &pyClientKey.PublicKey)
	if err != nil {
		log.Fatalf("startGoSignedServerAndProxy: %v", err)
	}
	defer signedSrv.Close()
	if err := writeCertPEM(filepath.Join(*certsDir, "go-ca.pem"), signedCert); err != nil {
		log.Fatalf("write signed Go CA cert: %v", err)
	}

	log.Printf("=== Target 1c: Signed RFC 9421 + MCP Python client -> Go server & proxy (%s) ===", signedBase)
	if err := runDockerCheck(*ucpImage, ucpClientCmd, []string{
		"-v", *certsDir + ":/certs:ro",
		"-e", "SSL_CERT_FILE=/certs/go-ca.pem",
		"-e", "REQUESTS_CA_BUNDLE=/certs/go-ca.pem",
		"-e", "UCP_SERVER_URL=" + signedBase,
		"-e", "UCP_REST_URL=" + signedBase + "/ucp",
		"-e", "UCP_MCP_URL=" + signedBase + "/mcp",
		"-e", "UCP_PROXY_URL=" + signedBase + "/proxy",
		"-e", "UCP_CLIENT_KEY_PEM=/certs/client-key.pem",
		"-e", "UCP_CLIENT_KEY_ID=py-client-k1",
		"-e", "UCP_AGENT_PROFILE_URL=" + signedBase + "/agent-profile.json",
	}); err != nil {
		log.Fatalf("Target 1c (Signed RFC 9421 + MCP interop) failed: %v", err)
	}

	// Target 4: AP2 v0.2 bidirectional verification + UCP+AP2 detached JWS check.
	log.Println("=== Target 4: AP2 v0.2 & UCP+AP2 detached JWS bidirectional conformance ===")
	if err := generateAndVerifyAP2Fixtures(ctx, *ap2FixturesDir); err != nil {
		log.Fatalf("AP2 fixture generation/Go verification failed: %v", err)
	}
	if err := runDockerCheck(*ap2Image, ap2VerifyCmd, []string{
		"-v", *ap2FixturesDir + ":/fixtures:rw",
		"-e", "AP2_FIXTURES_DIR=/fixtures",
		"-e", "AP2_FIXTURES_FILE=/fixtures/bundle.json",
		"-e", "AP2_PY_OUT_FILE=/fixtures/py_bundle.json",
	}); err != nil {
		log.Fatalf("AP2 container verify_cmd failed: %v", err)
	}
	if err := verifyPythonAP2Fixtures(*ap2FixturesDir); err != nil {
		log.Fatalf("Go verification of Python AP2 bundle failed: %v", err)
	}

	log.Println("All bidirectional UCP, Flower Shop, and AP2 conformance harness checks passed.")
}

func detectUpstreamBase(port int) string {
	client := &http.Client{
		Timeout: 2 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec
		},
	}
	httpsURL := fmt.Sprintf("https://127.0.0.1:%d", port)
	if resp, err := client.Get(httpsURL + "/.well-known/ucp"); err == nil {
		_ = resp.Body.Close()
		return httpsURL
	}
	return fmt.Sprintf("http://127.0.0.1:%d", port)
}

func newEphemeralTLSReverseProxy(upstreamBase string, modifyResp func(*http.Response) error) *httptest.Server {
	upstreamURL, err := url.Parse(upstreamBase)
	if err != nil {
		log.Fatalf("parse upstream URL %q: %v", upstreamBase, err)
	}
	rp := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(upstreamURL)
			pr.Out.Host = pr.In.Host
			pr.Out.Header.Set("X-Forwarded-Proto", "https")
			pr.Out.Header.Set("X-Forwarded-Host", pr.In.Host)
		},
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // local ephemeral container TLS
		},
		ModifyResponse: modifyResp,
	}
	return httptest.NewTLSServer(rp)
}

type requestIDRoundTripper struct {
	base http.RoundTripper
	seq  atomic.Int64
}

func (rt *requestIDRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) {
	clone := r.Clone(r.Context())
	if clone.Header.Get("Request-Id") == "" {
		clone.Header.Set("Request-Id", fmt.Sprintf("req-go-conf-%d", rt.seq.Add(1)))
	}
	return rt.base.RoundTrip(clone)
}

func writeCertPEM(path string, cert *x509.Certificate) error {
	b := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
	return os.WriteFile(path, b, 0o644) // #nosec G306 -- mounted into conformance container
}

func writeECPrivateKeyPEM(path string, priv *ecdsa.PrivateKey) error {
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return err
	}
	b := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	return os.WriteFile(path, b, 0o644) // #nosec G306 -- ephemeral test key mounted into conformance container
}

func pickFreePort() (int, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer func() { _ = ln.Close() }()
	_, portStr, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(portStr)
}

func generateSelfSignedCert() (tls.Certificate, *x509.Certificate, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	now := time.Now().Add(-time.Minute)
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "ucp-conformance-go"},
		NotBefore:             now,
		NotAfter:              now.Add(2 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:              []string{"host.docker.internal", "localhost"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1"), net.IPv6loopback},
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
		Leaf:        leaf,
	}, leaf, nil
}

func makeInMemoryAgentResolver(keyID string, pub *ecdsa.PublicKey) (transport.AgentProfileResolver, error) {
	jwk, err := signing.ECDSAPublicKeyToJWK(keyID, pub)
	if err != nil {
		return nil, err
	}
	prof := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version: schema.SpecVersion,
			Capabilities: map[string][]discovery.CapabilityEntry{
				schema.CapabilityCatalogID:       {{Version: schema.SpecVersion, Spec: "https://ucp.dev/" + schema.SpecVersion + "/specification/catalog"}},
				schema.CapabilityCatalogSearchID: {{Version: schema.SpecVersion, Spec: "https://ucp.dev/" + schema.SpecVersion + "/specification/catalog"}},
				schema.CapabilityCatalogLookupID: {{Version: schema.SpecVersion, Spec: "https://ucp.dev/" + schema.SpecVersion + "/specification/catalog"}},
				schema.CapabilityCheckoutID:      {{Version: schema.SpecVersion, Spec: "https://ucp.dev/" + schema.SpecVersion + "/specification/checkout"}},
				schema.CapabilityCartID:          {{Version: schema.SpecVersion, Spec: "https://ucp.dev/" + schema.SpecVersion + "/specification/cart"}},
				schema.CapabilityLocationID:      {{Version: schema.SpecVersion, Spec: "https://ucp.dev/" + schema.SpecVersion + "/specification/location"}},
				schema.CapabilityOrderID:         {{Version: schema.SpecVersion, Spec: "https://ucp.dev/" + schema.SpecVersion + "/specification/order"}},
				schema.DiscountExtensionID:       {{Version: schema.SpecVersion, Spec: "https://ucp.dev/" + schema.SpecVersion + "/specification/discount", Extends: []string{schema.CapabilityCheckoutID}}},
			},
		},
		Keys: []discovery.SigningKey{jwk},
	}
	return func(context.Context, string) (*discovery.Profile, error) {
		return prof, nil
	}, nil
}

// captureGoServerResponses captures live wire JSON responses from ucpcheck.Server
// so Target 3 (ucp-schema validate) verifies real Go merchant output against the
// committed UCP 2026-08-25 JSON schemas.
func captureGoServerResponses(ctx context.Context, outDir string) error {
	var handler http.Handler
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handler.ServeHTTP(w, r)
	}))
	defer ts.Close()

	agentKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	resolver, err := makeInMemoryAgentResolver("capture-k1", &agentKey.PublicKey)
	if err != nil {
		return err
	}
	srv, err := ucpcheck.NewServer(
		ucpcheck.WithBaseURL(ts.URL),
		ucpcheck.WithAllowInsecureLoopback(true),
		ucpcheck.WithRequireSignatures(false),
		ucpcheck.WithAgentProfileResolver(resolver),
	)
	if err != nil {
		return err
	}
	handler = srv

	client := ts.Client()
	doRaw := func(method, path string, body []byte, idem string) ([]byte, error) {
		var rdr io.Reader
		if body != nil {
			rdr = bytes.NewReader(body)
		}
		req, err := http.NewRequestWithContext(ctx, method, ts.URL+path, rdr)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Accept", "application/json")
		req.Header.Set("UCP-Agent", `profile="https://agent.example/profile.json"`)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if idem != "" {
			req.Header.Set("Idempotency-Key", idem)
		}
		resp, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		defer func() { _ = resp.Body.Close() }()
		raw, err := io.ReadAll(resp.Body)
		if err != nil {
			return nil, err
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return nil, fmt.Errorf("%s %s returned HTTP %d: %s", method, path, resp.StatusCode, raw)
		}
		return raw, nil
	}

	profileRaw, err := doRaw(http.MethodGet, "/.well-known/ucp", nil, "")
	if err != nil {
		return fmt.Errorf("capture profile: %w", err)
	}
	if err := os.WriteFile(filepath.Join(outDir, "profile.json"), profileRaw, 0o644); err != nil { // #nosec G306
		return err
	}

	catItemRaw, err := doRaw(http.MethodGet, "/ucp/catalog/items/sku_espresso", nil, "")
	if err != nil {
		return fmt.Errorf("capture catalog item: %w", err)
	}
	if err := os.WriteFile(filepath.Join(outDir, "catalog_item.json"), catItemRaw, 0o644); err != nil { // #nosec G306
		return err
	}

	cartRaw, err := doRaw(http.MethodPost, "/ucp/carts", []byte(`{"currency":"USD","line_items":[{"item":{"id":"sku_espresso"},"quantity":1}]}`), "capture-cart-1")
	if err != nil {
		return fmt.Errorf("capture cart: %w", err)
	}
	if err := os.WriteFile(filepath.Join(outDir, "cart.json"), cartRaw, 0o644); err != nil { // #nosec G306
		return err
	}

	chkRaw, err := doRaw(http.MethodPost, "/ucp/checkout-sessions", []byte(`{"currency":"USD","line_items":[{"item":{"id":"sku_espresso"},"quantity":1}],"discounts":{"codes":["SAVE10"]}}`), "capture-chk-1")
	if err != nil {
		return fmt.Errorf("capture checkout: %w", err)
	}
	if err := os.WriteFile(filepath.Join(outDir, "checkout.json"), chkRaw, 0o644); err != nil { // #nosec G306
		return err
	}
	var chkObj struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(chkRaw, &chkObj); err != nil || chkObj.ID == "" {
		return fmt.Errorf("decode captured checkout id: %w", err)
	}

	compRaw, err := doRaw(http.MethodPost, "/ucp/checkout-sessions/"+chkObj.ID+"/complete", []byte(`{}`), "capture-comp-1")
	if err != nil {
		return fmt.Errorf("complete captured checkout: %w", err)
	}
	var compObj struct {
		OrderID string `json:"order_id"`
		Order   *struct {
			ID string `json:"id"`
		} `json:"order"`
	}
	if err := json.Unmarshal(compRaw, &compObj); err != nil {
		return fmt.Errorf("decode completed checkout: %w", err)
	}
	orderID := compObj.OrderID
	if orderID == "" && compObj.Order != nil {
		orderID = compObj.Order.ID
	}
	if orderID == "" {
		return errors.New("captured completed checkout missing order id")
	}

	orderRaw, err := doRaw(http.MethodGet, "/ucp/orders/"+orderID, nil, "")
	if err != nil {
		return fmt.Errorf("capture order: %w", err)
	}
	if err := os.WriteFile(filepath.Join(outDir, "order.json"), orderRaw, 0o644); err != nil { // #nosec G306
		return err
	}

	log.Printf("PASS [Target 3 Prep]: captured 5 live ucpcheck.Server responses in %s", outDir)
	return nil
}

// rewriteFlowerShopRequest translates canonical 2026-08-25 fulfillment payloads
// on PUT /checkout-sessions/* requests into Flower Shop's 2026-04-08 shape.
func rewriteFlowerShopRequest(pr *httputil.ProxyRequest) {
	if pr.In.Method != http.MethodPut || !strings.HasPrefix(pr.In.URL.Path, "/checkout-sessions/") || pr.In.Body == nil {
		return
	}
	raw, err := io.ReadAll(pr.In.Body)
	_ = pr.In.Body.Close()
	if err != nil {
		return
	}
	restore := func(b []byte) {
		pr.Out.Body = io.NopCloser(bytes.NewReader(b))
		pr.Out.ContentLength = int64(len(b))
		pr.Out.Header.Set("Content-Length", strconv.Itoa(len(b)))
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		restore(raw)
		return
	}
	ful, ok := doc["fulfillment"].(map[string]any)
	if !ok {
		restore(raw)
		return
	}
	rawMethods, hasMethods := ful["methods"].([]any)
	if !hasMethods || len(rawMethods) == 0 {
		restore(raw)
		return
	}
	methodType, isStr := rawMethods[0].(string)
	if !isStr || methodType == "" {
		restore(raw)
		return
	}
	var lineItemIDs []string
	if items, ok := doc["line_items"].([]any); ok {
		for _, item := range items {
			if m, ok := item.(map[string]any); ok {
				if id, ok := m["id"].(string); ok && id != "" {
					lineItemIDs = append(lineItemIDs, id)
				}
			}
		}
	}
	dest := map[string]any{
		"id":              "dest_1",
		"address_country": "US",
	}
	if d, ok := ful["destination"].(map[string]any); ok {
		if v, ok := d["street_address"].(string); ok && v != "" {
			dest["street_address"] = v
		}
		if v, ok := d["locality"].(string); ok && v != "" {
			dest["address_locality"] = v
		}
		if v, ok := d["region"].(string); ok && v != "" {
			dest["address_region"] = v
		}
		if v, ok := d["postal_code"].(string); ok && v != "" {
			dest["postal_code"] = v
		}
		if v, ok := d["country"].(string); ok && v != "" {
			dest["address_country"] = v
		}
	}
	selectedOpt := "std-ship"
	if v, ok := ful["selected_option_id"].(string); ok && v != "" {
		selectedOpt = v
	}
	doc["fulfillment"] = map[string]any{
		"methods": []map[string]any{
			{
				"id":                      "method_1",
				"line_item_ids":           lineItemIDs,
				"type":                    methodType,
				"destinations":            []map[string]any{dest},
				"selected_destination_id": "dest_1",
				"groups": []map[string]any{
					{
						"id":                 "group_1",
						"line_item_ids":      lineItemIDs,
						"selected_option_id": selectedOpt,
					},
				},
			},
		},
	}
	out, err := json.Marshal(doc)
	if err != nil {
		restore(raw)
		return
	}
	restore(out)
	pr.Out.Header.Del("Content-Digest")
}

// normalizeFlowerShopDiscovery bridges the upstream Flower Shop 2026-04-08
// discovery document and 2xx JSON responses (signing_keys, payment_handlers,
// http:// endpoint on TLS proxy, and fulfillment.methods objects) into the
// canonical 2026-08-25 schema without relaxing production discovery invariants.
func normalizeFlowerShopDiscovery(resp *http.Response) error {
	if resp.Request == nil {
		return nil
	}
	isDiscovery := resp.Request.URL.Path == "/.well-known/ucp" && resp.StatusCode == http.StatusOK
	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	isJSON2xx := resp.StatusCode >= 200 && resp.StatusCode < 300 && strings.Contains(ct, "application/json")
	if !isDiscovery && !isJSON2xx {
		return nil
	}
	raw, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		return err
	}
	if !isDiscovery {
		normalized, normErr := (legacy.Codec20260408{}).NormalizeRequestJSON("", raw)
		if normErr != nil {
			resp.Body = io.NopCloser(bytes.NewReader(raw))
			return nil
		}
		var doc map[string]any
		if err := json.Unmarshal(normalized, &doc); err == nil {
			if ucpMap, ok := doc["ucp"].(map[string]any); ok {
				ucpMap["version"] = schema.SpecVersion
				if capMap, ok := ucpMap["capabilities"].(map[string]any); ok {
					for _, rawList := range capMap {
						if list, ok := rawList.([]any); ok {
							for _, entry := range list {
								if m, ok := entry.(map[string]any); ok {
									m["version"] = schema.SpecVersion
								}
							}
						}
					}
				}
				if out, mErr := json.Marshal(doc); mErr == nil {
					normalized = out
				}
			}
		}
		if bytes.Equal(bytes.TrimSpace(normalized), bytes.TrimSpace(raw)) {
			resp.Body = io.NopCloser(bytes.NewReader(raw))
			return nil
		}
		resp.Body = io.NopCloser(bytes.NewReader(normalized))
		resp.ContentLength = int64(len(normalized))
		resp.Header.Set("Content-Length", strconv.Itoa(len(normalized)))
		resp.Header.Del("Content-Digest")
		resp.Header.Del("ETag")
		return nil
	}
	normalized, err := (legacy.Codec20260408{}).NormalizeRequestJSON("profile", raw)
	if err != nil {
		resp.Body = io.NopCloser(bytes.NewReader(raw))
		return nil
	}
	var doc map[string]any
	if err := json.Unmarshal(normalized, &doc); err != nil {
		resp.Body = io.NopCloser(bytes.NewReader(raw))
		return nil
	}
	if ucpMap, ok := doc["ucp"].(map[string]any); ok {
		ucpMap["version"] = schema.SpecVersion
		if svcMap, ok := ucpMap["services"].(map[string]any); ok {
			for _, rawList := range svcMap {
				if list, ok := rawList.([]any); ok {
					for _, entry := range list {
						if m, ok := entry.(map[string]any); ok {
							m["version"] = schema.SpecVersion
							if ep, ok := m["endpoint"].(string); ok && strings.HasPrefix(ep, "http://") {
								m["endpoint"] = "https://" + strings.TrimPrefix(ep, "http://")
							}
						}
					}
				}
			}
		}
		if capMap, ok := ucpMap["capabilities"].(map[string]any); ok {
			for _, rawList := range capMap {
				if list, ok := rawList.([]any); ok {
					for _, entry := range list {
						if m, ok := entry.(map[string]any); ok {
							m["version"] = schema.SpecVersion
						}
					}
				}
			}
		}
		if phMap, ok := ucpMap["payment_handlers"].(map[string]any); ok {
			if mockList, ok := phMap["dev.mock.payment_handler"].([]any); ok {
				for _, entry := range mockList {
					if m, ok := entry.(map[string]any); ok {
						m["spec"] = "https://mock.dev/ucp/payment-handler/spec"
					}
				}
			}
		}
	}
	out, err := json.Marshal(doc)
	if err != nil {
		return err
	}
	resp.Body = io.NopCloser(bytes.NewReader(out))
	resp.ContentLength = int64(len(out))
	resp.Header.Set("Content-Length", strconv.Itoa(len(out)))
	resp.Header.Del("Content-Digest")
	resp.Header.Del("ETag")
	return nil
}

// checkGoToFlowerShop exercises discovery.Fetcher, rest.Client, and
// proxy.NewRESTProxyHandler end-to-end against the real upstream
// Universal-Commerce-Protocol/samples Flower Shop FastAPI server.
func checkGoToFlowerShop(ctx context.Context, flowerBase string) error {
	flowerURL, err := url.Parse(flowerBase)
	if err != nil {
		return fmt.Errorf("parse flower base URL %q: %w", flowerBase, err)
	}
	flowerRP := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(flowerURL)
			pr.Out.Host = pr.In.Host
			pr.Out.Header.Set("X-Forwarded-Proto", "https")
			pr.Out.Header.Set("X-Forwarded-Host", pr.In.Host)
			rewriteFlowerShopRequest(pr)
		},
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // local ephemeral container TLS
		},
		ModifyResponse: normalizeFlowerShopDiscovery,
	}
	flowerProxySrv := httptest.NewTLSServer(flowerRP)
	defer flowerProxySrv.Close()

	baseTLSClient := flowerProxySrv.Client()
	flowerHTTPClient := &http.Client{
		Transport: &requestIDRoundTripper{base: baseTLSClient.Transport},
		Timeout:   30 * time.Second,
	}

	fetcher := discovery.NewFetcher(
		discovery.WithHTTPClient(flowerHTTPClient),
		discovery.WithAllowInsecureLoopback(true),
	)
	prof, err := fetcher.FetchProfile(ctx, flowerProxySrv.URL)
	if err != nil {
		return fmt.Errorf("FetchProfile(Flower Shop): %w", err)
	}
	bindings, err := transport.DiscoverServiceBindingsWithOptions(
		prof,
		transport.DefaultShoppingService,
		discovery.URLValidationOptions{AllowInsecureLoopback: true},
	)
	if err != nil {
		return fmt.Errorf("DiscoverServiceBindings(Flower Shop): %w", err)
	}
	restBinding, ok := bindings[transport.TransportREST]
	if !ok || restBinding.Endpoint == "" {
		return errors.New("Flower Shop profile missing dev.ucp.shopping REST endpoint")
	}

	agentKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	agentResolver, err := makeInMemoryAgentResolver("flower-go-k1", &agentKey.PublicKey)
	if err != nil {
		return err
	}
	agentProfileURL := "https://agent.example/profile.json"

	runFlowerFlow := func(label string, client *rest.Client) error {
		// 1. Create Cart with bouquet_roses
		createCartReq := &schema.CreateCartRequest{
			Currency: "USD",
			LineItems: []schema.LineItemInput{
				{Item: schema.ItemRefInput{ID: "bouquet_roses"}, Quantity: 1},
			},
			Buyer: &schema.Buyer{
				FirstName: "John",
				LastName:  "Doe",
				Email:     "john.doe@example.com",
			},
		}
		cart, err := client.CreateCart(ctx, createCartReq)
		if err != nil {
			return fmt.Errorf("%s CreateCart: %w", label, err)
		}
		if cart.ID == "" || len(cart.LineItems) == 0 {
			return fmt.Errorf("%s CreateCart returned empty cart: %+v", label, cart)
		}

		// 2. Update Cart: add pot_ceramic + apply 10OFF discount
		li1 := schema.LineItemInput{Item: schema.ItemRefInput{ID: "bouquet_roses"}, Quantity: 1}
		if err := schema.EncodeExtension(&li1.Extensions, "id", cart.LineItems[0].ID); err != nil {
			return err
		}
		updCartReq := &schema.UpdateCartRequest{
			LineItems: []schema.LineItemInput{
				li1,
				{Item: schema.ItemRefInput{ID: "pot_ceramic"}, Quantity: 1},
			},
			Discounts: &schema.DiscountsExtension{Codes: []string{"10OFF"}},
		}
		if err := schema.EncodeExtension(&updCartReq.Extensions, "id", cart.ID); err != nil {
			return err
		}
		updCart, err := client.UpdateCart(ctx, cart.ID, updCartReq)
		if err != nil {
			return fmt.Errorf("%s UpdateCart: %w", label, err)
		}
		if len(updCart.LineItems) < 2 {
			return fmt.Errorf("%s UpdateCart expected >=2 line items, got %d", label, len(updCart.LineItems))
		}

		// 3. Create Checkout from Cart
		chk, err := client.CreateCheckout(ctx, &schema.CreateCheckoutRequest{
			CartID: cart.ID,
		})
		if err != nil {
			return fmt.Errorf("%s CreateCheckout(from cart): %w", label, err)
		}
		if chk.ID == "" || len(chk.LineItems) == 0 {
			return fmt.Errorf("%s CreateCheckout returned invalid checkout: %+v", label, chk)
		}

		// 4. Update Checkout (buyer + line items + fulfillment selection)
		liInputs := make([]schema.LineItemInput, 0, len(chk.LineItems))
		for _, li := range chk.LineItems {
			in := schema.LineItemInput{
				Item:     schema.ItemRefInput{ID: li.Item.ID},
				Quantity: li.Quantity,
			}
			if li.ID != "" {
				if err := schema.EncodeExtension(&in.Extensions, "id", li.ID); err != nil {
					return err
				}
			}
			liInputs = append(liInputs, in)
		}
		updChkReq := &schema.UpdateCheckoutRequest{
			LineItems: liInputs,
			Buyer: &schema.Buyer{
				FirstName: "John",
				LastName:  "Doe",
				Email:     "john.doe@example.com",
			},
			Fulfillment: &schema.Fulfillment{
				Methods:          []string{"shipping"},
				SelectedOptionID: "std-ship",
				Destination: &schema.PostalAddress{
					StreetAddress: "123 Main St",
					Locality:      "Springfield",
					Region:        "IL",
					PostalCode:    "62704",
					Country:       "US",
				},
			},
		}
		if err := schema.EncodeExtension(&updChkReq.Extensions, "id", chk.ID); err != nil {
			return err
		}
		if chk.Currency != "" {
			if err := schema.EncodeExtension(&updChkReq.Extensions, "currency", chk.Currency); err != nil {
				return err
			}
		}
		if _, err := client.UpdateCheckout(ctx, chk.ID, updChkReq); err != nil {
			return fmt.Errorf("%s UpdateCheckout: %w", label, err)
		}

		// 5. Complete Checkout with Flower Shop mock_payment_handler instrument
		inst := schema.PaymentInstrument{
			ID:         "instr_go_conf_card",
			HandlerID:  "mock_payment_handler",
			Type:       "card",
			Credential: json.RawMessage(`{"type":"token","token":"success_token"}`),
		}
		if err := schema.EncodeExtension(&inst.Extensions, "display", map[string]any{
			"brand":       "Visa",
			"last_digits": "4242",
		}); err != nil {
			return err
		}
		if err := schema.EncodeExtension(&inst.Extensions, "billing_address", map[string]any{
			"street_address":   "123 Main St",
			"address_locality": "Springfield",
			"address_region":   "IL",
			"address_country":  "US",
			"postal_code":      "62704",
		}); err != nil {
			return err
		}
		completeReq := &schema.CompleteCheckoutRequest{
			Payment: &schema.PaymentBlock{
				Instruments: []schema.PaymentInstrument{inst},
			},
			Signals: map[string]json.RawMessage{
				"com.example.client": json.RawMessage(`"ucp-ap2-go-conformance"`),
			},
		}
		completed, err := client.CompleteCheckout(ctx, chk.ID, completeReq)
		if err != nil {
			return fmt.Errorf("%s CompleteCheckout: %w", label, err)
		}
		orderID := completed.OrderID
		if orderID == "" && completed.Order != nil {
			orderID = completed.Order.ID
		}
		if orderID == "" {
			return fmt.Errorf("%s CompleteCheckout missing order id (status=%q)", label, completed.Status)
		}

		// 6. Get Order
		ord, err := client.GetOrder(ctx, orderID)
		if err != nil {
			return fmt.Errorf("%s GetOrder(%s): %w", label, orderID, err)
		}
		if ord.ID != orderID {
			return fmt.Errorf("%s GetOrder returned id=%q, want %q", label, ord.ID, orderID)
		}
		log.Printf("PASS [%s]: Flower Shop end-to-end cart (%s) -> checkout (%s) -> order (%s)", label, cart.ID, chk.ID, ord.ID)
		return nil
	}

	// Direct Go rest.Client -> Flower Shop
	directClient, err := rest.NewClient(
		restBinding.Endpoint,
		rest.WithHTTPClient(flowerHTTPClient),
		rest.WithAllowInsecureLoopback(true),
		rest.WithAgentProfileURL(agentProfileURL),
	)
	if err != nil {
		return fmt.Errorf("direct rest.NewClient(Flower Shop): %w", err)
	}
	if err := runFlowerFlow("Direct Go -> Flower Shop", directClient); err != nil {
		return err
	}

	// Proxied Go rest.Client -> Go proxy.NewRESTProxyHandler (verifying RFC 9421) -> Flower Shop
	restProxy, err := proxy.NewRESTProxyHandler(
		restBinding.Endpoint,
		proxy.WithHTTPClient(flowerHTTPClient),
		proxy.WithAllowInsecureLoopback(true),
		proxy.WithRequireSignatures(true),
		proxy.WithWrapperOptions(
			transport.WithMerchantProfile(prof),
			transport.WithAgentProfileResolver(agentResolver),
			transport.WithAllowInsecureLoopback(true),
			transport.WithWireValidationMode(transport.WireValidationDisabled),
		),
	)
	if err != nil {
		return fmt.Errorf("NewRESTProxyHandler(Flower Shop): %w", err)
	}
	proxyTS := httptest.NewTLSServer(restProxy)
	defer proxyTS.Close()

	proxiedClient, err := rest.NewClient(
		proxyTS.URL,
		rest.WithHTTPClient(&http.Client{
			Transport: &requestIDRoundTripper{base: proxyTS.Client().Transport},
			Timeout:   30 * time.Second,
		}),
		rest.WithAllowInsecureLoopback(true),
		rest.WithAgentProfileURL(agentProfileURL),
		rest.WithSigningKey("flower-go-k1", agentKey),
	)
	if err != nil {
		return fmt.Errorf("proxied rest.NewClient(Flower Shop): %w", err)
	}
	return runFlowerFlow("Proxied Go -> Flower Shop", proxiedClient)
}

func checkGoToSignedVerifier(ctx context.Context, proxyBaseURL string, tlsClient *http.Client, certsDir string) error {
	fetcher := discovery.NewFetcher(
		discovery.WithHTTPClient(tlsClient),
		discovery.WithAllowInsecureLoopback(true),
	)
	if err := ucpcheck.RunLiveSmoke(ctx, proxyBaseURL, discovery.WithHTTPClient(tlsClient), discovery.WithAllowInsecureLoopback(true)); err != nil {
		return fmt.Errorf("RunLiveSmoke: %w", err)
	}
	prof, err := fetcher.FetchProfile(ctx, proxyBaseURL)
	if err != nil {
		return fmt.Errorf("FetchProfile: %w", err)
	}
	bindings, err := transport.DiscoverServiceBindingsWithOptions(
		prof,
		transport.DefaultShoppingService,
		discovery.URLValidationOptions{AllowInsecureLoopback: true},
	)
	if err != nil {
		return fmt.Errorf("DiscoverServiceBindings: %w", err)
	}

	agentKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	agentJWK, err := signing.ECDSAPublicKeyToJWK("conf-k1", &agentKey.PublicKey)
	if err != nil {
		return err
	}
	agentJWBytes, err := json.Marshal(agentJWK)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(certsDir, "go-agent-pub.jwk"), agentJWBytes, 0o644); err != nil { // #nosec G306
		return err
	}
	agentResolver, err := makeInMemoryAgentResolver("conf-k1", &agentKey.PublicKey)
	if err != nil {
		return err
	}
	agentProfURL := "https://127.0.0.1/agent-profile.json"

	if restB, ok := bindings[transport.TransportREST]; ok && restB.Endpoint != "" {
		directClient, err := rest.NewClient(
			restB.Endpoint,
			rest.WithHTTPClient(tlsClient),
			rest.WithAllowInsecureLoopback(true),
			rest.WithAgentProfileURL(agentProfURL),
			rest.WithSigningKey("conf-k1", agentKey),
		)
		if err != nil {
			return fmt.Errorf("direct rest.NewClient: %w", err)
		}
		if resp, err := directClient.SearchCatalogPage(ctx, &schema.CatalogSearchRequest{Limit: 1}); err != nil || len(resp.Items) == 0 {
			return fmt.Errorf("direct SearchCatalogPage: resp=%+v err=%w", resp, err)
		}

		rp, err := proxy.NewRESTProxyHandler(
			restB.Endpoint,
			proxy.WithHTTPClient(tlsClient),
			proxy.WithAllowInsecureLoopback(true),
			proxy.WithRequireSignatures(true),
			proxy.WithWrapperOptions(
				transport.WithMerchantProfile(prof),
				transport.WithAgentProfileResolver(agentResolver),
				transport.WithAllowInsecureLoopback(true),
			),
		)
		if err != nil {
			return fmt.Errorf("NewRESTProxyHandler: %w", err)
		}
		ps := httptest.NewTLSServer(rp)
		defer ps.Close()
		c, err := rest.NewClient(
			ps.URL,
			rest.WithHTTPClient(ps.Client()),
			rest.WithAllowInsecureLoopback(true),
			rest.WithAgentProfileURL(agentProfURL),
			rest.WithSigningKey("conf-k1", agentKey),
		)
		if err != nil {
			return fmt.Errorf("proxied rest.NewClient: %w", err)
		}
		if resp, err := c.SearchCatalogPage(ctx, &schema.CatalogSearchRequest{Limit: 1}); err != nil || len(resp.Items) == 0 {
			return fmt.Errorf("proxied SearchCatalogPage: resp=%+v err=%w", resp, err)
		}
	}

	if mcpB, ok := bindings[transport.TransportMCP]; ok && mcpB.Endpoint != "" {
		mp, err := proxy.NewMCPProxyHandler(
			mcpB.Endpoint,
			proxy.WithHTTPClient(tlsClient),
			proxy.WithAllowInsecureLoopback(true),
			proxy.WithRequireSignatures(true),
			proxy.WithWrapperOptions(
				transport.WithMerchantProfile(prof),
				transport.WithAgentProfileResolver(agentResolver),
				transport.WithAllowInsecureLoopback(true),
			),
		)
		if err != nil {
			return fmt.Errorf("NewMCPProxyHandler: %w", err)
		}
		ps := httptest.NewTLSServer(mp)
		defer ps.Close()
		mc, err := mcp.NewClient(
			ps.URL,
			mcp.WithHTTPClient(ps.Client()),
			mcp.WithAllowInsecureLoopback(true),
			mcp.WithAgentProfileURL(agentProfURL),
			mcp.WithSigningKey("conf-k1", agentKey),
		)
		if err != nil {
			return fmt.Errorf("mcp.NewClient: %w", err)
		}
		if tools, err := mc.ListTools(ctx); err != nil || len(tools) == 0 {
			return fmt.Errorf("proxied mcp.ListTools: tools=%d err=%w", len(tools), err)
		}
	}
	return nil
}

type conformanceAgentProfileRoundTripper struct {
	base http.RoundTripper
}

func (rt *conformanceAgentProfileRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) {
	base := rt.base
	if base == nil {
		base = http.DefaultTransport
	}
	resp, err := base.RoundTrip(r)
	if err != nil || resp == nil || resp.StatusCode != http.StatusOK {
		return resp, err
	}
	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	if !strings.Contains(ct, "application/json") || resp.Body == nil {
		return resp, nil
	}
	raw, readErr := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if readErr != nil {
		return nil, readErr
	}
	normalized, normErr := (legacy.Codec20260408{}).NormalizeRequestJSON("profile", raw)
	if normErr != nil {
		resp.Body = io.NopCloser(bytes.NewReader(raw))
		return resp, nil
	}
	resp.Body = io.NopCloser(bytes.NewReader(normalized))
	resp.ContentLength = int64(len(normalized))
	resp.Header.Set("Content-Length", strconv.Itoa(len(normalized)))
	return resp, nil
}

// startGoConformanceTargets starts two TLS listeners on 0.0.0.0:
//   1. Direct Go ucpcheck.Server (WithRequireSignatures(false) + opt-in simulation secret)
//   2. Proxied Go Gateway (proxy.NewRESTProxyHandler + proxy.NewMCPProxyHandler fronting #1)
func startGoConformanceTargets(simSecret string) (*httptest.Server, *httptest.Server, string, string, *x509.Certificate, error) {
	tlsCert, leafCert, err := generateSelfSignedCert()
	if err != nil {
		return nil, nil, "", "", nil, err
	}

	directLn, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		return nil, nil, "", "", nil, err
	}
	_, directPort, _ := net.SplitHostPort(directLn.Addr().String())
	directContainerBase := "https://host.docker.internal:" + directPort
	directHostBase := "https://127.0.0.1:" + directPort

	proxyLn, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		_ = directLn.Close()
		return nil, nil, "", "", nil, err
	}
	_, proxyPort, _ := net.SplitHostPort(proxyLn.Addr().String())
	proxyContainerBase := "https://host.docker.internal:" + proxyPort

	// Allow fetching agent profile served by the conformance container over loopback
	// and normalize upstream conformance's string-typed extends fields while preserving ucp.version.
	agentFetcher := discovery.NewFetcher(
		discovery.WithHTTPClient(&http.Client{
			Transport: &conformanceAgentProfileRoundTripper{base: http.DefaultTransport},
			Timeout:   10 * time.Second,
		}),
		discovery.WithAllowInsecureLoopback(true),
		discovery.WithNegativeCache(0, 0),
	)

	directMerchant, err := ucpcheck.NewServer(
		ucpcheck.WithBaseURL(directContainerBase),
		ucpcheck.WithAllowInsecureLoopback(true),
		ucpcheck.WithRequireSignatures(false),
		ucpcheck.WithAP2(true),
		ucpcheck.WithProfileFetcher(agentFetcher),
		ucpcheck.WithConformanceSimulationSecret(simSecret),
	)
	if err != nil {
		_ = directLn.Close()
		_ = proxyLn.Close()
		return nil, nil, "", "", nil, err
	}

	directTS := httptest.NewUnstartedServer(directMerchant)
	directTS.Listener = directLn
	directTS.TLS = &tls.Config{
		Certificates: []tls.Certificate{tlsCert},
		MinVersion:   tls.VersionTLS12,
	}
	directTS.StartTLS()

	certPool := x509.NewCertPool()
	certPool.AddCert(leafCert)
	backendTLSClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				RootCAs:    certPool,
				MinVersion: tls.VersionTLS12,
			},
		},
	}

	proxyProfile := rewriteProfileBaseURL(directMerchant.Profile(), directContainerBase, proxyContainerBase)

	restProxy, err := proxy.NewRESTProxyHandler(
		directHostBase+"/ucp",
		proxy.WithBasePath("/ucp"),
		proxy.WithHTTPClient(backendTLSClient),
		proxy.WithAllowInsecureLoopback(true),
		proxy.WithRequireSignatures(false),
		proxy.WithWrapperOptions(
			transport.WithMerchantProfile(proxyProfile),
			transport.WithProfileFetcher(agentFetcher),
			transport.WithAllowInsecureLoopback(true),
			transport.WithAllowExplicitCardCredentials(true),
		),
	)
	if err != nil {
		directTS.Close()
		_ = proxyLn.Close()
		return nil, nil, "", "", nil, err
	}
	mcpProxy, err := proxy.NewMCPProxyHandler(
		directHostBase+"/mcp",
		proxy.WithHTTPClient(backendTLSClient),
		proxy.WithAllowInsecureLoopback(true),
		proxy.WithRequireSignatures(false),
		proxy.WithWrapperOptions(
			transport.WithMerchantProfile(proxyProfile),
			transport.WithProfileFetcher(agentFetcher),
			transport.WithAllowInsecureLoopback(true),
			transport.WithAllowExplicitCardCredentials(true),
		),
	)
	if err != nil {
		directTS.Close()
		_ = proxyLn.Close()
		return nil, nil, "", "", nil, err
	}

	simBackendURL, _ := url.Parse(directHostBase)
	simForwarder := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(simBackendURL)
		},
		Transport: backendTLSClient.Transport,
	}

	proxyDiscoveryHandler, err := transport.NewDiscoveryHandler(discovery.HandlerConfig{
		Profile:               proxyProfile,
		CacheMaxAge:           time.Hour,
		AllowInsecureLoopback: true,
	})
	if err != nil {
		directTS.Close()
		_ = proxyLn.Close()
		return nil, nil, "", "", nil, err
	}

	proxyMux := http.NewServeMux()
	proxyMux.Handle(discovery.WellKnownPath, proxyDiscoveryHandler)
	proxyMux.Handle("/ucp/", restProxy)
	proxyMux.Handle("/mcp", mcpProxy)
	proxyMux.Handle("/testing/", simForwarder)

	proxyTS := httptest.NewUnstartedServer(proxyMux)
	proxyTS.Listener = proxyLn
	proxyTS.TLS = &tls.Config{
		Certificates: []tls.Certificate{tlsCert},
		MinVersion:   tls.VersionTLS12,
	}
	proxyTS.StartTLS()

	return directTS, proxyTS, directContainerBase, proxyContainerBase, leafCert, nil
}

func rewriteProfileBaseURL(prof *discovery.Profile, oldBase, newBase string) *discovery.Profile {
	raw, err := json.Marshal(prof)
	if err != nil {
		return prof
	}
	replaced := strings.ReplaceAll(string(raw), oldBase, newBase)
	var out discovery.Profile
	if err := json.Unmarshal([]byte(replaced), &out); err != nil {
		return prof
	}
	return &out
}

func runUpstreamConformanceSuite(image string, baseCmd []string, targetBaseURL, certsDir, simSecret string) error {
	agentPort, err := pickFreePort()
	if err != nil {
		return err
	}
	webhookPort, err := pickFreePort()
	if err != nil {
		return err
	}
	args := append([]string(nil), baseCmd...)
	args = append(args,
		"--server_url="+targetBaseURL,
		"--simulation_secret="+simSecret,
		"--conformance_input=/fixtures/conformance_input.json",
		"--fixture_config=/fixtures/test_fixtures.json",
		"--test_data_dir=/fixtures",
		fmt.Sprintf("--mock_agent_port=%d", agentPort),
		fmt.Sprintf("--mock_webhook_port=%d", webhookPort),
		fmt.Sprintf("--agent_profile_url=http://127.0.0.1:%d/profiles/agent.json", agentPort),
		fmt.Sprintf("--webhook_base_url=http://127.0.0.1:%d", webhookPort),
	)
	wrappedCmd := append(
		[]string{
			"sh", "-c",
			`python3 -c 'import certifi, pathlib; pathlib.Path("/tmp/ca-bundle.pem").write_text(pathlib.Path(certifi.where()).read_text() + "\n" + pathlib.Path("/certs/conf-ca.pem").read_text())' && exec "$@"`,
			"--",
		},
		args...,
	)
	return runDockerCheck(image, wrappedCmd, []string{
		"-p", fmt.Sprintf("127.0.0.1:%d:%d", agentPort, agentPort),
		"-p", fmt.Sprintf("127.0.0.1:%d:%d", webhookPort, webhookPort),
		"-v", certsDir + ":/certs:ro",
		"-e", "SSL_CERT_FILE=/tmp/ca-bundle.pem",
		"-e", "REQUESTS_CA_BUNDLE=/tmp/ca-bundle.pem",
		"-e", "CURL_CA_BUNDLE=/tmp/ca-bundle.pem",
	})
}

func startGoSignedServerAndProxy(pyKeyID string, pyPub *ecdsa.PublicKey) (*httptest.Server, string, *x509.Certificate, error) {
	tlsCert, leafCert, err := generateSelfSignedCert()
	if err != nil {
		return nil, "", nil, err
	}
	ln, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		return nil, "", nil, err
	}
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	containerBaseURL := "https://host.docker.internal:" + port
	hostBaseURL := "https://127.0.0.1:" + port

	agentResolver, err := makeInMemoryAgentResolver(pyKeyID, pyPub)
	if err != nil {
		_ = ln.Close()
		return nil, "", nil, err
	}

	// Direct server enforces RFC 9421 signatures; backend for proxy has RequireSignatures=false
	// because the proxy verifies inbound signatures before stripping and forwarding upstream.
	directSrv, err := ucpcheck.NewServer(
		ucpcheck.WithBaseURL(containerBaseURL),
		ucpcheck.WithAllowInsecureLoopback(true),
		ucpcheck.WithRequireSignatures(true),
		ucpcheck.WithAgentProfileResolver(agentResolver),
	)
	if err != nil {
		_ = ln.Close()
		return nil, "", nil, err
	}
	proxyBackendSrv, err := ucpcheck.NewServer(
		ucpcheck.WithBaseURL(containerBaseURL),
		ucpcheck.WithAllowInsecureLoopback(true),
		ucpcheck.WithRequireSignatures(false),
		ucpcheck.WithAgentProfileResolver(agentResolver),
	)
	if err != nil {
		_ = ln.Close()
		return nil, "", nil, err
	}

	ts := httptest.NewUnstartedServer(nil)
	ts.Listener = ln
	ts.TLS = &tls.Config{
		Certificates: []tls.Certificate{tlsCert},
		MinVersion:   tls.VersionTLS12,
	}
	ts.StartTLS()

	certPool := x509.NewCertPool()
	certPool.AddCert(leafCert)
	tlsClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				RootCAs:    certPool,
				MinVersion: tls.VersionTLS12,
			},
		},
	}

	restProxy, err := proxy.NewRESTProxyHandler(
		hostBaseURL+"/backend/ucp",
		proxy.WithBasePath("/proxy/ucp"),
		proxy.WithHTTPClient(tlsClient),
		proxy.WithAllowInsecureLoopback(true),
		proxy.WithRequireSignatures(true),
		proxy.WithWrapperOptions(
			transport.WithMerchantProfile(directSrv.Profile()),
			transport.WithAgentProfileResolver(agentResolver),
			transport.WithAllowInsecureLoopback(true),
		),
	)
	if err != nil {
		ts.Close()
		return nil, "", nil, err
	}
	mcpProxy, err := proxy.NewMCPProxyHandler(
		hostBaseURL+"/backend/mcp",
		proxy.WithBasePath("/proxy/mcp"),
		proxy.WithHTTPClient(tlsClient),
		proxy.WithAllowInsecureLoopback(true),
		proxy.WithRequireSignatures(true),
		proxy.WithWrapperOptions(
			transport.WithMerchantProfile(directSrv.Profile()),
			transport.WithAgentProfileResolver(agentResolver),
			transport.WithAllowInsecureLoopback(true),
		),
	)
	if err != nil {
		ts.Close()
		return nil, "", nil, err
	}

	mux := http.NewServeMux()
	mux.Handle("/proxy/ucp/", restProxy)
	mux.Handle("/proxy/mcp", mcpProxy)
	mux.Handle("/backend/", http.StripPrefix("/backend", proxyBackendSrv))
	mux.Handle("/", directSrv)
	ts.Config.Handler = mux

	return ts, containerBaseURL, leafCert, nil
}

func generateAndVerifyAP2Fixtures(ctx context.Context, outDir string) error {
	now := time.Now().UTC().Truncate(time.Second)
	exp := now.Add(15 * time.Minute).Unix()
	notBeforeStr := now.Add(-time.Minute).Format(time.RFC3339)
	notAfterStr := now.Add(30 * time.Minute).Format(time.RFC3339)

	userPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	agentPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	subAgentPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	merchantPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	procPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}

	userJWK, err := vdc.JWKFromPublicKey(&userPriv.PublicKey)
	if err != nil {
		return err
	}
	userJWK.Kid = "user-k1"
	agentJWK, err := vdc.JWKFromPublicKey(&agentPriv.PublicKey)
	if err != nil {
		return err
	}
	agentJWK.Kid = "agent-k1"
	subAgentJWK, err := vdc.JWKFromPublicKey(&subAgentPriv.PublicKey)
	if err != nil {
		return err
	}
	subAgentJWK.Kid = "subagent-k1"
	merchantJWK, err := vdc.JWKFromPublicKey(&merchantPriv.PublicKey)
	if err != nil {
		return err
	}
	merchantJWK.Kid = "merchant-k1"
	procJWK, err := vdc.JWKFromPublicKey(&procPriv.PublicKey)
	if err != nil {
		return err
	}
	procJWK.Kid = "proc-k1"

	merchantID := "merchant.example.com"
	merchantInfo := mandate.Merchant{ID: merchantID, Name: "Conformance Shop"}
	pispInfo := mandate.PISP{LegalName: "PISP One LLC", BrandName: "PISP One", DomainName: "pisp.example.com"}
	instInfo := mandate.PaymentInstrument{ID: "card_visa_4242", Type: "credit"}
	amountMoney := mandate.Amount{Amount: 5000, Currency: "USD"}

	checkoutPayload := []byte(`{"id":"chk_conf_1","merchant":{"id":"merchant.example.com","name":"Conformance Shop"},"line_items":[{"id":"li_1","item":{"id":"sku_coffee","title":"Single Origin Beans","price":2500},"quantity":2,"totals":[{"type":"subtotal","amount":5000},{"type":"total","amount":5000}]}],"status":"ready_for_complete","currency":"USD","totals":[{"type":"subtotal","amount":5000},{"type":"total","amount":5000}],"links":[{"type":"privacy_policy","url":"https://merchant.example.com/privacy"},{"type":"terms_of_service","url":"https://merchant.example.com/tos"}]}`)
	checkoutJWT, checkoutHash, err := vdc.SignCheckoutJWT(merchantPriv, json.RawMessage(checkoutPayload), vdc.CheckoutJWTConfig{KeyID: "merchant-k1"})
	if err != nil {
		return fmt.Errorf("SignCheckoutJWT: %w", err)
	}

	// UCP+AP2 combined vector: Go signs checkout JSON producing ap2.merchant_authorization detached JWS.
	signedCheckoutJSON, merchantAuthJWS, err := ap2bridge.SignCheckoutRaw(
		merchantPriv,
		checkoutPayload,
		ap2bridge.WithKeyID("merchant-k1"),
	)
	if err != nil {
		return fmt.Errorf("ap2bridge.SignCheckoutRaw: %w", err)
	}
	if _, err := ap2bridge.VerifyMerchantAuthorizationRaw(&merchantPriv.PublicKey, signedCheckoutJSON); err != nil {
		return fmt.Errorf("ap2bridge.VerifyMerchantAuthorizationRaw: %w", err)
	}

	// 1. Direct (1-hop) Checkout & Payment mandates
	dirChkM, err := mandate.NewCheckoutMandateBuilder().
		CheckoutJWT(checkoutJWT).
		CheckoutHash(checkoutHash).
		IssuedAt(now.Unix()).
		ExpiresAt(exp).
		Build()
	if err != nil {
		return err
	}
	dirChkVDC, err := vdc.IssueDirectCheckoutMandate(userPriv, dirChkM, vdc.MandateIssueOptions{
		KeyID: "user-k1",
		CNF:   userJWK,
		KeyBinding: &vdc.KeyBindingOptions{
			Audience:     merchantID,
			Nonce:        "conf-nonce-1",
			IssuedAt:     now.Unix(),
			HolderSigner: userPriv,
		},
	})
	if err != nil {
		return err
	}
	dirPayM, err := mandate.NewPaymentMandateBuilder().
		TransactionID(checkoutHash).
		Payee(merchantInfo).
		PISP(pispInfo).
		PaymentAmount(amountMoney).
		PaymentInstrument(instInfo).
		IssuedAt(now.Unix()).
		ExpiresAt(exp).
		Build()
	if err != nil {
		return err
	}
	dirPayVDC, err := vdc.IssueDirectPaymentMandate(userPriv, dirPayM, vdc.MandateIssueOptions{
		KeyID: "user-k1",
		CNF:   userJWK,
		KeyBinding: &vdc.KeyBindingOptions{
			Audience:     merchantID,
			Nonce:        "conf-nonce-1",
			IssuedAt:     now.Unix(),
			HolderSigner: userPriv,
		},
	})
	if err != nil {
		return err
	}

	// 2. Autonomous 2-hop dSD-JWT (sd_hash) Checkout & Payment chains
	oc, err := mandate.NewOpenCheckoutMandateV2Builder().
		CNF(map[string]any{"jwk": agentJWK}).
		AddConstraint(mandate.CheckoutAllowedMerchantsConstraint{Allowed: []mandate.Merchant{merchantInfo}}).
		AddConstraint(mandate.CheckoutLineItemsConstraint{Items: []mandate.LineItemRequirements{{
			ID:              "req_coffee",
			AcceptableItems: []mandate.Item{{ID: "sku_coffee", Title: "Single Origin Beans"}, {ID: "sku_tea", Title: "Loose Leaf Tea"}},
			Quantity:        2,
		}}}).
		IssuedAt(now.Unix()).
		ExpiresAt(exp).
		Build()
	if err != nil {
		return err
	}
	openChkVDC, err := vdc.IssueOpenCheckoutMandateV2(userPriv, oc, vdc.MandateIssueOptions{
		KeyID:               "user-k1",
		SelectivelyDisclose: []string{"constraints"},
	})
	if err != nil {
		return err
	}
	openChkJWTHash := vdc.DigestToken(openChkVDC)

	autoChkChain, err := vdc.DelegateMandate(openChkVDC, agentPriv, vdc.DelegateHopOptions{
		KeyID:               "agent-k1",
		Audience:            merchantID,
		Nonce:               "conf-nonce-1",
		IssuedAt:            now.Unix(),
		HashMode:            vdc.HashModeSDHash,
		DelegatePayloadSpec: vdc.CheckoutMandateDisclosureSpec(),
	}, dirChkM)
	if err != nil {
		return err
	}

	minAmt := int64(100)
	maxOcc := int64(3)
	op, err := mandate.NewOpenPaymentMandateV2Builder().
		CNF(map[string]any{"jwk": agentJWK}).
		Payee(merchantInfo).
		AddConstraint(mandate.PaymentAllowedPayeesConstraint{Allowed: []mandate.Merchant{merchantInfo}}).
		AddConstraint(mandate.PaymentAllowedInstrumentsConstraint{Allowed: []mandate.PaymentInstrument{instInfo}}).
		AddConstraint(mandate.PaymentAllowedPISPsConstraint{Allowed: []mandate.PISP{pispInfo}}).
		AddConstraint(mandate.PaymentAmountRangeConstraint{Currency: "USD", Min: &minAmt, Max: 10000}).
		AddConstraint(mandate.PaymentReferenceConstraint{ConditionalTransactionID: openChkJWTHash}).
		AddConstraint(mandate.PaymentAgentRecurrenceConstraint{Frequency: "ON_DEMAND", MaxOccurrences: &maxOcc}).
		AddConstraint(mandate.PaymentBudgetConstraint{Currency: "USD", Max: 15000}).
		AddConstraint(mandate.PaymentExecutionDateConstraint{NotBefore: notBeforeStr, NotAfter: notAfterStr}).
		IssuedAt(now.Unix()).
		ExpiresAt(exp).
		Build()
	if err != nil {
		return err
	}
	openPayVDC, err := vdc.IssueOpenPaymentMandateV2(userPriv, op, vdc.MandateIssueOptions{
		KeyID:               "user-k1",
		SelectivelyDisclose: []string{"constraints"},
	})
	if err != nil {
		return err
	}
	autoPayChain, err := vdc.DelegateMandate(openPayVDC, agentPriv, vdc.DelegateHopOptions{
		KeyID:    "agent-k1",
		Audience: merchantID,
		Nonce:    "conf-nonce-1",
		IssuedAt: now.Unix(),
		HashMode: vdc.HashModeSDHash,
	}, dirPayM)
	if err != nil {
		return err
	}

	// 3. Autonomous 3-hop dSD-JWT (issuer_jwt_hash mode) Payment chain
	op3Root, err := mandate.NewOpenPaymentMandateV2Builder().
		CNF(map[string]any{"jwk": agentJWK}).
		AddConstraint(mandate.PaymentAmountRangeConstraint{Currency: "USD", Max: 10000}).
		AddConstraint(mandate.PaymentReferenceConstraint{ConditionalTransactionID: openChkJWTHash}).
		RiskData(map[string]any{"score": 10}).
		IssuedAt(now.Unix()).
		ExpiresAt(exp).
		Build()
	if err != nil {
		return err
	}
	op3RootTok, err := vdc.IssueOpenPaymentMandateV2(userPriv, op3Root, vdc.MandateIssueOptions{
		KeyID:               "user-k1",
		SelectivelyDisclose: []string{"constraints", "risk_data"},
	})
	if err != nil {
		return err
	}
	op3Mid, err := mandate.NewOpenPaymentMandateV2Builder().
		CNF(map[string]any{"jwk": subAgentJWK}).
		AddConstraint(mandate.PaymentAmountRangeConstraint{Currency: "USD", Max: 8000}).
		AddConstraint(mandate.PaymentReferenceConstraint{ConditionalTransactionID: openChkJWTHash}).
		IssuedAt(now.Unix()).
		ExpiresAt(exp).
		Build()
	if err != nil {
		return err
	}
	midChain, err := vdc.DelegateMandate(op3RootTok, agentPriv, vdc.DelegateHopOptions{
		KeyID:    "agent-k1",
		Audience: "subagent.example",
		Nonce:    "mid-nonce-1",
		IssuedAt: now.Unix(),
		HashMode: vdc.HashModeIssuerJWTHash,
	}, op3Mid)
	if err != nil {
		return err
	}
	threeHopPayChain, err := vdc.DelegateMandate(midChain, subAgentPriv, vdc.DelegateHopOptions{
		KeyID:    "subagent-k1",
		Audience: merchantID,
		Nonce:    "conf-nonce-1",
		IssuedAt: now.Unix(),
		HashMode: vdc.HashModeIssuerJWTHash,
	}, dirPayM)
	if err != nil {
		return err
	}

	verifyOpts := verify.ChainVerifyOptions{
		RootKey:                  &userPriv.PublicKey,
		MerchantPublicKey:        &merchantPriv.PublicKey,
		CheckoutPayload:          checkoutPayload,
		ExpectedCheckoutDigest:   checkoutHash,
		ExpectedOpenCheckoutHash: openChkJWTHash,
		ExpectedAudience:         merchantID,
		ExpectedNonce:            "conf-nonce-1",
		Clock:                    func() time.Time { return now.Add(time.Minute) },
	}
	if _, err := verify.VerifyDirectV2Context(ctx, verify.DirectV2Input{
		CheckoutMandateToken: dirChkVDC,
		PaymentMandateToken:  dirPayVDC,
	}, verifyOpts); err != nil {
		return fmt.Errorf("VerifyDirectV2Context: %w", err)
	}
	res, err := verify.VerifyAutonomousV2Context(ctx, verify.AutonomousV2Input{
		CheckoutMandateChain: autoChkChain,
		PaymentMandateChain:  autoPayChain,
	}, verifyOpts)
	if err != nil || res == nil {
		return fmt.Errorf("VerifyAutonomousV2Context: %w", err)
	}
	if _, err := verify.VerifyPaymentMandateChain(ctx, threeHopPayChain, verifyOpts); err != nil {
		return fmt.Errorf("VerifyPaymentMandateChain(3-hop): %w", err)
	}

	// 4. Signed Success & Rejection Receipts bound to leaf ClosedMandateJWT hashes
	chkRef, err := receipt.MandateReference(autoChkChain)
	if err != nil {
		return err
	}
	payRef, err := receipt.MandateReference(autoPayChain)
	if err != nil {
		return err
	}
	chkRcpt, err := receipt.SignCheckoutReceipt(merchantPriv, receipt.CheckoutReceipt{
		Status:    receipt.StatusSuccess,
		ISS:       merchantID,
		IAT:       now.Unix(),
		Reference: chkRef,
		OrderID:   "ord_conf_1",
	}, receipt.WithKeyID("merchant-k1"))
	if err != nil {
		return err
	}
	payRcpt, err := receipt.SignPaymentReceipt(merchantPriv, receipt.PaymentReceipt{
		Status:                receipt.StatusSuccess,
		ISS:                   "pisp.example.com",
		IAT:                   now.Unix(),
		Reference:             payRef,
		PaymentID:             "pay_conf_1",
		PSPConfirmationID:     "psp_conf_1",
		NetworkConfirmationID: "net_conf_1",
	}, receipt.WithKeyID("merchant-k1"))
	if err != nil {
		return err
	}
	rejChkRcpt, err := receipt.SignCheckoutReceipt(merchantPriv, receipt.CheckoutReceipt{
		Status:           receipt.StatusError,
		ISS:              merchantID,
		IAT:              now.Unix(),
		Reference:        chkRef,
		Error:            receipt.ErrCodeUnresolvedConstraint,
		ErrorDescription: "Checkout violated budget constraint.",
	}, receipt.WithKeyID("merchant-k1"))
	if err != nil {
		return err
	}

	bundle := map[string]any{
		"direct_checkout_vdc":            dirChkVDC,
		"direct_payment_vdc":             dirPayVDC,
		"autonomous_checkout_chain":      autoChkChain,
		"autonomous_payment_chain":       autoPayChain,
		"three_hop_payment_chain":        threeHopPayChain,
		"checkout_jwt":                   checkoutJWT,
		"checkout_payload":               string(checkoutPayload),
		"expected_checkout_hash":         checkoutHash,
		"expected_audience":              merchantID,
		"expected_nonce":                 "conf-nonce-1",
		"checkout_receipt":               chkRcpt,
		"payment_receipt":                payRcpt,
		"rejection_checkout_receipt":     rejChkRcpt,
		"ucp_ap2_checkout":               string(signedCheckoutJSON),
		"ucp_ap2_merchant_authorization": merchantAuthJWS,
		"user_jwk":                       userJWK,
		"agent_jwk":                      agentJWK,
		"subagent_jwk":                   subAgentJWK,
		"merchant_jwk":                   merchantJWK,
		"processor_jwk":                  procJWK,
	}
	raw, err := json.MarshalIndent(bundle, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(outDir, "bundle.json"), raw, 0o644) // #nosec G306
}

func verifyPythonAP2Fixtures(inDir string) error {
	raw, err := os.ReadFile(filepath.Join(inDir, "py_bundle.json"))
	if err != nil {
		return fmt.Errorf("read py_bundle.json: %w", err)
	}
	var pyBundle struct {
		DirectCheckoutVDC             string   `json:"direct_checkout_vdc"`
		DirectPaymentVDC              string   `json:"direct_payment_vdc"`
		AutonomousCheckoutChain       string   `json:"autonomous_checkout_chain"`
		AutonomousPaymentChain        string   `json:"autonomous_payment_chain"`
		ThreeHopPaymentChain          string   `json:"three_hop_payment_chain"`
		CheckoutJWT                   string   `json:"checkout_jwt"`
		CheckoutPayload               string   `json:"checkout_payload"`
		ExpectedCheckoutHash          string   `json:"expected_checkout_hash"`
		CheckoutReceipt               string   `json:"checkout_receipt"`
		PaymentReceipt                string   `json:"payment_receipt"`
		RejectionCheckoutReceipt      string   `json:"rejection_checkout_receipt"`
		NegTamperedCheckoutJWT        string   `json:"neg_tampered_checkout_jwt"`
		NegUnresolvedPaymentChain     string   `json:"neg_unresolved_payment_chain"`
		NegPresetMismatchPaymentChain string   `json:"neg_preset_mismatch_payment_chain"`
		NegWrongRefReceipt            string   `json:"neg_wrong_ref_receipt"`
		UserJWK                       *vdc.JWK `json:"user_jwk"`
		AgentJWK                      *vdc.JWK `json:"agent_jwk"`
		MerchantJWK                   *vdc.JWK `json:"merchant_jwk"`
		ProcessorJWK                  *vdc.JWK `json:"processor_jwk"`
		ExpectedMerchantID            string   `json:"expected_merchant_id"`
		ExpectedAudience              string   `json:"expected_audience"`
		ExpectedNonce                 string   `json:"expected_nonce"`
		IssuedAt                      int64    `json:"issued_at"`
	}
	if err := json.Unmarshal(raw, &pyBundle); err != nil {
		return fmt.Errorf("decode py_bundle.json: %w", err)
	}
	userPub, err := pyBundle.UserJWK.PublicKey()
	if err != nil {
		return fmt.Errorf("user JWK: %w", err)
	}
	merchantPub, err := pyBundle.MerchantJWK.PublicKey()
	if err != nil {
		return fmt.Errorf("merchant JWK: %w", err)
	}
	procPub, err := pyBundle.ProcessorJWK.PublicKey()
	if err != nil {
		return fmt.Errorf("processor JWK: %w", err)
	}

	var opts clockNowFn
	_ = opts
	verifyTime := time.Unix(pyBundle.IssuedAt, 0).Add(5 * time.Second)
	chainOpts := verify.ChainVerifyOptions{
		RootKey:                      userPub,
		MerchantPublicKey:            merchantPub,
		CheckoutPayload:              []byte(pyBundle.CheckoutPayload),
		ExpectedCheckoutDigest:       pyBundle.ExpectedCheckoutHash,
		ExpectedAudience:             pyBundle.ExpectedAudience,
		ExpectedNonce:                pyBundle.ExpectedNonce,
		AllowMissingExpectedAudNonce: true,
		Clock:                        func() time.Time { return verifyTime },
	}

	// 1. Direct (1-hop from MandateClient.create, no cnf/kb+jwt) Python -> Go
	directOpts := chainOpts
	directOpts.ExpectedAudience = ""
	directOpts.ExpectedNonce = ""
	if _, err := verify.VerifyDirectV2Context(context.Background(), verify.DirectV2Input{
		CheckoutMandateToken: pyBundle.DirectCheckoutVDC,
		PaymentMandateToken:  pyBundle.DirectPaymentVDC,
	}, directOpts); err != nil {
		return fmt.Errorf("VerifyDirectV2Context(py->go): %w", err)
	}

	// 2. Autonomous 2-hop (sd_hash) Python -> Go
	if _, err := verify.VerifyAutonomousV2Context(context.Background(), verify.AutonomousV2Input{
		CheckoutMandateChain: pyBundle.AutonomousCheckoutChain,
		PaymentMandateChain:  pyBundle.AutonomousPaymentChain,
	}, chainOpts); err != nil {
		return fmt.Errorf("VerifyAutonomousV2Context(py->go): %w", err)
	}

	// 3. Autonomous 3-hop (issuer_jwt_hash with pruned disclosure) Python -> Go
	pyAutoChk, err := verify.VerifyCheckoutMandateChain(context.Background(), pyBundle.AutonomousCheckoutChain, chainOpts)
	if err != nil {
		return fmt.Errorf("VerifyCheckoutMandateChain(py->go): %w", err)
	}
	chainOpts.ExpectedOpenCheckoutHash = pyAutoChk.OpenCheckoutSDHash
	if _, err := verify.VerifyPaymentMandateChain(context.Background(), pyBundle.ThreeHopPaymentChain, chainOpts); err != nil {
		return fmt.Errorf("VerifyPaymentMandateChain(py->go 3-hop): %w", err)
	}

	// 4. Success & Rejection Receipts Python -> Go
	chkRef, err := receipt.MandateReference(pyBundle.AutonomousCheckoutChain)
	if err != nil {
		return err
	}
	payRef, err := receipt.MandateReference(pyBundle.AutonomousPaymentChain)
	if err != nil {
		return err
	}
	if _, err := receipt.VerifyCheckoutReceipt(merchantPub, pyBundle.CheckoutReceipt, chkRef); err != nil {
		return fmt.Errorf("VerifyCheckoutReceipt(py->go): %w", err)
	}
	if _, err := receipt.VerifyPaymentReceipt(procPub, pyBundle.PaymentReceipt, payRef); err != nil {
		return fmt.Errorf("VerifyPaymentReceipt(py->go): %w", err)
	}
	rej, err := receipt.VerifyCheckoutReceipt(merchantPub, pyBundle.RejectionCheckoutReceipt, chkRef)
	if err != nil || rej.Status != receipt.StatusError || rej.Error != receipt.ErrCodeUnresolvedConstraint {
		return fmt.Errorf("VerifyCheckoutReceipt(py->go rejection) = (%+v, %v)", rej, err)
	}

	// 5. Negative Python -> Go counter-example checks
	if _, err := vdc.VerifyCheckoutJWT(merchantPub, pyBundle.NegTamperedCheckoutJWT, pyBundle.ExpectedCheckoutHash, vdc.HashAlgSHA256, vdc.CheckoutJWTConfig{}); err == nil {
		return errors.New("expected error on tampered checkout_jwt against expected hash, got nil")
	}
	if _, err := verify.VerifyPaymentMandateChain(context.Background(), pyBundle.NegUnresolvedPaymentChain, chainOpts); !errors.Is(err, verify.ErrUnresolvedConstraint) {
		return fmt.Errorf("expected ErrUnresolvedConstraint on py negative vector, got: %v", err)
	}
	if _, err := verify.VerifyPaymentMandateChain(context.Background(), pyBundle.NegPresetMismatchPaymentChain, chainOpts); !errors.Is(err, verify.ErrPresetClaimMismatch) {
		return fmt.Errorf("expected ErrPresetClaimMismatch on py negative vector, got: %v", err)
	}
	if _, err := receipt.VerifyCheckoutReceipt(merchantPub, pyBundle.NegWrongRefReceipt, chkRef); !errors.Is(err, receipt.ErrMandateHashMismatch) {
		return fmt.Errorf("expected ErrMandateHashMismatch on py negative receipt, got: %v", err)
	}

	log.Println("PASS [AP2 Py->Go]: verified Python MandateClient/ReceiptClient Direct, 2-hop, 3-hop issuer_jwt_hash, receipts, and negative sentinels")
	return nil
}

type clockNowFn func() time.Time

func unusedCryptoRef(_ crypto.PublicKey) {}

func runDockerCheck(image string, cmdArgs []string, dockerFlags []string) error {
	args := []string{"run", "--rm", "--add-host=host.docker.internal:host-gateway"}
	args = append(args, dockerFlags...)
	args = append(args, image)
	args = append(args, cmdArgs...)

	c := exec.Command("docker", args...)
	c.Stdout = os.Stdout
	c.Stderr = os.Stderr
	return c.Run()
}
EOF

echo "=== Running four-target bidirectional Go/Docker conformance harness ==="
UCP_CLIENT_JSON="$(json_field "$WORK_DIR/ucp.meta.json" client_cmd)"
CONF_RUNNER_JSON="$(json_field "$WORK_DIR/conformance.meta.json" runner_cmd)"
AP2_VERIFY_JSON="$(json_field "$WORK_DIR/ap2.meta.json" verify_cmd)"

(
  cd "$HARNESS_DIR"
  GOWORK=off go mod tidy
  GOWORK=off go run . \
    -upstream-port="$UCP_HOST_PORT" \
    -flower-port="$FLOWER_HOST_PORT" \
    -certs-dir="$CERTS_DIR" \
    -ap2-fixtures-dir="$AP2_FIXTURES_DIR" \
    -captured-dir="$CAPTURED_DIR" \
    -ucp-image="$UCP_IMAGE" \
    -ucp-client-cmd="$UCP_CLIENT_JSON" \
    -conformance-image="$CONF_IMAGE" \
    -conformance-runner-cmd="$CONF_RUNNER_JSON" \
    -ap2-image="$AP2_IMAGE" \
    -ap2-verify-cmd="$AP2_VERIFY_JSON" \
    -simulation-secret="$SIMULATION_SECRET"
)

# 8. Target 3: Run pinned Universal-Commerce-Protocol/ucp-schema lint and validate
#    against ucp/spec/2026-08-25/schemas/, ucp/testdata/vectors/, and captured ucpcheck.Server responses.
echo "=== Target 3: Running pinned ucp-schema lint & payload validation ==="
docker run --rm \
  -v "${ROOT_DIR}/ucp/spec/2026-08-25/schemas:/schemas:ro" \
  "$SCHEMA_IMAGE" \
  ucp-schema lint /schemas

python3 - "$ROOT_DIR/ucp/testdata/vectors/ucp_checkout_vectors.json" "$VECTORS_DIR" <<'PY'
import json
import os
import sys

vectors_path, out_dir = sys.argv[1], sys.argv[2]
with open(vectors_path, "r", encoding="utf-8") as fh:
    doc = json.load(fh)

mapping = [
    ("discovery_profile", "profile.schema.json"),
    ("catalog_item", "catalog.schema.json"),
    ("cart", "cart.schema.json"),
    ("checkout_with_ap2", "checkout.schema.json"),
    ("discount_extension", "discount.schema.json"),
    ("loyalty_extension", "loyalty.schema.json"),
    ("recoverable_decline", "error.schema.json"),
]
manifest = []
for field, schema_file in mapping:
    if field not in doc:
        raise SystemExit(f"ERROR: missing vector field {field!r} in {vectors_path}")
    payload_path = os.path.join(out_dir, f"{field}.json")
    with open(payload_path, "w", encoding="utf-8") as out:
        json.dump(doc[field], out, indent=2)
    manifest.append(f"{field}\t{field}.json\t{schema_file}")

with open(os.path.join(out_dir, "manifest.tsv"), "w", encoding="utf-8") as mf:
    mf.write("\n".join(manifest) + "\n")
PY

while IFS=$'\t' read -r field filename schema_file; do
  [ -z "$field" ] && continue
  echo "  -> [golden vector] validating ${field} against ${schema_file}"
  docker run --rm \
    -v "${ROOT_DIR}/ucp/spec/2026-08-25/schemas:/schemas:ro" \
    -v "${VECTORS_DIR}:/vectors:ro" \
    "$SCHEMA_IMAGE" \
    ucp-schema validate "/vectors/${filename}" \
      --schema "/schemas/${schema_file}" \
      --response \
      --op read
done < "${VECTORS_DIR}/manifest.tsv"

for pair in \
  "profile.json:profile.schema.json" \
  "catalog_item.json:catalog.schema.json" \
  "cart.json:cart.schema.json" \
  "checkout.json:checkout.schema.json" \
  "order.json:order.schema.json"; do
  payload_file="${pair%%:*}"
  schema_file="${pair##*:}"
  echo "  -> [captured ucpcheck.Server] validating ${payload_file} against ${schema_file}"
  docker run --rm \
    -v "${ROOT_DIR}/ucp/spec/2026-08-25/schemas:/schemas:ro" \
    -v "${CAPTURED_DIR}:/captured:ro" \
    "$SCHEMA_IMAGE" \
    ucp-schema validate "/captured/${payload_file}" \
      --schema "/schemas/${schema_file}" \
      --response \
      --op read
done

append_summary "### Upstream Conformance Pipeline Summary"
append_summary "- **Target 1 (`Universal-Commerce-Protocol/conformance`)**: PASS (Direct Go `ucpcheck.Server` + Proxied Go Gateway + Signed RFC 9421/MCP)"
append_summary "- **Target 2 (`Universal-Commerce-Protocol/samples` Flower Shop)**: PASS (Go `rest.Client` & `proxy.NewRESTProxyHandler` end-to-end cart -> checkout -> order)"
append_summary "- **Target 3 (`Universal-Commerce-Protocol/ucp-schema`)**: PASS (schema lint + golden vectors + captured live `ucpcheck.Server` responses)"
append_summary "- **Target 4 (`google-agentic-commerce/AP2`)**: PASS (bidirectional SD-JWT + `kb+jwt` + receipts + UCP+AP2 `ap2.merchant_authorization` detached JWS)"

echo "=== All four upstream conformance targets completed successfully ==="
