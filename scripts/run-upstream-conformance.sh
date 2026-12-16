#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(git rev-parse --show-toplevel 2>/dev/null || (cd "$(dirname "$0")/.." && pwd))"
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

# 2. Check Docker availability early (or honor explicit SKIP_DOCKER_CONFORMANCE=1 locally).
if [ "${SKIP_DOCKER_CONFORMANCE:-0}" = "1" ]; then
  echo "NOTICE: SKIP_DOCKER_CONFORMANCE=1 set — running offline golden conformance vector and simulation checks only."
  (cd "$ROOT_DIR/ap2" && go test -v -run '^TestConformance' .)
  (cd "$ROOT_DIR/ucp" && go test -v -run '^TestGolden' .)
  (cd "$ROOT_DIR/ucp" && go test -v -run '^TestConformanceSimulation' ./ucpcheck)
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
      pip install --no-cache-dir .; \
    elif [ -f requirements.txt ]; then \
      pip install --no-cache-dir -r requirements.txt; \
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

	"github.com/abcubed3/ucp-ap2-go/ap2/jcs"
	"github.com/abcubed3/ucp-ap2-go/ap2/mandate"
	"github.com/abcubed3/ucp-ap2-go/ap2/receipt"
	"github.com/abcubed3/ucp-ap2-go/ap2/vdc"
	"github.com/abcubed3/ucp-ap2-go/ap2/verify"
	"github.com/abcubed3/ucp-ap2-go/ucp/ap2bridge"
	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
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
	simSecret := flag.String("simulation-secret", "ucp-go-conformance-sim-secret", "Simulation secret for order-update webhook tests")
	flag.Parse()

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

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()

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

// normalizeFlowerShopDiscovery bridges the upstream Flower Shop 2026-04-08
// discovery document (signing_keys + dev.mock.payment_handler spec URL) into
// the strict 2026-08-25 discovery.Fetcher authority/schema checks without
// relaxing production discovery invariants.
func normalizeFlowerShopDiscovery(resp *http.Response) error {
	if resp.Request == nil || resp.Request.URL.Path != "/.well-known/ucp" || resp.StatusCode != http.StatusOK {
		return nil
	}
	raw, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		return err
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		resp.Body = io.NopCloser(bytes.NewReader(raw))
		return nil
	}
	if sk, ok := doc["signing_keys"]; ok {
		if _, hasKeys := doc["keys"]; !hasKeys {
			doc["keys"] = sk
		}
		delete(doc, "signing_keys")
	}
	if ucpMap, ok := doc["ucp"].(map[string]any); ok {
		ucpMap["version"] = schema.SpecVersion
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
	flowerProxySrv := newEphemeralTLSReverseProxy(flowerBase, normalizeFlowerShopDiscovery)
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
		}
		if err := schema.EncodeExtension(&createCartReq.Extensions, "buyer", map[string]string{
			"full_name": "John Doe",
			"email":     "john.doe@example.com",
		}); err != nil {
			return err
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

		// 4. Update Checkout (buyer + line items)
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
		completeReq := &schema.CompleteCheckoutRequest{
			Signals: map[string]json.RawMessage{
				"com.example.client": json.RawMessage(`"ucp-ap2-go-conformance"`),
			},
		}
		paymentPayload := map[string]any{
			"instruments": []map[string]any{
				{
					"id":         "instr_go_conf_card",
					"handler_id": "mock_payment_handler",
					"type":       "card",
					"display": map[string]any{
						"brand":       "Visa",
						"last_digits": "4242",
					},
					"credential": map[string]any{
						"type":  "token",
						"token": "success_token",
					},
					"billing_address": map[string]any{
						"street_address":   "123 Main St",
						"address_locality": "Springfield",
						"address_region":   "IL",
						"address_country":  "US",
						"postal_code":      "62704",
					},
				},
			},
		}
		if err := schema.EncodeExtension(&completeReq.Extensions, "payment", paymentPayload); err != nil {
			return err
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

	// Allow fetching agent profile served by the conformance container over loopback.
	agentFetcher := discovery.NewFetcher(
		discovery.WithAllowInsecureLoopback(true),
		discovery.WithNegativeCache(0, 0),
	)

	directMerchant, err := ucpcheck.NewServer(
		ucpcheck.WithBaseURL(directContainerBase),
		ucpcheck.WithAllowInsecureLoopback(true),
		ucpcheck.WithRequireSignatures(false),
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

	proxyMux := http.NewServeMux()
	proxyMux.HandleFunc("GET /.well-known/ucp", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "public, max-age=3600")
		_ = json.NewEncoder(w).Encode(proxyProfile)
	})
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
		"--mock_agent_port=8285",
		"--mock_webhook_port=8284",
		fmt.Sprintf("--agent_profile_url=http://127.0.0.1:%d/profiles/agent.json", agentPort),
		fmt.Sprintf("--webhook_base_url=http://127.0.0.1:%d", webhookPort),
	)
	return runDockerCheck(image, args, []string{
		"-p", fmt.Sprintf("127.0.0.1:%d:8285", agentPort),
		"-p", fmt.Sprintf("127.0.0.1:%d:8284", webhookPort),
		"-v", certsDir + ":/certs:ro",
		"-e", "SSL_CERT_FILE=/certs/conf-ca.pem",
		"-e", "REQUESTS_CA_BUNDLE=/certs/conf-ca.pem",
		"-e", "CURL_CA_BUNDLE=/certs/conf-ca.pem",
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

	userPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	agentPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	merchantPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}

	userJWK, err := vdc.JWKFromPublicKey(&userPriv.PublicKey)
	if err != nil {
		return err
	}
	agentJWK, err := vdc.JWKFromPublicKey(&agentPriv.PublicKey)
	if err != nil {
		return err
	}
	merchantJWK, err := vdc.JWKFromPublicKey(&merchantPriv.PublicKey)
	if err != nil {
		return err
	}
	merchantJWK.Kid = "merchant-k1"

	checkoutPayload := []byte(`{"id":"chk_conf_1","currency":"USD","totals":[{"type":"total","amount":2500}]}`)
	checkoutHash, err := jcs.DigestSHA256Base64URL(checkoutPayload)
	if err != nil {
		return err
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

	oc, err := mandate.NewOpenCheckoutMandateBuilder().
		MandateID("mnd_oc_conf_1").
		Issuer("https://user.example").
		Subject("agent:conf").
		MaxAmount(mandate.Money{AmountMinor: 5000, Currency: "USD"}).
		AllowedMerchants("merchant.example.com").
		IssuedAt(now.Unix()).
		ExpiresAt(exp).
		Build()
	if err != nil {
		return err
	}
	openChkVDC, err := vdc.IssueOpenCheckoutMandate(userPriv, oc, vdc.MandateIssueOptions{
		CNF:                 agentJWK,
		SelectivelyDisclose: []string{"constraints"},
		KeyBinding: &vdc.KeyBindingOptions{
			Audience:     "merchant.example.com",
			Nonce:        "conf-nonce-1",
			IssuedAt:     now.Unix(),
			HolderSigner: agentPriv,
		},
	})
	if err != nil {
		return err
	}

	op, err := mandate.NewOpenPaymentMandateBuilder().
		MandateID("mnd_op_conf_1").
		Issuer("https://user.example").
		Subject("agent:conf").
		MaxAmount(mandate.Money{AmountMinor: 5000, Currency: "USD"}).
		AllowedMerchants("merchant.example.com").
		AllowedInstruments("card_visa_4242").
		IssuedAt(now.Unix()).
		ExpiresAt(exp).
		Build()
	if err != nil {
		return err
	}
	openPayVDC, err := vdc.IssueOpenPaymentMandate(userPriv, op, vdc.MandateIssueOptions{
		CNF:                 agentJWK,
		SelectivelyDisclose: []string{"constraints"},
		KeyBinding: &vdc.KeyBindingOptions{
			Audience:     "merchant.example.com",
			Nonce:        "conf-nonce-1",
			IssuedAt:     now.Unix(),
			HolderSigner: agentPriv,
		},
	})
	if err != nil {
		return err
	}

	cc, err := mandate.NewClosedCheckoutMandateBuilder().
		MandateID("mnd_cc_conf_1").
		CheckoutID("chk_conf_1").
		MerchantID("merchant.example.com").
		CheckoutHash(checkoutHash).
		OpenCheckoutMandateHash(vdc.DigestToken(openChkVDC)).
		Total(mandate.Money{AmountMinor: 2500, Currency: "USD"}).
		IssuedAt(now.Unix()).
		ExpiresAt(exp).
		Build()
	if err != nil {
		return err
	}
	closedChkVDC, err := vdc.IssueClosedCheckoutMandate(agentPriv, cc, vdc.MandateIssueOptions{})
	if err != nil {
		return err
	}

	cp, err := mandate.NewClosedPaymentMandateBuilder().
		MandateID("mnd_cp_conf_1").
		MerchantID("merchant.example.com").
		CheckoutMandateHash(vdc.DigestToken(closedChkVDC)).
		OpenPaymentMandateHash(vdc.DigestToken(openPayVDC)).
		Amount(mandate.Money{AmountMinor: 2500, Currency: "USD"}).
		Instrument(mandate.PaymentInstrument{ID: "card_visa_4242", Type: "tokenized_card"}).
		IssuedAt(now.Unix()).
		ExpiresAt(exp).
		Build()
	if err != nil {
		return err
	}
	closedPayVDC, err := vdc.IssueClosedPaymentMandate(agentPriv, cp, vdc.MandateIssueOptions{})
	if err != nil {
		return err
	}

	res, err := verify.VerifyAutonomousContext(ctx, verify.AutonomousInput{
		OpenCheckoutVDC:    openChkVDC,
		OpenPaymentVDC:     openPayVDC,
		ClosedCheckoutVDC:  closedChkVDC,
		ClosedPaymentVDC:   closedPayVDC,
		CheckoutPayload:    checkoutPayload,
		UserPublicKey:      userJWK,
		ExpectedMerchantID: "merchant.example.com",
		ExpectedAudience:   "merchant.example.com",
		ExpectedNonce:      "conf-nonce-1",
	}, verify.VerifyOptions{
		Clock: func() time.Time { return now.Add(time.Minute) },
	})
	if err != nil {
		return fmt.Errorf("VerifyAutonomousContext: %w", err)
	}
	if res == nil {
		return errors.New("VerifyAutonomousContext returned nil result")
	}

	chkRcpt, err := receipt.SignCheckoutReceipt(merchantPriv, receipt.CheckoutReceipt{
		ReceiptID:           "rcpt_chk_conf_1",
		OrderID:             "ord_conf_1",
		MerchantID:          "merchant.example.com",
		CheckoutMandateHash: vdc.DigestToken(closedChkVDC),
		Total:               mandate.Money{AmountMinor: 2500, Currency: "USD"},
		IssuedAt:            now.Unix(),
	}, receipt.WithKeyID("merchant-k1"))
	if err != nil {
		return err
	}

	payRcpt, err := receipt.SignPaymentReceipt(merchantPriv, receipt.PaymentReceipt{
		ReceiptID:           "rcpt_pay_conf_1",
		TransactionID:       "txn_conf_1",
		ProcessorID:         "psp.example.com",
		PaymentMandateHash:  vdc.DigestToken(closedPayVDC),
		CheckoutReceiptHash: receipt.DigestReceipt(chkRcpt),
		Amount:              mandate.Money{AmountMinor: 2500, Currency: "USD"},
		Status:              receipt.StatusCaptured,
		IssuedAt:            now.Unix(),
	}, receipt.WithKeyID("merchant-k1"))
	if err != nil {
		return err
	}

	bundle := map[string]any{
		"open_checkout_vdc":              openChkVDC,
		"open_payment_vdc":               openPayVDC,
		"closed_checkout_vdc":            closedChkVDC,
		"closed_payment_vdc":             closedPayVDC,
		"checkout_payload":               string(checkoutPayload),
		"expected_checkout_hash":         checkoutHash,
		"expected_audience":              "merchant.example.com",
		"expected_nonce":                 "conf-nonce-1",
		"checkout_receipt":               chkRcpt,
		"payment_receipt":                payRcpt,
		"ucp_ap2_checkout":               string(signedCheckoutJSON),
		"ucp_ap2_merchant_authorization": merchantAuthJWS,
		"user_jwk":                       userJWK,
		"agent_jwk":                      agentJWK,
		"merchant_jwk":                   merchantJWK,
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
		SDJWT            string   `json:"sd_jwt"`
		JWSReceipt       string   `json:"jws_receipt"`
		IssuerJWK        *vdc.JWK `json:"issuer_jwk"`
		HolderJWK        *vdc.JWK `json:"holder_jwk"`
		ExpectedAudience string   `json:"expected_audience"`
		ExpectedNonce    string   `json:"expected_nonce"`
	}
	if err := json.Unmarshal(raw, &pyBundle); err != nil {
		return fmt.Errorf("decode py_bundle.json: %w", err)
	}
	issuerPub, err := pyBundle.IssuerJWK.PublicKey()
	if err != nil {
		return fmt.Errorf("issuer JWK: %w", err)
	}

	parsed, err := vdc.ParseAndVerifySDJWT(pyBundle.SDJWT, vdc.VerifySDJWTOptions{
		IssuerKey:         issuerPub,
		Now:               time.Now(),
		ClockSkew:         2 * time.Minute,
		RequireKeyBinding: true,
		ExpectedAudience:  pyBundle.ExpectedAudience,
		ExpectedNonce:     pyBundle.ExpectedNonce,
		RequiredClaims:    []string{"constraints"},
	})
	if err != nil {
		return fmt.Errorf("ParseAndVerifySDJWT(py->go): %w", err)
	}
	if !parsed.HasKeyBinding {
		return errors.New("expected HasKeyBinding=true on Python-issued SD-JWT")
	}
	if parsed.Claims["mandate_id"] != "mnd_py_oc_1" {
		return fmt.Errorf("unexpected mandate_id %v", parsed.Claims["mandate_id"])
	}

	jwsParsed, err := vdc.VerifyJWS(issuerPub, pyBundle.JWSReceipt, vdc.JWSVerifyOptions{})
	if err != nil {
		return fmt.Errorf("VerifyJWS(py->go receipt): %w", err)
	}
	if !strings.Contains(string(jwsParsed.Payload), "rcpt_py_1") {
		return fmt.Errorf("unexpected Python receipt payload: %s", jwsParsed.Payload)
	}
	log.Println("PASS [AP2 Py->Go]: verified Python-issued SD-JWT + kb+jwt + JWS receipt")
	return nil
}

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
