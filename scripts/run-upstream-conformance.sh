#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(git rev-parse --show-toplevel 2>/dev/null || (cd "$(dirname "$0")/.." && pwd))"
cd "$ROOT_DIR"

GO_VERSION="$(awk '/^go[[:space:]]+/ { print $2; exit }' go.work 2>/dev/null || true)"
GO_VERSION="${GO_VERSION:-1.27}"

LOCKFILE="${CONFORMANCE_LOCKFILE:-$ROOT_DIR/conformance/upstream-lock.json}"

if [ ! -f "$LOCKFILE" ]; then
  echo "ERROR: upstream conformance lockfile not found at $LOCKFILE" >&2
  exit 1
fi

WORK_DIR="$(mktemp -d)"
UCP_CONTAINER_ID=""

cleanup() {
  if [ -n "$UCP_CONTAINER_ID" ]; then
    docker rm -f "$UCP_CONTAINER_ID" >/dev/null 2>&1 || true
  fi
  rm -rf "$WORK_DIR"
}
trap cleanup EXIT

# 1. Validate lockfile schema and digests (40-hex commit_sha, 64-hex tarball_sha256)
#    and emit shell-safe metadata into $WORK_DIR/targets.tsv.
python3 - "$LOCKFILE" "$WORK_DIR" <<'PY'
import json
import os
import re
import sys

lock_path = sys.argv[1]
work_dir = sys.argv[2]

with open(lock_path, "r", encoding="utf-8") as fh:
    data = json.load(fh)

targets = data.get("targets")
if not isinstance(targets, dict):
    raise SystemExit("ERROR: upstream-lock.json must contain an object 'targets'")

repo_re = re.compile(r"^https://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?/?$")
sha1_re = re.compile(r"^[0-9a-fA-F]{40}$")
sha256_re = re.compile(r"^[0-9a-fA-F]{64}$")

for name in ("ucp", "ap2"):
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

    if name == "ucp":
        for cmd_key in ("server_cmd", "client_cmd"):
            cmd = t.get(cmd_key)
            if not isinstance(cmd, list) or not cmd or not all(isinstance(x, str) for x in cmd):
                raise SystemExit(f"ERROR: targets.ucp.{cmd_key} must be a non-empty string array")
    else:
        cmd = t.get("verify_cmd")
        if not isinstance(cmd, list) or not cmd or not all(isinstance(x, str) for x in cmd):
            raise SystemExit("ERROR: targets.ap2.verify_cmd must be a non-empty string array")

    meta = {
        "org": org,
        "repo": repo_name,
        "spec_version": t.get("spec_version", ""),
        "git_ref": t.get("git_ref", ""),
        "commit_sha": commit_sha.lower(),
        "tarball_sha256": tarball_sha256.lower(),
        "runtime_image": runtime_image.strip(),
        "codeload_url": f"https://codeload.github.com/{org}/{repo_name}/tar.gz/{commit_sha.lower()}",
        "server_cmd": t.get("server_cmd", []),
        "client_cmd": t.get("client_cmd", []),
        "verify_cmd": t.get("verify_cmd", []),
    }
    with open(os.path.join(work_dir, f"{name}.meta.json"), "w", encoding="utf-8") as out:
        json.dump(meta, out)

print("Validated upstream-lock.json (ucp and ap2 40-hex commit_sha & 64-hex tarball_sha256).")
PY

# 2. Check Docker availability early.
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
  if [ "${SKIP_DOCKER_CONFORMANCE:-0}" = "1" ]; then
    echo "NOTICE: ${docker_diag}; SKIP_DOCKER_CONFORMANCE=1 set — running offline golden conformance vector checks only."
    (cd "$ROOT_DIR/ap2" && go test -v -run '^TestConformance' .)
    (cd "$ROOT_DIR/ucp" && go test -v -run '^TestGolden' .)
    exit 0
  fi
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

# 3. Download upstream tarballs from codeload.github.com, verify SHA-256, and build Docker images.
for target in ucp ap2; do
  meta_file="$WORK_DIR/${target}.meta.json"
  url="$(json_field "$meta_file" codeload_url)"
  expected_sha="$(json_field "$meta_file" tarball_sha256)"
  commit_sha="$(json_field "$meta_file" commit_sha)"
  runtime_image="$(json_field "$meta_file" runtime_image)"

  tarball="$WORK_DIR/${target}.tar.gz"
  src_dir="$WORK_DIR/src/${target}"
  mkdir -p "$src_dir"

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

  tar -xzf "$tarball" -C "$src_dir" --strip-components=1

  mkdir -p "$src_dir/.conformance"
  cp "$ROOT_DIR/conformance/ucp_interop.py" "$ROOT_DIR/conformance/ap2_verify.py" "$src_dir/.conformance/"

  if [ "$target" = "ucp" ]; then
    cat > "$src_dir/Dockerfile.conformance" <<EOF
FROM ${runtime_image}
WORKDIR /workspace
COPY . /workspace
COPY .conformance /conformance
RUN pip install --no-cache-dir cryptography
EOF
  else
    cat > "$src_dir/Dockerfile.conformance" <<EOF
FROM ${runtime_image}
WORKDIR /workspace
COPY . /workspace
COPY .conformance /conformance
RUN if [ -f pyproject.toml ] || [ -f setup.py ]; then \
      pip install --no-cache-dir .; \
    elif [ -f requirements.txt ]; then \
      pip install --no-cache-dir -r requirements.txt; \
    fi
EOF
  fi

  image_tag="ucp-ap2-conformance-${target}:${commit_sha:0:12}"
  echo "Building Docker image ${image_tag} from ${runtime_image}..."
  if ! docker build -q -t "$image_tag" -f "$src_dir/Dockerfile.conformance" "$src_dir" >"$WORK_DIR/${target}-build.log" 2>&1; then
    echo "ERROR: Docker build failed for ${image_tag}:" >&2
    cat "$WORK_DIR/${target}-build.log" >&2
    exit 1
  fi
done

# 4. Run offline Go golden vector suites before live bidirectional container checks.
echo "=== Running offline Go golden conformance vectors ==="
(cd "$ROOT_DIR/ap2" && go test -v -run '^TestConformance' .)
(cd "$ROOT_DIR/ucp" && go test -v -run '^TestGolden' .)

# 5. Prepare shared directories and start upstream UCP reference server container on an ephemeral localhost port.
HARNESS_DIR="$WORK_DIR/harness"
CERTS_DIR="$WORK_DIR/certs"
AP2_FIXTURES_DIR="$WORK_DIR/ap2-fixtures"
mkdir -p "$HARNESS_DIR" "$CERTS_DIR" "$AP2_FIXTURES_DIR"
chmod 0755 "$CERTS_DIR" "$AP2_FIXTURES_DIR"

UCP_HOST_PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')"
UCP_COMMIT="$(json_field "$WORK_DIR/ucp.meta.json" commit_sha)"
UCP_IMAGE="ucp-ap2-conformance-ucp:${UCP_COMMIT:0:12}"
AP2_COMMIT="$(json_field "$WORK_DIR/ap2.meta.json" commit_sha)"
AP2_IMAGE="ucp-ap2-conformance-ap2:${AP2_COMMIT:0:12}"

mapfile_cmd() {
  python3 - "$1" "$2" <<'PY'
import json, sys
for item in json.load(open(sys.argv[1]))[sys.argv[2]]:
    print(item)
PY
}

UCP_SERVER_CMD=()
while IFS= read -r line; do UCP_SERVER_CMD+=("$line"); done < <(mapfile_cmd "$WORK_DIR/ucp.meta.json" server_cmd)
UCP_CLIENT_CMD=()
while IFS= read -r line; do UCP_CLIENT_CMD+=("$line"); done < <(mapfile_cmd "$WORK_DIR/ucp.meta.json" client_cmd)
AP2_VERIFY_CMD=()
while IFS= read -r line; do AP2_VERIFY_CMD+=("$line"); done < <(mapfile_cmd "$WORK_DIR/ap2.meta.json" verify_cmd)

echo "Starting upstream UCP reference server container on 127.0.0.1:${UCP_HOST_PORT}..."
UCP_CONTAINER_ID="$(docker run -d \
  -p "127.0.0.1:${UCP_HOST_PORT}:8443" \
  -v "${CERTS_DIR}:/certs:ro" \
  -e "UCP_AGENT_PUB_JWK_FILE=/certs/go-agent-pub.jwk" \
  "$UCP_IMAGE" \
  "${UCP_SERVER_CMD[@]}")"

echo "Waiting for upstream UCP reference server readiness..."
ready=0
for _ in $(seq 1 40); do
  running="$(docker inspect -f '{{.State.Running}}' "$UCP_CONTAINER_ID" 2>/dev/null || echo false)"
  if [ "$running" != "true" ]; then
    echo "ERROR: upstream UCP reference server container exited prematurely" >&2
    docker logs "$UCP_CONTAINER_ID" >&2 || true
    exit 1
  fi
  if curl -kfsS "https://127.0.0.1:${UCP_HOST_PORT}/.well-known/ucp" >/dev/null 2>&1 || \
     curl -fsS "http://127.0.0.1:${UCP_HOST_PORT}/.well-known/ucp" >/dev/null 2>&1; then
    ready=1
    break
  fi
  sleep 0.5
done
if [ "$ready" -ne 1 ]; then
  echo "ERROR: upstream UCP reference server failed to become ready on port ${UCP_HOST_PORT}" >&2
  docker logs "$UCP_CONTAINER_ID" >&2 || true
  exit 1
fi

# 6. Build ephemeral Go httptest/TLS reverse proxy + bidirectional conformance harness.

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
	"strings"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ap2/jcs"
	"github.com/abcubed3/ucp-ap2-go/ap2/mandate"
	"github.com/abcubed3/ucp-ap2-go/ap2/receipt"
	"github.com/abcubed3/ucp-ap2-go/ap2/vdc"
	"github.com/abcubed3/ucp-ap2-go/ap2/verify"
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
	upstreamPort := flag.Int("upstream-port", 0, "Host port for upstream UCP server")
	certsDir := flag.String("certs-dir", "", "Directory to write ephemeral TLS CA cert")
	ap2FixturesDir := flag.String("ap2-fixtures-dir", "", "Directory to write AP2 mandate/receipt conformance fixtures")
	ucpImage := flag.String("ucp-image", "", "Docker image for upstream UCP client")
	ucpClientCmdJSON := flag.String("ucp-client-cmd", "[]", "JSON array for upstream UCP client command")
	ap2Image := flag.String("ap2-image", "", "Docker image for upstream AP2 verifier")
	ap2VerifyCmdJSON := flag.String("ap2-verify-cmd", "[]", "JSON array for upstream AP2 verify command")
	flag.Parse()

	if *upstreamPort == 0 || *certsDir == "" || *ap2FixturesDir == "" {
		log.Fatal("missing required flags")
	}

	var ucpClientCmd, ap2VerifyCmd []string
	if err := json.Unmarshal([]byte(*ucpClientCmdJSON), &ucpClientCmd); err != nil {
		log.Fatalf("parse ucp-client-cmd: %v", err)
	}
	if err := json.Unmarshal([]byte(*ap2VerifyCmdJSON), &ap2VerifyCmd); err != nil {
		log.Fatalf("parse ap2-verify-cmd: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	// Detect whether upstream speaks HTTPS or HTTP.
	upstreamBase := detectUpstreamBase(*upstreamPort)

	// Ephemeral httptest TLS reverse proxy fronting the upstream reference server.
	upstreamURL, err := url.Parse(upstreamBase)
	if err != nil {
		log.Fatalf("parse upstream URL: %v", err)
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
	}
	upstreamProxySrv := httptest.NewTLSServer(rp)
	defer upstreamProxySrv.Close()

	// Write TLS cert PEM so Docker clients trust our ephemeral httptest TLS server.
	if err := writeCertPEM(filepath.Join(*certsDir, "ca.pem"), upstreamProxySrv.Certificate()); err != nil {
		log.Fatalf("write upstream CA cert: %v", err)
	}

	// Direction A: Go client & ucp/transport/proxy -> upstream reference server (via httptest TLS reverse proxy).
	log.Printf("=== Direction A: Go client & proxy -> upstream UCP (%s via %s) ===", upstreamBase, upstreamProxySrv.URL)
	if err := checkGoToUpstream(ctx, upstreamProxySrv.URL, upstreamProxySrv.Client(), *certsDir); err != nil {
		log.Fatalf("Direction A failed: %v", err)
	}

	// Direction B: Start Go ucpcheck server + ucp/transport/proxy on 0.0.0.0 TLS listener for Docker client.
	pyClientKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		log.Fatalf("generate python client key: %v", err)
	}
	if err := writeECPrivateKeyPEM(filepath.Join(*certsDir, "client-key.pem"), pyClientKey); err != nil {
		log.Fatalf("write python client key: %v", err)
	}

	goMerchant, goTLSBase, goCert, err := startGoServerAndProxy("py-client-k1", &pyClientKey.PublicKey)
	if err != nil {
		log.Fatalf("start Go server & proxy: %v", err)
	}
	defer goMerchant.Close()
	if err := writeCertPEM(filepath.Join(*certsDir, "go-ca.pem"), goCert); err != nil {
		log.Fatalf("write go CA cert: %v", err)
	}

	_, port, _ := net.SplitHostPort(strings.TrimPrefix(goTLSBase, "https://"))
	containerTarget := "https://host.docker.internal:" + port
	log.Printf("=== Direction B: Upstream UCP client -> Go server & proxy (%s) ===", containerTarget)
	if err := runDockerCheck(*ucpImage, ucpClientCmd, []string{
		"-v", *certsDir + ":/certs:ro",
		"-e", "SSL_CERT_FILE=/certs/go-ca.pem",
		"-e", "REQUESTS_CA_BUNDLE=/certs/go-ca.pem",
		"-e", "UCP_SERVER_URL=" + containerTarget,
		"-e", "UCP_REST_URL=" + containerTarget + "/ucp",
		"-e", "UCP_MCP_URL=" + containerTarget + "/mcp",
		"-e", "UCP_PROXY_URL=" + containerTarget + "/proxy",
		"-e", "UCP_CLIENT_KEY_PEM=/certs/client-key.pem",
		"-e", "UCP_CLIENT_KEY_ID=py-client-k1",
		"-e", "UCP_AGENT_PROFILE_URL=" + containerTarget + "/agent-profile.json",
	}); err != nil {
		log.Fatalf("Direction B failed: %v", err)
	}

	// Direction C: AP2 bidirectional mandate/receipt fixture generation & verification.
	log.Println("=== Direction C: AP2 v0.2 bidirectional conformance ===")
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

	log.Println("All bidirectional UCP and AP2 conformance checks passed.")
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
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "ucp-conformance-go"},
		NotBefore:    now,
		NotAfter:     now.Add(2 * time.Hour),
		KeyUsage:     x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"host.docker.internal", "localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1"), net.IPv6loopback},
		IsCA:         true,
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
			Capabilities: []discovery.Capability{
				{Name: schema.CapabilityCatalogID, Version: schema.SpecVersion, Spec: "https://ucp.dev/" + schema.SpecVersion + "/specification/catalog"},
				{Name: schema.CapabilityCheckoutID, Version: schema.SpecVersion, Spec: "https://ucp.dev/" + schema.SpecVersion + "/specification/checkout"},
				{Name: schema.CapabilityCartID, Version: schema.SpecVersion, Spec: "https://ucp.dev/" + schema.SpecVersion + "/specification/cart"},
				{Name: schema.CapabilityLocationID, Version: schema.SpecVersion, Spec: "https://ucp.dev/" + schema.SpecVersion + "/specification/location"},
				{Name: schema.CapabilityOrderID, Version: schema.SpecVersion, Spec: "https://ucp.dev/" + schema.SpecVersion + "/specification/order"},
				{Name: schema.DiscountExtensionID, Version: schema.SpecVersion, Spec: "https://ucp.dev/" + schema.SpecVersion + "/specification/discount", Extends: []string{schema.CapabilityCheckoutID}},
				{Name: schema.LoyaltyExtensionID, Version: schema.SpecVersion, Spec: "https://ucp.dev/" + schema.SpecVersion + "/specification/loyalty", Extends: []string{schema.CapabilityCheckoutID}},
			},
		},
		SigningKeys: []discovery.SigningKey{jwk},
	}
	return func(context.Context, string) (*discovery.Profile, error) {
		return prof, nil
	}, nil
}

func checkGoToUpstream(ctx context.Context, proxyBaseURL string, tlsClient *http.Client, certsDir string) error {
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
	bindings, err := transport.DiscoverServiceBindings(prof, transport.DefaultShoppingService)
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
		// Direct signed Go client -> Python upstream server.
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

		// Proxied signed Go client -> Go REST proxy (verifies signature) -> Python upstream server.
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

func startGoServerAndProxy(pyKeyID string, pyPub *ecdsa.PublicKey) (*httptest.Server, string, *x509.Certificate, error) {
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

	srv, err := ucpcheck.NewServer(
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
		hostBaseURL+"/ucp",
		proxy.WithBasePath("/proxy/ucp"),
		proxy.WithHTTPClient(tlsClient),
		proxy.WithAllowInsecureLoopback(true),
		proxy.WithRequireSignatures(true),
		proxy.WithWrapperOptions(
			transport.WithMerchantProfile(srv.Profile()),
			transport.WithAgentProfileResolver(agentResolver),
			transport.WithAllowInsecureLoopback(true),
		),
	)
	if err != nil {
		ts.Close()
		return nil, "", nil, err
	}
	mcpProxy, err := proxy.NewMCPProxyHandler(
		hostBaseURL+"/mcp",
		proxy.WithHTTPClient(tlsClient),
		proxy.WithAllowInsecureLoopback(true),
		proxy.WithRequireSignatures(true),
		proxy.WithWrapperOptions(
			transport.WithMerchantProfile(srv.Profile()),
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
	mux.Handle("/", srv)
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
		"open_checkout_vdc":      openChkVDC,
		"open_payment_vdc":       openPayVDC,
		"closed_checkout_vdc":    closedChkVDC,
		"closed_payment_vdc":     closedPayVDC,
		"checkout_payload":       string(checkoutPayload),
		"expected_checkout_hash": checkoutHash,
		"expected_audience":      "merchant.example.com",
		"expected_nonce":         "conf-nonce-1",
		"checkout_receipt":       chkRcpt,
		"payment_receipt":        payRcpt,
		"user_jwk":               userJWK,
		"agent_jwk":              agentJWK,
		"merchant_jwk":           merchantJWK,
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

echo "=== Running bidirectional Go/Docker conformance harness ==="
UCP_CLIENT_JSON="$(json_field "$WORK_DIR/ucp.meta.json" client_cmd)"
AP2_VERIFY_JSON="$(json_field "$WORK_DIR/ap2.meta.json" verify_cmd)"

(
  cd "$HARNESS_DIR"
  GOWORK=off go mod tidy
  GOWORK=off go run . \
    -upstream-port="$UCP_HOST_PORT" \
    -certs-dir="$CERTS_DIR" \
    -ap2-fixtures-dir="$AP2_FIXTURES_DIR" \
    -ucp-image="$UCP_IMAGE" \
    -ucp-client-cmd="$UCP_CLIENT_JSON" \
    -ap2-image="$AP2_IMAGE" \
    -ap2-verify-cmd="$AP2_VERIFY_JSON"
)

echo "=== Upstream conformance checks completed successfully ==="
