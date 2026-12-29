package conformance

import (
	"context"
	"fmt"
	"io"
	"io/fs"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/mount"
	"github.com/moby/moby/api/types/network"
	"github.com/testcontainers/testcontainers-go"
	tcexec "github.com/testcontainers/testcontainers-go/exec"
	"github.com/testcontainers/testcontainers-go/wait"
)

type buildSpec struct {
	contextDir string
	repo       string
	tag        string
}

func (b buildSpec) fromDockerfile() testcontainers.FromDockerfile {
	logWriter := io.Discard
	if testing.Verbose() {
		logWriter = os.Stderr
	}
	return testcontainers.FromDockerfile{
		Context:        b.contextDir,
		Dockerfile:     "Dockerfile.conformance",
		Repo:           b.repo,
		Tag:            b.tag,
		BuildLogWriter: logWriter,
		KeepImage:      true,
	}
}

func configureDockerEnv(t *testing.T) {
	t.Helper()
	dockerHost := os.Getenv("DOCKER_HOST")
	if dockerHost == "" {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		out, err := exec.CommandContext(ctx, "docker", "context", "inspect", "--format", "{{.Endpoints.docker.Host}}").Output() // #nosec G204 -- fixed docker CLI query
		if err == nil {
			if endpoint := strings.TrimSpace(string(out)); endpoint != "" {
				t.Setenv("DOCKER_HOST", endpoint)
				dockerHost = endpoint
				t.Logf("Using active Docker context endpoint: %s", endpoint)
			}
		}
	}
	if os.Getenv("TESTCONTAINERS_DOCKER_SOCKET_OVERRIDE") == "" &&
		strings.HasPrefix(dockerHost, "unix://") &&
		dockerHost != "unix:///var/run/docker.sock" {
		for _, marker := range []string{"/.colima/", "/.orbstack/", "/.rd/", "/.docker/run/"} {
			if strings.Contains(dockerHost, marker) {
				t.Setenv("TESTCONTAINERS_DOCKER_SOCKET_OVERRIDE", "/var/run/docker.sock")
				t.Logf("Using VM-side Docker socket override for %s: /var/run/docker.sock", dockerHost)
				break
			}
		}
	}
}

func newContainerWorkDir(t *testing.T) string {
	t.Helper()
	home, err := os.UserHomeDir()
	if err != nil {
		return t.TempDir()
	}
	base := filepath.Join(home, ".cache", "ucp-ap2-conformance", "work")
	if err := os.MkdirAll(base, 0o750); err != nil {
		return t.TempDir()
	}
	dir, err := os.MkdirTemp(base, "run-*")
	if err != nil {
		return t.TempDir()
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func requireDocker(t *testing.T) {
	t.Helper()
	configureDockerEnv(t)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()

	provider, err := testcontainers.NewDockerProvider()
	if err != nil {
		t.Fatalf("Docker provider unavailable (%v). Containerized upstream conformance requires Docker (set SKIP_DOCKER_CONFORMANCE=1 locally to skip Docker checks).", err)
	}
	defer func() { _ = provider.Close() }()

	if err := provider.Health(ctx); err != nil {
		t.Fatalf("Docker daemon unreachable (%v). Containerized upstream conformance requires Docker (set SKIP_DOCKER_CONFORMANCE=1 locally to skip Docker checks).", err)
	}
}

func prepareBuildContexts(srcDirs map[string]string, confDir, workDir string, targets map[string]resolvedTarget) (map[string]buildSpec, error) {
	specs := make(map[string]buildSpec, 5)

	// 1. UCP RFC 9421 + MCP signed interop image
	ucpSrc := srcDirs["ucp"]
	if err := os.MkdirAll(filepath.Join(ucpSrc, ".conformance"), 0o750); err != nil {
		return nil, err
	}
	if err := copyFile(filepath.Join(confDir, "ucp_interop.py"), filepath.Join(ucpSrc, ".conformance", "ucp_interop.py"), 0o755); err != nil {
		return nil, err
	}
	ucpDockerfile := fmt.Sprintf(`FROM %s
WORKDIR /workspace
COPY . /workspace
COPY .conformance /conformance
RUN pip install --no-cache-dir cryptography
`, targets["ucp"].RuntimeImage)
	if err := os.WriteFile(filepath.Join(ucpSrc, "Dockerfile.conformance"), []byte(ucpDockerfile), 0o600); err != nil {
		return nil, err
	}
	specs["ucp"] = buildSpec{
		contextDir: ucpSrc,
		repo:       "ucp-ap2-conformance-ucp",
		tag:        targets["ucp"].CommitSHA[:12],
	}

	// 2. Official Universal-Commerce-Protocol/conformance image (with pinned python-sdk)
	confCtx := filepath.Join(workDir, "ctx-conformance")
	if err := copyDir(srcDirs["python_sdk"], filepath.Join(confCtx, "python-sdk")); err != nil {
		return nil, err
	}
	if err := copyDir(srcDirs["conformance"], filepath.Join(confCtx, "conformance")); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Join(confCtx, "fixtures"), 0o750); err != nil {
		return nil, err
	}
	for _, f := range []string{"conformance_input.json", "test_fixtures.json", "payment_instruments.csv", "addresses.csv"} {
		if err := copyFile(filepath.Join(confDir, f), filepath.Join(confCtx, "fixtures", f), 0o644); err != nil {
			return nil, err
		}
	}
	confDockerfile := fmt.Sprintf(`FROM %s
WORKDIR /workspace
COPY python-sdk /python-sdk
COPY conformance /workspace
COPY fixtures /fixtures
RUN pip install --no-cache-dir /python-sdk && pip install --no-cache-dir /workspace
`, targets["conformance"].RuntimeImage)
	if err := os.WriteFile(filepath.Join(confCtx, "Dockerfile.conformance"), []byte(confDockerfile), 0o600); err != nil {
		return nil, err
	}
	specs["conformance"] = buildSpec{
		contextDir: confCtx,
		repo:       "ucp-ap2-conformance-suite",
		tag:        targets["conformance"].CommitSHA[:12],
	}

	// 3. Official Universal-Commerce-Protocol/samples Flower Shop FastAPI image (with pinned python-sdk)
	samplesCtx := filepath.Join(workDir, "ctx-samples")
	if err := copyDir(srcDirs["python_sdk"], filepath.Join(samplesCtx, "python-sdk")); err != nil {
		return nil, err
	}
	if err := copyDir(srcDirs["samples"], filepath.Join(samplesCtx, "samples")); err != nil {
		return nil, err
	}
	samplesDockerfile := fmt.Sprintf(`FROM %s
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
`, targets["samples"].RuntimeImage)
	if err := os.WriteFile(filepath.Join(samplesCtx, "Dockerfile.conformance"), []byte(samplesDockerfile), 0o600); err != nil {
		return nil, err
	}
	specs["samples"] = buildSpec{
		contextDir: samplesCtx,
		repo:       "ucp-ap2-conformance-samples",
		tag:        targets["samples"].CommitSHA[:12],
	}

	// 4. Official Universal-Commerce-Protocol/ucp-schema Rust CLI image
	schemaSrc := srcDirs["ucp_schema"]
	schemaDockerfile := fmt.Sprintf(`FROM %s
WORKDIR /workspace
COPY . /workspace
RUN cargo install --path /workspace --locked
`, targets["ucp_schema"].RuntimeImage)
	if err := os.WriteFile(filepath.Join(schemaSrc, "Dockerfile.conformance"), []byte(schemaDockerfile), 0o600); err != nil {
		return nil, err
	}
	specs["ucp_schema"] = buildSpec{
		contextDir: schemaSrc,
		repo:       "ucp-ap2-conformance-ucp-schema",
		tag:        targets["ucp_schema"].CommitSHA[:12],
	}

	// 5. Official google-agentic-commerce/AP2 verifier image
	ap2Src := srcDirs["ap2"]
	if err := os.MkdirAll(filepath.Join(ap2Src, ".conformance"), 0o750); err != nil {
		return nil, err
	}
	if err := copyFile(filepath.Join(confDir, "ap2_verify.py"), filepath.Join(ap2Src, ".conformance", "ap2_verify.py"), 0o755); err != nil {
		return nil, err
	}
	ap2Dockerfile := fmt.Sprintf(`FROM %s
WORKDIR /workspace
COPY . /workspace
COPY .conformance /conformance
RUN if [ -f pyproject.toml ] || [ -f setup.py ]; then \
      pip install --no-cache-dir . jsonschema referencing; \
    elif [ -f requirements.txt ]; then \
      pip install --no-cache-dir -r requirements.txt jsonschema referencing; \
    fi
`, targets["ap2"].RuntimeImage)
	if err := os.WriteFile(filepath.Join(ap2Src, "Dockerfile.conformance"), []byte(ap2Dockerfile), 0o600); err != nil {
		return nil, err
	}
	specs["ap2"] = buildSpec{
		contextDir: ap2Src,
		repo:       "ucp-ap2-conformance-ap2",
		tag:        targets["ap2"].CommitSHA[:12],
	}

	return specs, nil
}

func withBindMount(hostPath, target string, readOnly bool) testcontainers.CustomizeRequestOption {
	return testcontainers.WithHostConfigModifier(func(hc *container.HostConfig) {
		hc.Mounts = append(hc.Mounts, mount.Mount{
			Type:     mount.TypeBind,
			Source:   hostPath,
			Target:   target,
			ReadOnly: readOnly,
		})
	})
}

func withFixedLoopbackPort(port int) testcontainers.CustomizeRequestOption {
	return testcontainers.WithHostConfigModifier(func(hc *container.HostConfig) {
		if hc.PortBindings == nil {
			hc.PortBindings = network.PortMap{}
		}
		p, err := network.ParsePort(fmt.Sprintf("%d/tcp", port))
		if err != nil {
			return
		}
		hc.PortBindings[p] = []network.PortBinding{
			{
				HostIP:   netip.AddrFrom4([4]byte{127, 0, 0, 1}),
				HostPort: strconv.Itoa(port),
			},
		}
	})
}

func readContainerLogs(ctx context.Context, ctr testcontainers.Container) string {
	rc, err := ctr.Logs(ctx)
	if err != nil {
		return fmt.Sprintf("<failed to fetch container logs: %v>", err)
	}
	defer func() { _ = rc.Close() }()
	out, err := io.ReadAll(rc)
	if err != nil {
		return fmt.Sprintf("<failed to read container logs: %v>", err)
	}
	return string(out)
}

func waitForOneShotExit(ctx context.Context, t *testing.T, label string, ctr testcontainers.Container) error {
	t.Helper()
	logs := readContainerLogs(ctx, ctr)
	state, err := ctr.State(ctx)
	if err != nil {
		return fmt.Errorf("%s state: %w\nlogs:\n%s", label, err, logs)
	}
	if state.ExitCode != 0 {
		return fmt.Errorf("%s exited with code %d\nlogs:\n%s", label, state.ExitCode, logs)
	}
	if testing.Verbose() && strings.TrimSpace(logs) != "" {
		t.Logf("[%s logs]\n%s", label, strings.TrimSpace(logs))
	}
	return nil
}

func startUCPVerifierContainer(ctx context.Context, t *testing.T, spec buildSpec, serverCmd []string, certsDir string) (testcontainers.Container, string, int, error) {
	t.Helper()
	ctr, err := testcontainers.Run(
		ctx,
		"",
		testcontainers.WithDockerfile(spec.fromDockerfile()),
		testcontainers.WithExposedPorts("8443/tcp"),
		testcontainers.WithEnv(map[string]string{
			"UCP_AGENT_PUB_JWK_FILE": "/certs/go-agent-pub.jwk",
		}),
		testcontainers.WithCmd(serverCmd...),
		withBindMount(certsDir, "/certs", true),
		testcontainers.WithWaitStrategyAndDeadline(
			90*time.Second,
			wait.ForHTTP("/.well-known/ucp").WithPort("8443/tcp").WithStartupTimeout(90*time.Second),
		),
	)
	testcontainers.CleanupContainer(t, ctr)
	if err != nil {
		return nil, "", 0, fmt.Errorf("start UCP verifier container: %w", err)
	}
	host, err := ctr.Host(ctx)
	if err != nil {
		return nil, "", 0, fmt.Errorf("UCP verifier host: %w", err)
	}
	mappedPort, err := ctr.MappedPort(ctx, "8443/tcp")
	if err != nil {
		return nil, "", 0, fmt.Errorf("UCP verifier mapped port: %w", err)
	}
	return ctr, host, int(mappedPort.Num()), nil
}

func startFlowerShopContainer(ctx context.Context, t *testing.T, spec buildSpec, serverCmd []string, simSecret string) (testcontainers.Container, string, int, error) {
	t.Helper()
	cmd := append([]string(nil), serverCmd...)
	cmd = append(cmd, "--allow_insecure_profile_urls", "--simulation_secret="+simSecret)
	ctr, err := testcontainers.Run(
		ctx,
		"",
		testcontainers.WithDockerfile(spec.fromDockerfile()),
		testcontainers.WithExposedPorts("8182/tcp"),
		testcontainers.WithCmd(cmd...),
		testcontainers.WithWaitStrategyAndDeadline(
			90*time.Second,
			wait.ForHTTP("/.well-known/ucp").WithPort("8182/tcp").WithStartupTimeout(90*time.Second),
		),
	)
	testcontainers.CleanupContainer(t, ctr)
	if err != nil {
		return nil, "", 0, fmt.Errorf("start Flower Shop container: %w", err)
	}
	host, err := ctr.Host(ctx)
	if err != nil {
		return nil, "", 0, fmt.Errorf("Flower Shop host: %w", err)
	}
	mappedPort, err := ctr.MappedPort(ctx, "8182/tcp")
	if err != nil {
		return nil, "", 0, fmt.Errorf("Flower Shop mapped port: %w", err)
	}
	return ctr, host, int(mappedPort.Num()), nil
}

func runConformanceContainer(ctx context.Context, t *testing.T, spec buildSpec, baseCmd []string, targetBaseURL, certsDir, simSecret string, hostPorts []int) error {
	t.Helper()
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

	ctr, err := testcontainers.Run(
		ctx,
		"",
		testcontainers.WithDockerfile(spec.fromDockerfile()),
		testcontainers.WithHostPortAccess(hostPorts...),
		testcontainers.WithExposedPorts(
			fmt.Sprintf("%d/tcp", agentPort),
			fmt.Sprintf("%d/tcp", webhookPort),
		),
		withFixedLoopbackPort(agentPort),
		withFixedLoopbackPort(webhookPort),
		withBindMount(certsDir, "/certs", true),
		testcontainers.WithEnv(map[string]string{
			"SSL_CERT_FILE":      "/tmp/ca-bundle.pem",
			"REQUESTS_CA_BUNDLE": "/tmp/ca-bundle.pem",
			"CURL_CA_BUNDLE":     "/tmp/ca-bundle.pem",
		}),
		testcontainers.WithCmd(wrappedCmd...),
		testcontainers.WithWaitStrategyAndDeadline(
			10*time.Minute,
			wait.ForExit().WithExitTimeout(10*time.Minute),
		),
	)
	testcontainers.CleanupContainer(t, ctr)
	if err != nil {
		if ctr != nil {
			return fmt.Errorf("run ucp-conformance against %s: %w\nlogs:\n%s", targetBaseURL, err, readContainerLogs(ctx, ctr))
		}
		return fmt.Errorf("run ucp-conformance against %s: %w", targetBaseURL, err)
	}
	return waitForOneShotExit(ctx, t, "ucp-conformance ("+targetBaseURL+")", ctr)
}

func runSignedUCPClientContainer(ctx context.Context, t *testing.T, spec buildSpec, clientCmd []string, signedBase, certsDir string, hostPort int) error {
	t.Helper()
	ctr, err := testcontainers.Run(
		ctx,
		"",
		testcontainers.WithDockerfile(spec.fromDockerfile()),
		testcontainers.WithHostPortAccess(hostPort),
		withBindMount(certsDir, "/certs", true),
		testcontainers.WithEnv(map[string]string{
			"SSL_CERT_FILE":         "/certs/go-ca.pem",
			"REQUESTS_CA_BUNDLE":    "/certs/go-ca.pem",
			"UCP_SERVER_URL":        signedBase,
			"UCP_REST_URL":          signedBase + "/ucp",
			"UCP_MCP_URL":           signedBase + "/mcp",
			"UCP_PROXY_URL":         signedBase + "/proxy",
			"UCP_CLIENT_KEY_PEM":    "/certs/client-key.pem",
			"UCP_CLIENT_KEY_ID":     "py-client-k1",
			"UCP_AGENT_PROFILE_URL": signedBase + "/agent-profile.json",
		}),
		testcontainers.WithCmd(clientCmd...),
		testcontainers.WithWaitStrategyAndDeadline(
			5*time.Minute,
			wait.ForExit().WithExitTimeout(5*time.Minute),
		),
	)
	testcontainers.CleanupContainer(t, ctr)
	if err != nil {
		if ctr != nil {
			return fmt.Errorf("run signed UCP client: %w\nlogs:\n%s", err, readContainerLogs(ctx, ctr))
		}
		return fmt.Errorf("run signed UCP client: %w", err)
	}
	return waitForOneShotExit(ctx, t, "signed UCP Python client", ctr)
}

func startUCPSchemaContainer(ctx context.Context, t *testing.T, spec buildSpec, schemasDir, vectorsDir, capturedDir string) (testcontainers.Container, error) {
	t.Helper()
	ctr, err := testcontainers.Run(
		ctx,
		"",
		testcontainers.WithDockerfile(spec.fromDockerfile()),
		testcontainers.WithCmd("sleep", "infinity"),
		withBindMount(schemasDir, "/schemas", true),
		withBindMount(vectorsDir, "/vectors", true),
		withBindMount(capturedDir, "/captured", true),
	)
	testcontainers.CleanupContainer(t, ctr)
	if err != nil {
		return nil, fmt.Errorf("start ucp-schema container: %w", err)
	}
	return ctr, nil
}

func execMustSucceed(ctx context.Context, t *testing.T, ctr testcontainers.Container, label string, cmd []string) {
	t.Helper()
	code, reader, err := ctr.Exec(ctx, cmd, tcexec.Multiplexed())
	if err != nil {
		t.Fatalf("%s exec %v failed: %v", label, cmd, err)
	}
	var out string
	if reader != nil {
		b, readErr := io.ReadAll(reader)
		if readErr != nil {
			t.Fatalf("%s read exec output: %v", label, readErr)
		}
		out = string(b)
	}
	if code != 0 {
		t.Fatalf("%s (%v) exited with code %d:\n%s", label, cmd, code, out)
	}
	if testing.Verbose() && strings.TrimSpace(out) != "" {
		t.Logf("[%s] %s", label, strings.TrimSpace(out))
	}
}

func runAP2VerifyContainer(ctx context.Context, t *testing.T, spec buildSpec, verifyCmd []string, fixturesDir string) error {
	t.Helper()
	ctr, err := testcontainers.Run(
		ctx,
		"",
		testcontainers.WithDockerfile(spec.fromDockerfile()),
		withBindMount(fixturesDir, "/fixtures", false),
		testcontainers.WithEnv(map[string]string{
			"AP2_FIXTURES_DIR":  "/fixtures",
			"AP2_FIXTURES_FILE": "/fixtures/bundle.json",
			"AP2_PY_OUT_FILE":   "/fixtures/py_bundle.json",
		}),
		testcontainers.WithCmd(verifyCmd...),
		testcontainers.WithWaitStrategyAndDeadline(
			5*time.Minute,
			wait.ForExit().WithExitTimeout(5*time.Minute),
		),
	)
	testcontainers.CleanupContainer(t, ctr)
	if err != nil {
		if ctr != nil {
			return fmt.Errorf("run AP2 verifier container: %w\nlogs:\n%s", err, readContainerLogs(ctx, ctr))
		}
		return fmt.Errorf("run AP2 verifier container: %w", err)
	}
	return waitForOneShotExit(ctx, t, "AP2 verifier container", ctr)
}

func copyDir(src, dst string) error {
	return filepath.WalkDir(src, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == ".git" || d.Name() == ".jj" || d.Name() == "__pycache__" {
				return filepath.SkipDir
			}
			return os.MkdirAll(filepath.Join(dst, rel), 0o750)
		}
		target := filepath.Join(dst, rel)
		if d.Type()&os.ModeSymlink != 0 {
			linkTarget, err := os.Readlink(path)
			if err != nil {
				return err
			}
			return os.Symlink(linkTarget, target)
		}
		if !d.Type().IsRegular() {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		return copyFile(path, target, info.Mode().Perm())
	})
}

func copyFile(src, dst string, perm fs.FileMode) (retErr error) {
	if err := os.MkdirAll(filepath.Dir(dst), 0o750); err != nil {
		return err
	}
	in, err := os.Open(src) // #nosec G304 -- internal build context copy
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()

	out, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, perm) // #nosec G304 -- internal build context copy
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := out.Close(); closeErr != nil && retErr == nil {
			retErr = closeErr
		}
	}()
	_, err = io.Copy(out, in)
	return err
}
