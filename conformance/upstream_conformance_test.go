package conformance

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

const defaultSimulationSecret = "ucp-go-conformance-sim-secret"

func TestUpstreamConformance(t *testing.T) {
	confDir, err := os.Getwd()
	if err != nil {
		t.Fatalf("resolve conformance dir: %v", err)
	}
	rootDir := filepath.Dir(confDir)

	lockPath := os.Getenv("CONFORMANCE_LOCKFILE")
	if lockPath == "" {
		lockPath = filepath.Join(confDir, "upstream-lock.json")
	}

	targets, err := loadAndValidateLockfile(lockPath, confDir)
	if err != nil {
		t.Fatalf("validate lockfile and fixtures: %v", err)
	}
	t.Log("Validated upstream-lock.json (6 targets: ucp, conformance, samples, python_sdk, ucp_schema, ap2) and conformance fixtures.")

	ctx, cancel := context.WithTimeout(t.Context(), 18*time.Minute)
	defer cancel()

	// Offline Go golden conformance vectors always run first.
	runGoTest(ctx, t, rootDir, filepath.Join(rootDir, "ap2"), "-v", "-run", "^TestConformance", ".")
	runGoTest(ctx, t, rootDir, filepath.Join(rootDir, "ucp"), "-v", "-run", "^TestGolden", ".")

	if os.Getenv("SKIP_DOCKER_CONFORMANCE") == "1" {
		t.Log("NOTICE: SKIP_DOCKER_CONFORMANCE=1 set — running offline golden conformance vector and simulation checks.")
		runGoTest(ctx, t, rootDir, filepath.Join(rootDir, "ucp"), "-v", "-run", "^TestConformanceSimulation", "./ucpcheck")
		if pyBin := os.Getenv("AP2_LOCAL_PYTHON"); pyBin != "" {
			info, statErr := os.Stat(pyBin)
			if statErr == nil && !info.IsDir() && info.Mode()&0o111 != 0 {
				t.Log("=== Running live Go <-> Python AP2 v0.2 conformance via AP2_LOCAL_PYTHON ===")
				localFixtures := filepath.Join(t.TempDir(), "local-ap2-fixtures")
				if err := runLocalPythonAP2(
					ctx,
					localFixtures,
					pyBin,
					filepath.Join(confDir, "ap2_verify.py"),
					os.Getenv("AP2_LOCAL_SCHEMA_ROOT"),
					t.Logf,
				); err != nil {
					t.Fatalf("local AP2 conformance failed: %v", err)
				}
			}
		}
		return
	}

	requireDocker(t)

	workDir := newContainerWorkDir(t)
	cacheDir := os.Getenv("CONFORMANCE_CACHE_DIR")
	srcDirs, err := fetchAndExtractTargets(ctx, targets, workDir, cacheDir, t.Logf)
	if err != nil {
		t.Fatalf("fetch and extract upstream targets: %v", err)
	}

	specs, err := prepareBuildContexts(srcDirs, confDir, workDir, targets)
	if err != nil {
		t.Fatalf("prepare Docker build contexts: %v", err)
	}

	certsDir1 := filepath.Join(workDir, "certs-target1")
	certsDir2 := filepath.Join(workDir, "certs-target2")
	ap2FixturesDir := filepath.Join(workDir, "ap2-fixtures")
	capturedDir := filepath.Join(workDir, "captured-responses")
	vectorsDir := filepath.Join(workDir, "extracted-vectors")
	for _, dir := range []string{certsDir1, certsDir2, ap2FixturesDir, capturedDir, vectorsDir} {
		if err := os.MkdirAll(dir, 0o755); err != nil { // #nosec G301 -- mounted into conformance containers
			t.Fatalf("mkdir %s: %v", dir, err)
		}
	}

	t.Run("ParallelTargets", func(t *testing.T) {
		t.Run("Target2_FlowerShopAndSignedVerifier", func(t *testing.T) {
			t.Parallel()
			_, ucpHost, ucpPort, err := startUCPVerifierContainer(ctx, t, specs["ucp"], targets["ucp"].ServerCmd, certsDir2)
			if err != nil {
				t.Fatalf("start upstream UCP verifier: %v", err)
			}
			_, flowerHost, flowerPort, err := startFlowerShopContainer(ctx, t, specs["samples"], targets["samples"].ServerCmd, defaultSimulationSecret)
			if err != nil {
				t.Fatalf("start upstream Flower Shop server: %v", err)
			}

			flowerBase := detectUpstreamBase(flowerHost, flowerPort)
			t.Logf("=== Target 2a: Go client & proxy -> upstream Flower Shop (%s) ===", flowerBase)
			if err := checkGoToFlowerShop(ctx, flowerBase, t.Logf); err != nil {
				t.Fatalf("Target 2a (Go -> Flower Shop) failed: %v", err)
			}

			upstreamBase := detectUpstreamBase(ucpHost, ucpPort)
			upstreamProxySrv, err := newEphemeralTLSReverseProxy(upstreamBase, nil)
			if err != nil {
				t.Fatalf("create upstream reverse proxy: %v", err)
			}
			defer upstreamProxySrv.Close()
			if err := writeCertPEM(filepath.Join(certsDir2, "ca.pem"), upstreamProxySrv.Certificate()); err != nil {
				t.Fatalf("write upstream CA cert: %v", err)
			}
			t.Logf("=== Target 2b: Go client & proxy -> RFC 9421 + MCP verifier (%s via %s) ===", upstreamBase, upstreamProxySrv.URL)
			if err := checkGoToSignedVerifier(ctx, upstreamProxySrv.URL, upstreamProxySrv.Client(), certsDir2); err != nil {
				t.Fatalf("Target 2b (Go -> Signed Verifier) failed: %v", err)
			}
		})

		t.Run("Target1ab_UCPConformance", func(t *testing.T) {
			t.Parallel()
			goTargets, err := startGoConformanceTargets(defaultSimulationSecret)
			if err != nil {
				t.Fatalf("startGoConformanceTargets: %v", err)
			}
			defer goTargets.Close()
			if err := writeCertPEM(filepath.Join(certsDir1, "conf-ca.pem"), goTargets.leafCert); err != nil {
				t.Fatalf("write conformance CA cert: %v", err)
			}

			hostPorts := []int{goTargets.directPort, goTargets.proxyPort}
			t.Logf("=== Target 1a: Official ucp-conformance -> Direct Go ucpcheck.Server (%s) ===", goTargets.directBase)
			if err := runConformanceContainer(ctx, t, specs["conformance"], targets["conformance"].RunnerCmd, goTargets.directBase, certsDir1, defaultSimulationSecret, hostPorts); err != nil {
				t.Fatalf("Target 1a (Direct Go ucpcheck.Server) failed: %v", err)
			}

			t.Logf("=== Target 1b: Official ucp-conformance -> Proxied Go Gateway (%s) ===", goTargets.proxyBase)
			if err := runConformanceContainer(ctx, t, specs["conformance"], targets["conformance"].RunnerCmd, goTargets.proxyBase, certsDir1, defaultSimulationSecret, hostPorts); err != nil {
				t.Fatalf("Target 1b (Proxied Go Gateway) failed: %v", err)
			}
		})

		t.Run("Target3_UCPSchemaLintAndValidation", func(t *testing.T) {
			t.Parallel()
			t.Log("=== Target 3: Capturing live ucpcheck.Server wire responses for ucp-schema ===")
			if err := captureGoServerResponses(ctx, capturedDir, t.Logf); err != nil {
				t.Fatalf("captureGoServerResponses failed: %v", err)
			}

			vectorsPath := filepath.Join(rootDir, "ucp", "testdata", "vectors", "ucp_checkout_vectors.json")
			vectorPairs, err := extractGoldenVectors(vectorsPath, vectorsDir)
			if err != nil {
				t.Fatalf("extractGoldenVectors failed: %v", err)
			}

			schemasDir := filepath.Join(rootDir, "ucp", "spec", "2026-08-25", "schemas")
			capturedPairs := []struct {
				payload string
				schema  string
			}{
				{"profile.json", "profile.schema.json"},
				{"catalog_item.json", "catalog.schema.json"},
				{"cart.json", "cart.schema.json"},
				{"checkout.json", "checkout.schema.json"},
				{"order.json", "order.schema.json"},
			}

			if hostBin := strings.TrimSpace(os.Getenv("CONFORMANCE_UCP_SCHEMA_BIN")); hostBin != "" {
				if err := verifyHostUCPSchemaBinary(ctx, hostBin, targets["ucp_schema"].SpecVersion); err != nil {
					t.Fatalf("verify host ucp-schema binary: %v", err)
				}
				t.Logf("=== Target 3: Using host ucp-schema binary (%s) ===", hostBin)
				runHostUCPSchema(ctx, t, hostBin, "ucp-schema lint", "lint", schemasDir)
				for _, pair := range vectorPairs {
					runHostUCPSchema(ctx, t, hostBin, "golden vector "+pair.Field,
						"validate", filepath.Join(vectorsDir, pair.Filename),
						"--schema", filepath.Join(schemasDir, pair.SchemaFile),
						"--response",
						"--op", "read",
					)
				}
				for _, pair := range capturedPairs {
					runHostUCPSchema(ctx, t, hostBin, "captured "+pair.payload,
						"validate", filepath.Join(capturedDir, pair.payload),
						"--schema", filepath.Join(schemasDir, pair.schema),
						"--response",
						"--op", "read",
					)
				}
				return
			}

			schemaCtr, err := startUCPSchemaContainer(ctx, t, specs["ucp_schema"], schemasDir, vectorsDir, capturedDir)
			if err != nil {
				t.Fatalf("start ucp-schema container: %v", err)
			}

			execMustSucceed(ctx, t, schemaCtr, "ucp-schema lint", []string{"ucp-schema", "lint", "/schemas"})
			for _, pair := range vectorPairs {
				execMustSucceed(ctx, t, schemaCtr, "golden vector "+pair.Field, []string{
					"ucp-schema", "validate", "/vectors/" + pair.Filename,
					"--schema", "/schemas/" + pair.SchemaFile,
					"--response",
					"--op", "read",
				})
			}

			for _, pair := range capturedPairs {
				execMustSucceed(ctx, t, schemaCtr, "captured "+pair.payload, []string{
					"ucp-schema", "validate", "/captured/" + pair.payload,
					"--schema", "/schemas/" + pair.schema,
					"--response",
					"--op", "read",
				})
			}
		})

		t.Run("Target4_AP2Bidirectional", func(t *testing.T) {
			t.Parallel()
			t.Log("=== Target 4: AP2 v0.2 & UCP+AP2 detached JWS bidirectional conformance ===")
			if err := generateAndVerifyAP2Fixtures(ctx, ap2FixturesDir); err != nil {
				t.Fatalf("AP2 fixture generation/Go verification failed: %v", err)
			}
			if err := runAP2VerifyContainer(ctx, t, specs["ap2"], targets["ap2"].VerifyCmd, ap2FixturesDir); err != nil {
				t.Fatalf("AP2 container verify_cmd failed: %v", err)
			}
			if err := verifyPythonAP2Fixtures(ap2FixturesDir, t.Logf); err != nil {
				t.Fatalf("Go verification of Python AP2 bundle failed: %v", err)
			}
		})
	})

	// Run Target 1c after ParallelTargets so specs["ucp"] is already built and
	// cached by Target 2 without concurrent Docker build contention.
	t.Run("Target1c_SignedRFC9421AndMCPInterop", func(t *testing.T) {
		pyClientKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("generate python client key: %v", err)
		}
		if err := writeECPrivateKeyPEM(filepath.Join(certsDir1, "client-key.pem"), pyClientKey); err != nil {
			t.Fatalf("write python client key: %v", err)
		}
		signedSrv, signedBase, signedPort, signedCert, err := startGoSignedServerAndProxy("py-client-k1", &pyClientKey.PublicKey)
		if err != nil {
			t.Fatalf("startGoSignedServerAndProxy: %v", err)
		}
		defer signedSrv.Close()
		if err := writeCertPEM(filepath.Join(certsDir1, "go-ca.pem"), signedCert); err != nil {
			t.Fatalf("write signed Go CA cert: %v", err)
		}

		t.Logf("=== Target 1c: Signed RFC 9421 + MCP Python client -> Go server & proxy (%s) ===", signedBase)
		if err := runSignedUCPClientContainer(ctx, t, specs["ucp"], targets["ucp"].ClientCmd, signedBase, certsDir1, signedPort); err != nil {
			t.Fatalf("Target 1c (Signed RFC 9421 + MCP interop) failed: %v", err)
		}
	})

	if !t.Failed() {
		appendStepSummary(
			"### Upstream Conformance Pipeline Summary",
			"- **Target 1 (`Universal-Commerce-Protocol/conformance`)**: PASS (Direct Go `ucpcheck.Server` + Proxied Go Gateway + Signed RFC 9421/MCP)",
			"- **Target 2 (`Universal-Commerce-Protocol/samples` Flower Shop)**: PASS (Go `rest.Client` & `proxy.NewRESTProxyHandler` end-to-end cart -> checkout -> order)",
			"- **Target 3 (`Universal-Commerce-Protocol/ucp-schema`)**: PASS (schema lint + golden vectors + captured live `ucpcheck.Server` responses)",
			"- **Target 4 (`google-agentic-commerce/AP2`)**: PASS (bidirectional SD-JWT + `kb+jwt` + receipts + UCP+AP2 `ap2.merchant_authorization` detached JWS)",
		)
	}
}

func runGoTest(ctx context.Context, t *testing.T, rootDir, dir string, args ...string) {
	t.Helper()
	cmdArgs := append([]string{"test"}, args...)
	cmd := exec.CommandContext(ctx, "go", cmdArgs...) // #nosec G204 -- fixed repo go test invocation
	cmd.Dir = dir
	cmd.Env = envWithGoWork(os.Environ(), filepath.Join(rootDir, "go.work"))
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go %v in %s failed: %v\n%s", cmdArgs, dir, err, out)
	}
	if testing.Verbose() && len(out) > 0 {
		t.Logf("[%s] %s", filepath.Base(dir), out)
	}
}

func envWithGoWork(baseEnv []string, goWorkPath string) []string {
	env := make([]string, 0, len(baseEnv)+1)
	for _, entry := range baseEnv {
		if strings.HasPrefix(entry, "GOWORK=") {
			continue
		}
		env = append(env, entry)
	}
	return append(env, "GOWORK="+goWorkPath)
}

func TestEnvWithGoWork(t *testing.T) {
	t.Parallel()
	const goWork = "/repo/go.work"

	t.Run("replaces inherited GOWORK=off", func(t *testing.T) {
		t.Parallel()
		in := []string{"FOO=bar", "GOWORK=off", "BAZ=qux", "GOWORK=other"}
		orig := slices.Clone(in)
		got := envWithGoWork(in, goWork)
		want := []string{"FOO=bar", "BAZ=qux", "GOWORK=" + goWork}
		if !slices.Equal(got, want) {
			t.Fatalf("envWithGoWork() = %v, want %v", got, want)
		}
		if !slices.Equal(in, orig) {
			t.Fatalf("envWithGoWork() mutated input: got %v, want %v", in, orig)
		}
	})

	t.Run("appends GOWORK when absent", func(t *testing.T) {
		t.Parallel()
		in := []string{"FOO=bar", "PATH=/bin"}
		orig := slices.Clone(in)
		got := envWithGoWork(in, goWork)
		want := []string{"FOO=bar", "PATH=/bin", "GOWORK=" + goWork}
		if !slices.Equal(got, want) {
			t.Fatalf("envWithGoWork() = %v, want %v", got, want)
		}
		if !slices.Equal(in, orig) {
			t.Fatalf("envWithGoWork() mutated input: got %v, want %v", in, orig)
		}
	})
}

func verifyHostUCPSchemaBinary(ctx context.Context, binPath, expectedVersion string) error {
	cmd := exec.CommandContext(ctx, binPath, "--version") // #nosec G204 -- explicit CONFORMANCE_UCP_SCHEMA_BIN path
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s --version failed: %w\n%s", binPath, err, strings.TrimSpace(string(out)))
	}
	got := strings.TrimSpace(string(out))
	if expectedVersion != "" && !strings.Contains(got, expectedVersion) {
		return fmt.Errorf("%s --version = %q, want version containing %q", binPath, got, expectedVersion)
	}
	return nil
}

func runHostUCPSchema(ctx context.Context, t *testing.T, binPath, label string, args ...string) {
	t.Helper()
	cmd := exec.CommandContext(ctx, binPath, args...) // #nosec G204 -- explicit CONFORMANCE_UCP_SCHEMA_BIN path
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%s (%s %v) failed: %v\n%s", label, binPath, args, err, strings.TrimSpace(string(out)))
	}
	if testing.Verbose() && len(out) > 0 {
		t.Logf("[%s] %s", label, strings.TrimSpace(string(out)))
	}
}

func TestVerifyHostUCPSchemaBinary(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	bin := filepath.Join(dir, "ucp-schema")
	script := "#!/bin/sh\necho 'ucp-schema 0.2.3'\n"
	if err := os.WriteFile(bin, []byte(script), 0o700); err != nil { // #nosec G306 -- executable test fixture
		t.Fatal(err)
	}

	if err := verifyHostUCPSchemaBinary(t.Context(), bin, "0.2.3"); err != nil {
		t.Fatalf("expected matching version to succeed, got: %v", err)
	}
	if err := verifyHostUCPSchemaBinary(t.Context(), bin, "9.9.9"); err == nil {
		t.Fatal("expected mismatched version to return error")
	}
}

func appendStepSummary(lines ...string) {
	summaryPath := os.Getenv("GITHUB_STEP_SUMMARY")
	if summaryPath == "" {
		return
	}
	f, err := os.OpenFile(summaryPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600) // #nosec G304 -- GitHub Actions env path
	if err != nil {
		return
	}
	defer func() { _ = f.Close() }()
	for _, line := range lines {
		_, _ = fmt.Fprintln(f, line)
	}
}
