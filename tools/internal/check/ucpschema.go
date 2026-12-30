package check

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/abcubed3/ucp-ap2-go/tools/internal/repoctx"
)

// UCPSchemaOptions configures RunUCPSchema.
type UCPSchemaOptions struct {
	PrintVersion bool
}

var vectorSchemaMap = []struct {
	field  string
	schema string
}{
	{"discovery_profile", "profile.schema.json"},
	{"catalog_item", "catalog.schema.json"},
	{"cart", "cart.schema.json"},
	{"checkout_with_ap2", "checkout.schema.json"},
	{"discount_extension", "discount.schema.json"},
	{"loyalty_extension", "loyalty.schema.json"},
	{"recoverable_decline", "error.schema.json"},
}

// ReadUCPSchemaVersion reads targets.ucp_schema.spec_version from conformance/upstream-lock.json.
func ReadUCPSchemaVersion(root string) (string, error) {
	lockPath := filepath.Join(root, "conformance", "upstream-lock.json")
	data, err := os.ReadFile(lockPath) //nolint:gosec // repo-relative path
	if err != nil {
		return "", fmt.Errorf("upstream lockfile not found at %s: %w", lockPath, err)
	}
	var doc struct {
		Targets struct {
			UCPSchema struct {
				SpecVersion string `json:"spec_version"`
			} `json:"ucp_schema"`
		} `json:"targets"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return "", fmt.Errorf("parse %s: %w", lockPath, err)
	}
	ver := strings.TrimSpace(doc.Targets.UCPSchema.SpecVersion)
	if ver == "" {
		return "", fmt.Errorf("missing targets.ucp_schema.spec_version in %s", lockPath)
	}
	return ver, nil
}

// RunUCPSchema lints UCP JSON schemas with ucp-schema (when installed or INSTALL_UCP_SCHEMA=1),
// validates committed golden vectors, and runs pure-Go schema tests.
func RunUCPSchema(ctx context.Context, root string, opts UCPSchemaOptions) error {
	schemaVer := strings.TrimSpace(os.Getenv("UCP_SCHEMA_VERSION"))
	if schemaVer == "" {
		var err error
		schemaVer, err = ReadUCPSchemaVersion(root)
		if err != nil {
			return err
		}
	}
	if opts.PrintVersion {
		fmt.Println(schemaVer)
		return nil
	}

	ucpSpecVer := strings.TrimSpace(os.Getenv("UCP_SPEC_VERSION"))
	if ucpSpecVer == "" {
		ucpSpecVer = "2026-08-25"
	}
	lintDirs, err := schemaLintDirs(root, ucpSpecVer)
	if err != nil {
		return err
	}
	schemasDir := lintDirs[0]
	vectorsFile := filepath.Join(root, "ucp", "testdata", "vectors", "ucp_checkout_vectors.json")

	if _, err := os.Stat(vectorsFile); err != nil {
		return fmt.Errorf("golden vectors file not found at %s", vectorsFile)
	}

	runGoChecks := func() error {
		fmt.Println("=== Running pure-Go directional schema, composition, and golden vector checks ===")
		if err := repoctx.Run(ctx, root, nil, "go", "test", "-v", "-run", "^TestResolveDirectional|^TestComposeDirectional", "./ucp/internal/schematest"); err != nil {
			return err
		}
		if err := repoctx.Run(ctx, root, nil, "go", "test", "-v", "-run", "^TestDefaultRegistry|^TestValidate", "./ucp/spec"); err != nil {
			return err
		}
		return repoctx.Run(ctx, root, nil, "go", "test", "-v", "-run", "^TestGoldenUCPCheckoutVectors$", "./ucp")
	}

	cliPath, err := exec.LookPath("ucp-schema")
	if err != nil {
		switch {
		case os.Getenv("INSTALL_UCP_SCHEMA") == "1":
			if _, cargoErr := exec.LookPath("cargo"); cargoErr != nil {
				return fmt.Errorf("cargo is required to install ucp-schema@%s", schemaVer)
			}
			fmt.Printf("=== Installing pinned ucp-schema v%s via cargo ===\n", schemaVer)
			if err := repoctx.Run(ctx, root, nil, "cargo", "install", "--locked", "ucp-schema", "--version", schemaVer); err != nil {
				return err
			}
			cliPath = "ucp-schema"
		case os.Getenv("SKIP_UCP_SCHEMA") == "1":
			fmt.Println("NOTICE: ucp-schema CLI not found and SKIP_UCP_SCHEMA=1 set — running pure-Go schema checks only.")
			return runGoChecks()
		default:
			return fmt.Errorf("ucp-schema CLI not found in PATH\nInstall pinned release with: cargo install --locked ucp-schema --version %s\nOr set INSTALL_UCP_SCHEMA=1 (or SKIP_UCP_SCHEMA=1 locally for Go-only checks)", schemaVer)
		}
	}

	for _, dir := range lintDirs {
		fmt.Printf("=== Linting %s with ucp-schema ===\n", dir)
		if err := repoctx.Run(ctx, root, nil, cliPath, "lint", dir); err != nil {
			return err
		}
	}

	workDir, err := os.MkdirTemp("", "ucp-schema-vectors-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(workDir) }()

	fmt.Printf("=== Extracting golden vectors from %s ===\n", vectorsFile)
	extracted, err := extractGoldenVectors(vectorsFile, workDir)
	if err != nil {
		return err
	}

	fmt.Println("=== Validating committed golden vectors with ucp-schema ===")
	for _, item := range extracted {
		fmt.Printf("  -> validating %s against %s\n", item.field, item.schema)
		if err := repoctx.Run(ctx, root, nil, cliPath, "validate", item.payloadPath, "--schema", filepath.Join(schemasDir, item.schema), "--response", "--op", "read"); err != nil {
			return err
		}
	}

	if err := runGoChecks(); err != nil {
		return err
	}
	fmt.Println("OK: ucp-schema lint, golden vector validation, and pure-Go checks passed.")
	return nil
}

func schemaLintDirs(root, ucpSpecVer string) ([]string, error) {
	dirs := []string{
		filepath.Join(root, "ucp", "spec", ucpSpecVer, "schemas"),
		filepath.Join(root, "ucp", "spec", "draft", "schemas"),
	}
	for _, dir := range dirs {
		if info, err := os.Stat(dir); err != nil || !info.IsDir() { //nolint:gosec // repo-relative spec dir
			return nil, fmt.Errorf("UCP schemas directory not found at %s", dir)
		}
	}
	return dirs, nil
}

type extractedVector struct {
	field       string
	schema      string
	payloadPath string
}

func extractGoldenVectors(vectorsFile, outDir string) ([]extractedVector, error) {
	data, err := os.ReadFile(vectorsFile) //nolint:gosec // repo-relative path
	if err != nil {
		return nil, err
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	out := make([]extractedVector, 0, len(vectorSchemaMap))
	for _, m := range vectorSchemaMap {
		raw, ok := doc[m.field]
		if !ok {
			return nil, fmt.Errorf("missing vector field %q in %s", m.field, vectorsFile)
		}
		var pretty map[string]any
		if err := json.Unmarshal(raw, &pretty); err != nil {
			var v any
			if err2 := json.Unmarshal(raw, &v); err2 != nil {
				return nil, errors.Join(err, err2)
			}
			formatted, err3 := json.MarshalIndent(v, "", "  ")
			if err3 != nil {
				return nil, err3
			}
			formatted = append(formatted, '\n')
			raw = formatted
		} else {
			formatted, err3 := json.MarshalIndent(pretty, "", "  ")
			if err3 != nil {
				return nil, err3
			}
			formatted = append(formatted, '\n')
			raw = formatted
		}
		payloadPath := filepath.Join(outDir, m.field+".json")
		if err := os.WriteFile(payloadPath, raw, 0o600); err != nil { //nolint:gosec // temp dir path
			return nil, err
		}
		out = append(out, extractedVector{
			field:       m.field,
			schema:      m.schema,
			payloadPath: payloadPath,
		})
	}
	return out, nil
}
