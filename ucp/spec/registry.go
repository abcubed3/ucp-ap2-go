// Package spec embeds versioned Universal Commerce Protocol (UCP) JSON Schema
// snapshots and provides a concurrency-safe multi-version registry for
// validating raw wire payloads and UCP operations.
package spec

import (
	"bytes"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"path"
	"slices"
	"strings"
	"sync"

	"github.com/abcubed3/ucp-ap2-go/ucp/internal/schematest"
)

//go:embed [0-9]*
var embeddedSpecs embed.FS

// BuiltinVersion20260825 is the embedded UCP 2026-08-25 specification version.
const BuiltinVersion20260825 = "2026-08-25"

var idOnlySchema = mustCompileIDOnlySchema()

func mustCompileIDOnlySchema() *schematest.Schema {
	s, err := schematest.Compile([]byte(`{
		"type": "object",
		"additionalProperties": false,
		"properties": {
			"id": { "type": "string", "minLength": 1 }
		}
	}`))
	if err != nil {
		panic(fmt.Sprintf("spec: compiling id-only schema: %v", err))
	}
	return s
}

// Bundle contains a versioned UCP specification lockfile, optional declarative
// operation bindings manifest, and JSON Schema set.
type Bundle struct {
	Version        string
	LockJSON       []byte
	OperationsJSON []byte
	Schemas        map[string][]byte // keyed by stem, e.g. "checkout", "cart", "catalog"
}

type lockFile struct {
	Spec       string `json:"spec"`
	Version    string `json:"version"`
	Repository string `json:"repository"`
	Ref        string `json:"ref"`
	Files      map[string]struct {
		SHA256 string `json:"sha256"`
	} `json:"files"`
}

type operationPayloadBinding struct {
	Schema      string `json:"schema,omitempty"`
	ErrorSchema string `json:"error_schema,omitempty"`
	IDOnly      bool   `json:"id_only,omitempty"`
	AllowEmpty  bool   `json:"allow_empty,omitempty"`
}

type operationBinding struct {
	Request  operationPayloadBinding `json:"request"`
	Response operationPayloadBinding `json:"response"`
}

type operationsManifest struct {
	Version    string                      `json:"version"`
	Operations map[string]operationBinding `json:"operations"`
}

type compiledBundle struct {
	version    string
	bundle     *schematest.Bundle
	operations map[string]operationBinding
}

// Registry stores compiled UCP specification bundles keyed by version and
// validates wire payloads and operation requests/responses concurrently.
type Registry struct {
	mu      sync.RWMutex
	bundles map[string]*compiledBundle
}

var (
	defaultRegOnce sync.Once
	defaultReg     *Registry
)

// DefaultRegistry returns the shared registry pre-loaded with all embedded UCP
// specification version directories discovered under this package.
func DefaultRegistry() *Registry {
	defaultRegOnce.Do(func() {
		reg := NewRegistry()
		versions, err := discoverEmbeddedVersions(embeddedSpecs)
		if err != nil {
			panic(fmt.Sprintf("spec: discovering embedded bundles: %v", err))
		}
		for _, ver := range versions {
			bundle, err := loadEmbeddedBundle(embeddedSpecs, ver)
			if err != nil {
				panic(fmt.Sprintf("spec: loading embedded bundle %s: %v", ver, err))
			}
			if err := reg.Register(bundle); err != nil {
				panic(fmt.Sprintf("spec: registering embedded bundle %s: %v", ver, err))
			}
		}
		defaultReg = reg
	})
	return defaultReg
}

// NewRegistry creates an empty specification registry.
func NewRegistry() *Registry {
	return &Registry{
		bundles: make(map[string]*compiledBundle),
	}
}

// SupportedVersions returns a sorted copy of the UCP versions registered in
// the default registry.
func SupportedVersions() []string {
	return DefaultRegistry().SupportedVersions()
}

func discoverEmbeddedVersions(fsys fs.FS) ([]string, error) {
	entries, err := fs.ReadDir(fsys, ".")
	if err != nil {
		return nil, err
	}
	var versions []string
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		lockPath := path.Join(entry.Name(), "lock.json")
		if _, err := fs.Stat(fsys, lockPath); err != nil {
			continue
		}
		versions = append(versions, entry.Name())
	}
	slices.Sort(versions)
	if len(versions) == 0 {
		return nil, errors.New("no embedded specification version directories found")
	}
	return versions, nil
}

func loadEmbeddedBundle(fsys fs.FS, version string) (Bundle, error) {
	lockBytes, err := fs.ReadFile(fsys, path.Join(version, "lock.json"))
	if err != nil {
		return Bundle{}, err
	}
	var opsBytes []byte
	if rawOps, err := fs.ReadFile(fsys, path.Join(version, "operations.json")); err == nil {
		opsBytes = rawOps
	} else if !errors.Is(err, fs.ErrNotExist) {
		return Bundle{}, err
	}

	schemasDir := path.Join(version, "schemas")
	schemas := make(map[string][]byte)
	err = fs.WalkDir(fsys, schemasDir, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() || !strings.HasSuffix(d.Name(), ".schema.json") {
			return nil
		}
		raw, err := fs.ReadFile(fsys, p)
		if err != nil {
			return err
		}
		rel := strings.TrimPrefix(p, schemasDir+"/")
		stem := strings.TrimSuffix(rel, ".schema.json")
		schemas[stem] = raw
		return nil
	})
	if err != nil {
		return Bundle{}, err
	}
	return Bundle{
		Version:        version,
		LockJSON:       lockBytes,
		OperationsJSON: opsBytes,
		Schemas:        schemas,
	}, nil
}

// Register validates lockfile SHA-256 digests (when LockJSON is provided),
// compiles all Draft 2020-12 schema documents in bundle as a multi-document
// bundle, parses declarative operation bindings (when OperationsJSON is
// provided), and registers them under bundle.Version.
func (r *Registry) Register(bundle Bundle) error {
	if r == nil {
		return errors.New("spec: nil registry")
	}
	version := strings.TrimSpace(bundle.Version)
	if version == "" {
		return errors.New("spec: bundle version is required")
	}
	if len(bundle.Schemas) == 0 {
		return fmt.Errorf("spec: bundle %q contains no schemas", version)
	}

	if len(bundle.LockJSON) > 0 {
		if err := verifyLockJSON(version, bundle.LockJSON, bundle.Schemas); err != nil {
			return err
		}
	}

	cleanSchemas := make(map[string][]byte, len(bundle.Schemas))
	for _, stem := range slices.Sorted(maps.Keys(bundle.Schemas)) {
		cleanStem := strings.TrimSpace(stem)
		if cleanStem == "" {
			return fmt.Errorf("spec: bundle %q contains empty schema stem", version)
		}
		cleanSchemas[cleanStem] = bundle.Schemas[stem]
	}

	compiled, err := schematest.CompileBundle(cleanSchemas)
	if err != nil {
		return fmt.Errorf("spec: compiling %s schema bundle: %w", version, err)
	}

	var ops map[string]operationBinding
	if len(bytes.TrimSpace(bundle.OperationsJSON)) > 0 {
		parsedOps, err := parseOperationsManifest(version, bundle.OperationsJSON)
		if err != nil {
			return err
		}
		ops = parsedOps
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	if r.bundles == nil {
		r.bundles = make(map[string]*compiledBundle)
	}
	r.bundles[version] = &compiledBundle{
		version:    version,
		bundle:     compiled,
		operations: ops,
	}
	return nil
}

func parseOperationsManifest(version string, raw []byte) (map[string]operationBinding, error) {
	var manifest operationsManifest
	if err := json.Unmarshal(raw, &manifest); err != nil {
		return nil, fmt.Errorf("spec: parsing %s operations.json: %w", version, err)
	}
	if manifest.Version != "" && manifest.Version != version {
		return nil, fmt.Errorf("spec: operations.json version %q does not match bundle version %q", manifest.Version, version)
	}
	out := make(map[string]operationBinding, len(manifest.Operations))
	for _, opName := range slices.Sorted(maps.Keys(manifest.Operations)) {
		cleanOp := strings.TrimSpace(opName)
		if cleanOp == "" {
			return nil, fmt.Errorf("spec: %s operations.json contains empty operation name", version)
		}
		out[cleanOp] = manifest.Operations[opName]
	}
	return out, nil
}

func verifyLockJSON(version string, lockBytes []byte, schemas map[string][]byte) error {
	var lock lockFile
	if err := json.Unmarshal(lockBytes, &lock); err != nil {
		return fmt.Errorf("spec: parsing %s lock.json: %w", version, err)
	}
	if lock.Spec != "" && lock.Spec != "UCP" {
		return fmt.Errorf("spec: lock.json spec = %q, want %q", lock.Spec, "UCP")
	}
	if lock.Version != "" && lock.Version != version {
		return fmt.Errorf("spec: lock.json version %q does not match bundle version %q", lock.Version, version)
	}
	schemaEntries := 0
	for _, relPath := range slices.Sorted(maps.Keys(lock.Files)) {
		if !strings.HasPrefix(relPath, "schemas/") || !strings.HasSuffix(relPath, ".schema.json") {
			continue
		}
		schemaEntries++
		stem := strings.TrimSuffix(strings.TrimPrefix(relPath, "schemas/"), ".schema.json")
		raw, ok := schemas[stem]
		if !ok {
			return fmt.Errorf("spec: lock.json references missing schema %q", relPath)
		}
		want := strings.ToLower(strings.TrimSpace(lock.Files[relPath].SHA256))
		if want == "" {
			return fmt.Errorf("spec: lock.json missing sha256 for %q", relPath)
		}
		sum := sha256.Sum256(raw)
		if got := hex.EncodeToString(sum[:]); got != want {
			return fmt.Errorf("spec: sha256 mismatch for %s: got %s, want %s", relPath, got, want)
		}
	}
	if schemaEntries == 0 {
		return fmt.Errorf("spec: %s lock.json contains no schemas/*.schema.json entries", version)
	}
	return nil
}

// SupportedVersions returns a sorted slice of all registered UCP versions.
func (r *Registry) SupportedVersions() []string {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return slices.Sorted(maps.Keys(r.bundles))
}

func (r *Registry) lookupBundle(version string) (*compiledBundle, error) {
	if r == nil {
		return nil, errors.New("spec: nil registry")
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	b, ok := r.bundles[version]
	if !ok {
		return nil, fmt.Errorf("spec: unsupported version %q", version)
	}
	return b, nil
}

// ValidateWirePayload validates raw JSON against the schemaRef in the given
// UCP spec version. schemaRef may be a root stem (e.g. "checkout", "cart")
// or a JSON pointer to a definition (e.g. "checkout#/$defs/CreateCheckoutRequest").
func (r *Registry) ValidateWirePayload(version, schemaRef string, raw []byte) error {
	b, err := r.lookupBundle(version)
	if err != nil {
		return err
	}
	return validateBundlePayload(b, schemaRef, raw)
}

func validateBundlePayload(b *compiledBundle, schemaRef string, raw []byte) error {
	if stem, defName, hasDef := strings.Cut(schemaRef, "#/$defs/"); hasDef {
		if defName == "" {
			return fmt.Errorf("spec: empty $defs reference in %q", schemaRef)
		}
		s, ok := b.bundle.Schema(stem)
		if !ok {
			return fmt.Errorf("spec: unknown schema %q for version %q", stem, b.version)
		}
		return s.ValidateDefJSON(defName, raw)
	}
	if stem, frag, hasHash := strings.Cut(schemaRef, "#"); hasHash {
		if !strings.HasPrefix(frag, "/") {
			return fmt.Errorf("spec: unsupported schema pointer %q", schemaRef)
		}
		s, ok := b.bundle.Schema(stem)
		if !ok {
			return fmt.Errorf("spec: unknown schema %q for version %q", stem, b.version)
		}
		return s.ValidatePointerJSON("#"+frag, raw)
	}
	s, ok := b.bundle.Schema(schemaRef)
	if !ok {
		return fmt.Errorf("spec: unknown schema %q for version %q", schemaRef, b.version)
	}
	return s.ValidateJSON(raw)
}

// ValidateOperationRequest validates a raw request payload for the named UCP
// operation against the declarative operation bindings registered for version.
func (r *Registry) ValidateOperationRequest(version, op string, raw []byte) error {
	b, err := r.lookupBundle(version)
	if err != nil {
		return err
	}
	binding, ok := b.operations[op]
	if !ok {
		return fmt.Errorf("spec: unknown operation %q", op)
	}
	return validateBoundPayload(b, binding.Request, raw)
}

// ValidateOperationResponse validates a raw response payload for the named UCP
// operation against the declarative operation bindings registered for version.
func (r *Registry) ValidateOperationResponse(version, op string, raw []byte) error {
	b, err := r.lookupBundle(version)
	if err != nil {
		return err
	}
	binding, ok := b.operations[op]
	if !ok {
		return fmt.Errorf("spec: unknown operation %q", op)
	}
	return validateBoundPayload(b, binding.Response, raw)
}

func validateBoundPayload(b *compiledBundle, binding operationPayloadBinding, raw []byte) error {
	trimmedEmpty := len(bytes.TrimSpace(raw)) == 0
	if trimmedEmpty && binding.AllowEmpty {
		return nil
	}
	if binding.IDOnly {
		return idOnlySchema.ValidateJSON(raw)
	}
	if binding.Schema == "" {
		return errors.New("spec: operation binding missing schema reference")
	}
	primaryErr := validateBundlePayload(b, binding.Schema, raw)
	if primaryErr == nil {
		return nil
	}
	if binding.ErrorSchema != "" {
		errSchemaErr := validateBundlePayload(b, binding.ErrorSchema, raw)
		if errSchemaErr == nil {
			return nil
		}
		if looksLikeRecoverableError(raw) {
			return errSchemaErr
		}
	}
	return primaryErr
}

func looksLikeRecoverableError(raw []byte) bool {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil {
		return false
	}
	_, hasID := obj["id"]
	_, hasCode := obj["code"]
	_, hasSeverity := obj["severity"]
	return !hasID && (hasCode || hasSeverity)
}
