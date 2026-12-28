// Package spec embeds versioned Universal Commerce Protocol (UCP) JSON Schema
// snapshots and provides a concurrency-safe multi-version registry for
// validating raw wire payloads and UCP operations.
package spec

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"path"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/abcubed3/ucp-ap2-go/ucp/internal/schematest"
)

//go:embed [0-9]* draft
var embeddedSpecs embed.FS

// BuiltinVersion20260825 is the embedded UCP 2026-08-25 specification version.
const BuiltinVersion20260825 = "2026-08-25"

// BuiltinVersionDraft is the opt-in embedded UCP draft specification bundle
// containing industry vertical draft schemas (such as dev.ucp.food.* and
// dev.ucp.lodging.*).
const BuiltinVersionDraft = "draft"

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
// operation bindings manifest, JSON Schema set, and optional service manifests
// (such as services/shopping/mcp.openrpc.json).
type Bundle struct {
	Version        string
	LockJSON       []byte
	OperationsJSON []byte
	Schemas        map[string][]byte // keyed by stem, e.g. "checkout", "cart", "catalog"
	Services       map[string][]byte // keyed by relative path under services/, e.g. "shopping/mcp.openrpc.json"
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

type extensionBinding struct {
	Schema     string   `json:"schema"`
	Property   string   `json:"property,omitempty"`
	Properties []string `json:"properties,omitempty"`
	Operations []string `json:"operations,omitempty"`
}

type operationsManifest struct {
	Version      string                      `json:"version"`
	Operations   map[string]operationBinding `json:"operations"`
	Extensions   map[string]extensionBinding `json:"extensions,omitempty"`
	Capabilities map[string]extensionBinding `json:"capabilities,omitempty"`
}

type compiledBundle struct {
	version      string
	bundle       *schematest.Bundle
	operations   map[string]operationBinding
	extensions   map[string]extensionBinding
	openRPCTools map[string][]OpenRPCTool
}

// Registry stores compiled UCP specification bundles keyed by version and
// validates wire payloads and operation requests/responses concurrently.
type Registry struct {
	mu       sync.RWMutex
	bundles  map[string]*compiledBundle
	cache    *compositionCache
	hasDraft atomic.Bool
}

var (
	defaultRegOnce sync.Once
	defaultReg     *Registry
)

// RegistryOption configures [NewRegistry].
type RegistryOption func(*registryConfig)

type registryConfig struct {
	loadEmbedded bool
	includeDraft bool
}

// WithIncludeDraft configures [NewRegistry] to preload embedded UCP
// specification bundles and controls whether the opt-in "draft" bundle
// ([BuiltinVersionDraft]) is loaded alongside stable dated releases.
func WithIncludeDraft(include bool) RegistryOption {
	return func(c *registryConfig) {
		c.loadEmbedded = true
		c.includeDraft = include
	}
}

// DefaultRegistry returns the shared registry pre-loaded with all stable
// embedded UCP specification version directories discovered under this package.
// Draft schemas are excluded by default; use [NewRegistry]([WithIncludeDraft](true))
// to opt into [BuiltinVersionDraft].
func DefaultRegistry() *Registry {
	defaultRegOnce.Do(func() {
		defaultReg = NewRegistry(WithIncludeDraft(false))
	})
	return defaultReg
}

// NewRegistry creates a specification registry. With no options it returns an
// empty registry; pass [WithIncludeDraft] to preload embedded specification
// bundles with optional draft vertical support.
func NewRegistry(opts ...RegistryOption) *Registry {
	var cfg registryConfig
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	reg := &Registry{
		bundles: make(map[string]*compiledBundle),
		cache:   newCompositionCache(defaultCompositionCacheCapacity),
	}
	if cfg.loadEmbedded {
		if err := loadEmbeddedIntoRegistry(reg, cfg.includeDraft); err != nil {
			panic(err.Error())
		}
	}
	return reg
}

func loadEmbeddedIntoRegistry(reg *Registry, includeDraft bool) error {
	versions, err := discoverEmbeddedVersions(embeddedSpecs, includeDraft)
	if err != nil {
		return fmt.Errorf("spec: discovering embedded bundles: %w", err)
	}
	for _, ver := range versions {
		bundle, err := loadEmbeddedBundle(embeddedSpecs, ver)
		if err != nil {
			return fmt.Errorf("spec: loading embedded bundle %s: %w", ver, err)
		}
		if err := reg.Register(bundle); err != nil {
			return fmt.Errorf("spec: registering embedded bundle %s: %w", ver, err)
		}
	}
	return nil
}

// LoadEmbeddedBundle loads the raw embedded [Bundle] for version (including
// [BuiltinVersionDraft]) without registering it.
func LoadEmbeddedBundle(version string) (Bundle, error) {
	clean := strings.TrimSpace(version)
	if clean == "" || strings.Contains(clean, "/") || strings.Contains(clean, "..") {
		return Bundle{}, fmt.Errorf("spec: invalid embedded bundle version %q", version)
	}
	return loadEmbeddedBundle(embeddedSpecs, clean)
}

func (r *Registry) compositionCache() *compositionCache {
	r.mu.RLock()
	c := r.cache
	r.mu.RUnlock()
	if c != nil {
		return c
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.cache == nil {
		r.cache = newCompositionCache(defaultCompositionCacheCapacity)
	}
	return r.cache
}

// SupportedVersions returns a sorted copy of the UCP versions registered in
// the default registry.
func SupportedVersions() []string {
	return DefaultRegistry().SupportedVersions()
}

func discoverEmbeddedVersions(fsys fs.FS, includeDraft bool) ([]string, error) {
	entries, err := fs.ReadDir(fsys, ".")
	if err != nil {
		return nil, err
	}
	var versions []string
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		if !includeDraft && entry.Name() == BuiltinVersionDraft {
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
		if d.IsDir() || !strings.HasSuffix(d.Name(), ".json") {
			return nil
		}
		raw, err := fs.ReadFile(fsys, p)
		if err != nil {
			return err
		}
		rel := strings.TrimPrefix(p, schemasDir+"/")
		stem := schemaStemFromRel(rel)
		schemas[stem] = raw
		return nil
	})
	if err != nil {
		return Bundle{}, err
	}

	var services map[string][]byte
	servicesDir := path.Join(version, "services")
	if info, statErr := fs.Stat(fsys, servicesDir); statErr == nil && info.IsDir() {
		services = make(map[string][]byte)
		err = fs.WalkDir(fsys, servicesDir, func(p string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if d.IsDir() || !strings.HasSuffix(d.Name(), ".json") {
				return nil
			}
			raw, err := fs.ReadFile(fsys, p)
			if err != nil {
				return err
			}
			rel := strings.TrimPrefix(p, servicesDir+"/")
			services[rel] = raw
			return nil
		})
		if err != nil {
			return Bundle{}, err
		}
	} else if statErr != nil && !errors.Is(statErr, fs.ErrNotExist) {
		return Bundle{}, statErr
	}

	return Bundle{
		Version:        version,
		LockJSON:       lockBytes,
		OperationsJSON: opsBytes,
		Schemas:        schemas,
		Services:       services,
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
		if err := verifyLockJSON(version, bundle.LockJSON, bundle.OperationsJSON, bundle.Schemas, bundle.Services); err != nil {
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
	var exts map[string]extensionBinding
	if len(bytes.TrimSpace(bundle.OperationsJSON)) > 0 {
		parsedOps, parsedExts, err := parseOperationsManifest(version, bundle.OperationsJSON)
		if err != nil {
			return err
		}
		for _, extID := range slices.Sorted(maps.Keys(parsedExts)) {
			ext := parsedExts[extID]
			if ext.Schema == "" {
				continue
			}
			docRef, _, _ := strings.Cut(ext.Schema, "#")
			if _, ok := compiled.LookupSchema(docRef); !ok {
				return fmt.Errorf("spec: %s operations.json extension %q references unknown schema %q", version, extID, ext.Schema)
			}
		}
		ops = parsedOps
		exts = parsedExts
	}

	openRPCTools, err := parseBundleOpenRPCTools(version, bundle.Services)
	if err != nil {
		return err
	}

	r.mu.Lock()
	if r.bundles == nil {
		r.bundles = make(map[string]*compiledBundle)
	}
	if r.cache == nil {
		r.cache = newCompositionCache(defaultCompositionCacheCapacity)
	}
	r.bundles[version] = &compiledBundle{
		version:      version,
		bundle:       compiled,
		operations:   ops,
		extensions:   exts,
		openRPCTools: openRPCTools,
	}
	if version == BuiltinVersionDraft {
		r.hasDraft.Store(len(exts) > 0)
	}
	cache := r.cache
	r.mu.Unlock()
	cache.purgeVersion(version)
	return nil
}

func parseOperationsManifest(version string, raw []byte) (map[string]operationBinding, map[string]extensionBinding, error) {
	var manifest operationsManifest
	if err := json.Unmarshal(raw, &manifest); err != nil {
		return nil, nil, fmt.Errorf("spec: parsing %s operations.json: %w", version, err)
	}
	if manifest.Version != "" && manifest.Version != version {
		return nil, nil, fmt.Errorf("spec: operations.json version %q does not match bundle version %q", manifest.Version, version)
	}
	out := make(map[string]operationBinding, len(manifest.Operations))
	for _, opName := range slices.Sorted(maps.Keys(manifest.Operations)) {
		cleanOp := strings.TrimSpace(opName)
		if cleanOp == "" {
			return nil, nil, fmt.Errorf("spec: %s operations.json contains empty operation name", version)
		}
		out[cleanOp] = manifest.Operations[opName]
	}
	exts := make(map[string]extensionBinding, len(manifest.Capabilities)+len(manifest.Extensions))
	for _, id := range slices.Sorted(maps.Keys(manifest.Capabilities)) {
		cleanID := strings.TrimSpace(id)
		if cleanID == "" {
			return nil, nil, fmt.Errorf("spec: %s operations.json contains empty capability id", version)
		}
		exts[cleanID] = manifest.Capabilities[id]
	}
	for _, id := range slices.Sorted(maps.Keys(manifest.Extensions)) {
		cleanID := strings.TrimSpace(id)
		if cleanID == "" {
			return nil, nil, fmt.Errorf("spec: %s operations.json contains empty extension id", version)
		}
		exts[cleanID] = manifest.Extensions[id]
	}
	return out, exts, nil
}

func isSchemaLockPath(relPath string) bool {
	return strings.HasPrefix(relPath, "schemas/") && strings.HasSuffix(relPath, ".json")
}

func isServiceLockPath(relPath string) bool {
	return strings.HasPrefix(relPath, "services/") && strings.HasSuffix(relPath, ".json")
}

func schemaStemFromRel(rel string) string {
	clean := path.Clean(strings.TrimPrefix(rel, "./"))
	if strings.HasSuffix(clean, ".schema.json") {
		return strings.TrimSuffix(clean, ".schema.json")
	}
	return strings.TrimSuffix(clean, ".json")
}

func verifyLockDigest(relPath string, raw []byte, wantRaw string) error {
	want := strings.ToLower(strings.TrimSpace(wantRaw))
	if want == "" {
		return fmt.Errorf("spec: lock.json missing sha256 for %q", relPath)
	}
	if len(want) != 64 {
		return fmt.Errorf("spec: lock.json invalid sha256 length for %q", relPath)
	}
	if _, err := hex.DecodeString(want); err != nil {
		return fmt.Errorf("spec: lock.json invalid sha256 hex for %q", relPath)
	}
	sum := sha256.Sum256(raw)
	got := hex.EncodeToString(sum[:])
	if subtle.ConstantTimeCompare([]byte(got), []byte(want)) != 1 {
		return fmt.Errorf("spec: sha256 mismatch for %s: got %s, want %s", relPath, got, want)
	}
	return nil
}

func isSafeLockRelPath(relPath string) bool {
	if relPath == "" || strings.HasPrefix(relPath, "/") || strings.Contains(relPath, "\\") {
		return false
	}
	if path.Clean(relPath) != relPath {
		return false
	}
	for seg := range strings.SplitSeq(relPath, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
	}
	return true
}

func verifyLockJSON(version string, lockBytes, opsBytes []byte, schemas, services map[string][]byte) error {
	var lock lockFile
	if err := jsonv2.Unmarshal(lockBytes, &lock); err != nil {
		return fmt.Errorf("spec: parsing %s lock.json: %w", version, err)
	}
	if lock.Spec != "" && lock.Spec != "UCP" {
		return fmt.Errorf("spec: lock.json spec = %q, want %q", lock.Spec, "UCP")
	}
	if lock.Version != "" && lock.Version != version {
		return fmt.Errorf("spec: lock.json version %q does not match bundle version %q", lock.Version, version)
	}
	verifiedSchemas := make(map[string]struct{}, len(schemas))
	verifiedServices := make(map[string]struct{}, len(services))
	schemaEntries := 0
	for _, relPath := range slices.Sorted(maps.Keys(lock.Files)) {
		if !isSafeLockRelPath(relPath) {
			return fmt.Errorf("spec: lock.json contains unsafe path %q", relPath)
		}
		switch {
		case relPath == "operations.json":
			if len(bytes.TrimSpace(opsBytes)) == 0 {
				return fmt.Errorf("spec: lock.json references missing operations.json")
			}
			if err := verifyLockDigest(relPath, opsBytes, lock.Files[relPath].SHA256); err != nil {
				return err
			}
		case isSchemaLockPath(relPath):
			schemaEntries++
			rel := strings.TrimPrefix(relPath, "schemas/")
			stem := schemaStemFromRel(rel)
			matchedKey := ""
			var raw []byte
			var ok bool
			if raw, ok = schemas[stem]; ok {
				matchedKey = stem
			} else if raw, ok = schemas[rel]; ok {
				matchedKey = rel
			} else if raw, ok = schemas[relPath]; ok {
				matchedKey = relPath
			}
			if !ok {
				return fmt.Errorf("spec: lock.json references missing schema %q", relPath)
			}
			if err := verifyLockDigest(relPath, raw, lock.Files[relPath].SHA256); err != nil {
				return err
			}
			verifiedSchemas[matchedKey] = struct{}{}
		case isServiceLockPath(relPath):
			rel := strings.TrimPrefix(relPath, "services/")
			matchedKey := ""
			var raw []byte
			var ok bool
			if raw, ok = services[rel]; ok {
				matchedKey = rel
			} else if raw, ok = services[relPath]; ok {
				matchedKey = relPath
			}
			if !ok {
				return fmt.Errorf("spec: lock.json references missing service manifest %q", relPath)
			}
			if err := verifyLockDigest(relPath, raw, lock.Files[relPath].SHA256); err != nil {
				return err
			}
			verifiedServices[matchedKey] = struct{}{}
		default:
			return fmt.Errorf("spec: lock.json contains unrecognized path %q", relPath)
		}
	}
	if schemaEntries == 0 {
		return fmt.Errorf("spec: %s lock.json contains no schemas/*.json entries", version)
	}
	for _, k := range slices.Sorted(maps.Keys(schemas)) {
		if _, ok := verifiedSchemas[k]; !ok {
			return fmt.Errorf("spec: bundle contains unverified schema %q missing from lock.json", k)
		}
	}
	for _, k := range slices.Sorted(maps.Keys(services)) {
		if _, ok := verifiedServices[k]; !ok {
			return fmt.Errorf("spec: bundle contains unverified service manifest %q missing from lock.json", k)
		}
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
		s, ok := b.bundle.LookupSchema(stem)
		if !ok {
			return fmt.Errorf("spec: unknown schema %q for version %q", stem, b.version)
		}
		return s.ValidateDefJSON(defName, raw)
	}
	if stem, frag, hasHash := strings.Cut(schemaRef, "#"); hasHash {
		if !strings.HasPrefix(frag, "/") {
			return fmt.Errorf("spec: unsupported schema pointer %q", schemaRef)
		}
		s, ok := b.bundle.LookupSchema(stem)
		if !ok {
			return fmt.Errorf("spec: unknown schema %q for version %q", stem, b.version)
		}
		return s.ValidatePointerJSON("#"+frag, raw)
	}
	s, ok := b.bundle.LookupSchema(schemaRef)
	if !ok {
		return fmt.Errorf("spec: unknown schema %q for version %q", schemaRef, b.version)
	}
	return s.ValidateJSON(raw)
}

// ValidateOperationRequest validates a raw request payload for the named UCP
// operation against the declarative operation bindings registered for version.
func (r *Registry) ValidateOperationRequest(version, op string, raw []byte) error {
	return r.ValidateSessionOperationRequest(version, op, nil, raw)
}

// ValidateOperationResponse validates a raw response payload for the named UCP
// operation against the declarative operation bindings registered for version.
func (r *Registry) ValidateOperationResponse(version, op string, raw []byte) error {
	return r.ValidateSessionOperationResponse(version, op, nil, raw)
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
