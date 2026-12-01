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

//go:embed 2026-08-25/lock.json 2026-08-25/schemas/*.schema.json
var embeddedSpecs embed.FS

// BuiltinVersion20260825 is the embedded UCP 2026-08-25 specification version.
const BuiltinVersion20260825 = "2026-08-25"

const (
	opSearchCatalog     = "search_catalog"
	opLookupCatalogItem = "lookup_catalog_item"
	opSearchLocations   = "search_locations"
	opLookupLocation    = "lookup_location"
	opCreateCart        = "create_cart"
	opGetCart           = "get_cart"
	opUpdateCart        = "update_cart"
	opCancelCart        = "cancel_cart"
	opCreateCheckout    = "create_checkout"
	opGetCheckout       = "get_checkout"
	opUpdateCheckout    = "update_checkout"
	opCompleteCheckout  = "complete_checkout"
	opCancelCheckout    = "cancel_checkout"
)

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

// Bundle contains a versioned UCP specification lockfile and JSON Schema set.
type Bundle struct {
	Version  string
	LockJSON []byte
	Schemas  map[string][]byte // keyed by stem, e.g. "checkout", "cart", "catalog"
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

type compiledBundle struct {
	version string
	schemas map[string]*schematest.Schema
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

// DefaultRegistry returns the shared registry pre-loaded with embedded UCP
// specification snapshots (currently "2026-08-25").
func DefaultRegistry() *Registry {
	defaultRegOnce.Do(func() {
		reg := NewRegistry()
		bundle, err := loadEmbeddedBundle(BuiltinVersion20260825)
		if err != nil {
			panic(fmt.Sprintf("spec: loading embedded bundle %s: %v", BuiltinVersion20260825, err))
		}
		if err := reg.Register(bundle); err != nil {
			panic(fmt.Sprintf("spec: registering embedded bundle %s: %v", BuiltinVersion20260825, err))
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

func loadEmbeddedBundle(version string) (Bundle, error) {
	lockBytes, err := fs.ReadFile(embeddedSpecs, path.Join(version, "lock.json"))
	if err != nil {
		return Bundle{}, err
	}
	schemasDir := path.Join(version, "schemas")
	entries, err := fs.ReadDir(embeddedSpecs, schemasDir)
	if err != nil {
		return Bundle{}, err
	}
	schemas := make(map[string][]byte, len(entries))
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".schema.json") {
			continue
		}
		raw, err := fs.ReadFile(embeddedSpecs, path.Join(schemasDir, entry.Name()))
		if err != nil {
			return Bundle{}, err
		}
		stem := strings.TrimSuffix(entry.Name(), ".schema.json")
		schemas[stem] = raw
	}
	return Bundle{
		Version:  version,
		LockJSON: lockBytes,
		Schemas:  schemas,
	}, nil
}

// Register validates lockfile SHA-256 digests (when LockJSON is provided),
// compiles all Draft 2020-12 schema documents in bundle, and registers them
// under bundle.Version.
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

	compiled := make(map[string]*schematest.Schema, len(bundle.Schemas))
	for _, stem := range slices.Sorted(maps.Keys(bundle.Schemas)) {
		cleanStem := strings.TrimSpace(stem)
		if cleanStem == "" {
			return fmt.Errorf("spec: bundle %q contains empty schema stem", version)
		}
		s, err := schematest.Compile(bundle.Schemas[stem])
		if err != nil {
			return fmt.Errorf("spec: compiling %s schema %q: %w", version, cleanStem, err)
		}
		compiled[cleanStem] = s
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	if r.bundles == nil {
		r.bundles = make(map[string]*compiledBundle)
	}
	r.bundles[version] = &compiledBundle{
		version: version,
		schemas: compiled,
	}
	return nil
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
		s, ok := b.schemas[stem]
		if !ok {
			return fmt.Errorf("spec: unknown schema %q for version %q", stem, b.version)
		}
		return s.ValidateDefJSON(defName, raw)
	}
	if strings.Contains(schemaRef, "#") {
		return fmt.Errorf("spec: unsupported schema pointer %q", schemaRef)
	}
	s, ok := b.schemas[schemaRef]
	if !ok {
		return fmt.Errorf("spec: unknown schema %q for version %q", schemaRef, b.version)
	}
	return s.ValidateJSON(raw)
}

// ValidateOperationRequest validates a raw request payload for the named UCP
// operation against the schemas registered for version.
func (r *Registry) ValidateOperationRequest(version, op string, raw []byte) error {
	b, err := r.lookupBundle(version)
	if err != nil {
		return err
	}
	trimmedEmpty := len(bytes.TrimSpace(raw)) == 0
	switch op {
	case opSearchCatalog:
		if trimmedEmpty {
			return nil
		}
		return validateBundlePayload(b, "catalog#/$defs/CatalogSearchRequest", raw)
	case opSearchLocations:
		if trimmedEmpty {
			return nil
		}
		return validateBundlePayload(b, "location#/$defs/LocationSearchRequest", raw)
	case opLookupCatalogItem, opLookupLocation, opGetCart, opCancelCart, opGetCheckout, opCancelCheckout:
		if trimmedEmpty {
			return nil
		}
		return idOnlySchema.ValidateJSON(raw)
	case opCreateCart:
		return validateBundlePayload(b, "cart#/$defs/CreateCartRequest", raw)
	case opUpdateCart:
		return validateBundlePayload(b, "cart#/$defs/UpdateCartRequest", raw)
	case opCreateCheckout:
		return validateBundlePayload(b, "checkout#/$defs/CreateCheckoutRequest", raw)
	case opUpdateCheckout:
		return validateBundlePayload(b, "checkout#/$defs/UpdateCheckoutRequest", raw)
	case opCompleteCheckout:
		if trimmedEmpty {
			return nil
		}
		return validateBundlePayload(b, "checkout#/$defs/CompleteCheckoutRequest", raw)
	default:
		return fmt.Errorf("spec: unknown operation %q", op)
	}
}

// ValidateOperationResponse validates a raw response payload for the named UCP
// operation against the schemas registered for version.
func (r *Registry) ValidateOperationResponse(version, op string, raw []byte) error {
	b, err := r.lookupBundle(version)
	if err != nil {
		return err
	}
	switch op {
	case opSearchCatalog:
		return validateBundlePayload(b, "catalog#/$defs/CatalogSearchResponse", raw)
	case opLookupCatalogItem:
		return validateBundlePayload(b, "catalog", raw)
	case opSearchLocations:
		return validateBundlePayload(b, "location#/$defs/LocationSearchResponse", raw)
	case opLookupLocation:
		return validateBundlePayload(b, "location", raw)
	case opCreateCart, opGetCart, opUpdateCart:
		return validateBundlePayload(b, "cart", raw)
	case opCancelCart:
		if len(bytes.TrimSpace(raw)) == 0 {
			return nil
		}
		return validateBundlePayload(b, "cart", raw)
	case opGetCheckout, opCancelCheckout:
		return validateBundlePayload(b, "checkout", raw)
	case opCreateCheckout, opUpdateCheckout, opCompleteCheckout:
		chkErr := validateBundlePayload(b, "checkout", raw)
		if chkErr == nil {
			return nil
		}
		errSchemaErr := validateBundlePayload(b, "error", raw)
		if errSchemaErr == nil {
			return nil
		}
		if looksLikeRecoverableError(raw) {
			return errSchemaErr
		}
		return chkErr
	default:
		return fmt.Errorf("spec: unknown operation %q", op)
	}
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
