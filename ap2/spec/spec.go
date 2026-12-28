package spec

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"path"
	"slices"
	"sync"

	"embed"

	"github.com/abcubed3/ucp-ap2-go/ap2/jcs"
)

// Official AP2 v0.2 embedded schema names relative to schemas/.
const (
	SchemaCheckoutMandate     = "checkout_mandate.json"
	SchemaOpenCheckoutMandate = "open_checkout_mandate.json"
	SchemaPaymentMandate      = "payment_mandate.json"
	SchemaOpenPaymentMandate  = "open_payment_mandate.json"
	SchemaCheckoutReceipt     = "checkout_receipt.json"
	SchemaPaymentReceipt      = "payment_receipt.json"

	SchemaTypeAmount            = "types/amount.json"
	SchemaTypeItem              = "types/item.json"
	SchemaTypeJWK               = "types/jwk.json"
	SchemaTypeMerchant          = "types/merchant.json"
	SchemaTypePaymentInstrument = "types/payment_instrument.json"
	SchemaTypePISP              = "types/pisp.json"
	SchemaTypeReceiptStatus     = "types/receipt_status.json"
)

var (
	// ErrLockMismatch indicates an embedded schema or vector failed lock.json verification.
	ErrLockMismatch = errors.New("spec: lockfile integrity verification failed")
	// ErrSchemaNotFound indicates an unknown schema name was requested from Registry.
	ErrSchemaNotFound = errors.New("spec: schema not found")
)

//go:embed lock.json schemas/*.json schemas/types/*.json vectors/*.json
var embeddedFS embed.FS

// LockFileEntry records the expected SHA-256 hex digest of an embedded spec file.
type LockFileEntry struct {
	SHA256 string `json:"sha256"`
}

// LockFile models `ap2/spec/lock.json`.
type LockFile struct {
	Spec      string                   `json:"spec"`
	Version   string                   `json:"version"`
	SourceURL string                   `json:"source_url"`
	Files     map[string]LockFileEntry `json:"files"`
}

// Registry provides verified, read-only access to the embedded AP2 v0.2 schemas.
type Registry struct {
	lock    LockFile
	schemas map[string][]byte
	ids     map[string]string
	names   []string
}

var (
	defaultOnce sync.Once
	defaultReg  *Registry
	defaultErr  error
)

// DefaultRegistry returns the cached embedded AP2 v0.2 [Registry], verified
// against `lock.json` on first load.
func DefaultRegistry() (*Registry, error) {
	defaultOnce.Do(func() {
		defaultReg, defaultErr = Load()
	})
	return defaultReg, defaultErr
}

// Load loads and verifies the embedded AP2 v0.2 schema [Registry].
func Load() (*Registry, error) {
	return LoadFromFS(embeddedFS)
}

// LoadFromFS loads and verifies `lock.json` and all embedded schemas from fsys.
func LoadFromFS(fsys fs.FS) (*Registry, error) {
	if fsys == nil {
		return nil, fmt.Errorf("%w: nil filesystem", ErrLockMismatch)
	}
	lockRaw, err := fs.ReadFile(fsys, "lock.json")
	if err != nil {
		return nil, fmt.Errorf("%w: reading lock.json: %w", ErrLockMismatch, err)
	}
	if _, err := jcs.Canonicalize(lockRaw); err != nil {
		return nil, fmt.Errorf("%w: invalid lock.json: %w", ErrLockMismatch, err)
	}
	var lock LockFile
	if err := json.Unmarshal(lockRaw, &lock); err != nil {
		return nil, fmt.Errorf("%w: decoding lock.json: %w", ErrLockMismatch, err)
	}
	if len(lock.Files) == 0 {
		return nil, fmt.Errorf("%w: lock.json contains no entries", ErrLockMismatch)
	}

	// Verify every file under schemas/ and vectors/ is present in lock.json
	// and every entry in lock.json matches its actual SHA-256 digest.
	actualFiles := make(map[string][]byte)
	for _, root := range []string{"schemas", "vectors"} {
		err := fs.WalkDir(fsys, root, func(p string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if d.IsDir() {
				return nil
			}
			b, err := fs.ReadFile(fsys, p)
			if err != nil {
				return err
			}
			actualFiles[path.Clean(p)] = b
			return nil
		})
		if err != nil {
			return nil, fmt.Errorf("%w: walking %s: %w", ErrLockMismatch, root, err)
		}
	}

	for relPath := range actualFiles {
		if _, ok := lock.Files[relPath]; !ok {
			return nil, fmt.Errorf("%w: file %q missing from lock.json", ErrLockMismatch, relPath)
		}
	}

	schemas := make(map[string][]byte, len(lock.Files))
	ids := make(map[string]string, len(lock.Files))
	names := make([]string, 0, len(lock.Files))
	for _, relPath := range slices.Sorted(maps.Keys(lock.Files)) {
		entry := lock.Files[relPath]
		raw, ok := actualFiles[relPath]
		if !ok {
			return nil, fmt.Errorf("%w: lock.json entry %q missing from filesystem", ErrLockMismatch, relPath)
		}
		sum := sha256.Sum256(raw)
		actualHex := hex.EncodeToString(sum[:])
		if len(entry.SHA256) != len(actualHex) || subtle.ConstantTimeCompare([]byte(actualHex), []byte(entry.SHA256)) != 1 {
			return nil, fmt.Errorf("%w: sha256 mismatch for %q (got %s, want %s)", ErrLockMismatch, relPath, actualHex, entry.SHA256)
		}

		if len(relPath) > len("schemas/") && relPath[:len("schemas/")] == "schemas/" {
			shortName := relPath[len("schemas/"):]
			trimmed := bytes.TrimSpace(raw)
			if len(trimmed) == 0 || trimmed[0] != '{' {
				return nil, fmt.Errorf("%w: invalid JSON object in %q", ErrLockMismatch, relPath)
			}
			var meta struct {
				ID string `json:"$id"`
			}
			if err := json.Unmarshal(trimmed, &meta); err != nil {
				return nil, fmt.Errorf("%w: invalid JSON in %q: %w", ErrLockMismatch, relPath, err)
			}
			schemas[shortName] = raw
			ids[shortName] = meta.ID
			names = append(names, shortName)
		}
	}

	return &Registry{
		lock:    lock,
		schemas: schemas,
		ids:     ids,
		names:   names,
	}, nil
}

// Lock returns a copy of the verified [LockFile] metadata.
func (r *Registry) Lock() LockFile {
	if r == nil {
		return LockFile{}
	}
	cp := r.lock
	cp.Files = maps.Clone(r.lock.Files)
	return cp
}

// Schema returns a defensive copy of the raw JSON bytes for schema name
// (e.g., [SchemaCheckoutMandate] or [SchemaTypeAmount]).
func (r *Registry) Schema(name string) ([]byte, error) {
	if r == nil {
		return nil, ErrSchemaNotFound
	}
	raw, ok := r.schemas[name]
	if !ok {
		return nil, fmt.Errorf("%w: %q", ErrSchemaNotFound, name)
	}
	return slices.Clone(raw), nil
}

// Names returns all embedded schema names sorted lexicographically.
func (r *Registry) Names() []string {
	if r == nil {
		return nil
	}
	return slices.Clone(r.names)
}

// SchemaID returns the `$id` URI of schema name.
func (r *Registry) SchemaID(name string) (string, error) {
	if r == nil {
		return "", ErrSchemaNotFound
	}
	id, ok := r.ids[name]
	if !ok {
		return "", fmt.Errorf("%w: %q", ErrSchemaNotFound, name)
	}
	return id, nil
}
