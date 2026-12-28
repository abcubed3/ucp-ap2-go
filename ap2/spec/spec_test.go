package spec_test

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io/fs"
	"slices"
	"testing"
	"testing/fstest"

	"github.com/abcubed3/ucp-ap2-go/ap2/spec"
)

func TestDefaultRegistryAndSchemas(t *testing.T) {
	t.Parallel()

	reg, err := spec.DefaultRegistry()
	if err != nil {
		t.Fatalf("DefaultRegistry(): %v", err)
	}

	expected := []string{
		spec.SchemaCheckoutMandate,
		spec.SchemaCheckoutReceipt,
		spec.SchemaOpenCheckoutMandate,
		spec.SchemaOpenPaymentMandate,
		spec.SchemaPaymentMandate,
		spec.SchemaPaymentReceipt,
		spec.SchemaTypeAmount,
		spec.SchemaTypeItem,
		spec.SchemaTypeJWK,
		spec.SchemaTypeMerchant,
		spec.SchemaTypePaymentInstrument,
		spec.SchemaTypePISP,
		spec.SchemaTypeReceiptStatus,
	}
	slices.Sort(expected)

	gotNames := reg.Names()
	if !slices.Equal(gotNames, expected) {
		t.Fatalf("Names() =\n  %v\nwant:\n  %v", gotNames, expected)
	}

	for _, name := range expected {
		raw, err := reg.Schema(name)
		if err != nil || len(raw) == 0 {
			t.Fatalf("Schema(%q) = (%d bytes, %v)", name, len(raw), err)
		}
		id, err := reg.SchemaID(name)
		if err != nil || id == "" {
			t.Fatalf("SchemaID(%q) = (%q, %v)", name, id, err)
		}
	}

	if _, err := reg.Schema("nonexistent.json"); !errors.Is(err, spec.ErrSchemaNotFound) {
		t.Fatalf("expected ErrSchemaNotFound, got %v", err)
	}
}

func TestLoadFromFSRejectsTamperingAndMissingEntries(t *testing.T) {
	t.Parallel()

	reg, err := spec.Load()
	if err != nil {
		t.Fatalf("Load(): %v", err)
	}

	buildMemFS := func() fstest.MapFS {
		m := make(fstest.MapFS)
		lock := reg.Lock()
		for _, name := range reg.Names() {
			b, _ := reg.Schema(name)
			m["schemas/"+name] = &fstest.MapFile{Data: b}
		}
		for rel := range lock.Files {
			if len(rel) > len("vectors/") && rel[:len("vectors/")] == "vectors/" {
				m[rel] = &fstest.MapFile{Data: []byte(`{}`)}
			}
		}
		return m
	}

	// Valid minimal FS (with schemas + vectors matching lock.json) loads cleanly.
	validFS := buildMemFS()
	validFS["lock.json"] = &fstest.MapFile{Data: mustMinimalLockWithVectors(t, reg, validFS)}
	loaded, err := spec.LoadFromFS(validFS)
	if err != nil {
		t.Fatalf("valid LoadFromFS: %v", err)
	}
	// Names() must return a defensive copy.
	names := loaded.Names()
	origFirst := names[0]
	names[0] = "mutated"
	if got := loaded.Names()[0]; got != origFirst {
		t.Fatalf("Names() leaked internal slice: got %q, want %q", got, origFirst)
	}

	// Missing lock.json fails closed.
	if _, err := spec.LoadFromFS(buildMemFS()); !errors.Is(err, spec.ErrLockMismatch) {
		t.Fatalf("missing lock.json: got %v, want ErrLockMismatch", err)
	}

	// Duplicate JSON key in lock.json fails closed.
	dupLock := buildMemFS()
	dupLock["lock.json"] = &fstest.MapFile{Data: []byte(`{"spec":"AP2","version":"v0.2","files":{"a":{"sha256":"00"},"a":{"sha256":"11"}}}`)}
	if _, err := spec.LoadFromFS(dupLock); !errors.Is(err, spec.ErrLockMismatch) {
		t.Fatalf("duplicate key lock.json: got %v, want ErrLockMismatch", err)
	}

	// Tampered schema bytes fail lock verification.
	tampered := buildMemFS()
	tampered["lock.json"] = &fstest.MapFile{Data: mustMinimalLockWithVectors(t, reg, tampered)}
	orig := tampered["schemas/"+spec.SchemaCheckoutMandate].Data
	tampered["schemas/"+spec.SchemaCheckoutMandate] = &fstest.MapFile{Data: append(slices.Clone(orig), ' ')}
	if _, err := spec.LoadFromFS(tampered); !errors.Is(err, spec.ErrLockMismatch) {
		t.Fatalf("tampered schema: got %v, want ErrLockMismatch", err)
	}

	// Missing file referenced by lock.json fails closed.
	missingFile := buildMemFS()
	missingFile["lock.json"] = &fstest.MapFile{Data: mustMinimalLockWithVectors(t, reg, missingFile)}
	delete(missingFile, "schemas/"+spec.SchemaPaymentReceipt)
	if _, err := spec.LoadFromFS(missingFile); !errors.Is(err, spec.ErrLockMismatch) {
		t.Fatalf("missing schema file: got %v, want ErrLockMismatch", err)
	}

	// Unlisted file present under schemas/ fails closed.
	extraFile := buildMemFS()
	extraFile["lock.json"] = &fstest.MapFile{Data: mustMinimalLockWithVectors(t, reg, extraFile)}
	extraFile["schemas/rogue.json"] = &fstest.MapFile{Data: []byte(`{}`)}
	if _, err := spec.LoadFromFS(extraFile); !errors.Is(err, spec.ErrLockMismatch) {
		t.Fatalf("unlisted schema file: got %v, want ErrLockMismatch", err)
	}

	// Non-object schema JSON fails closed even with matching lockfile hash.
	nonObj := buildMemFS()
	nonObj["schemas/"+spec.SchemaCheckoutMandate] = &fstest.MapFile{Data: []byte(`[]`)}
	nonObj["lock.json"] = &fstest.MapFile{Data: mustMinimalLockWithVectors(t, reg, nonObj)}
	if _, err := spec.LoadFromFS(nonObj); !errors.Is(err, spec.ErrLockMismatch) {
		t.Fatalf("non-object schema: got %v, want ErrLockMismatch", err)
	}
}

func mustMinimalLockWithVectors(t *testing.T, reg *spec.Registry, fsys fstest.MapFS) []byte {
	t.Helper()
	_ = reg
	var out = `{"spec":"AP2","version":"v0.2","files":{`
	first := true
	keys := make([]string, 0, len(fsys))
	for k := range fsys {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, rel := range keys {
		if rel == "lock.json" {
			continue
		}
		sum := sha256.Sum256(fsys[rel].Data)
		if !first {
			out += ","
		}
		first = false
		out += `"` + rel + `":{"sha256":"` + hex.EncodeToString(sum[:]) + `"}`
	}
	out += `}}`
	return []byte(out)
}

var _ fs.FS = (fstest.MapFS)(nil)
