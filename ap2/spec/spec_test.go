package spec_test

import (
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
		for _, name := range reg.Names() {
			b, _ := reg.Schema(name)
			m["schemas/"+name] = &fstest.MapFile{Data: b}
		}
		return m
	}

	// Missing lock.json fails closed.
	if _, err := spec.LoadFromFS(buildMemFS()); !errors.Is(err, spec.ErrLockMismatch) {
		t.Fatalf("missing lock.json: got %v, want ErrLockMismatch", err)
	}

	// Tampered schema bytes fail lock verification.
	tampered := buildMemFS()
	tampered["lock.json"] = &fstest.MapFile{Data: mustMinimalLock(t, reg)}
	orig := tampered["schemas/"+spec.SchemaCheckoutMandate].Data
	tampered["schemas/"+spec.SchemaCheckoutMandate] = &fstest.MapFile{Data: append(slices.Clone(orig), ' ')}
	if _, err := spec.LoadFromFS(tampered); !errors.Is(err, spec.ErrLockMismatch) {
		t.Fatalf("tampered schema: got %v, want ErrLockMismatch", err)
	}

	// Missing file referenced by lock.json fails closed.
	missingFile := buildMemFS()
	missingFile["lock.json"] = &fstest.MapFile{Data: mustMinimalLock(t, reg)}
	delete(missingFile, "schemas/"+spec.SchemaPaymentReceipt)
	if _, err := spec.LoadFromFS(missingFile); !errors.Is(err, spec.ErrLockMismatch) {
		t.Fatalf("missing schema file: got %v, want ErrLockMismatch", err)
	}

	// Unlisted file present under schemas/ fails closed.
	extraFile := buildMemFS()
	extraFile["lock.json"] = &fstest.MapFile{Data: mustMinimalLock(t, reg)}
	extraFile["schemas/rogue.json"] = &fstest.MapFile{Data: []byte(`{}`)}
	if _, err := spec.LoadFromFS(extraFile); !errors.Is(err, spec.ErrLockMismatch) {
		t.Fatalf("unlisted schema file: got %v, want ErrLockMismatch", err)
	}
}

func mustMinimalLock(t *testing.T, reg *spec.Registry) []byte {
	t.Helper()
	lock := reg.Lock()
	var out = `{"spec":"AP2","version":"v0.2","files":{`
	first := true
	for _, name := range reg.Names() {
		rel := "schemas/" + name
		entry := lock.Files[rel]
		if !first {
			out += ","
		}
		first = false
		out += `"` + rel + `":{"sha256":"` + entry.SHA256 + `"}`
	}
	out += `}}`
	return []byte(out)
}

var _ fs.FS = (fstest.MapFS)(nil)
