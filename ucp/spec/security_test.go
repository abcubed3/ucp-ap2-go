package spec

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"
)

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func TestVerifyLockJSONSecurityCases(t *testing.T) {
	baseSchema := []byte(`{"type":"object"}`)
	ops := []byte(`{"version":"2026-08-25","operations":{}}`)
	baseSum := sha256Hex(baseSchema)
	opsSum := sha256Hex(ops)

	t.Run("tampered_operations_json", func(t *testing.T) {
		lock := fmt.Appendf(nil, `{"spec":"UCP","version":"2026-08-25","files":{"schemas/a.schema.json":{"sha256":%q},"operations.json":{"sha256":%q}}}`, baseSum, opsSum)
		reg := NewRegistry()
		err := reg.Register(Bundle{
			Version:        "2026-08-25",
			LockJSON:       lock,
			OperationsJSON: []byte(`{"version":"2026-08-25","operations":{"evil":{}}}`),
			Schemas:        map[string][]byte{"a": baseSchema},
		})
		if err == nil {
			t.Fatal("expected error for tampered operations.json")
		}
	})

	t.Run("extra_unverified_schema", func(t *testing.T) {
		lock := fmt.Appendf(nil, `{"spec":"UCP","version":"2026-08-25","files":{"schemas/a.schema.json":{"sha256":%q}}}`, baseSum)
		reg := NewRegistry()
		err := reg.Register(Bundle{
			Version:  "2026-08-25",
			LockJSON: lock,
			Schemas:  map[string][]byte{"a": baseSchema, "evil": baseSchema},
		})
		if err == nil {
			t.Fatal("expected error for extra unverified schema")
		}
	})

	t.Run("path_traversal_in_lock", func(t *testing.T) {
		lock := fmt.Appendf(nil, `{"spec":"UCP","version":"2026-08-25","files":{"schemas/../services/evil.json":{"sha256":%q}}}`, baseSum)
		reg := NewRegistry()
		err := reg.Register(Bundle{
			Version:  "2026-08-25",
			LockJSON: lock,
			Schemas:  map[string][]byte{"evil": baseSchema},
		})
		if err == nil {
			t.Fatal("expected error for path traversal in lock.json")
		}
	})

	t.Run("duplicate_keys_in_lock", func(t *testing.T) {
		lock := fmt.Appendf(nil, `{"spec":"UCP","version":"2026-08-25","files":{"schemas/a.schema.json":{"sha256":"%s"},"schemas/a.schema.json":{"sha256":"%s"}}}`, strings.Repeat("0", 64), baseSum)
		reg := NewRegistry()
		err := reg.Register(Bundle{
			Version:  "2026-08-25",
			LockJSON: lock,
			Schemas:  map[string][]byte{"a": baseSchema},
		})
		if err == nil {
			t.Fatal("expected error for duplicate keys in lock.json")
		}
	})
}

func TestOpenRPCDiamondDAGExpansionDoS(t *testing.T) {
	var sb strings.Builder
	sb.WriteString(`{"openrpc":"1.3.2","info":{"title":"t","version":"1"},"methods":[{"name":"boom","params":[{"name":"x","schema":{"$ref":"#/components/schemas/S0"}}]}],"components":{"schemas":{`)
	const levels = 25
	for i := range levels {
		if i > 0 {
			sb.WriteByte(',')
		}
		fmt.Fprintf(&sb, `"S%d":{"type":"object","properties":{"a":{"$ref":"#/components/schemas/S%d"},"b":{"$ref":"#/components/schemas/S%d"}}}`, i, i+1, i+1)
	}
	fmt.Fprintf(&sb, `,"S%d":{"type":"string"}}}}`, levels)
	_, err := parseOpenRPCDocument("2026-08-25", "shopping/mcp.openrpc.json", []byte(sb.String()))
	if err == nil {
		t.Fatal("expected expansion budget error for diamond DAG")
	}
}
