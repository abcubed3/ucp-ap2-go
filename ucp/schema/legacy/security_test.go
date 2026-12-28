package legacy

import (
	"bytes"
	"encoding/json"
	"testing"
)

func TestSecurityLegacyDuplicateKeysAndEncKeyFilter(t *testing.T) {
	rawDup := []byte(`{"id":"chk_1","id":"chk_2","ucp":{"version":"2026-08-25"}}`)
	if _, err := downconvertPayload(Version20260408, rawDup); err == nil {
		t.Fatal("downconvertPayload accepted duplicate top-level keys")
	}

	rawProfile := []byte(`{
		"ucp":{"version":"2026-08-25"},
		"keys":[
			{"kty":"EC","crv":"P-256","kid":"k1","use":"enc","x":"a","y":"b"},
			{"kty":"EC","crv":"P-256","kid":"k2","use":"sig","x":"c","y":"d"}
		]
	}`)
	down, err := downconvertPayload(Version20260111, rawProfile)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(down, []byte(`"use":"enc"`)) {
		t.Fatalf("2026-01-11 downconvert leaked enc key into signing_keys: %s", down)
	}

	// mergeSigningKeysIntoKeys must not drop a sig key that shares a kid with an enc key.
	merged, changed, err := mergeSigningKeysIntoKeys(
		json.RawMessage(`[{"kid":"k1","use":"enc"}]`),
		json.RawMessage(`[{"kid":"k1","use":"sig"}]`),
	)
	if err != nil || !changed || !bytes.Contains(merged, []byte(`"sig"`)) {
		t.Fatalf("mergeSigningKeysIntoKeys dropped sig key: changed=%v err=%v out=%s", changed, err, merged)
	}
}
