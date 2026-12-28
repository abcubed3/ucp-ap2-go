package negotiate

import (
	"errors"
	"testing"

	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
)

func TestSecurityEnforceSessionLockForMerchant(t *testing.T) {
	noAP2 := &NegotiatedSession{
		Version:       schema.SpecVersion,
		AP2Locked:     false,
		CapabilityMap: map[string]discovery.CapabilityEntry{schema.CapabilityCheckoutID: {Version: schema.SpecVersion}},
	}
	if err := EnforceSessionLockForMerchant(true, nil, false, noAP2); !errors.Is(err, ErrAP2SessionStateUnknown) {
		t.Fatalf("expected ErrAP2SessionStateUnknown when merchant supports AP2 and state unknown, got %v", err)
	}
	if err := EnforceSessionLockForMerchant(false, nil, false, noAP2); err != nil {
		t.Fatalf("unexpected error when merchant does not support AP2: %v", err)
	}
}

func TestSecurityRejectsNonSigningKeysAndVersionDowngrade(t *testing.T) {
	if isUsableSigningKey(discovery.SigningKey{Kty: "OKP", Crv: "X25519", X: "AAAA"}) {
		t.Fatal("X25519 must not be accepted as a signing key")
	}
	if isUsableSigningKey(discovery.SigningKey{Kty: "EC", Crv: "P-256", Alg: "ECDH-ES", X: "AAAA", Y: "BBBB"}) {
		t.Fatal("ECDH-ES key must not be accepted as a signing key")
	}
	if isUsableSigningKey(discovery.SigningKey{Kty: "EC", Crv: "P-256", Alg: "none", X: "AAAA", Y: "BBBB"}) {
		t.Fatal("alg=none key must not be accepted as a signing key")
	}

	srvNew := &discovery.Profile{}
	srvNew.UCP.Version = "2026-08-25"
	srvNew.UCP.Capabilities = map[string][]discovery.CapabilityEntry{
		schema.CapabilityCheckoutID: {{Version: "2026-08-25"}},
	}
	srvOld := &discovery.Profile{}
	srvOld.UCP.Version = "2026-01-11"
	srvOld.UCP.Capabilities = map[string][]discovery.CapabilityEntry{
		schema.CapabilityCheckoutID: {{Version: "2026-01-11"}},
	}
	agent := &discovery.Profile{}
	agent.UCP.Version = "2026-08-25"
	agent.UCP.Capabilities = map[string][]discovery.CapabilityEntry{
		schema.CapabilityCheckoutID: {{Version: "2026-08-25"}},
	}
	if _, err := IntersectMultiContext(t.Context(), []*discovery.Profile{srvNew, srvOld}, agent, WithRequestedVersion("2026-01-11")); !errors.Is(err, ErrVersionMismatch) {
		t.Fatalf("expected ErrVersionMismatch on unsupported requestedVersion downgrade, got %v", err)
	}
}

func TestSecurityDuplicateKeyCycleDetection(t *testing.T) {
	caps := map[string][]discovery.CapabilityEntry{
		"a": {
			{Version: "2026-08-25", Extends: []string{"b"}},
			{Version: "2026-08-25", Extends: nil}, // attempts to overwrite cycle edge
		},
		"b": {
			{Version: "2026-08-25", Extends: []string{"a"}},
		},
	}
	if err := detectCycles(caps); !errors.Is(err, ErrExtensionCycle) {
		t.Fatalf("expected ErrExtensionCycle on duplicate (name,version) cycle, got %v", err)
	}
}
