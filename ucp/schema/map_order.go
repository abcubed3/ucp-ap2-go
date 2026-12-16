package schema

import (
	"maps"
	"slices"
)

// OrderedMapKeys returns the keys of m in deterministic traversal order:
// keys present in preferredOrder are emitted first (honoring only the first
// occurrence and ignoring duplicates or keys absent from m), followed by any
// remaining keys in m sorted lexicographically.
func OrderedMapKeys[V any](m map[string]V, preferredOrder []string) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	seen := make(map[string]struct{}, len(m))
	for _, k := range preferredOrder {
		if _, dup := seen[k]; dup {
			continue
		}
		if _, ok := m[k]; !ok {
			continue
		}
		seen[k] = struct{}{}
		out = append(out, k)
	}
	if len(out) == len(m) {
		return out
	}
	rest := make([]string, 0, len(m)-len(out))
	for _, k := range slices.Sorted(maps.Keys(m)) {
		if _, ok := seen[k]; !ok {
			rest = append(rest, k)
		}
	}
	return append(out, rest...)
}

// OrderedServiceNames returns the service keys in m.Services ordered by
// m.MapOrder["services"] with remaining keys sorted lexicographically.
func (m ProfileUCPMeta) OrderedServiceNames() []string {
	return OrderedMapKeys(m.Services, m.MapOrder["services"])
}

// OrderedCapabilityNames returns the capability keys in m.Capabilities ordered by
// m.MapOrder["capabilities"] with remaining keys sorted lexicographically.
func (m ProfileUCPMeta) OrderedCapabilityNames() []string {
	return OrderedMapKeys(m.Capabilities, m.MapOrder["capabilities"])
}

// OrderedPaymentHandlerNames returns the payment handler keys in m.PaymentHandlers
// ordered by m.MapOrder["payment_handlers"] with remaining keys sorted lexicographically.
func (m ProfileUCPMeta) OrderedPaymentHandlerNames() []string {
	return OrderedMapKeys(m.PaymentHandlers, m.MapOrder["payment_handlers"])
}

// OrderedServiceNames returns the service keys in m.Services ordered by
// m.MapOrder["services"] with remaining keys sorted lexicographically.
func (m UCPMeta) OrderedServiceNames() []string {
	return OrderedMapKeys(m.Services, m.MapOrder["services"])
}

// OrderedCapabilityNames returns the capability keys in m.Capabilities ordered by
// m.MapOrder["capabilities"] with remaining keys sorted lexicographically.
func (m UCPMeta) OrderedCapabilityNames() []string {
	return OrderedMapKeys(m.Capabilities, m.MapOrder["capabilities"])
}

// OrderedPaymentHandlerNames returns the payment handler keys in m.PaymentHandlers
// ordered by m.MapOrder["payment_handlers"] with remaining keys sorted lexicographically.
func (m UCPMeta) OrderedPaymentHandlerNames() []string {
	return OrderedMapKeys(m.PaymentHandlers, m.MapOrder["payment_handlers"])
}
