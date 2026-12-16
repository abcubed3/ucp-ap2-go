package payment

import (
	"bytes"
	"strings"

	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
)

// MatchedPaymentHandler pairs a negotiated reverse-domain payment handler name
// with its declared [schema.PaymentHandlerEntry].
type MatchedPaymentHandler struct {
	Name  string
	Entry schema.PaymentHandlerEntry
}

// NegotiatePaymentHandlers returns the merchant's advertised payment handler
// entries that match supportedHandlerNames, ordered according to the merchant
// profile's ucp.map_order["payment_handlers"] via OrderedPaymentHandlerNames
// (falling back to lexicographical ordering for unordered names).
func NegotiatePaymentHandlers(merchantProfile *discovery.Profile, supportedHandlerNames []string) []schema.PaymentHandlerEntry {
	matched := NegotiatePaymentHandlersDetailed(merchantProfile, supportedHandlerNames)
	if len(matched) == 0 {
		return nil
	}
	out := make([]schema.PaymentHandlerEntry, len(matched))
	for i, m := range matched {
		out[i] = m.Entry
	}
	return out
}

// NegotiatePaymentHandlersDetailed returns matching merchant payment handlers
// with their reverse-domain handler names preserved in ucp.map_order priority.
func NegotiatePaymentHandlersDetailed(merchantProfile *discovery.Profile, supportedHandlerNames []string) []MatchedPaymentHandler {
	if merchantProfile == nil || len(merchantProfile.UCP.PaymentHandlers) == 0 || len(supportedHandlerNames) == 0 {
		return nil
	}
	orderedNames := merchantProfile.UCP.OrderedPaymentHandlerNames()
	return filterOrderedPaymentHandlers(orderedNames, merchantProfile.UCP.PaymentHandlers, supportedHandlerNames)
}

// NegotiateSessionPaymentHandlers returns matching payment handlers from a
// negotiated [schema.UCPMeta] envelope in map_order priority.
func NegotiateSessionPaymentHandlers(meta *schema.UCPMeta, supportedHandlerNames []string) []schema.PaymentHandlerEntry {
	if meta == nil || len(meta.PaymentHandlers) == 0 || len(supportedHandlerNames) == 0 {
		return nil
	}
	matched := filterOrderedPaymentHandlers(meta.OrderedPaymentHandlerNames(), meta.PaymentHandlers, supportedHandlerNames)
	if len(matched) == 0 {
		return nil
	}
	out := make([]schema.PaymentHandlerEntry, len(matched))
	for i, m := range matched {
		out[i] = m.Entry
	}
	return out
}

// ToPaymentHandlerRefs converts matched profile payment handlers into
// checkout-level [schema.PaymentHandlerRef] entries.
func ToPaymentHandlerRefs(matched []MatchedPaymentHandler) []schema.PaymentHandlerRef {
	if len(matched) == 0 {
		return nil
	}
	out := make([]schema.PaymentHandlerRef, len(matched))
	for i, m := range matched {
		out[i] = schema.PaymentHandlerRef{
			ID:      m.Entry.ID,
			Name:    m.Name,
			Version: m.Entry.Version,
			Config:  bytes.Clone(m.Entry.Config),
		}
	}
	return out
}

func filterOrderedPaymentHandlers(
	orderedNames []string,
	handlers map[string][]schema.PaymentHandlerEntry,
	supportedHandlerNames []string,
) []MatchedPaymentHandler {
	supported := make(map[string]struct{}, len(supportedHandlerNames))
	for _, name := range supportedHandlerNames {
		trimmed := strings.TrimSpace(name)
		if trimmed != "" {
			supported[trimmed] = struct{}{}
		}
	}
	if len(supported) == 0 {
		return nil
	}

	var matched []MatchedPaymentHandler
	for _, name := range orderedNames {
		if _, ok := supported[name]; !ok {
			continue
		}
		for _, entry := range handlers[name] {
			cp := entry
			cp.Config = bytes.Clone(entry.Config)
			matched = append(matched, MatchedPaymentHandler{
				Name:  name,
				Entry: cp,
			})
		}
	}
	return matched
}
