// Package telemetry defines zero-dependency observability hooks for UCP
// discovery, capability negotiation, transport calls, and order webhooks.
package telemetry

import (
	"context"
	"time"
)

// DiscoveryEvent records a /.well-known/ucp profile discovery attempt.
type DiscoveryEvent struct {
	BaseURL     string
	CacheHit    bool
	Revalidated bool
	StatusCode  int
	Duration    time.Duration
	Err         error
}

// NegotiateEvent records a server-selects capability and extension negotiation.
type NegotiateEvent struct {
	MerchantURL        string
	AgentProfile       string
	ActiveCapabilities []string
	ActiveExtensions   []string
	AP2Locked          bool
	Duration           time.Duration
	Err                error
}

// TransportEvent records a REST or MCP commerce operation call.
type TransportEvent struct {
	Role               string
	Transport          string
	Operation          string
	StatusCode         int
	RecoverableDecline bool
	DeclineCode        string
	Duration           time.Duration
	Err                error
}

// WebhookEvent records an outbound or inbound order lifecycle webhook event.
type WebhookEvent struct {
	Direction  string
	EventID    string
	EventType  string
	Attempt    int
	StatusCode int
	Duration   time.Duration
	Err        error
}

// Hook receives read-only telemetry notifications from UCP subsystems.
type Hook interface {
	OnDiscovery(ctx context.Context, ev DiscoveryEvent)
	OnNegotiate(ctx context.Context, ev NegotiateEvent)
	OnTransportCall(ctx context.Context, ev TransportEvent)
	OnWebhook(ctx context.Context, ev WebhookEvent)
}

// NopHook is a zero-allocation no-op implementation of [Hook].
type NopHook struct{}

// OnDiscovery implements [Hook].
func (NopHook) OnDiscovery(context.Context, DiscoveryEvent) {}

// OnNegotiate implements [Hook].
func (NopHook) OnNegotiate(context.Context, NegotiateEvent) {}

// OnTransportCall implements [Hook].
func (NopHook) OnTransportCall(context.Context, TransportEvent) {}

// OnWebhook implements [Hook].
func (NopHook) OnWebhook(context.Context, WebhookEvent) {}

var defaultNop Hook = NopHook{}

// Nop returns a shared zero-allocation no-op [Hook].
func Nop() Hook {
	return defaultNop
}

// Safe returns h if non-nil, or a shared zero-allocation no-op [Hook] otherwise.
func Safe(h Hook) Hook {
	if h == nil {
		return defaultNop
	}
	return h
}
