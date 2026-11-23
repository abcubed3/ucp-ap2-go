// Package negotiate implements server-selects UCP capability intersection,
// cycle-checked multi-parent extension DAG resolution, and AP2 session security
// lock enforcement.
package negotiate

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/telemetry"
)

var (
	// ErrNilProfile indicates a missing merchant or agent profile.
	ErrNilProfile = errors.New("negotiate: nil profile")
	// ErrVersionMismatch indicates incompatible UCP protocol versions.
	ErrVersionMismatch = errors.New("negotiate: incompatible UCP version")
	// ErrExtensionCycle indicates a cyclic extends dependency in capability declarations.
	ErrExtensionCycle = errors.New("negotiate: cyclic extension dependency detected")
	// ErrAP2SessionLockViolation indicates an attempt to downgrade or drop dev.ucp.common.payment.ap2_mandate.
	ErrAP2SessionLockViolation = errors.New("negotiate: AP2 session security lock violation")
)

// NegotiatedSession captures the intersected capabilities and extensions for a
// merchant-agent interaction.
type NegotiatedSession struct {
	Version            string
	Capabilities       []discovery.Capability
	CapabilityMap      map[string]discovery.Capability
	ActiveCapabilities []string
	ActiveExtensions   []string
	AP2Locked          bool
	SessionID          string
}

// HasCapability reports whether capName is active in the negotiated session.
func (s *NegotiatedSession) HasCapability(capName string) bool {
	if s == nil {
		return false
	}
	_, ok := s.CapabilityMap[capName]
	return ok
}

// ActiveNames returns all active capability and extension names in sorted order.
func (s *NegotiatedSession) ActiveNames() []string {
	if s == nil || len(s.Capabilities) == 0 {
		return nil
	}
	names := make([]string, len(s.Capabilities))
	for i, c := range s.Capabilities {
		names[i] = c.Name
	}
	slices.Sort(names)
	return names
}

// ToUCPMeta converts the negotiated session into a wire [schema.UCPMeta] block.
func (s *NegotiatedSession) ToUCPMeta(sessionID string) *schema.UCPMeta {
	if s == nil {
		return nil
	}
	sid := sessionID
	if sid == "" {
		sid = s.SessionID
	}
	caps := make([]schema.CapabilityMeta, len(s.Capabilities))
	copy(caps, s.Capabilities)
	return &schema.UCPMeta{
		Version:      s.Version,
		SessionID:    sid,
		Capabilities: caps,
	}
}

// Option configures [IntersectContext].
type Option func(*config)

type config struct {
	hook         telemetry.Hook
	merchantURL  string
	agentProfile string
	clock        func() time.Time
}

// WithTelemetryHook attaches a [telemetry.Hook] to receive negotiation events.
func WithTelemetryHook(hook telemetry.Hook) Option {
	return func(c *config) { c.hook = telemetry.Safe(hook) }
}

// WithMerchantURL attaches the merchant URL for telemetry reporting.
func WithMerchantURL(u string) Option {
	return func(c *config) { c.merchantURL = u }
}

// WithAgentProfileURL attaches the agent profile URL for telemetry reporting.
func WithAgentProfileURL(u string) Option {
	return func(c *config) { c.agentProfile = u }
}

// WithClock overrides the clock used for telemetry duration measurement.
func WithClock(clock func() time.Time) Option {
	return func(c *config) {
		if clock != nil {
			c.clock = clock
		}
	}
}

// Intersect computes the server-selected capability and extension intersection
// between merchant and agent profiles.
func Intersect(merchant, agent *discovery.Profile) (*NegotiatedSession, error) {
	return IntersectContext(context.Background(), merchant, agent)
}

// IntersectContext computes the server-selected capability and extension
// intersection while emitting telemetry via any configured [telemetry.Hook].
func IntersectContext(ctx context.Context, merchant, agent *discovery.Profile, opts ...Option) (*NegotiatedSession, error) {
	cfg := config{
		hook:  telemetry.Nop(),
		clock: time.Now,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}

	start := cfg.clock()
	ev := telemetry.NegotiateEvent{
		MerchantURL:  cfg.merchantURL,
		AgentProfile: cfg.agentProfile,
	}
	defer func() {
		ev.Duration = cfg.clock().Sub(start)
		cfg.hook.OnNegotiate(ctx, ev)
	}()

	if merchant == nil || agent == nil {
		ev.Err = ErrNilProfile
		return nil, ErrNilProfile
	}
	if merchant.UCP.Version == "" || agent.UCP.Version == "" || merchant.UCP.Version != agent.UCP.Version {
		err := fmt.Errorf("%w: merchant=%q agent=%q", ErrVersionMismatch, merchant.UCP.Version, agent.UCP.Version)
		ev.Err = err
		return nil, err
	}

	if err := detectCycles(merchant.UCP.Capabilities); err != nil {
		ev.Err = err
		return nil, err
	}
	if err := detectCycles(agent.UCP.Capabilities); err != nil {
		ev.Err = err
		return nil, err
	}

	agentMap := make(map[string]discovery.Capability, len(agent.UCP.Capabilities))
	for _, ac := range agent.UCP.Capabilities {
		agentMap[ac.Name] = ac
	}

	candidates := make(map[string]discovery.Capability)
	for _, mc := range merchant.UCP.Capabilities {
		ac, ok := agentMap[mc.Name]
		if !ok || ac.Version != mc.Version {
			continue
		}
		candidates[mc.Name] = mc
	}

	// Prune any extension whose declared parents are not all active.
	active := make(map[string]discovery.Capability, len(candidates))
	for k, v := range candidates {
		active[k] = v
	}
	for {
		changed := false
		for name, c := range active {
			for _, parent := range c.Extends {
				if _, ok := active[parent]; !ok {
					delete(active, name)
					changed = true
					break
				}
			}
		}
		if !changed {
			break
		}
	}

	caps := make([]discovery.Capability, 0, len(active))
	var rootCaps []string
	var extCaps []string
	for _, c := range active {
		caps = append(caps, c)
		if len(c.Extends) == 0 {
			rootCaps = append(rootCaps, c.Name)
		} else {
			extCaps = append(extCaps, c.Name)
		}
	}
	slices.SortFunc(caps, func(a, b discovery.Capability) int {
		return strings.Compare(a.Name, b.Name)
	})
	slices.Sort(rootCaps)
	slices.Sort(extCaps)

	_, ap2Locked := active[schema.AP2MandateExtensionID]
	session := &NegotiatedSession{
		Version:            merchant.UCP.Version,
		Capabilities:       caps,
		CapabilityMap:      active,
		ActiveCapabilities: rootCaps,
		ActiveExtensions:   extCaps,
		AP2Locked:          ap2Locked,
	}

	ev.ActiveCapabilities = slices.Clone(rootCaps)
	ev.ActiveExtensions = slices.Clone(extCaps)
	ev.AP2Locked = ap2Locked
	return session, nil
}

func detectCycles(caps []discovery.Capability) error {
	graph := make(map[string][]string, len(caps))
	for _, c := range caps {
		graph[c.Name] = c.Extends
	}

	const (
		unvisited uint8 = 0
		visiting  uint8 = 1
		visited   uint8 = 2
	)
	state := make(map[string]uint8, len(caps))

	var dfs func(node string) error
	dfs = func(node string) error {
		switch state[node] {
		case visiting:
			return fmt.Errorf("%w: cycle involving %q", ErrExtensionCycle, node)
		case visited:
			return nil
		}
		state[node] = visiting
		for _, parent := range graph[node] {
			if err := dfs(parent); err != nil {
				return err
			}
		}
		state[node] = visited
		return nil
	}

	for _, c := range caps {
		if state[c.Name] == unvisited {
			if err := dfs(c.Name); err != nil {
				return err
			}
		}
	}
	return nil
}

// EnforceSessionLock ensures that once dev.ucp.common.payment.ap2_mandate is active
// in prev, subsequent turns in the same checkout session cannot downgrade or drop it.
func EnforceSessionLock(prev, next *NegotiatedSession) error {
	if prev == nil {
		return nil
	}
	if prev.AP2Locked || prev.HasCapability(schema.AP2MandateExtensionID) {
		if next == nil || (!next.AP2Locked && !next.HasCapability(schema.AP2MandateExtensionID)) {
			return fmt.Errorf("%w: capability %s cannot be dropped once locked", ErrAP2SessionLockViolation, schema.AP2MandateExtensionID)
		}
	}
	return nil
}
