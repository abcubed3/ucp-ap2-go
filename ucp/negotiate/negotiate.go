// Package negotiate implements server-selects UCP capability intersection,
// cycle-checked multi-parent extension DAG resolution, and AP2 session security
// lock enforcement.
package negotiate

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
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
	// ErrAP2SessionStateUnknown indicates prior AP2 session lock state could not be verified.
	ErrAP2SessionStateUnknown = errors.New("negotiate: AP2 session lock state unknown")
	// ErrAgentMissingKey indicates an agent profile omitted usable signing keys[] when negotiating AP2 mandates.
	ErrAgentMissingKey = errors.New("negotiate: agent_missing_key: agent profile lacks usable signing keys for AP2 mandate negotiation")
)

// VPFormatDCSDJWT is the default Verifiable Presentation format advertised and
// intersected on dev.ucp.common.payment.ap2_mandate capability configs.
const VPFormatDCSDJWT = "dc+sd-jwt"

// AP2MandateCapabilityConfig models the configuration object advertised on
// dev.ucp.common.payment.ap2_mandate capability descriptors.
type AP2MandateCapabilityConfig struct {
	VPFormatsSupported map[string]json.RawMessage `json:"vp_formats_supported,omitzero"`
}

// CapabilityKey uniquely identifies a capability entry by name and version.
type CapabilityKey struct {
	Name    string
	Version string
}

// NegotiatedSession captures the intersected capabilities and extensions for a
// merchant-agent interaction.
type NegotiatedSession struct {
	Version            string
	Services           map[string][]discovery.ServiceBinding
	ActiveServices     []string
	Capabilities       map[string][]discovery.CapabilityEntry
	CapabilityMap      map[string]discovery.CapabilityEntry
	PaymentHandlers    map[string][]discovery.PaymentHandlerEntry
	ActiveCapabilities []string
	ActiveExtensions   []string
	AP2Locked          bool
	SessionID          string
}

// HasService reports whether serviceName (such as "dev.ucp.shopping",
// "dev.ucp.common", or "dev.ucp.food") has active bindings in the negotiated session.
func (s *NegotiatedSession) HasService(serviceName string) bool {
	if s == nil || serviceName == "" {
		return false
	}
	return len(s.Services[serviceName]) > 0
}

// HasCapability reports whether capName is active in the negotiated session.
func (s *NegotiatedSession) HasCapability(capName string) bool {
	if s == nil {
		return false
	}
	if _, ok := s.CapabilityMap[capName]; ok {
		return true
	}
	return len(s.Capabilities[capName]) > 0
}

// ActiveNames returns all active capability and extension names in sorted order.
func (s *NegotiatedSession) ActiveNames() []string {
	if s == nil {
		return nil
	}
	seen := make(map[string]struct{}, len(s.Capabilities)+len(s.CapabilityMap))
	for name, entries := range s.Capabilities {
		if len(entries) > 0 {
			seen[name] = struct{}{}
		}
	}
	for name := range s.CapabilityMap {
		seen[name] = struct{}{}
	}
	if len(seen) == 0 {
		return nil
	}
	return slices.Sorted(maps.Keys(seen))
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
	return &schema.UCPMeta{
		Version:         s.Version,
		SessionID:       sid,
		Capabilities:    CloneCapabilityMap(s.Capabilities),
		PaymentHandlers: ClonePaymentHandlerMap(s.PaymentHandlers),
	}
}

// CloneServiceMap returns a deep copy of services, returning nil when services is empty.
func CloneServiceMap(services map[string][]discovery.ServiceBinding) map[string][]discovery.ServiceBinding {
	if len(services) == 0 {
		return nil
	}
	out := make(map[string][]discovery.ServiceBinding, len(services))
	for name, list := range services {
		if len(list) == 0 {
			continue
		}
		cpList := make([]discovery.ServiceBinding, len(list))
		for i, b := range list {
			b.AllowedOrigins = slices.Clone(b.AllowedOrigins)
			b.Config = bytes.Clone(b.Config)
			cpList[i] = b
		}
		out[name] = cpList
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// CloneCapabilityMap returns a deep copy of caps, returning nil when caps is empty.
func CloneCapabilityMap(caps map[string][]discovery.CapabilityEntry) map[string][]discovery.CapabilityEntry {
	if len(caps) == 0 {
		return nil
	}
	out := make(map[string][]discovery.CapabilityEntry, len(caps))
	for name, list := range caps {
		if len(list) == 0 {
			continue
		}
		cpList := make([]discovery.CapabilityEntry, len(list))
		for i, c := range list {
			c.Extends = slices.Clone(c.Extends)
			c.Config = bytes.Clone(c.Config)
			c.Extensions = schema.CloneExtensions(c.Extensions)
			cpList[i] = c
		}
		out[name] = cpList
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// ClonePaymentHandlerMap returns a deep copy of handlers, returning nil when handlers is empty.
func ClonePaymentHandlerMap(handlers map[string][]discovery.PaymentHandlerEntry) map[string][]discovery.PaymentHandlerEntry {
	if len(handlers) == 0 {
		return nil
	}
	out := make(map[string][]discovery.PaymentHandlerEntry, len(handlers))
	for name, list := range handlers {
		if len(list) == 0 {
			continue
		}
		cpList := make([]discovery.PaymentHandlerEntry, len(list))
		for i, h := range list {
			h.Config = bytes.Clone(h.Config)
			cpList[i] = h
		}
		out[name] = cpList
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// Option configures [IntersectContext].
type Option func(*config)

type config struct {
	hook             telemetry.Hook
	merchantURL      string
	agentProfile     string
	requestedVersion string
	clock            func() time.Time
	allowDPCX5C      bool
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

// WithRequestedVersion sets an explicit UCP specification version hint (e.g. from
// the UCP-Agent header) used during multi-version server profile selection.
func WithRequestedVersion(version string) Option {
	return func(c *config) { c.requestedVersion = version }
}

// WithClock overrides the clock used for telemetry duration measurement.
func WithClock(clock func() time.Time) Option {
	return func(c *config) {
		if clock != nil {
			c.clock = clock
		}
	}
}

// WithAllowDPCX5C enables User Credential DPC x5c root-of-trust mode where a
// calling agent's /.well-known/ucp profile may omit top-level keys[] when
// negotiating dev.ucp.common.payment.ap2_mandate.
func WithAllowDPCX5C(allow bool) Option {
	return func(c *config) {
		c.allowDPCX5C = allow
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
	cfg := newConfig(opts...)
	start := cfg.clock()
	merchantURL := discovery.ScrubURLForTelemetry(cfg.merchantURL)
	agentProfile := discovery.ScrubURLForTelemetry(cfg.agentProfile)
	_, endSpan := telemetry.StartNegotiate(ctx, cfg.hook, merchantURL, agentProfile)
	ev := telemetry.NegotiateEvent{
		MerchantURL:  merchantURL,
		AgentProfile: agentProfile,
	}
	defer func() {
		ev.Duration = cfg.clock().Sub(start)
		endSpan(ev)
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
	if cfg.requestedVersion != "" && merchant.UCP.Version != cfg.requestedVersion {
		err := fmt.Errorf("%w: merchant=%q requested=%q", ErrVersionMismatch, merchant.UCP.Version, cfg.requestedVersion)
		ev.Err = err
		return nil, err
	}

	return intersectProfiles(merchant, agent, cfg, &ev)
}

// IntersectMultiContext selects the first profile in serverProfiles matching the
// requested UCP-Agent version hint (when non-empty) or agent.UCP.Version, then
// computes the capability and extension DAG intersection while emitting telemetry.
func IntersectMultiContext(ctx context.Context, serverProfiles []*discovery.Profile, agent *discovery.Profile, opts ...Option) (*NegotiatedSession, error) {
	cfg := newConfig(opts...)
	start := cfg.clock()
	merchantURL := discovery.ScrubURLForTelemetry(cfg.merchantURL)
	agentProfile := discovery.ScrubURLForTelemetry(cfg.agentProfile)
	_, endSpan := telemetry.StartNegotiate(ctx, cfg.hook, merchantURL, agentProfile)
	ev := telemetry.NegotiateEvent{
		MerchantURL:  merchantURL,
		AgentProfile: agentProfile,
	}
	defer func() {
		ev.Duration = cfg.clock().Sub(start)
		endSpan(ev)
	}()

	if len(serverProfiles) == 0 || agent == nil {
		ev.Err = ErrNilProfile
		return nil, ErrNilProfile
	}

	var nonNil []*discovery.Profile
	versions := make([]string, 0, len(serverProfiles))
	for _, sp := range serverProfiles {
		if sp != nil {
			nonNil = append(nonNil, sp)
			versions = append(versions, sp.UCP.Version)
		}
	}
	if len(nonNil) == 0 {
		ev.Err = ErrNilProfile
		return nil, ErrNilProfile
	}

	targetVersion := cmp.Or(cfg.requestedVersion, agent.UCP.Version)
	if targetVersion == "" {
		err := fmt.Errorf("%w: server=%v agent=%q requested=%q", ErrVersionMismatch, versions, agent.UCP.Version, cfg.requestedVersion)
		ev.Err = err
		return nil, err
	}

	var selected *discovery.Profile
	for _, sp := range nonNil {
		if sp.UCP.Version == targetVersion {
			selected = sp
			break
		}
	}
	if selected == nil {
		err := fmt.Errorf("%w: server=%v target=%q", ErrVersionMismatch, versions, targetVersion)
		ev.Err = err
		return nil, err
	}

	return intersectProfiles(selected, agent, cfg, &ev)
}

func newConfig(opts ...Option) config {
	cfg := config{
		hook:  telemetry.Nop(),
		clock: time.Now,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	return cfg
}

func intersectProfiles(merchant, agent *discovery.Profile, cfg config, ev *telemetry.NegotiateEvent) (*NegotiatedSession, error) {
	if err := detectCycles(merchant.UCP.Capabilities); err != nil {
		ev.Err = err
		return nil, err
	}
	if err := detectCycles(agent.UCP.Capabilities); err != nil {
		ev.Err = err
		return nil, err
	}

	agentMap := make(map[CapabilityKey]discovery.CapabilityEntry, len(agent.UCP.Capabilities))
	for name, entries := range agent.UCP.Capabilities {
		for _, ac := range entries {
			agentMap[CapabilityKey{Name: name, Version: ac.Version}] = ac
		}
	}

	candidates := make(map[CapabilityKey]discovery.CapabilityEntry)
	for name, entries := range merchant.UCP.Capabilities {
		for _, mc := range entries {
			key := CapabilityKey{Name: name, Version: mc.Version}
			ac, ok := agentMap[key]
			if !ok {
				continue
			}
			if name == schema.AP2MandateExtensionID {
				intersected, match := intersectAP2Capability(mc, ac)
				if !match {
					continue
				}
				mc = intersected
			}
			candidates[key] = mc
		}
	}

	// Prune any extension whose declared parents are not all active.
	active := make(map[CapabilityKey]discovery.CapabilityEntry, len(candidates))
	for k, v := range candidates {
		active[k] = v
	}
	for {
		changed := false
		for key, c := range active {
			for _, parent := range c.Extends {
				if !hasActiveParent(active, parent, c.Version) {
					delete(active, key)
					changed = true
					break
				}
			}
		}
		if !changed {
			break
		}
	}

	activeKeys := make([]CapabilityKey, 0, len(active))
	for k := range active {
		activeKeys = append(activeKeys, k)
	}
	slices.SortFunc(activeKeys, func(a, b CapabilityKey) int {
		return cmp.Or(strings.Compare(a.Name, b.Name), strings.Compare(a.Version, b.Version))
	})

	caps := make(map[string][]discovery.CapabilityEntry, len(activeKeys))
	capMap := make(map[string]discovery.CapabilityEntry, len(activeKeys))
	var rootCaps []string
	var extCaps []string
	seenRoot := make(map[string]struct{}, len(activeKeys))
	seenExt := make(map[string]struct{}, len(activeKeys))
	for _, k := range activeKeys {
		c := active[k]
		c.Extends = slices.Clone(c.Extends)
		c.Config = bytes.Clone(c.Config)
		c.Extensions = schema.CloneExtensions(c.Extensions)
		caps[k.Name] = append(caps[k.Name], c)

		if existing, exists := capMap[k.Name]; !exists || existing.Version != merchant.UCP.Version {
			capMap[k.Name] = c
		}
		if len(c.Extends) == 0 {
			if _, ok := seenRoot[k.Name]; !ok {
				seenRoot[k.Name] = struct{}{}
				rootCaps = append(rootCaps, k.Name)
			}
		} else {
			if _, ok := seenExt[k.Name]; !ok {
				seenExt[k.Name] = struct{}{}
				extCaps = append(extCaps, k.Name)
			}
		}
	}
	slices.Sort(rootCaps)
	slices.Sort(extCaps)

	var activeServicesMap map[string][]discovery.ServiceBinding
	var activeServices []string
	if len(merchant.UCP.Services) > 0 {
		for _, svcName := range slices.Sorted(maps.Keys(merchant.UCP.Services)) {
			bindings := merchant.UCP.Services[svcName]
			if len(bindings) == 0 {
				continue
			}
			svcActive := len(agent.UCP.Services[svcName]) > 0
			if !svcActive {
				prefix := svcName + "."
				for capName := range caps {
					if capName == svcName || strings.HasPrefix(capName, prefix) {
						svcActive = true
						break
					}
				}
			}
			if !svcActive {
				continue
			}
			if activeServicesMap == nil {
				activeServicesMap = make(map[string][]discovery.ServiceBinding)
			}
			activeServicesMap[svcName] = bindings
			activeServices = append(activeServices, svcName)
		}
		activeServicesMap = CloneServiceMap(activeServicesMap)
	}

	_, ap2Locked := capMap[schema.AP2MandateExtensionID]
	if ap2Locked && !cfg.allowDPCX5C {
		if err := ValidateAP2AgentKeys(agent); err != nil {
			ev.Err = err
			return nil, err
		}
	}
	session := &NegotiatedSession{
		Version:            merchant.UCP.Version,
		Services:           activeServicesMap,
		ActiveServices:     activeServices,
		Capabilities:       caps,
		CapabilityMap:      capMap,
		PaymentHandlers:    ClonePaymentHandlerMap(merchant.UCP.PaymentHandlers),
		ActiveCapabilities: rootCaps,
		ActiveExtensions:   extCaps,
		AP2Locked:          ap2Locked,
	}

	ev.SpecVersion = session.Version
	ev.ActiveCapabilities = slices.Clone(rootCaps)
	ev.ActiveExtensions = slices.Clone(extCaps)
	ev.AP2Locked = ap2Locked
	return session, nil
}

func hasActiveParent(active map[CapabilityKey]discovery.CapabilityEntry, parentName, childVersion string) bool {
	if _, ok := active[CapabilityKey{Name: parentName, Version: childVersion}]; ok {
		return true
	}
	for k := range active {
		if k.Name == parentName {
			return true
		}
	}
	return false
}

func detectCycles(caps map[string][]discovery.CapabilityEntry) error {
	graph := make(map[CapabilityKey][]string, len(caps))
	byName := make(map[string][]CapabilityKey, len(caps))
	var allKeys []CapabilityKey
	for _, name := range slices.Sorted(maps.Keys(caps)) {
		for _, c := range caps[name] {
			k := CapabilityKey{Name: name, Version: c.Version}
			graph[k] = c.Extends
			byName[name] = append(byName[name], k)
			allKeys = append(allKeys, k)
		}
	}
	slices.SortFunc(allKeys, func(a, b CapabilityKey) int {
		return cmp.Or(strings.Compare(a.Name, b.Name), strings.Compare(a.Version, b.Version))
	})

	const (
		unvisited uint8 = 0
		visiting  uint8 = 1
		visited   uint8 = 2
	)
	state := make(map[CapabilityKey]uint8, len(allKeys))

	var dfs func(node CapabilityKey) error
	dfs = func(node CapabilityKey) error {
		switch state[node] {
		case visiting:
			return fmt.Errorf("%w: cycle involving %q", ErrExtensionCycle, node.Name)
		case visited:
			return nil
		}
		state[node] = visiting
		for _, parentName := range graph[node] {
			exact := CapabilityKey{Name: parentName, Version: node.Version}
			if _, ok := graph[exact]; ok {
				if err := dfs(exact); err != nil {
					return err
				}
				continue
			}
			for _, pk := range byName[parentName] {
				if err := dfs(pk); err != nil {
					return err
				}
			}
		}
		state[node] = visited
		return nil
	}

	for _, k := range allKeys {
		if state[k] == unvisited {
			if err := dfs(k); err != nil {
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

// ParseAP2MandateCapabilityConfig decodes raw CapabilityEntry.Config into an
// [AP2MandateCapabilityConfig]. Empty or null configs return an empty struct.
func ParseAP2MandateCapabilityConfig(raw json.RawMessage) (*AP2MandateCapabilityConfig, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return &AP2MandateCapabilityConfig{}, nil
	}
	var cfg AP2MandateCapabilityConfig
	if err := json.Unmarshal(trimmed, &cfg); err != nil {
		return nil, fmt.Errorf("negotiate: invalid ap2_mandate config: %w", err)
	}
	return &cfg, nil
}

// ValidateAP2AgentKeys verifies that an agent profile advertises at least one
// usable top-level signature verification key in keys[] for AP2 mandate checks.
func ValidateAP2AgentKeys(agent *discovery.Profile) error {
	if agent == nil || len(agent.Keys) == 0 {
		return fmt.Errorf("%w: empty profile keys[]", ErrAgentMissingKey)
	}
	for _, k := range agent.Keys {
		if isUsableSigningKey(k) {
			return nil
		}
	}
	return fmt.Errorf("%w: no usable sig verification key in keys[]", ErrAgentMissingKey)
}

func isUsableSigningKey(k discovery.SigningKey) bool {
	if k.Use != "" && k.Use != "sig" {
		return false
	}
	switch k.Kty {
	case "EC":
		return strings.TrimSpace(k.Crv) != "" && strings.TrimSpace(k.X) != "" && strings.TrimSpace(k.Y) != ""
	case "OKP":
		return strings.TrimSpace(k.Crv) != "" && strings.TrimSpace(k.X) != ""
	case "RSA":
		return strings.TrimSpace(k.N) != "" && strings.TrimSpace(k.E) != ""
	default:
		return false
	}
}

func intersectAP2Capability(mc, ac discovery.CapabilityEntry) (discovery.CapabilityEntry, bool) {
	mFormats, _ := extractVPFormatsSupported(mc.Config)
	aFormats, _ := extractVPFormatsSupported(ac.Config)
	if len(mFormats) == 0 || len(aFormats) == 0 {
		return discovery.CapabilityEntry{}, false
	}

	common := make(map[string]json.RawMessage)
	for _, formatName := range slices.Sorted(maps.Keys(mFormats)) {
		if _, ok := aFormats[formatName]; !ok {
			continue
		}
		val := bytes.TrimSpace(mFormats[formatName])
		if len(val) == 0 || bytes.Equal(val, []byte("null")) {
			val = json.RawMessage(`{}`)
		}
		common[formatName] = val
	}
	if len(common) == 0 {
		return discovery.CapabilityEntry{}, false
	}

	out := mc
	top := make(map[string]json.RawMessage)
	if trimmed := bytes.TrimSpace(mc.Config); len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("null")) {
		if err := json.Unmarshal(trimmed, &top); err != nil {
			top = make(map[string]json.RawMessage)
		}
	}
	rawVP, err := json.Marshal(common)
	if err != nil {
		return discovery.CapabilityEntry{}, false
	}
	top["vp_formats_supported"] = rawVP
	mergedCfg, err := json.Marshal(top)
	if err != nil {
		return discovery.CapabilityEntry{}, false
	}
	out.Config = mergedCfg
	return out, true
}

func extractVPFormatsSupported(rawConfig json.RawMessage) (map[string]json.RawMessage, bool) {
	trimmed := bytes.TrimSpace(rawConfig)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return map[string]json.RawMessage{VPFormatDCSDJWT: json.RawMessage(`{}`)}, false
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &top); err != nil {
		return nil, true
	}
	rawVP, exists := top["vp_formats_supported"]
	if !exists || len(bytes.TrimSpace(rawVP)) == 0 || bytes.Equal(bytes.TrimSpace(rawVP), []byte("null")) {
		return map[string]json.RawMessage{VPFormatDCSDJWT: json.RawMessage(`{}`)}, false
	}
	var formats map[string]json.RawMessage
	if err := json.Unmarshal(rawVP, &formats); err != nil {
		return nil, true
	}
	return formats, true
}

// EnforceSessionLockStrict enforces [EnforceSessionLock] when prevKnown is true
// and fails closed with [ErrAP2SessionStateUnknown] when prior session state is
// unknown (!prevKnown) while curr requests or carries AP2 capabilities.
func EnforceSessionLockStrict(prev *NegotiatedSession, prevKnown bool, curr *NegotiatedSession) error {
	if !prevKnown {
		if curr != nil && (curr.AP2Locked || curr.HasCapability(schema.AP2MandateExtensionID)) {
			return fmt.Errorf("%w: prior session lock state unknown for AP2-enabled request", ErrAP2SessionStateUnknown)
		}
		return nil
	}
	return EnforceSessionLock(prev, curr)
}
