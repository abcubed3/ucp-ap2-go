// Package negotiate implements server-selects UCP capability intersection,
// cycle-checked multi-parent extension DAG resolution, and AP2 session security
// lock enforcement.
package negotiate

import (
	"bytes"
	"cmp"
	"context"
	"encoding/base64"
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
	if targetVersion == "" || agent.UCP.Version == "" {
		err := fmt.Errorf("%w: server=%v agent=%q requested=%q", ErrVersionMismatch, versions, agent.UCP.Version, cfg.requestedVersion)
		ev.Err = err
		return nil, err
	}
	if cfg.requestedVersion != "" && cfg.requestedVersion != agent.UCP.Version {
		agentSupportsTarget := false
		for _, entries := range agent.UCP.Capabilities {
			for _, c := range entries {
				if c.Version == targetVersion {
					agentSupportsTarget = true
					break
				}
			}
			if agentSupportsTarget {
				break
			}
		}
		if !agentSupportsTarget {
			err := fmt.Errorf("%w: agent version %q does not declare capabilities for requested version %q", ErrVersionMismatch, agent.UCP.Version, targetVersion)
			ev.Err = err
			return nil, err
		}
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
	for rawName, entries := range agent.UCP.Capabilities {
		name := strings.ToLower(strings.TrimSpace(rawName))
		if name == "" {
			continue
		}
		for _, ac := range entries {
			if ac.Version == "" {
				continue
			}
			agentMap[CapabilityKey{Name: name, Version: ac.Version}] = ac
		}
	}

	active := make(map[CapabilityKey]discovery.CapabilityEntry)
	nameCount := make(map[string]int)
	for rawName, entries := range merchant.UCP.Capabilities {
		name := strings.ToLower(strings.TrimSpace(rawName))
		if name == "" {
			continue
		}
		for _, mc := range entries {
			if mc.Version == "" {
				continue
			}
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
			if _, exists := active[key]; !exists {
				nameCount[key.Name]++
			}
			active[key] = mc
		}
	}

	// O(V+E) reverse-adjacency worklist pruning for extensions with missing parents.
	childrenByParent := make(map[string][]CapabilityKey)
	var queue []CapabilityKey
	for key, c := range active {
		missing := false
		for _, rawParent := range c.Extends {
			parent := strings.ToLower(strings.TrimSpace(rawParent))
			if parent == "" {
				continue
			}
			childrenByParent[parent] = append(childrenByParent[parent], key)
			if nameCount[parent] == 0 {
				missing = true
			}
		}
		if missing {
			queue = append(queue, key)
		}
	}
	for len(queue) > 0 {
		key := queue[len(queue)-1]
		queue = queue[:len(queue)-1]
		if _, exists := active[key]; !exists {
			continue
		}
		delete(active, key)
		nameCount[key.Name]--
		if nameCount[key.Name] == 0 {
			queue = append(queue, childrenByParent[key.Name]...)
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
	var lastRoot, lastExt string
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
			if k.Name != lastRoot {
				lastRoot = k.Name
				rootCaps = append(rootCaps, k.Name)
			}
		} else {
			if k.Name != lastExt {
				lastExt = k.Name
				extCaps = append(extCaps, k.Name)
			}
		}
	}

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

func detectCycles(caps map[string][]discovery.CapabilityEntry) error {
	graph := make(map[CapabilityKey][]string, len(caps))
	byName := make(map[string][]CapabilityKey, len(caps))
	var allKeys []CapabilityKey
	for _, rawName := range slices.Sorted(maps.Keys(caps)) {
		name := strings.ToLower(strings.TrimSpace(rawName))
		for _, c := range caps[rawName] {
			k := CapabilityKey{Name: name, Version: c.Version}
			if _, exists := graph[k]; !exists {
				byName[name] = append(byName[name], k)
				allKeys = append(allKeys, k)
			}
			for _, ext := range c.Extends {
				graph[k] = append(graph[k], strings.ToLower(strings.TrimSpace(ext)))
			}
		}
	}
	slices.SortFunc(allKeys, func(a, b CapabilityKey) int {
		return cmp.Or(strings.Compare(a.Name, b.Name), strings.Compare(a.Version, b.Version))
	})

	const (
		unvisited   uint8 = 0
		visiting    uint8 = 1
		visited     uint8 = 2
		maxDFSDepth       = 128
	)
	state := make(map[CapabilityKey]uint8, len(allKeys))

	var dfs func(node CapabilityKey, depth int) error
	dfs = func(node CapabilityKey, depth int) error {
		if depth > maxDFSDepth {
			return fmt.Errorf("%w: extension graph depth limit exceeded at %q", ErrExtensionCycle, node.Name)
		}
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
				if err := dfs(exact, depth+1); err != nil {
					return err
				}
				continue
			}
			for _, pk := range byName[parentName] {
				if err := dfs(pk, depth+1); err != nil {
					return err
				}
			}
		}
		state[node] = visited
		return nil
	}

	for _, k := range allKeys {
		if state[k] == unvisited {
			if err := dfs(k, 0); err != nil {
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

func isValidB64URL(s string) bool {
	if strings.TrimSpace(s) == "" {
		return false
	}
	b, err := base64.RawURLEncoding.Strict().DecodeString(s)
	return err == nil && len(b) > 0
}

func isUsableSigningKey(k discovery.SigningKey) bool {
	if k.Use != "" && k.Use != "sig" {
		return false
	}
	if k.Alg != "" {
		upper := strings.ToUpper(k.Alg)
		if upper == "NONE" ||
			strings.HasPrefix(upper, "ECDH-ES") ||
			strings.HasPrefix(upper, "RSA-OAEP") ||
			strings.HasPrefix(upper, "A") && strings.HasSuffix(upper, "KW") {
			return false
		}
	}
	switch k.Kty {
	case "EC":
		switch k.Crv {
		case "P-256", "P-384", "P-521":
			return isValidB64URL(k.X) && isValidB64URL(k.Y)
		default:
			return false
		}
	case "OKP":
		switch k.Crv {
		case "Ed25519", "Ed448":
			return isValidB64URL(k.X)
		default:
			return false
		}
	case "RSA":
		return isValidB64URL(k.N) && isValidB64URL(k.E)
	default:
		return false
	}
}

func intersectVPFormatAlgs(mRaw, aRaw json.RawMessage) (json.RawMessage, bool) {
	mTrim := bytes.TrimSpace(mRaw)
	aTrim := bytes.TrimSpace(aRaw)
	if len(mTrim) == 0 || bytes.Equal(mTrim, []byte("null")) {
		mTrim = json.RawMessage(`{}`)
	}
	if len(aTrim) == 0 || bytes.Equal(aTrim, []byte("null")) {
		aTrim = json.RawMessage(`{}`)
	}
	if mTrim[0] != '{' || aTrim[0] != '{' {
		return mTrim, true
	}
	var mObj, aObj map[string]json.RawMessage
	if err := json.Unmarshal(mTrim, &mObj); err != nil {
		return nil, false
	}
	if err := json.Unmarshal(aTrim, &aObj); err != nil {
		return nil, false
	}
	changed := false
	for _, algKey := range []string{"sd-jwt_alg_values", "kb-jwt_alg_values"} {
		mListRaw, mHas := mObj[algKey]
		aListRaw, aHas := aObj[algKey]
		if !mHas || !aHas {
			continue
		}
		var mAlgs, aAlgs []string
		if json.Unmarshal(mListRaw, &mAlgs) != nil || json.Unmarshal(aListRaw, &aAlgs) != nil {
			continue
		}
		aSet := make(map[string]struct{}, len(aAlgs))
		for _, alg := range aAlgs {
			aSet[alg] = struct{}{}
		}
		var shared []string
		for _, alg := range mAlgs {
			if _, ok := aSet[alg]; ok && !slices.Contains(shared, alg) {
				shared = append(shared, alg)
			}
		}
		if len(shared) == 0 {
			return nil, false
		}
		b, err := json.Marshal(shared)
		if err != nil {
			return nil, false
		}
		mObj[algKey] = b
		changed = true
	}
	if !changed {
		return mTrim, true
	}
	out, err := json.Marshal(mObj)
	if err != nil {
		return nil, false
	}
	return out, true
}

func intersectAP2Capability(mc, ac discovery.CapabilityEntry) (discovery.CapabilityEntry, bool) {
	mFormats, _ := extractVPFormatsSupported(mc.Config)
	aFormats, _ := extractVPFormatsSupported(ac.Config)
	if len(mFormats) == 0 || len(aFormats) == 0 {
		return discovery.CapabilityEntry{}, false
	}

	common := make(map[string]json.RawMessage)
	for _, formatName := range slices.Sorted(maps.Keys(mFormats)) {
		aVal, ok := aFormats[formatName]
		if !ok {
			continue
		}
		merged, match := intersectVPFormatAlgs(mFormats[formatName], aVal)
		if !match {
			continue
		}
		common[formatName] = merged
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

// EnforceSessionLockForMerchant enforces [EnforceSessionLock] when prevKnown is
// true, and when prior session state is unknown (!prevKnown) fails closed with
// [ErrAP2SessionStateUnknown] if the merchant supports AP2 (so an AP2 downgrade
// cannot be masked by omitting AP2 after a cache miss) or if curr carries AP2.
func EnforceSessionLockForMerchant(merchantSupportsAP2 bool, prev *NegotiatedSession, prevKnown bool, curr *NegotiatedSession) error {
	if !prevKnown {
		if merchantSupportsAP2 || (curr != nil && (curr.AP2Locked || curr.HasCapability(schema.AP2MandateExtensionID))) {
			return fmt.Errorf("%w: prior session lock state unknown and AP2 cannot be ruled out", ErrAP2SessionStateUnknown)
		}
		return nil
	}
	return EnforceSessionLock(prev, curr)
}
