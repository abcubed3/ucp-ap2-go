package payment

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/internal/pii"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
)

// Canonical UCP 2026-08-25 dev.ucp.common.payment.authentication constants.
const (
	ExtensionPaymentAuthentication = schema.PaymentAuthenticationExtensionID
	CapabilitySplitPayments        = "dev.ucp.common.payment.split_payments"

	ActionDeviceDataCollection     = "dev.ucp.common.payment.device_data_collection"
	ActionThreeDSChallenge         = "dev.ucp.common.payment.three_ds_challenge"
	ActionTypeDeviceDataCollection = ActionDeviceDataCollection
	ActionTypeThreeDSChallenge     = ActionThreeDSChallenge
)

type urlValidationConfig struct {
	urlOpts        discovery.URLValidationOptions
	allowedOrigins []string
}

// URLOption configures URL and origin validation for payment authentication actions.
type URLOption func(*urlValidationConfig)

// WithAllowInsecureLoopback permits plain HTTP loopback URLs (localhost,
// 127.0.0.1, [::1]) in local development and in-process test harnesses.
func WithAllowInsecureLoopback(allow bool) URLOption {
	return func(c *urlValidationConfig) {
		c.urlOpts.AllowInsecureLoopback = allow
	}
}

// WithAllowedOrigins restricts action config.url to match one of the declared
// handler allowed_origins (scheme, ASCII host, and normalized port).
func WithAllowedOrigins(origins ...string) URLOption {
	return func(c *urlValidationConfig) {
		c.allowedOrigins = append(c.allowedOrigins, origins...)
	}
}

func resolveURLConfig(opts []URLOption) urlValidationConfig {
	var cfg urlValidationConfig
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	return cfg
}

// AuthActionKey uniquely identifies a single-use Action occurrence within a
// checkout's lifetime by its action type and occurrence ID.
type AuthActionKey struct {
	ActionType string
	ID         string
}

// AuthActionTracker enforces single-use (action_type, id) occurrence IDs and
// at most one active authentication Action per payment_instrument_id across a
// checkout's lifecycle.
type AuthActionTracker struct {
	mu     sync.Mutex
	seen   map[AuthActionKey]struct{}
	active map[string]AuthActionKey // payment_instrument_id -> active occurrence
}

// NewAuthActionTracker returns a new concurrency-safe AuthActionTracker.
func NewAuthActionTracker() *AuthActionTracker {
	return &AuthActionTracker{
		seen:   make(map[AuthActionKey]struct{}),
		active: make(map[string]AuthActionKey),
	}
}

// NewPaymentAction constructs and validates a UCP 2026-08-25 [schema.PaymentAction]
// from id and cfg, enforcing HTTPS (unless loopback dev mode is enabled),
// non-empty payment_instrument_id, zero userinfo, handler allowed_origins (if
// provided), and PCI raw-PAN absence.
func NewPaymentAction(id string, cfg schema.PaymentActionConfig, opts ...URLOption) (schema.PaymentAction, error) {
	act := schema.PaymentAction{
		ID:     strings.TrimSpace(id),
		Config: cfg,
	}
	act.Config.PaymentInstrumentID = strings.TrimSpace(cfg.PaymentInstrumentID)
	act.Config.URL = strings.TrimSpace(cfg.URL)
	if err := validatePaymentActionConfig(&act, opts...); err != nil {
		return schema.PaymentAction{}, err
	}
	return act, nil
}

// NewDeviceDataCollectionAction constructs a validated [schema.PaymentAction]
// for dev.ucp.common.payment.device_data_collection.
func NewDeviceDataCollectionAction(id, paymentInstrumentID, actionURL string, opts ...URLOption) (schema.PaymentAction, error) {
	return NewPaymentAction(id, schema.PaymentActionConfig{
		PaymentInstrumentID: paymentInstrumentID,
		URL:                 actionURL,
	}, opts...)
}

// NewThreeDSChallengeAction constructs a validated [schema.PaymentAction]
// for dev.ucp.common.payment.three_ds_challenge.
func NewThreeDSChallengeAction(id, paymentInstrumentID, actionURL string, opts ...URLOption) (schema.PaymentAction, error) {
	return NewPaymentAction(id, schema.PaymentActionConfig{
		PaymentInstrumentID: paymentInstrumentID,
		URL:                 actionURL,
	}, opts...)
}

// ValidatePaymentAction validates an Action occurrence for actionType.
func ValidatePaymentAction(actionType string, act schema.PaymentAction, opts ...URLOption) error {
	trimmedType := strings.TrimSpace(actionType)
	if trimmedType == "" {
		return fmt.Errorf("%w: action type is required", ErrInvalidAuthAction)
	}
	return validatePaymentActionConfig(&act, opts...)
}

func validatePaymentActionConfig(act *schema.PaymentAction, opts ...URLOption) error {
	if act == nil {
		return fmt.Errorf("%w: nil PaymentAction", ErrInvalidAuthAction)
	}
	if strings.TrimSpace(act.ID) == "" {
		return fmt.Errorf("%w: action id is required", ErrInvalidAuthAction)
	}
	if strings.TrimSpace(act.Config.PaymentInstrumentID) == "" {
		return fmt.Errorf("%w: config.payment_instrument_id is required", ErrInvalidAuthAction)
	}
	rawURL := strings.TrimSpace(act.Config.URL)
	if rawURL == "" {
		return fmt.Errorf("%w: config.url is required", ErrInvalidAuthAction)
	}
	vCfg := resolveURLConfig(opts)
	u, err := discovery.ValidateURLWithOptions(rawURL, vCfg.urlOpts)
	if err != nil {
		return fmt.Errorf("%w: config.url: %w", ErrInvalidAuthAction, err)
	}
	if !vCfg.urlOpts.AllowInsecureLoopback {
		if addr, parseErr := netip.ParseAddr(u.Hostname()); parseErr == nil && discovery.IsBlockedAddr(addr) {
			return fmt.Errorf("%w: config.url: %w: %s", ErrInvalidAuthAction, discovery.ErrSSRFBlocked, addr.Unmap())
		}
	}
	if len(vCfg.allowedOrigins) > 0 {
		if err := matchActionURLOrigins(u, vCfg.allowedOrigins, vCfg.urlOpts.AllowInsecureLoopback); err != nil {
			return fmt.Errorf("%w: config.url: %w", ErrInvalidAuthAction, err)
		}
	}
	if pii.ContainsRawPAN(act.ID) || pii.ContainsRawPAN(act.Config.PaymentInstrumentID) || pii.ContainsRawPAN(act.Config.URL) {
		return fmt.Errorf("%w: payment action field", ErrRawPANDetected)
	}
	for k, extRaw := range act.Extensions {
		if pii.ContainsRawPAN(k) {
			return fmt.Errorf("%w: payment action extension key", ErrRawPANDetected)
		}
		if err := ValidateRawJSONNoPAN(extRaw); err != nil {
			return err
		}
	}
	return nil
}

// ValidateCheckoutAuthActions validates all payment authentication Action
// occurrences on chk against active capability negotiation, declared payment
// instruments, split-payment concurrency rules, handler allowed_origins, and
// duplicate occurrence IDs.
func ValidateCheckoutAuthActions(
	chk *schema.Checkout,
	activeCapabilities []string,
	handlerAllowedOrigins map[string][]string,
	opts ...URLOption,
) error {
	if chk == nil {
		return fmt.Errorf("%w: nil Checkout", ErrInvalidAuthAction)
	}
	if len(chk.Actions) == 0 {
		return nil
	}
	if !hasActiveCapability(chk, activeCapabilities, ExtensionPaymentAuthentication) {
		return fmt.Errorf("%w: %s capability is not active", ErrInvalidAuthAction, ExtensionPaymentAuthentication)
	}

	instHandlers := indexCheckoutInstruments(chk.Payment)
	if len(instHandlers) == 0 {
		return fmt.Errorf("%w: checkout.payment.instruments has no registered instruments", ErrInvalidAuthAction)
	}

	seenKeys := make(map[AuthActionKey]struct{})
	outstandingByInst := make(map[string]int)

	for _, actionType := range slices.Sorted(maps.Keys(chk.Actions)) {
		list := chk.Actions[actionType]
		if len(list) == 0 {
			return fmt.Errorf("%w: actions[%q] must not be empty", ErrInvalidAuthAction, actionType)
		}
		for i, act := range list {
			actOpts := append([]URLOption(nil), opts...)
			if handlerAllowedOrigins != nil {
				origins := lookupInstrumentAllowedOrigins(handlerAllowedOrigins, instHandlers, act.Config.PaymentInstrumentID)
				if len(origins) == 0 {
					return fmt.Errorf("actions[%q][%d]: %w: missing allowed_origins for instrument %q", actionType, i, ErrInvalidAuthAction, act.Config.PaymentInstrumentID)
				}
				actOpts = append(actOpts, WithAllowedOrigins(origins...))
			}
			if err := ValidatePaymentAction(actionType, act, actOpts...); err != nil {
				return fmt.Errorf("actions[%q][%d]: %w", actionType, i, err)
			}
			if _, ok := instHandlers[act.Config.PaymentInstrumentID]; !ok {
				return fmt.Errorf("%w: unknown payment_instrument_id %q", ErrInvalidAuthAction, act.Config.PaymentInstrumentID)
			}
			k := AuthActionKey{ActionType: strings.TrimSpace(actionType), ID: strings.TrimSpace(act.ID)}
			if _, dup := seenKeys[k]; dup {
				return fmt.Errorf("%w: duplicate occurrence (%s, %s)", ErrInvalidAuthAction, actionType, act.ID)
			}
			seenKeys[k] = struct{}{}
			outstandingByInst[act.Config.PaymentInstrumentID]++
			if outstandingByInst[act.Config.PaymentInstrumentID] > 1 {
				return fmt.Errorf("%w: multiple concurrent authentication actions for payment_instrument_id %q", ErrInvalidAuthAction, act.Config.PaymentInstrumentID)
			}
		}
	}

	if len(outstandingByInst) > 1 && !hasActiveCapability(chk, activeCapabilities, CapabilitySplitPayments) {
		return fmt.Errorf("%w: concurrent authentication across %d instruments requires %s", ErrInvalidAuthAction, len(outstandingByInst), CapabilitySplitPayments)
	}
	return nil
}

// AttachCheckoutAuthAction validates and appends act under chk.Actions[actionType],
// enforcing capability gating, instrument existence, handler allowed_origins,
// split_payments concurrency, and single-use (action_type, id) via tracker.
func AttachCheckoutAuthAction(
	chk *schema.Checkout,
	actionType string,
	act schema.PaymentAction,
	activeCapabilities []string,
	handlerAllowedOrigins map[string][]string,
	tracker *AuthActionTracker,
	opts ...URLOption,
) error {
	if chk == nil {
		return fmt.Errorf("%w: nil Checkout", ErrInvalidAuthAction)
	}
	if !hasActiveCapability(chk, activeCapabilities, ExtensionPaymentAuthentication) {
		return fmt.Errorf("%w: %s capability is not active", ErrInvalidAuthAction, ExtensionPaymentAuthentication)
	}

	instHandlers := indexCheckoutInstruments(chk.Payment)
	if _, ok := instHandlers[act.Config.PaymentInstrumentID]; !ok {
		return fmt.Errorf("%w: unknown payment_instrument_id %q", ErrInvalidAuthAction, act.Config.PaymentInstrumentID)
	}

	actOpts := append([]URLOption(nil), opts...)
	if handlerAllowedOrigins != nil {
		origins := lookupInstrumentAllowedOrigins(handlerAllowedOrigins, instHandlers, act.Config.PaymentInstrumentID)
		if len(origins) == 0 {
			return fmt.Errorf("%w: missing allowed_origins for instrument %q", ErrInvalidAuthAction, act.Config.PaymentInstrumentID)
		}
		actOpts = append(actOpts, WithAllowedOrigins(origins...))
	}
	if err := ValidatePaymentAction(actionType, act, actOpts...); err != nil {
		return err
	}

	// Stage candidate addition on a cloned actions map before validating whole-checkout invariants.
	candidate := cloneActionsMap(chk.Actions)
	if candidate == nil {
		candidate = make(map[string][]schema.PaymentAction)
	}
	candidate[actionType] = append(candidate[actionType], clonePaymentAction(act))

	probe := *chk
	probe.Actions = candidate
	if err := ValidateCheckoutAuthActions(&probe, activeCapabilities, handlerAllowedOrigins, opts...); err != nil {
		return err
	}

	if tracker != nil {
		if err := tracker.Reserve(actionType, act); err != nil {
			return err
		}
	}
	chk.Actions = candidate
	return nil
}

// AdvanceInstrumentAuthAction atomically retires a completed occurrence
// (prevActionType, prevID) belonging to nextAct.Config.PaymentInstrumentID and
// attaches nextAct (e.g., DDC -> 3DS Challenge).
func AdvanceInstrumentAuthAction(
	chk *schema.Checkout,
	prevActionType, prevID, nextActionType string,
	nextAct schema.PaymentAction,
	activeCapabilities []string,
	handlerAllowedOrigins map[string][]string,
	tracker *AuthActionTracker,
	opts ...URLOption,
) error {
	if chk == nil {
		return fmt.Errorf("%w: nil Checkout", ErrInvalidAuthAction)
	}
	instID := strings.TrimSpace(nextAct.Config.PaymentInstrumentID)
	if instID == "" {
		return fmt.Errorf("%w: config.payment_instrument_id is required", ErrInvalidAuthAction)
	}

	// Stage removal + addition on a cloned actions map and validate everything
	// BEFORE mutating chk.Actions or tracker state.
	candidate := cloneActionsMap(chk.Actions)
	list := candidate[prevActionType]
	foundIdx := -1
	for i, existing := range list {
		if strings.TrimSpace(existing.ID) == strings.TrimSpace(prevID) {
			if strings.TrimSpace(existing.Config.PaymentInstrumentID) != instID {
				return fmt.Errorf("%w: active occurrence (%s, %s) belongs to different payment_instrument_id", ErrInvalidAuthAction, prevActionType, prevID)
			}
			foundIdx = i
			break
		}
	}
	if foundIdx < 0 {
		return fmt.Errorf("%w: active occurrence (%s, %s) not found", ErrInvalidAuthAction, prevActionType, prevID)
	}
	if len(list) == 1 {
		delete(candidate, prevActionType)
	} else {
		candidate[prevActionType] = append(list[:foundIdx], list[foundIdx+1:]...)
	}

	probe := *chk
	probe.Actions = candidate
	if err := AttachCheckoutAuthAction(&probe, nextActionType, nextAct, activeCapabilities, handlerAllowedOrigins, nil, opts...); err != nil {
		return err
	}
	if tracker != nil {
		nextKey := AuthActionKey{ActionType: strings.TrimSpace(nextActionType), ID: strings.TrimSpace(nextAct.ID)}
		tracker.mu.Lock()
		if _, used := tracker.seen[nextKey]; used {
			tracker.mu.Unlock()
			return fmt.Errorf("%w: occurrence id (%s, %s) already used in checkout", ErrInvalidAuthAction, nextActionType, nextAct.ID)
		}
		delete(tracker.active, instID)
		tracker.seen[nextKey] = struct{}{}
		tracker.active[instID] = nextKey
		tracker.mu.Unlock()
	}
	chk.Actions = probe.Actions
	return nil
}

// Reserve records (actionType, act.ID) as permanently used and binds act as the
// sole active occurrence for act.Config.PaymentInstrumentID.
func (t *AuthActionTracker) Reserve(actionType string, act schema.PaymentAction) error {
	if t == nil {
		return nil
	}
	k := AuthActionKey{ActionType: strings.TrimSpace(actionType), ID: strings.TrimSpace(act.ID)}
	instID := strings.TrimSpace(act.Config.PaymentInstrumentID)

	t.mu.Lock()
	defer t.mu.Unlock()
	if _, used := t.seen[k]; used {
		return fmt.Errorf("%w: occurrence id (%s, %s) already used in checkout", ErrInvalidAuthAction, actionType, act.ID)
	}
	if cur, busy := t.active[instID]; busy {
		return fmt.Errorf("%w: instrument %q already has active occurrence (%s, %s)", ErrInvalidAuthAction, instID, cur.ActionType, cur.ID)
	}
	t.seen[k] = struct{}{}
	t.active[instID] = k
	return nil
}

// RetireActive clears the active occurrence slot for instrumentID while keeping
// all previously used (action_type, id) pairs permanently blocked from reuse.
func (t *AuthActionTracker) RetireActive(instrumentID string) {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.active, instrumentID)
}

// SupersedeStaleActions prunes any outstanding Action on an incomplete checkout
// whose payment_instrument_id is no longer present or selected in chk.Payment,
// clearing its active tracker slot while keeping its (action_type, id) retired.
func SupersedeStaleActions(chk *schema.Checkout, tracker *AuthActionTracker) int {
	if chk == nil || len(chk.Actions) == 0 {
		return 0
	}
	if chk.Status != "" && chk.Status != "incomplete" {
		return 0
	}

	activeInsts := indexCheckoutInstruments(chk.Payment)
	splitActive := hasCapabilityEntry(chk.UCP, CapabilitySplitPayments)
	selectedID := ""
	if chk.Payment != nil {
		selectedID = strings.TrimSpace(chk.Payment.SelectedInstrumentID)
	}

	removed := 0
	for actionType, list := range chk.Actions {
		kept := list[:0]
		for _, act := range list {
			instID := act.Config.PaymentInstrumentID
			_, present := activeInsts[instID]
			deselected := selectedID != "" && !splitActive && instID != selectedID
			if !present || deselected {
				removed++
				if tracker != nil {
					tracker.RetireActive(instID)
				}
				continue
			}
			kept = append(kept, act)
		}
		if len(kept) == 0 {
			delete(chk.Actions, actionType)
		} else {
			chk.Actions[actionType] = slices.Clip(kept)
		}
	}
	if len(chk.Actions) == 0 {
		chk.Actions = nil
	}
	return removed
}

// FindAuthenticationActions returns a cloned map containing any recognized
// payment authentication action slices (dev.ucp.common.payment.device_data_collection
// and dev.ucp.common.payment.three_ds_challenge) from actions.
func FindAuthenticationActions(actions map[string][]schema.PaymentAction) map[string][]schema.PaymentAction {
	if len(actions) == 0 {
		return nil
	}
	var out map[string][]schema.PaymentAction
	for _, actionType := range []string{ActionDeviceDataCollection, ActionThreeDSChallenge} {
		list := actions[actionType]
		if len(list) == 0 {
			continue
		}
		if out == nil {
			out = make(map[string][]schema.PaymentAction, 2)
		}
		cloned := make([]schema.PaymentAction, len(list))
		for i, act := range list {
			cloned[i] = clonePaymentAction(act)
		}
		out[actionType] = cloned
	}
	return out
}

func hasActiveCapability(chk *schema.Checkout, activeCapabilities []string, capID string) bool {
	if activeCapabilities != nil {
		return slices.Contains(activeCapabilities, capID)
	}
	return hasCapabilityEntry(chk.UCP, capID)
}

func hasCapabilityEntry(meta *schema.UCPMeta, capID string) bool {
	if meta == nil {
		return false
	}
	return len(meta.Capabilities[capID]) > 0
}

func indexCheckoutInstruments(pay *schema.PaymentBlock) map[string]string {
	if pay == nil || len(pay.Instruments) == 0 {
		return nil
	}
	out := make(map[string]string, len(pay.Instruments))
	for _, inst := range pay.Instruments {
		if id := strings.TrimSpace(inst.ID); id != "" {
			out[id] = strings.TrimSpace(inst.HandlerID)
		}
	}
	return out
}

func lookupInstrumentAllowedOrigins(handlerAllowedOrigins map[string][]string, instHandlers map[string]string, instID string) []string {
	if len(handlerAllowedOrigins) == 0 {
		return nil
	}
	handlerID := instHandlers[instID]
	if handlerID != "" {
		if origins := handlerAllowedOrigins[handlerID]; len(origins) > 0 {
			return origins
		}
	}
	return nil
}

func matchActionURLOrigins(u *url.URL, allowed []string, allowLoopbackHTTP bool) error {
	canonURL, err := canonicalActionOriginURL(u, allowLoopbackHTTP)
	if err != nil {
		return err
	}
	for i, candidate := range allowed {
		trimmed := strings.TrimSpace(candidate)
		if trimmed == "" || trimmed == "*" || strings.EqualFold(trimmed, "null") {
			return fmt.Errorf("invalid allowed_origins[%d] %q", i, candidate)
		}
		cu, err := discovery.ValidateURLWithOptions(trimmed, discovery.URLValidationOptions{
			AllowInsecureLoopback: allowLoopbackHTTP,
		})
		if err != nil {
			return fmt.Errorf("invalid allowed_origins[%d]: %w", i, err)
		}
		if (cu.Path != "" && cu.Path != "/") || cu.RawQuery != "" || cu.Fragment != "" {
			return fmt.Errorf("invalid allowed_origins[%d]: origin must not include path, query, or fragment", i)
		}
		canonAllowed, err := canonicalActionOriginURL(cu, allowLoopbackHTTP)
		if err != nil {
			return fmt.Errorf("invalid allowed_origins[%d]: %w", i, err)
		}
		if canonURL == canonAllowed {
			return nil
		}
	}
	return fmt.Errorf("origin %q is not in handler allowed_origins", canonURL)
}

func canonicalActionOriginURL(u *url.URL, allowLoopbackHTTP bool) (string, error) {
	if u == nil {
		return "", fmt.Errorf("nil URL")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && (!allowLoopbackHTTP || scheme != "http") {
		return "", fmt.Errorf("unsupported origin scheme %q", u.Scheme)
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return "", fmt.Errorf("missing origin host")
	}
	port := u.Port()
	if port != "" {
		p, err := strconv.Atoi(port)
		if err != nil || p < 1 || p > 65535 {
			return "", fmt.Errorf("invalid port %q", port)
		}
		if (scheme == "https" && p == 443) || (scheme == "http" && p == 80) {
			port = ""
		} else {
			port = strconv.Itoa(p)
		}
	}
	hostPart := host
	if strings.Contains(host, ":") {
		hostPart = "[" + host + "]"
	}
	if port != "" {
		return scheme + "://" + hostPart + ":" + port, nil
	}
	return scheme + "://" + hostPart, nil
}

func clonePaymentAction(act schema.PaymentAction) schema.PaymentAction {
	cp := act
	cp.Config.Extensions = cloneRawMap(act.Config.Extensions)
	cp.Extensions = cloneRawMap(act.Extensions)
	return cp
}

func cloneActionsMap(actions map[string][]schema.PaymentAction) map[string][]schema.PaymentAction {
	if len(actions) == 0 {
		return nil
	}
	out := make(map[string][]schema.PaymentAction, len(actions))
	for k, list := range actions {
		cp := make([]schema.PaymentAction, len(list))
		for i, act := range list {
			cp[i] = clonePaymentAction(act)
		}
		out[k] = cp
	}
	return out
}

func cloneRawMap(in map[string]json.RawMessage) map[string]json.RawMessage {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]json.RawMessage, len(in))
	for k, v := range in {
		out[k] = bytes.Clone(v)
	}
	return out
}
