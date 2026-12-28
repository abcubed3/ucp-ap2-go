// Package permalink implements the UCP 2026-08-25 dev.ucp.shopping.permalink
// capability for deterministic browser intent URL construction, parsing, and
// GET-only storefront redirect handoff without order placement or payment
// execution.
package permalink

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"maps"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport"
)

// CapabilityPermalinkID is the UCP capability identifier for browser intent
// permalink handoff.
const CapabilityPermalinkID = schema.CapabilityPermalinkID

const (
	maxIntentItems     = 256
	maxItemQuantity    = 1_000_000
	maxDiscountCodes   = 32
	maxUTMParams       = 32
	maxParamValueBytes = 2048
)

var (
	// ErrCapabilityNotDeclared indicates the merchant profile does not declare
	// the dev.ucp.shopping.permalink capability.
	ErrCapabilityNotDeclared = errors.New("permalink: dev.ucp.shopping.permalink capability not declared in profile")
	// ErrInvalidConfig indicates a malformed or insecure dev.ucp.shopping.permalink capability config.
	ErrInvalidConfig = errors.New("permalink: invalid capability config")
	// ErrInvalidIntent indicates malformed or disallowed permalink intent parameters.
	ErrInvalidIntent = errors.New("permalink: invalid permalink intent")
	// ErrRedirectOriginDisallowed indicates a resolved redirect destination is not in the configured origin allowlist.
	ErrRedirectOriginDisallowed = errors.New("permalink: redirect destination origin not allowed")
	// ErrInvalidRedirectURL indicates a resolved redirect URL failed HTTPS, userinfo, or SSRF validation.
	ErrInvalidRedirectURL = errors.New("permalink: invalid redirect URL")
	// ErrMethodNotAllowed indicates a non-GET/HEAD HTTP method was sent to a permalink endpoint.
	ErrMethodNotAllowed = errors.New("permalink: only GET and HEAD methods are permitted")
)

// Config models the capability config object for dev.ucp.shopping.permalink
// in a /.well-known/ucp merchant profile.
type Config struct {
	Endpoint string `json:"endpoint"`
}

// PermalinkIntent describes a browser shopping intent encoded into a
// dev.ucp.shopping.permalink GET URL.
type PermalinkIntent struct { //nolint:revive // Exported name specified by UCP SDK API.
	Items         []schema.LineItemInput `json:"items,omitzero"`
	DiscountCodes []string               `json:"discount_codes,omitzero"`
	LocationID    string                 `json:"location_id,omitzero"`
	UTM           map[string]string      `json:"utm,omitzero"`
	ContinueURL   string                 `json:"continue_url,omitzero"`
}

// Option configures permalink URL building, request parsing, and redirect handling.
type Option func(*options)

type options struct {
	allowInsecureLoopback  bool
	allowPrivateNetworks   bool
	allowedRedirectOrigins []string
	redirectStatus         int
}

// WithAllowInsecureLoopback permits plain HTTP URLs strictly on localhost,
// 127.0.0.1, and [::1] for local development while keeping private networks blocked.
func WithAllowInsecureLoopback(allow bool) Option {
	return func(o *options) { o.allowInsecureLoopback = allow }
}

// WithAllowPrivateNetworks permits loopback and private-network IP literals
// for local test harnesses.
func WithAllowPrivateNetworks(allow bool) Option {
	return func(o *options) { o.allowPrivateNetworks = allow }
}

// WithAllowedRedirectOrigins configures the explicit allowlist of merchant
// origins (scheme + host[:port], e.g. "https://shop.merchant.example") that
// [NewRedirectHandler] is permitted to redirect browsers to.
func WithAllowedRedirectOrigins(origins ...string) Option {
	return func(o *options) {
		for _, origin := range origins {
			trimmed := strings.TrimSpace(origin)
			if trimmed != "" {
				o.allowedRedirectOrigins = append(o.allowedRedirectOrigins, trimmed)
			}
		}
	}
}

// WithRedirectStatus sets the HTTP redirect status code returned by
// [NewRedirectHandler]. Only [http.StatusFound] (302, default) and
// [http.StatusSeeOther] (303) are accepted; other values are ignored.
func WithRedirectStatus(status int) Option {
	return func(o *options) {
		if status == http.StatusFound || status == http.StatusSeeOther {
			o.redirectStatus = status
		}
	}
}

func applyOptions(opts []Option) options {
	cfg := options{
		redirectStatus: http.StatusFound,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	return cfg
}

// CapabilityEntry builds a validated [discovery.CapabilityEntry] for
// dev.ucp.shopping.permalink advertising endpoint in config.endpoint.
func CapabilityEntry(version, endpoint string, opts ...Option) (discovery.CapabilityEntry, error) {
	cfg := applyOptions(opts)
	u, err := validatePermalinkURL(endpoint, cfg)
	if err != nil {
		return discovery.CapabilityEntry{}, fmt.Errorf("%w: %w", ErrInvalidConfig, err)
	}
	ver := cmp.Or(strings.TrimSpace(version), schema.SpecVersion)
	rawCfg, err := json.Marshal(Config{Endpoint: u.String()})
	if err != nil {
		return discovery.CapabilityEntry{}, fmt.Errorf("%w: encoding config: %w", ErrInvalidConfig, err)
	}
	return discovery.CapabilityEntry{
		Version: ver,
		Spec:    "https://ucp.dev/" + ver + "/specification/permalink",
		Config:  rawCfg,
	}, nil
}

// ParseConfig decodes the config payload of a dev.ucp.shopping.permalink
// [schema.CapabilityEntry].
func ParseConfig(entry schema.CapabilityEntry) (*Config, error) {
	trimmed := bytes.TrimSpace(entry.Config)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil, fmt.Errorf("%w: missing config.endpoint", ErrInvalidConfig)
	}
	var cfg Config
	if err := json.Unmarshal(trimmed, &cfg); err != nil {
		return nil, fmt.Errorf("%w: decoding %s config: %w", ErrInvalidConfig, CapabilityPermalinkID, err)
	}
	cfg.Endpoint = strings.TrimSpace(cfg.Endpoint)
	if cfg.Endpoint == "" {
		return nil, fmt.Errorf("%w: empty config.endpoint", ErrInvalidConfig)
	}
	return &cfg, nil
}

// ResolveConfig extracts and validates the dev.ucp.shopping.permalink [Config]
// declared on profile.
func ResolveConfig(profile *discovery.Profile, opts ...Option) (*Config, error) {
	if profile == nil {
		return nil, fmt.Errorf("%w: nil discovery profile", ErrInvalidConfig)
	}
	entries := profile.UCP.Capabilities[CapabilityPermalinkID]
	if len(entries) == 0 {
		return nil, ErrCapabilityNotDeclared
	}
	selected := entries[0]
	for _, entry := range entries {
		if entry.Version == profile.UCP.Version {
			selected = entry
			break
		}
	}
	cfg, err := ParseConfig(selected)
	if err != nil {
		return nil, err
	}
	o := applyOptions(opts)
	u, err := validatePermalinkURL(cfg.Endpoint, o)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidConfig, err)
	}
	cfg.Endpoint = u.String()
	return cfg, nil
}

// BuildURL resolves dev.ucp.shopping.permalink config.endpoint from profile,
// validates HTTPS and absence of userinfo/SSRF targets, and deterministically
// encodes intent query parameters.
func BuildURL(profile *discovery.Profile, intent PermalinkIntent) (string, error) {
	return BuildURLWithOptions(profile, intent)
}

// BuildURLWithOptions resolves dev.ucp.shopping.permalink config.endpoint from
// profile under opts and deterministically encodes intent query parameters.
func BuildURLWithOptions(profile *discovery.Profile, intent PermalinkIntent, opts ...Option) (string, error) {
	cfg, err := ResolveConfig(profile, opts...)
	if err != nil {
		return "", err
	}
	return BuildEndpointURL(cfg.Endpoint, intent, opts...)
}

// BuildEndpointURL validates endpoint under opts and deterministically encodes
// intent query parameters onto endpoint.
func BuildEndpointURL(endpoint string, intent PermalinkIntent, opts ...Option) (string, error) {
	o := applyOptions(opts)
	u, err := validatePermalinkURL(endpoint, o)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrInvalidConfig, err)
	}

	q := u.Query()

	if len(intent.Items) > maxIntentItems {
		return "", fmt.Errorf("%w: too many items (%d > %d)", ErrInvalidIntent, len(intent.Items), maxIntentItems)
	}
	for i, item := range intent.Items {
		id := strings.TrimSpace(item.Item.ID)
		if id == "" || hasControlChar(id) || len(id) > maxParamValueBytes {
			return "", fmt.Errorf("%w: items[%d].item.id is invalid", ErrInvalidIntent, i)
		}
		if item.Quantity < 1 || item.Quantity > maxItemQuantity {
			return "", fmt.Errorf("%w: items[%d].quantity must be between 1 and %d", ErrInvalidIntent, i, maxItemQuantity)
		}
		q.Add("item", fmt.Sprintf("%s:%d", id, item.Quantity))
	}

	if len(intent.DiscountCodes) > maxDiscountCodes {
		return "", fmt.Errorf("%w: too many discount codes (%d > %d)", ErrInvalidIntent, len(intent.DiscountCodes), maxDiscountCodes)
	}
	for i, code := range intent.DiscountCodes {
		trimmed := strings.TrimSpace(code)
		if trimmed == "" || hasControlChar(trimmed) || len(trimmed) > maxParamValueBytes {
			return "", fmt.Errorf("%w: discount_codes[%d] is invalid", ErrInvalidIntent, i)
		}
		q.Add("discount", trimmed)
	}

	if locID := strings.TrimSpace(intent.LocationID); locID != "" {
		if hasControlChar(locID) || len(locID) > maxParamValueBytes {
			return "", fmt.Errorf("%w: location_id is invalid", ErrInvalidIntent)
		}
		q.Set("location_id", locID)
	}

	if len(intent.UTM) > maxUTMParams {
		return "", fmt.Errorf("%w: too many UTM parameters (%d > %d)", ErrInvalidIntent, len(intent.UTM), maxUTMParams)
	}
	seenUTM := make(map[string]string, len(intent.UTM))
	for _, rawKey := range slices.Sorted(maps.Keys(intent.UTM)) {
		normKey, err := normalizeUTMKey(rawKey)
		if err != nil {
			return "", err
		}
		val := strings.TrimSpace(intent.UTM[rawKey])
		if val == "" || hasControlChar(val) || len(val) > maxParamValueBytes {
			return "", fmt.Errorf("%w: invalid value for %q", ErrInvalidIntent, normKey)
		}
		if prev, exists := seenUTM[normKey]; exists && prev != val {
			return "", fmt.Errorf("%w: conflicting values for %q", ErrInvalidIntent, normKey)
		}
		seenUTM[normKey] = val
		q.Set(normKey, val)
	}

	if cont := strings.TrimSpace(intent.ContinueURL); cont != "" {
		cu, err := validatePermalinkURL(cont, o)
		if err != nil {
			return "", fmt.Errorf("%w: continue_url: %w", ErrInvalidIntent, err)
		}
		q.Set("continue_url", cu.String())
	}

	u.RawQuery = q.Encode()
	return u.String(), nil
}

// ParseRequest parses and validates a GET/HEAD permalink request into a
// [*PermalinkIntent] using strict HTTPS validation for continue_url.
func ParseRequest(r *http.Request) (*PermalinkIntent, error) {
	return ParseRequestWithOptions(r)
}

// ParseRequestWithOptions parses and validates a GET/HEAD permalink request
// into a [*PermalinkIntent] under opts. Caller-supplied redirect_url query
// parameters are never honored as redirect destinations.
func ParseRequestWithOptions(r *http.Request, opts ...Option) (*PermalinkIntent, error) {
	return parseRequestWithConfig(r, applyOptions(opts))
}

func parseRequestWithConfig(r *http.Request, o options) (*PermalinkIntent, error) {
	if r == nil || r.URL == nil {
		return nil, fmt.Errorf("%w: nil HTTP request", ErrInvalidIntent)
	}
	if r.Method != "" && r.Method != http.MethodGet && r.Method != http.MethodHead {
		return nil, fmt.Errorf("%w: got %s", ErrMethodNotAllowed, r.Method)
	}

	q := r.URL.Query()
	intent := &PermalinkIntent{}

	rawItems := q["item"]
	if len(rawItems) > maxIntentItems {
		return nil, fmt.Errorf("%w: too many item parameters", ErrInvalidIntent)
	}
	for i, raw := range rawItems {
		item, err := parseItemParam(raw)
		if err != nil {
			return nil, fmt.Errorf("%w: item[%d]: %w", ErrInvalidIntent, i, err)
		}
		intent.Items = append(intent.Items, item)
	}

	rawDiscounts := q["discount"]
	if len(rawDiscounts) > maxDiscountCodes {
		return nil, fmt.Errorf("%w: too many discount parameters", ErrInvalidIntent)
	}
	for i, code := range rawDiscounts {
		trimmed := strings.TrimSpace(code)
		if trimmed == "" || hasControlChar(trimmed) || len(trimmed) > maxParamValueBytes {
			return nil, fmt.Errorf("%w: discount[%d] is invalid", ErrInvalidIntent, i)
		}
		intent.DiscountCodes = append(intent.DiscountCodes, trimmed)
	}

	if locID := strings.TrimSpace(q.Get("location_id")); locID != "" {
		if hasControlChar(locID) || len(locID) > maxParamValueBytes {
			return nil, fmt.Errorf("%w: invalid location_id", ErrInvalidIntent)
		}
		intent.LocationID = locID
	}

	var utmKeys []string
	for key := range q {
		if strings.HasPrefix(key, "utm_") {
			utmKeys = append(utmKeys, key)
		}
	}
	slices.Sort(utmKeys)
	for i, key := range utmKeys {
		if i >= maxUTMParams {
			return nil, fmt.Errorf("%w: too many UTM parameters", ErrInvalidIntent)
		}
		if !isValidUTMKey(key) {
			return nil, fmt.Errorf("%w: invalid UTM key %q", ErrInvalidIntent, key)
		}
		val := strings.TrimSpace(q.Get(key))
		if val == "" || hasControlChar(val) || len(val) > maxParamValueBytes {
			return nil, fmt.Errorf("%w: invalid value for %q", ErrInvalidIntent, key)
		}
		if intent.UTM == nil {
			intent.UTM = make(map[string]string, len(utmKeys))
		}
		intent.UTM[key] = val
	}

	if cont := strings.TrimSpace(q.Get("continue_url")); cont != "" {
		cu, err := validatePermalinkURL(cont, o)
		if err != nil {
			return nil, fmt.Errorf("%w: continue_url: %w", ErrInvalidIntent, err)
		}
		intent.ContinueURL = cu.String()
	}

	return intent, nil
}

// NewRedirectHandler returns an [http.Handler] implementing a GET/HEAD-only
// UCP permalink handoff endpoint.
//
// Security and protocol invariants enforced by this handler:
//   - Only HTTP GET and HEAD requests are permitted; POST/PUT/PATCH/DELETE
//     always return 405 Method Not Allowed without invoking resolver.
//   - The handler returns an HTTP 302 (or 303 via [WithRedirectStatus]) browser
//     redirect to a pre-populated storefront or cart URL; it never returns a
//     raw UCP JSON checkout payload and never places or charges orders.
//   - Target redirect URLs returned by resolver are validated against
//     [discovery.ValidateURLWithOptions], SSRF IP checks, and the explicit
//     origin allowlist configured by [WithAllowedRedirectOrigins] (fail-closed
//     when no allowed origins are configured).
func NewRedirectHandler(
	resolver func(ctx context.Context, intent *PermalinkIntent) (redirectURL string, err error),
	opts ...Option,
) http.Handler {
	cfg := applyOptions(opts)
	allowedOrigins := make(map[string]struct{}, len(cfg.allowedRedirectOrigins))
	for _, rawOrigin := range cfg.allowedRedirectOrigins {
		if origin, err := canonicalOrigin(rawOrigin, cfg); err == nil {
			allowedOrigins[origin] = struct{}{}
		}
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-store")

		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if resolver == nil {
			http.Error(w, "permalink resolver unavailable", http.StatusInternalServerError)
			return
		}
		if len(allowedOrigins) == 0 {
			http.Error(w, "redirect origin not allowed", http.StatusForbidden)
			return
		}

		intent, err := parseRequestWithConfig(r, cfg)
		if err != nil {
			http.Error(w, transport.SanitizeMessage(err.Error()), http.StatusBadRequest)
			return
		}

		redirectURL, err := resolver(r.Context(), intent)
		if err != nil {
			status := http.StatusBadGateway
			switch {
			case errors.Is(err, ErrInvalidIntent), errors.Is(err, transport.ErrInvalidRequest):
				status = http.StatusBadRequest
			case errors.Is(err, ErrRedirectOriginDisallowed), errors.Is(err, transport.ErrForbidden):
				status = http.StatusForbidden
			case errors.Is(err, transport.ErrNotFound):
				status = http.StatusNotFound
			}
			http.Error(w, transport.SanitizeMessage(err.Error()), status)
			return
		}

		target, err := validateRedirectTarget(redirectURL, allowedOrigins, cfg)
		if err != nil {
			status := http.StatusBadRequest
			if errors.Is(err, ErrRedirectOriginDisallowed) {
				status = http.StatusForbidden
			}
			http.Error(w, transport.SanitizeMessage(err.Error()), status)
			return
		}

		loc := target.String()
		w.Header().Set("Location", loc)
		w.Header().Set("Referrer-Policy", "no-referrer")
		if r.Method == http.MethodHead {
			w.WriteHeader(cfg.redirectStatus)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(cfg.redirectStatus)
		_, _ = fmt.Fprintf(w, "<a href=\"%s\">%s</a>.\n", html.EscapeString(loc), http.StatusText(cfg.redirectStatus)) // #nosec G705 -- URL validated and HTML-escaped
	})
}

func validateRedirectTarget(raw string, allowedOrigins map[string]struct{}, cfg options) (*url.URL, error) {
	u, err := validatePermalinkURL(raw, cfg)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidRedirectURL, err)
	}
	origin := originFromURL(u)
	if _, ok := allowedOrigins[origin]; !ok {
		return nil, fmt.Errorf("%w: origin %q is not in allowlist", ErrRedirectOriginDisallowed, origin)
	}
	return u, nil
}

func canonicalOrigin(raw string, cfg options) (string, error) {
	u, err := validatePermalinkURL(raw, cfg)
	if err != nil {
		return "", err
	}
	return originFromURL(u), nil
}

func originFromURL(u *url.URL) string {
	scheme := strings.ToLower(u.Scheme)
	host := u.Hostname()
	port := u.Port()
	defaultPort := (scheme == "https" && port == "443") || (scheme == "http" && port == "80")
	if port != "" && !defaultPort {
		if strings.Contains(host, ":") {
			return scheme + "://[" + host + "]:" + port
		}
		return scheme + "://" + host + ":" + port
	}
	if strings.Contains(host, ":") {
		return scheme + "://[" + host + "]"
	}
	return scheme + "://" + host
}

func validatePermalinkURL(raw string, cfg options) (*url.URL, error) {
	if hasControlChar(raw) {
		return nil, fmt.Errorf("%w: control characters disallowed", discovery.ErrInvalidURL)
	}
	urlOpts := discovery.URLValidationOptions{
		AllowInsecureLoopback: cfg.allowInsecureLoopback,
	}
	u, err := discovery.ValidateURLWithOptions(raw, urlOpts)
	if err != nil {
		return nil, err
	}
	if u.Fragment != "" || strings.Contains(raw, "#") {
		return nil, discovery.ErrQueryOrFragmentDisallowed
	}
	host := u.Hostname()
	if !cfg.allowPrivateNetworks {
		if addr, err := netip.ParseAddr(host); err == nil {
			unmapped := addr.Unmap()
			if (!cfg.allowInsecureLoopback || !unmapped.IsLoopback()) && discovery.IsBlockedAddr(unmapped) {
				return nil, fmt.Errorf("%w: blocked target IP %s", discovery.ErrSSRFBlocked, unmapped)
			}
		} else if (host == "localhost" || strings.HasSuffix(host, ".localhost")) && !cfg.allowInsecureLoopback {
			return nil, fmt.Errorf("%w: localhost target blocked without WithAllowInsecureLoopback(true)", discovery.ErrSSRFBlocked)
		}
	}
	return u, nil
}

func parseItemParam(raw string) (schema.LineItemInput, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || hasControlChar(trimmed) || len(trimmed) > maxParamValueBytes {
		return schema.LineItemInput{}, errors.New("empty or malformed item parameter")
	}
	id := trimmed
	qty := int64(1)
	if idx := strings.LastIndexByte(trimmed, ':'); idx >= 0 {
		idPart := strings.TrimSpace(trimmed[:idx])
		qtyPart := strings.TrimSpace(trimmed[idx+1:])
		if idPart == "" || qtyPart == "" {
			return schema.LineItemInput{}, errors.New("malformed item:quantity pair")
		}
		parsedQty, err := strconv.ParseInt(qtyPart, 10, 64)
		if err != nil || parsedQty < 1 || parsedQty > maxItemQuantity {
			return schema.LineItemInput{}, fmt.Errorf("invalid item quantity %q", qtyPart)
		}
		id = idPart
		qty = parsedQty
	}
	return schema.LineItemInput{
		Item:     schema.ItemRefInput{ID: id},
		Quantity: qty,
	}, nil
}

func normalizeUTMKey(raw string) (string, error) {
	k := strings.ToLower(strings.TrimSpace(raw))
	if k == "" {
		return "", fmt.Errorf("%w: empty UTM key", ErrInvalidIntent)
	}
	if !strings.HasPrefix(k, "utm_") {
		k = "utm_" + k
	}
	if !isValidUTMKey(k) {
		return "", fmt.Errorf("%w: invalid UTM key %q", ErrInvalidIntent, raw)
	}
	return k, nil
}

func isValidUTMKey(k string) bool {
	if !strings.HasPrefix(k, "utm_") || len(k) <= len("utm_") || len(k) > 64 {
		return false
	}
	for i := len("utm_"); i < len(k); i++ {
		c := k[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' {
			continue
		}
		return false
	}
	return true
}

func hasControlChar(s string) bool {
	for i := range len(s) {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}
