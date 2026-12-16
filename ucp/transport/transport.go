// Package transport defines capability-scoped UCP 2026-08-25 client and
// merchant service interfaces, transport extension bindings (REST, MCP, A2A,
// and Embedded Checkout), and shared server protocol enforcement.
package transport

import (
	"bytes"
	"cmp"
	"context"
	"fmt"
	"iter"
	"maps"
	"slices"
	"strings"

	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/identity"
	"github.com/abcubed3/ucp-ap2-go/ucp/negotiate"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
)

// Standard UCP operation identifiers used for routing, telemetry, and MCP mapping.
const (
	OpSearchCatalog = "search_catalog"
	OpLookupCatalog = "lookup_catalog"
	OpGetProduct    = "get_product"
	// OpLookupCatalogItem is the legacy single-item catalog lookup operation
	// retained for backward compatibility; prefer [OpLookupCatalog] or [OpGetProduct].
	OpLookupCatalogItem = "lookup_catalog_item"
	OpSearchLocations   = "search_locations"
	OpLookupLocation    = "lookup_location"
	OpCreateCart        = "create_cart"
	OpGetCart           = "get_cart"
	OpUpdateCart        = "update_cart"
	OpCancelCart        = "cancel_cart"
	OpCreateCheckout    = "create_checkout"
	OpGetCheckout       = "get_checkout"
	OpUpdateCheckout    = "update_checkout"
	OpCompleteCheckout  = "complete_checkout"
	OpCancelCheckout    = "cancel_checkout"
)

// CatalogSearchClient exposes UCP catalog search operations
// (dev.ucp.shopping.catalog.search).
type CatalogSearchClient interface {
	SearchCatalog(ctx context.Context, req *schema.CatalogSearchRequest) iter.Seq2[*schema.CatalogItem, error]
	SearchCatalogPage(ctx context.Context, req *schema.CatalogSearchRequest) (*schema.CatalogSearchResponse, error)
}

// CatalogLookupClient exposes UCP catalog batch lookup and product detail
// operations (dev.ucp.shopping.catalog.lookup).
type CatalogLookupClient interface {
	LookupCatalog(ctx context.Context, req *schema.CatalogLookupRequest) (*schema.CatalogLookupResponse, error)
	GetProduct(ctx context.Context, req *schema.GetProductRequest) (*schema.CatalogItem, error)
}

// CatalogClient exposes UCP catalog search, batch lookup, product detail,
// and legacy single-item lookup operations.
type CatalogClient interface {
	CatalogSearchClient
	CatalogLookupClient
	// LookupCatalogItem retrieves a single catalog item by ID (legacy alias;
	// prefer [CatalogLookupClient.LookupCatalog] or [CatalogLookupClient.GetProduct]).
	LookupCatalogItem(ctx context.Context, id string) (*schema.CatalogItem, error)
}

// LocationClient exposes UCP store/fulfillment location discovery operations.
type LocationClient interface {
	SearchLocations(ctx context.Context, req *schema.LocationSearchRequest) iter.Seq2[*schema.Location, error]
	SearchLocationsPage(ctx context.Context, req *schema.LocationSearchRequest) (*schema.LocationSearchResponse, error)
	LookupLocation(ctx context.Context, id string) (*schema.Location, error)
}

// CartClient exposes UCP shopping cart lifecycle operations.
type CartClient interface {
	CreateCart(ctx context.Context, req *schema.CreateCartRequest) (*schema.Cart, error)
	GetCart(ctx context.Context, id string) (*schema.Cart, error)
	UpdateCart(ctx context.Context, id string, req *schema.UpdateCartRequest) (*schema.Cart, error)
	CancelCart(ctx context.Context, id string) (*schema.Cart, error)
}

// CheckoutClient exposes UCP checkout session lifecycle operations.
type CheckoutClient interface {
	CreateCheckout(ctx context.Context, req *schema.CreateCheckoutRequest) (*schema.Checkout, error)
	GetCheckout(ctx context.Context, id string) (*schema.Checkout, error)
	UpdateCheckout(ctx context.Context, id string, req *schema.UpdateCheckoutRequest) (*schema.Checkout, error)
	CompleteCheckout(ctx context.Context, id string, req *schema.CompleteCheckoutRequest) (*schema.Checkout, error)
	CancelCheckout(ctx context.Context, id string) (*schema.Checkout, error)
}

// CommerceClient combines the core UCP shopping capability clients.
type CommerceClient interface {
	CatalogClient
	LocationClient
	CartClient
	CheckoutClient
}

// CatalogSearchService defines the server-side UCP catalog search capability
// handler (dev.ucp.shopping.catalog.search).
type CatalogSearchService interface {
	SearchCatalog(ctx context.Context, req *schema.CatalogSearchRequest) (*schema.CatalogSearchResponse, error)
}

// CatalogLookupService defines the server-side UCP catalog batch lookup and
// product detail handlers (dev.ucp.shopping.catalog.lookup).
type CatalogLookupService interface {
	LookupCatalog(ctx context.Context, req *schema.CatalogLookupRequest) (*schema.CatalogLookupResponse, error)
	GetProduct(ctx context.Context, req *schema.GetProductRequest) (*schema.CatalogItem, error)
}

// CatalogService defines the backward-compatible server-side UCP catalog
// capability handlers. Implementations that also satisfy [CatalogLookupService]
// automatically expose batch lookup and product detail operations when wired
// via [Handlers.Catalog] or [MerchantService].
type CatalogService interface {
	SearchCatalog(ctx context.Context, req *schema.CatalogSearchRequest) (*schema.CatalogSearchResponse, error)
	LookupCatalogItem(ctx context.Context, id string) (*schema.CatalogItem, error)
}

// LocationService defines the server-side UCP location capability handlers.
type LocationService interface {
	SearchLocations(ctx context.Context, req *schema.LocationSearchRequest) (*schema.LocationSearchResponse, error)
	LookupLocation(ctx context.Context, id string) (*schema.Location, error)
}

// CartService defines the server-side UCP shopping cart capability handlers.
type CartService interface {
	CreateCart(ctx context.Context, req *schema.CreateCartRequest) (*schema.Cart, error)
	GetCart(ctx context.Context, id string) (*schema.Cart, error)
	UpdateCart(ctx context.Context, id string, req *schema.UpdateCartRequest) (*schema.Cart, error)
	CancelCart(ctx context.Context, id string) (*schema.Cart, error)
}

// CheckoutService defines the server-side UCP checkout capability handlers.
type CheckoutService interface {
	CreateCheckout(ctx context.Context, req *schema.CreateCheckoutRequest) (*schema.Checkout, error)
	GetCheckout(ctx context.Context, id string) (*schema.Checkout, error)
	UpdateCheckout(ctx context.Context, id string, req *schema.UpdateCheckoutRequest) (*schema.Checkout, error)
	CompleteCheckout(ctx context.Context, id string, req *schema.CompleteCheckoutRequest) (*schema.Checkout, error)
	CancelCheckout(ctx context.Context, id string) (*schema.Checkout, error)
}

// MerchantService defines the full server-side handler contract shared across
// REST, MCP, and custom transport bindings.
type MerchantService interface {
	CatalogService
	LocationService
	CartService
	CheckoutService
}

// Handlers groups optional capability-scoped server handlers for merchants that
// implement a subset of UCP capabilities (for example, Checkout-only or
// CatalogSearch-only).
type Handlers struct {
	Catalog       CatalogService
	CatalogSearch CatalogSearchService
	CatalogLookup CatalogLookupService
	Location      LocationService
	Cart          CartService
	Checkout      CheckoutService
}

func (h Handlers) catalogSearchService() CatalogSearchService {
	if h.CatalogSearch != nil {
		return h.CatalogSearch
	}
	return h.Catalog
}

func (h Handlers) catalogLookupService() CatalogLookupService {
	if h.CatalogLookup != nil {
		return h.CatalogLookup
	}
	if h.Catalog != nil {
		if svc, ok := h.Catalog.(CatalogLookupService); ok {
			return svc
		}
	}
	return nil
}

// ProfileOption configures [BuildMerchantProfile].
type ProfileOption func(*profileBuildConfig)

type profileBuildConfig struct {
	signingKeys           []discovery.SigningKey
	paymentHandlers       map[string][]discovery.PaymentHandlerEntry
	extensions            map[string][]discovery.CapabilityEntry
	mapOrder              map[string][]string
	restEndpoint          string
	mcpEndpoint           string
	allowInsecureLoopback bool
}

// WithProfileSigningKeys sets the JWK signing keys advertised on the built profile.
func WithProfileSigningKeys(keys ...discovery.SigningKey) ProfileOption {
	return func(c *profileBuildConfig) {
		c.signingKeys = append(c.signingKeys, keys...)
	}
}

// WithProfilePaymentHandlers merges payment handler entries into the built
// profile's ucp.payment_handlers map.
func WithProfilePaymentHandlers(handlers map[string][]discovery.PaymentHandlerEntry) ProfileOption {
	return func(c *profileBuildConfig) {
		if len(handlers) == 0 {
			return
		}
		if c.paymentHandlers == nil {
			c.paymentHandlers = make(map[string][]discovery.PaymentHandlerEntry, len(handlers))
		}
		for name, entries := range handlers {
			for _, h := range entries {
				h.Config = bytes.Clone(h.Config)
				c.paymentHandlers[name] = append(c.paymentHandlers[name], h)
			}
		}
	}
}

// WithProfileExtensions merges capability extensions (such as AP2 mandate,
// discount, or loyalty) into the built profile's ucp.capabilities map.
func WithProfileExtensions(exts map[string][]discovery.CapabilityEntry) ProfileOption {
	return func(c *profileBuildConfig) {
		if len(exts) == 0 {
			return
		}
		if c.extensions == nil {
			c.extensions = make(map[string][]discovery.CapabilityEntry, len(exts))
		}
		for name, entries := range exts {
			for _, ext := range entries {
				ext.Extends = slices.Clone(ext.Extends)
				ext.Config = bytes.Clone(ext.Config)
				ext.Extensions = schema.CloneExtensions(ext.Extensions)
				c.extensions[name] = append(c.extensions[name], ext)
			}
		}
	}
}

// WithProfileMapOrder sets preferred traversal orderings in ucp.map_order on
// the built profile.
func WithProfileMapOrder(order map[string][]string) ProfileOption {
	return func(c *profileBuildConfig) {
		if len(order) == 0 {
			return
		}
		if c.mapOrder == nil {
			c.mapOrder = make(map[string][]string, len(order))
		}
		for k, v := range order {
			c.mapOrder[k] = slices.Clone(v)
		}
	}
}

// WithProfileRESTEndpoint declares the REST transport endpoint on the built profile.
func WithProfileRESTEndpoint(endpoint string) ProfileOption {
	return func(c *profileBuildConfig) {
		c.restEndpoint = strings.TrimSpace(endpoint)
	}
}

// WithProfileMCPEndpoint declares the MCP transport endpoint on the built profile.
func WithProfileMCPEndpoint(endpoint string) ProfileOption {
	return func(c *profileBuildConfig) {
		c.mcpEndpoint = strings.TrimSpace(endpoint)
	}
}

// WithProfileAllowInsecureLoopback permits plain HTTP loopback endpoints when
// validating the profile constructed by [BuildMerchantProfile].
func WithProfileAllowInsecureLoopback(allow bool) ProfileOption {
	return func(c *profileBuildConfig) {
		c.allowInsecureLoopback = allow
	}
}

// BuildMerchantProfile constructs a validated /.well-known/ucp [discovery.Profile]
// advertising only the capabilities implemented in h.
func BuildMerchantProfile(baseURL, specVersion string, h Handlers, opts ...ProfileOption) (*discovery.Profile, error) {
	var cfg profileBuildConfig
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	ver := cmp.Or(strings.TrimSpace(specVersion), schema.SpecVersion)
	urlOpts := discovery.URLValidationOptions{AllowInsecureLoopback: cfg.allowInsecureLoopback}
	if strings.TrimSpace(baseURL) != "" {
		if _, err := discovery.ValidateURLWithOptions(baseURL, urlOpts); err != nil {
			return nil, fmt.Errorf("transport: invalid baseURL %q: %w", baseURL, err)
		}
	}

	var shoppingBindings []discovery.ServiceBinding
	if cfg.restEndpoint != "" {
		u, err := discovery.ValidateEndpointURLWithOptions(cfg.restEndpoint, urlOpts)
		if err != nil {
			return nil, fmt.Errorf("transport: invalid REST endpoint %q: %w", cfg.restEndpoint, err)
		}
		shoppingBindings = append(shoppingBindings, discovery.ServiceBinding{
			Version:   ver,
			Spec:      "https://ucp.dev/" + ver + "/specification/overview",
			Transport: string(TransportREST),
			Schema:    "https://ucp.dev/" + ver + "/services/shopping/rest.openapi.json",
			Endpoint:  u.String(),
		})
	}
	if cfg.mcpEndpoint != "" {
		u, err := discovery.ValidateEndpointURLWithOptions(cfg.mcpEndpoint, urlOpts)
		if err != nil {
			return nil, fmt.Errorf("transport: invalid MCP endpoint %q: %w", cfg.mcpEndpoint, err)
		}
		shoppingBindings = append(shoppingBindings, discovery.ServiceBinding{
			Version:   ver,
			Spec:      "https://ucp.dev/" + ver + "/specification/overview",
			Transport: string(TransportMCP),
			Schema:    "https://ucp.dev/" + ver + "/services/shopping/mcp.openrpc.json",
			Endpoint:  u.String(),
		})
	}
	services := make(map[string][]discovery.ServiceBinding)
	if len(shoppingBindings) > 0 {
		services[DefaultShoppingService] = shoppingBindings
	}

	caps := make(map[string][]discovery.CapabilityEntry)
	if h.Catalog != nil {
		caps[schema.CapabilityCatalogID] = []discovery.CapabilityEntry{{
			Version: ver,
			Spec:    "https://ucp.dev/" + ver + "/specification/catalog",
			Schema:  "https://ucp.dev/" + ver + "/schemas/catalog.schema.json",
		}}
	}
	if h.catalogSearchService() != nil {
		caps[schema.CapabilityCatalogSearchID] = []discovery.CapabilityEntry{{
			Version: ver,
			Spec:    "https://ucp.dev/" + ver + "/specification/catalog",
			Schema:  "https://ucp.dev/" + ver + "/schemas/catalog.schema.json",
		}}
	}
	if h.catalogLookupService() != nil {
		caps[schema.CapabilityCatalogLookupID] = []discovery.CapabilityEntry{{
			Version: ver,
			Spec:    "https://ucp.dev/" + ver + "/specification/catalog",
			Schema:  "https://ucp.dev/" + ver + "/schemas/catalog.schema.json",
		}}
	}
	if h.Location != nil {
		caps[schema.CapabilityLocationID] = []discovery.CapabilityEntry{{
			Version: ver,
			Spec:    "https://ucp.dev/" + ver + "/specification/location",
			Schema:  "https://ucp.dev/" + ver + "/schemas/location.schema.json",
		}}
	}
	if h.Cart != nil {
		caps[schema.CapabilityCartID] = []discovery.CapabilityEntry{{
			Version: ver,
			Spec:    "https://ucp.dev/" + ver + "/specification/cart",
			Schema:  "https://ucp.dev/" + ver + "/schemas/cart.schema.json",
		}}
	}
	if h.Checkout != nil {
		caps[schema.CapabilityCheckoutID] = []discovery.CapabilityEntry{{
			Version: ver,
			Spec:    "https://ucp.dev/" + ver + "/specification/checkout",
			Schema:  "https://ucp.dev/" + ver + "/schemas/checkout.schema.json",
		}}
	}
	for _, name := range slices.Sorted(maps.Keys(cfg.extensions)) {
		for _, ext := range cfg.extensions[name] {
			cp := ext
			if cp.Version == "" {
				cp.Version = ver
			}
			cp.Extends = slices.Clone(ext.Extends)
			cp.Config = bytes.Clone(ext.Config)
			cp.Extensions = schema.CloneExtensions(ext.Extensions)
			caps[name] = append(caps[name], cp)
		}
	}

	paymentHandlers := make(map[string][]discovery.PaymentHandlerEntry, len(cfg.paymentHandlers))
	for _, name := range slices.Sorted(maps.Keys(cfg.paymentHandlers)) {
		for _, hEntry := range cfg.paymentHandlers[name] {
			cp := hEntry
			if cp.Version == "" {
				cp.Version = ver
			}
			cp.Config = bytes.Clone(hEntry.Config)
			paymentHandlers[name] = append(paymentHandlers[name], cp)
		}
	}

	var mapOrder map[string][]string
	if len(cfg.mapOrder) > 0 {
		mapOrder = make(map[string][]string, len(cfg.mapOrder))
		for k, v := range cfg.mapOrder {
			mapOrder[k] = slices.Clone(v)
		}
	}

	prof := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version:         ver,
			Services:        services,
			Capabilities:    caps,
			PaymentHandlers: paymentHandlers,
			MapOrder:        mapOrder,
		},
		Keys: slices.Clone(cfg.signingKeys),
	}
	if err := discovery.VerifyProfileAuthoritiesWithOptions(prof, urlOpts); err != nil {
		return nil, err
	}
	return prof, nil
}

type idempotencyContextKey struct{}
type callContextKey struct{}

// WithIdempotencyKey attaches an explicit idempotency key to ctx for outbound calls.
func WithIdempotencyKey(ctx context.Context, key string) context.Context {
	if key == "" {
		return ctx
	}
	return context.WithValue(ctx, idempotencyContextKey{}, key)
}

// IdempotencyKeyFromContext returns any explicit idempotency key stored in ctx.
func IdempotencyKeyFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	v, _ := ctx.Value(idempotencyContextKey{}).(string)
	return v
}

// CallContext carries negotiated protocol metadata into [MerchantService] calls.
type CallContext struct {
	Transport       TransportKind
	Operation       string
	ResourceID      string
	AgentProfileURL string
	AgentProfile    *discovery.Profile
	Session         *negotiate.NegotiatedSession
	UCPMeta         *schema.UCPMeta
	IdempotencyKey  string
	CheckoutSession *CheckoutSessionRecord
	Identity        *identity.LinkedIdentity
}

// ContextWithCall attaches call metadata to ctx.
func ContextWithCall(ctx context.Context, call *CallContext) context.Context {
	if call == nil {
		return ctx
	}
	return context.WithValue(ctx, callContextKey{}, call)
}

// CallFromContext extracts negotiated call metadata attached by [ServiceWrapper].
func CallFromContext(ctx context.Context) (*CallContext, bool) {
	if ctx == nil {
		return nil, false
	}
	v, ok := ctx.Value(callContextKey{}).(*CallContext)
	return v, ok && v != nil
}
