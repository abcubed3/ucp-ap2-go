// Package transport defines capability-scoped UCP 2026-08-25 client and
// merchant service interfaces, transport extension bindings (REST, MCP, A2A,
// and Embedded Checkout), and shared server protocol enforcement.
package transport

import (
	"cmp"
	"context"
	"fmt"
	"iter"
	"slices"
	"strings"

	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/negotiate"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
)

// Standard UCP operation identifiers used for routing, telemetry, and MCP mapping.
const (
	OpSearchCatalog     = "search_catalog"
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

// CatalogClient exposes UCP catalog search and item lookup operations.
type CatalogClient interface {
	SearchCatalog(ctx context.Context, req *schema.CatalogSearchRequest) iter.Seq2[*schema.CatalogItem, error]
	SearchCatalogPage(ctx context.Context, req *schema.CatalogSearchRequest) (*schema.CatalogSearchResponse, error)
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

// CatalogService defines the server-side UCP catalog capability handlers.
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
// implement a subset of UCP capabilities (for example, Checkout-only).
type Handlers struct {
	Catalog  CatalogService
	Location LocationService
	Cart     CartService
	Checkout CheckoutService
}

// ProfileOption configures [BuildMerchantProfile].
type ProfileOption func(*profileBuildConfig)

type profileBuildConfig struct {
	signingKeys           []discovery.SigningKey
	paymentHandlers       []discovery.PaymentHandlerRef
	extensions            []discovery.Capability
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

// WithProfilePaymentHandlers sets the payment handlers advertised on the built profile.
func WithProfilePaymentHandlers(handlers ...discovery.PaymentHandlerRef) ProfileOption {
	return func(c *profileBuildConfig) {
		c.paymentHandlers = append(c.paymentHandlers, handlers...)
	}
}

// WithProfileExtensions appends capability extensions (such as AP2 mandate,
// discount, or loyalty) to the built profile.
func WithProfileExtensions(exts ...discovery.Capability) ProfileOption {
	return func(c *profileBuildConfig) {
		c.extensions = append(c.extensions, exts...)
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

	svcEntry := discovery.ServiceEntry{
		Version: ver,
		Spec:    "https://ucp.dev/" + ver + "/specification/overview",
	}
	if cfg.restEndpoint != "" {
		u, err := discovery.ValidateEndpointURLWithOptions(cfg.restEndpoint, urlOpts)
		if err != nil {
			return nil, fmt.Errorf("transport: invalid REST endpoint %q: %w", cfg.restEndpoint, err)
		}
		svcEntry.REST = &schema.TransportBinding{
			Schema:   "https://ucp.dev/" + ver + "/services/shopping/rest.openapi.json",
			Endpoint: u.String(),
		}
	}
	if cfg.mcpEndpoint != "" {
		u, err := discovery.ValidateEndpointURLWithOptions(cfg.mcpEndpoint, urlOpts)
		if err != nil {
			return nil, fmt.Errorf("transport: invalid MCP endpoint %q: %w", cfg.mcpEndpoint, err)
		}
		svcEntry.MCP = &schema.TransportBinding{
			Schema:   "https://ucp.dev/" + ver + "/services/shopping/mcp.openrpc.json",
			Endpoint: u.String(),
		}
	}

	var caps []discovery.Capability
	if h.Catalog != nil {
		caps = append(caps, discovery.Capability{
			Name:    schema.CapabilityCatalogID,
			Version: ver,
			Spec:    "https://ucp.dev/" + ver + "/specification/catalog",
			Schema:  "https://ucp.dev/" + ver + "/schemas/catalog.schema.json",
		})
	}
	if h.Location != nil {
		caps = append(caps, discovery.Capability{
			Name:    schema.CapabilityLocationID,
			Version: ver,
			Spec:    "https://ucp.dev/" + ver + "/specification/location",
			Schema:  "https://ucp.dev/" + ver + "/schemas/location.schema.json",
		})
	}
	if h.Cart != nil {
		caps = append(caps, discovery.Capability{
			Name:    schema.CapabilityCartID,
			Version: ver,
			Spec:    "https://ucp.dev/" + ver + "/specification/cart",
			Schema:  "https://ucp.dev/" + ver + "/schemas/cart.schema.json",
		})
	}
	if h.Checkout != nil {
		caps = append(caps, discovery.Capability{
			Name:    schema.CapabilityCheckoutID,
			Version: ver,
			Spec:    "https://ucp.dev/" + ver + "/specification/checkout",
			Schema:  "https://ucp.dev/" + ver + "/schemas/checkout.schema.json",
		})
	}
	for _, ext := range cfg.extensions {
		cp := ext
		if cp.Version == "" {
			cp.Version = ver
		}
		cp.Extends = slices.Clone(ext.Extends)
		cp.Config = slices.Clone(ext.Config)
		cp.Extensions = schema.CloneExtensions(ext.Extensions)
		caps = append(caps, cp)
	}

	prof := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version: ver,
			Services: map[string]discovery.ServiceEntry{
				DefaultShoppingService: svcEntry,
			},
			Capabilities: caps,
		},
		SigningKeys: slices.Clone(cfg.signingKeys),
	}
	if len(cfg.paymentHandlers) > 0 {
		prof.Payment = &discovery.PaymentConfig{
			Handlers: slices.Clone(cfg.paymentHandlers),
		}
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
