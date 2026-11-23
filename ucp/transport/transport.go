// Package transport defines capability-scoped UCP 2026-08-25 client and
// merchant service interfaces, transport extension bindings (REST, MCP, A2A,
// and Embedded Checkout), and shared server protocol enforcement.
package transport

import (
	"context"
	"iter"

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
	LookupCatalogItem(ctx context.Context, id string) (*schema.CatalogItem, error)
}

// LocationClient exposes UCP store/fulfillment location discovery operations.
type LocationClient interface {
	SearchLocations(ctx context.Context, req *schema.LocationSearchRequest) iter.Seq2[*schema.Location, error]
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

// MerchantService defines the server-side handler contract shared across
// REST, MCP, and custom transport bindings.
type MerchantService interface {
	SearchCatalog(ctx context.Context, req *schema.CatalogSearchRequest) (*schema.CatalogSearchResponse, error)
	LookupCatalogItem(ctx context.Context, id string) (*schema.CatalogItem, error)
	SearchLocations(ctx context.Context, req *schema.LocationSearchRequest) (*schema.LocationSearchResponse, error)
	LookupLocation(ctx context.Context, id string) (*schema.Location, error)
	CreateCart(ctx context.Context, req *schema.CreateCartRequest) (*schema.Cart, error)
	GetCart(ctx context.Context, id string) (*schema.Cart, error)
	UpdateCart(ctx context.Context, id string, req *schema.UpdateCartRequest) (*schema.Cart, error)
	CancelCart(ctx context.Context, id string) (*schema.Cart, error)
	CreateCheckout(ctx context.Context, req *schema.CreateCheckoutRequest) (*schema.Checkout, error)
	GetCheckout(ctx context.Context, id string) (*schema.Checkout, error)
	UpdateCheckout(ctx context.Context, id string, req *schema.UpdateCheckoutRequest) (*schema.Checkout, error)
	CompleteCheckout(ctx context.Context, id string, req *schema.CompleteCheckoutRequest) (*schema.Checkout, error)
	CancelCheckout(ctx context.Context, id string) (*schema.Checkout, error)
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
