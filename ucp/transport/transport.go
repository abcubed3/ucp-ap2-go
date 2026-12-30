// Package transport defines capability-scoped UCP 2026-08-25 client and
// merchant service interfaces, transport extension bindings (REST, MCP, A2A,
// and Embedded Checkout), and shared server protocol enforcement.
package transport

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"iter"
	"maps"
	"slices"
	"strings"

	"ucp.abcubed3.dev/discovery"
	"ucp.abcubed3.dev/identity"
	"ucp.abcubed3.dev/negotiate"
	"ucp.abcubed3.dev/schema"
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
	OpLookupLocations   = "lookup_locations"
	OpAsk               = "ask"
	OpCreateCart        = "create_cart"
	OpGetCart           = "get_cart"
	OpUpdateCart        = "update_cart"
	OpCancelCart        = "cancel_cart"
	OpCreateCheckout    = "create_checkout"
	OpGetCheckout       = "get_checkout"
	OpUpdateCheckout    = "update_checkout"
	OpCompleteCheckout  = "complete_checkout"
	OpCancelCheckout    = "cancel_checkout"
	OpGetOrder          = "get_order"
	OpUpdateOrder       = "update_order"
	OpCancelOrder       = "cancel_order"
)

// AskCodeOperationNotPerformed is the UCP message code signaling that a
// read-only dev.ucp.common.ask request declined to perform a state mutation.
const AskCodeOperationNotPerformed = "operation_not_performed"

// AskOperationNotPerformedMessage constructs a sanitized [schema.CheckoutMessage]
// with code "operation_not_performed" for read-only dev.ucp.common.ask handlers
// when a caller prompt asks to execute a state-mutating action.
func AskOperationNotPerformedMessage(detail string) schema.CheckoutMessage {
	msg := SanitizeMessage(detail)
	if msg == "" {
		msg = "ask is read-only and cannot perform state-changing operations"
	}
	return schema.CheckoutMessage{
		Type:         "warning",
		Code:         AskCodeOperationNotPerformed,
		Presentation: schema.MessagePresentationInline,
		Message:      msg,
	}
}

// AskCanPersonalize reports whether ctx carries a verified linked identity
// holding the dev.ucp.common.ask:read OAuth scope permitting personalized
// dev.ucp.common.ask responses.
func AskCanPersonalize(ctx context.Context) (*identity.LinkedIdentity, bool) {
	call, ok := CallFromContext(ctx)
	if !ok || call.Identity == nil {
		return nil, false
	}
	if !call.Identity.HasScope(identity.ScopeAskRead) {
		return nil, false
	}
	return call.Identity, true
}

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
	LookupLocations(ctx context.Context, req *schema.LocationLookupRequest) (*schema.LocationLookupResponse, error)
}

// AskClient exposes UCP read-only Q&A operations (dev.ucp.common.ask).
type AskClient interface {
	Ask(ctx context.Context, req *schema.AskRequest) (*schema.AskResponse, error)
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

// OrderClient exposes UCP order management lifecycle operations.
type OrderClient interface {
	GetOrder(ctx context.Context, id string) (*schema.Order, error)
	UpdateOrder(ctx context.Context, id string, req *schema.Order) (*schema.Order, error)
	CancelOrder(ctx context.Context, id string) (*schema.Order, error)
}

// CommerceClient combines the core UCP shopping capability clients.
type CommerceClient interface {
	CatalogClient
	LocationClient
	CartClient
	CheckoutClient
}

// FullCommerceClient combines [CommerceClient] with [OrderClient].
type FullCommerceClient interface {
	CommerceClient
	OrderClient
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
	LookupLocations(ctx context.Context, req *schema.LocationLookupRequest) (*schema.LocationLookupResponse, error)
}

// AskService defines the server-side UCP read-only Q&A capability handler (dev.ucp.common.ask).
type AskService interface {
	Ask(ctx context.Context, req *schema.AskRequest) (*schema.AskResponse, error)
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

// CheckoutWireFinalizer is an optional interface a [CheckoutService] may
// implement to post-process the exact versioned wire JSON of a checkout after
// the typed adapter has encoded it with a non-canonical [schema.VersionCodec]
// (for example a legacy "2026-01-11" down-conversion registered via
// [WithLegacyCodecs]).
//
// The typed adapter invokes FinalizeCheckoutWire only when specVersion differs
// from [schema.SpecVersion]; raw holds the down-converted bytes that will be
// served to the caller and the returned bytes replace them. ap2bridge uses this
// hook to re-sign ap2.merchant_authorization over (and record the session
// digest of) the exact legacy wire JSON rather than the canonical encoding.
type CheckoutWireFinalizer interface {
	FinalizeCheckoutWire(ctx context.Context, op, specVersion string, chk *schema.Checkout, raw []byte, session *negotiate.NegotiatedSession) ([]byte, error)
}

// OrderService defines the server-side UCP order management capability handlers.
type OrderService interface {
	GetOrder(ctx context.Context, id string) (*schema.Order, error)
	UpdateOrder(ctx context.Context, id string, req *schema.Order) (*schema.Order, error)
	CancelOrder(ctx context.Context, id string) (*schema.Order, error)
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
	Ask           AskService
	Cart          CartService
	Checkout      CheckoutService
	Order         OrderService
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
	a2aEndpoint           string
	connectEndpoint       string
	grpcEndpoint          string
	embeddedContinueURL   string
	embeddedOrigins       []string
	embeddedConfig        json.RawMessage
	commonRESTEndpoint    string
	commonMCPEndpoint     string
	commonA2AEndpoint     string
	commonConnectEndpoint string
	commonGRPCEndpoint    string
	foodRESTEndpoint      string
	foodMCPEndpoint       string
	foodA2AEndpoint       string
	foodCapabilities      []string
	foodVersion           string
	lodgingRESTEndpoint   string
	lodgingMCPEndpoint    string
	lodgingA2AEndpoint    string
	lodgingEnabled        bool
	lodgingCancellation   bool
	orderWebhookURL       string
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

// WithProfileFulfillment advertises dev.ucp.shopping.fulfillment with optional
// business fulfillment configuration (multi_destination, method_combinations).
// When extends is empty, it defaults to [schema.CapabilityCheckoutID].
func WithProfileFulfillment(cfg *schema.BusinessFulfillmentConfig, extends ...string) ProfileOption {
	return func(c *profileBuildConfig) {
		extParents := slices.Clone(extends)
		if len(extParents) == 0 {
			extParents = []string{schema.CapabilityCheckoutID}
		}
		var rawCfg json.RawMessage
		if cfg != nil {
			if b, err := json.Marshal(cfg); err == nil {
				rawCfg = b
			}
		}
		if c.extensions == nil {
			c.extensions = make(map[string][]discovery.CapabilityEntry, 1)
		}
		c.extensions[schema.FulfillmentExtensionID] = []discovery.CapabilityEntry{{
			Spec:    "https://ucp.dev/" + schema.SpecVersion + "/specification/shopping/extensions/fulfillment",
			Schema:  "https://ucp.dev/" + schema.SpecVersion + "/schemas/fulfillment.schema.json",
			Extends: extParents,
			Config:  rawCfg,
		}}
	}
}

// WithProfileBuyerConsent advertises dev.ucp.shopping.buyer_consent.
// When extends is empty, it defaults to cart and checkout.
func WithProfileBuyerConsent(extends ...string) ProfileOption {
	return func(c *profileBuildConfig) {
		extParents := slices.Clone(extends)
		if len(extParents) == 0 {
			extParents = []string{schema.CapabilityCartID, schema.CapabilityCheckoutID}
		}
		if c.extensions == nil {
			c.extensions = make(map[string][]discovery.CapabilityEntry, 1)
		}
		c.extensions[schema.BuyerConsentExtensionID] = []discovery.CapabilityEntry{{
			Spec:    "https://ucp.dev/" + schema.SpecVersion + "/specification/shopping/extensions/buyer-consent",
			Schema:  "https://ucp.dev/" + schema.SpecVersion + "/schemas/buyer_consent.schema.json",
			Extends: extParents,
		}}
	}
}

// WithProfileSplitPayments advertises dev.ucp.common.payment.split_payments
// extending checkout with optional [schema.BusinessSplitPaymentsConfig].
func WithProfileSplitPayments(cfg *schema.BusinessSplitPaymentsConfig) ProfileOption {
	return func(c *profileBuildConfig) {
		var rawCfg json.RawMessage
		if cfg != nil {
			if b, err := json.Marshal(cfg); err == nil {
				rawCfg = b
			}
		}
		if c.extensions == nil {
			c.extensions = make(map[string][]discovery.CapabilityEntry, 1)
		}
		c.extensions[schema.SplitPaymentsExtensionID] = []discovery.CapabilityEntry{{
			Spec:    "https://ucp.dev/" + schema.SpecVersion + "/specification/payment/extensions/split-payments",
			Extends: []string{schema.CapabilityCheckoutID},
			Config:  rawCfg,
		}}
	}
}

// WithProfilePaymentTerms advertises dev.ucp.common.payment.terms.
// When extends is empty, it defaults to checkout and order.
func WithProfilePaymentTerms(extends ...string) ProfileOption {
	return func(c *profileBuildConfig) {
		extParents := slices.Clone(extends)
		if len(extParents) == 0 {
			extParents = []string{schema.CapabilityCheckoutID, schema.CapabilityOrderID}
		}
		if c.extensions == nil {
			c.extensions = make(map[string][]discovery.CapabilityEntry, 1)
		}
		c.extensions[schema.PaymentTermsExtensionID] = []discovery.CapabilityEntry{{
			Spec:    "https://ucp.dev/" + schema.SpecVersion + "/specification/payment/extensions/terms",
			Extends: extParents,
		}}
	}
}

// WithProfileDiscount advertises dev.ucp.shopping.discount.
// When extends is empty, it defaults to cart and checkout.
func WithProfileDiscount(extends ...string) ProfileOption {
	return func(c *profileBuildConfig) {
		extParents := slices.Clone(extends)
		if len(extParents) == 0 {
			extParents = []string{schema.CapabilityCartID, schema.CapabilityCheckoutID}
		}
		if c.extensions == nil {
			c.extensions = make(map[string][]discovery.CapabilityEntry, 1)
		}
		c.extensions[schema.DiscountExtensionID] = []discovery.CapabilityEntry{{
			Spec:    "https://ucp.dev/" + schema.SpecVersion + "/specification/shopping/extensions/discount",
			Schema:  "https://ucp.dev/" + schema.SpecVersion + "/schemas/discount.schema.json",
			Extends: extParents,
		}}
	}
}

// WithProfileLoyalty advertises dev.ucp.common.loyalty.
// When extends is empty, it defaults to catalog search, catalog lookup, cart, and checkout.
func WithProfileLoyalty(extends ...string) ProfileOption {
	return func(c *profileBuildConfig) {
		extParents := slices.Clone(extends)
		if len(extParents) == 0 {
			extParents = []string{
				schema.CapabilityCatalogSearchID,
				schema.CapabilityCatalogLookupID,
				schema.CapabilityCartID,
				schema.CapabilityCheckoutID,
			}
		}
		if c.extensions == nil {
			c.extensions = make(map[string][]discovery.CapabilityEntry, 1)
		}
		c.extensions[schema.LoyaltyExtensionID] = []discovery.CapabilityEntry{{
			Spec:    "https://ucp.dev/" + schema.SpecVersion + "/specification/common/extensions/loyalty",
			Schema:  "https://ucp.dev/" + schema.SpecVersion + "/schemas/loyalty.schema.json",
			Extends: extParents,
		}}
	}
}

// WithProfileAP2Mandate advertises dev.ucp.common.payment.ap2_mandate extending
// dev.ucp.shopping.checkout with vp_formats_supported (defaulting to
// {"dc+sd-jwt": {}} plus any additional formats).
func WithProfileAP2Mandate(vpFormats ...string) ProfileOption {
	return func(c *profileBuildConfig) {
		formats := make(map[string]json.RawMessage, 1+len(vpFormats))
		formats[negotiate.VPFormatDCSDJWT] = json.RawMessage(`{}`)
		for _, f := range vpFormats {
			trimmed := strings.TrimSpace(f)
			if trimmed != "" {
				formats[trimmed] = json.RawMessage(`{}`)
			}
		}
		rawCfg, err := json.Marshal(negotiate.AP2MandateCapabilityConfig{
			VPFormatsSupported: formats,
		})
		if err != nil {
			return
		}
		if c.extensions == nil {
			c.extensions = make(map[string][]discovery.CapabilityEntry, 1)
		}
		c.extensions[schema.AP2MandateExtensionID] = []discovery.CapabilityEntry{{
			Spec:    "https://ucp.dev/" + schema.SpecVersion + "/specification/payment/extensions/ap2-mandates",
			Schema:  "https://ucp.dev/" + schema.SpecVersion + "/schemas/payment_ap2_mandate.schema.json",
			Extends: []string{schema.CapabilityCheckoutID},
			Config:  rawCfg,
		}}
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

// WithProfileA2AEndpoint declares the A2A transport endpoint (Agent Card URL or
// A2A JSON-RPC endpoint) on the built profile.
func WithProfileA2AEndpoint(endpoint string) ProfileOption {
	return func(c *profileBuildConfig) {
		c.a2aEndpoint = strings.TrimSpace(endpoint)
	}
}

// WithProfileConnectEndpoint declares the ConnectRPC transport endpoint on the built profile.
func WithProfileConnectEndpoint(endpoint string) ProfileOption {
	return func(c *profileBuildConfig) {
		c.connectEndpoint = strings.TrimSpace(endpoint)
	}
}

// WithProfileGRPCEndpoint declares the gRPC transport endpoint on the built profile.
func WithProfileGRPCEndpoint(endpoint string) ProfileOption {
	return func(c *profileBuildConfig) {
		c.grpcEndpoint = strings.TrimSpace(endpoint)
	}
}

// WithProfileEmbeddedBinding declares the UCP Embedded Checkout Protocol (ECP)
// transport binding on the built profile with its continue_url, strict
// allowed_origins list, and optional binding config JSON.
func WithProfileEmbeddedBinding(continueURL string, allowedOrigins []string, config ...json.RawMessage) ProfileOption {
	return func(c *profileBuildConfig) {
		c.embeddedContinueURL = strings.TrimSpace(continueURL)
		c.embeddedOrigins = slices.Clone(allowedOrigins)
		if len(config) > 0 {
			c.embeddedConfig = bytes.Clone(config[0])
		}
	}
}

// WithProfileCommonRESTEndpoint declares the REST transport endpoint for the
// dev.ucp.common service on the built profile. When omitted, common
// capabilities default to the endpoint configured by [WithProfileRESTEndpoint].
func WithProfileCommonRESTEndpoint(endpoint string) ProfileOption {
	return func(c *profileBuildConfig) {
		c.commonRESTEndpoint = strings.TrimSpace(endpoint)
	}
}

// WithProfileCommonMCPEndpoint declares the MCP transport endpoint for the
// dev.ucp.common service on the built profile. When omitted, common
// capabilities default to the endpoint configured by [WithProfileMCPEndpoint].
func WithProfileCommonMCPEndpoint(endpoint string) ProfileOption {
	return func(c *profileBuildConfig) {
		c.commonMCPEndpoint = strings.TrimSpace(endpoint)
	}
}

// WithProfileCommonA2AEndpoint declares the A2A transport endpoint for the
// dev.ucp.common service on the built profile. When omitted, common
// capabilities default to the endpoint configured by [WithProfileA2AEndpoint].
func WithProfileCommonA2AEndpoint(endpoint string) ProfileOption {
	return func(c *profileBuildConfig) {
		c.commonA2AEndpoint = strings.TrimSpace(endpoint)
	}
}

// WithProfileCommonConnectEndpoint declares the ConnectRPC transport endpoint for the
// dev.ucp.common service on the built profile. When omitted, common
// capabilities default to the endpoint configured by [WithProfileConnectEndpoint].
func WithProfileCommonConnectEndpoint(endpoint string) ProfileOption {
	return func(c *profileBuildConfig) {
		c.commonConnectEndpoint = strings.TrimSpace(endpoint)
	}
}

// WithProfileCommonGRPCEndpoint declares the gRPC transport endpoint for the
// dev.ucp.common service on the built profile. When omitted, common
// capabilities default to the endpoint configured by [WithProfileGRPCEndpoint].
func WithProfileCommonGRPCEndpoint(endpoint string) ProfileOption {
	return func(c *profileBuildConfig) {
		c.commonGRPCEndpoint = strings.TrimSpace(endpoint)
	}
}

// WithProfileFoodRESTEndpoint declares the REST transport endpoint for the
// dev.ucp.food draft service on the built profile. When omitted and dev.ucp.food
// capabilities are declared, it defaults to [WithProfileRESTEndpoint].
func WithProfileFoodRESTEndpoint(endpoint string) ProfileOption {
	return func(c *profileBuildConfig) {
		c.foodRESTEndpoint = strings.TrimSpace(endpoint)
	}
}

// WithProfileFoodMCPEndpoint declares the MCP transport endpoint for the
// dev.ucp.food draft service on the built profile. When omitted and dev.ucp.food
// capabilities are declared, it defaults to [WithProfileMCPEndpoint].
func WithProfileFoodMCPEndpoint(endpoint string) ProfileOption {
	return func(c *profileBuildConfig) {
		c.foodMCPEndpoint = strings.TrimSpace(endpoint)
	}
}

// WithProfileFoodA2AEndpoint declares the A2A transport endpoint for the
// dev.ucp.food draft service on the built profile. When omitted and dev.ucp.food
// capabilities are declared, it defaults to [WithProfileA2AEndpoint].
func WithProfileFoodA2AEndpoint(endpoint string) ProfileOption {
	return func(c *profileBuildConfig) {
		c.foodA2AEndpoint = strings.TrimSpace(endpoint)
	}
}

// WithProfileFoodCapabilities opts in to advertising draft dev.ucp.food.*
// capabilities (such as [schema.CapabilityFoodCheckoutID],
// [schema.FoodFulfillmentExtensionID], and [schema.FoodTipExtensionID]) and
// registers the dev.ucp.food service bindings on the built profile.
// When called with no arguments, it registers checkout, fulfillment, and tip.
func WithProfileFoodCapabilities(caps ...string) ProfileOption {
	return func(c *profileBuildConfig) {
		if len(caps) == 0 {
			c.foodCapabilities = append(c.foodCapabilities,
				schema.CapabilityFoodCheckoutID,
				schema.FoodFulfillmentExtensionID,
				schema.FoodTipExtensionID,
			)
			return
		}
		for _, capID := range caps {
			if trimmed := strings.TrimSpace(capID); trimmed != "" {
				c.foodCapabilities = append(c.foodCapabilities, trimmed)
			}
		}
	}
}

// WithProfileFoodVersion overrides the version label advertised on draft
// dev.ucp.food service bindings and capabilities (defaults to "draft").
func WithProfileFoodVersion(version string) ProfileOption {
	return func(c *profileBuildConfig) {
		c.foodVersion = strings.TrimSpace(version)
	}
}

// WithProfileLodgingCapabilities advertises UCP Draft lodging vertical
// capabilities (dev.ucp.lodging, dev.ucp.lodging.booking, and optionally
// dev.ucp.lodging.policy.cancellation) and registers [DefaultLodgingService]
// bindings on the built profile.
func WithProfileLodgingCapabilities(includeCancellationPolicy bool) ProfileOption {
	return func(c *profileBuildConfig) {
		c.lodgingEnabled = true
		c.lodgingCancellation = includeCancellationPolicy
	}
}

// WithProfileLodgingRESTEndpoint declares the REST transport endpoint for the
// dev.ucp.lodging service on the built profile. When omitted, lodging
// capabilities default to the endpoint configured by [WithProfileRESTEndpoint].
func WithProfileLodgingRESTEndpoint(endpoint string) ProfileOption {
	return func(c *profileBuildConfig) {
		c.lodgingRESTEndpoint = strings.TrimSpace(endpoint)
	}
}

// WithProfileLodgingMCPEndpoint declares the MCP transport endpoint for the
// dev.ucp.lodging service on the built profile. When omitted, lodging
// capabilities default to the endpoint configured by [WithProfileMCPEndpoint].
func WithProfileLodgingMCPEndpoint(endpoint string) ProfileOption {
	return func(c *profileBuildConfig) {
		c.lodgingMCPEndpoint = strings.TrimSpace(endpoint)
	}
}

// WithProfileLodgingA2AEndpoint declares the A2A transport endpoint for the
// dev.ucp.lodging service on the built profile. When omitted, lodging
// capabilities default to the endpoint configured by [WithProfileA2AEndpoint].
func WithProfileLodgingA2AEndpoint(endpoint string) ProfileOption {
	return func(c *profileBuildConfig) {
		c.lodgingA2AEndpoint = strings.TrimSpace(endpoint)
	}
}

// WithOrderWebhookURL configures config.webhook_url on the advertised
// dev.ucp.shopping.order capability entry (commonly used for platform/agent
// profiles that receive signed order lifecycle webhooks).
func WithOrderWebhookURL(webhookURL string) ProfileOption {
	return func(c *profileBuildConfig) {
		c.orderWebhookURL = strings.TrimSpace(webhookURL)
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
			return nil, fmt.Errorf("transport: invalid baseURL %q: %w", discovery.ScrubURLForTelemetry(baseURL), err)
		}
	}

	var shoppingBindings []discovery.ServiceBinding
	if cfg.restEndpoint != "" {
		u, err := discovery.ValidateEndpointURLWithOptions(cfg.restEndpoint, urlOpts)
		if err != nil {
			return nil, fmt.Errorf("transport: invalid REST endpoint %q: %w", discovery.ScrubURLForTelemetry(cfg.restEndpoint), err)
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
			return nil, fmt.Errorf("transport: invalid MCP endpoint %q: %w", discovery.ScrubURLForTelemetry(cfg.mcpEndpoint), err)
		}
		shoppingBindings = append(shoppingBindings, discovery.ServiceBinding{
			Version:   ver,
			Spec:      "https://ucp.dev/" + ver + "/specification/overview",
			Transport: string(TransportMCP),
			Schema:    "https://ucp.dev/" + ver + "/services/shopping/mcp.openrpc.json",
			Endpoint:  u.String(),
		})
	}
	if cfg.a2aEndpoint != "" {
		u, err := discovery.ValidateEndpointURLWithOptions(cfg.a2aEndpoint, urlOpts)
		if err != nil {
			return nil, fmt.Errorf("transport: invalid A2A endpoint %q: %w", discovery.ScrubURLForTelemetry(cfg.a2aEndpoint), err)
		}
		shoppingBindings = append(shoppingBindings, discovery.ServiceBinding{
			Version:   ver,
			Spec:      "https://ucp.dev/" + ver + "/specification/overview",
			Transport: string(TransportA2A),
			Schema:    "https://ucp.dev/" + ver + "/services/shopping/a2a.agent.json",
			Endpoint:  u.String(),
		})
	}
	if cfg.connectEndpoint != "" {
		u, err := discovery.ValidateEndpointURLWithOptions(cfg.connectEndpoint, urlOpts)
		if err != nil {
			return nil, fmt.Errorf("transport: invalid Connect endpoint %q: %w", discovery.ScrubURLForTelemetry(cfg.connectEndpoint), err)
		}
		shoppingBindings = append(shoppingBindings, discovery.ServiceBinding{
			Version:   ver,
			Spec:      "https://ucp.dev/" + ver + "/specification/overview",
			Transport: string(TransportConnect),
			Schema:    "https://ucp.dev/" + ver + "/services/shopping/connect.proto",
			Endpoint:  u.String(),
		})
	}
	if cfg.grpcEndpoint != "" {
		u, err := discovery.ValidateEndpointURLWithOptions(cfg.grpcEndpoint, urlOpts)
		if err != nil {
			return nil, fmt.Errorf("transport: invalid gRPC endpoint %q: %w", discovery.ScrubURLForTelemetry(cfg.grpcEndpoint), err)
		}
		shoppingBindings = append(shoppingBindings, discovery.ServiceBinding{
			Version:   ver,
			Spec:      "https://ucp.dev/" + ver + "/specification/overview",
			Transport: string(TransportGRPC),
			Schema:    "https://ucp.dev/" + ver + "/services/shopping/grpc.proto",
			Endpoint:  u.String(),
		})
	}
	if cfg.embeddedContinueURL != "" {
		desc := &EmbeddedHandoffDescriptor{
			ContinueURL:    cfg.embeddedContinueURL,
			AllowedOrigins: slices.Clone(cfg.embeddedOrigins),
		}
		if err := desc.ValidateWithOptions(urlOpts); err != nil {
			return nil, fmt.Errorf("transport: invalid embedded binding: %w", err)
		}
		binding := discovery.ServiceBinding{
			Version:        ver,
			Spec:           "https://ucp.dev/" + ver + "/specification/overview",
			Transport:      string(TransportEmbedded),
			Schema:         "https://ucp.dev/" + ver + "/services/shopping/embedded.json",
			ContinueURL:    cfg.embeddedContinueURL,
			AllowedOrigins: slices.Clone(cfg.embeddedOrigins),
			Config:         bytes.Clone(cfg.embeddedConfig),
		}
		if len(bytes.TrimSpace(binding.Config)) > 0 {
			if _, err := schema.ParseEmbeddedBindingConfig(binding); err != nil {
				return nil, fmt.Errorf("transport: invalid embedded binding config: %w", err)
			}
		}
		shoppingBindings = append(shoppingBindings, binding)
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
		locEntry := discovery.CapabilityEntry{
			Version: ver,
			Spec:    "https://ucp.dev/" + ver + "/specification/location",
			Schema:  "https://ucp.dev/" + ver + "/schemas/location.schema.json",
		}
		caps[schema.CapabilityLocationID] = []discovery.CapabilityEntry{locEntry}
		caps[schema.CapabilityLocationSearchID] = []discovery.CapabilityEntry{locEntry}
		caps[schema.CapabilityLocationLookupID] = []discovery.CapabilityEntry{locEntry}
	}
	if h.Ask != nil {
		caps[schema.CapabilityAskID] = []discovery.CapabilityEntry{{
			Version: ver,
			Spec:    "https://ucp.dev/" + ver + "/specification/ask",
			Schema:  "https://ucp.dev/" + ver + "/schemas/ask.schema.json",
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
	if h.Order != nil || cfg.orderWebhookURL != "" {
		entry := discovery.CapabilityEntry{
			Version: ver,
			Spec:    "https://ucp.dev/" + ver + "/specification/order",
			Schema:  "https://ucp.dev/" + ver + "/schemas/order.schema.json",
		}
		if cfg.orderWebhookURL != "" {
			wu, err := discovery.ValidateURLWithOptions(cfg.orderWebhookURL, urlOpts)
			if err != nil {
				return nil, fmt.Errorf("transport: invalid order webhook URL %q: %w", cfg.orderWebhookURL, err)
			}
			rawCfg, mErr := json.Marshal(struct {
				WebhookURL string `json:"webhook_url"`
			}{WebhookURL: wu.String()})
			if mErr != nil {
				return nil, fmt.Errorf("transport: marshaling order capability config: %w", mErr)
			}
			entry.Config = rawCfg
		}
		caps[schema.CapabilityOrderID] = []discovery.CapabilityEntry{entry}
	}
	if cfg.lodgingEnabled {
		lodgingCaps := negotiate.LodgingCapabilities(ver, cfg.lodgingCancellation)
		for _, name := range slices.Sorted(maps.Keys(lodgingCaps)) {
			caps[name] = append(caps[name], lodgingCaps[name]...)
		}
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
	ensureAP2VPFormatsConfig(caps[schema.AP2MandateExtensionID])

	foodVer := cmp.Or(cfg.foodVersion, detectFoodCapabilityVersion(caps), "draft")
	for _, capID := range cfg.foodCapabilities {
		if len(caps[capID]) > 0 {
			continue
		}
		entry := buildFoodCapabilityEntry(capID, foodVer)
		caps[capID] = []discovery.CapabilityEntry{entry}
	}

	if hasFoodServiceCapability(caps) || cfg.foodRESTEndpoint != "" || cfg.foodMCPEndpoint != "" || cfg.foodA2AEndpoint != "" {
		var foodBindings []discovery.ServiceBinding
		foodREST := cmp.Or(cfg.foodRESTEndpoint, cfg.restEndpoint)
		if foodREST != "" {
			u, err := discovery.ValidateEndpointURLWithOptions(foodREST, urlOpts)
			if err != nil {
				return nil, fmt.Errorf("transport: invalid food REST endpoint %q: %w", foodREST, err)
			}
			foodBindings = append(foodBindings, discovery.ServiceBinding{
				Version:   foodVer,
				Spec:      "https://ucp.dev/" + foodVer + "/specification/food",
				Transport: string(TransportREST),
				Schema:    "https://ucp.dev/" + foodVer + "/services/food/rest.openapi.json",
				Endpoint:  u.String(),
			})
		}
		foodMCP := cmp.Or(cfg.foodMCPEndpoint, cfg.mcpEndpoint)
		if foodMCP != "" {
			u, err := discovery.ValidateEndpointURLWithOptions(foodMCP, urlOpts)
			if err != nil {
				return nil, fmt.Errorf("transport: invalid food MCP endpoint %q: %w", foodMCP, err)
			}
			foodBindings = append(foodBindings, discovery.ServiceBinding{
				Version:   foodVer,
				Spec:      "https://ucp.dev/" + foodVer + "/specification/food",
				Transport: string(TransportMCP),
				Schema:    "https://ucp.dev/" + foodVer + "/services/food/mcp.openrpc.json",
				Endpoint:  u.String(),
			})
		}
		foodA2A := cmp.Or(cfg.foodA2AEndpoint, cfg.a2aEndpoint)
		if foodA2A != "" {
			u, err := discovery.ValidateEndpointURLWithOptions(foodA2A, urlOpts)
			if err != nil {
				return nil, fmt.Errorf("transport: invalid food A2A endpoint %q: %w", foodA2A, err)
			}
			foodBindings = append(foodBindings, discovery.ServiceBinding{
				Version:   foodVer,
				Spec:      "https://ucp.dev/" + foodVer + "/specification/food",
				Transport: string(TransportA2A),
				Schema:    "https://ucp.dev/" + foodVer + "/services/food/a2a.agent.json",
				Endpoint:  u.String(),
			})
		}
		if len(foodBindings) > 0 {
			services[DefaultFoodService] = foodBindings
		}
	}

	if hasCommonServiceCapability(caps) || cfg.commonRESTEndpoint != "" || cfg.commonMCPEndpoint != "" || cfg.commonA2AEndpoint != "" || cfg.commonConnectEndpoint != "" || cfg.commonGRPCEndpoint != "" {
		var commonBindings []discovery.ServiceBinding
		commonREST := cmp.Or(cfg.commonRESTEndpoint, cfg.restEndpoint)
		if commonREST != "" {
			u, err := discovery.ValidateEndpointURLWithOptions(commonREST, urlOpts)
			if err != nil {
				return nil, fmt.Errorf("transport: invalid common REST endpoint %q: %w", discovery.ScrubURLForTelemetry(commonREST), err)
			}
			commonBindings = append(commonBindings, discovery.ServiceBinding{
				Version:   ver,
				Spec:      "https://ucp.dev/" + ver + "/specification/overview",
				Transport: string(TransportREST),
				Schema:    "https://ucp.dev/" + ver + "/services/common/rest.openapi.json",
				Endpoint:  u.String(),
			})
		}
		commonMCP := cmp.Or(cfg.commonMCPEndpoint, cfg.mcpEndpoint)
		if commonMCP != "" {
			u, err := discovery.ValidateEndpointURLWithOptions(commonMCP, urlOpts)
			if err != nil {
				return nil, fmt.Errorf("transport: invalid common MCP endpoint %q: %w", discovery.ScrubURLForTelemetry(commonMCP), err)
			}
			commonBindings = append(commonBindings, discovery.ServiceBinding{
				Version:   ver,
				Spec:      "https://ucp.dev/" + ver + "/specification/overview",
				Transport: string(TransportMCP),
				Schema:    "https://ucp.dev/" + ver + "/services/common/mcp.openrpc.json",
				Endpoint:  u.String(),
			})
		}
		commonA2A := cmp.Or(cfg.commonA2AEndpoint, cfg.a2aEndpoint)
		if commonA2A != "" {
			u, err := discovery.ValidateEndpointURLWithOptions(commonA2A, urlOpts)
			if err != nil {
				return nil, fmt.Errorf("transport: invalid common A2A endpoint %q: %w", discovery.ScrubURLForTelemetry(commonA2A), err)
			}
			commonBindings = append(commonBindings, discovery.ServiceBinding{
				Version:   ver,
				Spec:      "https://ucp.dev/" + ver + "/specification/overview",
				Transport: string(TransportA2A),
				Schema:    "https://ucp.dev/" + ver + "/services/common/a2a.agent.json",
				Endpoint:  u.String(),
			})
		}
		commonConnect := cmp.Or(cfg.commonConnectEndpoint, cfg.connectEndpoint)
		if commonConnect != "" {
			u, err := discovery.ValidateEndpointURLWithOptions(commonConnect, urlOpts)
			if err != nil {
				return nil, fmt.Errorf("transport: invalid common Connect endpoint %q: %w", discovery.ScrubURLForTelemetry(commonConnect), err)
			}
			commonBindings = append(commonBindings, discovery.ServiceBinding{
				Version:   ver,
				Spec:      "https://ucp.dev/" + ver + "/specification/overview",
				Transport: string(TransportConnect),
				Schema:    "https://ucp.dev/" + ver + "/services/common/connect.proto",
				Endpoint:  u.String(),
			})
		}
		commonGRPC := cmp.Or(cfg.commonGRPCEndpoint, cfg.grpcEndpoint)
		if commonGRPC != "" {
			u, err := discovery.ValidateEndpointURLWithOptions(commonGRPC, urlOpts)
			if err != nil {
				return nil, fmt.Errorf("transport: invalid common gRPC endpoint %q: %w", discovery.ScrubURLForTelemetry(commonGRPC), err)
			}
			commonBindings = append(commonBindings, discovery.ServiceBinding{
				Version:   ver,
				Spec:      "https://ucp.dev/" + ver + "/specification/overview",
				Transport: string(TransportGRPC),
				Schema:    "https://ucp.dev/" + ver + "/services/common/grpc.proto",
				Endpoint:  u.String(),
			})
		}
		if len(commonBindings) > 0 {
			services[DefaultCommonService] = commonBindings
		}
	}

	if hasLodgingServiceCapability(caps) || cfg.lodgingRESTEndpoint != "" || cfg.lodgingMCPEndpoint != "" || cfg.lodgingA2AEndpoint != "" {
		var lodgingBindings []discovery.ServiceBinding
		lodgingREST := cmp.Or(cfg.lodgingRESTEndpoint, cfg.restEndpoint)
		if lodgingREST != "" {
			u, err := discovery.ValidateEndpointURLWithOptions(lodgingREST, urlOpts)
			if err != nil {
				return nil, fmt.Errorf("transport: invalid lodging REST endpoint %q: %w", lodgingREST, err)
			}
			lodgingBindings = append(lodgingBindings, discovery.ServiceBinding{
				Version:   ver,
				Spec:      "https://ucp.dev/draft/specification/lodging",
				Transport: string(TransportREST),
				Schema:    "https://ucp.dev/draft/schemas/lodging.schema.json",
				Endpoint:  u.String(),
			})
		}
		lodgingMCP := cmp.Or(cfg.lodgingMCPEndpoint, cfg.mcpEndpoint)
		if lodgingMCP != "" {
			u, err := discovery.ValidateEndpointURLWithOptions(lodgingMCP, urlOpts)
			if err != nil {
				return nil, fmt.Errorf("transport: invalid lodging MCP endpoint %q: %w", lodgingMCP, err)
			}
			lodgingBindings = append(lodgingBindings, discovery.ServiceBinding{
				Version:   ver,
				Spec:      "https://ucp.dev/draft/specification/lodging",
				Transport: string(TransportMCP),
				Schema:    "https://ucp.dev/draft/schemas/lodging.schema.json",
				Endpoint:  u.String(),
			})
		}
		lodgingA2A := cmp.Or(cfg.lodgingA2AEndpoint, cfg.a2aEndpoint)
		if lodgingA2A != "" {
			u, err := discovery.ValidateEndpointURLWithOptions(lodgingA2A, urlOpts)
			if err != nil {
				return nil, fmt.Errorf("transport: invalid lodging A2A endpoint %q: %w", lodgingA2A, err)
			}
			lodgingBindings = append(lodgingBindings, discovery.ServiceBinding{
				Version:   ver,
				Spec:      "https://ucp.dev/draft/specification/lodging",
				Transport: string(TransportA2A),
				Schema:    "https://ucp.dev/draft/schemas/lodging.schema.json",
				Endpoint:  u.String(),
			})
		}
		if len(lodgingBindings) > 0 {
			services[DefaultLodgingService] = lodgingBindings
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

func hasCommonServiceCapability(caps map[string][]discovery.CapabilityEntry) bool {
	for name, entries := range caps {
		if len(entries) == 0 || !strings.HasPrefix(name, DefaultCommonService+".") {
			continue
		}
		switch name {
		case schema.CapabilityLocationID,
			schema.CapabilityLocationSearchID,
			schema.CapabilityLocationLookupID,
			schema.CapabilityAskID,
			schema.CapabilityIdentityLinkingID:
			return true
		}
		for _, entry := range entries {
			if len(entry.Extends) == 0 {
				return true
			}
		}
	}
	return false
}

func hasFoodServiceCapability(caps map[string][]discovery.CapabilityEntry) bool {
	for name, entries := range caps {
		if len(entries) == 0 {
			continue
		}
		if name == DefaultFoodService || strings.HasPrefix(name, DefaultFoodService+".") {
			return true
		}
	}
	return false
}

func detectFoodCapabilityVersion(caps map[string][]discovery.CapabilityEntry) string {
	for _, name := range slices.Sorted(maps.Keys(caps)) {
		if name != DefaultFoodService && !strings.HasPrefix(name, DefaultFoodService+".") {
			continue
		}
		for _, entry := range caps[name] {
			if strings.TrimSpace(entry.Version) != "" {
				return strings.TrimSpace(entry.Version)
			}
		}
	}
	return ""
}

func ensureAP2VPFormatsConfig(entries []discovery.CapabilityEntry) {
	if len(entries) == 0 {
		return
	}
	defaultVP, err := json.Marshal(map[string]json.RawMessage{
		negotiate.VPFormatDCSDJWT: json.RawMessage(`{}`),
	})
	if err != nil {
		return
	}
	for i := range entries {
		trimmed := bytes.TrimSpace(entries[i].Config)
		if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
			entries[i].Config = append(json.RawMessage(nil), []byte(`{"vp_formats_supported":{"dc+sd-jwt":{}}}`)...)
			continue
		}
		var top map[string]json.RawMessage
		if err := json.Unmarshal(trimmed, &top); err != nil {
			continue
		}
		if rawVP, ok := top["vp_formats_supported"]; !ok || len(bytes.TrimSpace(rawVP)) == 0 || bytes.Equal(bytes.TrimSpace(rawVP), []byte("null")) {
			top["vp_formats_supported"] = defaultVP
			if updated, err := json.Marshal(top); err == nil {
				entries[i].Config = updated
			}
		}
	}
}

func buildFoodCapabilityEntry(capID, version string) discovery.CapabilityEntry {
	switch capID {
	case schema.CapabilityFoodCheckoutID:
		return discovery.CapabilityEntry{
			Version: version,
			Spec:    "https://ucp.dev/" + version + "/specification/food/checkout",
			Schema:  "https://ucp.dev/" + version + "/schemas/food.checkout.schema.json",
		}
	case schema.FoodFulfillmentExtensionID:
		return discovery.CapabilityEntry{
			Version: version,
			Spec:    "https://ucp.dev/" + version + "/specification/food/fulfillment",
			Schema:  "https://ucp.dev/" + version + "/schemas/food.fulfillment.schema.json",
			Extends: []string{schema.CapabilityFoodCheckoutID},
		}
	case schema.FoodTipExtensionID:
		return discovery.CapabilityEntry{
			Version: version,
			Spec:    "https://ucp.dev/" + version + "/specification/food/tip",
			Schema:  "https://ucp.dev/" + version + "/schemas/food.tip.schema.json",
			Extends: []string{schema.CapabilityFoodCheckoutID},
		}
	default:
		return discovery.CapabilityEntry{
			Version: version,
			Spec:    "https://ucp.dev/" + version + "/specification/food",
			Schema:  "https://ucp.dev/" + version + "/schemas/food.schema.json",
		}
	}
}

func hasLodgingServiceCapability(caps map[string][]discovery.CapabilityEntry) bool {
	for name, entries := range caps {
		if len(entries) == 0 {
			continue
		}
		if name == DefaultLodgingService || strings.HasPrefix(name, DefaultLodgingService+".") {
			return true
		}
	}
	return false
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
	RequestID       string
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
