// Package rest implements the UCP 2026-08-25 HTTP/JSON REST client and
// merchant http.Handler bindings.
package rest

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"encoding/json"
	"errors"
	"fmt"
	"iter"
	"log/slog"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/identity"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/signing"
	"github.com/abcubed3/ucp-ap2-go/ucp/telemetry"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport"
)

// ClientOption configures a REST [Client].
type ClientOption func(*Client)

// WithHTTPClient injects a custom *http.Client (HTTP redirects remain blocked).
func WithHTTPClient(client *http.Client) ClientOption {
	return func(c *Client) { c.cfg.HTTPClient = client }
}

// WithAllowPrivateNetworks permits loopback and private network targets for local testing.
func WithAllowPrivateNetworks(allow bool) ClientOption {
	return func(c *Client) { c.cfg.AllowPrivateNetworks = allow }
}

// WithAllowInsecureLoopback permits plain HTTP targets strictly on localhost,
// 127.0.0.1, and [::1] for local development while keeping private networks blocked.
func WithAllowInsecureLoopback(allow bool) ClientOption {
	return func(c *Client) { c.cfg.AllowInsecureLoopback = allow }
}

// WithNegotiatedVersion attaches a negotiated UCP version hint to outbound
// UCP-Agent headers and transport telemetry events.
func WithNegotiatedVersion(version string) ClientOption {
	return func(c *Client) { c.cfg.NegotiatedVersion = version }
}

// WithAgentProfileURL sets the UCP-Agent profile URL sent on outbound requests.
func WithAgentProfileURL(profileURL string) ClientOption {
	return func(c *Client) { c.cfg.AgentProfileURL = profileURL }
}

// WithSigningKey enables RFC 9421 ecdsa-p256-sha256 request signing on outbound requests.
func WithSigningKey(keyID string, priv *ecdsa.PrivateKey) ClientOption {
	return func(c *Client) {
		c.cfg.SigningKeyID = keyID
		c.cfg.SigningKey = priv
		c.cfg.SigningSigner = nil
	}
}

// WithSigner enables RFC 9421 ecdsa-p256-sha256 request signing using a [crypto.Signer] (such as KMS or HSM).
func WithSigner(keyID string, signer crypto.Signer) ClientOption {
	return func(c *Client) {
		c.cfg.SigningKeyID = keyID
		c.cfg.SigningSigner = signer
		c.cfg.SigningKey = nil
	}
}

// WithClock overrides the clock used for retry timing, request signatures, and telemetry.
func WithClock(clock func() time.Time) ClientOption {
	return func(c *Client) {
		if clock != nil {
			c.cfg.Clock = clock
		}
	}
}

// WithTelemetryHook attaches a [telemetry.Hook] to receive client transport events.
func WithTelemetryHook(hook telemetry.Hook) ClientOption {
	return func(c *Client) { c.cfg.TelemetryHook = hook }
}

// WithLogger enables structured [log/slog] diagnostics on the REST client via
// [telemetry.SlogHook]. When combined with [WithTelemetryHook], both hooks
// receive every event via [telemetry.MultiHook].
func WithLogger(logger *slog.Logger) ClientOption {
	return func(c *Client) { c.cfg.Logger = logger }
}

// WithDebugLogging enables verbose [log/slog] diagnostics on the REST client.
// When no explicit logger is configured via [WithLogger], [slog.Default] is used.
func WithDebugLogging(enabled bool) ClientOption {
	return func(c *Client) { c.cfg.DebugLogging = enabled }
}

// WithRetryBackoffs overrides the transient 429/502/503/504 retry backoff schedule.
func WithRetryBackoffs(delays []time.Duration) ClientOption {
	return func(c *Client) {
		if delays != nil {
			c.cfg.RetryBackoffs = slices.Clone(delays)
		}
	}
}

// WithRequestTimeout sets the per-attempt timeout when ctx carries no deadline.
func WithRequestTimeout(d time.Duration) ClientOption {
	return func(c *Client) {
		if d > 0 {
			c.cfg.RequestTimeout = d
		}
	}
}

// WithBearerToken attaches a static OAuth 2.0 Bearer access token sent in the
// Authorization header on outbound REST requests (never logged or emitted in telemetry).
func WithBearerToken(token string) ClientOption {
	return func(c *Client) { c.cfg.TokenSource = identity.StaticTokenSource(token) }
}

// WithTokenSource configures a dynamic [identity.TokenSource] supplying OAuth 2.0
// Bearer access tokens for outbound REST requests.
func WithTokenSource(ts identity.TokenSource) ClientOption {
	return func(c *Client) { c.cfg.TokenSource = ts }
}

// Client implements [transport.CommerceClient] over the UCP 2026-08-25 REST binding.
type Client struct {
	endpoint string
	cfg      transport.HTTPClientConfig
}

var (
	_ transport.CommerceClient     = (*Client)(nil)
	_ transport.AskClient          = (*Client)(nil)
	_ transport.OrderClient        = (*Client)(nil)
	_ transport.FullCommerceClient = (*Client)(nil)
)

// NewClient constructs a UCP REST client bound to endpoint (validated with
// [discovery.ValidateEndpointURLWithOptions]: HTTPS-only unless
// [WithAllowInsecureLoopback] is enabled, no trailing slash, no userinfo,
// no query/fragment). Any configured signer is eagerly validated to be ECDSA P-256.
func NewClient(endpoint string, opts ...ClientOption) (*Client, error) {
	c := &Client{}
	for _, opt := range opts {
		if opt != nil {
			opt(c)
		}
	}
	urlOpts := discovery.URLValidationOptions{
		AllowInsecureLoopback: c.cfg.AllowInsecureLoopback,
	}
	u, err := discovery.ValidateEndpointURLWithOptions(endpoint, urlOpts)
	if err != nil {
		return nil, fmt.Errorf("rest: invalid endpoint %q: %w", endpoint, err)
	}
	c.endpoint = u.String()
	if c.cfg.AgentProfileURL != "" {
		au, err := discovery.ValidateURLWithOptions(c.cfg.AgentProfileURL, urlOpts)
		if err != nil {
			return nil, fmt.Errorf("rest: invalid agent profile URL %q: %w", c.cfg.AgentProfileURL, err)
		}
		c.cfg.AgentProfileURL = au.String()
	}
	if c.cfg.SigningSigner != nil {
		cached, err := signing.ValidateP256Signer(c.cfg.SigningSigner)
		if err != nil {
			return nil, fmt.Errorf("rest: invalid signer: %w", err)
		}
		c.cfg.SigningSigner = cached
	}
	if c.cfg.SigningKey != nil {
		if _, err := signing.ValidateP256Signer(c.cfg.SigningKey); err != nil {
			return nil, fmt.Errorf("rest: invalid signing key: %w", err)
		}
	}
	c.cfg.Normalize()
	return c, nil
}

// NewClientFromProfile resolves the REST transport binding for
// [transport.DefaultShoppingService] from profile and constructs a [*Client].
func NewClientFromProfile(profile *discovery.Profile, opts ...ClientOption) (*Client, error) {
	return newClientFromProfileService(profile, transport.DefaultShoppingService, false, opts...)
}

// NewCommonClientFromProfile resolves the REST transport binding for
// [transport.DefaultCommonService] (for Location and Ask capabilities) from
// profile, falling back to [transport.DefaultShoppingService] only when legacy
// profiles omit dev.ucp.common.
func NewCommonClientFromProfile(profile *discovery.Profile, opts ...ClientOption) (*Client, error) {
	return newClientFromProfileService(profile, transport.DefaultCommonService, true, opts...)
}

func newClientFromProfileService(profile *discovery.Profile, service string, fallbackCommon bool, opts ...ClientOption) (*Client, error) {
	probe := &Client{}
	for _, opt := range opts {
		if opt != nil {
			opt(probe)
		}
	}
	urlOpts := discovery.URLValidationOptions{
		AllowInsecureLoopback: probe.cfg.AllowInsecureLoopback,
	}
	var (
		bindings transport.ServiceBindings
		err      error
	)
	if fallbackCommon {
		bindings, err = transport.DiscoverCommonServiceBindingsWithOptions(profile, urlOpts)
	} else {
		bindings, err = transport.DiscoverServiceBindingsWithOptions(profile, service, urlOpts)
	}
	if err != nil {
		return nil, fmt.Errorf("rest: discovering %s binding: %w", service, err)
	}
	binding, ok := bindings[transport.TransportREST]
	if !ok || binding == nil || binding.Endpoint == "" {
		return nil, fmt.Errorf("%w: service %q has no rest endpoint", transport.ErrUnsupportedTransport, service)
	}
	return NewClient(binding.Endpoint, opts...)
}

const maxPaginationPages = 1000

// SearchCatalogPage fetches a single page of catalog results from POST /catalog/search.
func (c *Client) SearchCatalogPage(ctx context.Context, req *schema.CatalogSearchRequest) (*schema.CatalogSearchResponse, error) {
	if c == nil {
		return nil, errors.New("rest: nil client")
	}
	var curReq schema.CatalogSearchRequest
	if req != nil {
		curReq = *req
	}
	return doJSON[schema.CatalogSearchResponse](ctx, c, http.MethodPost, "/catalog/search", transport.OpSearchCatalog, &curReq, false)
}

// SearchCatalog iterates across paginated results from POST /catalog/search.
func (c *Client) SearchCatalog(ctx context.Context, req *schema.CatalogSearchRequest) iter.Seq2[*schema.CatalogItem, error] {
	return func(yield func(*schema.CatalogItem, error) bool) {
		var curReq schema.CatalogSearchRequest
		if req != nil {
			curReq = *req
		}
		seenCursors := make(map[string]struct{})
		if curReq.Cursor != "" {
			seenCursors[curReq.Cursor] = struct{}{}
		}
		for range maxPaginationPages {
			resp, err := c.SearchCatalogPage(ctx, &curReq)
			if err != nil {
				yield(nil, err)
				return
			}
			for i := range resp.Items {
				item := resp.Items[i]
				if !yield(&item, nil) {
					return
				}
			}
			if resp.NextCursor == "" {
				return
			}
			if _, seen := seenCursors[resp.NextCursor]; seen {
				return
			}
			seenCursors[resp.NextCursor] = struct{}{}
			curReq.Cursor = resp.NextCursor
		}
	}
}

// LookupCatalog resolves a batch of product, variant, or SKU IDs via POST /catalog/lookup.
func (c *Client) LookupCatalog(ctx context.Context, req *schema.CatalogLookupRequest) (*schema.CatalogLookupResponse, error) {
	if req == nil {
		return nil, fmt.Errorf("%w: catalog lookup request is required", transport.ErrInvalidRequest)
	}
	if err := req.Validate(); err != nil {
		return nil, fmt.Errorf("%w: %w", transport.ErrInvalidRequest, err)
	}
	return doJSON[schema.CatalogLookupResponse](ctx, c, http.MethodPost, "/catalog/lookup", transport.OpLookupCatalog, req, false)
}

// GetProduct retrieves detailed product information via GET /catalog/products/{id},
// encoding optional variant option filters (?option[k]=v) and buyer context parameters.
func (c *Client) GetProduct(ctx context.Context, req *schema.GetProductRequest) (*schema.CatalogItem, error) {
	if req == nil || req.ID == "" {
		return nil, fmt.Errorf("%w: product id is required", transport.ErrInvalidRequest)
	}
	if err := req.Validate(); err != nil {
		return nil, fmt.Errorf("%w: %w", transport.ErrInvalidRequest, err)
	}
	path := "/catalog/products/" + url.PathEscape(req.ID)
	q := url.Values{}
	for _, k := range slices.Sorted(maps.Keys(req.Options)) {
		if k != "" {
			q.Set("option["+k+"]", req.Options[k])
		}
	}
	if req.Context != nil {
		if req.Context.AddressCountry != "" {
			q.Set("address_country", req.Context.AddressCountry)
		}
		if req.Context.Region != "" {
			q.Set("region", req.Context.Region)
		}
		if req.Context.PostalCode != "" {
			q.Set("postal_code", req.Context.PostalCode)
		}
		if req.Context.Currency != "" {
			q.Set("currency", req.Context.Currency)
		}
		if req.Context.Locale != "" {
			q.Set("locale", req.Context.Locale)
		}
		if req.Context.LocationID != "" {
			q.Set("location_id", req.Context.LocationID)
		}
	}
	if encoded := q.Encode(); encoded != "" {
		path += "?" + encoded
	}
	return doJSON[schema.CatalogItem](ctx, c, http.MethodGet, path, transport.OpGetProduct, nil, false)
}

// LookupCatalogItem fetches a single catalog item via GET /catalog/items/{id}.
func (c *Client) LookupCatalogItem(ctx context.Context, id string) (*schema.CatalogItem, error) {
	if id == "" {
		return nil, fmt.Errorf("%w: catalog item id is required", transport.ErrInvalidRequest)
	}
	return doJSON[schema.CatalogItem](ctx, c, http.MethodGet, "/catalog/items/"+url.PathEscape(id), transport.OpLookupCatalogItem, nil, false)
}

// SearchLocationsPage fetches a single page of location results from POST /locations/search.
func (c *Client) SearchLocationsPage(ctx context.Context, req *schema.LocationSearchRequest) (*schema.LocationSearchResponse, error) {
	if c == nil {
		return nil, errors.New("rest: nil client")
	}
	var curReq schema.LocationSearchRequest
	if req != nil {
		curReq = *req
	}
	return doJSON[schema.LocationSearchResponse](ctx, c, http.MethodPost, "/locations/search", transport.OpSearchLocations, &curReq, false)
}

// SearchLocations iterates across paginated results from POST /locations/search.
func (c *Client) SearchLocations(ctx context.Context, req *schema.LocationSearchRequest) iter.Seq2[*schema.Location, error] {
	return func(yield func(*schema.Location, error) bool) {
		var curReq schema.LocationSearchRequest
		if req != nil {
			curReq = *req
		}
		seenCursors := make(map[string]struct{})
		if curReq.Cursor != "" {
			seenCursors[curReq.Cursor] = struct{}{}
		}
		for range maxPaginationPages {
			resp, err := c.SearchLocationsPage(ctx, &curReq)
			if err != nil {
				yield(nil, err)
				return
			}
			for i := range resp.Locations {
				loc := resp.Locations[i]
				if !yield(&loc, nil) {
					return
				}
			}
			if resp.NextCursor == "" {
				return
			}
			if _, seen := seenCursors[resp.NextCursor]; seen {
				return
			}
			seenCursors[resp.NextCursor] = struct{}{}
			curReq.Cursor = resp.NextCursor
		}
	}
}

// LookupLocation fetches a single location via GET /locations/{id}.
func (c *Client) LookupLocation(ctx context.Context, id string) (*schema.Location, error) {
	if id == "" {
		return nil, fmt.Errorf("%w: location id is required", transport.ErrInvalidRequest)
	}
	return doJSON[schema.Location](ctx, c, http.MethodGet, "/locations/"+url.PathEscape(id), transport.OpLookupLocation, nil, false)
}

// LookupLocations batch-fetches locations via POST /locations/lookup.
func (c *Client) LookupLocations(ctx context.Context, req *schema.LocationLookupRequest) (*schema.LocationLookupResponse, error) {
	if req == nil {
		return nil, fmt.Errorf("%w: location lookup request is required", transport.ErrInvalidRequest)
	}
	if err := req.Validate(); err != nil {
		return nil, fmt.Errorf("%w: %w", transport.ErrInvalidRequest, err)
	}
	return doJSON[schema.LocationLookupResponse](ctx, c, http.MethodPost, "/locations/lookup", transport.OpLookupLocations, req, false)
}

// Ask sends a read-only dev.ucp.common.ask query via POST /ask.
func (c *Client) Ask(ctx context.Context, req *schema.AskRequest) (*schema.AskResponse, error) {
	if req == nil {
		return nil, fmt.Errorf("%w: ask request is required", transport.ErrInvalidRequest)
	}
	if err := req.Validate(); err != nil {
		return nil, fmt.Errorf("%w: %w", transport.ErrInvalidRequest, err)
	}
	return doJSON[schema.AskResponse](ctx, c, http.MethodPost, "/ask", transport.OpAsk, req, false)
}

// CreateCart creates a shopping cart via POST /carts.
func (c *Client) CreateCart(ctx context.Context, req *schema.CreateCartRequest) (*schema.Cart, error) {
	if req == nil {
		return nil, fmt.Errorf("%w: create cart request is required", transport.ErrInvalidRequest)
	}
	return doJSON[schema.Cart](ctx, c, http.MethodPost, "/carts", transport.OpCreateCart, req, true)
}

// GetCart retrieves a shopping cart via GET /carts/{id}.
func (c *Client) GetCart(ctx context.Context, id string) (*schema.Cart, error) {
	if id == "" {
		return nil, fmt.Errorf("%w: cart id is required", transport.ErrInvalidRequest)
	}
	return doJSON[schema.Cart](ctx, c, http.MethodGet, "/carts/"+url.PathEscape(id), transport.OpGetCart, nil, false)
}

// UpdateCart updates a shopping cart via PUT /carts/{id}.
func (c *Client) UpdateCart(ctx context.Context, id string, req *schema.UpdateCartRequest) (*schema.Cart, error) {
	if id == "" || req == nil {
		return nil, fmt.Errorf("%w: cart id and request are required", transport.ErrInvalidRequest)
	}
	return doJSON[schema.Cart](ctx, c, http.MethodPut, "/carts/"+url.PathEscape(id), transport.OpUpdateCart, req, true)
}

// CancelCart cancels a shopping cart via POST /carts/{id}/cancel.
func (c *Client) CancelCart(ctx context.Context, id string) (*schema.Cart, error) {
	if id == "" {
		return nil, fmt.Errorf("%w: cart id is required", transport.ErrInvalidRequest)
	}
	return doJSON[schema.Cart](ctx, c, http.MethodPost, "/carts/"+url.PathEscape(id)+"/cancel", transport.OpCancelCart, nil, true)
}

// CreateCheckout creates a checkout session via POST /checkout-sessions.
func (c *Client) CreateCheckout(ctx context.Context, req *schema.CreateCheckoutRequest) (*schema.Checkout, error) {
	if req == nil {
		return nil, fmt.Errorf("%w: create checkout request is required", transport.ErrInvalidRequest)
	}
	return c.doCheckout(ctx, http.MethodPost, "/checkout-sessions", transport.OpCreateCheckout, req, true)
}

// GetCheckout retrieves a checkout session via GET /checkout-sessions/{id}.
func (c *Client) GetCheckout(ctx context.Context, id string) (*schema.Checkout, error) {
	if id == "" {
		return nil, fmt.Errorf("%w: checkout id is required", transport.ErrInvalidRequest)
	}
	return c.doCheckout(ctx, http.MethodGet, "/checkout-sessions/"+url.PathEscape(id), transport.OpGetCheckout, nil, false)
}

// UpdateCheckout updates a checkout session via PUT /checkout-sessions/{id}.
func (c *Client) UpdateCheckout(ctx context.Context, id string, req *schema.UpdateCheckoutRequest) (*schema.Checkout, error) {
	if id == "" || req == nil {
		return nil, fmt.Errorf("%w: checkout id and request are required", transport.ErrInvalidRequest)
	}
	return c.doCheckout(ctx, http.MethodPut, "/checkout-sessions/"+url.PathEscape(id), transport.OpUpdateCheckout, req, true)
}

// CompleteCheckout completes a checkout session via POST /checkout-sessions/{id}/complete.
func (c *Client) CompleteCheckout(ctx context.Context, id string, req *schema.CompleteCheckoutRequest) (*schema.Checkout, error) {
	if id == "" {
		return nil, fmt.Errorf("%w: checkout id is required", transport.ErrInvalidRequest)
	}
	if req == nil {
		req = &schema.CompleteCheckoutRequest{}
	}
	return c.doCheckout(ctx, http.MethodPost, "/checkout-sessions/"+url.PathEscape(id)+"/complete", transport.OpCompleteCheckout, req, true)
}

// CancelCheckout cancels a checkout session via POST /checkout-sessions/{id}/cancel.
func (c *Client) CancelCheckout(ctx context.Context, id string) (*schema.Checkout, error) {
	if id == "" {
		return nil, fmt.Errorf("%w: checkout id is required", transport.ErrInvalidRequest)
	}
	return c.doCheckout(ctx, http.MethodPost, "/checkout-sessions/"+url.PathEscape(id)+"/cancel", transport.OpCancelCheckout, nil, true)
}

// GetOrder retrieves an order via GET /orders/{id}.
func (c *Client) GetOrder(ctx context.Context, id string) (*schema.Order, error) {
	if id == "" {
		return nil, fmt.Errorf("%w: order id is required", transport.ErrInvalidRequest)
	}
	return doJSON[schema.Order](ctx, c, http.MethodGet, "/orders/"+url.PathEscape(id), transport.OpGetOrder, nil, false)
}

// UpdateOrder updates an order via PUT /orders/{id}.
func (c *Client) UpdateOrder(ctx context.Context, id string, req *schema.Order) (*schema.Order, error) {
	if id == "" || req == nil {
		return nil, fmt.Errorf("%w: order id and request are required", transport.ErrInvalidRequest)
	}
	body := req
	if body.ID == "" {
		cp := *req
		cp.ID = id
		body = &cp
	}
	return doJSON[schema.Order](ctx, c, http.MethodPut, "/orders/"+url.PathEscape(id), transport.OpUpdateOrder, body, true)
}

// CancelOrder cancels an order via POST /orders/{id}/cancel.
func (c *Client) CancelOrder(ctx context.Context, id string) (*schema.Order, error) {
	if id == "" {
		return nil, fmt.Errorf("%w: order id is required", transport.ErrInvalidRequest)
	}
	return doJSON[schema.Order](ctx, c, http.MethodPost, "/orders/"+url.PathEscape(id)+"/cancel", transport.OpCancelOrder, nil, true)
}

func (c *Client) doCheckout(ctx context.Context, method, path, op string, reqBody any, mutating bool) (*schema.Checkout, error) {
	buildReq, err := c.prepareRequest(ctx, method, path, op, reqBody, mutating)
	if err != nil {
		return nil, err
	}
	return transport.DoHTTPAndDecodeCheckoutWithRetry(ctx, &c.cfg, transport.TransportREST, op, buildReq)
}

func doJSON[T any](ctx context.Context, c *Client, method, path, op string, reqBody any, mutating bool) (*T, error) {
	buildReq, err := c.prepareRequest(ctx, method, path, op, reqBody, mutating)
	if err != nil {
		return nil, err
	}
	return transport.DoHTTPAndDecodeWithRetry[T](ctx, &c.cfg, transport.TransportREST, op, buildReq)
}

func (c *Client) prepareRequest(ctx context.Context, method, path, op string, reqBody any, mutating bool) (func(context.Context) (*http.Request, error), error) {
	if c == nil {
		return nil, errors.New("rest: nil client")
	}
	var payload []byte
	var err error
	if reqBody != nil {
		payload, err = json.Marshal(reqBody)
		if err != nil {
			return nil, fmt.Errorf("%w: encoding %s request: %w", transport.ErrInvalidRequest, op, err)
		}
	}

	idemKey := transport.IdempotencyKeyFromContext(ctx)
	if mutating && idemKey == "" {
		idemKey, err = transport.GenerateIdempotencyKey()
		if err != nil {
			return nil, err
		}
	}

	target := c.endpoint + path
	status, respHeader, respBody, err := transport.DoHTTPWithRetry(ctx, &c.cfg, transport.TransportREST, op, func(reqCtx context.Context) (*http.Request, error) {
	return func(reqCtx context.Context) (*http.Request, error) {
		var bodyReader *bytes.Reader
		var req *http.Request
		var rErr error
		if payload != nil {
			bodyReader = bytes.NewReader(payload)
			req, rErr = http.NewRequestWithContext(reqCtx, method, target, bodyReader)
		} else {
			req, rErr = http.NewRequestWithContext(reqCtx, method, target, nil)
		}
		if rErr != nil {
			return nil, rErr
		}
		req.Header.Set("Accept", "application/json")
		if payload != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if idemKey != "" {
			req.Header.Set("Idempotency-Key", idemKey)
		}
		return req, nil
	})
	if err != nil {
		return nil, err
	}
	if status < 200 || status >= 300 {
		return nil, transport.DecodeHTTPErrorWithHeader(status, respHeader, respBody)
	}
	return respBody, nil
	}, nil
}
