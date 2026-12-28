package backend

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	ucprpcv1 "github.com/abcubed3/ucp-ap2-go/connect/gen/ucprpcv1"
	"github.com/abcubed3/ucp-ap2-go/ucp/negotiate"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport"
)

// CatalogBackend combines [transport.CatalogService] and
// [transport.CatalogLookupService] for capability-scoped catalog microservices.
type CatalogBackend interface {
	transport.CatalogService
	transport.CatalogLookupService
}

// HandlersConfig maps each UCP capability to an internal Connect/gRPC endpoint.
// Capabilities whose specific endpoint is empty fall back to DefaultEndpoint;
// capabilities left empty when DefaultEndpoint is also empty remain nil in the
// returned [transport.Handlers].
type HandlersConfig struct {
	DefaultEndpoint  string
	CatalogEndpoint  string
	LocationEndpoint string
	AskEndpoint      string
	CartEndpoint     string
	CheckoutEndpoint string
	OrderEndpoint    string
	ClientOptions    []ClientOption
}

// NewHandlers constructs capability-scoped [transport.Handlers] backed by one
// or more internal ucp.rpc.v1.UCPService endpoints. It returns an error if all
// endpoints are empty or if any configured endpoint fails validation.
//
//nolint:gocritic // hugeParam: HandlersConfig value matches the public struct-literal API.
func NewHandlers(cfg HandlersConfig) (transport.Handlers, error) {
	resolve := func(specific string) string {
		if s := strings.TrimSpace(specific); s != "" {
			return s
		}
		return strings.TrimSpace(cfg.DefaultEndpoint)
	}

	var (
		h       transport.Handlers
		anySet  bool
		catEP   = resolve(cfg.CatalogEndpoint)
		locEP   = resolve(cfg.LocationEndpoint)
		askEP   = resolve(cfg.AskEndpoint)
		cartEP  = resolve(cfg.CartEndpoint)
		chkEP   = resolve(cfg.CheckoutEndpoint)
		orderEP = resolve(cfg.OrderEndpoint)
	)

	if catEP != "" {
		svc, err := NewCatalogService(catEP, cfg.ClientOptions...)
		if err != nil {
			return transport.Handlers{}, err
		}
		h.Catalog = svc
		h.CatalogSearch = svc
		h.CatalogLookup = svc
		anySet = true
	}
	if locEP != "" {
		svc, err := NewLocationService(locEP, cfg.ClientOptions...)
		if err != nil {
			return transport.Handlers{}, err
		}
		h.Location = svc
		anySet = true
	}
	if askEP != "" {
		svc, err := NewAskService(askEP, cfg.ClientOptions...)
		if err != nil {
			return transport.Handlers{}, err
		}
		h.Ask = svc
		anySet = true
	}
	if cartEP != "" {
		svc, err := NewCartService(cartEP, cfg.ClientOptions...)
		if err != nil {
			return transport.Handlers{}, err
		}
		h.Cart = svc
		anySet = true
	}
	if chkEP != "" {
		svc, err := NewCheckoutService(chkEP, cfg.ClientOptions...)
		if err != nil {
			return transport.Handlers{}, err
		}
		h.Checkout = svc
		anySet = true
	}
	if orderEP != "" {
		svc, err := NewOrderService(orderEP, cfg.ClientOptions...)
		if err != nil {
			return transport.Handlers{}, err
		}
		h.Order = svc
		anySet = true
	}

	if !anySet {
		return transport.Handlers{}, fmt.Errorf("backend: at least one endpoint must be configured in HandlersConfig")
	}
	return h, nil
}

// NewCatalogService returns a [CatalogBackend] calling catalog RPCs directly on
// endpoint.
func NewCatalogService(endpoint string, opts ...ClientOption) (CatalogBackend, error) {
	rt, err := newClientRuntime(endpoint, opts...)
	if err != nil {
		return nil, err
	}
	return &catalogBackend{rt: rt}, nil
}

// NewLocationService returns a [transport.LocationService] calling location RPCs
// directly on endpoint.
func NewLocationService(endpoint string, opts ...ClientOption) (transport.LocationService, error) {
	rt, err := newClientRuntime(endpoint, opts...)
	if err != nil {
		return nil, err
	}
	return &locationBackend{rt: rt}, nil
}

// NewAskService returns a [transport.AskService] calling Ask directly on
// endpoint.
func NewAskService(endpoint string, opts ...ClientOption) (transport.AskService, error) {
	rt, err := newClientRuntime(endpoint, opts...)
	if err != nil {
		return nil, err
	}
	return &askBackend{rt: rt}, nil
}

// NewCartService returns a [transport.CartService] calling cart RPCs directly
// on endpoint.
func NewCartService(endpoint string, opts ...ClientOption) (transport.CartService, error) {
	rt, err := newClientRuntime(endpoint, opts...)
	if err != nil {
		return nil, err
	}
	return &cartBackend{rt: rt}, nil
}

// NewCheckoutService returns a [transport.CheckoutService] calling checkout
// RPCs directly on endpoint and preserving raw wire JSON on returned checkouts
// via [*schema.Checkout.SetWireJSON].
func NewCheckoutService(endpoint string, opts ...ClientOption) (transport.CheckoutService, error) {
	rt, err := newClientRuntime(endpoint, opts...)
	if err != nil {
		return nil, err
	}
	return &checkoutBackend{rt: rt}, nil
}

// NewOrderService returns a [transport.OrderService] calling order RPCs
// directly on endpoint.
func NewOrderService(endpoint string, opts ...ClientOption) (transport.OrderService, error) {
	rt, err := newClientRuntime(endpoint, opts...)
	if err != nil {
		return nil, err
	}
	return &orderBackend{rt: rt}, nil
}

func callTyped[Resp any](
	ctx context.Context,
	rt *clientRuntime,
	op string,
	proc string,
	resourceID string,
	req any,
) (*Resp, []byte, error) {
	var rawReq []byte
	if req != nil {
		encoded, err := json.Marshal(req)
		if err != nil {
			return nil, nil, fmt.Errorf("%w: marshaling %s request: %w", transport.ErrInvalidRequest, op, err)
		}
		rawReq = encoded
	}

	hdr, specVer, idemKey := rt.buildContextHeaders(ctx, nil, "", "", "")
	call, _ := transport.CallFromContext(ctx)
	var agentURL string
	if call != nil {
		agentURL = call.AgentProfileURL
	}

	pbReq := &ucprpcv1.OperationRequest{
		Operation:       op,
		ResourceId:      resourceID,
		SpecVersion:     specVer,
		RawJson:         rawReq,
		IdempotencyKey:  idemKey,
		AgentProfileUrl: agentURL,
	}

	resp, _, err := rt.call(ctx, op, proc, pbReq, hdr)
	if err != nil {
		return nil, nil, err
	}

	if pbRec := resp.GetRecoverableError(); pbRec != nil {
		rec, rErr := recoverableFromProto(pbRec, rt.urlOpts)
		if rErr != nil {
			return nil, nil, rErr
		}
		return nil, nil, transport.NewRecoverableError(rec)
	}

	raw := slices.Clone(resp.GetRawJson())
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, nil, fmt.Errorf("%w: empty response body for %s", transport.ErrInvalidResponse, op)
	}

	out, recErr, err := transport.DecodeSinglePassWithOptions[Resp](raw, rt.urlOpts)
	if err != nil {
		return nil, nil, err
	}
	if recErr != nil {
		return nil, nil, recErr
	}
	return out, raw, nil
}

func callCheckout(
	ctx context.Context,
	rt *clientRuntime,
	op string,
	proc string,
	resourceID string,
	req any,
) (*schema.Checkout, error) {
	var rawReq []byte
	if req != nil {
		encoded, err := json.Marshal(req)
		if err != nil {
			return nil, fmt.Errorf("%w: marshaling %s request: %w", transport.ErrInvalidRequest, op, err)
		}
		rawReq = encoded
	}

	hdr, specVer, idemKey := rt.buildContextHeaders(ctx, nil, "", "", "")
	call, _ := transport.CallFromContext(ctx)
	var agentURL string
	if call != nil {
		agentURL = call.AgentProfileURL
	}

	pbReq := &ucprpcv1.OperationRequest{
		Operation:       op,
		ResourceId:      resourceID,
		SpecVersion:     specVer,
		RawJson:         rawReq,
		IdempotencyKey:  idemKey,
		AgentProfileUrl: agentURL,
	}

	resp, _, err := rt.call(ctx, op, proc, pbReq, hdr)
	if err != nil {
		return nil, err
	}

	if pbRec := resp.GetRecoverableError(); pbRec != nil {
		rec, rErr := recoverableFromProto(pbRec, rt.urlOpts)
		if rErr != nil {
			return nil, rErr
		}
		return nil, transport.NewRecoverableError(rec)
	}

	raw := slices.Clone(resp.GetRawJson())
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, fmt.Errorf("%w: empty response body for %s", transport.ErrInvalidResponse, op)
	}

	chk, recErr, err := transport.DecodeCheckoutSinglePassWithOptions(raw, rt.urlOpts)
	if err != nil {
		return nil, err
	}
	if recErr != nil {
		return nil, recErr
	}
	if chk != nil {
		chk.SetWireJSON(raw)
	}
	return chk, nil
}

type catalogBackend struct{ rt *clientRuntime }

func (b *catalogBackend) SearchCatalog(ctx context.Context, req *schema.CatalogSearchRequest) (*schema.CatalogSearchResponse, error) {
	if req == nil {
		req = &schema.CatalogSearchRequest{}
	}
	out, _, err := callTyped[schema.CatalogSearchResponse](ctx, b.rt, transport.OpSearchCatalog, procSearchCatalog, "", req)
	return out, err
}

func (b *catalogBackend) LookupCatalog(ctx context.Context, req *schema.CatalogLookupRequest) (*schema.CatalogLookupResponse, error) {
	if req == nil {
		return nil, fmt.Errorf("%w: catalog lookup request is required", transport.ErrInvalidRequest)
	}
	if err := req.Validate(); err != nil {
		return nil, fmt.Errorf("%w: %w", transport.ErrInvalidRequest, err)
	}
	out, _, err := callTyped[schema.CatalogLookupResponse](ctx, b.rt, transport.OpLookupCatalog, procLookupCatalog, "", req)
	return out, err
}

func (b *catalogBackend) GetProduct(ctx context.Context, req *schema.GetProductRequest) (*schema.CatalogItem, error) {
	if req == nil || req.ID == "" {
		return nil, fmt.Errorf("%w: product id is required", transport.ErrInvalidRequest)
	}
	if err := transport.ValidateResourceID(req.ID); err != nil {
		return nil, err
	}
	if err := req.Validate(); err != nil {
		return nil, fmt.Errorf("%w: %w", transport.ErrInvalidRequest, err)
	}
	out, _, err := callTyped[schema.CatalogItem](ctx, b.rt, transport.OpGetProduct, procGetProduct, req.ID, req)
	return out, err
}

func (b *catalogBackend) LookupCatalogItem(ctx context.Context, id string) (*schema.CatalogItem, error) {
	if err := transport.ValidateResourceID(id); err != nil {
		return nil, err
	}
	out, _, err := callTyped[schema.CatalogItem](ctx, b.rt, transport.OpLookupCatalogItem, procLookupCatalogItem, id, nil)
	return out, err
}

type locationBackend struct{ rt *clientRuntime }

func (b *locationBackend) SearchLocations(ctx context.Context, req *schema.LocationSearchRequest) (*schema.LocationSearchResponse, error) {
	if req == nil {
		req = &schema.LocationSearchRequest{}
	}
	out, _, err := callTyped[schema.LocationSearchResponse](ctx, b.rt, transport.OpSearchLocations, procSearchLocations, "", req)
	return out, err
}

func (b *locationBackend) LookupLocation(ctx context.Context, id string) (*schema.Location, error) {
	if err := transport.ValidateResourceID(id); err != nil {
		return nil, err
	}
	out, _, err := callTyped[schema.Location](ctx, b.rt, transport.OpLookupLocation, procLookupLocation, id, nil)
	return out, err
}

func (b *locationBackend) LookupLocations(ctx context.Context, req *schema.LocationLookupRequest) (*schema.LocationLookupResponse, error) {
	if req == nil {
		return nil, fmt.Errorf("%w: location lookup request is required", transport.ErrInvalidRequest)
	}
	if err := req.Validate(); err != nil {
		return nil, fmt.Errorf("%w: %w", transport.ErrInvalidRequest, err)
	}
	out, _, err := callTyped[schema.LocationLookupResponse](ctx, b.rt, transport.OpLookupLocations, procLookupLocations, "", req)
	return out, err
}

type askBackend struct{ rt *clientRuntime }

func (b *askBackend) Ask(ctx context.Context, req *schema.AskRequest) (*schema.AskResponse, error) {
	if req == nil {
		return nil, fmt.Errorf("%w: ask request is required", transport.ErrInvalidRequest)
	}
	if err := req.Validate(); err != nil {
		return nil, fmt.Errorf("%w: %w", transport.ErrInvalidRequest, err)
	}
	out, _, err := callTyped[schema.AskResponse](ctx, b.rt, transport.OpAsk, procAsk, "", req)
	return out, err
}

type cartBackend struct{ rt *clientRuntime }

func (b *cartBackend) CreateCart(ctx context.Context, req *schema.CreateCartRequest) (*schema.Cart, error) {
	if req == nil {
		return nil, fmt.Errorf("%w: create cart request is required", transport.ErrInvalidRequest)
	}
	out, _, err := callTyped[schema.Cart](ctx, b.rt, transport.OpCreateCart, procCreateCart, "", req)
	return out, err
}

func (b *cartBackend) GetCart(ctx context.Context, id string) (*schema.Cart, error) {
	if err := transport.ValidateResourceID(id); err != nil {
		return nil, err
	}
	out, _, err := callTyped[schema.Cart](ctx, b.rt, transport.OpGetCart, procGetCart, id, nil)
	return out, err
}

func (b *cartBackend) UpdateCart(ctx context.Context, id string, req *schema.UpdateCartRequest) (*schema.Cart, error) {
	if req == nil {
		return nil, fmt.Errorf("%w: cart request body is required", transport.ErrInvalidRequest)
	}
	if err := transport.ValidateResourceID(id); err != nil {
		return nil, err
	}
	out, _, err := callTyped[schema.Cart](ctx, b.rt, transport.OpUpdateCart, procUpdateCart, id, req)
	return out, err
}

func (b *cartBackend) CancelCart(ctx context.Context, id string) (*schema.Cart, error) {
	if err := transport.ValidateResourceID(id); err != nil {
		return nil, err
	}
	out, _, err := callTyped[schema.Cart](ctx, b.rt, transport.OpCancelCart, procCancelCart, id, nil)
	return out, err
}

type checkoutBackend struct{ rt *clientRuntime }

var _ transport.CheckoutWireFinalizer = (*checkoutBackend)(nil)

func (b *checkoutBackend) CreateCheckout(ctx context.Context, req *schema.CreateCheckoutRequest) (*schema.Checkout, error) {
	if req == nil {
		return nil, fmt.Errorf("%w: create checkout request is required", transport.ErrInvalidRequest)
	}
	return callCheckout(ctx, b.rt, transport.OpCreateCheckout, procCreateCheckout, "", req)
}

func (b *checkoutBackend) GetCheckout(ctx context.Context, id string) (*schema.Checkout, error) {
	if err := transport.ValidateResourceID(id); err != nil {
		return nil, err
	}
	return callCheckout(ctx, b.rt, transport.OpGetCheckout, procGetCheckout, id, nil)
}

func (b *checkoutBackend) UpdateCheckout(ctx context.Context, id string, req *schema.UpdateCheckoutRequest) (*schema.Checkout, error) {
	if req == nil {
		return nil, fmt.Errorf("%w: checkout request body is required", transport.ErrInvalidRequest)
	}
	if err := transport.ValidateResourceID(id); err != nil {
		return nil, err
	}
	return callCheckout(ctx, b.rt, transport.OpUpdateCheckout, procUpdateCheckout, id, req)
}

func (b *checkoutBackend) CompleteCheckout(ctx context.Context, id string, req *schema.CompleteCheckoutRequest) (*schema.Checkout, error) {
	if err := transport.ValidateResourceID(id); err != nil {
		return nil, err
	}
	if req == nil {
		req = &schema.CompleteCheckoutRequest{}
	}
	return callCheckout(ctx, b.rt, transport.OpCompleteCheckout, procCompleteCheckout, id, req)
}

func (b *checkoutBackend) CancelCheckout(ctx context.Context, id string) (*schema.Checkout, error) {
	if err := transport.ValidateResourceID(id); err != nil {
		return nil, err
	}
	return callCheckout(ctx, b.rt, transport.OpCancelCheckout, procCancelCheckout, id, nil)
}

// FinalizeCheckoutWire preserves backend-signed wire bytes when the backend
// already serialized the checkout for specVersion (avoiding broken AP2
// merchant_authorization signatures on legacy negotiated versions).
func (b *checkoutBackend) FinalizeCheckoutWire(_ context.Context, _, specVersion string, chk *schema.Checkout, raw []byte, _ *negotiate.NegotiatedSession) ([]byte, error) {
	if chk != nil {
		if wire := chk.WireJSON(); len(wire) > 0 && wireMatchesVersion(wire, specVersion) {
			return wire, nil
		}
	}
	return raw, nil
}

func wireMatchesVersion(wire []byte, wantVersion string) bool {
	if wantVersion == "" || len(bytes.TrimSpace(wire)) == 0 {
		return false
	}
	top, err := schema.ParseTopLevelEnvelope(wire)
	if err != nil {
		return false
	}
	rawUCP, ok := top["ucp"]
	if !ok {
		return false
	}
	var ucpMeta struct {
		Version string `json:"version"`
	}
	if err := json.Unmarshal(rawUCP, &ucpMeta); err != nil {
		return false
	}
	return strings.TrimSpace(ucpMeta.Version) == wantVersion
}

type orderBackend struct{ rt *clientRuntime }

func (b *orderBackend) GetOrder(ctx context.Context, id string) (*schema.Order, error) {
	if err := transport.ValidateResourceID(id); err != nil {
		return nil, err
	}
	out, _, err := callTyped[schema.Order](ctx, b.rt, transport.OpGetOrder, procGetOrder, id, nil)
	return out, err
}

func (b *orderBackend) UpdateOrder(ctx context.Context, id string, req *schema.Order) (*schema.Order, error) {
	if req == nil {
		return nil, fmt.Errorf("%w: order request body is required", transport.ErrInvalidRequest)
	}
	if err := transport.ValidateResourceID(id); err != nil {
		return nil, err
	}
	out, _, err := callTyped[schema.Order](ctx, b.rt, transport.OpUpdateOrder, procUpdateOrder, id, req)
	return out, err
}

func (b *orderBackend) CancelOrder(ctx context.Context, id string) (*schema.Order, error) {
	if err := transport.ValidateResourceID(id); err != nil {
		return nil, err
	}
	out, _, err := callTyped[schema.Order](ctx, b.rt, transport.OpCancelOrder, procCancelOrder, id, nil)
	return out, err
}
