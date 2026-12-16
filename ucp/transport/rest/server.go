package rest

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/identity"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/signing"
	"github.com/abcubed3/ucp-ap2-go/ucp/telemetry"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport"
)

type verifiedBodyKey struct{}

const defaultMaxBodyBytes int64 = 1 << 20

// ServerOption configures the UCP REST [http.Handler].
type ServerOption func(*serverConfig)

type serverConfig struct {
	basePath          string
	wrapperOpts       []transport.WrapperOption
	verifyOpts        *signing.VerifyOptions
	requireSignatures bool
	maxBodyBytes      int64
}

// WithBasePath strips prefix from inbound request paths before matching UCP
// REST routes (useful when mounted at a subpath like "/ucp" without http.StripPrefix).
// Request signature verification runs against the original path prior to stripping.
func WithBasePath(prefix string) ServerOption {
	return func(c *serverConfig) {
		p := strings.TrimSpace(prefix)
		if p != "" && !strings.HasPrefix(p, "/") {
			p = "/" + p
		}
		c.basePath = strings.TrimSuffix(p, "/")
	}
}

// WithWrapperOptions forwards [transport.WrapperOption] values to the underlying
// [transport.ServiceWrapper].
func WithWrapperOptions(opts ...transport.WrapperOption) ServerOption {
	return func(c *serverConfig) { c.wrapperOpts = append(c.wrapperOpts, opts...) }
}

// WithVerifySignatures enforces RFC 9421 + Content-Digest verification on
// inbound REST requests.
func WithVerifySignatures(opts signing.VerifyOptions) ServerOption {
	return func(c *serverConfig) {
		cp := opts
		c.verifyOpts = &cp
		c.requireSignatures = true
	}
}

// WithRequireSignatures enables RFC 9421 verification against the resolved
// UCP-Agent profile's keys when true.
func WithRequireSignatures(required bool) ServerOption {
	return func(c *serverConfig) { c.requireSignatures = required }
}

// WithMaxBodyBytes caps inbound REST request body sizes (default 1 MiB).
func WithMaxBodyBytes(n int64) ServerOption {
	return func(c *serverConfig) {
		if n > 0 {
			c.maxBodyBytes = n
		}
	}
}

// WithTokenVerifier configures an [identity.TokenVerifier] for inbound Bearer
// access token authentication on the underlying [transport.ServiceWrapper].
func WithTokenVerifier(v identity.TokenVerifier) ServerOption {
	return func(c *serverConfig) {
		c.wrapperOpts = append(c.wrapperOpts, transport.WithTokenVerifier(v))
	}
}

// WithRequireLinkedIdentity enforces OAuth 2.0 Bearer authentication on inbound
// REST operations (all operations when ops is empty, or the listed ops).
func WithRequireLinkedIdentity(ops ...string) ServerOption {
	return func(c *serverConfig) {
		c.wrapperOpts = append(c.wrapperOpts, transport.WithRequireLinkedIdentity(ops...))
	}
}

// NewHandler constructs a UCP 2026-08-25 REST [http.Handler] backed by svc.
func NewHandler(svc transport.MerchantService, opts ...ServerOption) http.Handler {
	var cfg serverConfig
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	wrapper := transport.NewServiceWrapper(svc, cfg.wrapperOpts...)
	return newHandler(wrapper, cfg)
}

// NewHandlerFromHandlers constructs a UCP 2026-08-25 REST [http.Handler]
// backed by capability-scoped handlers h, mounting routes strictly for the
// capabilities implemented in h.
func NewHandlerFromHandlers(h transport.Handlers, opts ...ServerOption) http.Handler {
	var cfg serverConfig
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	wrapper := transport.NewServiceWrapperFromHandlers(h, cfg.wrapperOpts...)
	return newHandler(wrapper, cfg)
}

// NewHandlerFromWrapper constructs a UCP 2026-08-25 REST [http.Handler] sharing
// an existing [*transport.ServiceWrapper] (allowing REST and MCP handlers to
// share AP2 session locks and idempotency state).
func NewHandlerFromWrapper(wrapper *transport.ServiceWrapper, opts ...ServerOption) http.Handler {
	var cfg serverConfig
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	return newHandler(wrapper, cfg)
}

type restServer struct {
	wrapper           *transport.ServiceWrapper
	verifyOpts        *signing.VerifyOptions
	requireSignatures bool
	maxBodyBytes      int64
}

func newHandler(wrapper *transport.ServiceWrapper, cfg serverConfig) http.Handler {
	if cfg.maxBodyBytes <= 0 {
		cfg.maxBodyBytes = defaultMaxBodyBytes
	}
	s := &restServer{
		wrapper:           wrapper,
		verifyOpts:        cfg.verifyOpts,
		requireSignatures: cfg.requireSignatures,
		maxBodyBytes:      cfg.maxBodyBytes,
	}

	supported := wrapper.SupportedOperations()
	mux := http.NewServeMux()
	mount := func(op, pattern string, fn http.HandlerFunc) {
		if supported[op] {
			mux.HandleFunc(pattern, fn)
		}
	}
	mount(transport.OpSearchCatalog, "POST /catalog/search", s.handleSearchCatalog)
	mount(transport.OpLookupCatalog, "POST /catalog/lookup", s.handleLookupCatalog)
	mount(transport.OpGetProduct, "GET /catalog/products/{id}", s.handleGetProduct)
	mount(transport.OpLookupCatalogItem, "GET /catalog/items/{id}", s.handleLookupCatalogItem)
	mount(transport.OpSearchLocations, "POST /locations/search", s.handleSearchLocations)
	mount(transport.OpLookupLocation, "GET /locations/{id}", s.handleLookupLocation)
	mount(transport.OpLookupLocations, "POST /locations/lookup", s.handleLookupLocations)
	mount(transport.OpAsk, "POST /ask", s.handleAsk)
	mount(transport.OpCreateCart, "POST /carts", s.handleCreateCart)
	mount(transport.OpGetCart, "GET /carts/{id}", s.handleGetCart)
	mount(transport.OpUpdateCart, "PUT /carts/{id}", s.handleUpdateCart)
	mount(transport.OpCancelCart, "POST /carts/{id}/cancel", s.handleCancelCart)
	mount(transport.OpCreateCheckout, "POST /checkout-sessions", s.handleCreateCheckout)
	mount(transport.OpGetCheckout, "GET /checkout-sessions/{id}", s.handleGetCheckout)
	mount(transport.OpUpdateCheckout, "PUT /checkout-sessions/{id}", s.handleUpdateCheckout)
	mount(transport.OpCompleteCheckout, "POST /checkout-sessions/{id}/complete", s.handleCompleteCheckout)
	mount(transport.OpCancelCheckout, "POST /checkout-sessions/{id}/cancel", s.handleCancelCheckout)
	mount(transport.OpGetOrder, "GET /orders/{id}", s.handleGetOrder)
	mount(transport.OpUpdateOrder, "PUT /orders/{id}", s.handleUpdateOrder)
	mount(transport.OpCancelOrder, "POST /orders/{id}/cancel", s.handleCancelOrder)

	var handler http.Handler = mux
	if cfg.basePath != "" {
		handler = http.StripPrefix(cfg.basePath, mux)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hook := s.wrapper.TelemetryHook()
		ctx := telemetry.ExtractHTTP(r.Context(), hook, r.Header)
		if ctx != r.Context() {
			r = r.WithContext(ctx)
		}
		verifiedBody, hasVerifiedBody, nextCtx, err := s.verifyRequest(r)
		if err != nil {
			transport.WriteJSONError(w, err)
			return
		}
		if nextCtx != r.Context() {
			r = r.WithContext(nextCtx)
		}
		if hasVerifiedBody {
			r = r.WithContext(context.WithValue(r.Context(), verifiedBodyKey{}, verifiedBody))
		}
		handler.ServeHTTP(w, r)
	})
}

func (s *restServer) verifyRequest(r *http.Request) ([]byte, bool, context.Context, error) {
	ctx := r.Context()
	if !s.requireSignatures && s.verifyOpts == nil {
		return nil, false, ctx, nil
	}
	opts := signing.VerifyOptions{
		RequireContentDigest: true,
		MaxBodyBytes:         s.maxBodyBytes,
		Clock:                s.wrapper.Clock(),
	}
	if s.verifyOpts != nil {
		opts = *s.verifyOpts
	}
	var (
		agentURL  string
		agentProf *discovery.Profile
		reqVer    string
		err       error
	)
	if opts.Resolver == nil && opts.PublicKey == nil {
		meta := transport.RequestMeta{
			Transport:          transport.TransportREST,
			AgentProfileHeader: r.Header.Get("UCP-Agent"),
			Headers:            r.Header,
		}
		agentURL, agentProf, reqVer, err = s.wrapper.ResolveAgentProfileWithVersion(ctx, meta)
		if err != nil {
			telemetry.RecordSignatureReject(ctx, s.wrapper.TelemetryHook(), telemetry.SignatureRejectEvent{
				Transport:  string(transport.TransportREST),
				ReasonCode: signing.ErrorCode(err),
				Err:        err,
			})
			return nil, false, ctx, err
		}
	}
	res, err := transport.VerifyInboundHTTPRequestWithTelemetry(r, &opts, agentProf, transport.TransportREST, "", s.wrapper.TelemetryHook())
	if err != nil {
		return nil, false, ctx, err
	}
	var keyID string
	if res != nil {
		keyID = res.KeyID
	}
	if agentURL != "" || agentProf != nil {
		ctx = transport.ContextWithVerifiedAgent(ctx, agentURL, agentProf, keyID, reqVer)
	}
	if res == nil {
		return nil, false, ctx, nil
	}
	return res.Body, true, ctx, nil
}

func (s *restServer) meta(r *http.Request, rawBody []byte) transport.RequestMeta {
	return transport.RequestMeta{
		Transport:          transport.TransportREST,
		AgentProfileHeader: r.Header.Get("UCP-Agent"),
		IdempotencyKey:     r.Header.Get("Idempotency-Key"),
		RawRequest:         rawBody,
		Headers:            r.Header,
	}
}

func (s *restServer) decodeBody(r *http.Request, dst any, allowEmpty bool) ([]byte, error) {
	var data []byte
	if cached, ok := r.Context().Value(verifiedBodyKey{}).([]byte); ok {
		data = cached
	} else {
		if r.Body == nil || r.Body == http.NoBody {
			if allowEmpty {
				return nil, nil
			}
			return nil, fmt.Errorf("%w: empty request body", transport.ErrInvalidRequest)
		}
		var err error
		data, err = io.ReadAll(io.LimitReader(r.Body, s.maxBodyBytes+1))
		if err != nil {
			return nil, fmt.Errorf("%w: reading request body: %w", transport.ErrInvalidRequest, err)
		}
		if int64(len(data)) > s.maxBodyBytes {
			return nil, transport.NewStatusError(http.StatusRequestEntityTooLarge, "payload_too_large", "request body exceeds limit", transport.ErrInvalidRequest)
		}
	}
	if len(bytes.TrimSpace(data)) == 0 {
		if allowEmpty {
			return nil, nil
		}
		return nil, fmt.Errorf("%w: empty JSON body", transport.ErrInvalidRequest)
	}
	if dst != nil {
		if err := json.Unmarshal(data, dst); err != nil {
			return nil, fmt.Errorf("%w: decoding JSON body: %w", transport.ErrInvalidRequest, err)
		}
	}
	return data, nil
}

func writeCallResult[T any](w http.ResponseWriter, createdStatus int, res *transport.CallResult[T], err error) {
	if err != nil {
		transport.WriteJSONError(w, err)
		return
	}
	status := createdStatus
	if status == 0 || res.Recoverable != nil {
		status = http.StatusOK
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_, _ = w.Write(res.RawBody) // #nosec G705 -- JSON API response with application/json and nosniff headers
}

func (s *restServer) handleSearchCatalog(w http.ResponseWriter, r *http.Request) {
	var req schema.CatalogSearchRequest
	raw, err := s.decodeBody(r, &req, true)
	if err != nil {
		transport.WriteJSONError(w, err)
		return
	}
	res, err := s.wrapper.SearchCatalog(r.Context(), s.meta(r, raw), &req)
	writeCallResult(w, http.StatusOK, res, err)
}

func (s *restServer) handleLookupCatalog(w http.ResponseWriter, r *http.Request) {
	var req schema.CatalogLookupRequest
	raw, err := s.decodeBody(r, &req, false)
	if err != nil {
		transport.WriteJSONError(w, err)
		return
	}
	res, err := s.wrapper.LookupCatalog(r.Context(), s.meta(r, raw), &req)
	writeCallResult(w, http.StatusOK, res, err)
}

func (s *restServer) handleGetProduct(w http.ResponseWriter, r *http.Request) {
	req := schema.GetProductRequest{
		ID: r.PathValue("id"),
	}
	q := r.URL.Query()
	for k, vals := range q {
		if len(vals) == 0 {
			continue
		}
		if strings.HasPrefix(k, "option[") && strings.HasSuffix(k, "]") {
			optName := k[len("option[") : len(k)-1]
			if optName != "" {
				if req.Options == nil {
					req.Options = make(map[string]string)
				}
				req.Options[optName] = vals[0]
			}
		}
	}
	buyerCtx := schema.BuyerContext{
		AddressCountry: q.Get("address_country"),
		Region:         q.Get("region"),
		PostalCode:     q.Get("postal_code"),
		Currency:       q.Get("currency"),
		Locale:         q.Get("locale"),
		LocationID:     q.Get("location_id"),
	}
	if buyerCtx.AddressCountry == "" {
		buyerCtx.AddressCountry = q.Get("country")
	}
	if buyerCtx.AddressCountry != "" || buyerCtx.Region != "" || buyerCtx.PostalCode != "" ||
		buyerCtx.Currency != "" || buyerCtx.Locale != "" || buyerCtx.LocationID != "" {
		req.Context = &buyerCtx
	}
	res, err := s.wrapper.GetProduct(r.Context(), s.meta(r, nil), &req)
	writeCallResult(w, http.StatusOK, res, err)
}

func (s *restServer) handleLookupCatalogItem(w http.ResponseWriter, r *http.Request) {
	res, err := s.wrapper.LookupCatalogItem(r.Context(), s.meta(r, nil), r.PathValue("id"))
	writeCallResult(w, http.StatusOK, res, err)
}

func (s *restServer) handleSearchLocations(w http.ResponseWriter, r *http.Request) {
	var req schema.LocationSearchRequest
	raw, err := s.decodeBody(r, &req, true)
	if err != nil {
		transport.WriteJSONError(w, err)
		return
	}
	res, err := s.wrapper.SearchLocations(r.Context(), s.meta(r, raw), &req)
	writeCallResult(w, http.StatusOK, res, err)
}

func (s *restServer) handleLookupLocation(w http.ResponseWriter, r *http.Request) {
	res, err := s.wrapper.LookupLocation(r.Context(), s.meta(r, nil), r.PathValue("id"))
	writeCallResult(w, http.StatusOK, res, err)
}

func (s *restServer) handleLookupLocations(w http.ResponseWriter, r *http.Request) {
	var req schema.LocationLookupRequest
	raw, err := s.decodeBody(r, &req, false)
	if err != nil {
		transport.WriteJSONError(w, err)
		return
	}
	res, err := s.wrapper.LookupLocations(r.Context(), s.meta(r, raw), &req)
	writeCallResult(w, http.StatusOK, res, err)
}

func (s *restServer) handleAsk(w http.ResponseWriter, r *http.Request) {
	var req schema.AskRequest
	raw, err := s.decodeBody(r, &req, false)
	if err != nil {
		transport.WriteJSONError(w, err)
		return
	}
	res, err := s.wrapper.Ask(r.Context(), s.meta(r, raw), &req)
	writeCallResult(w, http.StatusOK, res, err)
}

func (s *restServer) handleCreateCart(w http.ResponseWriter, r *http.Request) {
	var req schema.CreateCartRequest
	raw, err := s.decodeBody(r, &req, false)
	if err != nil {
		transport.WriteJSONError(w, err)
		return
	}
	res, err := s.wrapper.CreateCart(r.Context(), s.meta(r, raw), &req)
	writeCallResult(w, http.StatusCreated, res, err)
}

func (s *restServer) handleGetCart(w http.ResponseWriter, r *http.Request) {
	res, err := s.wrapper.GetCart(r.Context(), s.meta(r, nil), r.PathValue("id"))
	writeCallResult(w, http.StatusOK, res, err)
}

func (s *restServer) handleUpdateCart(w http.ResponseWriter, r *http.Request) {
	var req schema.UpdateCartRequest
	raw, err := s.decodeBody(r, &req, false)
	if err != nil {
		transport.WriteJSONError(w, err)
		return
	}
	res, err := s.wrapper.UpdateCart(r.Context(), s.meta(r, raw), r.PathValue("id"), &req)
	writeCallResult(w, http.StatusOK, res, err)
}

func (s *restServer) handleCancelCart(w http.ResponseWriter, r *http.Request) {
	res, err := s.wrapper.CancelCart(r.Context(), s.meta(r, nil), r.PathValue("id"))
	writeCallResult(w, http.StatusOK, res, err)
}

func (s *restServer) handleCreateCheckout(w http.ResponseWriter, r *http.Request) {
	var req schema.CreateCheckoutRequest
	raw, err := s.decodeBody(r, &req, false)
	if err != nil {
		transport.WriteJSONError(w, err)
		return
	}
	res, err := s.wrapper.CreateCheckout(r.Context(), s.meta(r, raw), &req)
	writeCallResult(w, http.StatusCreated, res, err)
}

func (s *restServer) handleGetCheckout(w http.ResponseWriter, r *http.Request) {
	res, err := s.wrapper.GetCheckout(r.Context(), s.meta(r, nil), r.PathValue("id"))
	writeCallResult(w, http.StatusOK, res, err)
}

func (s *restServer) handleUpdateCheckout(w http.ResponseWriter, r *http.Request) {
	var req schema.UpdateCheckoutRequest
	raw, err := s.decodeBody(r, &req, false)
	if err != nil {
		transport.WriteJSONError(w, err)
		return
	}
	res, err := s.wrapper.UpdateCheckout(r.Context(), s.meta(r, raw), r.PathValue("id"), &req)
	writeCallResult(w, http.StatusOK, res, err)
}

func (s *restServer) handleCompleteCheckout(w http.ResponseWriter, r *http.Request) {
	var req schema.CompleteCheckoutRequest
	raw, err := s.decodeBody(r, &req, true)
	if err != nil {
		transport.WriteJSONError(w, err)
		return
	}
	res, err := s.wrapper.CompleteCheckout(r.Context(), s.meta(r, raw), r.PathValue("id"), &req)
	writeCallResult(w, http.StatusOK, res, err)
}

func (s *restServer) handleCancelCheckout(w http.ResponseWriter, r *http.Request) {
	res, err := s.wrapper.CancelCheckout(r.Context(), s.meta(r, nil), r.PathValue("id"))
	writeCallResult(w, http.StatusOK, res, err)
}

func (s *restServer) handleGetOrder(w http.ResponseWriter, r *http.Request) {
	res, err := s.wrapper.GetOrder(r.Context(), s.meta(r, nil), r.PathValue("id"))
	writeCallResult(w, http.StatusOK, res, err)
}

func (s *restServer) handleUpdateOrder(w http.ResponseWriter, r *http.Request) {
	var req schema.Order
	raw, err := s.decodeBody(r, &req, false)
	if err != nil {
		transport.WriteJSONError(w, err)
		return
	}
	res, err := s.wrapper.UpdateOrder(r.Context(), s.meta(r, raw), r.PathValue("id"), &req)
	writeCallResult(w, http.StatusOK, res, err)
}

func (s *restServer) handleCancelOrder(w http.ResponseWriter, r *http.Request) {
	res, err := s.wrapper.CancelOrder(r.Context(), s.meta(r, nil), r.PathValue("id"))
	writeCallResult(w, http.StatusOK, res, err)
}
