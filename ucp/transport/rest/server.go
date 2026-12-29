package rest

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"mime"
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
	signResponses     *signing.SignOptions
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

// WithSignResponses signs outbound REST HTTP responses with RFC 9421
// ecdsa-p256-sha256 headers and freshly computed Content-Digest after
// [transport.EnvelopeEngine] completes body splicing.
func WithSignResponses(opts signing.SignOptions) ServerOption {
	return func(c *serverConfig) {
		cp := opts
		c.signResponses = &cp
	}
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

// WithServerLogger enables structured [log/slog] diagnostics on the underlying
// [transport.ServiceWrapper] via [telemetry.SlogHook].
func WithServerLogger(logger *slog.Logger) ServerOption {
	return func(c *serverConfig) {
		c.wrapperOpts = append(c.wrapperOpts, transport.WithLogger(logger))
	}
}

// WithServerDebugLogging enables verbose [log/slog] diagnostics on the underlying
// [transport.ServiceWrapper].
func WithServerDebugLogging(enabled bool) ServerOption {
	return func(c *serverConfig) {
		c.wrapperOpts = append(c.wrapperOpts, transport.WithDebugLogging(enabled))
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
	mount(transport.OpGetProduct, "POST /catalog/product", s.handlePostProduct)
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
	var respSignMW func(http.Handler) http.Handler
	var respSignInitErr error
	if cfg.signResponses != nil {
		signOpts := *cfg.signResponses
		if signOpts.Clock == nil {
			signOpts.Clock = wrapper.Clock()
		}
		respSignMW, respSignInitErr = signing.NewResponseSigningMiddleware(signOpts)
	}
	innerHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if respSignInitErr != nil {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("X-Content-Type-Options", "nosniff")
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"code":"internal_error","message":"internal server error"}`))
			return
		}
		verifiedBody, hasVerifiedBody, nextCtx, err := s.verifyRequest(r)
		if err != nil {
			transport.WriteJSONError(w, err)
			return
		}
		if hasVerifiedBody {
			nextCtx = context.WithValue(nextCtx, verifiedBodyKey{}, verifiedBody)
		}
		if nextCtx != r.Context() {
			r = r.WithContext(nextCtx)
		}
		handler.ServeHTTP(w, r)
	})
	var serveHandler http.Handler = innerHandler
	if respSignMW != nil {
		serveHandler = respSignMW(innerHandler)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		reqID := transport.ResolveOrGenerateRequestID(ctx, r.Header)
		if reqID != "" {
			w.Header().Set(transport.HeaderRequestID, reqID)
			ctx = transport.ContextWithRequestID(ctx, reqID)
		}
		ctx = telemetry.ExtractHTTP(ctx, s.wrapper.TelemetryHook(), r.Header)
		if ctx != r.Context() {
			r = r.WithContext(ctx)
		}
		serveHandler.ServeHTTP(w, r)
	})
}

func (s *restServer) verifyRequest(r *http.Request) ([]byte, bool, context.Context, error) {
	ctx := r.Context()
	if !s.requireSignatures && s.verifyOpts == nil {
		return nil, false, ctx, nil
	}
	requireDigest := r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodDelete
	opts := signing.VerifyOptions{
		RequireContentDigest: requireDigest,
		MaxBodyBytes:         s.maxBodyBytes,
		Clock:                s.wrapper.Clock(),
	}
	if s.verifyOpts != nil {
		opts = *s.verifyOpts
		if opts.MaxBodyBytes <= 0 || opts.MaxBodyBytes > s.maxBodyBytes {
			opts.MaxBodyBytes = s.maxBodyBytes
		}
		if opts.Clock == nil {
			opts.Clock = s.wrapper.Clock()
		}
		if !requireDigest && r.ContentLength <= 0 && r.Header.Get("Content-Digest") == "" {
			opts.RequireContentDigest = false
		}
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
	res, err := transport.VerifyInboundHTTPRequest(r, &opts, agentProf)
	if err != nil && errors.Is(err, signing.ErrKeyNotFound) && opts.Resolver == nil && opts.PublicKey == nil && agentURL != "" {
		if refreshed, didRefresh, refreshErr := s.wrapper.RefreshAgentProfile(ctx, agentURL); refreshErr == nil && didRefresh && refreshed != nil {
			agentProf = refreshed
			res, err = transport.VerifyInboundHTTPRequest(r, &opts, agentProf)
		}
	}
	if err != nil {
		telemetry.RecordSignatureReject(ctx, s.wrapper.TelemetryHook(), telemetry.SignatureRejectEvent{
			Transport:  string(transport.TransportREST),
			ReasonCode: signing.ErrorCode(err),
			Err:        err,
		})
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
		RequestID:          transport.RequestIDFromContext(r.Context()),
		AgentProfileHeader: r.Header.Get("UCP-Agent"),
		IdempotencyKey:     r.Header.Get("Idempotency-Key"),
		RawRequest:         rawBody,
		Headers:            r.Header,
	}
}

func (s *restServer) decodeBody(r *http.Request, dst any, allowEmpty bool) ([]byte, error) {
	var data []byte
	if cached, ok := r.Context().Value(verifiedBodyKey{}).([]byte); ok {
		if int64(len(cached)) > s.maxBodyBytes {
			return nil, transport.NewStatusError(http.StatusRequestEntityTooLarge, "payload_too_large", "request body exceeds limit", transport.ErrInvalidRequest)
		}
		data = cached
	} else {
		if r.Body == nil || r.Body == http.NoBody {
			if allowEmpty {
				return nil, nil
			}
			return nil, fmt.Errorf("%w: empty request body", transport.ErrInvalidRequest)
		}
		var err error
		data, err = transport.ReadLimitedWithHint(r.Body, s.maxBodyBytes, r.ContentLength)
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
	if ct := r.Header.Get("Content-Type"); ct != "" {
		if mt, _, err := mime.ParseMediaType(ct); err != nil || (mt != "application/json" && !strings.HasSuffix(mt, "+json")) {
			return nil, transport.NewStatusError(http.StatusUnsupportedMediaType, "unsupported_media_type", "Content-Type must be application/json", transport.ErrInvalidRequest)
		}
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

func validateIdempotencyHeader(h http.Header) (string, error) {
	vals := h.Values("Idempotency-Key")
	if len(vals) == 0 {
		return "", nil
	}
	first := vals[0]
	for _, v := range vals[1:] {
		if v != first {
			return "", fmt.Errorf("%w: conflicting Idempotency-Key headers", transport.ErrInvalidRequest)
		}
	}
	if err := transport.ValidateIdempotencyKey(first); err != nil {
		return "", err
	}
	return first, nil
}

func (s *restServer) dispatchEnvelope(w http.ResponseWriter, r *http.Request, op, resID string, allowEmpty bool, defaultStatus int) {
	if resID != "" {
		if err := transport.ValidateResourceID(resID); err != nil {
			transport.WriteJSONError(w, err)
			return
		}
	}
	if _, err := validateIdempotencyHeader(r.Header); err != nil {
		transport.WriteJSONError(w, err)
		return
	}
	raw, err := s.decodeBody(r, nil, allowEmpty)
	if err != nil {
		transport.WriteJSONError(w, err)
		return
	}
	meta := s.meta(r, raw)
	meta.Operation = op
	meta.ResourceID = resID
	res, err := s.wrapper.HandleEnvelope(r.Context(), &transport.OperationEnvelope{
		Operation:  op,
		ResourceID: resID,
		Meta:       meta,
		RawRequest: raw,
	})
	if err != nil {
		transport.WriteJSONError(w, err)
		return
	}
	status := res.StatusCode
	if status == 0 {
		status = defaultStatus
	}
	if status == 0 || res.Recoverable != nil {
		status = http.StatusOK
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_, _ = w.Write(res.RawBody) // #nosec G705 -- JSON API response with application/json and nosniff headers
}

func (s *restServer) handleSearchCatalog(w http.ResponseWriter, r *http.Request) {
	s.dispatchEnvelope(w, r, transport.OpSearchCatalog, "", true, http.StatusOK)
}

func (s *restServer) handleLookupCatalog(w http.ResponseWriter, r *http.Request) {
	s.dispatchEnvelope(w, r, transport.OpLookupCatalog, "", false, http.StatusOK)
}

func (s *restServer) handlePostProduct(w http.ResponseWriter, r *http.Request) {
	if _, err := validateIdempotencyHeader(r.Header); err != nil {
		transport.WriteJSONError(w, err)
		return
	}
	var req schema.GetProductRequest
	raw, err := s.decodeBody(r, &req, false)
	if err != nil {
		transport.WriteJSONError(w, err)
		return
	}
	if err := transport.ValidateResourceID(req.ID); err != nil {
		transport.WriteJSONError(w, err)
		return
	}
	res, err := s.wrapper.GetProduct(r.Context(), s.meta(r, raw), &req)
	if err != nil {
		transport.WriteJSONError(w, err)
		return
	}
	body, err := json.Marshal(struct {
		UCP     *schema.UCPMeta `json:"ucp,omitzero"`
		Product json.RawMessage `json:"product"`
	}{
		UCP:     res.Negotiated,
		Product: res.RawBody,
	})
	if err != nil {
		transport.WriteJSONError(w, fmt.Errorf("rest: marshaling product response: %w", err))
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body) // #nosec G705 -- JSON API response with application/json and nosniff headers
}

func (s *restServer) handleGetProduct(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := transport.ValidateResourceID(id); err != nil {
		transport.WriteJSONError(w, err)
		return
	}
	req := schema.GetProductRequest{
		ID: id,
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
	s.dispatchEnvelope(w, r, transport.OpLookupCatalogItem, r.PathValue("id"), true, http.StatusOK)
}

func (s *restServer) handleSearchLocations(w http.ResponseWriter, r *http.Request) {
	s.dispatchEnvelope(w, r, transport.OpSearchLocations, "", true, http.StatusOK)
}

func (s *restServer) handleLookupLocation(w http.ResponseWriter, r *http.Request) {
	s.dispatchEnvelope(w, r, transport.OpLookupLocation, r.PathValue("id"), true, http.StatusOK)
}

func (s *restServer) handleLookupLocations(w http.ResponseWriter, r *http.Request) {
	s.dispatchEnvelope(w, r, transport.OpLookupLocations, "", false, http.StatusOK)
}

func (s *restServer) handleAsk(w http.ResponseWriter, r *http.Request) {
	s.dispatchEnvelope(w, r, transport.OpAsk, "", false, http.StatusOK)
}

func (s *restServer) handleCreateCart(w http.ResponseWriter, r *http.Request) {
	s.dispatchEnvelope(w, r, transport.OpCreateCart, "", false, http.StatusCreated)
}

func (s *restServer) handleGetCart(w http.ResponseWriter, r *http.Request) {
	s.dispatchEnvelope(w, r, transport.OpGetCart, r.PathValue("id"), true, http.StatusOK)
}

func (s *restServer) handleUpdateCart(w http.ResponseWriter, r *http.Request) {
	s.dispatchEnvelope(w, r, transport.OpUpdateCart, r.PathValue("id"), false, http.StatusOK)
}

func (s *restServer) handleCancelCart(w http.ResponseWriter, r *http.Request) {
	s.dispatchEnvelope(w, r, transport.OpCancelCart, r.PathValue("id"), true, http.StatusOK)
}

func (s *restServer) handleCreateCheckout(w http.ResponseWriter, r *http.Request) {
	s.dispatchEnvelope(w, r, transport.OpCreateCheckout, "", false, http.StatusCreated)
}

func (s *restServer) handleGetCheckout(w http.ResponseWriter, r *http.Request) {
	s.dispatchEnvelope(w, r, transport.OpGetCheckout, r.PathValue("id"), true, http.StatusOK)
}

func (s *restServer) handleUpdateCheckout(w http.ResponseWriter, r *http.Request) {
	s.dispatchEnvelope(w, r, transport.OpUpdateCheckout, r.PathValue("id"), false, http.StatusOK)
}

func (s *restServer) handleCompleteCheckout(w http.ResponseWriter, r *http.Request) {
	s.dispatchEnvelope(w, r, transport.OpCompleteCheckout, r.PathValue("id"), true, http.StatusOK)
}

func (s *restServer) handleCancelCheckout(w http.ResponseWriter, r *http.Request) {
	s.dispatchEnvelope(w, r, transport.OpCancelCheckout, r.PathValue("id"), true, http.StatusOK)
}

func (s *restServer) handleGetOrder(w http.ResponseWriter, r *http.Request) {
	s.dispatchEnvelope(w, r, transport.OpGetOrder, r.PathValue("id"), true, http.StatusOK)
}

func (s *restServer) handleUpdateOrder(w http.ResponseWriter, r *http.Request) {
	s.dispatchEnvelope(w, r, transport.OpUpdateOrder, r.PathValue("id"), false, http.StatusOK)
}

func (s *restServer) handleCancelOrder(w http.ResponseWriter, r *http.Request) {
	s.dispatchEnvelope(w, r, transport.OpCancelOrder, r.PathValue("id"), true, http.StatusOK)
}
