package transport

import (
	"bytes"
	"cmp"
	"container/list"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/negotiate"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/signing"
	"github.com/abcubed3/ucp-ap2-go/ucp/telemetry"
)

const (
	defaultMaxIdempotencyEntries = 1024
	defaultMaxSessions           = 4096
)

// CallResult captures the outcome of a server-side transport operation,
// including negotiated UCP metadata, continue_url/embedded handoff descriptors,
// recoverable declines, and exact serialized wire bytes.
type CallResult[T any] struct {
	Value       *T
	Negotiated  *schema.UCPMeta
	ContinueURL string
	Embedded    *EmbeddedHandoffDescriptor
	Recoverable *schema.RecoverableError
	RawBody     json.RawMessage
}

// RequestMeta describes transport-agnostic protocol metadata extracted from an
// inbound REST or MCP request.
type RequestMeta struct {
	Transport          TransportKind
	Operation          string
	ResourceID         string
	AgentProfileHeader string
	AgentProfileURL    string
	IdempotencyKey     string
	RawRequest         json.RawMessage
}

// AgentProfileResolver resolves an agent's /.well-known/ucp profile by URL.
type AgentProfileResolver func(ctx context.Context, profileURL string) (*discovery.Profile, error)

// WrapperOption configures a [ServiceWrapper].
type WrapperOption func(*ServiceWrapper)

// WithMerchantProfile sets the merchant's discovery profile used for
// capability intersection and AP2 session lock enforcement.
func WithMerchantProfile(profile *discovery.Profile) WrapperOption {
	return func(w *ServiceWrapper) {
		if profile != nil {
			w.merchantProfile = discovery.CloneProfile(profile)
		}
	}
}

// WithMerchantURL sets the merchant URL attached to telemetry events.
func WithMerchantURL(u string) WrapperOption {
	return func(w *ServiceWrapper) { w.merchantURL = u }
}

// WithProfileFetcher sets the [*discovery.Fetcher] used to resolve UCP-Agent profile URLs.
func WithProfileFetcher(f *discovery.Fetcher) WrapperOption {
	return func(w *ServiceWrapper) { w.fetcher = f }
}

// WithAgentProfileResolver overrides UCP-Agent profile resolution (useful for
// in-memory registries or custom resolution policies).
func WithAgentProfileResolver(r AgentProfileResolver) WrapperOption {
	return func(w *ServiceWrapper) { w.agentResolver = r }
}

// WithRequireUCPAgent configures whether requests lacking a UCP-Agent profile
// reference are rejected (defaults to true).
func WithRequireUCPAgent(required bool) WrapperOption {
	return func(w *ServiceWrapper) { w.requireAgent = required }
}

// WithAllowedOrigins configures default allowed postMessage origins attached to
// [EmbeddedHandoffDescriptor] values generated from checkout continue_url responses.
func WithAllowedOrigins(origins []string) WrapperOption {
	return func(w *ServiceWrapper) { w.allowedOrigins = slices.Clone(origins) }
}

// WithTelemetryHook attaches a [telemetry.Hook] to receive negotiation and server transport events.
func WithTelemetryHook(hook telemetry.Hook) WrapperOption {
	return func(w *ServiceWrapper) { w.hook = telemetry.Safe(hook) }
}

// WithClock overrides the clock used for telemetry duration measurement.
func WithClock(clock func() time.Time) WrapperOption {
	return func(w *ServiceWrapper) {
		if clock != nil {
			w.clock = clock
		}
	}
}

// WithMaxIdempotencyEntries bounds the server-side idempotency replay cache.
func WithMaxIdempotencyEntries(n int) WrapperOption {
	return func(w *ServiceWrapper) {
		if n > 0 {
			w.maxIdemEntries = n
		}
	}
}

// WithMaxSessions bounds the server-side checkout session LRU cache (default 4096).
func WithMaxSessions(n int) WrapperOption {
	return func(w *ServiceWrapper) {
		if n > 0 {
			w.maxSessions = n
		}
	}
}

type sessionCacheEntry struct {
	id      string
	session *negotiate.NegotiatedSession
	locked  bool
}

type idempotencyEntry struct {
	key         string
	requestHash [32]byte
	rawBody     json.RawMessage
	statusCode  int
	recoverable *schema.RecoverableError
	negotiated  *schema.UCPMeta
	continueURL string
	embedded    *EmbeddedHandoffDescriptor
	inFlight    bool
	done        chan struct{}
}

// ServiceWrapper enforces shared merchant protocol invariants across REST, MCP,
// and custom transports: UCP-Agent resolution, capability intersection, AP2
// session security lock enforcement, continue_url validation, PII-free
// RecoverableError formatting, idempotency replay, and telemetry emission.
type ServiceWrapper struct {
	svc             MerchantService
	merchantProfile *discovery.Profile
	merchantURL     string
	fetcher         *discovery.Fetcher
	agentResolver   AgentProfileResolver
	requireAgent    bool
	allowedOrigins  []string
	hook            telemetry.Hook
	clock           func() time.Time
	maxIdemEntries  int
	maxSessions     int

	sessionMu        sync.Mutex
	sessionMap       map[string]*list.Element
	unlockedSessions *list.List
	lockedSessions   *list.List

	idemMu  sync.Mutex
	idemMap map[string]*list.Element
	idemLRU *list.List
}

// NewServiceWrapper constructs a [*ServiceWrapper] guarding svc.
func NewServiceWrapper(svc MerchantService, opts ...WrapperOption) *ServiceWrapper {
	w := &ServiceWrapper{
		svc:              svc,
		requireAgent:     true,
		hook:             telemetry.Nop(),
		clock:            time.Now,
		maxIdemEntries:   defaultMaxIdempotencyEntries,
		maxSessions:      defaultMaxSessions,
		sessionMap:       make(map[string]*list.Element),
		unlockedSessions: list.New(),
		lockedSessions:   list.New(),
		idemMap:          make(map[string]*list.Element),
		idemLRU:          list.New(),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(w)
		}
	}
	if w.fetcher == nil && w.agentResolver == nil {
		w.fetcher = discovery.NewFetcher()
	}
	if len(w.allowedOrigins) == 0 && w.merchantProfile != nil {
		if entry, ok := w.merchantProfile.UCP.Services[DefaultShoppingService]; ok && entry.Embedded != nil {
			w.allowedOrigins = slices.Clone(entry.Embedded.AllowedOrigins)
		}
	}
	return w
}

// Service returns the underlying [MerchantService].
func (w *ServiceWrapper) Service() MerchantService {
	return w.svc
}

// ResolveAgentProfile resolves and validates the agent profile declared in meta.
func (w *ServiceWrapper) ResolveAgentProfile(ctx context.Context, meta RequestMeta) (string, *discovery.Profile, error) {
	agentURL, err := extractAgentProfileURL(meta)
	if err != nil {
		return "", nil, err
	}
	if agentURL == "" {
		if w.requireAgent {
			return "", nil, ErrMissingUCPAgent
		}
		return "", nil, nil
	}
	prof, err := w.fetchAgentProfile(ctx, agentURL)
	if err != nil {
		return "", nil, err
	}
	return agentURL, prof, nil
}

func extractAgentProfileURL(meta RequestMeta) (string, error) {
	var headerURL string
	if meta.AgentProfileHeader != "" {
		parsed, err := signing.ParseUCPAgent(meta.AgentProfileHeader)
		if err != nil {
			return "", err
		}
		headerURL = parsed.Profile
	}
	var metaURL string
	if meta.AgentProfileURL != "" {
		u, err := discovery.ValidateHTTPSURL(meta.AgentProfileURL)
		if err != nil {
			return "", fmt.Errorf("%w: invalid agent profile URL: %w", signing.ErrMalformedUCPAgent, err)
		}
		metaURL = u.String()
	}
	if headerURL != "" && metaURL != "" && headerURL != metaURL {
		return "", fmt.Errorf("%w: conflicting UCP-Agent and _meta.ucp.profile values", ErrInvalidRequest)
	}
	if headerURL != "" {
		return headerURL, nil
	}
	return metaURL, nil
}

func (w *ServiceWrapper) fetchAgentProfile(ctx context.Context, agentURL string) (*discovery.Profile, error) {
	if w.agentResolver != nil {
		prof, err := w.agentResolver(ctx, agentURL)
		if err != nil {
			return nil, fmt.Errorf("%w: resolving agent profile: %w", ErrInvalidRequest, err)
		}
		if prof == nil {
			return nil, fmt.Errorf("%w: resolved nil agent profile", ErrInvalidRequest)
		}
		return prof, nil
	}
	if w.fetcher == nil {
		return nil, fmt.Errorf("%w: no profile fetcher configured", ErrInvalidRequest)
	}
	prof, err := w.fetcher.FetchProfile(ctx, agentURL)
	if err != nil {
		return nil, fmt.Errorf("%w: fetching agent profile: %w", ErrInvalidRequest, err)
	}
	return prof, nil
}

// SearchCatalog wraps [MerchantService.SearchCatalog].
func (w *ServiceWrapper) SearchCatalog(ctx context.Context, meta RequestMeta, req *schema.CatalogSearchRequest) (*CallResult[schema.CatalogSearchResponse], error) {
	meta.Operation = OpSearchCatalog
	if req == nil {
		req = &schema.CatalogSearchRequest{}
	}
	if err := req.Validate(); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidRequest, err)
	}
	return executeCall(ctx, w, meta, false, func(callCtx context.Context, session *negotiate.NegotiatedSession) (*schema.CatalogSearchResponse, error) {
		resp, err := w.svc.SearchCatalog(callCtx, req)
		if err != nil {
			return nil, err
		}
		if resp != nil && resp.UCP == nil && session != nil {
			resp.UCP = session.ToUCPMeta("")
		}
		return resp, nil
	})
}

// LookupCatalogItem wraps [MerchantService.LookupCatalogItem].
func (w *ServiceWrapper) LookupCatalogItem(ctx context.Context, meta RequestMeta, id string) (*CallResult[schema.CatalogItem], error) {
	meta.Operation = OpLookupCatalogItem
	meta.ResourceID = id
	if id == "" {
		return nil, fmt.Errorf("%w: catalog item id is required", ErrInvalidRequest)
	}
	return executeCall(ctx, w, meta, false, func(callCtx context.Context, _ *negotiate.NegotiatedSession) (*schema.CatalogItem, error) {
		return w.svc.LookupCatalogItem(callCtx, id)
	})
}

// SearchLocations wraps [MerchantService.SearchLocations].
func (w *ServiceWrapper) SearchLocations(ctx context.Context, meta RequestMeta, req *schema.LocationSearchRequest) (*CallResult[schema.LocationSearchResponse], error) {
	meta.Operation = OpSearchLocations
	if req == nil {
		req = &schema.LocationSearchRequest{}
	}
	if err := req.Validate(); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidRequest, err)
	}
	return executeCall(ctx, w, meta, false, func(callCtx context.Context, session *negotiate.NegotiatedSession) (*schema.LocationSearchResponse, error) {
		resp, err := w.svc.SearchLocations(callCtx, req)
		if err != nil {
			return nil, err
		}
		if resp != nil && resp.UCP == nil && session != nil {
			resp.UCP = session.ToUCPMeta("")
		}
		return resp, nil
	})
}

// LookupLocation wraps [MerchantService.LookupLocation].
func (w *ServiceWrapper) LookupLocation(ctx context.Context, meta RequestMeta, id string) (*CallResult[schema.Location], error) {
	meta.Operation = OpLookupLocation
	meta.ResourceID = id
	if id == "" {
		return nil, fmt.Errorf("%w: location id is required", ErrInvalidRequest)
	}
	return executeCall(ctx, w, meta, false, func(callCtx context.Context, _ *negotiate.NegotiatedSession) (*schema.Location, error) {
		return w.svc.LookupLocation(callCtx, id)
	})
}

// CreateCart wraps [MerchantService.CreateCart].
func (w *ServiceWrapper) CreateCart(ctx context.Context, meta RequestMeta, req *schema.CreateCartRequest) (*CallResult[schema.Cart], error) {
	meta.Operation = OpCreateCart
	if req == nil {
		return nil, fmt.Errorf("%w: request body is required", ErrInvalidRequest)
	}
	if err := req.Validate(); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidRequest, err)
	}
	return executeCall(ctx, w, meta, true, func(callCtx context.Context, session *negotiate.NegotiatedSession) (*schema.Cart, error) {
		cart, err := w.svc.CreateCart(callCtx, req)
		if err != nil {
			return nil, err
		}
		if cart != nil && cart.UCP == nil && session != nil {
			cart.UCP = session.ToUCPMeta(cart.ID)
		}
		return cart, nil
	})
}

// GetCart wraps [MerchantService.GetCart].
func (w *ServiceWrapper) GetCart(ctx context.Context, meta RequestMeta, id string) (*CallResult[schema.Cart], error) {
	meta.Operation = OpGetCart
	meta.ResourceID = id
	if id == "" {
		return nil, fmt.Errorf("%w: cart id is required", ErrInvalidRequest)
	}
	return executeCall(ctx, w, meta, false, func(callCtx context.Context, session *negotiate.NegotiatedSession) (*schema.Cart, error) {
		cart, err := w.svc.GetCart(callCtx, id)
		if err != nil {
			return nil, err
		}
		if cart != nil && cart.UCP == nil && session != nil {
			cart.UCP = session.ToUCPMeta(cart.ID)
		}
		return cart, nil
	})
}

// UpdateCart wraps [MerchantService.UpdateCart].
func (w *ServiceWrapper) UpdateCart(ctx context.Context, meta RequestMeta, id string, req *schema.UpdateCartRequest) (*CallResult[schema.Cart], error) {
	meta.Operation = OpUpdateCart
	meta.ResourceID = id
	if id == "" || req == nil {
		return nil, fmt.Errorf("%w: cart id and request body are required", ErrInvalidRequest)
	}
	if err := req.Validate(); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidRequest, err)
	}
	return executeCall(ctx, w, meta, true, func(callCtx context.Context, session *negotiate.NegotiatedSession) (*schema.Cart, error) {
		cart, err := w.svc.UpdateCart(callCtx, id, req)
		if err != nil {
			return nil, err
		}
		if cart != nil && cart.UCP == nil && session != nil {
			cart.UCP = session.ToUCPMeta(cart.ID)
		}
		return cart, nil
	})
}

// CancelCart wraps [MerchantService.CancelCart].
func (w *ServiceWrapper) CancelCart(ctx context.Context, meta RequestMeta, id string) (*CallResult[schema.Cart], error) {
	meta.Operation = OpCancelCart
	meta.ResourceID = id
	if id == "" {
		return nil, fmt.Errorf("%w: cart id is required", ErrInvalidRequest)
	}
	return executeCall(ctx, w, meta, true, func(callCtx context.Context, session *negotiate.NegotiatedSession) (*schema.Cart, error) {
		cart, err := w.svc.CancelCart(callCtx, id)
		if err != nil {
			return nil, err
		}
		if cart != nil && cart.UCP == nil && session != nil {
			cart.UCP = session.ToUCPMeta(cart.ID)
		}
		return cart, nil
	})
}

// CreateCheckout wraps [MerchantService.CreateCheckout].
func (w *ServiceWrapper) CreateCheckout(ctx context.Context, meta RequestMeta, req *schema.CreateCheckoutRequest) (*CallResult[schema.Checkout], error) {
	meta.Operation = OpCreateCheckout
	if req == nil {
		return nil, fmt.Errorf("%w: request body is required", ErrInvalidRequest)
	}
	if err := req.Validate(); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidRequest, err)
	}
	return executeCheckoutCall(ctx, w, meta, true, false, func(callCtx context.Context) (*schema.Checkout, error) {
		return w.svc.CreateCheckout(callCtx, req)
	})
}

// GetCheckout wraps [MerchantService.GetCheckout] with AP2 session lock checks.
func (w *ServiceWrapper) GetCheckout(ctx context.Context, meta RequestMeta, id string) (*CallResult[schema.Checkout], error) {
	meta.Operation = OpGetCheckout
	meta.ResourceID = id
	if id == "" {
		return nil, fmt.Errorf("%w: checkout id is required", ErrInvalidRequest)
	}
	return executeCheckoutCall(ctx, w, meta, false, true, func(callCtx context.Context) (*schema.Checkout, error) {
		return w.svc.GetCheckout(callCtx, id)
	})
}

// UpdateCheckout wraps [MerchantService.UpdateCheckout] with AP2 session lock checks.
func (w *ServiceWrapper) UpdateCheckout(ctx context.Context, meta RequestMeta, id string, req *schema.UpdateCheckoutRequest) (*CallResult[schema.Checkout], error) {
	meta.Operation = OpUpdateCheckout
	meta.ResourceID = id
	if id == "" || req == nil {
		return nil, fmt.Errorf("%w: checkout id and request body are required", ErrInvalidRequest)
	}
	if err := req.Validate(); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidRequest, err)
	}
	return executeCheckoutCall(ctx, w, meta, true, true, func(callCtx context.Context) (*schema.Checkout, error) {
		return w.svc.UpdateCheckout(callCtx, id, req)
	})
}

// CompleteCheckout wraps [MerchantService.CompleteCheckout] with AP2 session lock checks.
func (w *ServiceWrapper) CompleteCheckout(ctx context.Context, meta RequestMeta, id string, req *schema.CompleteCheckoutRequest) (*CallResult[schema.Checkout], error) {
	meta.Operation = OpCompleteCheckout
	meta.ResourceID = id
	if id == "" {
		return nil, fmt.Errorf("%w: checkout id is required", ErrInvalidRequest)
	}
	if req == nil {
		req = &schema.CompleteCheckoutRequest{}
	}
	if err := req.Validate(); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidRequest, err)
	}
	return executeCheckoutCall(ctx, w, meta, true, true, func(callCtx context.Context) (*schema.Checkout, error) {
		return w.svc.CompleteCheckout(callCtx, id, req)
	})
}

// CancelCheckout wraps [MerchantService.CancelCheckout] with AP2 session lock checks.
func (w *ServiceWrapper) CancelCheckout(ctx context.Context, meta RequestMeta, id string) (*CallResult[schema.Checkout], error) {
	meta.Operation = OpCancelCheckout
	meta.ResourceID = id
	if id == "" {
		return nil, fmt.Errorf("%w: checkout id is required", ErrInvalidRequest)
	}
	return executeCheckoutCall(ctx, w, meta, true, true, func(callCtx context.Context) (*schema.Checkout, error) {
		return w.svc.CancelCheckout(callCtx, id)
	})
}

func (w *ServiceWrapper) prepareSession(ctx context.Context, meta RequestMeta, checkLock bool) (context.Context, *negotiate.NegotiatedSession, *schema.UCPMeta, error) {
	if w.svc == nil {
		return ctx, nil, nil, fmt.Errorf("%w: nil merchant service", ErrInvalidRequest)
	}
	agentURL, agentProf, err := w.ResolveAgentProfile(ctx, meta)
	if err != nil {
		return ctx, nil, nil, err
	}

	var session *negotiate.NegotiatedSession
	if w.merchantProfile != nil && agentProf != nil {
		session, err = negotiate.IntersectContext(
			ctx,
			w.merchantProfile,
			agentProf,
			negotiate.WithTelemetryHook(w.hook),
			negotiate.WithMerchantURL(w.merchantURL),
			negotiate.WithAgentProfileURL(agentURL),
			negotiate.WithClock(w.clock),
		)
		if err != nil {
			return ctx, nil, nil, err
		}
		if len(w.merchantProfile.UCP.Capabilities) > 0 && len(session.Capabilities) == 0 {
			return ctx, nil, nil, fmt.Errorf("%w: no mutually supported UCP capabilities", ErrUnsupportedCapability)
		}
		if reqCap := requiredCapabilityForOperation(meta.Operation); reqCap != "" && !session.HasCapability(reqCap) {
			return ctx, nil, nil, fmt.Errorf("%w: operation %s requires capability %s", ErrUnsupportedCapability, meta.Operation, reqCap)
		}
	}

	if checkLock && meta.ResourceID != "" {
		prev := w.lookupCheckoutSession(meta.ResourceID)
		if err := negotiate.EnforceSessionLock(prev, session); err != nil {
			return ctx, nil, nil, err
		}
	}

	var ucpMeta *schema.UCPMeta
	if session != nil {
		ucpMeta = session.ToUCPMeta(meta.ResourceID)
	}
	callCtx := ContextWithCall(ctx, &CallContext{
		Transport:       meta.Transport,
		Operation:       meta.Operation,
		ResourceID:      meta.ResourceID,
		AgentProfileURL: agentURL,
		AgentProfile:    agentProf,
		Session:         session,
		UCPMeta:         ucpMeta,
		IdempotencyKey:  meta.IdempotencyKey,
	})
	return callCtx, session, ucpMeta, nil
}

func executeCall[T any](
	ctx context.Context,
	w *ServiceWrapper,
	meta RequestMeta,
	mutating bool,
	fn func(callCtx context.Context, session *negotiate.NegotiatedSession) (*T, error),
) (*CallResult[T], error) {
	start := w.clock()
	ev := telemetry.TransportEvent{
		Role:      "server",
		Transport: cmp.Or(string(meta.Transport), string(TransportREST)),
		Operation: meta.Operation,
	}
	defer func() {
		ev.Duration = w.clock().Sub(start)
		w.hook.OnTransportCall(ctx, ev)
	}()

	callCtx, session, ucpMeta, err := w.prepareSession(ctx, meta, false)
	if err != nil {
		ev.StatusCode = HTTPStatusForError(err)
		ev.Err = err
		return nil, err
	}

	var idemLease *idempotencyLease
	if mutating && meta.IdempotencyKey != "" {
		cached, lease, hit, err := w.beginIdempotent(ctx, callCtx, meta)
		if err != nil {
			ev.StatusCode = HTTPStatusForError(err)
			ev.Err = err
			return nil, err
		}
		if hit {
			res, decErr := decodeCachedCallResult[T](cached)
			if decErr == nil {
				ev.StatusCode = cached.statusCode
				if cached.recoverable != nil {
					ev.RecoverableDecline = true
					ev.DeclineCode = cached.recoverable.Code
				}
				return res, nil
			}
		} else {
			idemLease = lease
			defer idemLease.abort()
		}
	}

	val, err := fn(callCtx, session)
	if err != nil {
		if recRes, ok, recErr := handleRecoverable[T](err, ucpMeta, w.allowedOrigins); ok {
			if recErr != nil {
				ev.StatusCode = HTTPStatusForError(recErr)
				ev.Err = recErr
				return nil, recErr
			}
			ev.StatusCode = http.StatusOK
			ev.RecoverableDecline = true
			ev.DeclineCode = recRes.Recoverable.Code
			if idemLease != nil {
				idemLease.commit(http.StatusOK, recRes)
			}
			return recRes, nil
		}
		ev.StatusCode = HTTPStatusForError(err)
		ev.Err = err
		return nil, err
	}

	raw, err := json.Marshal(val)
	if err != nil {
		ev.StatusCode = http.StatusInternalServerError
		ev.Err = err
		return nil, fmt.Errorf("transport: marshaling %s response: %w", meta.Operation, err)
	}
	res := &CallResult[T]{
		Value:      val,
		Negotiated: ucpMeta,
		RawBody:    raw,
	}
	ev.StatusCode = http.StatusOK
	if idemLease != nil {
		idemLease.commit(http.StatusOK, res)
	}
	return res, nil
}

func executeCheckoutCall(
	ctx context.Context,
	w *ServiceWrapper,
	meta RequestMeta,
	mutating bool,
	checkLock bool,
	fn func(callCtx context.Context) (*schema.Checkout, error),
) (*CallResult[schema.Checkout], error) {
	start := w.clock()
	ev := telemetry.TransportEvent{
		Role:      "server",
		Transport: cmp.Or(string(meta.Transport), string(TransportREST)),
		Operation: meta.Operation,
	}
	defer func() {
		ev.Duration = w.clock().Sub(start)
		w.hook.OnTransportCall(ctx, ev)
	}()

	callCtx, session, ucpMeta, err := w.prepareSession(ctx, meta, checkLock)
	if err != nil {
		ev.StatusCode = HTTPStatusForError(err)
		ev.Err = err
		return nil, err
	}

	var idemLease *idempotencyLease
	if mutating && meta.IdempotencyKey != "" {
		cached, lease, hit, err := w.beginIdempotent(ctx, callCtx, meta)
		if err != nil {
			ev.StatusCode = HTTPStatusForError(err)
			ev.Err = err
			return nil, err
		}
		if hit {
			res, decErr := decodeCachedCallResult[schema.Checkout](cached)
			if decErr == nil {
				ev.StatusCode = cached.statusCode
				if cached.recoverable != nil {
					ev.RecoverableDecline = true
					ev.DeclineCode = cached.recoverable.Code
				}
				return res, nil
			}
		} else {
			idemLease = lease
			defer idemLease.abort()
		}
	}

	chk, err := fn(callCtx)
	if err != nil {
		if recRes, ok, recErr := handleRecoverable[schema.Checkout](err, ucpMeta, w.allowedOrigins); ok {
			if recErr != nil {
				ev.StatusCode = HTTPStatusForError(recErr)
				ev.Err = recErr
				return nil, recErr
			}
			ev.StatusCode = http.StatusOK
			ev.RecoverableDecline = true
			ev.DeclineCode = recRes.Recoverable.Code
			if idemLease != nil {
				idemLease.commit(http.StatusOK, recRes)
			}
			return recRes, nil
		}
		ev.StatusCode = HTTPStatusForError(err)
		ev.Err = err
		return nil, err
	}

	if chk == nil {
		err = fmt.Errorf("%w: nil checkout returned by service", ErrInvalidRequest)
		ev.StatusCode = http.StatusInternalServerError
		ev.Err = err
		return nil, err
	}
	if err := validateCheckoutContinueURLs(chk); err != nil {
		ev.StatusCode = HTTPStatusForError(err)
		ev.Err = err
		return nil, err
	}
	if chk.UCP == nil && session != nil {
		chk.UCP = session.ToUCPMeta(chk.ID)
	}
	if chk.UCP != nil {
		ucpMeta = chk.UCP
	}

	if err := w.recordCheckoutSession(chk, session); err != nil {
		ev.StatusCode = HTTPStatusForError(err)
		ev.Err = err
		return nil, err
	}

	raw := slices.Clone(chk.RawJSON)
	if len(raw) == 0 || isCheckoutRawJSONStale(chk, raw) {
		raw, err = json.Marshal(chk)
		if err != nil {
			ev.StatusCode = http.StatusInternalServerError
			ev.Err = err
			return nil, fmt.Errorf("transport: marshaling checkout response: %w", err)
		}
		chk.RawJSON = slices.Clone(raw)
	}

	res := &CallResult[schema.Checkout]{
		Value:      chk,
		Negotiated: ucpMeta,
		RawBody:    raw,
	}
	if chk.ContinueURL != "" {
		sid := chk.ID
		if chk.UCP != nil && chk.UCP.SessionID != "" {
			sid = chk.UCP.SessionID
		}
		res.ContinueURL = chk.ContinueURL
		res.Embedded = &EmbeddedHandoffDescriptor{
			ContinueURL:    chk.ContinueURL,
			AllowedOrigins: slices.Clone(w.allowedOrigins),
			SessionID:      sid,
		}
	}

	ev.StatusCode = http.StatusOK
	if idemLease != nil {
		idemLease.commit(http.StatusOK, res)
	}
	return res, nil
}

func requiredCapabilityForOperation(op string) string {
	switch op {
	case OpSearchCatalog, OpLookupCatalogItem:
		return schema.CapabilityCatalogID
	case OpSearchLocations, OpLookupLocation:
		return schema.CapabilityLocationID
	case OpCreateCart, OpGetCart, OpUpdateCart, OpCancelCart:
		return schema.CapabilityCartID
	case OpCreateCheckout, OpGetCheckout, OpUpdateCheckout, OpCompleteCheckout, OpCancelCheckout:
		return schema.CapabilityCheckoutID
	default:
		return ""
	}
}

func isCheckoutRawJSONStale(chk *schema.Checkout, raw []byte) bool {
	if chk == nil || len(bytes.TrimSpace(raw)) == 0 {
		return true
	}
	var snap schema.Checkout
	if err := json.Unmarshal(raw, &snap); err != nil {
		return true
	}
	if chk.ID != snap.ID ||
		chk.Status != snap.Status ||
		chk.Currency != snap.Currency ||
		chk.ContinueURL != snap.ContinueURL ||
		chk.OrderID != snap.OrderID ||
		(chk.Order != nil) != (snap.Order != nil) ||
		(chk.UCP != nil) != (snap.UCP != nil) {
		return true
	}
	if chk.UCP != nil && snap.UCP != nil {
		if chk.UCP.Version != snap.UCP.Version ||
			chk.UCP.SessionID != snap.UCP.SessionID ||
			len(chk.UCP.Capabilities) != len(snap.UCP.Capabilities) {
			return true
		}
	}
	if chk.Order != nil && snap.Order != nil {
		ordBytes, err1 := json.Marshal(chk.Order)
		snapOrdBytes, err2 := json.Marshal(snap.Order)
		if err1 != nil || err2 != nil || !bytes.Equal(ordBytes, snapOrdBytes) {
			return true
		}
	}

	hasMerchantAuth := rawHasMerchantAuthorization(snap.Extensions)
	cmpChk := *chk
	if hasMerchantAuth && len(snap.Extensions) > 0 {
		merged := schema.CloneExtensions(snap.Extensions)
		for k, v := range chk.Extensions {
			if merged == nil {
				merged = make(map[string]json.RawMessage)
			}
			merged[k] = bytes.Clone(v)
		}
		cmpChk.Extensions = merged
	}
	chkBytes, err1 := json.Marshal(cmpChk)
	snapBytes, err2 := json.Marshal(snap)
	if err1 != nil || err2 != nil {
		return true
	}
	return !bytes.Equal(chkBytes, snapBytes)
}

func rawHasMerchantAuthorization(ext map[string]json.RawMessage) bool {
	rawAP2, ok := ext["ap2"]
	if !ok || len(bytes.TrimSpace(rawAP2)) == 0 {
		return false
	}
	var probe struct {
		MerchantAuthorization string `json:"merchant_authorization"`
	}
	if err := json.Unmarshal(rawAP2, &probe); err != nil {
		return false
	}
	return probe.MerchantAuthorization != ""
}

func (w *ServiceWrapper) lookupCheckoutSession(id string) *negotiate.NegotiatedSession {
	w.sessionMu.Lock()
	defer w.sessionMu.Unlock()
	elem, ok := w.sessionMap[id]
	if !ok {
		return nil
	}
	ent, ok := elem.Value.(*sessionCacheEntry)
	if !ok {
		return nil
	}
	if ent.locked {
		w.lockedSessions.MoveToFront(elem)
	} else {
		w.unlockedSessions.MoveToFront(elem)
	}
	return ent.session
}

func (w *ServiceWrapper) recordCheckoutSession(chk *schema.Checkout, session *negotiate.NegotiatedSession) error {
	if chk == nil || chk.ID == "" {
		return nil
	}
	resolved := resolveSessionToRecord(chk, session)

	w.sessionMu.Lock()
	defer w.sessionMu.Unlock()

	if elem, ok := w.sessionMap[chk.ID]; ok {
		ent, valid := elem.Value.(*sessionCacheEntry)
		if !valid {
			delete(w.sessionMap, chk.ID)
		} else {
			if ent.locked {
				if resolved != nil && isSessionAP2Locked(resolved) {
					ent.session = resolved
				}
				w.lockedSessions.MoveToFront(elem)
				return nil
			}
			if resolved == nil {
				w.unlockedSessions.MoveToFront(elem)
				return nil
			}
			ent.session = resolved
			if isSessionAP2Locked(resolved) {
				w.unlockedSessions.Remove(elem)
				ent.locked = true
				w.sessionMap[chk.ID] = w.lockedSessions.PushFront(ent)
			} else {
				w.unlockedSessions.MoveToFront(elem)
			}
			return nil
		}
	}

	if resolved == nil {
		return nil
	}

	if len(w.sessionMap) >= w.maxSessions {
		if !w.evictUnlockedSessionLocked() {
			// Fail closed: never evict an active AP2-locked session, which would
			// allow a downgrade attack via cache exhaustion.
			return fmt.Errorf("%w: AP2-locked session table reached limit %d", ErrCapacityExceeded, w.maxSessions)
		}
	}

	locked := isSessionAP2Locked(resolved)
	ent := &sessionCacheEntry{
		id:      chk.ID,
		session: resolved,
		locked:  locked,
	}
	if locked {
		w.sessionMap[chk.ID] = w.lockedSessions.PushFront(ent)
	} else {
		w.sessionMap[chk.ID] = w.unlockedSessions.PushFront(ent)
	}
	return nil
}

func (w *ServiceWrapper) evictUnlockedSessionLocked() bool {
	if back := w.unlockedSessions.Back(); back != nil {
		if old, ok := back.Value.(*sessionCacheEntry); ok {
			delete(w.sessionMap, old.id)
		}
		w.unlockedSessions.Remove(back)
		return true
	}
	return false
}

func resolveSessionToRecord(chk *schema.Checkout, session *negotiate.NegotiatedSession) *negotiate.NegotiatedSession {
	if session != nil {
		return session
	}
	if chk.UCP != nil {
		for _, c := range chk.UCP.Capabilities {
			if c.Name == schema.AP2MandateExtensionID {
				return &negotiate.NegotiatedSession{
					Version:      chk.UCP.Version,
					Capabilities: slices.Clone(chk.UCP.Capabilities),
					AP2Locked:    true,
					SessionID:    cmp.Or(chk.UCP.SessionID, chk.ID),
				}
			}
		}
	}
	return nil
}

func isSessionAP2Locked(s *negotiate.NegotiatedSession) bool {
	return s != nil && (s.AP2Locked || s.HasCapability(schema.AP2MandateExtensionID))
}

func handleRecoverable[T any](err error, ucpMeta *schema.UCPMeta, allowedOrigins []string) (*CallResult[T], bool, error) {
	var tRec *RecoverableError
	var sRec *schema.RecoverableError
	switch {
	case errors.As(err, &tRec) && tRec != nil:
		if tRec.Raw != nil {
			sRec = tRec.Raw
		} else {
			sRec = &schema.RecoverableError{
				Code:        tRec.Code,
				Severity:    tRec.Severity,
				Message:     tRec.Message,
				Path:        tRec.Path,
				Retryable:   tRec.Retryable,
				ContinueURL: tRec.ContinueURL,
			}
		}
	case errors.As(err, &sRec) && sRec != nil:
	default:
		return nil, false, nil
	}

	sanitized := SanitizeRecoverableError(sRec)
	if sanitized.ContinueURL != "" {
		if _, urlErr := ValidateContinueURL(sanitized.ContinueURL); urlErr != nil {
			return nil, true, urlErr
		}
	}
	if ucpMeta != nil {
		_ = schema.EncodeExtension(&sanitized.Extensions, "ucp", ucpMeta)
	}
	raw, mErr := json.Marshal(sanitized)
	if mErr != nil {
		return nil, true, fmt.Errorf("transport: marshaling recoverable error: %w", mErr)
	}
	res := &CallResult[T]{
		Negotiated:  ucpMeta,
		ContinueURL: sanitized.ContinueURL,
		Recoverable: sanitized,
		RawBody:     raw,
	}
	if sanitized.ContinueURL != "" {
		sid := ""
		if ucpMeta != nil {
			sid = ucpMeta.SessionID
		}
		res.Embedded = &EmbeddedHandoffDescriptor{
			ContinueURL:    sanitized.ContinueURL,
			AllowedOrigins: slices.Clone(allowedOrigins),
			SessionID:      sid,
		}
	}
	return res, true, nil
}

func validateCheckoutContinueURLs(chk *schema.Checkout) error {
	if chk.ContinueURL != "" {
		if _, err := ValidateContinueURL(chk.ContinueURL); err != nil {
			return err
		}
	}
	for i := range chk.Messages {
		if chk.Messages[i].ContinueURL != "" {
			if _, err := ValidateContinueURL(chk.Messages[i].ContinueURL); err != nil {
				return fmt.Errorf("messages[%d].continue_url: %w", i, err)
			}
		}
	}
	return nil
}

type idempotencyLease struct {
	w         *ServiceWrapper
	cacheKey  string
	entry     *idempotencyEntry
	completed bool
}

func (l *idempotencyLease) commit(statusCode int, res any) {
	if l == nil || l.completed {
		return
	}
	l.w.idemMu.Lock()
	switch r := res.(type) {
	case *CallResult[schema.CatalogSearchResponse]:
		fillIdemEntry(l.entry, statusCode, r)
	case *CallResult[schema.CatalogItem]:
		fillIdemEntry(l.entry, statusCode, r)
	case *CallResult[schema.LocationSearchResponse]:
		fillIdemEntry(l.entry, statusCode, r)
	case *CallResult[schema.Location]:
		fillIdemEntry(l.entry, statusCode, r)
	case *CallResult[schema.Cart]:
		fillIdemEntry(l.entry, statusCode, r)
	case *CallResult[schema.Checkout]:
		fillIdemEntry(l.entry, statusCode, r)
	}
	l.entry.inFlight = false
	close(l.entry.done)
	l.completed = true
	l.w.idemMu.Unlock()
}

func fillIdemEntry[T any](ent *idempotencyEntry, statusCode int, res *CallResult[T]) {
	if res == nil {
		return
	}
	ent.rawBody = slices.Clone(res.RawBody)
	ent.statusCode = statusCode
	ent.recoverable = res.Recoverable
	ent.negotiated = res.Negotiated
	ent.continueURL = res.ContinueURL
	ent.embedded = res.Embedded
}

func (l *idempotencyLease) abort() {
	if l == nil || l.completed {
		return
	}
	l.w.idemMu.Lock()
	if elem, ok := l.w.idemMap[l.cacheKey]; ok && elem.Value == l.entry {
		delete(l.w.idemMap, l.cacheKey)
		l.w.idemLRU.Remove(elem)
	}
	l.entry.inFlight = false
	close(l.entry.done)
	l.completed = true
	l.w.idemMu.Unlock()
}

func (w *ServiceWrapper) beginIdempotent(ctx, callCtx context.Context, meta RequestMeta) (*idempotencyEntry, *idempotencyLease, bool, error) {
	agentScope := meta.AgentProfileURL
	if call, ok := CallFromContext(callCtx); ok && call.AgentProfileURL != "" {
		agentScope = call.AgentProfileURL
	}
	if agentScope == "" {
		agentScope = meta.AgentProfileHeader
	}
	cacheKey := idempotencyCacheKey(agentScope, meta)
	reqHash := sha256.Sum256(bytes.TrimSpace(meta.RawRequest))

	for {
		w.idemMu.Lock()
		if elem, ok := w.idemMap[cacheKey]; ok {
			ent, valid := elem.Value.(*idempotencyEntry)
			if !valid {
				delete(w.idemMap, cacheKey)
				w.idemLRU.Remove(elem)
			} else {
				if ent.requestHash != reqHash {
					w.idemMu.Unlock()
					return nil, nil, false, fmt.Errorf("%w: idempotency key %q reused with different payload", ErrConflict, meta.IdempotencyKey)
				}
				if ent.inFlight {
					done := ent.done
					w.idemMu.Unlock()
					select {
					case <-ctx.Done():
						return nil, nil, false, ctx.Err()
					case <-done:
						continue
					}
				}
				w.idemLRU.MoveToFront(elem)
				cp := *ent
				cp.rawBody = slices.Clone(ent.rawBody)
				w.idemMu.Unlock()
				return &cp, nil, true, nil
			}
		}

		// Evict oldest completed entry when at capacity (never evict in-flight entries).
		if w.idemLRU.Len() >= w.maxIdemEntries {
			for el := w.idemLRU.Back(); el != nil; el = el.Prev() {
				if old, ok := el.Value.(*idempotencyEntry); ok && !old.inFlight {
					delete(w.idemMap, old.key)
					w.idemLRU.Remove(el)
					break
				}
			}
		}

		ent := &idempotencyEntry{
			key:         cacheKey,
			requestHash: reqHash,
			inFlight:    true,
			done:        make(chan struct{}),
		}
		elem := w.idemLRU.PushFront(ent)
		w.idemMap[cacheKey] = elem
		w.idemMu.Unlock()

		return nil, &idempotencyLease{
			w:        w,
			cacheKey: cacheKey,
			entry:    ent,
		}, false, nil
	}
}

func decodeCachedCallResult[T any](ent *idempotencyEntry) (*CallResult[T], error) {
	res := &CallResult[T]{
		Negotiated:  ent.negotiated,
		ContinueURL: ent.continueURL,
		Embedded:    ent.embedded,
		Recoverable: ent.recoverable,
		RawBody:     slices.Clone(ent.rawBody),
	}
	if ent.recoverable == nil && len(ent.rawBody) > 0 {
		var val T
		if err := json.Unmarshal(ent.rawBody, &val); err != nil {
			return nil, err
		}
		res.Value = &val
	}
	return res, nil
}

func idempotencyCacheKey(agentScope string, meta RequestMeta) string {
	return agentScope + "|" + meta.Operation + ":" + meta.ResourceID + ":" + meta.IdempotencyKey
}
