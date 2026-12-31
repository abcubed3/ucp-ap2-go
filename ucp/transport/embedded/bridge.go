package embedded

import (
	"bytes"
	"cmp"
	"context"
	"crypto"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"ucp.abcubed3.dev/ap2bridge"
	"ucp.abcubed3.dev/discovery"
	"ucp.abcubed3.dev/negotiate"
	"ucp.abcubed3.dev/schema"
	"ucp.abcubed3.dev/telemetry"
	"ucp.abcubed3.dev/transport"
)

// CheckoutFetcher retrieves the authoritative server-side [schema.Checkout]
// state for a checkout ID. Both [transport.CheckoutClient] and
// [transport.CheckoutService] satisfy this interface directly; use
// [EnvelopeCheckoutFetcher] or [WrapperCheckoutFetcher] for server-side
// [*transport.EnvelopeEngine] or [*transport.ServiceWrapper] backends.
type CheckoutFetcher interface {
	GetCheckout(ctx context.Context, checkoutID string) (*schema.Checkout, error)
}

type checkoutFetcherFunc func(ctx context.Context, checkoutID string) (*schema.Checkout, error)

func (f checkoutFetcherFunc) GetCheckout(ctx context.Context, checkoutID string) (*schema.Checkout, error) {
	return f(ctx, checkoutID)
}

// EnvelopeCheckoutFetcher adapts a [*transport.EnvelopeEngine] into a
// [CheckoutFetcher] invoking [transport.OpGetCheckout] with meta.
func EnvelopeCheckoutFetcher(engine *transport.EnvelopeEngine, meta transport.RequestMeta) CheckoutFetcher {
	return checkoutFetcherFunc(func(ctx context.Context, checkoutID string) (*schema.Checkout, error) {
		if engine == nil {
			return nil, fmt.Errorf("%w: nil EnvelopeEngine", transport.ErrInvalidRequest)
		}
		reqMeta := meta
		reqMeta.Transport = cmp.Or(reqMeta.Transport, transport.TransportEmbedded)
		reqMeta.Operation = transport.OpGetCheckout
		reqMeta.ResourceID = checkoutID
		res, err := engine.HandleEnvelope(ctx, &transport.OperationEnvelope{
			Operation:  transport.OpGetCheckout,
			ResourceID: checkoutID,
			Meta:       reqMeta,
		})
		if err != nil {
			return nil, err
		}
		if res == nil {
			return nil, fmt.Errorf("%w: empty checkout response from EnvelopeEngine", ErrCompletionNotVerified)
		}
		urlOpts := discovery.URLValidationOptions{AllowInsecureLoopback: engine.AllowInsecureLoopback()}
		if res.Recoverable != nil {
			if res.Recoverable.ContinueURL != "" {
				if _, vErr := transport.ValidateContinueURLWithOptions(res.Recoverable.ContinueURL, urlOpts); vErr != nil {
					return nil, fmt.Errorf("%w: validating recoverable checkout response: %w", ErrCompletionNotVerified, vErr)
				}
			}
			return nil, transport.NewRecoverableError(res.Recoverable)
		}
		if len(bytes.TrimSpace(res.RawBody)) == 0 {
			return nil, fmt.Errorf("%w: empty checkout response from EnvelopeEngine", ErrCompletionNotVerified)
		}
		chk, err := transport.DecodeCheckoutResponseWithOptions(res.RawBody, urlOpts)
		if err != nil {
			if errors.Is(err, transport.ErrRecoverableDecline) {
				return nil, err
			}
			return nil, fmt.Errorf("%w: decoding checkout response: %w", ErrCompletionNotVerified, err)
		}
		chk.SetWireJSON(bytes.Clone(res.RawBody))
		return chk, nil
	})
}

// WrapperCheckoutFetcher adapts a [*transport.ServiceWrapper] into a
// [CheckoutFetcher] invoking [transport.ServiceWrapper.GetCheckout] with meta.
func WrapperCheckoutFetcher(wrapper *transport.ServiceWrapper, meta transport.RequestMeta) CheckoutFetcher {
	return checkoutFetcherFunc(func(ctx context.Context, checkoutID string) (*schema.Checkout, error) {
		if wrapper == nil {
			return nil, fmt.Errorf("%w: nil ServiceWrapper", transport.ErrInvalidRequest)
		}
		reqMeta := meta
		reqMeta.Transport = cmp.Or(reqMeta.Transport, transport.TransportEmbedded)
		res, err := wrapper.GetCheckout(ctx, reqMeta, checkoutID)
		if err != nil {
			return nil, err
		}
		if res == nil || res.Value == nil {
			return nil, fmt.Errorf("%w: nil checkout returned by ServiceWrapper", ErrCompletionNotVerified)
		}
		return res.Value, nil
	})
}

// CompletionVerificationInput configures [VerifyEmbeddedCompletion].
type CompletionVerificationInput struct {
	Complete           CompleteParams
	CheckoutFetcher    CheckoutFetcher
	SessionStore       transport.CheckoutSessionStore
	MerchantID         string
	AP2Locked          bool
	MerchantPublicKey  crypto.PublicKey
	ProcessorPublicKey crypto.PublicKey
	RequireAP2Receipts bool
	SpecVersion        string
	Telemetry          telemetry.Hook
	Clock              func() time.Time
}

// CompletionVerificationResult captures the authoritative server-verified
// checkout completion state produced by [VerifyEmbeddedCompletion].
type CompletionVerificationResult struct {
	Checkout  *schema.Checkout
	OrderID   string
	AP2Locked bool
	Verified  bool
}

// VerifyEmbeddedCompletion verifies an ec.complete frame against authoritative
// server-side checkout state (GET /checkouts/{id} or EnvelopeEngine
// get_checkout) and [transport.CheckoutSessionStore] AP2 session locking.
//
// A host or merchant backend MUST NEVER trust client-frame ec.complete status
// alone: this helper fails closed if the authoritative checkout is not in
// status "completed", if order IDs conflict, or if an AP2-locked session was
// completed without AP2 authorization/receipt proofs.
func VerifyEmbeddedCompletion(ctx context.Context, in CompletionVerificationInput) (*CompletionVerificationResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	clk := in.Clock
	if clk == nil {
		clk = time.Now
	}
	start := clk()
	spanCtx, endSpan := telemetry.StartTransportCall(ctx, in.Telemetry, "bridge", string(transport.TransportEmbedded), MethodComplete)
	ev := telemetry.TransportEvent{
		Role:        "bridge",
		Transport:   string(transport.TransportEmbedded),
		Operation:   MethodComplete,
		SpecVersion: cmp.Or(strings.TrimSpace(in.SpecVersion), schema.SpecVersion),
	}
	defer func() {
		ev.Duration = clk().Sub(start)
		endSpan(ev)
	}()

	complete := in.Complete
	if err := complete.Validate(); err != nil {
		ev.StatusCode = http.StatusBadRequest
		ev.Err = err
		return nil, fmt.Errorf("%w: %w", ErrCompletionNotVerified, err)
	}
	if in.CheckoutFetcher == nil {
		err := fmt.Errorf("%w: CheckoutFetcher is required for authoritative completion verification", ErrCompletionNotVerified)
		ev.StatusCode = http.StatusInternalServerError
		ev.Err = err
		return nil, err
	}

	storeLocked := false
	var (
		chk *schema.Checkout
		err error
	)
	if in.SessionStore == nil {
		chk, err = in.CheckoutFetcher.GetCheckout(spanCtx, complete.CheckoutID)
		if err != nil {
			ev.StatusCode = transport.HTTPStatusForError(err)
			ev.Err = err
			return nil, fmt.Errorf("%w: fetching authoritative checkout %q: %w", ErrCompletionNotVerified, complete.CheckoutID, err)
		}
	} else {
		fetchCtx, cancel := context.WithCancel(spanCtx)
		defer cancel()

		var (
			storeErr error
			fetchErr error
			wg       sync.WaitGroup
		)
		sessionKey := transport.SessionKey{
			MerchantID: strings.TrimSpace(in.MerchantID),
			CheckoutID: complete.CheckoutID,
		}

		wg.Go(func() {
			rec, found, sErr := in.SessionStore.Get(fetchCtx, sessionKey)
			if sErr != nil {
				storeErr = sErr
				cancel()
				return
			}
			if found && rec.AP2Locked {
				storeLocked = true
			}
		})

		chk, fetchErr = in.CheckoutFetcher.GetCheckout(fetchCtx, complete.CheckoutID)
		if fetchErr != nil {
			cancel()
		}
		wg.Wait()

		if storeErr != nil && (fetchErr == nil || !errors.Is(storeErr, context.Canceled) || errors.Is(fetchErr, context.Canceled) || spanCtx.Err() != nil) {
			ev.StatusCode = transport.HTTPStatusForError(storeErr)
			ev.Err = storeErr
			return nil, fmt.Errorf("embedded: reading checkout session store: %w", storeErr)
		}
		if fetchErr != nil {
			ev.StatusCode = transport.HTTPStatusForError(fetchErr)
			ev.Err = fetchErr
			return nil, fmt.Errorf("%w: fetching authoritative checkout %q: %w", ErrCompletionNotVerified, complete.CheckoutID, fetchErr)
		}
	}
	if chk == nil {
		err = fmt.Errorf("%w: authoritative checkout %q not found", ErrCompletionNotVerified, complete.CheckoutID)
		ev.StatusCode = http.StatusNotFound
		ev.Err = err
		return nil, err
	}
	if chk.ID != "" && chk.ID != complete.CheckoutID {
		err = fmt.Errorf("%w: authoritative checkout id %q does not match frame checkout_id %q", ErrCompletionNotVerified, chk.ID, complete.CheckoutID)
		ev.StatusCode = http.StatusConflict
		ev.Err = err
		return nil, err
	}

	ap2Locked := in.AP2Locked || storeLocked || checkoutHasAP2Capability(chk)
	if chk.Status != "completed" {
		if ap2Locked {
			err = fmt.Errorf("%w: AP2-locked checkout %q has authoritative status %q (not completed)", negotiate.ErrAP2SessionLockViolation, complete.CheckoutID, chk.Status)
		} else {
			err = fmt.Errorf("%w: authoritative checkout %q has status %q (expected completed)", ErrCompletionNotVerified, complete.CheckoutID, chk.Status)
		}
		ev.StatusCode = http.StatusConflict
		ev.Err = err
		return nil, err
	}

	authOrderID := chk.OrderID
	if authOrderID == "" && chk.Order != nil {
		authOrderID = chk.Order.ID
	}
	if complete.OrderID != "" && authOrderID != "" && complete.OrderID != authOrderID {
		err = fmt.Errorf("%w: frame order_id %q does not match authoritative order_id %q", ErrCompletionNotVerified, complete.OrderID, authOrderID)
		ev.StatusCode = http.StatusConflict
		ev.Err = err
		return nil, err
	}

	if ap2Locked {
		if err := verifyAP2CompletedCheckout(chk, in); err != nil {
			ev.StatusCode = http.StatusConflict
			ev.Err = err
			return nil, err
		}
	}

	ev.StatusCode = http.StatusOK
	return &CompletionVerificationResult{
		Checkout:  chk,
		OrderID:   authOrderID,
		AP2Locked: ap2Locked,
		Verified:  true,
	}, nil
}

func checkoutHasAP2Capability(chk *schema.Checkout) bool {
	if chk == nil || chk.UCP == nil {
		return false
	}
	return len(chk.UCP.Capabilities[schema.AP2MandateExtensionID]) > 0
}

func verifyAP2CompletedCheckout(chk *schema.Checkout, in CompletionVerificationInput) error {
	block, ok, err := ap2bridge.ExtractAP2Block(chk)
	if err != nil {
		return fmt.Errorf("%w: decoding authoritative ap2 block: %w", negotiate.ErrAP2SessionLockViolation, err)
	}
	if !ok || block == nil {
		return fmt.Errorf("%w: completed checkout %q lacks authoritative ap2 block", negotiate.ErrAP2SessionLockViolation, chk.ID)
	}
	hasServerReceipts := strings.TrimSpace(block.CheckoutReceipt) != "" && strings.TrimSpace(block.PaymentReceipt) != ""
	hasFrameReceipts := in.Complete.AP2 != nil &&
		strings.TrimSpace(in.Complete.AP2.CheckoutReceipt) != "" &&
		strings.TrimSpace(in.Complete.AP2.PaymentReceipt) != ""
	hasMandates := HasAP2DelegationProof(block)
	hasMerchantAuth := strings.TrimSpace(block.MerchantAuthorization) != ""
	if !hasServerReceipts && !hasMandates && !hasMerchantAuth {
		return fmt.Errorf("%w: completed checkout %q has empty ap2 proof", negotiate.ErrAP2SessionLockViolation, chk.ID)
	}
	if in.MerchantPublicKey != nil && !hasMerchantAuth && !hasServerReceipts {
		return fmt.Errorf("%w: completed AP2 checkout %q lacks merchant_authorization or server checkout_receipt", negotiate.ErrAP2SessionLockViolation, chk.ID)
	}
	if hasMerchantAuth && in.MerchantPublicKey != nil {
		if _, err := ap2bridge.VerifyMerchantAuthorization(in.MerchantPublicKey, chk); err != nil {
			return fmt.Errorf("%w: verifying AP2 merchant_authorization: %w", negotiate.ErrAP2SessionLockViolation, err)
		}
	}

	var receiptBlock *ap2bridge.AP2CheckoutBlock
	switch {
	case hasServerReceipts:
		receiptBlock = block
	case hasFrameReceipts:
		receiptBlock = in.Complete.AP2
	}

	if in.RequireAP2Receipts {
		if receiptBlock == nil {
			return fmt.Errorf("%w: completed checkout %q missing signed AP2 receipts", negotiate.ErrAP2SessionLockViolation, chk.ID)
		}
		if in.MerchantPublicKey == nil || in.ProcessorPublicKey == nil {
			return fmt.Errorf("%w: AP2 receipt verification requires both merchant and processor public keys", negotiate.ErrAP2SessionLockViolation)
		}
	}
	if receiptBlock != nil && in.MerchantPublicKey != nil && in.ProcessorPublicKey != nil {
		if _, err := ap2bridge.VerifyReceipts(ap2bridge.VerifyReceiptsInput{
			Checkout:           chk,
			AP2:                receiptBlock,
			MerchantPublicKey:  in.MerchantPublicKey,
			ProcessorPublicKey: in.ProcessorPublicKey,
		}); err != nil {
			return fmt.Errorf("%w: verifying AP2 receipts: %w", negotiate.ErrAP2SessionLockViolation, err)
		}
	}
	return nil
}

// BridgeOption configures a [*MerchantBridge].
type BridgeOption func(*bridgeConfig)

type bridgeConfig struct {
	merchantID         string
	baseContinueURL    string
	allowedOrigins     []string
	ecVersion          string
	delegate           []string
	delegateConfig     map[string]any
	sessionStore       transport.CheckoutSessionStore
	merchantPubKey     crypto.PublicKey
	processorPubKey    crypto.PublicKey
	requireAP2Receipts bool
	originOpts         OriginOptions
	hook               telemetry.Hook
	clock              func() time.Time
}

// WithBridgeMerchantID sets the merchant ID used for [transport.SessionKey] lookups.
func WithBridgeMerchantID(merchantID string) BridgeOption {
	return func(c *bridgeConfig) { c.merchantID = strings.TrimSpace(merchantID) }
}

// WithBridgeBaseContinueURL sets the fallback embedded checkout continue_url
// used when checkout.ContinueURL is empty.
func WithBridgeBaseContinueURL(rawURL string) BridgeOption {
	return func(c *bridgeConfig) { c.baseContinueURL = strings.TrimSpace(rawURL) }
}

// WithBridgeAllowedOrigins configures strict allowed host origins attached to
// issued handoff descriptors and CSP frame-ancestors directives.
func WithBridgeAllowedOrigins(origins ...string) BridgeOption {
	return func(c *bridgeConfig) { c.allowedOrigins = slices.Clone(origins) }
}

// WithBridgeECVersion sets the default ec_version emitted on handoff URLs.
func WithBridgeECVersion(version string) BridgeOption {
	return func(c *bridgeConfig) { c.ecVersion = strings.TrimSpace(version) }
}

// WithBridgeDelegate sets default delegated capability scopes on issued handoffs.
func WithBridgeDelegate(scopes ...string) BridgeOption {
	return func(c *bridgeConfig) { c.delegate = slices.Clone(scopes) }
}

// WithBridgeDelegateConfig sets default config.delegate settings on issued handoffs.
func WithBridgeDelegateConfig(cfg map[string]any) BridgeOption {
	return func(c *bridgeConfig) { c.delegateConfig = cfg }
}

// WithBridgeSessionStore sets the [transport.CheckoutSessionStore] checked for
// AP2 session lock state during completion verification.
func WithBridgeSessionStore(store transport.CheckoutSessionStore) BridgeOption {
	return func(c *bridgeConfig) { c.sessionStore = store }
}

// WithBridgeAP2Keys configures optional merchant and payment processor public
// keys for cryptographic AP2 receipt / merchant_authorization verification.
func WithBridgeAP2Keys(merchantPub, processorPub crypto.PublicKey) BridgeOption {
	return func(c *bridgeConfig) {
		c.merchantPubKey = merchantPub
		c.processorPubKey = processorPub
	}
}

// WithBridgeRequireAP2Receipts requires signed AP2 CheckoutReceipt and
// PaymentReceipt tokens on completed AP2-locked checkouts.
func WithBridgeRequireAP2Receipts(required bool) BridgeOption {
	return func(c *bridgeConfig) { c.requireAP2Receipts = required }
}

// WithBridgeOriginOptions configures loopback/origin policy for URL and CSP checks.
func WithBridgeOriginOptions(opts OriginOptions) BridgeOption {
	return func(c *bridgeConfig) { c.originOpts = opts }
}

// WithBridgeTelemetryHook attaches a [telemetry.Hook] to bridge operations.
func WithBridgeTelemetryHook(hook telemetry.Hook) BridgeOption {
	return func(c *bridgeConfig) { c.hook = telemetry.Safe(hook) }
}

// WithBridgeClock overrides the clock used for bridge telemetry duration.
func WithBridgeClock(clock func() time.Time) BridgeOption {
	return func(c *bridgeConfig) {
		if clock != nil {
			c.clock = clock
		}
	}
}

// MerchantBridge connects a merchant's [*transport.EnvelopeEngine] and
// [transport.CheckoutSessionStore] to the Embedded Checkout Protocol: issuing
// validated handoff descriptors, generating CSP frame-ancestors directives,
// verifying ec.complete outcomes authoritatively, and executing ep.cart.* calls.
type MerchantBridge struct {
	engine *transport.EnvelopeEngine
	cfg    bridgeConfig
}

// NewMerchantBridge constructs a [*MerchantBridge] backed by engine.
func NewMerchantBridge(engine *transport.EnvelopeEngine, opts ...BridgeOption) *MerchantBridge {
	cfg := bridgeConfig{
		ecVersion: schema.SpecVersion,
		hook:      telemetry.Nop(),
		clock:     time.Now,
	}
	if engine != nil {
		cfg.hook = engine.TelemetryHook()
		cfg.clock = engine.Clock()
		cfg.originOpts.AllowInsecureLoopback = engine.AllowInsecureLoopback()
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	cfg.hook = telemetry.Safe(cfg.hook)
	if cfg.clock == nil {
		cfg.clock = time.Now
	}
	return &MerchantBridge{
		engine: engine,
		cfg:    cfg,
	}
}

// NewMerchantBridgeFromWrapper constructs a [*MerchantBridge] sharing wrapper's
// [*transport.EnvelopeEngine] and [transport.CheckoutSessionStore].
func NewMerchantBridgeFromWrapper(wrapper *transport.ServiceWrapper, opts ...BridgeOption) *MerchantBridge {
	var engine *transport.EnvelopeEngine
	var extra []BridgeOption
	if wrapper != nil {
		engine = wrapper.Engine()
		if store := wrapper.CheckoutSessionStore(); store != nil {
			extra = append(extra, WithBridgeSessionStore(store))
		}
	}
	allOpts := make([]BridgeOption, 0, len(extra)+len(opts))
	allOpts = append(allOpts, extra...)
	allOpts = append(allOpts, opts...)
	return NewMerchantBridge(engine, allOpts...)
}

// PrepareHandoff issues a validated [*transport.EmbeddedHandoffDescriptor] and
// parameterized ECP continue_url (carrying ec_version, ec_delegate, and
// config.delegate while preserving merchant query params) for checkout.
func (b *MerchantBridge) PrepareHandoff(_ context.Context, checkout *schema.Checkout, overrideDelegate ...string) (*transport.EmbeddedHandoffDescriptor, string, error) {
	if b == nil {
		return nil, "", fmt.Errorf("%w: nil MerchantBridge", transport.ErrInvalidRequest)
	}
	continueURL := b.cfg.baseContinueURL
	sessionID := ""
	ecVersion := b.cfg.ecVersion
	if checkout != nil {
		if checkout.ContinueURL != "" {
			continueURL = checkout.ContinueURL
		}
		sessionID = checkout.ID
		if checkout.UCP != nil {
			if checkout.UCP.SessionID != "" {
				sessionID = checkout.UCP.SessionID
			}
			if checkout.UCP.Version != "" {
				ecVersion = checkout.UCP.Version
			}
		}
	}
	delegate := slices.Clone(b.cfg.delegate)
	if len(overrideDelegate) > 0 {
		delegate = slices.Clone(overrideDelegate)
	}
	desc := (&transport.EmbeddedHandoffDescriptor{
		ContinueURL:    continueURL,
		AllowedOrigins: slices.Clone(b.cfg.allowedOrigins),
		SessionID:      sessionID,
	}).WithECPParams(ecVersion, delegate, b.cfg.delegateConfig)

	urlOpts := discovery.URLValidationOptions{AllowInsecureLoopback: b.cfg.originOpts.AllowInsecureLoopback}
	builtURL, err := desc.BuildContinueURLWithOptions(urlOpts)
	if err != nil {
		return nil, "", err
	}
	return desc, builtURL, nil
}

// FrameAncestorsHeader returns a validated CSP frame-ancestors header value
// derived from the bridge's allowed origins.
func (b *MerchantBridge) FrameAncestorsHeader() (string, error) {
	if b == nil {
		return "", fmt.Errorf("%w: nil MerchantBridge", transport.ErrInvalidRequest)
	}
	return FrameAncestorsDirective(b.cfg.allowedOrigins, b.cfg.originOpts)
}

// VerifyCompletion verifies an inbound ec.complete frame against the bridge's
// [transport.EnvelopeEngine] (get_checkout) and [transport.CheckoutSessionStore].
func (b *MerchantBridge) VerifyCompletion(ctx context.Context, complete CompleteParams, meta transport.RequestMeta) (*CompletionVerificationResult, error) {
	if b == nil || b.engine == nil {
		return nil, fmt.Errorf("%w: MerchantBridge requires non-nil EnvelopeEngine", ErrCompletionNotVerified)
	}
	return VerifyEmbeddedCompletion(ctx, CompletionVerificationInput{
		Complete:           complete,
		CheckoutFetcher:    EnvelopeCheckoutFetcher(b.engine, meta),
		SessionStore:       b.cfg.sessionStore,
		MerchantID:         b.cfg.merchantID,
		MerchantPublicKey:  b.cfg.merchantPubKey,
		ProcessorPublicKey: b.cfg.processorPubKey,
		RequireAP2Receipts: b.cfg.requireAP2Receipts,
		SpecVersion:        b.cfg.ecVersion,
		Telemetry:          b.cfg.hook,
		Clock:              b.cfg.clock,
	})
}

// CompletionVerifier returns a [CompletionVerifier] bound to meta suitable for
// passing to [WithCompletionVerifier] on a [*HostRouter].
func (b *MerchantBridge) CompletionVerifier(meta transport.RequestMeta) CompletionVerifier {
	return func(ctx context.Context, params CompleteParams) (*CompletionVerificationResult, error) {
		return b.VerifyCompletion(ctx, params, meta)
	}
}

// GetCart executes ep.cart.get against the bridge's [*transport.EnvelopeEngine].
func (b *MerchantBridge) GetCart(ctx context.Context, params CartGetParams, meta transport.RequestMeta) (*CartGetResult, error) {
	if b == nil || b.engine == nil {
		return nil, fmt.Errorf("%w: MerchantBridge requires non-nil EnvelopeEngine", transport.ErrInvalidRequest)
	}
	if err := params.Validate(); err != nil {
		return nil, NewRPCError(CodeInvalidParams, err.Error(), ErrInvalidEnvelope)
	}
	reqMeta := meta
	reqMeta.Transport = cmp.Or(reqMeta.Transport, transport.TransportEmbedded)
	reqMeta.Operation = transport.OpGetCart
	reqMeta.ResourceID = params.CartID
	res, err := b.engine.HandleEnvelope(ctx, &transport.OperationEnvelope{
		Operation:  transport.OpGetCart,
		ResourceID: params.CartID,
		Meta:       reqMeta,
	})
	if err != nil {
		return nil, err
	}
	if res == nil {
		return nil, fmt.Errorf("%w: empty cart response from EnvelopeEngine", transport.ErrInvalidResponse)
	}
	if res.Recoverable != nil {
		return nil, transport.NewRecoverableError(res.Recoverable)
	}
	var cart schema.Cart
	if err := json.Unmarshal(res.RawBody, &cart); err != nil {
		return nil, fmt.Errorf("embedded: decoding cart response: %w", err)
	}
	return &CartGetResult{Cart: &cart}, nil
}

// UpdateCart executes ep.cart.update against the bridge's [*transport.EnvelopeEngine].
func (b *MerchantBridge) UpdateCart(ctx context.Context, params CartUpdateParams, meta transport.RequestMeta) (*CartUpdateResult, error) {
	if b == nil || b.engine == nil {
		return nil, fmt.Errorf("%w: MerchantBridge requires non-nil EnvelopeEngine", transport.ErrInvalidRequest)
	}
	if err := params.Validate(); err != nil {
		return nil, NewRPCError(CodeInvalidParams, err.Error(), ErrInvalidEnvelope)
	}
	if params.Update == nil {
		return nil, NewRPCError(CodeInvalidParams, "ep.cart.update requires update payload for server execution", ErrInvalidEnvelope)
	}
	rawReq, err := json.Marshal(params.Update)
	if err != nil {
		return nil, fmt.Errorf("embedded: encoding update cart request: %w", err)
	}
	reqMeta := meta
	reqMeta.Transport = cmp.Or(reqMeta.Transport, transport.TransportEmbedded)
	reqMeta.Operation = transport.OpUpdateCart
	reqMeta.ResourceID = params.CartID
	reqMeta.RawRequest = rawReq
	res, err := b.engine.HandleEnvelope(ctx, &transport.OperationEnvelope{
		Operation:  transport.OpUpdateCart,
		ResourceID: params.CartID,
		Meta:       reqMeta,
		RawRequest: rawReq,
	})
	if err != nil {
		return nil, err
	}
	if res == nil {
		return nil, fmt.Errorf("%w: empty cart response from EnvelopeEngine", transport.ErrInvalidResponse)
	}
	if res.Recoverable != nil {
		return nil, transport.NewRecoverableError(res.Recoverable)
	}
	var cart schema.Cart
	if err := json.Unmarshal(res.RawBody, &cart); err != nil {
		return nil, fmt.Errorf("embedded: decoding updated cart response: %w", err)
	}
	return &CartUpdateResult{Cart: &cart}, nil
}
