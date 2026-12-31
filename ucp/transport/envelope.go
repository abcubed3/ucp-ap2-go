package transport

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	"ap2.abcubed3.dev/jcs"
	"ucp.abcubed3.dev/discovery"
	"ucp.abcubed3.dev/identity"
	"ucp.abcubed3.dev/negotiate"
	"ucp.abcubed3.dev/payment"
	"ucp.abcubed3.dev/schema"
	"ucp.abcubed3.dev/schema/legacy"
	"ucp.abcubed3.dev/signing"
	"ucp.abcubed3.dev/telemetry"
)

// HeaderNegotiatedVersion is the HTTP header carrying the negotiated UCP
// specification version (for example injected by reverse proxies).
const HeaderNegotiatedVersion = "UCP-Negotiated-Version"

type canonicalPayloadCarrierKey struct{}

type canonicalPayloadCarrier struct {
	specVersion     string
	reqCanonical    []byte
	respCanonical   []byte
	respUCP         *schema.UCPMeta
	respWireMutated bool
}

// OperationEnvelope carries a transport-agnostic inbound UCP operation
// request and negotiated protocol metadata through [EnvelopeEngine].
type OperationEnvelope struct {
	Operation   string
	ResourceID  string
	SpecVersion string
	Meta        RequestMeta
	Session     *negotiate.NegotiatedSession
	RawRequest  json.RawMessage
}

// PrecomputedCheckoutMeta carries optional checkout digest and extracted
// session metadata produced by an inner [EnvelopeHandler] (such as
// ap2bridge.WrapEnvelopeHandler) so [EnvelopeEngine] can skip recomputing the
// JCS SHA-256 digest and re-parsing totals/line items when res.RawBody is not
// mutated during post-processing.
type PrecomputedCheckoutMeta struct {
	CheckoutHash     string
	TotalAmount      int64
	AuthorizedAmount int64
	PaymentTerms     *schema.PaymentTerms
	HasAmounts       bool
	LineItemSKUs     []string
	HasLineItemSKUs  bool
}

// RawCallResult captures the raw JSON response, HTTP status, headers, and any
// scrubbed recoverable decline produced by an [EnvelopeHandler].
type RawCallResult struct {
	StatusCode   int
	Headers      http.Header
	RawBody      json.RawMessage
	Recoverable  *schema.RecoverableError
	CheckoutMeta *PrecomputedCheckoutMeta
}

// EnvelopeHandler executes a validated and negotiated [OperationEnvelope] and
// returns raw wire bytes without requiring Go struct conversion.
type EnvelopeHandler interface {
	HandleEnvelope(ctx context.Context, env *OperationEnvelope) (*RawCallResult, error)
}

// MerchantProfileResolver dynamically resolves the server's supported UCP
// profiles and canonical merchant identifier for an inbound request.
type MerchantProfileResolver func(ctx context.Context, headers http.Header, meta RequestMeta) (profiles []*discovery.Profile, merchantID string, err error)

// CheckoutStateResolver looks up persisted checkout session lock/digest state
// from an authoritative store or upstream when [CheckoutSessionStore.Get] misses.
type CheckoutStateResolver func(ctx context.Context, key SessionKey) (CheckoutSessionRecord, bool, error)

// EnvelopeEngine enforces shared UCP protocol invariants around an
// [EnvelopeHandler]: UCP-Agent verification, multi-version negotiation,
// AP2 session lock enforcement (fail-closed on cache miss), JCS-hashed
// idempotency leasing, shallow checkout JSON splicing, and PII scrubbing.
type EnvelopeEngine struct {
	handler EnvelopeHandler
	cfg     wrapperConfig
}

// NewEnvelopeEngine constructs an [*EnvelopeEngine] wrapping h.
func NewEnvelopeEngine(h EnvelopeHandler, opts ...WrapperOption) *EnvelopeEngine {
	cfg := defaultWrapperConfig()
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	cfg.normalize()
	return &EnvelopeEngine{
		handler: h,
		cfg:     cfg,
	}
}

// TelemetryHook returns the configured safe [telemetry.Hook].
func (e *EnvelopeEngine) TelemetryHook() telemetry.Hook {
	if e == nil || e.cfg.hook == nil {
		return telemetry.Nop()
	}
	return e.cfg.hook
}

// Clock returns the configured clock function.
func (e *EnvelopeEngine) Clock() func() time.Time {
	if e == nil || e.cfg.clock == nil {
		return time.Now
	}
	return e.cfg.clock
}

// AllowInsecureLoopback reports whether plain HTTP loopback URLs are permitted.
func (e *EnvelopeEngine) AllowInsecureLoopback() bool {
	if e == nil {
		return false
	}
	return e.cfg.allowInsecureLoopback
}

// HasIdentityAuth reports whether e has OAuth 2.0 linked-identity verification
// or forwarded-identity requirements configured.
func (e *EnvelopeEngine) HasIdentityAuth() bool {
	if e == nil {
		return false
	}
	return e.cfg.tokenVerifier != nil ||
		e.cfg.trustForwardedIdentity ||
		e.cfg.requireIdentityAll ||
		len(e.cfg.requireIdentityOps) > 0
}

// IsIdentityRequired reports whether op requires a verified OAuth 2.0 linked identity.
func (e *EnvelopeEngine) IsIdentityRequired(op string) bool {
	if e == nil {
		return false
	}
	return e.isIdentityRequired(op)
}

// VerifyLinkedIdentity validates an inbound OAuth 2.0 Bearer token (or trusted
// forwarded identity) for op against e's configured verifier and returns an
// updated context carrying the verified [*identity.LinkedIdentity] when present.
func (e *EnvelopeEngine) VerifyLinkedIdentity(ctx context.Context, op string, headers http.Header) (context.Context, *identity.LinkedIdentity, error) {
	if e == nil {
		return ctx, nil, nil
	}
	linked, _, err := e.verifyLinkedIdentity(ctx, op, RequestMeta{Headers: headers})
	if err != nil {
		return ctx, nil, err
	}
	if linked != nil {
		ctx = identity.ContextWithIdentity(ctx, linked)
	}
	return ctx, linked, nil
}

// ResolveAgentProfileWithVersion resolves and validates the agent profile and
// optional UCP-Agent version hint declared in meta.
func (e *EnvelopeEngine) ResolveAgentProfileWithVersion(ctx context.Context, meta RequestMeta) (string, *discovery.Profile, string, error) {
	if e == nil {
		return "", nil, "", fmt.Errorf("%w: nil envelope engine", ErrInvalidRequest)
	}
	return e.resolveAgentProfile(ctx, meta)
}

// RefreshAgentProfile forces a cooldown-bounded refresh of agentURL using the
// engine's configured discovery fetcher (for key rotation on unrecognized kid).
// Returns (nil, false, nil) when no fetcher is configured.
func (e *EnvelopeEngine) RefreshAgentProfile(ctx context.Context, agentURL string) (*discovery.Profile, bool, error) {
	if e == nil || e.cfg.fetcher == nil || strings.TrimSpace(agentURL) == "" {
		return nil, false, nil
	}
	return e.cfg.fetcher.RefreshProfileURL(ctx, agentURL)
}

// HandleEnvelope enforces UCP protocol checks, executes the underlying
// [EnvelopeHandler], and applies post-processing to raw JSON responses.
func (e *EnvelopeEngine) HandleEnvelope(ctx context.Context, env *OperationEnvelope) (*RawCallResult, error) {
	if env == nil {
		return nil, fmt.Errorf("%w: nil operation envelope", ErrInvalidRequest)
	}
	op := cmp.Or(env.Operation, env.Meta.Operation)
	resID := cmp.Or(env.ResourceID, env.Meta.ResourceID)
	env.Operation = op
	env.Meta.Operation = op
	env.ResourceID = resID
	env.Meta.ResourceID = resID
	if len(env.RawRequest) == 0 && len(env.Meta.RawRequest) > 0 {
		env.RawRequest = env.Meta.RawRequest
	} else if len(env.Meta.RawRequest) == 0 && len(env.RawRequest) > 0 {
		env.Meta.RawRequest = env.RawRequest
	}

	reqID := SanitizeRequestID(env.Meta.RequestID)
	if reqID == "" {
		reqID = RequestIDFromContext(ctx)
	}
	if reqID == "" && env.Meta.Headers != nil {
		reqID = SanitizeRequestID(env.Meta.Headers.Get(HeaderRequestID))
	}
	if reqID != "" {
		env.Meta.RequestID = reqID
		ctx = ContextWithRequestID(ctx, reqID)
	}

	transportName := cmp.Or(string(env.Meta.Transport), string(TransportREST))
	start := e.cfg.clock()
	spanCtx, endSpan := telemetry.StartTransportCall(ctx, e.cfg.hook, "server", transportName, op)
	ev := telemetry.TransportEvent{
		Role:        "server",
		Transport:   transportName,
		Operation:   op,
		SpecVersion: env.SpecVersion,
		RequestID:   reqID,
	}
	defer func() {
		ev.Duration = e.cfg.clock().Sub(start)
		endSpan(ev)
	}()

	if e.handler == nil {
		err := fmt.Errorf("%w: nil merchant service", ErrInvalidRequest)
		ev.StatusCode = HTTPStatusForError(err)
		ev.Err = err
		return nil, err
	}

	profiles, merchantID, err := e.resolveMerchantProfiles(spanCtx, env.Meta)
	if err != nil {
		ev.StatusCode = HTTPStatusForError(err)
		ev.Err = err
		return nil, err
	}

	agentURL, agentProf, reqVersion, err := e.resolveAgentProfile(spanCtx, env.Meta)
	if err != nil {
		ev.StatusCode = HTTPStatusForError(err)
		ev.Err = err
		return nil, err
	}

	var session *negotiate.NegotiatedSession
	if len(profiles) > 0 && agentProf != nil {
		session, err = negotiate.IntersectMultiContext(
			spanCtx,
			profiles,
			agentProf,
			negotiate.WithTelemetryHook(e.cfg.hook),
			negotiate.WithMerchantURL(e.cfg.merchantURL),
			negotiate.WithAgentProfileURL(agentURL),
			negotiate.WithRequestedVersion(reqVersion),
			negotiate.WithClock(e.cfg.clock),
		)
		if err != nil {
			ev.StatusCode = HTTPStatusForError(err)
			ev.Err = err
			return nil, err
		}
		if hasAnyCapabilities(profiles) && len(session.Capabilities) == 0 {
			err = fmt.Errorf("%w: no mutually supported UCP capabilities", ErrUnsupportedCapability)
			ev.StatusCode = HTTPStatusForError(err)
			ev.Err = err
			return nil, err
		}
		if reqCaps := requiredCapabilitiesForOperation(op); len(reqCaps) > 0 && !e.sessionHasAnyCapabilityForOp(session, reqCaps) {
			err = fmt.Errorf("%w: operation %s requires capability %s", ErrUnsupportedCapability, op, strings.Join(reqCaps, " or "))
			ev.StatusCode = HTTPStatusForError(err)
			ev.Err = err
			return nil, err
		}
	}

	env.Session = session
	if session != nil && session.Version != "" {
		env.SpecVersion = session.Version
	} else if env.SpecVersion == "" {
		var hdrVersion string
		if env.Meta.Headers != nil {
			hdrVersion = strings.TrimSpace(env.Meta.Headers.Get(HeaderNegotiatedVersion))
		}
		switch {
		case reqVersion != "":
			env.SpecVersion = reqVersion
		case hdrVersion != "":
			env.SpecVersion = hdrVersion
		case len(profiles) > 0 && profiles[0] != nil && profiles[0].UCP.Version != "":
			env.SpecVersion = profiles[0].UCP.Version
		default:
			env.SpecVersion = schema.SpecVersion
		}
	}
	ev.SpecVersion = env.SpecVersion

	linkedID, authOutcome, err := e.verifyLinkedIdentity(spanCtx, op, env.Meta)
	if authOutcome != "" {
		ev.AuthOutcome = authOutcome
	}
	if linkedID != nil {
		ev.IdentityLinked = true
	}
	if err != nil {
		ev.StatusCode = HTTPStatusForError(err)
		ev.Err = err
		return nil, err
	}

	var checkoutRec *CheckoutSessionRecord
	if isCheckoutLockCheckOp(op) && resID != "" {
		checkoutRec, err = e.enforceCheckoutSessionLock(spanCtx, merchantID, resID, op, env.RawRequest, session)
		if err != nil {
			ev.StatusCode = HTTPStatusForError(err)
			ev.Err = err
			return nil, err
		}
	}
	reqCanonical, err := e.validateRequest(spanCtx, transportName, env.SpecVersion, op, env.Session, env.RawRequest)
	if err != nil {
		ev.StatusCode = HTTPStatusForError(err)
		ev.Err = err
		return nil, err
	}
	var canonCarrier *canonicalPayloadCarrier
	if env.SpecVersion != "" && env.SpecVersion != schema.SpecVersion {
		canonCarrier = &canonicalPayloadCarrier{
			specVersion:  env.SpecVersion,
			reqCanonical: reqCanonical,
		}
	}
	if op == OpCompleteCheckout && len(bytes.TrimSpace(env.RawRequest)) > 0 {
		if err := validateCompleteRequestPaymentRaw(env.RawRequest, checkoutRec, e.cfg.allowExplicitCardCredentials); err != nil {
			ev.StatusCode = HTTPStatusForError(err)
			ev.Err = err
			return nil, err
		}
	}

	var ucpMeta *schema.UCPMeta
	if session != nil {
		ucpMeta = session.ToUCPMeta(resID)
	}

	callCtx := ContextWithCall(spanCtx, &CallContext{
		Transport:       env.Meta.Transport,
		Operation:       op,
		ResourceID:      resID,
		RequestID:       reqID,
		MerchantID:      merchantID,
		AgentProfileURL: agentURL,
		AgentProfile:    agentProf,
		Session:         session,
		UCPMeta:         ucpMeta,
		IdempotencyKey:  env.Meta.IdempotencyKey,
		CheckoutSession: checkoutRec,
		Identity:        linkedID,
	})
	if linkedID != nil {
		callCtx = identity.ContextWithIdentity(callCtx, linkedID)
	}
	if canonCarrier != nil {
		callCtx = context.WithValue(callCtx, canonicalPayloadCarrierKey{}, canonCarrier)
	}

	var idemLease *IdempotencyLease
	idemCommitted := false
	if isMutatingOperation(op) && env.Meta.IdempotencyKey != "" {
		if kErr := ValidateIdempotencyKey(env.Meta.IdempotencyKey); kErr != nil {
			ev.StatusCode = HTTPStatusForError(kErr)
			ev.Err = kErr
			return nil, kErr
		}
		reqHash, hashErr := HashCanonicalRequest(env.RawRequest)
		if hashErr != nil {
			ev.StatusCode = HTTPStatusForError(hashErr)
			ev.Err = hashErr
			return nil, hashErr
		}
		agentScope := cmp.Or(agentURL, env.Meta.AgentProfileHeader)
		if linkedID != nil && (linkedID.Issuer != "" || linkedID.Subject != "") {
			agentScope = agentScope + "\x00" + linkedID.Issuer + "\x00" + linkedID.Subject
		}
		idemKey := IdempotencyKey{
			MerchantID: merchantID,
			AgentScope: agentScope,
			Operation:  op,
			ResourceID: resID,
			Key:        env.Meta.IdempotencyKey,
		}
		lease, cached, acqErr := e.cfg.idempotencyStore.Acquire(spanCtx, idemKey, reqHash, e.cfg.idempotencyLeaseTTL)
		if acqErr != nil {
			ev.StatusCode = HTTPStatusForError(acqErr)
			ev.Err = acqErr
			return nil, acqErr
		}
		if cached != nil {
			res := rawCallResultFromCached(cached)
			ev.StatusCode = cmp.Or(res.StatusCode, http.StatusOK)
			ev.CacheOutcome = telemetry.CacheOutcomeHit
			if res.Recoverable != nil {
				ev.RecoverableDecline = true
				ev.DeclineCode = res.Recoverable.Code
			}
			return res, nil
		}
		idemLease = lease
		defer func() {
			if idemLease != nil && !idemCommitted {
				_ = e.cfg.idempotencyStore.Abort(context.WithoutCancel(spanCtx), idemLease)
			}
		}()
	}

	if checkoutRec != nil && (checkoutRec.CompleteInProgress || checkoutRec.Status == "complete_in_progress") &&
		(op == OpUpdateCheckout || op == OpCompleteCheckout) {
		err = fmt.Errorf("%w: checkout %q is complete_in_progress; updates and repeat completions are blocked until authentication resolves", ErrConflict, resID)
		ev.StatusCode = HTTPStatusForError(err)
		ev.Err = err
		return nil, err
	}

	urlOpts := discovery.URLValidationOptions{AllowInsecureLoopback: e.cfg.allowInsecureLoopback}
	res, err := e.handler.HandleEnvelope(callCtx, env)
	if err != nil {
		if recRes, ok, recErr := handleRecoverableRaw(err, ucpMeta, urlOpts); ok {
			if recErr != nil {
				ev.StatusCode = HTTPStatusForError(recErr)
				ev.Err = recErr
				return nil, recErr
			}
			if vErr := e.validateResponse(spanCtx, transportName, env.SpecVersion, op, env.Session, recRes.RawBody, nil); vErr != nil {
				ev.StatusCode = HTTPStatusForError(vErr)
				ev.Err = vErr
				return nil, vErr
			}
			ev.StatusCode = http.StatusOK
			ev.RecoverableDecline = true
			ev.DeclineCode = recRes.Recoverable.Code
			if idemLease != nil {
				cCtx, cCancel := context.WithTimeout(context.WithoutCancel(spanCtx), 5*time.Second)
				if cErr := e.cfg.idempotencyStore.Complete(cCtx, idemLease, cachedResponseFromRaw(recRes), e.cfg.idempotencyRecordTTL); cErr == nil {
					idemCommitted = true
				}
				cCancel()
			}
			return recRes, nil
		}
		ev.StatusCode = HTTPStatusForError(err)
		ev.Err = err
		return nil, err
	}

	if res == nil {
		err = fmt.Errorf("%w: nil envelope result returned by handler", ErrInvalidRequest)
		ev.StatusCode = http.StatusInternalServerError
		ev.Err = err
		return nil, err
	}

	if res.Recoverable != nil {
		sanitized := SanitizeRecoverableError(res.Recoverable)
		if sanitized.ContinueURL != "" {
			if _, urlErr := ValidateContinueURLWithOptions(sanitized.ContinueURL, urlOpts); urlErr != nil {
				ev.StatusCode = HTTPStatusForError(urlErr)
				ev.Err = urlErr
				return nil, urlErr
			}
		}
		res.Recoverable = sanitized
		if len(bytes.TrimSpace(res.RawBody)) == 0 {
			if ucpMeta != nil {
				_ = schema.EncodeExtension(&sanitized.Extensions, "ucp", ucpMeta)
			}
			raw, mErr := json.Marshal(sanitized)
			if mErr != nil {
				ev.StatusCode = http.StatusInternalServerError
				ev.Err = mErr
				return nil, fmt.Errorf("transport: marshaling recoverable error: %w", mErr)
			}
			res.RawBody = raw
		}
		if vErr := e.validateResponse(spanCtx, transportName, env.SpecVersion, op, env.Session, res.RawBody, nil); vErr != nil {
			ev.StatusCode = HTTPStatusForError(vErr)
			ev.Err = vErr
			return nil, vErr
		}
		res.StatusCode = cmp.Or(res.StatusCode, http.StatusOK)
		ev.StatusCode = res.StatusCode
		ev.RecoverableDecline = true
		ev.DeclineCode = sanitized.Code
		if idemLease != nil {
			cCtx, cCancel := context.WithTimeout(context.WithoutCancel(spanCtx), 5*time.Second)
			if cErr := e.cfg.idempotencyStore.Complete(cCtx, idemLease, cachedResponseFromRaw(res), e.cfg.idempotencyRecordTTL); cErr == nil {
				idemCommitted = true
			}
			cCancel()
		}
		return res, nil
	}

	if isCheckoutOperation(op) {
		if err := e.processCheckoutResponse(spanCtx, merchantID, resID, op, env.SpecVersion, res, session, urlOpts, canonCarrier); err != nil {
			ev.StatusCode = HTTPStatusForError(err)
			ev.Err = err
			return nil, err
		}
	} else if op == OpAsk {
		if err := e.processAskResponse(env.SpecVersion, res, session, linkedID, urlOpts, canonCarrier); err != nil {
			ev.StatusCode = HTTPStatusForError(err)
			ev.Err = err
			return nil, err
		}
	} else if err := validateResponseActionsContinueURLs(op, res.RawBody, urlOpts); err != nil {
		ev.StatusCode = HTTPStatusForError(err)
		ev.Err = err
		return nil, err
	}

	var canonicalResp []byte
	if canonCarrier != nil && !canonCarrier.respWireMutated && len(canonCarrier.respCanonical) > 0 {
		canonicalResp = canonCarrier.respCanonical
	}
	if vErr := e.validateResponse(spanCtx, transportName, env.SpecVersion, op, env.Session, res.RawBody, canonicalResp); vErr != nil {
		ev.StatusCode = HTTPStatusForError(vErr)
		ev.Err = vErr
		return nil, vErr
	}

	status := res.StatusCode
	if status == 0 {
		if op == OpCreateCart || op == OpCreateCheckout {
			status = http.StatusCreated
		} else {
			status = http.StatusOK
		}
		res.StatusCode = status
	}
	ev.StatusCode = status

	if idemLease != nil {
		cCtx, cCancel := context.WithTimeout(context.WithoutCancel(spanCtx), 5*time.Second)
		if cErr := e.cfg.idempotencyStore.Complete(cCtx, idemLease, cachedResponseFromRaw(res), e.cfg.idempotencyRecordTTL); cErr == nil {
			idemCommitted = true
		}
		cCancel()
	}
	return res, nil
}

func (e *EnvelopeEngine) isIdentityRequired(op string) bool {
	if e.cfg.requireIdentityAll {
		return true
	}
	return e.cfg.requireIdentityOps[op]
}

func (e *EnvelopeEngine) verifyLinkedIdentity(ctx context.Context, op string, meta RequestMeta) (*identity.LinkedIdentity, string, error) {
	required := e.isIdentityRequired(op)
	if e.cfg.tokenVerifier == nil && !required && !e.cfg.trustForwardedIdentity {
		return nil, "", nil
	}

	token := strings.TrimSpace(meta.BearerToken)
	present := token != ""
	if !present && len(meta.Headers) > 0 {
		var extractErr error
		token, present, extractErr = identity.ExtractBearerToken(meta.Headers)
		if extractErr != nil {
			return nil, telemetry.AuthOutcomeInvalidToken, extractErr
		}
	}
	if !present {
		if ctxTok := identity.BearerTokenFromContext(ctx); ctxTok != "" {
			token = ctxTok
			present = true
		}
	}

	if !present && e.cfg.trustForwardedIdentity {
		linked := meta.VerifiedIdentity
		if linked == nil {
			if ctxID, ok := identity.FromContext(ctx); ok {
				linked = ctxID
			}
		}
		if linked != nil {
			if linked.IsExpired(e.cfg.clock()) {
				return nil, telemetry.AuthOutcomeExpiredToken, fmt.Errorf("%w: access token expired", identity.ErrInvalidToken)
			}
			var customScopes []string
			if len(e.cfg.operationScopes) > 0 {
				customScopes = e.cfg.operationScopes[op]
			}
			if err := identity.CheckOperationScopes(linked, op, customScopes...); err != nil {
				return nil, telemetry.AuthOutcomeInsufficientScope, err
			}
			return linked.Clone(), telemetry.AuthOutcomeAuthenticated, nil
		}
	}

	if !present {
		if required {
			return nil, telemetry.AuthOutcomeMissingToken, fmt.Errorf("%w: missing bearer access token", identity.ErrInvalidToken)
		}
		return nil, telemetry.AuthOutcomeNone, nil
	}

	if e.cfg.tokenVerifier == nil {
		return nil, telemetry.AuthOutcomeInvalidToken, fmt.Errorf("%w: no token verifier configured", identity.ErrInvalidToken)
	}

	linked, err := e.cfg.tokenVerifier.VerifyAccessToken(ctx, token)
	if err != nil {
		// Ensure raw token values can never leak through verifier error strings.
		scrubbed := identity.ScrubSecrets(err.Error(), token)
		if errors.Is(err, identity.ErrInsufficientScope) {
			var scopeErr *identity.ScopeError
			if errors.As(err, &scopeErr) {
				return nil, telemetry.AuthOutcomeInsufficientScope, scopeErr
			}
			return nil, telemetry.AuthOutcomeInsufficientScope, fmt.Errorf("%w: %s", identity.ErrInsufficientScope, scrubbed)
		}
		if strings.Contains(strings.ToLower(scrubbed), "expired") {
			return nil, telemetry.AuthOutcomeExpiredToken, fmt.Errorf("%w: %s", identity.ErrInvalidToken, scrubbed)
		}
		return nil, telemetry.AuthOutcomeInvalidToken, fmt.Errorf("%w: %s", identity.ErrInvalidToken, scrubbed)
	}
	if linked == nil {
		return nil, telemetry.AuthOutcomeInvalidToken, fmt.Errorf("%w: token verifier returned nil identity", identity.ErrInvalidToken)
	}
	if linked.IsExpired(e.cfg.clock()) {
		return nil, telemetry.AuthOutcomeExpiredToken, fmt.Errorf("%w: access token expired", identity.ErrInvalidToken)
	}

	var customScopes []string
	if len(e.cfg.operationScopes) > 0 {
		customScopes = e.cfg.operationScopes[op]
	}
	if err := identity.CheckOperationScopes(linked, op, customScopes...); err != nil {
		return nil, telemetry.AuthOutcomeInsufficientScope, err
	}

	return linked.Clone(), telemetry.AuthOutcomeAuthenticated, nil
}

func (e *EnvelopeEngine) recordWireValidationWarning(ctx context.Context, transportName, op, direction, specVersion string, err error) {
	ev := telemetry.WireValidationWarningEvent{
		Transport:   transportName,
		Operation:   op,
		Direction:   direction,
		SpecVersion: specVersion,
		Err:         err,
	}
	telemetry.RecordWireValidationWarning(ctx, e.cfg.hook, ev)
	if e.cfg.wireValidationWarnFn != nil {
		e.cfg.wireValidationWarnFn(ctx, ev)
	}
}

func (e *EnvelopeEngine) validateRequest(ctx context.Context, transportName, specVersion, op string, session *negotiate.NegotiatedSession, raw []byte) ([]byte, error) {
	if e.cfg.specRegistry == nil || e.cfg.wireValidationMode == WireValidationDisabled {
		return nil, nil
	}
	valVersion := specVersion
	valRaw := raw
	var canonicalReq []byte
	if !slices.Contains(e.cfg.specRegistry.SupportedVersions(), specVersion) {
		if rc, ok := e.rawCodecFor(specVersion); ok {
			normalized, normErr := rc.NormalizeRequestJSON(op, raw)
			if normErr != nil {
				if e.cfg.wireValidationMode == WireValidationWarnOnly {
					e.recordWireValidationWarning(ctx, transportName, op, "request", specVersion, normErr)
					return nil, nil
				}
				return nil, fmt.Errorf("%w: %w", ErrInvalidRequest, normErr)
			}
			valVersion = schema.SpecVersion
			valRaw = normalized
			canonicalReq = normalized
		}
	}
	var err error
	if session != nil {
		err = e.cfg.specRegistry.ValidateSessionOperationRequest(valVersion, op, session.ActiveExtensions, valRaw)
	} else {
		err = e.cfg.specRegistry.ValidateOperationRequest(valVersion, op, valRaw)
	}
	if err != nil {
		if e.cfg.wireValidationMode == WireValidationWarnOnly {
			e.recordWireValidationWarning(ctx, transportName, op, "request", specVersion, err)
			return canonicalReq, nil
		}
		if op == OpCompleteCheckout && session != nil && session.HasCapability(schema.AP2MandateExtensionID) &&
			(strings.Contains(err.Error(), `missing required property "ap2"`) || strings.Contains(err.Error(), `missing required property "checkout_mandate"`)) {
			return nil, NewStatusError(http.StatusBadRequest, "mandate_required", err.Error(), ErrInvalidRequest)
		}
		if op == OpUpdateOrder {
			return nil, NewStatusError(http.StatusUnprocessableEntity, "invalid_request", err.Error(), ErrUnprocessable)
		}
		return nil, fmt.Errorf("%w: %w", ErrInvalidRequest, err)
	}
	return canonicalReq, nil
}

func (e *EnvelopeEngine) validateResponse(ctx context.Context, transportName, specVersion, op string, session *negotiate.NegotiatedSession, raw, canonicalRaw []byte) error {
	if e.cfg.specRegistry == nil ||
		e.cfg.wireValidationMode == WireValidationDisabled ||
		e.cfg.wireValidationMode == WireValidationRequestOnly {
		return nil
	}
	valVersion := specVersion
	valRaw := raw
	if !slices.Contains(e.cfg.specRegistry.SupportedVersions(), specVersion) {
		if len(canonicalRaw) > 0 {
			valVersion = schema.SpecVersion
			valRaw = canonicalRaw
		} else if rc, ok := e.rawCodecFor(specVersion); ok {
			normalized, normErr := rc.NormalizeRequestJSON(op, raw)
			if normErr != nil {
				if e.cfg.wireValidationMode == WireValidationWarnOnly {
					e.recordWireValidationWarning(ctx, transportName, op, "response", specVersion, normErr)
					return nil
				}
				return fmt.Errorf("%w: %w", ErrInvalidResponse, normErr)
			}
			valVersion = schema.SpecVersion
			valRaw = normalized
		}
	}
	var err error
	if session != nil {
		err = e.cfg.specRegistry.ValidateSessionOperationResponse(valVersion, op, session.ActiveExtensions, valRaw)
	} else {
		err = e.cfg.specRegistry.ValidateOperationResponse(valVersion, op, valRaw)
	}
	if err != nil {
		if e.cfg.wireValidationMode == WireValidationWarnOnly {
			e.recordWireValidationWarning(ctx, transportName, op, "response", specVersion, err)
			return nil
		}
		return fmt.Errorf("%w: %w", ErrInvalidResponse, err)
	}
	return nil
}

func (e *EnvelopeEngine) rawCodecFor(version string) (schema.RawVersionCodec, bool) {
	if e.cfg.codecRegistry == nil || version == "" || version == schema.SpecVersion {
		return nil, false
	}
	c, ok := e.cfg.codecRegistry.Codec(version)
	if !ok || c == nil {
		return nil, false
	}
	rc, ok := c.(schema.RawVersionCodec)
	return rc, ok
}

func (e *EnvelopeEngine) resolveMerchantProfiles(ctx context.Context, meta RequestMeta) ([]*discovery.Profile, string, error) {
	if e.cfg.merchantProfileResolver != nil {
		profiles, merchantID, err := e.cfg.merchantProfileResolver(ctx, meta.Headers, meta)
		if err != nil {
			return nil, "", err
		}
		merchantID = NormalizeMerchantID(merchantID)
		if merchantID == "" {
			merchantID = NormalizeMerchantID(e.cfg.merchantURL)
		}
		return profiles, merchantID, nil
	}
	return e.cfg.serverProfiles, NormalizeMerchantID(e.cfg.merchantURL), nil
}

func (e *EnvelopeEngine) resolveAgentProfile(ctx context.Context, meta RequestMeta) (string, *discovery.Profile, string, error) {
	urlOpts := discovery.URLValidationOptions{AllowInsecureLoopback: e.cfg.allowInsecureLoopback}
	if verifiedURL, verifiedProf, _, verifiedVer, ok := VerifiedAgentFromContext(ctx); ok && verifiedURL != "" {
		if meta.AgentProfileURL != "" {
			u, err := discovery.ValidateURLWithOptions(meta.AgentProfileURL, urlOpts)
			if err != nil {
				return "", nil, "", fmt.Errorf("%w: invalid agent profile URL: %w", signing.ErrMalformedUCPAgent, err)
			}
			if u.String() != verifiedURL {
				return "", nil, "", fmt.Errorf("%w: conflicting UCP-Agent and arguments.meta.ucp-agent.profile values", ErrInvalidRequest)
			}
		}
		if meta.AgentVersion != "" && verifiedVer != "" && meta.AgentVersion != verifiedVer {
			return "", nil, "", fmt.Errorf("%w: conflicting UCP-Agent and arguments.meta.ucp-agent.version values", ErrInvalidRequest)
		}
		reqVer := cmp.Or(verifiedVer, meta.AgentVersion)
		if verifiedProf != nil {
			return verifiedURL, verifiedProf, reqVer, nil
		}
		prof, err := e.fetchAgentProfile(ctx, verifiedURL)
		if err != nil {
			return "", nil, "", err
		}
		return verifiedURL, prof, reqVer, nil
	}

	agentURL, reqVersion, err := extractAgentProfileURLWithOptions(meta, e.cfg.allowInsecureLoopback)
	if err != nil {
		return "", nil, "", err
	}
	if agentURL == "" {
		if e.cfg.requireAgent {
			return "", nil, "", ErrMissingUCPAgent
		}
		return "", nil, reqVersion, nil
	}
	prof, err := e.fetchAgentProfile(ctx, agentURL)
	if err != nil {
		return "", nil, "", err
	}
	return agentURL, prof, reqVersion, nil
}

func (e *EnvelopeEngine) fetchAgentProfile(ctx context.Context, agentURL string) (*discovery.Profile, error) {
	if e.cfg.agentResolver != nil {
		prof, err := e.cfg.agentResolver(ctx, agentURL)
		if err != nil {
			return nil, fmt.Errorf("%w: resolving agent profile: %w", ErrInvalidRequest, err)
		}
		if prof == nil {
			return nil, fmt.Errorf("%w: resolved nil agent profile", ErrInvalidRequest)
		}
		return prof, nil
	}
	if e.cfg.fetcher == nil {
		return nil, fmt.Errorf("%w: no profile fetcher configured", ErrInvalidRequest)
	}
	prof, err := e.cfg.fetcher.FetchProfileURLReadOnly(ctx, agentURL)
	if err != nil {
		if strings.Contains(err.Error(), "spec: unsupported version") {
			return nil, NewStatusError(http.StatusUnprocessableEntity, "version_unsupported", err.Error(), negotiate.ErrVersionMismatch)
		}
		return nil, fmt.Errorf("%w: fetching agent profile: %w", ErrInvalidRequest, err)
	}
	return prof, nil
}

func (e *EnvelopeEngine) enforceCheckoutSessionLock(
	ctx context.Context,
	merchantID string,
	checkoutID string,
	op string,
	rawReq json.RawMessage,
	session *negotiate.NegotiatedSession,
) (*CheckoutSessionRecord, error) {
	key := SessionKey{MerchantID: merchantID, CheckoutID: checkoutID}
	rec, found, err := e.cfg.checkoutSessionStore.Get(ctx, key)
	if err != nil {
		return nil, err
	}
	resolvedFromFallback := false
	if !found && e.cfg.checkoutStateResolver != nil {
		rec, found, err = e.cfg.checkoutStateResolver(ctx, key)
		if err != nil {
			return nil, err
		}
		resolvedFromFallback = found
	}
	if found {
		if resolvedFromFallback && e.cfg.checkoutSessionStore != nil {
			if err := e.cfg.checkoutSessionStore.UpsertAndLock(ctx, key, rec); err != nil {
				return nil, err
			}
		}
		prev := rec.Session
		if rec.AP2Locked {
			if prev == nil {
				prev = &negotiate.NegotiatedSession{AP2Locked: true}
			} else if !prev.AP2Locked {
				cp := *prev
				cp.AP2Locked = true
				prev = &cp
			}
		}
		if err := negotiate.EnforceSessionLock(prev, session); err != nil {
			return nil, err
		}
		cp := cloneSessionRecord(rec)
		return &cp, nil
	}

	// Fail closed on UpdateCheckout and CompleteCheckout cache misses when AP2 is active or present in payload.
	if op == OpUpdateCheckout || op == OpCompleteCheckout {
		if rawHasAP2Payload(rawReq) {
			return nil, fmt.Errorf("%w: prior session lock state unknown for AP2-enabled request", ErrAP2SessionStateUnknown)
		}
		if err := negotiate.EnforceSessionLockStrict(nil, false, session); err != nil {
			return nil, err
		}
	}
	return nil, nil
}

func (e *EnvelopeEngine) processCheckoutResponse(
	ctx context.Context,
	merchantID string,
	resourceID string,
	op string,
	specVersion string,
	res *RawCallResult,
	session *negotiate.NegotiatedSession,
	urlOpts discovery.URLValidationOptions,
	canonCarrier *canonicalPayloadCarrier,
) error {
	env, err := schema.ParseEnvelope(res.RawBody)
	if err != nil {
		return fmt.Errorf("%w: invalid checkout JSON response: %w", ErrInvalidRequest, err)
	}

	rawID, _ := env.Get("id")
	rawStatus, _ := env.Get("status")
	rawCurrency, _ := env.Get("currency")
	rawExpiresAt, _ := env.Get("expires_at")
	rawContinueURL, _ := env.Get("continue_url")

	checkoutID := cmp.Or(decodeJSONString(rawID), resourceID)
	status := decodeJSONString(rawStatus)
	currency := decodeJSONString(rawCurrency)
	expiresAtStr := decodeJSONString(rawExpiresAt)

	if contURL := decodeJSONString(rawContinueURL); contURL != "" {
		if _, err := ValidateContinueURLWithOptions(contURL, urlOpts); err != nil {
			return err
		}
	}

	var spliceUpdates map[string]json.RawMessage
	var spliceRemovals []string
	if rawMsgs, hasMsgs := env.Get("messages"); hasMsgs && isNonNullJSON(rawMsgs) {
		var msgs []schema.CheckoutMessage
		if err := json.Unmarshal(rawMsgs, &msgs); err != nil {
			return fmt.Errorf("%w: invalid checkout messages: %w", ErrInvalidRequest, err)
		}
		changed := false
		for i := range msgs {
			if msgs[i].ContinueURL != "" {
				if _, err := ValidateContinueURLWithOptions(msgs[i].ContinueURL, urlOpts); err != nil {
					return fmt.Errorf("messages[%d].continue_url: %w", i, err)
				}
			}
			clean := SanitizeMessage(msgs[i].Message)
			if clean != msgs[i].Message {
				msgs[i].Message = clean
				changed = true
			}
		}
		if changed {
			b, mErr := json.Marshal(msgs)
			if mErr != nil {
				return fmt.Errorf("transport: marshaling sanitized messages: %w", mErr)
			}
			if spliceUpdates == nil {
				spliceUpdates = make(map[string]json.RawMessage, 2)
			}
			spliceUpdates["messages"] = b
		}
	}

	if rawActions, hasActions := env.Get("actions"); hasActions {
		if isCheckoutActionsOp(op) && (session == nil || !session.HasCapability(schema.PaymentAuthenticationExtensionID)) {
			spliceRemovals = append(spliceRemovals, "actions")
		} else if isNonNullJSON(rawActions) {
			if err := validateActionsContinueURLsRaw("actions", rawActions, urlOpts); err != nil {
				return err
			}
		}
	}

	if err := validateFoodCheckoutEnvelope(env); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidResponse, err)
	}

	var existingUCP *schema.UCPMeta
	if rawUCP, hasUCP := env.Get("ucp"); hasUCP && isNonNullJSON(rawUCP) {
		if canonCarrier != nil && canonCarrier.respUCP != nil && !canonCarrier.respWireMutated &&
			(session == nil || canonCarrier.respUCP.Version == "" || canonCarrier.respUCP.Version == session.Version) {
			existingUCP = canonCarrier.respUCP
		} else {
			ucpMeta, uErr := e.unmarshalResponseUCPMeta(specVersion, op, rawUCP)
			if uErr != nil {
				return fmt.Errorf("%w: invalid checkout ucp metadata: %w", ErrInvalidRequest, uErr)
			}
			if session != nil && ucpMeta.Version != "" && ucpMeta.Version != session.Version {
				return fmt.Errorf("%w: response ucp.version %q does not match negotiated %q", negotiate.ErrVersionMismatch, ucpMeta.Version, session.Version)
			}
			existingUCP = ucpMeta
		}
	} else if session != nil {
		ucpMeta := session.ToUCPMeta(checkoutID)
		ucpBytes, mErr := e.marshalVersionedUCPMeta(specVersion, op, ucpMeta)
		if mErr != nil {
			return fmt.Errorf("transport: marshaling ucp metadata: %w", mErr)
		}
		if spliceUpdates == nil {
			spliceUpdates = make(map[string]json.RawMessage, 2)
		}
		spliceUpdates["ucp"] = ucpBytes
		existingUCP = ucpMeta
	}

	bodyMutated := len(spliceUpdates) > 0 || len(spliceRemovals) > 0
	if bodyMutated {
		spliced, sErr := env.Splice(spliceUpdates, spliceRemovals...)
		if sErr != nil {
			return fmt.Errorf("transport: splicing checkout fields: %w", sErr)
		}
		res.RawBody = spliced
		res.CheckoutMeta = nil
		if canonCarrier != nil {
			canonCarrier.respWireMutated = true
		}
	}

	if checkoutID == "" {
		return nil
	}

	key := SessionKey{MerchantID: merchantID, CheckoutID: checkoutID}
	isTerminal := op == OpCancelCheckout || status == "completed" || status == "canceled" || (op == OpCompleteCheckout && status == "")
	if isTerminal {
		return e.cfg.checkoutSessionStore.Delete(ctx, key)
	}

	recSession := resolveSessionFromMeta(checkoutID, session, existingUCP)
	if recSession == nil {
		return nil
	}

	var (
		totalAmount      int64
		authorizedAmount int64
		paymentTerms     *schema.PaymentTerms
		lineItemSKUs     []string
		checkoutHash     string
	)
	precomputed := res.CheckoutMeta
	if !bodyMutated && precomputed != nil && precomputed.HasAmounts {
		totalAmount = precomputed.TotalAmount
		authorizedAmount = precomputed.AuthorizedAmount
		paymentTerms = precomputed.PaymentTerms
	} else {
		rawTotals, _ := env.Get("totals")
		rawPayment, _ := env.Get("payment")
		var termsErr error
		totalAmount, authorizedAmount, paymentTerms, termsErr = extractCheckoutAmounts(rawTotals, rawPayment, currency)
		if termsErr != nil {
			return fmt.Errorf("%w: invalid checkout payment terms: %w", ErrInvalidResponse, termsErr)
		}
	}
	paymentMode := ""
	if paymentTerms != nil {
		paymentMode = paymentTerms.Mode
	}
	if !bodyMutated && precomputed != nil && precomputed.HasLineItemSKUs {
		lineItemSKUs = precomputed.LineItemSKUs
	} else {
		rawLineItems, _ := env.Get("line_items")
		lineItemSKUs = extractLineItemSKUs(rawLineItems)
	}
	if !bodyMutated && precomputed != nil && precomputed.CheckoutHash != "" {
		checkoutHash = precomputed.CheckoutHash
	} else {
		var hErr error
		checkoutHash, hErr = jcs.DigestSHA256Base64URLExcluding(res.RawBody, "ap2")
		if hErr != nil {
			return fmt.Errorf("%w: computing checkout JCS digest: %w", ErrInvalidRequest, hErr)
		}
	}

	now := e.cfg.clock()
	expiresAt := now.Add(e.cfg.defaultSessionTTL)
	if expiresAtStr != "" {
		if parsedExp, pErr := time.Parse(time.RFC3339Nano, expiresAtStr); pErr == nil {
			candidate := parsedExp.Add(e.cfg.sessionTTLSkew)
			maxExp := now.Add(7 * 24 * time.Hour)
			if candidate.After(maxExp) {
				candidate = maxExp
			}
			expiresAt = candidate
		}
	}

	ap2Locked := recSession.AP2Locked || recSession.HasCapability(schema.AP2MandateExtensionID)
	return e.cfg.checkoutSessionStore.UpsertAndLock(ctx, key, CheckoutSessionRecord{
		Session:            recSession,
		AP2Locked:          ap2Locked,
		Status:             status,
		CompleteInProgress: status == "complete_in_progress",
		CheckoutHash:       checkoutHash,
		TotalAmount:        totalAmount,
		AuthorizedAmount:   authorizedAmount,
		PaymentMode:        paymentMode,
		PaymentTerms:       paymentTerms,
		Currency:           currency,
		LineItemSKUs:       lineItemSKUs,
		ExpiresAt:          expiresAt,
	})
}

func (e *EnvelopeEngine) processAskResponse(
	specVersion string,
	res *RawCallResult,
	session *negotiate.NegotiatedSession,
	linkedID *identity.LinkedIdentity,
	urlOpts discovery.URLValidationOptions,
	canonCarrier *canonicalPayloadCarrier,
) error {
	if len(bytes.TrimSpace(res.RawBody)) == 0 {
		return nil
	}
	top, err := schema.ParseTopLevelEnvelope(res.RawBody)
	if err != nil {
		return fmt.Errorf("%w: invalid ask JSON response: %w", ErrInvalidResponse, err)
	}

	if rawPers, ok := top["personalized"]; ok && isNonNullJSON(rawPers) {
		var personalized bool
		if err := json.Unmarshal(rawPers, &personalized); err == nil && personalized {
			if linkedID == nil || !linkedID.HasScope(identity.ScopeAskRead) {
				return fmt.Errorf("%w: personalized ask response requires verified %s scope", ErrForbidden, identity.ScopeAskRead)
			}
		}
	}

	if rawCites, hasCites := top["citations"]; hasCites && isNonNullJSON(rawCites) {
		var cites []schema.AskCitation
		if err := json.Unmarshal(rawCites, &cites); err != nil {
			return fmt.Errorf("%w: invalid ask citations: %w", ErrInvalidResponse, err)
		}
		for i := range cites {
			if cites[i].URL != "" {
				if _, err := discovery.ValidateURLWithOptions(cites[i].URL, urlOpts); err != nil {
					return fmt.Errorf("%w: citations[%d].url: %w", ErrInvalidResponse, i, err)
				}
			}
		}
	}

	var spliceUpdates map[string]json.RawMessage
	if rawMsgs, hasMsgs := top["messages"]; hasMsgs && isNonNullJSON(rawMsgs) {
		var msgs []schema.CheckoutMessage
		if err := json.Unmarshal(rawMsgs, &msgs); err != nil {
			return fmt.Errorf("%w: invalid ask messages: %w", ErrInvalidResponse, err)
		}
		changed := false
		for i := range msgs {
			if msgs[i].ContinueURL != "" {
				if _, err := ValidateContinueURLWithOptions(msgs[i].ContinueURL, urlOpts); err != nil {
					return fmt.Errorf("messages[%d].continue_url: %w", i, err)
				}
			}
			clean := SanitizeMessage(msgs[i].Message)
			if clean != msgs[i].Message {
				msgs[i].Message = clean
				changed = true
			}
		}
		if changed {
			b, mErr := json.Marshal(msgs)
			if mErr != nil {
				return fmt.Errorf("transport: marshaling sanitized ask messages: %w", mErr)
			}
			if spliceUpdates == nil {
				spliceUpdates = make(map[string]json.RawMessage, 2)
			}
			spliceUpdates["messages"] = b
		}
	}

	if rawUCP, hasUCP := top["ucp"]; hasUCP && isNonNullJSON(rawUCP) {
		if canonCarrier == nil || canonCarrier.respUCP == nil || canonCarrier.respWireMutated ||
			(session != nil && canonCarrier.respUCP.Version != "" && canonCarrier.respUCP.Version != session.Version) {
			ucpMeta, uErr := e.unmarshalResponseUCPMeta(specVersion, OpAsk, rawUCP)
			if uErr != nil {
				return fmt.Errorf("%w: invalid ask ucp metadata: %w", ErrInvalidResponse, uErr)
			}
			if session != nil && ucpMeta.Version != "" && ucpMeta.Version != session.Version {
				return fmt.Errorf("%w: response ucp.version %q does not match negotiated %q", negotiate.ErrVersionMismatch, ucpMeta.Version, session.Version)
			}
		}
	} else if session != nil {
		ucpMeta := session.ToUCPMeta("")
		ucpBytes, mErr := e.marshalVersionedUCPMeta(specVersion, OpAsk, ucpMeta)
		if mErr != nil {
			return fmt.Errorf("transport: marshaling ucp metadata: %w", mErr)
		}
		if spliceUpdates == nil {
			spliceUpdates = make(map[string]json.RawMessage, 2)
		}
		spliceUpdates["ucp"] = ucpBytes
	}

	if len(spliceUpdates) > 0 {
		spliced, sErr := schema.SpliceTopLevelFields(res.RawBody, spliceUpdates)
		if sErr != nil {
			return fmt.Errorf("transport: splicing ask fields: %w", sErr)
		}
		res.RawBody = spliced
		if canonCarrier != nil {
			canonCarrier.respWireMutated = true
		}
	}
	return nil
}

func (e *EnvelopeEngine) unmarshalResponseUCPMeta(specVersion, op string, rawUCP json.RawMessage) (*schema.UCPMeta, error) {
	var ucpMeta schema.UCPMeta
	if err := json.Unmarshal(rawUCP, &ucpMeta); err == nil {
		return &ucpMeta, nil
	} else if specVersion == "" || specVersion == schema.SpecVersion {
		return nil, err
	}

	wrapped, mErr := json.Marshal(struct {
		UCP json.RawMessage `json:"ucp"`
	}{UCP: rawUCP})
	if mErr != nil {
		return nil, mErr
	}
	var normalized []byte
	if rc, ok := e.rawCodecFor(specVersion); ok {
		var nErr error
		normalized, nErr = rc.NormalizeRequestJSON(op, wrapped)
		if nErr != nil {
			return nil, nErr
		}
	} else {
		var nErr error
		normalized, nErr = legacy.Codec20260111{}.NormalizeRequestJSON(op, wrapped)
		if nErr != nil {
			return nil, nErr
		}
	}
	var env struct {
		UCP schema.UCPMeta `json:"ucp"`
	}
	if err := json.Unmarshal(normalized, &env); err != nil {
		return nil, err
	}
	return &env.UCP, nil
}

func (e *EnvelopeEngine) marshalVersionedUCPMeta(specVersion, op string, ucpMeta *schema.UCPMeta) ([]byte, error) {
	ucpBytes, err := json.Marshal(ucpMeta)
	if err != nil {
		return nil, err
	}
	rc, ok := e.rawCodecFor(specVersion)
	if !ok {
		return ucpBytes, nil
	}
	wrapped, err := json.Marshal(struct {
		UCP json.RawMessage `json:"ucp"`
	}{UCP: ucpBytes})
	if err != nil {
		return nil, err
	}
	down, err := rc.DownconvertResponseJSON(op, wrapped)
	if err != nil {
		return nil, err
	}
	top, err := schema.ParseTopLevelEnvelope(down)
	if err != nil {
		return nil, err
	}
	if downUCP, has := top["ucp"]; has && isNonNullJSON(downUCP) {
		return downUCP, nil
	}
	return ucpBytes, nil
}

func (e *EnvelopeEngine) sessionHasAnyCapabilityForOp(session *negotiate.NegotiatedSession, caps []string) bool {
	if session == nil {
		return false
	}
	for _, capID := range caps {
		if e.sessionHasCapabilityForOp(session, capID) {
			return true
		}
	}
	return false
}

func extractAgentProfileURLWithOptions(meta RequestMeta, allowLoopback bool) (string, string, error) {
	var headerURL string
	var reqVersion string
	if meta.AgentProfileHeader != "" {
		parsed, err := signing.ParseUCPAgentWithOptions(meta.AgentProfileHeader, allowLoopback)
		if err != nil {
			return "", "", err
		}
		headerURL = parsed.Profile
		reqVersion = parsed.Version
	}
	var metaURL string
	if meta.AgentProfileURL != "" {
		u, err := discovery.ValidateURLWithOptions(meta.AgentProfileURL, discovery.URLValidationOptions{
			AllowInsecureLoopback: allowLoopback,
		})
		if err != nil {
			return "", "", fmt.Errorf("%w: invalid agent profile URL: %w", signing.ErrMalformedUCPAgent, err)
		}
		metaURL = u.String()
	}
	if headerURL != "" && metaURL != "" && headerURL != metaURL {
		return "", "", fmt.Errorf("%w: conflicting UCP-Agent and arguments.meta.ucp-agent.profile values", ErrInvalidRequest)
	}
	if reqVersion != "" && meta.AgentVersion != "" && reqVersion != meta.AgentVersion {
		return "", "", fmt.Errorf("%w: conflicting UCP-Agent and arguments.meta.ucp-agent.version values", ErrInvalidRequest)
	}
	return cmp.Or(headerURL, metaURL), cmp.Or(reqVersion, meta.AgentVersion), nil
}

// NormalizeMerchantID trims whitespace, validates URL merchant identifiers
// (lowercasing scheme and host), and strips trailing slashes so all layers
// derive identical [SessionKey.MerchantID] values. Non-URL identifiers are
// returned trimmed.
func NormalizeMerchantID(merchantURL string) string {
	trimmed := strings.TrimSpace(merchantURL)
	if trimmed == "" {
		return ""
	}
	if u, err := discovery.ValidateURLWithOptions(trimmed, discovery.URLValidationOptions{AllowInsecureLoopback: true}); err == nil {
		return strings.TrimRight(u.String(), "/")
	}
	return trimmed
}

func hasAnyCapabilities(profiles []*discovery.Profile) bool {
	for _, p := range profiles {
		if p == nil {
			continue
		}
		for _, entries := range p.UCP.Capabilities {
			if len(entries) > 0 {
				return true
			}
		}
	}
	return false
}

func isCheckoutOperation(op string) bool {
	switch op {
	case OpCreateCheckout, OpGetCheckout, OpUpdateCheckout, OpCompleteCheckout, OpCancelCheckout:
		return true
	default:
		return false
	}
}

func isCheckoutActionsOp(op string) bool {
	switch op {
	case OpCreateCheckout, OpGetCheckout, OpUpdateCheckout, OpCompleteCheckout:
		return true
	default:
		return false
	}
}

func isCheckoutLockCheckOp(op string) bool {
	switch op {
	case OpGetCheckout, OpUpdateCheckout, OpCompleteCheckout, OpCancelCheckout:
		return true
	default:
		return false
	}
}

func isMutatingOperation(op string) bool {
	switch op {
	case OpCreateCart, OpUpdateCart, OpCancelCart,
		OpCreateCheckout, OpUpdateCheckout, OpCompleteCheckout, OpCancelCheckout,
		OpUpdateOrder, OpCancelOrder:
		return true
	default:
		return false
	}
}

func rawHasAP2Payload(raw json.RawMessage) bool {
	if len(bytes.TrimSpace(raw)) == 0 {
		return false
	}
	top, err := schema.ParseTopLevelEnvelope(raw)
	if err != nil {
		return false
	}
	if v, ok := top["ap2"]; ok && isNonNullJSON(v) {
		return true
	}
	if v, ok := top["payment_data"]; ok && rawObjectOrArrayHasKey(v, "ap2") {
		return true
	}
	if v, ok := top["instruments"]; ok && rawObjectOrArrayHasKey(v, "ap2") {
		return true
	}
	if payRaw, ok := top["payment"]; ok && isNonNullJSON(payRaw) {
		if payObj, err := schema.ParseTopLevelEnvelope(payRaw); err == nil {
			if instRaw, ok := payObj["instruments"]; ok && rawObjectOrArrayHasKey(instRaw, "ap2") {
				return true
			}
		}
	}
	return false
}

func rawObjectOrArrayHasKey(raw json.RawMessage, key string) bool {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return false
	}
	if trimmed[0] == '{' {
		obj, err := schema.ParseTopLevelEnvelope(trimmed)
		if err != nil {
			return false
		}
		v, ok := obj[key]
		return ok && isNonNullJSON(v)
	}
	if trimmed[0] == '[' {
		var elems []json.RawMessage
		if err := json.Unmarshal(trimmed, &elems); err != nil {
			return false
		}
		for _, el := range elems {
			if obj, err := schema.ParseTopLevelEnvelope(el); err == nil {
				if v, ok := obj[key]; ok && isNonNullJSON(v) {
					return true
				}
			}
		}
	}
	return false
}

func isNonNullJSON(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	return len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("null"))
}

func decodeJSONString(raw json.RawMessage) string {
	if !isNonNullJSON(raw) {
		return ""
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return ""
	}
	return s
}

func extractCheckoutAmounts(rawTotals, rawPayment json.RawMessage, currency string) (totalAmount int64, authorizedAmount int64, terms *schema.PaymentTerms, err error) {
	var totals []schema.Total
	if isNonNullJSON(rawTotals) {
		if uErr := json.Unmarshal(rawTotals, &totals); uErr != nil {
			return 0, 0, nil, fmt.Errorf("%w: invalid checkout totals JSON: %w", ErrInvalidResponse, uErr)
		}
	}
	if isNonNullJSON(rawPayment) {
		var pb schema.PaymentBlock
		if uErr := json.Unmarshal(rawPayment, &pb); uErr != nil {
			return 0, 0, nil, fmt.Errorf("%w: invalid checkout payment block JSON: %w", ErrInvalidResponse, uErr)
		}
		if pb.Terms != nil {
			terms = pb.Terms
		}
	}
	res, err := payment.ResolvePaymentTerms(totals, terms, currency)
	if err != nil {
		return 0, 0, nil, err
	}
	return res.FullTotal, res.AuthorizedAmount, terms, nil
}

func validateCompleteRequestPaymentRaw(raw []byte, rec *CheckoutSessionRecord, allowExplicitCardCredentials bool) error {
	var req schema.CompleteCheckoutRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return fmt.Errorf("%w: invalid complete checkout payload: %w", ErrInvalidRequest, err)
	}
	instruments := payment.ExtractCompletionInstruments(&req)
	if len(instruments) == 0 {
		return nil
	}
	toValidate := instruments
	if allowExplicitCardCredentials {
		toValidate = slices.Clone(instruments)
		for i := range toValidate {
			if isExplicitCardCredentialJSON(toValidate[i].Credential) {
				toValidate[i].Credential = nil
			}
		}
	}
	expectedAmt := int64(-1)
	expectedCurrency := ""
	var terms *schema.PaymentTerms
	if rec != nil {
		expectedCurrency = rec.Currency
		terms = rec.PaymentTerms
		switch {
		case rec.AuthorizedAmount > 0:
			expectedAmt = rec.AuthorizedAmount
		case rec.TotalAmount > 0:
			expectedAmt = rec.TotalAmount
		}
	}
	return payment.ValidateSplitInstruments(toValidate, expectedAmt, expectedCurrency, terms)
}

func isExplicitCardCredentialJSON(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return false
	}
	var cred struct {
		Type string `json:"type"`
	}
	return json.Unmarshal(trimmed, &cred) == nil && cred.Type == "card"
}

type lineItemRefSKUFields struct {
	ID  *string `json:"id"`
	SKU *string `json:"sku"`
}

type lineItemSKUFields struct {
	Item   *lineItemRefSKUFields `json:"item"`
	SKU    *string               `json:"sku"`
	ItemID *string               `json:"item_id"`
}

func extractLineItemSKUs(rawLineItems json.RawMessage) []string {
	if !isNonNullJSON(rawLineItems) {
		return nil
	}
	var items []lineItemSKUFields
	if err := json.Unmarshal(rawLineItems, &items); err != nil || len(items) == 0 {
		return nil
	}
	skus := make([]string, 0, len(items))
	for i := range items {
		sku, ok := extractLineItemSKUFromFields(&items[i])
		if !ok {
			return nil
		}
		skus = append(skus, sku)
	}
	return skus
}

func extractSingleLineItemSKU(rawItem json.RawMessage) (string, bool) {
	var fields lineItemSKUFields
	if err := json.Unmarshal(rawItem, &fields); err != nil {
		return "", false
	}
	return extractLineItemSKUFromFields(&fields)
}

func extractLineItemSKUFromFields(fields *lineItemSKUFields) (string, bool) {
	var sku string
	hasSKU := false
	addCandidate := func(s *string) bool {
		if s == nil {
			return true
		}
		if strings.TrimSpace(*s) == "" {
			return false
		}
		if !hasSKU {
			sku = *s
			hasSKU = true
			return true
		}
		return *s == sku
	}
	if fields.Item != nil {
		if fields.Item.ID != nil {
			if !addCandidate(fields.Item.ID) {
				return "", false
			}
		} else if fields.Item.SKU != nil {
			if !addCandidate(fields.Item.SKU) {
				return "", false
			}
		}
	}
	if !addCandidate(fields.SKU) {
		return "", false
	}
	if !addCandidate(fields.ItemID) {
		return "", false
	}
	if !hasSKU {
		return "", false
	}
	return sku, true
}

func (e *EnvelopeEngine) sessionHasCapabilityForOp(session *negotiate.NegotiatedSession, reqCap string) bool {
	if session == nil || reqCap == "" {
		return true
	}
	if session.HasCapability(reqCap) {
		return true
	}
	if !e.cfg.strictCapabilityMatching && (reqCap == schema.CapabilityCatalogSearchID || reqCap == schema.CapabilityCatalogLookupID) {
		return session.HasCapability(schema.CapabilityCatalogID)
	}
	return false
}

func validateResponseActionsContinueURLs(op string, rawBody []byte, urlOpts discovery.URLValidationOptions) error {
	switch op {
	case OpSearchCatalog, OpLookupCatalog, OpGetProduct, OpLookupCatalogItem, OpCreateCart, OpGetCart, OpUpdateCart, OpCancelCart:
	default:
		return nil
	}
	if len(bytes.TrimSpace(rawBody)) == 0 {
		return nil
	}
	top, err := schema.ParseTopLevelEnvelope(rawBody)
	if err != nil {
		return nil
	}
	if rawActions, ok := top["actions"]; ok && isNonNullJSON(rawActions) {
		if err := validateActionsContinueURLsRaw("actions", rawActions, urlOpts); err != nil {
			return err
		}
	}
	if op == OpSearchCatalog {
		if rawItems, ok := top["items"]; ok && isNonNullJSON(rawItems) {
			var items []json.RawMessage
			if err := json.Unmarshal(rawItems, &items); err == nil {
				for i, rawItem := range items {
					itemTop, iErr := schema.ParseTopLevelEnvelope(rawItem)
					if iErr != nil {
						continue
					}
					if itemActions, has := itemTop["actions"]; has && isNonNullJSON(itemActions) {
						prefix := fmt.Sprintf("items[%d].actions", i)
						if err := validateActionsContinueURLsRaw(prefix, itemActions, urlOpts); err != nil {
							return err
						}
					}
				}
			}
		}
	}
	if op == OpLookupCatalog {
		if rawItems, ok := top["items"]; ok && isNonNullJSON(rawItems) {
			var entries []json.RawMessage
			if err := json.Unmarshal(rawItems, &entries); err == nil {
				for i, rawEntry := range entries {
					entryTop, eErr := schema.ParseTopLevelEnvelope(rawEntry)
					if eErr != nil {
						continue
					}
					rawProd, hasProd := entryTop["product"]
					if !hasProd || !isNonNullJSON(rawProd) {
						continue
					}
					prodTop, pErr := schema.ParseTopLevelEnvelope(rawProd)
					if pErr != nil {
						continue
					}
					if prodActions, has := prodTop["actions"]; has && isNonNullJSON(prodActions) {
						prefix := fmt.Sprintf("items[%d].product.actions", i)
						if err := validateActionsContinueURLsRaw(prefix, prodActions, urlOpts); err != nil {
							return err
						}
					}
				}
			}
		}
	}
	return nil
}

func validateActionsContinueURLsRaw(prefix string, rawActions json.RawMessage, urlOpts discovery.URLValidationOptions) error {
	trimmed := bytes.TrimSpace(rawActions)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	if trimmed[0] == '{' {
		var actionMap map[string][]schema.PaymentAction
		if err := json.Unmarshal(trimmed, &actionMap); err != nil {
			return fmt.Errorf("%w: invalid %s: %w", ErrInvalidRequest, prefix, err)
		}
		for _, actionType := range slices.Sorted(maps.Keys(actionMap)) {
			acts := actionMap[actionType]
			for i := range acts {
				if acts[i].Config.URL != "" {
					if _, err := ValidateContinueURLWithOptions(acts[i].Config.URL, urlOpts); err != nil {
						return fmt.Errorf("%s[%q][%d].config.url: %w", prefix, actionType, i, err)
					}
				}
			}
		}
		return nil
	}
	var actions []schema.Action
	if err := json.Unmarshal(trimmed, &actions); err != nil {
		return fmt.Errorf("%w: invalid %s: %w", ErrInvalidRequest, prefix, err)
	}
	for i := range actions {
		if actions[i].ContinueURL != "" {
			if _, err := ValidateContinueURLWithOptions(actions[i].ContinueURL, urlOpts); err != nil {
				return fmt.Errorf("%s[%d].continue_url: %w", prefix, i, err)
			}
		}
	}
	return nil
}

func resolveSessionFromMeta(checkoutID string, session *negotiate.NegotiatedSession, ucpMeta *schema.UCPMeta) *negotiate.NegotiatedSession {
	if session != nil {
		return session
	}
	if ucpMeta == nil {
		return nil
	}
	if len(ucpMeta.Capabilities[schema.AP2MandateExtensionID]) > 0 {
		capMap := make(map[string]discovery.CapabilityEntry, len(ucpMeta.Capabilities))
		for name, entries := range ucpMeta.Capabilities {
			for _, uc := range entries {
				if existing, exists := capMap[name]; !exists || existing.Version != ucpMeta.Version {
					capMap[name] = uc
				}
			}
		}
		return &negotiate.NegotiatedSession{
			Version:         ucpMeta.Version,
			Capabilities:    negotiate.CloneCapabilityMap(ucpMeta.Capabilities),
			CapabilityMap:   capMap,
			PaymentHandlers: negotiate.ClonePaymentHandlerMap(ucpMeta.PaymentHandlers),
			AP2Locked:       true,
			SessionID:       cmp.Or(ucpMeta.SessionID, checkoutID),
		}
	}
	return nil
}

func handleRecoverableRaw(err error, ucpMeta *schema.UCPMeta, urlOpts discovery.URLValidationOptions) (*RawCallResult, bool, error) {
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
		if _, urlErr := ValidateContinueURLWithOptions(sanitized.ContinueURL, urlOpts); urlErr != nil {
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
	return &RawCallResult{
		StatusCode:  http.StatusOK,
		RawBody:     raw,
		Recoverable: sanitized,
	}, true, nil
}

func rawCallResultFromCached(cached *CachedResponse) *RawCallResult {
	var hdrs http.Header
	if len(cached.Headers) > 0 {
		hdrs = make(http.Header, len(cached.Headers))
		for k, v := range cached.Headers {
			hdrs.Set(k, v)
		}
	}
	var rec *schema.RecoverableError
	if cached.Recoverable != nil {
		cp := *cached.Recoverable
		cp.Extensions = schema.CloneExtensions(cached.Recoverable.Extensions)
		rec = &cp
	}
	return &RawCallResult{
		StatusCode:  cached.StatusCode,
		Headers:     hdrs,
		RawBody:     slices.Clone(cached.Body),
		Recoverable: rec,
	}
}

func cachedResponseFromRaw(res *RawCallResult) CachedResponse {
	var hdrs map[string]string
	if len(res.Headers) > 0 {
		hdrs = make(map[string]string, len(res.Headers))
		for k, vals := range res.Headers {
			if len(vals) > 0 {
				hdrs[k] = vals[0]
			}
		}
	}
	var rec *schema.RecoverableError
	if res.Recoverable != nil {
		cp := *res.Recoverable
		cp.Extensions = schema.CloneExtensions(res.Recoverable.Extensions)
		rec = &cp
	}
	return CachedResponse{
		StatusCode:  cmp.Or(res.StatusCode, http.StatusOK),
		Body:        slices.Clone(res.RawBody),
		Headers:     hdrs,
		Recoverable: rec,
	}
}
