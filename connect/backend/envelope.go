package backend

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"

	ucprpcv1 "github.com/abcubed3/ucp-ap2-go/connect/gen/ucprpcv1"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport"
)

// EnvelopeHandler implements [transport.EnvelopeHandler] by forwarding raw UCP
// operation envelopes to an internal /ucp.rpc.v1.UCPService/Invoke endpoint.
//
// Request and response JSON bytes (including custom merchant fields and AP2
// signatures) pass through untouched.
type EnvelopeHandler struct {
	rt *clientRuntime
}

var _ transport.EnvelopeHandler = (*EnvelopeHandler)(nil)

// NewEnvelopeHandler constructs an [*EnvelopeHandler] targeting endpoint. It
// defaults to [ucpconnect.ProtocolGRPC] and enforces SSRF dial controls and
// redirect rejection unless configured otherwise.
func NewEnvelopeHandler(endpoint string, opts ...ClientOption) (*EnvelopeHandler, error) {
	rt, err := newClientRuntime(endpoint, opts...)
	if err != nil {
		return nil, err
	}
	return &EnvelopeHandler{rt: rt}, nil
}

// HandleEnvelope forwards env to /ucp.rpc.v1.UCPService/Invoke and returns the
// untouched raw JSON response body, status code, headers, and any validated,
// PII-sanitized recoverable decline.
func (h *EnvelopeHandler) HandleEnvelope(ctx context.Context, env *transport.OperationEnvelope) (*transport.RawCallResult, error) {
	if h == nil || h.rt == nil {
		return nil, fmt.Errorf("%w: nil backend envelope handler", transport.ErrInvalidRequest)
	}
	if env == nil {
		return nil, fmt.Errorf("%w: nil operation envelope", transport.ErrInvalidRequest)
	}

	op := cmp.Or(env.Operation, env.Meta.Operation)
	resID := cmp.Or(env.ResourceID, env.Meta.ResourceID)

	specVer := env.SpecVersion
	if specVer == "" && env.Session != nil {
		specVer = env.Session.Version
	}

	rawReq := env.RawRequest
	if len(rawReq) == 0 && len(env.Meta.RawRequest) > 0 {
		rawReq = env.Meta.RawRequest
	}

	hdr, resolvedVer, idemKey := h.rt.buildContextHeaders(
		ctx,
		env.Meta.Headers,
		env.Meta.IdempotencyKey,
		env.Meta.AgentProfileHeader,
		specVer,
	)
	if env.Meta.RequestID != "" && hdr.Get(transport.HeaderRequestID) == "" {
		if reqID := transport.SanitizeRequestID(env.Meta.RequestID); reqID != "" {
			hdr.Set(transport.HeaderRequestID, reqID)
		}
	}

	pbReq := &ucprpcv1.OperationRequest{
		Operation:       op,
		ResourceId:      resID,
		SpecVersion:     resolvedVer,
		RawJson:         slices.Clone(rawReq),
		IdempotencyKey:  idemKey,
		AgentProfileUrl: env.Meta.AgentProfileURL,
		AgentVersion:    env.Meta.AgentVersion,
	}

	resp, respHdr, err := h.rt.call(ctx, op, procedureInvoke, pbReq, hdr)
	if err != nil {
		return nil, err
	}

	rec, err := recoverableFromProto(resp.GetRecoverableError(), h.rt.urlOpts)
	if err != nil {
		return nil, err
	}

	statusCode := cmp.Or(int(resp.GetStatusCode()), http.StatusOK)
	return &transport.RawCallResult{
		StatusCode:  statusCode,
		Headers:     respHdr,
		RawBody:     json.RawMessage(slices.Clone(resp.GetRawJson())),
		Recoverable: rec,
	}, nil
}
