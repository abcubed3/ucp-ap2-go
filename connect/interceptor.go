package connect

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"connectrpc.com/connect"

	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/signing"
	"github.com/abcubed3/ucp-ap2-go/ucp/telemetry"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport"
)

const defaultMaxBodyBytes int64 = 1 << 20

// ServerMiddlewareOptions configures [WrapServerHandler].
type ServerMiddlewareOptions struct {
	Engine            *transport.EnvelopeEngine
	TransportKind     transport.TransportKind
	VerifyOptions     *signing.VerifyOptions
	RequireSignatures bool
	SignResponses     *signing.SignOptions
	MaxBodyBytes      int64
	Clock             func() time.Time
	TelemetryHook     telemetry.Hook
}

// WrapServerHandler wraps a ConnectRPC/gRPC [http.Handler] with Request-Id
// correlation, W3C trace context extraction, fail-closed RFC 9421 ECDSA P-256
// inbound request verification (including application/grpc* requests when
// RequireSignatures or VerifyOptions is set), key-rotation refresh retry,
// request body size limits, and optional RFC 9421 response signing on Connect
// unary responses.
func WrapServerHandler(next http.Handler, opts ServerMiddlewareOptions) http.Handler {
	if next == nil {
		next = http.NotFoundHandler()
	}

	maxBodyBytes := opts.MaxBodyBytes
	if maxBodyBytes <= 0 {
		maxBodyBytes = defaultMaxBodyBytes
	}

	clock := opts.Clock
	if clock == nil {
		if opts.Engine != nil {
			clock = opts.Engine.Clock()
		} else {
			clock = time.Now
		}
	}

	hook := opts.TelemetryHook
	if hook == nil && opts.Engine != nil {
		hook = opts.Engine.TelemetryHook()
	}
	hook = telemetry.Safe(hook)

	tk := opts.TransportKind
	if tk == "" {
		tk = transport.TransportConnect
	}

	errWriter := connect.NewErrorWriter()

	var (
		signedNext   http.Handler
		respSignInit error
	)
	if opts.SignResponses != nil {
		signOpts := *opts.SignResponses
		if signOpts.Clock == nil {
			signOpts.Clock = clock
		}
		if signOpts.MaxBodyBytes <= 0 {
			signOpts.MaxBodyBytes = maxBodyBytes
		}
		mw, err := signing.NewResponseSigningMiddleware(signOpts)
		if err != nil {
			respSignInit = err
		} else {
			signedNext = mw(next)
		}
	}

	verifyRequired := opts.RequireSignatures || opts.VerifyOptions != nil

	core := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := telemetry.ExtractHTTP(r.Context(), hook, r.Header)
		if ctx != r.Context() {
			r = r.WithContext(ctx)
		}

		if respSignInit != nil {
			WriteServerError(errWriter, w, r, ErrorFromTransport(respSignInit))
			return
		}

		if verifyRequired {
			reqTK := DetectWireTransportKind(r, tk)
			nextCtx, err := verifyInboundConnectRequest(r, opts, reqTK, maxBodyBytes, clock, hook)
			if err != nil {
				WriteServerError(errWriter, w, r, ErrorFromTransport(err))
				return
			}
			if nextCtx != r.Context() {
				r = r.WithContext(nextCtx)
			}
		} else if r.Body != nil && r.Body != http.NoBody && !isConnectStreamContentType(r.Header.Get("Content-Type")) {
			r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
		}

		if signedNext != nil && canSignInboundResponse(r) {
			signedNext.ServeHTTP(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})

	return transport.RequestIDMiddleware(core)
}

func verifyInboundConnectRequest(
	r *http.Request,
	opts ServerMiddlewareOptions,
	tk transport.TransportKind,
	maxBodyBytes int64,
	clock func() time.Time,
	hook telemetry.Hook,
) (context.Context, error) {
	ctx := r.Context()
	verifyOpts := signing.VerifyOptions{
		RequireContentDigest: true,
		MaxBodyBytes:         maxBodyBytes,
		Clock:                clock,
	}
	if opts.VerifyOptions != nil {
		verifyOpts = *opts.VerifyOptions
		if verifyOpts.MaxBodyBytes <= 0 || verifyOpts.MaxBodyBytes > maxBodyBytes {
			verifyOpts.MaxBodyBytes = maxBodyBytes
		}
		if verifyOpts.Clock == nil {
			verifyOpts.Clock = clock
		}
	}

	var (
		agentURL  string
		agentProf *discovery.Profile
		reqVer    string
		err       error
	)
	if verifyOpts.Resolver == nil && verifyOpts.PublicKey == nil && opts.Engine != nil {
		meta := transport.RequestMeta{
			Transport:          tk,
			AgentProfileHeader: r.Header.Get("UCP-Agent"),
			Headers:            r.Header,
		}
		agentURL, agentProf, reqVer, err = opts.Engine.ResolveAgentProfileWithVersion(ctx, meta)
		if err != nil {
			telemetry.RecordSignatureReject(ctx, hook, telemetry.SignatureRejectEvent{
				Transport:  string(tk),
				ReasonCode: signing.ErrorCode(err),
				Err:        err,
			})
			return ctx, err
		}
	}

	res, err := transport.VerifyInboundHTTPRequest(r, &verifyOpts, agentProf)
	if err != nil && errors.Is(err, signing.ErrKeyNotFound) && verifyOpts.Resolver == nil && verifyOpts.PublicKey == nil && agentURL != "" && opts.Engine != nil {
		if refreshed, didRefresh, refreshErr := opts.Engine.RefreshAgentProfile(ctx, agentURL); refreshErr == nil && didRefresh && refreshed != nil {
			agentProf = refreshed
			res, err = transport.VerifyInboundHTTPRequest(r, &verifyOpts, agentProf)
		}
	}
	if err != nil {
		telemetry.RecordSignatureReject(ctx, hook, telemetry.SignatureRejectEvent{
			Transport:  string(tk),
			ReasonCode: signing.ErrorCode(err),
			Err:        err,
		})
		return ctx, err
	}

	var keyID string
	if res != nil {
		keyID = res.KeyID
		r.Body = io.NopCloser(bytes.NewReader(res.Body))
		r.ContentLength = int64(len(res.Body))
		// Always preserve the full VerifyResult regardless of key resolution mode
		// so downstream A2A task owner isolation works with Resolver/PublicKey.
		ctx = transport.ContextWithVerifyResult(ctx, res)
	}
	if agentURL != "" || agentProf != nil {
		ctx = transport.ContextWithVerifiedAgent(ctx, agentURL, agentProf, keyID, reqVer)
	}
	return ctx, nil
}

func canSignInboundResponse(r *http.Request) bool {
	ct := r.Header.Get("Content-Type")
	if IsGRPCContentType(ct) || isConnectStreamContentType(ct) {
		return false
	}
	return true
}

// WriteServerError writes cerr using errWriter for Connect/gRPC requests, or as
// a sanitized JSON HTTP response for non-Connect callers without duplicating
// existing headers such as Request-Id.
func WriteServerError(errWriter *connect.ErrorWriter, w http.ResponseWriter, r *http.Request, cerr *connect.Error) {
	if cerr == nil {
		return
	}
	if errWriter != nil && errWriter.IsSupported(r) {
		for k := range cerr.Meta() {
			w.Header().Del(k)
		}
		_ = errWriter.Write(w, r, cerr)
		return
	}
	for k, vals := range cerr.Meta() {
		if len(vals) == 0 {
			continue
		}
		w.Header().Set(k, vals[0])
		for _, v := range vals[1:] {
			w.Header().Add(k, v)
		}
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(transport.HTTPStatusForError(TransportErrorFromConnect(cerr)))
	_ = json.NewEncoder(w).Encode(map[string]string{
		"code":    cerr.Code().String(),
		"message": transport.SanitizeMessage(cerr.Message()),
	})
}
