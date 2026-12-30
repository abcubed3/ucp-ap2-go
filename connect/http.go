package connect

import (
	"cmp"
	"context"
	"crypto"
	"errors"
	"fmt"
	"math"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"

	"connectrpc.com/connect"

	"ucp.abcubed3.dev/identity"
	"ucp.abcubed3.dev/signing"
	"ucp.abcubed3.dev/telemetry"
	"ucp.abcubed3.dev/transport"
)

// FrameOverheadBytes reserves headroom above logical JSON payload caps for
// Protobuf field tags and Connect/gRPC framing envelopes.
const FrameOverheadBytes int64 = 64 << 10

// ProtocolMode selects the wire protocol spoken by a ConnectRPC client.
type ProtocolMode string

const (
	// ProtocolConnect uses the Connect protocol over HTTP/1.1 or HTTP/2.
	ProtocolConnect ProtocolMode = "connect"
	// ProtocolGRPC uses the gRPC protocol over HTTP/2.
	ProtocolGRPC ProtocolMode = "grpc"
	// ProtocolGRPCWeb uses the gRPC-Web protocol over HTTP/1.1 or HTTP/2.
	ProtocolGRPCWeb ProtocolMode = "grpc-web"
)

// ValidateProtocolMode reports whether mode is empty or one of the supported
// [ProtocolMode] constants.
func ValidateProtocolMode(mode ProtocolMode) error {
	switch mode {
	case "", ProtocolConnect, ProtocolGRPC, ProtocolGRPCWeb:
		return nil
	default:
		return fmt.Errorf("%w: unsupported protocol mode %q", transport.ErrInvalidRequest, mode)
	}
}

// AddFrameOverheadInt64 adds [FrameOverheadBytes] to limit using saturating
// arithmetic so values near [math.MaxInt64] never wrap negative.
func AddFrameOverheadInt64(limit int64) int64 {
	if limit <= 0 {
		return 0
	}
	if limit > math.MaxInt64-FrameOverheadBytes {
		return math.MaxInt64
	}
	return limit + FrameOverheadBytes
}

// ReadMaxBytesWithOverhead returns limit + [FrameOverheadBytes] clamped to
// [math.MaxInt] with overflow saturation, safe to pass to [connect.WithReadMaxBytes].
func ReadMaxBytesWithOverhead(limit int64) int {
	total := AddFrameOverheadInt64(limit)
	if total <= 0 {
		return 0
	}
	if total > math.MaxInt {
		return math.MaxInt
	}
	return int(total)
}

// DetectWireTransportKind inspects r's Content-Type header to distinguish
// gRPC/gRPC-Web wire traffic from Connect traffic, preserving
// [transport.TransportA2A] when fallback indicates A2A.
func DetectWireTransportKind(r *http.Request, fallback transport.TransportKind) transport.TransportKind {
	if fallback == transport.TransportA2A {
		return transport.TransportA2A
	}
	if r != nil && IsGRPCContentType(r.Header.Get("Content-Type")) {
		return transport.TransportGRPC
	}
	return cmp.Or(fallback, transport.TransportConnect)
}

// DoWithRetry executes fn with bounded backoff retries on transient
// [connect.CodeUnavailable] and [connect.CodeResourceExhausted] errors when
// allowRetry is true.
func DoWithRetry[T any](
	ctx context.Context,
	backoffs []time.Duration,
	allowRetry bool,
	fn func(context.Context) (T, error),
) (T, error) {
	var zero T
	if ctx == nil {
		ctx = context.Background()
	}
	for attempt := 0; ; attempt++ {
		val, err := fn(ctx)
		if err == nil || !allowRetry || attempt >= len(backoffs) {
			return val, err
		}
		var cerr *connect.Error
		if !errors.As(err, &cerr) {
			return val, err
		}
		if cerr.Code() != connect.CodeUnavailable && cerr.Code() != connect.CodeResourceExhausted {
			return val, err
		}
		delay := backoffs[attempt]
		if ra := parseRetryAfter(cerr.Meta().Get("Retry-After")); ra > 0 && ra > delay {
			if ra > 30*time.Second {
				ra = 30 * time.Second
			}
			delay = ra
		}
		if delay > 0 {
			timer := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return zero, ctx.Err()
			case <-timer.C:
			}
		} else if ctx.Err() != nil {
			return zero, ctx.Err()
		}
	}
}

func parseRetryAfter(raw string) time.Duration {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0
	}
	secs, err := strconv.Atoi(raw)
	if err != nil || secs <= 0 {
		return 0
	}
	return time.Duration(secs) * time.Second
}

// ClientTransportOptions configures optional client-side transport features
// (such as RFC 9421 response signature verification) when building an
// [*http.Client] with [NewClientHTTPClientWithOptions].
type ClientTransportOptions struct {
	AllowH2C        bool
	VerifyResponses *signing.VerifyOptions
}

// ClientOptionsForProtocol returns the [connect.ClientOption] slice matching mode.
func ClientOptionsForProtocol(mode ProtocolMode) []connect.ClientOption {
	switch mode {
	case ProtocolGRPC:
		return []connect.ClientOption{connect.WithGRPC()}
	case ProtocolGRPCWeb:
		return []connect.ClientOption{connect.WithGRPCWeb()}
	default:
		return nil
	}
}

// NewH2CProtocols returns an [*http.Protocols] enabling HTTP/1.1, HTTP/2 over
// TLS, and unencrypted HTTP/2 (h2c) for dual-protocol local or sidecar servers.
func NewH2CProtocols() *http.Protocols {
	var p http.Protocols
	p.SetHTTP1(true)
	p.SetHTTP2(true)
	p.SetUnencryptedHTTP2(true)
	return &p
}

// ConfigureH2CServer configures srv to accept HTTP/1.1, TLS HTTP/2, and h2c.
func ConfigureH2CServer(srv *http.Server) {
	if srv == nil {
		return
	}
	srv.Protocols = NewH2CProtocols()
}

// NewSafeHTTPClient builds an SSRF-hardened, redirect-blocked [*http.Client]
// reusing [transport.BuildSafeHTTPClientWithOptions]. When allowH2C is true,
// unencrypted HTTP/2 is enabled on cloned [*http.Transport] instances while
// keeping SSRF dial controls and redirect rejection intact.
func NewSafeHTTPClient(custom *http.Client, allowPrivate, allowLoopback, allowH2C bool) *http.Client {
	base := transport.BuildSafeHTTPClientWithOptions(custom, allowPrivate, allowLoopback)
	if !allowH2C {
		return base
	}
	tr, ok := base.Transport.(*http.Transport)
	if !ok {
		return base
	}
	trClone := tr.Clone()
	trClone.ForceAttemptHTTP2 = true
	trClone.Protocols = NewH2CProtocols()
	cloned := *base
	cloned.Transport = trClone
	return &cloned
}

// NewGRPCClientHTTPClient builds an SSRF-hardened, redirect-blocked [*http.Client]
// configured for HTTP/2 gRPC clients. When allowH2C is true, it configures
// prior-knowledge unencrypted HTTP/2 (disabling HTTP/1.1 fallback) for http://
// endpoints while preserving TLS HTTP/2 for https:// endpoints.
func NewGRPCClientHTTPClient(custom *http.Client, allowPrivate, allowLoopback, allowH2C bool) *http.Client {
	base := transport.BuildSafeHTTPClientWithOptions(custom, allowPrivate, allowLoopback)
	tr, ok := base.Transport.(*http.Transport)
	if !ok {
		return base
	}
	trClone := tr.Clone()
	trClone.ForceAttemptHTTP2 = true
	if allowH2C {
		var p http.Protocols
		p.SetHTTP1(false)
		p.SetHTTP2(true)
		p.SetUnencryptedHTTP2(true)
		trClone.Protocols = &p
	}
	cloned := *base
	cloned.Transport = trClone
	return &cloned
}

// NewClientHTTPClient constructs an SSRF-hardened [*http.Client] wrapped with
// a RoundTripper that injects Request-Id, UCP-Agent, Bearer Authorization, W3C
// traceparent/tracestate headers, and optional RFC 9421 ECDSA P-256 request
// signatures for finite non-gRPC-streaming request bodies.
func NewClientHTTPClient(cfg *transport.HTTPClientConfig, allowH2C bool) *http.Client {
	return NewClientHTTPClientWithOptions(cfg, ClientTransportOptions{AllowH2C: allowH2C})
}

// NewClientHTTPClientWithOptions is like [NewClientHTTPClient] with additional
// [ClientTransportOptions] such as RFC 9421 response signature verification.
func NewClientHTTPClientWithOptions(cfg *transport.HTTPClientConfig, opts ClientTransportOptions) *http.Client {
	if cfg == nil {
		return NewSafeHTTPClient(nil, false, false, opts.AllowH2C)
	}
	c := *cfg
	c.Normalize()
	safeClient := NewSafeHTTPClient(c.HTTPClient, c.AllowPrivateNetworks, c.AllowInsecureLoopback, opts.AllowH2C)
	return wrapClientTransport(safeClient, &c, opts.VerifyResponses)
}

// NewGRPCClientHTTPClientWithConfig is like [NewClientHTTPClient] but configures
// prior-knowledge h2c on http:// endpoints when allowH2C is true, as required
// by the gRPC protocol.
func NewGRPCClientHTTPClientWithConfig(cfg *transport.HTTPClientConfig, allowH2C bool) *http.Client {
	return NewGRPCClientHTTPClientWithOptions(cfg, ClientTransportOptions{AllowH2C: allowH2C})
}

// NewGRPCClientHTTPClientWithOptions is like [NewGRPCClientHTTPClientWithConfig]
// with additional [ClientTransportOptions].
func NewGRPCClientHTTPClientWithOptions(cfg *transport.HTTPClientConfig, opts ClientTransportOptions) *http.Client {
	if cfg == nil {
		return NewGRPCClientHTTPClient(nil, false, false, opts.AllowH2C)
	}
	c := *cfg
	c.Normalize()
	safeClient := NewGRPCClientHTTPClient(c.HTTPClient, c.AllowPrivateNetworks, c.AllowInsecureLoopback, opts.AllowH2C)
	return wrapClientTransport(safeClient, &c, opts.VerifyResponses)
}

func wrapClientTransport(safeClient *http.Client, c *transport.HTTPClientConfig, verifyResponses *signing.VerifyOptions) *http.Client {
	var (
		cachedSigner crypto.Signer
		signErr      error
	)
	if c.SigningSigner != nil {
		if validated, err := signing.ValidateP256Signer(c.SigningSigner); err == nil {
			cachedSigner = validated
		} else {
			signErr = err
		}
	} else if c.SigningKey != nil {
		if validated, err := signing.ValidateP256Signer(c.SigningKey); err == nil {
			cachedSigner = validated
		} else {
			signErr = err
		}
	}

	baseRT := safeClient.Transport
	if baseRT == nil {
		baseRT = http.DefaultTransport
	}
	// Avoid aborting slow unary/streaming calls when callers explicitly configure
	// a RequestTimeout longer than BuildSafeHTTPClientWithOptions's 10s default.
	if c.RequestTimeout > 0 {
		if tr, ok := baseRT.(*http.Transport); ok && tr.ResponseHeaderTimeout > 0 && c.RequestTimeout > tr.ResponseHeaderTimeout {
			trClone := tr.Clone()
			trClone.ResponseHeaderTimeout = c.RequestTimeout
			baseRT = trClone
		}
	}

	var verifyRespCopy *signing.VerifyOptions
	if verifyResponses != nil {
		cp := *verifyResponses
		maxBody := AddFrameOverheadInt64(c.MaxResponseBytes)
		if cp.MaxBodyBytes <= 0 || (maxBody > 0 && cp.MaxBodyBytes > maxBody) {
			cp.MaxBodyBytes = maxBody
		}
		if cp.Clock == nil {
			cp.Clock = c.Clock
		}
		verifyRespCopy = &cp
	}

	cloned := *safeClient
	cloned.Transport = &clientRoundTripper{
		base:                  baseRT,
		negotiatedVersion:     c.NegotiatedVersion,
		agentProfileURL:       c.AgentProfileURL,
		allowInsecureLoopback: c.AllowInsecureLoopback,
		signingKeyID:          c.SigningKeyID,
		signer:                cachedSigner,
		signErr:               signErr,
		verifyResponses:       verifyRespCopy,
		tokenSource:           c.TokenSource,
		clock:                 c.Clock,
		telemetryHook:         c.TelemetryHook,
	}
	return &cloned
}

type clientRoundTripper struct {
	base                  http.RoundTripper
	negotiatedVersion     string
	agentProfileURL       string
	allowInsecureLoopback bool
	signingKeyID          string
	signer                crypto.Signer
	signErr               error
	verifyResponses       *signing.VerifyOptions
	tokenSource           identity.TokenSource
	clock                 func() time.Time
	telemetryHook         telemetry.Hook
}

func (rt *clientRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	ctx := req.Context()
	r := req.Clone(ctx)
	if r.Host == "" && r.URL != nil {
		r.Host = r.URL.Host
	}

	if transport.SanitizeRequestID(r.Header.Get(transport.HeaderRequestID)) == "" {
		if reqID := transport.ResolveOrGenerateRequestID(ctx, nil); reqID != "" {
			r.Header.Set(transport.HeaderRequestID, reqID)
		} else {
			r.Header.Del(transport.HeaderRequestID)
		}
	}

	if rt.agentProfileURL != "" && r.Header.Get("UCP-Agent") == "" {
		hdr, err := signing.FormatUCPAgentWithOptions(rt.agentProfileURL, rt.negotiatedVersion, rt.allowInsecureLoopback)
		if err != nil {
			return nil, err
		}
		r.Header.Set("UCP-Agent", hdr)
	}

	if r.Header.Get("Authorization") == "" {
		tok := identity.BearerTokenFromContext(ctx)
		if tok == "" && rt.tokenSource != nil {
			var err error
			tok, err = rt.tokenSource.AccessToken(ctx)
			if err != nil {
				return nil, fmt.Errorf("%w: obtaining access token: %s", transport.ErrUnauthorized, transport.SanitizeMessage(err.Error()))
			}
		}
		if tok != "" {
			r.Header.Set("Authorization", "Bearer "+tok)
		}
	}

	telemetry.InjectHTTP(ctx, rt.telemetryHook, r.Header)

	if rt.signErr != nil {
		return nil, rt.signErr
	}
	if rt.signer != nil {
		if !canSignOutboundRequest(r) {
			return nil, fmt.Errorf("%w: RFC 9421 request signing is not supported for %q or streaming/unknown-length request bodies", transport.ErrInvalidRequest, parsedMediaType(r.Header.Get("Content-Type")))
		}
		if err := signing.SignRequest(r, signing.SignOptions{
			KeyID:  rt.signingKeyID,
			Signer: rt.signer,
			Clock:  rt.clock,
		}); err != nil {
			return nil, err
		}
	}

	resp, err := rt.base.RoundTrip(r)
	if err != nil {
		return nil, err
	}
	if rt.verifyResponses != nil {
		if !canVerifyInboundResponse(resp) {
			ct := ""
			if resp != nil {
				ct = parsedMediaType(resp.Header.Get("Content-Type"))
				if resp.Body != nil {
					_ = resp.Body.Close()
				}
			}
			return nil, fmt.Errorf("%w: RFC 9421 response verification is not supported for response media type %q", transport.ErrUnauthorized, ct)
		}
		if _, vErr := signing.VerifyResponse(resp, r, *rt.verifyResponses); vErr != nil {
			if resp.Body != nil {
				_ = resp.Body.Close()
			}
			return nil, fmt.Errorf("%w: response signature verification failed: %w", transport.ErrUnauthorized, vErr)
		}
	}
	transport.RecordResponseMeta(ctx, resp.StatusCode, resp.Header)
	return resp, nil
}

func canVerifyInboundResponse(resp *http.Response) bool {
	if resp == nil {
		return false
	}
	ct := resp.Header.Get("Content-Type")
	return !IsGRPCContentType(ct) && !isConnectStreamContentType(ct)
}

func canSignOutboundRequest(r *http.Request) bool {
	ct := r.Header.Get("Content-Type")
	if IsGRPCContentType(ct) || isConnectStreamContentType(ct) {
		return false
	}
	return r.Body == nil || r.Body == http.NoBody || r.ContentLength >= 0 || r.GetBody != nil
}

// IsGRPCContentType reports whether ct identifies a gRPC or gRPC-Web media type.
func IsGRPCContentType(ct string) bool {
	mt := parsedMediaType(ct)
	return mt == "application/grpc" ||
		strings.HasPrefix(mt, "application/grpc+") ||
		mt == "application/grpc-web" ||
		strings.HasPrefix(mt, "application/grpc-web+")
}

func isConnectStreamContentType(ct string) bool {
	return strings.HasPrefix(parsedMediaType(ct), "application/connect+")
}

func parsedMediaType(ct string) string {
	ct = strings.TrimSpace(ct)
	if ct == "" {
		return ""
	}
	mt, _, err := mime.ParseMediaType(ct)
	if err != nil {
		if idx := strings.IndexByte(ct, ';'); idx >= 0 {
			ct = ct[:idx]
		}
		return strings.ToLower(strings.TrimSpace(ct))
	}
	return strings.ToLower(mt)
}
