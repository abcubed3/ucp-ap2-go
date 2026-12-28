package backend_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net/http"
	"sync/atomic"
	"testing"

	"connectrpc.com/connect"

	ucpconnect "github.com/abcubed3/ucp-ap2-go/connect"
	"github.com/abcubed3/ucp-ap2-go/connect/backend"
	ucprpcv1 "github.com/abcubed3/ucp-ap2-go/connect/gen/ucprpcv1"
	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/identity"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport"
)

type personalizedAskSvc struct{}

func (personalizedAskSvc) Ask(ctx context.Context, _ *schema.AskRequest) (*schema.AskResponse, error) {
	if _, ok := transport.AskCanPersonalize(ctx); !ok {
		return nil, transport.ErrForbidden
	}
	return &schema.AskResponse{Answer: "personalized", Personalized: true}, nil
}

type countingCheckoutSvc struct {
	stubCheckout
	calls atomic.Int32
}

func (c *countingCheckoutSvc) CreateCheckout(_ context.Context, _ *schema.CreateCheckoutRequest) (*schema.Checkout, error) {
	n := c.calls.Add(1)
	id := "chk_a"
	if n > 1 {
		id = "chk_b"
	}
	return &schema.Checkout{ID: id, Status: "incomplete", Currency: "USD"}, nil
}

func TestBackendAuthForwardingAndForwardedIdentityEngineScoping(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	// F-05: external buyer Authorization is NOT forwarded raw by default and never overrides internal TokenSource.
	var seenAuth atomic.Value
	chkSvc := &countingCheckoutSvc{}
	pat, h := backend.NewServer(
		transport.Handlers{Checkout: chkSvc, Ask: personalizedAskSvc{}},
		backend.WithTrustForwardedIdentity(true),
		backend.WithWrapperOptions(
			transport.WithIdempotencyStore(transport.NewMemoryIdempotencyStore(16, nil)),
			transport.WithTokenVerifier(identity.TokenVerifierFunc(func(_ context.Context, tok string) (*identity.LinkedIdentity, error) {
				if tok != "internal-s2s-token" {
					return nil, identity.ErrInvalidToken
				}
				return &identity.LinkedIdentity{
					Issuer:  "https://mesh.internal",
					Subject: "gateway",
					Scopes:  []string{identity.ScopeCheckoutManage},
				}, nil
			})),
		),
	)
	authInterceptor := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenAuth.Store(r.Header.Get("Authorization"))
		h.ServeHTTP(w, r)
	})
	srv := startH2CServer(t, pat, authInterceptor)

	envHandler, err := backend.NewEnvelopeHandler(
		srv.URL,
		backend.WithAllowPrivateNetworks(true),
		backend.WithH2C(true),
		backend.WithBearerToken("internal-s2s-token"),
	)
	if err != nil {
		t.Fatalf("NewEnvelopeHandler: %v", err)
	}
	inHdr := make(http.Header)
	inHdr.Set("Authorization", "Bearer external-buyer-secret")
	if _, err := envHandler.HandleEnvelope(ctx, &transport.OperationEnvelope{
		Operation: transport.OpGetCheckout,
		ResourceID: "chk_1",
		Meta:      transport.RequestMeta{Headers: inHdr},
	}); err != nil {
		t.Fatalf("HandleEnvelope: %v", err)
	}
	if got, _ := seenAuth.Load().(string); got != "Bearer internal-s2s-token" {
		t.Fatalf("Authorization sent to backend = %q, want Bearer internal-s2s-token", got)
	}

	// F-06: forwarded identity scopes idempotency per buyer and enables personalized Ask.
	cliA, err := backend.NewEnvelopeHandler(
		srv.URL,
		backend.WithAllowPrivateNetworks(true),
		backend.WithH2C(true),
		backend.WithForwardIdentityHeaders(true),
	)
	if err != nil {
		t.Fatalf("NewEnvelopeHandler cliA: %v", err)
	}
	ctxA := identity.ContextWithIdentity(ctx, &identity.LinkedIdentity{Issuer: "https://idp.example", Subject: "buyer-A", Scopes: []string{identity.ScopeAskRead, identity.ScopeCheckoutManage}})
	ctxB := identity.ContextWithIdentity(ctx, &identity.LinkedIdentity{Issuer: "https://idp.example", Subject: "buyer-B", Scopes: []string{identity.ScopeAskRead, identity.ScopeCheckoutManage}})

	resA, err := cliA.HandleEnvelope(ctxA, &transport.OperationEnvelope{
		Operation:  transport.OpCreateCheckout,
		RawRequest: []byte(`{"currency":"USD"}`),
		Meta:       transport.RequestMeta{IdempotencyKey: "shared-key"},
	})
	if err != nil {
		t.Fatalf("buyer A CreateCheckout: %v", err)
	}
	resB, err := cliA.HandleEnvelope(ctxB, &transport.OperationEnvelope{
		Operation:  transport.OpCreateCheckout,
		RawRequest: []byte(`{"currency":"USD"}`),
		Meta:       transport.RequestMeta{IdempotencyKey: "shared-key"},
	})
	if err != nil {
		t.Fatalf("buyer B CreateCheckout: %v", err)
	}
	if string(resA.RawBody) == string(resB.RawBody) {
		t.Fatalf("cross-buyer idempotency collision detected: both got %s", resA.RawBody)
	}

	askSvc, err := backend.NewAskService(
		srv.URL,
		backend.WithAllowPrivateNetworks(true),
		backend.WithH2C(true),
		backend.WithForwardIdentityHeaders(true),
	)
	if err != nil {
		t.Fatalf("NewAskService: %v", err)
	}
	askResp, err := askSvc.Ask(ctxA, &schema.AskRequest{Query: "my orders"})
	if err != nil || !askResp.Personalized {
		t.Fatalf("personalized Ask with forwarded identity = (%+v, %v)", askResp, err)
	}
}

func TestBackendSecurityHardening(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	// F-15: AllowPrivateNetworks allows private/internal http:// but rejects public internet http://.
	if _, err := backend.NewCheckoutService("http://merchant.example.com", backend.WithAllowPrivateNetworks(true)); !errors.Is(err, discovery.ErrInsecureScheme) {
		t.Fatalf("expected ErrInsecureScheme for public FQDN over http://, got %v", err)
	}
	if _, err := backend.NewCheckoutService("http://93.184.216.34:8080", backend.WithAllowPrivateNetworks(true)); !errors.Is(err, discovery.ErrInsecureScheme) {
		t.Fatalf("expected ErrInsecureScheme for public IP over http://, got %v", err)
	}
	if _, err := backend.NewCheckoutService("http://checkout.internal:8080", backend.WithAllowPrivateNetworks(true)); err != nil {
		t.Fatalf("expected internal hostname over http:// to be allowed, got %v", err)
	}
	if _, err := backend.NewCheckoutService("http://10.0.0.1:8080", backend.WithAllowPrivateNetworks(true)); err != nil {
		t.Fatalf("expected private IP over http:// to be allowed, got %v", err)
	}

	// F-17: eager Ed25519 rejection and invalid protocol rejection.
	_, edPriv, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := backend.NewCheckoutService("https://checkout.internal", backend.WithSigner("k1", edPriv), backend.WithProtocol(ucpconnect.ProtocolConnect)); err == nil {
		t.Fatal("expected eager Ed25519 signer rejection")
	}
	if _, err := backend.NewCheckoutService("https://checkout.internal", backend.WithProtocol("bogus")); !errors.Is(err, transport.ErrInvalidRequest) {
		t.Fatalf("expected ErrInvalidRequest for invalid protocol, got %v", err)
	}

	// F-04 + F-19: server rejects traversal resource_id, conflicting Idempotency-Key, and returns CodeUnimplemented on streaming RPCs.
	pat, h := backend.NewServer(transport.Handlers{Checkout: &stubCheckout{}})
	srv := startH2CServer(t, pat, h)

	rawCli := connect.NewClient[ucprpcv1.OperationRequest, ucprpcv1.OperationResponse](
		ucpconnect.NewGRPCClientHTTPClient(nil, true, true, true),
		srv.URL+"/ucp.rpc.v1.UCPService/GetCheckout",
		ucpconnect.ClientOptionsForProtocol(ucpconnect.ProtocolGRPC)...,
	)
	if _, err := rawCli.CallUnary(ctx, connect.NewRequest(&ucprpcv1.OperationRequest{ResourceId: "../admin"})); err == nil {
		t.Fatal("expected backend server to reject traversal resource_id")
	}

	createCli := connect.NewClient[ucprpcv1.OperationRequest, ucprpcv1.OperationResponse](
		ucpconnect.NewGRPCClientHTTPClient(nil, true, true, true),
		srv.URL+"/ucp.rpc.v1.UCPService/CreateCheckout",
		ucpconnect.ClientOptionsForProtocol(ucpconnect.ProtocolGRPC)...,
	)
	req := connect.NewRequest(&ucprpcv1.OperationRequest{IdempotencyKey: "k1", RawJson: []byte(`{"currency":"USD"}`)})
	req.Header().Set("Idempotency-Key", "k2")
	if _, err := createCli.CallUnary(ctx, req); err == nil {
		t.Fatal("expected backend server to reject conflicting Idempotency-Key")
	}

	streamCli := connect.NewClient[ucprpcv1.OperationRequest, ucprpcv1.StreamItem](
		ucpconnect.NewGRPCClientHTTPClient(nil, true, true, true),
		srv.URL+"/ucp.rpc.v1.UCPService/SearchCatalogStream",
		ucpconnect.ClientOptionsForProtocol(ucpconnect.ProtocolGRPC)...,
	)
	st, err := streamCli.CallServerStream(ctx, connect.NewRequest(&ucprpcv1.OperationRequest{}))
	if err == nil {
		st.Receive()
		err = st.Err()
		_ = st.Close()
	}
	if cerr, ok := errors.AsType[*connect.Error](err); !ok || cerr.Code() != connect.CodeUnimplemented {
		t.Fatalf("expected CodeUnimplemented on SearchCatalogStream, got %v", err)
	}
}
