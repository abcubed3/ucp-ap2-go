package ucprpc_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/abcubed3/ucp-ap2-go/connect"
	"github.com/abcubed3/ucp-ap2-go/connect/gen/ucprpcv1"
	"github.com/abcubed3/ucp-ap2-go/connect/ucprpc"
	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/telemetry"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport"
)

type declineSpyHook struct {
	telemetry.NopHook
	mu     sync.Mutex
	events []telemetry.TransportEvent
}

func (h *declineSpyHook) OnTransportCall(_ context.Context, ev telemetry.TransportEvent) {
	h.mu.Lock()
	h.events = append(h.events, ev)
	h.mu.Unlock()
}

func TestUCPRPCFailClosedWrapperOptionsAndRegistryBind(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	svc := newFakeMerchant()
	wrapper := transport.NewServiceWrapper(svc, transport.WithRequireUCPAgent(false), transport.WithWireValidationMode(transport.WireValidationDisabled))

	// F-01: NewHandlerFromWrapper and NewHandlerFromEngine fail closed when wrapper options are passed.
	wPath, wH := ucprpc.NewHandlerFromWrapper(wrapper, ucprpc.WithRequireLinkedIdentity())
	muxW := http.NewServeMux()
	muxW.Handle(wPath, wH)
	srvW := httptest.NewServer(muxW)
	defer srvW.Close()
	cliW, err := ucprpc.NewClient(srvW.URL, ucprpc.WithAllowInsecureLoopback(true))
	if err != nil {
		t.Fatalf("NewClient wrapper: %v", err)
	}
	if _, err := cliW.GetCheckout(ctx, "chk_1"); err == nil {
		t.Fatal("expected NewHandlerFromWrapper(WithRequireLinkedIdentity) to fail closed")
	}

	ePath, eH := ucprpc.NewHandlerFromEngine(wrapper.Engine(), ucprpc.WithRequireLinkedIdentity())
	muxE := http.NewServeMux()
	muxE.Handle(ePath, eH)
	srvE := httptest.NewServer(muxE)
	defer srvE.Close()
	cliE, err := ucprpc.NewClient(srvE.URL, ucprpc.WithAllowInsecureLoopback(true))
	if err != nil {
		t.Fatalf("NewClient engine: %v", err)
	}
	if _, err := cliE.GetCheckout(ctx, "chk_1"); err == nil {
		t.Fatal("expected NewHandlerFromEngine(WithRequireLinkedIdentity) to fail closed")
	}

	// F-07 + F-17: fail fast on invalid protocol or gRPC+signing.
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if _, err := ucprpc.NewClient("https://merchant.example", ucprpc.WithProtocol(connect.ProtocolGRPC), ucprpc.WithSigningKey("k1", key)); !errors.Is(err, transport.ErrInvalidRequest) {
		t.Fatalf("expected ErrInvalidRequest for gRPC+signing, got %v", err)
	}
	if _, err := ucprpc.NewClient("https://merchant.example", ucprpc.WithProtocol("invalid")); !errors.Is(err, transport.ErrInvalidRequest) {
		t.Fatalf("expected ErrInvalidRequest for invalid protocol, got %v", err)
	}

	// F-09: TransportRegistry.BindWithOptions works end-to-end for TransportConnect.
	srv := startTestServer(t, svc)
	profile, err := transport.BuildMerchantProfile(
		srv.URL,
		schema.SpecVersion,
		transport.Handlers{Catalog: svc, Checkout: svc},
		transport.WithProfileConnectEndpoint(srv.URL),
		transport.WithProfileAllowInsecureLoopback(true),
	)
	if err != nil {
		t.Fatalf("BuildMerchantProfile: %v", err)
	}
	reg := transport.NewTransportRegistry()
	if err := reg.Register("", ucprpc.NewAdapter(ucprpc.TransportConnect, ucprpc.WithAllowInsecureLoopback(true))); err != nil {
		t.Fatalf("Register: %v", err)
	}
	bound, binding, err := reg.BindWithOptions(ctx, ucprpc.TransportConnect, profile, transport.DefaultShoppingService, discovery.URLValidationOptions{AllowInsecureLoopback: true})
	if err != nil {
		t.Fatalf("reg.BindWithOptions(connect): %v", err)
	}
	if binding.Version != schema.SpecVersion {
		t.Fatalf("binding version = %q, want %q", binding.Version, schema.SpecVersion)
	}
	if _, err := bound.LookupCatalogItem(ctx, "item_1"); err != nil {
		t.Fatalf("bound LookupCatalogItem: %v", err)
	}
	profCli, err := ucprpc.NewClientFromProfile(profile, ucprpc.WithAllowInsecureLoopback(true))
	if err != nil {
		t.Fatalf("NewClientFromProfile: %v", err)
	}
	if _, err := profCli.LookupCatalogItem(ctx, "item_1"); err != nil {
		t.Fatalf("profCli LookupCatalogItem: %v", err)
	}
}

func TestUCPRPCRecoverableTelemetryAndErrorClassification(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	// F-18: malformed server raw_json in ProtoToRecoverableError returns ErrInvalidResponse (502).
	if _, err := ucprpc.ProtoToRecoverableError(&ucprpcv1.RecoverableError{
		Code:     "declined",
		Severity: "recoverable",
		RawJson:  []byte(`{broken`),
	}, discovery.URLValidationOptions{}); !errors.Is(err, transport.ErrInvalidResponse) {
		t.Fatalf("expected ErrInvalidResponse, got %v", err)
	}

	// F-20: unary recoverable decline records RecoverableDecline=true, DeclineCode, and Err.
	declineEngine := transport.NewEnvelopeEngine(
		envelopeHandlerFunc(func(_ context.Context, _ *transport.OperationEnvelope) (*transport.RawCallResult, error) {
			return &transport.RawCallResult{
				StatusCode:  http.StatusOK,
				Recoverable: &schema.RecoverableError{Code: "out_of_stock", Severity: "recoverable", Message: "sold out"},
			}, nil
		}),
		transport.WithRequireUCPAgent(false),
		transport.WithWireValidationMode(transport.WireValidationDisabled),
	)
	path, h := ucprpc.NewHandlerFromEngine(declineEngine)
	mux := http.NewServeMux()
	mux.Handle(path, h)
	srv := httptest.NewServer(mux)
	defer srv.Close()

	hook := &declineSpyHook{}
	cli, err := ucprpc.NewClient(srv.URL, ucprpc.WithAllowInsecureLoopback(true), ucprpc.WithTelemetryHook(hook))
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	_, err = cli.CreateCheckout(ctx, &schema.CreateCheckoutRequest{Currency: "USD"})
	if err == nil {
		t.Fatal("expected recoverable decline error")
	}
	hook.mu.Lock()
	if len(hook.events) == 0 {
		hook.mu.Unlock()
		t.Fatal("expected telemetry event")
	}
	ev := hook.events[len(hook.events)-1]
	hook.mu.Unlock()
	if !ev.RecoverableDecline || ev.DeclineCode != "out_of_stock" || ev.Err == nil {
		t.Fatalf("expected decline telemetry, got %+v", ev)
	}

	// F-18: streamed CatalogItem with javascript: continue_url is rejected.
	badItemEngine := transport.NewEnvelopeEngine(
		envelopeHandlerFunc(func(_ context.Context, _ *transport.OperationEnvelope) (*transport.RawCallResult, error) {
			return &transport.RawCallResult{
				StatusCode: http.StatusOK,
				RawBody:    json.RawMessage(`{"items":[{"id":"it_1","title":"X","price":{"amount":100,"currency":"USD"},"actions":[{"continue_url":"javascript:alert(1)"}]}]}`),
			}, nil
		}),
		transport.WithRequireUCPAgent(false),
		transport.WithWireValidationMode(transport.WireValidationDisabled),
	)
	bPath, bH := ucprpc.NewHandlerFromEngine(badItemEngine)
	bMux := http.NewServeMux()
	bMux.Handle(bPath, bH)
	bSrv := httptest.NewServer(bMux)
	defer bSrv.Close()

	bCli, err := ucprpc.NewClient(bSrv.URL, ucprpc.WithAllowInsecureLoopback(true))
	if err != nil {
		t.Fatalf("NewClient badItem: %v", err)
	}
	var gotErr error
	for _, err := range bCli.SearchCatalogStream(ctx, &schema.CatalogSearchRequest{}) {
		if err != nil {
			gotErr = err
			break
		}
	}
	if !errors.Is(gotErr, transport.ErrInvalidContinueURL) {
		t.Fatalf("expected ErrInvalidContinueURL on streamed item, got %v", gotErr)
	}
}
