package a2agrpc_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/structpb"

	ucpconnect "github.com/abcubed3/ucp-ap2-go/connect"
	"github.com/abcubed3/ucp-ap2-go/connect/a2agrpc"
	"github.com/abcubed3/ucp-ap2-go/connect/gen/a2av1"
	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport/a2a"
)

type fakeMerchantService struct {
	checkouts map[string]*schema.Checkout
	nextSeq   int
}

func (s *fakeMerchantService) LookupCatalogItem(_ context.Context, _ string) (*schema.CatalogItem, error) {
	return nil, transport.ErrNotFound
}
func (s *fakeMerchantService) LookupLocation(_ context.Context, _ string) (*schema.Location, error) {
	return nil, transport.ErrNotFound
}
func (s *fakeMerchantService) LookupLocations(_ context.Context, _ *schema.LocationLookupRequest) (*schema.LocationLookupResponse, error) {
	return &schema.LocationLookupResponse{}, nil
}
func (s *fakeMerchantService) CreateCart(_ context.Context, _ *schema.CreateCartRequest) (*schema.Cart, error) {
	return nil, transport.ErrUnsupportedCapability
}
func (s *fakeMerchantService) GetCart(_ context.Context, _ string) (*schema.Cart, error) {
	return nil, transport.ErrNotFound
}
func (s *fakeMerchantService) UpdateCart(_ context.Context, _ string, _ *schema.UpdateCartRequest) (*schema.Cart, error) {
	return nil, transport.ErrUnsupportedCapability
}
func (s *fakeMerchantService) CancelCart(_ context.Context, _ string) (*schema.Cart, error) {
	return nil, transport.ErrUnsupportedCapability
}
func (s *fakeMerchantService) UpdateCheckout(_ context.Context, _ string, _ *schema.UpdateCheckoutRequest) (*schema.Checkout, error) {
	return nil, transport.ErrUnsupportedCapability
}
func (s *fakeMerchantService) CompleteCheckout(_ context.Context, _ string, _ *schema.CompleteCheckoutRequest) (*schema.Checkout, error) {
	return nil, transport.ErrUnsupportedCapability
}

func newFakeMerchantService() *fakeMerchantService {
	return &fakeMerchantService{
		checkouts: make(map[string]*schema.Checkout),
	}
}

func (s *fakeMerchantService) SearchCatalog(_ context.Context, req *schema.CatalogSearchRequest) (*schema.CatalogSearchResponse, error) {
	if req != nil && req.Cursor == "p2" {
		return &schema.CatalogSearchResponse{
			Items: []schema.CatalogItem{{ID: "item-2", Title: "Mug"}},
		}, nil
	}
	return &schema.CatalogSearchResponse{
		Items:      []schema.CatalogItem{{ID: "item-1", Title: "Shirt"}},
		NextCursor: "p2",
	}, nil
}

func (s *fakeMerchantService) SearchLocations(_ context.Context, req *schema.LocationSearchRequest) (*schema.LocationSearchResponse, error) {
	if req != nil && req.Cursor == "l2" {
		return &schema.LocationSearchResponse{
			Locations: []schema.Location{{ID: "loc-2", Name: "Brooklyn"}},
		}, nil
	}
	return &schema.LocationSearchResponse{
		Locations:  []schema.Location{{ID: "loc-1", Name: "SoHo"}},
		NextCursor: "l2",
	}, nil
}

func (s *fakeMerchantService) CreateCheckout(_ context.Context, _ *schema.CreateCheckoutRequest) (*schema.Checkout, error) {
	s.nextSeq++
	id := "chk_" + strconv.Itoa(s.nextSeq)
	chk := &schema.Checkout{
		ID:       id,
		Status:   "incomplete",
		Currency: "USD",
		Totals: []schema.Total{
			{Type: "total", Amount: 9007199254740993},
		},
	}
	s.checkouts[id] = chk
	return chk, nil
}

func (s *fakeMerchantService) GetCheckout(_ context.Context, id string) (*schema.Checkout, error) {
	chk, ok := s.checkouts[id]
	if !ok {
		return nil, transport.ErrNotFound
	}
	return chk, nil
}

func (s *fakeMerchantService) CancelCheckout(_ context.Context, id string) (*schema.Checkout, error) {
	chk, ok := s.checkouts[id]
	if !ok {
		return nil, transport.ErrNotFound
	}
	cp := *chk
	cp.Status = "canceled"
	s.checkouts[id] = &cp
	return &cp, nil
}

func startH2CTestServer(t *testing.T, handler http.Handler) *httptest.Server {
	t.Helper()
	srv := httptest.NewUnstartedServer(handler)
	ucpconnect.ConfigureH2CServer(srv.Config)
	srv.Start()
	t.Cleanup(srv.Close)
	return srv
}

func TestProtocolModesRoundTrip(t *testing.T) {
	t.Parallel()

	modes := []struct {
		name     string
		mode     ucpconnect.ProtocolMode
		allowH2C bool
	}{
		{"connect", ucpconnect.ProtocolConnect, false},
		{"grpc_h2c", ucpconnect.ProtocolGRPC, true},
		{"grpc_web", ucpconnect.ProtocolGRPCWeb, false},
	}

	for _, tc := range modes {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			svc := newFakeMerchantService()
			path, h := a2agrpc.NewHandler(
				svc,
				a2agrpc.WithTaskStore(a2a.NewMemoryTaskStore(32, time.Now)),
				a2agrpc.WithWrapperOptions(transport.WithWireValidationMode(transport.WireValidationDisabled), transport.WithRequireUCPAgent(false)),
			)
			mux := http.NewServeMux()
			mux.Handle(path, h)
			srv := startH2CTestServer(t, mux)

			client, err := a2agrpc.NewClient(
				srv.URL,
				a2agrpc.WithProtocol(tc.mode),
				a2agrpc.WithH2C(tc.allowH2C),
				a2agrpc.WithAllowPrivateNetworks(true),
				a2agrpc.WithAllowInsecureLoopback(true),
			)
			if err != nil {
				t.Fatalf("NewClient: %v", err)
			}

			// CreateCheckout preserves large int64 total (> 2^53) and WireJSON.
			chk, err := client.CreateCheckout(t.Context(), &schema.CreateCheckoutRequest{Currency: "USD"})
			if err != nil {
				t.Fatalf("CreateCheckout: %v", err)
			}
			if len(chk.Totals) != 1 || chk.Totals[0].Amount != 9007199254740993 {
				t.Fatalf("got totals = %+v, want exact int64 9007199254740993", chk.Totals)
			}
			if len(chk.WireJSON()) == 0 || !bytes.Contains(chk.WireJSON(), []byte("9007199254740993")) {
				t.Fatalf("expected WireJSON to preserve exact int64 bytes, got %s", string(chk.WireJSON()))
			}

			// Paginated catalog search.
			var itemIDs []string
			for item, err := range client.SearchCatalog(t.Context(), &schema.CatalogSearchRequest{Query: "test"}) {
				if err != nil {
					t.Fatalf("SearchCatalog: %v", err)
				}
				itemIDs = append(itemIDs, item.ID)
			}
			if strings.Join(itemIDs, ",") != "item-1,item-2" {
				t.Fatalf("catalog items = %v, want [item-1 item-2]", itemIDs)
			}

			// Paginated location search.
			var locIDs []string
			for loc, err := range client.SearchLocations(t.Context(), &schema.LocationSearchRequest{}) {
				if err != nil {
					t.Fatalf("SearchLocations: %v", err)
				}
				locIDs = append(locIDs, loc.ID)
			}
			if strings.Join(locIDs, ",") != "loc-1,loc-2" {
				t.Fatalf("location ids = %v, want [loc-1 loc-2]", locIDs)
			}

			// GetTask & CancelTask lifecycle.
			taskID := "ucp-checkout-" + chk.ID
			gotTask, err := client.GetTask(t.Context(), taskID)
			if err != nil {
				t.Fatalf("GetTask: %v", err)
			}
			if gotTask.ID != taskID {
				t.Fatalf("GetTask ID = %q, want %q", gotTask.ID, taskID)
			}

			canceledTask, err := client.CancelTask(t.Context(), taskID)
			if err != nil {
				t.Fatalf("CancelTask: %v", err)
			}
			if canceledTask.Status.State != a2a.TaskStateCanceled {
				t.Fatalf("CancelTask state = %q, want canceled", canceledTask.Status.State)
			}

			// Non-checkout task cannot be canceled.
			if _, err := client.CancelTask(t.Context(), "task_non_cancelable"); !errors.Is(err, a2a.ErrTaskNotCancelable) {
				t.Fatalf("CancelTask non-checkout err = %v, want ErrTaskNotCancelable", err)
			}
		})
	}
}

func TestSendStreamingMessage(t *testing.T) {
	t.Parallel()

	svc := newFakeMerchantService()
	path, h := a2agrpc.NewHandler(
		svc,
		a2agrpc.WithWrapperOptions(transport.WithWireValidationMode(transport.WireValidationDisabled), transport.WithRequireUCPAgent(false)),
	)
	mux := http.NewServeMux()
	mux.Handle(path, h)
	srv := startH2CTestServer(t, mux)

	client, err := a2agrpc.NewClient(
		srv.URL,
		a2agrpc.WithH2C(true),
		a2agrpc.WithAllowPrivateNetworks(true),
		a2agrpc.WithAllowInsecureLoopback(true),
	)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	actionPart, err := a2a.EncodeUCPActionPart(transport.OpCreateCheckout, "", json.RawMessage(`{"currency":"USD"}`), nil, a2a.DefaultExtensionURI)
	if err != nil {
		t.Fatalf("EncodeUCPActionPart: %v", err)
	}

	var (
		artifactCount int
		statusCount   int
		sawFinal      bool
		finalTaskID   string
	)
	for event, err := range client.SendStreamingMessage(t.Context(), a2a.SendMessageParams{
		Message: a2a.Message{
			Role:      a2a.RoleUser,
			MessageID: "msg-stream-1",
			Parts:     []a2a.Part{actionPart},
		},
	}) {
		if err != nil {
			t.Fatalf("SendStreamingMessage: %v", err)
		}
		if event.GetArtifactUpdate() != nil {
			artifactCount++
		}
		if event.GetStatusUpdate() != nil {
			statusCount++
		}
		if event.GetTask() != nil {
			sawFinal = true
			finalTaskID = event.GetTask().GetId()
		}
	}
	if artifactCount == 0 {
		t.Fatal("expected at least one artifact_update stream event")
	}
	if statusCount == 0 {
		t.Fatal("expected at least one status_update stream event")
	}
	if !sawFinal || finalTaskID == "" {
		t.Fatalf("expected final task stream event, got sawFinal=%v taskID=%q", sawFinal, finalTaskID)
	}
}

func TestExternalStructOnlyGRPCClientInterop(t *testing.T) {
	t.Parallel()

	svc := newFakeMerchantService()
	path, h := a2agrpc.NewHandler(
		svc,
		a2agrpc.WithWrapperOptions(transport.WithWireValidationMode(transport.WireValidationDisabled), transport.WithRequireUCPAgent(false)),
	)
	mux := http.NewServeMux()
	mux.Handle(path, h)
	srv := startH2CTestServer(t, mux)

	httpClient := ucpconnect.NewGRPCClientHTTPClient(nil, true, true, true)
	rawClient := connect.NewClient[a2av1.SendMessageRequest, a2av1.SendMessageResponse](
		httpClient,
		srv.URL+a2agrpc.ProcedureSendMessage,
		connect.WithGRPC(),
	)

	// External client populates ONLY DataPart.Data (structpb.Struct), omitting RawJson.
	st, err := structpb.NewStruct(map[string]any{
		a2a.DataKeyAction:   transport.OpCreateCheckout,
		a2a.DataKeyCheckout: map[string]any{"currency": "USD"},
	})
	if err != nil {
		t.Fatalf("structpb.NewStruct: %v", err)
	}
	resp, err := rawClient.CallUnary(t.Context(), connect.NewRequest(&a2av1.SendMessageRequest{
		Message: &a2av1.Message{
			MessageId: "ext-msg-1",
			Role:      a2av1.Role_ROLE_USER,
			Parts: []*a2av1.Part{
				{Content: &a2av1.Part_Data{Data: structpb.NewStructValue(st)}},
			},
		},
	}))
	if err != nil {
		t.Fatalf("external CallUnary: %v", err)
	}
	task := resp.Msg.GetTask()
	if task == nil || len(task.GetArtifacts()) == 0 {
		t.Fatalf("expected task with artifacts, got %+v", task)
	}
	respPart := task.GetArtifacts()[0].GetParts()[0]
	if respPart == nil || respPart.GetData() == nil || len(respPart.GetRawJson()) == 0 {
		t.Fatalf("expected response Part to populate both Data and RawJson, got %+v", respPart)
	}
	// Verify server's response header echoes X-A2A-Extensions.
	if ext := resp.Header().Get(a2a.HeaderA2AExtensions); !strings.Contains(ext, a2a.DefaultExtensionURI) {
		t.Fatalf("expected %s header containing %q, got %q", a2a.HeaderA2AExtensions, a2a.DefaultExtensionURI, ext)
	}
}

func TestAP2MerchantAuthBytePreservationAndLargeInt64(t *testing.T) {
	t.Parallel()

	// Intentionally use non-canonical spacing, key order, and >2^53 integer.
	rawCheckout := json.RawMessage(`{ "id" : "chk_ap2" , "currency":"USD", "amount":9007199254740993, "ap2":{"merchant_authorization":"eyJhbGciOiJFUzI1NiJ9..c2ln"} }`)
	part := a2a.Part{
		Kind: a2a.PartKindData,
		Data: map[string]json.RawMessage{
			a2a.DataKeyCheckout: rawCheckout,
			"non_object":        json.RawMessage(`"scalar-value"`),
		},
	}

	protoPart := a2agrpc.PartToProto(part)
	if !bytes.Equal(protoPart.GetRawJson()[a2a.DataKeyCheckout], rawCheckout) {
		t.Fatalf("RawJson mutated:\ngot:  %s\nwant: %s",
			protoPart.GetRawJson()[a2a.DataKeyCheckout], rawCheckout)
	}

	roundTripped, err := a2agrpc.ProtoToPart(protoPart)
	if err != nil {
		t.Fatalf("ProtoToPart: %v", err)
	}
	if !bytes.Equal(roundTripped.Data[a2a.DataKeyCheckout], rawCheckout) {
		t.Fatalf("round-trip JSON mutated:\ngot:  %s\nwant: %s",
			roundTripped.Data[a2a.DataKeyCheckout], rawCheckout)
	}
	if string(roundTripped.Data["non_object"]) != `"scalar-value"` {
		t.Fatalf("non_object scalar mismatch: %s", roundTripped.Data["non_object"])
	}
}

func TestAgentCardGRPCDiscoveryAndMuxHandler(t *testing.T) {
	t.Parallel()

	svc := newFakeMerchantService()
	var srv *httptest.Server
	var mux http.Handler

	// Pre-allocate listener via NewUnstartedServer so Agent Card URL matches.
	tmpSrv := httptest.NewUnstartedServer(http.NotFoundHandler())
	ucpconnect.ConfigureH2CServer(tmpSrv.Config)
	tmpSrv.Start()
	defer tmpSrv.Close()
	srv = tmpSrv

	profile := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version: schema.SpecVersion,
			Capabilities: map[string][]discovery.CapabilityEntry{
				schema.CapabilityCheckoutID: {{Version: schema.SpecVersion}},
			},
			Services: map[string][]schema.ServiceBinding{
				transport.DefaultShoppingService: {
					{
						Version:   schema.SpecVersion,
						Spec:      "https://ucp.dev/" + schema.SpecVersion + "/specification/overview",
						Schema:    "https://ucp.dev/" + schema.SpecVersion + "/services/shopping/a2a.openrpc.json",
						Transport: string(transport.TransportA2A),
						Endpoint:  srv.URL + a2a.WellKnownAgentCardPath,
					},
				},
			},
		},
	}

	card, err := a2a.BuildAgentCard(&schema.Profile{
		UCP: schema.ProfileUCPMeta{
			Version: schema.SpecVersion,
			Capabilities: map[string][]schema.CapabilityEntry{
				schema.CapabilityCheckoutID: {{Version: schema.SpecVersion}},
			},
		},
	}, a2a.AgentCardOptions{
		Name:                  "Dual Protocol Merchant",
		Endpoint:              srv.URL,
		GRPCEndpoint:          srv.URL + "/rpc",
		AllowInsecureLoopback: true,
		SupportedOperations: map[string]bool{
			transport.OpCreateCheckout: true,
			transport.OpGetCheckout:    true,
		},
	})
	if err != nil {
		t.Fatalf("BuildAgentCard: %v", err)
	}

	a2aHandler := a2a.NewHandler(
		svc,
		a2a.WithAgentCard(card),
		a2a.WithWrapperOptions(transport.WithWireValidationMode(transport.WireValidationDisabled), transport.WithRequireUCPAgent(false)),
	)
	a2aSrv := a2aHandler.(*a2a.Server)
	mux = a2agrpc.NewMuxHandler(a2aSrv, a2agrpc.WithBasePath("/rpc"))
	srv.Config.Handler = mux

	// 1. NewClientFromAgentCard resolves GRPC endpoint.
	c1, err := a2agrpc.NewClientFromAgentCard(
		card,
		a2agrpc.WithH2C(true),
		a2agrpc.WithAllowPrivateNetworks(true),
		a2agrpc.WithAllowInsecureLoopback(true),
	)
	if err != nil {
		t.Fatalf("NewClientFromAgentCard: %v", err)
	}
	if !strings.HasSuffix(c1.Endpoint(), "/rpc") {
		t.Fatalf("expected GRPC endpoint ending in /rpc, got %q", c1.Endpoint())
	}

	// 2. NewClientFromProfile fetches /.well-known/agent-card.json and resolves GRPC.
	c2, err := a2agrpc.NewClientFromProfile(
		t.Context(),
		profile,
		a2agrpc.WithH2C(true),
		a2agrpc.WithAllowPrivateNetworks(true),
		a2agrpc.WithAllowInsecureLoopback(true),
	)
	if err != nil {
		t.Fatalf("NewClientFromProfile: %v", err)
	}
	chk, err := c2.CreateCheckout(t.Context(), &schema.CreateCheckoutRequest{Currency: "USD"})
	if err != nil {
		t.Fatalf("CreateCheckout via profile-discovered GRPC client: %v", err)
	}
	if chk.ID == "" {
		t.Fatal("expected checkout ID")
	}

	// 3. JSON-RPC fallback on "/" still works through NewMuxHandler.
	jsonClient, err := a2a.NewClient(
		srv.URL,
		a2a.WithAllowPrivateNetworks(true),
		a2a.WithAllowInsecureLoopback(true),
	)
	if err != nil {
		t.Fatalf("a2a.NewClient: %v", err)
	}
	got, err := jsonClient.GetCheckout(t.Context(), chk.ID)
	if err != nil {
		t.Fatalf("JSON-RPC fallback GetCheckout: %v", err)
	}
	if got.ID != chk.ID {
		t.Fatalf("fallback GetCheckout ID = %q, want %q", got.ID, chk.ID)
	}

	// 4. RegisterWithRegistry works.
	reg := transport.NewTransportRegistry()
	if err := a2agrpc.RegisterWithRegistry(reg, transport.DefaultShoppingService,
		a2agrpc.WithH2C(true),
		a2agrpc.WithAllowPrivateNetworks(true),
		a2agrpc.WithAllowInsecureLoopback(true),
	); err != nil {
		t.Fatalf("RegisterWithRegistry: %v", err)
	}

	// 5. Card without GRPC binding fails cleanly with ErrUnsupportedTransport.
	jsonOnlyCard := card.Clone()
	jsonOnlyCard.SupportedInterfaces = []a2a.AgentInterface{
		{URL: srv.URL, ProtocolBinding: a2a.ProtocolBindingJSONRPC, ProtocolVersion: a2a.ProtocolVersion},
	}
	if _, err := a2agrpc.NewClientFromAgentCard(jsonOnlyCard, a2agrpc.WithAllowInsecureLoopback(true)); !errors.Is(err, transport.ErrUnsupportedTransport) {
		t.Fatalf("expected ErrUnsupportedTransport for JSONRPC-only card, got %v", err)
	}
	_ = fmt.Sprintf("verified %s", chk.ID)
}
