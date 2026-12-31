package a2a_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"ucp.abcubed3.dev/signing"
	"ucp.abcubed3.dev/telemetry"
	"ucp.abcubed3.dev/transport"
	"ucp.abcubed3.dev/transport/a2a"
	"ucp.abcubed3.dev/ucpcheck"
)

type stubTaskStore struct {
	mu      sync.Mutex
	records map[string]a2a.TaskRecord
	putErr  error
	putHook func(ctx context.Context, rec a2a.TaskRecord, ttl time.Duration) error
}

func newStubTaskStore() *stubTaskStore {
	return &stubTaskStore{records: make(map[string]a2a.TaskRecord)}
}

func (s *stubTaskStore) Put(ctx context.Context, rec a2a.TaskRecord, ttl time.Duration) error {
	s.mu.Lock()
	hook := s.putHook
	err := s.putErr
	s.mu.Unlock()
	if hook != nil {
		return hook(ctx, rec, ttl)
	}
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.records[rec.Task.ID] = rec
	s.mu.Unlock()
	return nil
}

func (s *stubTaskStore) Get(_ context.Context, taskID, owner string) (*a2a.TaskRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.records[taskID]
	if !ok {
		return nil, a2a.ErrTaskNotFound
	}
	if rec.Owner != "" && rec.Owner != owner {
		return nil, transport.ErrUnauthorized
	}
	cp := rec
	return &cp, nil
}

type taskStoreWarnSpyHook struct {
	telemetry.NopHook
	mu     sync.Mutex
	events []telemetry.TaskStoreWarningEvent
}

func (h *taskStoreWarnSpyHook) OnTaskStoreWarning(_ context.Context, ev telemetry.TaskStoreWarningEvent) {
	h.mu.Lock()
	h.events = append(h.events, ev)
	h.mu.Unlock()
}

func newCheckoutTestEngine(opts ...transport.WrapperOption) *transport.EnvelopeEngine {
	baseOpts := []transport.WrapperOption{
		transport.WithRequireUCPAgent(false),
		transport.WithWireValidationMode(transport.WireValidationDisabled),
	}
	baseOpts = append(baseOpts, opts...)
	return transport.NewEnvelopeEngine(
		rawEnvelopeFunc(func(_ context.Context, env *transport.OperationEnvelope) (*transport.RawCallResult, error) {
			switch env.Operation {
			case transport.OpCreateCheckout:
				return &transport.RawCallResult{
					StatusCode: http.StatusCreated,
					RawBody:    []byte(`{"id":"chk_persist_1","status":"incomplete","currency":"USD","line_items":[],"totals":[{"type":"total","amount":500}]}`),
				}, nil
			case transport.OpCancelCheckout:
				return &transport.RawCallResult{
					StatusCode: http.StatusOK,
					RawBody:    []byte(`{"id":"chk_persist_1","status":"canceled","currency":"USD","line_items":[],"totals":[{"type":"total","amount":500}]}`),
				}, nil
			default:
				return nil, transport.ErrNotFound
			}
		}),
		baseOpts...,
	)
}

func TestFallibleConstructorsSuccessAndErrors(t *testing.T) {
	t.Parallel()

	merchant := ucpcheck.NewMerchant("https://merchant.example", nil)
	handlers := transport.Handlers{Checkout: merchant}
	wrapper := transport.NewServiceWrapper(merchant, transport.WithRequireUCPAgent(false))
	engine := newCheckoutTestEngine()

	validCardOpt := a2a.WithAgentCardProfile(nil, a2a.AgentCardOptions{
		Name:     "Valid Agent",
		Endpoint: "https://merchant.example/a2a",
	})
	invalidCardOpt := a2a.WithAgentCardProfile(nil, a2a.AgentCardOptions{
		Name:     "Invalid Agent",
		Endpoint: "http://merchant.example/a2a", // non-HTTPS without loopback
	})

	t.Run("HappyPathAllFallibleConstructors", func(t *testing.T) {
		t.Parallel()

		if srv, err := a2a.NewServerE(engine, validCardOpt); err != nil || srv == nil {
			t.Fatalf("NewServerE valid = (%v, %v), want non-nil server and nil err", srv, err)
		}
		if srv, err := a2a.NewHandlerE(merchant, validCardOpt, a2a.WithWrapperOptions(transport.WithRequireUCPAgent(false))); err != nil || srv == nil {
			t.Fatalf("NewHandlerE valid = (%v, %v), want non-nil server and nil err", srv, err)
		}
		if srv, err := a2a.NewHandlerFromHandlersE(handlers, validCardOpt, a2a.WithWrapperOptions(transport.WithRequireUCPAgent(false))); err != nil || srv == nil {
			t.Fatalf("NewHandlerFromHandlersE valid = (%v, %v), want non-nil server and nil err", srv, err)
		}
		if srv, err := a2a.NewHandlerFromWrapperE(wrapper, validCardOpt); err != nil || srv == nil {
			t.Fatalf("NewHandlerFromWrapperE valid = (%v, %v), want non-nil server and nil err", srv, err)
		}
	})

	t.Run("InvalidAgentCardProfile", func(t *testing.T) {
		t.Parallel()

		cases := []struct {
			name string
			fn   func() (*a2a.Server, error)
		}{
			{"NewServerE", func() (*a2a.Server, error) { return a2a.NewServerE(engine, invalidCardOpt) }},
			{"NewHandlerE", func() (*a2a.Server, error) { return a2a.NewHandlerE(merchant, invalidCardOpt) }},
			{"NewHandlerFromHandlersE", func() (*a2a.Server, error) { return a2a.NewHandlerFromHandlersE(handlers, invalidCardOpt) }},
			{"NewHandlerFromWrapperE", func() (*a2a.Server, error) { return a2a.NewHandlerFromWrapperE(wrapper, invalidCardOpt) }},
		}
		for _, tc := range cases {
			srv, err := tc.fn()
			if srv != nil {
				t.Fatalf("%s returned non-nil *Server on invalid card profile", tc.name)
			}
			if !errors.Is(err, a2a.ErrInvalidAgentCard) {
				t.Fatalf("%s err = %v, want errors.Is(_, ErrInvalidAgentCard)", tc.name, err)
			}
		}
	})

	t.Run("CombinedCardAndWrapperOptionErrorsJoined", func(t *testing.T) {
		t.Parallel()

		srv, err := a2a.NewServerE(engine, invalidCardOpt, a2a.WithRequireLinkedIdentity())
		if srv != nil {
			t.Fatal("NewServerE returned non-nil *Server on combined errors")
		}
		if !errors.Is(err, a2a.ErrInvalidAgentCard) {
			t.Fatalf("NewServerE combined err = %v, want ErrInvalidAgentCard wrapped", err)
		}
		if !strings.Contains(err.Error(), "wrapper options cannot be applied to an existing EnvelopeEngine") {
			t.Fatalf("NewServerE combined err = %q, want wrapper option error joined", err.Error())
		}

		srv, err = a2a.NewHandlerFromWrapperE(wrapper, invalidCardOpt, a2a.WithRequireLinkedIdentity())
		if srv != nil {
			t.Fatal("NewHandlerFromWrapperE returned non-nil *Server on combined errors")
		}
		if !errors.Is(err, a2a.ErrInvalidAgentCard) {
			t.Fatalf("NewHandlerFromWrapperE combined err = %v, want ErrInvalidAgentCard wrapped", err)
		}
		if !strings.Contains(err.Error(), "wrapper options cannot be applied to an existing ServiceWrapper") {
			t.Fatalf("NewHandlerFromWrapperE combined err = %q, want wrapper option error joined", err.Error())
		}
	})

	t.Run("InvalidTaskStoreWritePolicy", func(t *testing.T) {
		t.Parallel()

		srv, err := a2a.NewServerE(engine, a2a.WithTaskStoreWritePolicy(a2a.TaskStoreWritePolicy(99), nil))
		if srv != nil || err == nil {
			t.Fatalf("NewServerE(invalid policy) = (%v, %v), want nil server and error", srv, err)
		}
	})
}

func TestLegacyConstructorsFailClosedOnCardAndWrapperErrors(t *testing.T) {
	t.Parallel()

	merchant := ucpcheck.NewMerchant("https://merchant.example", nil)
	handlers := transport.Handlers{Checkout: merchant}
	wrapper := transport.NewServiceWrapper(merchant, transport.WithRequireUCPAgent(false))
	engine := newCheckoutTestEngine()

	invalidCardOpt := a2a.WithAgentCardProfile(nil, a2a.AgentCardOptions{
		Name:     "Broken Agent",
		Endpoint: "http://merchant.example/a2a",
	})

	cases := []struct {
		name    string
		handler http.Handler
	}{
		{"NewServer_InvalidCard", a2a.NewServer(engine, invalidCardOpt)},
		{"NewServer_CardAndWrapper", a2a.NewServer(engine, invalidCardOpt, a2a.WithRequireLinkedIdentity())},
		{"NewHandler_InvalidCard", a2a.NewHandler(merchant, invalidCardOpt)},
		{"NewHandlerFromHandlers_InvalidCard", a2a.NewHandlerFromHandlers(handlers, invalidCardOpt)},
		{"NewHandlerFromWrapper_InvalidCard", a2a.NewHandlerFromWrapper(wrapper, invalidCardOpt)},
		{"NewHandlerFromWrapper_CardAndWrapper", a2a.NewHandlerFromWrapper(wrapper, invalidCardOpt, a2a.WithRequireLinkedIdentity())},
	}

	assertFailClosed := func(t *testing.T, name string, h http.Handler, method, target string, body []byte) {
		t.Helper()
		req := httptest.NewRequest(method, target, bytes.NewReader(body))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusInternalServerError {
			t.Fatalf("%s %s %s status = %d, want 500 (body=%s)", name, method, target, rec.Code, rec.Body.String())
		}
		if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
			t.Fatalf("%s X-Content-Type-Options = %q, want nosniff", name, got)
		}
		var rpcResp a2a.RPCResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &rpcResp); err != nil {
			t.Fatalf("%s unmarshal RPCResponse: %v (body=%s)", name, err, rec.Body.String())
		}
		if rpcResp.Error == nil || rpcResp.Error.Code != a2a.CodeInternalError {
			t.Fatalf("%s rpc error = %+v, want CodeInternalError (%d)", name, rpcResp.Error, a2a.CodeInternalError)
		}
		if rpcResp.Error.Message != "server misconfiguration" {
			t.Fatalf("%s rpc error message = %q, want sanitized \"server misconfiguration\"", name, rpcResp.Error.Message)
		}
	}

	rpcBody := []byte(`{"jsonrpc":"2.0","id":1,"method":"tasks/get","params":{"id":"t1"}}`)
	for _, tc := range cases {
		assertFailClosed(t, tc.name, tc.handler, http.MethodGet, "https://merchant.example"+a2a.WellKnownAgentCardPath, nil)
		assertFailClosed(t, tc.name, tc.handler, http.MethodPost, "https://merchant.example/", rpcBody)
	}
}

func TestTaskStoreWriteStrictDefaultInSendMessageAndCancelTask(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	storageErr := errors.New("redis: connection refused")
	actionPart, err := a2a.EncodeUCPActionPart(transport.OpCreateCheckout, "", []byte(`{"currency":"USD"}`), nil, a2a.DefaultExtensionURI)
	if err != nil {
		t.Fatalf("EncodeUCPActionPart: %v", err)
	}

	errorCases := []struct {
		name         string
		putErr       error
		wantRPCCode  int
		wantTargetIs error
	}{
		{"TransientStorageError", storageErr, a2a.CodeInternalError, storageErr},
		{"ContextCanceled", context.Canceled, a2a.CodeInternalError, context.Canceled},
		{"InvalidRequest", transport.ErrInvalidRequest, a2a.CodeInvalidParams, transport.ErrInvalidRequest},
		{"Unauthorized", transport.ErrUnauthorized, a2a.CodeAppUnauthorized, transport.ErrUnauthorized},
	}

	for _, tc := range errorCases {
		t.Run("SendMessage_"+tc.name, func(t *testing.T) {
			t.Parallel()

			store := newStubTaskStore()
			store.putErr = tc.putErr
			srv, err := a2a.NewServerE(newCheckoutTestEngine(), a2a.WithTaskStore(store))
			if err != nil {
				t.Fatalf("NewServerE: %v", err)
			}

			// Direct SendMessage call fails closed and wraps the root error.
			task, _, err := srv.SendMessage(ctx, make(http.Header), nil, a2a.SendMessageParams{
				Message: a2a.Message{Role: a2a.RoleUser, MessageID: "m1", Parts: []a2a.Part{actionPart}},
			})
			if task != nil {
				t.Fatalf("SendMessage returned non-nil task on Put error: %+v", task)
			}
			if !errors.Is(err, tc.wantTargetIs) {
				t.Fatalf("SendMessage err = %v, want errors.Is(_, %v)", err, tc.wantTargetIs)
			}

			// HTTP JSON-RPC writes a JSON-RPC error response with the mapped RPC code.
			paramsJSON, err := json.Marshal(a2a.SendMessageParams{
				Message: a2a.Message{Role: a2a.RoleUser, MessageID: "m2", Parts: []a2a.Part{actionPart}},
			})
			if err != nil {
				t.Fatalf("json.Marshal params: %v", err)
			}
			reqBody, err := json.Marshal(a2a.RPCRequest{
				JSONRPC: a2a.JSONRPCVersion,
				ID:      json.RawMessage(`"req-1"`),
				Method:  a2a.MethodMessageSend,
				Params:  paramsJSON,
			})
			if err != nil {
				t.Fatalf("json.Marshal RPCRequest: %v", err)
			}
			rec := httptest.NewRecorder()
			srv.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "https://merchant.example/", bytes.NewReader(reqBody)))
			var rpcResp a2a.RPCResponse
			if err := json.Unmarshal(rec.Body.Bytes(), &rpcResp); err != nil {
				t.Fatalf("unmarshal RPCResponse: %v", err)
			}
			if rpcResp.Error == nil || rpcResp.Error.Code != tc.wantRPCCode {
				t.Fatalf("SendMessage HTTP RPC error = %+v, want code %d", rpcResp.Error, tc.wantRPCCode)
			}
		})

		t.Run("CancelTask_"+tc.name, func(t *testing.T) {
			t.Parallel()

			store := newStubTaskStore()
			srv, err := a2a.NewServerE(newCheckoutTestEngine(), a2a.WithTaskStore(store))
			if err != nil {
				t.Fatalf("NewServerE: %v", err)
			}

			// Seed the task first while Put succeeds.
			created, _, err := srv.SendMessage(ctx, make(http.Header), &signing.VerifyResult{KeyID: "agent-1"}, a2a.SendMessageParams{
				Message: a2a.Message{Role: a2a.RoleUser, MessageID: "m1", Parts: []a2a.Part{actionPart}},
			})
			if err != nil {
				t.Fatalf("seed SendMessage: %v", err)
			}

			// Fail Put on CancelTask.
			store.mu.Lock()
			store.putErr = tc.putErr
			store.mu.Unlock()

			canceled, _, err := srv.CancelTask(ctx, make(http.Header), &signing.VerifyResult{KeyID: "agent-1"}, a2a.TaskQueryParams{ID: created.ID})
			if canceled != nil {
				t.Fatalf("CancelTask returned non-nil task on Put error: %+v", canceled)
			}
			if !errors.Is(err, tc.wantTargetIs) {
				t.Fatalf("CancelTask err = %v, want errors.Is(_, %v)", err, tc.wantTargetIs)
			}

			// Also verify HTTP JSON-RPC CancelTask error response (unowned task so HTTP request matches owner).
			store.mu.Lock()
			store.records["ucp-checkout-chk_persist_1"] = a2a.TaskRecord{
				Task:       *created,
				Owner:      "",
				Operation:  transport.OpCreateCheckout,
				ResourceID: "chk_persist_1",
			}
			store.mu.Unlock()

			cancelParams, err := json.Marshal(a2a.TaskQueryParams{ID: created.ID})
			if err != nil {
				t.Fatalf("marshal cancel params: %v", err)
			}
			reqBody, err := json.Marshal(a2a.RPCRequest{
				JSONRPC: a2a.JSONRPCVersion,
				ID:      json.RawMessage(`"req-cancel"`),
				Method:  a2a.MethodTasksCancel,
				Params:  cancelParams,
			})
			if err != nil {
				t.Fatalf("marshal cancel RPCRequest: %v", err)
			}
			rec := httptest.NewRecorder()
			srv.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "https://merchant.example/", bytes.NewReader(reqBody)))
			var rpcResp a2a.RPCResponse
			if err := json.Unmarshal(rec.Body.Bytes(), &rpcResp); err != nil {
				t.Fatalf("unmarshal RPCResponse: %v", err)
			}
			if rpcResp.Error == nil || rpcResp.Error.Code != tc.wantRPCCode {
				t.Fatalf("CancelTask HTTP RPC error = %+v, want code %d", rpcResp.Error, tc.wantRPCCode)
			}
		})
	}
}

func TestTaskStoreWriteBestEffortObserverTelemetryAndUnauthorizedFailClosed(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	storageErr := errors.New("redis: i/o timeout")
	actionPart, err := a2a.EncodeUCPActionPart(transport.OpCreateCheckout, "", []byte(`{"currency":"USD"}`), nil, a2a.DefaultExtensionURI)
	if err != nil {
		t.Fatalf("EncodeUCPActionPart: %v", err)
	}

	t.Run("ObserverAndTelemetryOnTransientError", func(t *testing.T) {
		t.Parallel()

		store := newStubTaskStore()
		store.putErr = storageErr
		warnSpy := &taskStoreWarnSpyHook{}
		var logCap a2aCaptureHandler

		var mu sync.Mutex
		var observed []struct {
			rec a2a.TaskRecord
			err error
		}

		engine := newCheckoutTestEngine(
			transport.WithTelemetryHook(telemetry.NewMultiHook(warnSpy, telemetry.NewSlogHook(slog.New(&logCap)))),
		)
		srv, err := a2a.NewServerE(
			engine,
			a2a.WithTaskStore(store),
			a2a.WithTaskStoreWritePolicy(a2a.TaskStoreWriteBestEffort, func(_ context.Context, rec a2a.TaskRecord, err error) {
				mu.Lock()
				observed = append(observed, struct {
					rec a2a.TaskRecord
					err error
				}{rec: rec, err: err})
				mu.Unlock()
			}),
		)
		if err != nil {
			t.Fatalf("NewServerE: %v", err)
		}

		// SendMessage returns the committed task despite transient Put error.
		task, _, err := srv.SendMessage(ctx, make(http.Header), nil, a2a.SendMessageParams{
			Message: a2a.Message{Role: a2a.RoleUser, MessageID: "m1", Parts: []a2a.Part{actionPart}},
		})
		if err != nil || task == nil {
			t.Fatalf("best-effort SendMessage = (%v, %v), want task and nil err", task, err)
		}

		// Seed the record so CancelTask can resolve it, then fail Put on CancelTask too.
		store.mu.Lock()
		store.records[task.ID] = a2a.TaskRecord{
			Task:       *task,
			Operation:  transport.OpCreateCheckout,
			ResourceID: "chk_persist_1",
		}
		store.mu.Unlock()

		canceled, _, err := srv.CancelTask(ctx, make(http.Header), nil, a2a.TaskQueryParams{ID: task.ID})
		if err != nil || canceled == nil || canceled.Status.State != a2a.TaskStateCanceled {
			t.Fatalf("best-effort CancelTask = (%+v, %v), want canceled task and nil err", canceled, err)
		}

		mu.Lock()
		obsCount := len(observed)
		if obsCount != 2 {
			mu.Unlock()
			t.Fatalf("observer invocations = %d, want 2", obsCount)
		}
		if observed[0].rec.Operation != transport.OpCreateCheckout || !errors.Is(observed[0].err, storageErr) {
			mu.Unlock()
			t.Fatalf("observed[0] = (%+v, %v), want create_checkout + storageErr", observed[0].rec.Operation, observed[0].err)
		}
		if observed[1].rec.Operation != transport.OpCancelCheckout || !errors.Is(observed[1].err, storageErr) {
			mu.Unlock()
			t.Fatalf("observed[1] = (%+v, %v), want cancel_checkout + storageErr", observed[1].rec.Operation, observed[1].err)
		}
		mu.Unlock()

		warnSpy.mu.Lock()
		warnCount := len(warnSpy.events)
		warnSpy.mu.Unlock()
		if warnCount != 2 {
			t.Fatalf("telemetry TaskStoreWarningEvent count = %d, want 2", warnCount)
		}

		logCap.mu.Lock()
		var slogWarnCount int
		for _, rec := range logCap.records {
			if rec["msg"] == "ucp.task_store_warning" && rec["level"] == slog.LevelWarn {
				slogWarnCount++
			}
		}
		logCap.mu.Unlock()
		if slogWarnCount != 2 {
			t.Fatalf("slog ucp.task_store_warning warn count = %d, want 2", slogWarnCount)
		}
	})

	t.Run("NilObserverEmitsTelemetryWarning", func(t *testing.T) {
		t.Parallel()

		store := newStubTaskStore()
		store.putErr = storageErr
		var logCap a2aCaptureHandler

		merchant := ucpcheck.NewMerchant("https://merchant.example", nil)
		srv, err := a2a.NewHandlerE(
			merchant,
			a2a.WithServerLogger(slog.New(&logCap)),
			a2a.WithWrapperOptions(
				transport.WithRequireUCPAgent(false),
				transport.WithWireValidationMode(transport.WireValidationDisabled),
			),
			a2a.WithTaskStore(store),
			a2a.WithTaskStoreWritePolicy(a2a.TaskStoreWriteBestEffort, nil),
		)
		if err != nil {
			t.Fatalf("NewHandlerE: %v", err)
		}

		searchPart, err := a2a.EncodeUCPActionPart(transport.OpSearchCatalog, "", []byte(`{"query":"espresso"}`), nil, a2a.DefaultExtensionURI)
		if err != nil {
			t.Fatalf("EncodeUCPActionPart: %v", err)
		}
		// Even with nil observer, best-effort succeeds and emits a slog warning.
		task, _, err := srv.SendMessage(ctx, make(http.Header), nil, a2a.SendMessageParams{
			Message: a2a.Message{Role: a2a.RoleUser, MessageID: "m1", Parts: []a2a.Part{searchPart}},
		})
		if err != nil || task == nil {
			t.Fatalf("best-effort SendMessage(nil observer) = (%v, %v), want task and nil err", task, err)
		}

		logCap.mu.Lock()
		found := false
		for _, rec := range logCap.records {
			if rec["msg"] == "ucp.task_store_warning" && rec["level"] == slog.LevelWarn {
				found = true
				break
			}
		}
		logCap.mu.Unlock()
		if !found {
			t.Fatal("expected slog Warn record for ucp.task_store_warning with nil observer")
		}
	})

	t.Run("ErrUnauthorizedAlwaysFailsClosedInBestEffort", func(t *testing.T) {
		t.Parallel()

		store := newStubTaskStore()
		store.putErr = transport.ErrUnauthorized
		warnSpy := &taskStoreWarnSpyHook{}
		observerCalled := false

		srv, err := a2a.NewServerE(
			newCheckoutTestEngine(transport.WithTelemetryHook(warnSpy)),
			a2a.WithTaskStore(store),
			a2a.WithTaskStoreWritePolicy(a2a.TaskStoreWriteBestEffort, func(context.Context, a2a.TaskRecord, error) {
				observerCalled = true
			}),
		)
		if err != nil {
			t.Fatalf("NewServerE: %v", err)
		}

		// SendMessage must still fail closed on ErrUnauthorized.
		task, _, err := srv.SendMessage(ctx, make(http.Header), nil, a2a.SendMessageParams{
			Message: a2a.Message{Role: a2a.RoleUser, MessageID: "m1", Parts: []a2a.Part{actionPart}},
		})
		if task != nil || !errors.Is(err, transport.ErrUnauthorized) {
			t.Fatalf("best-effort SendMessage(ErrUnauthorized) = (%v, %v), want nil task + ErrUnauthorized", task, err)
		}

		// HTTP JSON-RPC maps it to CodeAppUnauthorized.
		paramsJSON, err := json.Marshal(a2a.SendMessageParams{
			Message: a2a.Message{Role: a2a.RoleUser, MessageID: "m2", Parts: []a2a.Part{actionPart}},
		})
		if err != nil {
			t.Fatalf("marshal params: %v", err)
		}
		reqBody, err := json.Marshal(a2a.RPCRequest{
			JSONRPC: a2a.JSONRPCVersion,
			ID:      json.RawMessage(`1`),
			Method:  a2a.MethodMessageSend,
			Params:  paramsJSON,
		})
		if err != nil {
			t.Fatalf("marshal request: %v", err)
		}
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "https://merchant.example/", bytes.NewReader(reqBody)))
		var rpcResp a2a.RPCResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &rpcResp); err != nil {
			t.Fatalf("unmarshal response: %v", err)
		}
		if rpcResp.Error == nil || rpcResp.Error.Code != a2a.CodeAppUnauthorized {
			t.Fatalf("best-effort HTTP RPC error = %+v, want CodeAppUnauthorized (%d)", rpcResp.Error, a2a.CodeAppUnauthorized)
		}

		// CancelTask must also fail closed on ErrUnauthorized.
		store.mu.Lock()
		store.records["ucp-checkout-chk_persist_1"] = a2a.TaskRecord{
			Task:       a2a.Task{ID: "ucp-checkout-chk_persist_1"},
			Operation:  transport.OpCreateCheckout,
			ResourceID: "chk_persist_1",
		}
		store.mu.Unlock()

		canceled, _, err := srv.CancelTask(ctx, make(http.Header), nil, a2a.TaskQueryParams{ID: "ucp-checkout-chk_persist_1"})
		if canceled != nil || !errors.Is(err, transport.ErrUnauthorized) {
			t.Fatalf("best-effort CancelTask(ErrUnauthorized) = (%v, %v), want nil task + ErrUnauthorized", canceled, err)
		}

		if observerCalled {
			t.Fatal("observer must NOT be called for transport.ErrUnauthorized")
		}
		warnSpy.mu.Lock()
		warnCount := len(warnSpy.events)
		warnSpy.mu.Unlock()
		if warnCount != 0 {
			t.Fatalf("telemetry warnings = %d, want 0 for transport.ErrUnauthorized", warnCount)
		}
	})
}
