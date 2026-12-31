package transport_test

import (
	"context"
	"net/http"
	"sync"
	"testing"
	"time"

	"ucp.abcubed3.dev/discovery"
	"ucp.abcubed3.dev/schema"
	"ucp.abcubed3.dev/transport"
)

func TestNormalizeMerchantID(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		in   string
		want string
	}{
		{name: "empty", in: "", want: ""},
		{name: "whitespace_only", in: "  \t\n ", want: ""},
		{name: "canonical_https", in: "https://merchant.example", want: "https://merchant.example"},
		{name: "mixed_case_and_trailing_slash", in: "  HTTPS://Merchant.Example/  ", want: "https://merchant.example"},
		{name: "multiple_trailing_slashes", in: "https://Merchant.Example///", want: "https://merchant.example"},
		{name: "path_preserved_trailing_slash_removed", in: "https://Merchant.Example/Shop/", want: "https://merchant.example/Shop"},
		{name: "loopback_http", in: "http://LOCALHOST:8080/", want: "http://localhost:8080"},
		{name: "non_url_identifier", in: "  tenant-alpha  ", want: "tenant-alpha"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := transport.NormalizeMerchantID(tc.in); got != tc.want {
				t.Fatalf("NormalizeMerchantID(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

type recordingSessionStore struct {
	mu      sync.Mutex
	inner   transport.CheckoutSessionStore
	gets    []transport.SessionKey
	upserts []transport.SessionKey
	deletes []transport.SessionKey
}

func newRecordingSessionStore(clock func() time.Time) *recordingSessionStore {
	return &recordingSessionStore{
		inner: transport.NewMemoryCheckoutSessionStore(64, 10*time.Minute, clock),
	}
}

func (s *recordingSessionStore) Get(ctx context.Context, key transport.SessionKey) (transport.CheckoutSessionRecord, bool, error) {
	s.mu.Lock()
	s.gets = append(s.gets, key)
	s.mu.Unlock()
	return s.inner.Get(ctx, key)
}

func (s *recordingSessionStore) UpsertAndLock(ctx context.Context, key transport.SessionKey, rec transport.CheckoutSessionRecord) error {
	s.mu.Lock()
	s.upserts = append(s.upserts, key)
	s.mu.Unlock()
	return s.inner.UpsertAndLock(ctx, key, rec)
}

func (s *recordingSessionStore) Delete(ctx context.Context, key transport.SessionKey) error {
	s.mu.Lock()
	s.deletes = append(s.deletes, key)
	s.mu.Unlock()
	return s.inner.Delete(ctx, key)
}

type envelopeFunc func(ctx context.Context, env *transport.OperationEnvelope) (*transport.RawCallResult, error)

func (f envelopeFunc) HandleEnvelope(ctx context.Context, env *transport.OperationEnvelope) (*transport.RawCallResult, error) {
	return f(ctx, env)
}

func TestEnvelopeEnginePropagatesNormalizedMerchantID(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	prof := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version: schema.SpecVersion,
			Capabilities: map[string][]discovery.CapabilityEntry{
				schema.CapabilityCheckoutID: {{Version: schema.SpecVersion}},
			},
		},
	}

	t.Run("StaticMerchantURLNormalized", func(t *testing.T) {
		t.Parallel()

		store := newRecordingSessionStore(clock)
		var capturedMerchantIDs []string
		engine := transport.NewEnvelopeEngine(
			envelopeFunc(func(ctx context.Context, env *transport.OperationEnvelope) (*transport.RawCallResult, error) {
				call, ok := transport.CallFromContext(ctx)
				if !ok {
					t.Fatal("expected CallContext in handler")
				}
				capturedMerchantIDs = append(capturedMerchantIDs, call.MerchantID)
				if env.Operation == transport.OpCancelCheckout {
					return &transport.RawCallResult{
						StatusCode: http.StatusOK,
						RawBody:    []byte(`{"id":"chk_static_1","status":"canceled","currency":"USD","line_items":[],"totals":[{"type":"total","amount":1000}]}`),
					}, nil
				}
				return &transport.RawCallResult{
					StatusCode: http.StatusCreated,
					RawBody:    []byte(`{"id":"chk_static_1","status":"ready_for_complete","currency":"USD","line_items":[],"totals":[{"type":"total","amount":1000}]}`),
				}, nil
			}),
			transport.WithServerProfiles(prof),
			transport.WithMerchantURL("  https://Merchant.Example///  "),
			transport.WithCheckoutSessionStore(store),
			transport.WithClock(clock),
			transport.WithAgentProfileResolver(func(context.Context, string) (*discovery.Profile, error) {
				return prof, nil
			}),
			transport.WithWireValidationMode(transport.WireValidationDisabled),
		)

		meta := transport.RequestMeta{AgentProfileHeader: `profile="https://agent.example/.well-known/ucp"`}
		if _, err := engine.HandleEnvelope(t.Context(), &transport.OperationEnvelope{
			Operation:  transport.OpCreateCheckout,
			Meta:       meta,
			RawRequest: []byte(`{"currency":"USD","line_items":[]}`),
		}); err != nil {
			t.Fatalf("CreateCheckout: %v", err)
		}
		if _, err := engine.HandleEnvelope(t.Context(), &transport.OperationEnvelope{
			Operation:  transport.OpCancelCheckout,
			ResourceID: "chk_static_1",
			Meta:       meta,
		}); err != nil {
			t.Fatalf("CancelCheckout: %v", err)
		}

		const wantID = "https://merchant.example"
		if len(capturedMerchantIDs) != 2 || capturedMerchantIDs[0] != wantID || capturedMerchantIDs[1] != wantID {
			t.Fatalf("captured CallContext.MerchantID = %v, want [%q %q]", capturedMerchantIDs, wantID, wantID)
		}
		if len(store.upserts) != 1 || store.upserts[0] != (transport.SessionKey{MerchantID: wantID, CheckoutID: "chk_static_1"}) {
			t.Fatalf("store upserts = %+v, want single normalized key", store.upserts)
		}
		if len(store.deletes) != 1 || store.deletes[0] != (transport.SessionKey{MerchantID: wantID, CheckoutID: "chk_static_1"}) {
			t.Fatalf("store deletes = %+v, want single normalized key", store.deletes)
		}
	})

	t.Run("DynamicMerchantProfileResolverNormalizedAndFallback", func(t *testing.T) {
		t.Parallel()

		store := newRecordingSessionStore(clock)
		var capturedMerchantIDs []string
		engine := transport.NewEnvelopeEngine(
			envelopeFunc(func(ctx context.Context, _ *transport.OperationEnvelope) (*transport.RawCallResult, error) {
				call, ok := transport.CallFromContext(ctx)
				if !ok {
					t.Fatal("expected CallContext in handler")
				}
				capturedMerchantIDs = append(capturedMerchantIDs, call.MerchantID)
				return &transport.RawCallResult{
					StatusCode: http.StatusCreated,
					RawBody:    []byte(`{"id":"chk_dyn_1","status":"ready_for_complete","currency":"USD","line_items":[],"totals":[{"type":"total","amount":1000}]}`),
				}, nil
			}),
			transport.WithMerchantURL("https://Fallback.Example/"),
			transport.WithMerchantProfileResolver(func(_ context.Context, headers http.Header, _ transport.RequestMeta) ([]*discovery.Profile, string, error) {
				return []*discovery.Profile{prof}, headers.Get("X-Tenant-URL"), nil
			}),
			transport.WithCheckoutSessionStore(store),
			transport.WithClock(clock),
			transport.WithAgentProfileResolver(func(context.Context, string) (*discovery.Profile, error) {
				return prof, nil
			}),
			transport.WithWireValidationMode(transport.WireValidationDisabled),
		)

		h1 := http.Header{}
		h1.Set("X-Tenant-URL", "  https://Tenant-A.Example/  ")
		if _, err := engine.HandleEnvelope(t.Context(), &transport.OperationEnvelope{
			Operation:  transport.OpCreateCheckout,
			Meta:       transport.RequestMeta{Headers: h1, AgentProfileHeader: `profile="https://agent.example/.well-known/ucp"`},
			RawRequest: []byte(`{"currency":"USD","line_items":[]}`),
		}); err != nil {
			t.Fatalf("CreateCheckout tenant A: %v", err)
		}

		// Whitespace-only resolver merchantID should fall back to normalized static merchantURL.
		h2 := http.Header{}
		h2.Set("X-Tenant-URL", "   ")
		if _, err := engine.HandleEnvelope(t.Context(), &transport.OperationEnvelope{
			Operation:  transport.OpCreateCheckout,
			Meta:       transport.RequestMeta{Headers: h2, AgentProfileHeader: `profile="https://agent.example/.well-known/ucp"`},
			RawRequest: []byte(`{"currency":"USD","line_items":[]}`),
		}); err != nil {
			t.Fatalf("CreateCheckout fallback: %v", err)
		}

		if len(capturedMerchantIDs) != 2 ||
			capturedMerchantIDs[0] != "https://tenant-a.example" ||
			capturedMerchantIDs[1] != "https://fallback.example" {
			t.Fatalf("captured CallContext.MerchantID = %v, want [https://tenant-a.example https://fallback.example]", capturedMerchantIDs)
		}
		if len(store.upserts) != 2 ||
			store.upserts[0] != (transport.SessionKey{MerchantID: "https://tenant-a.example", CheckoutID: "chk_dyn_1"}) ||
			store.upserts[1] != (transport.SessionKey{MerchantID: "https://fallback.example", CheckoutID: "chk_dyn_1"}) {
			t.Fatalf("store upserts = %+v", store.upserts)
		}
	})
}
