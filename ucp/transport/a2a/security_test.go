package a2a

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"ucp.abcubed3.dev/identity"
	"ucp.abcubed3.dev/schema"
	"ucp.abcubed3.dev/signing"
	"ucp.abcubed3.dev/transport"
)

type stubA2ACheckout struct{}

func stubCheckout(status string) *schema.Checkout {
	return &schema.Checkout{
		ID:       "chk_a2a_1",
		Status:   status,
		Currency: "USD",
		LineItems: []schema.LineItem{{
			ID:       "li_1",
			Item:     schema.ItemRef{ID: "sku_1", Title: "Item", Price: 1000},
			Quantity: 1,
			Totals:   []schema.Total{{Type: "total", Amount: 1000}},
		}},
		Totals: []schema.Total{{Type: "total", Amount: 1000}},
	}
}

func (stubA2ACheckout) CreateCheckout(context.Context, *schema.CreateCheckoutRequest) (*schema.Checkout, error) {
	return stubCheckout("incomplete"), nil
}
func (stubA2ACheckout) GetCheckout(context.Context, string) (*schema.Checkout, error) {
	return stubCheckout("incomplete"), nil
}
func (stubA2ACheckout) UpdateCheckout(context.Context, string, *schema.UpdateCheckoutRequest) (*schema.Checkout, error) {
	return stubCheckout("incomplete"), nil
}
func (stubA2ACheckout) CompleteCheckout(context.Context, string, *schema.CompleteCheckoutRequest) (*schema.Checkout, error) {
	return stubCheckout("completed"), nil
}
func (stubA2ACheckout) CancelCheckout(context.Context, string) (*schema.Checkout, error) {
	return stubCheckout("canceled"), nil
}

func TestA2ASecurityHardening(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	h := NewHandlerFromHandlers(
		transport.Handlers{Checkout: stubA2ACheckout{}},
		WithVerifySignatures(signing.VerifyOptions{PublicKey: &priv.PublicKey}),
	)

	// 1. Bad signature returns 401 without echoing untrusted request ID, with nosniff.
	req := httptest.NewRequest(http.MethodPost, "https://shop.example/", bytes.NewBufferString(`{"jsonrpc":"2.0","id":"unauth-echo","method":"tasks/get","params":{"id":"t1"}}`))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401 (body=%s)", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "unauth-echo") {
		t.Fatalf("unauthenticated id echoed: %s", rec.Body.String())
	}
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatal("missing nosniff header")
	}

	// 2. Duplicate JSON key rejected by strict jsonv2 decoder.
	hOpen := NewHandlerFromHandlers(transport.Handlers{Checkout: stubA2ACheckout{}})
	reqDup := httptest.NewRequest(http.MethodPost, "https://shop.example/", bytes.NewBufferString(`{"jsonrpc":"2.0","id":1,"method":"tasks/get","method":"tasks/cancel","params":{"id":"t1"}}`))
	recDup := httptest.NewRecorder()
	hOpen.ServeHTTP(recDup, reqDup)
	if recDup.Code != http.StatusBadRequest {
		t.Fatalf("duplicate key status = %d, want 400 (body=%s)", recDup.Code, recDup.Body.String())
	}

	// 3. taskOwner includes linked identity subject.
	idCtx := identity.ContextWithIdentity(context.Background(), &identity.LinkedIdentity{
		Issuer:  "https://idp.example",
		Subject: "user_42",
	})
	reqID := httptest.NewRequest(http.MethodPost, "https://shop.example/", nil).WithContext(idCtx)
	if got := taskOwner(reqID, nil); got != "sub:https://idp.example|user_42" {
		t.Fatalf("taskOwner = %q, want sub:https://idp.example|user_42", got)
	}

	// 4. isAP2DataPart rejects explicit false/nil metadata.
	pFalse := Part{
		Kind:     PartKindData,
		Data:     map[string]json.RawMessage{"mandate_bundle": json.RawMessage(`{}`)},
		Metadata: map[string]any{AP2ExtensionURI: false},
	}
	if isAP2DataPart(pFalse, "mandate_bundle") {
		t.Fatal("expected explicit false AP2 extension metadata to be rejected")
	}
}

type staticMapTokenVerifier struct {
	tokens map[string]*identity.LinkedIdentity
}

func (v staticMapTokenVerifier) VerifyAccessToken(_ context.Context, token string) (*identity.LinkedIdentity, error) {
	id, ok := v.tokens[token]
	if !ok {
		return nil, identity.ErrInvalidToken
	}
	return id.Clone(), nil
}

func TestA2ATasksGetAndCancelEnforceOAuth2AuthAndOwner(t *testing.T) {
	alice := &identity.LinkedIdentity{
		Issuer:  "https://idp.example",
		Subject: "alice",
		Scopes:  []string{"dev.ucp.shopping.checkout:manage", "dev.ucp.shopping.checkout:read"},
	}
	bob := &identity.LinkedIdentity{
		Issuer:  "https://idp.example",
		Subject: "bob",
		Scopes:  []string{"dev.ucp.shopping.checkout:manage", "dev.ucp.shopping.checkout:read"},
	}
	verifier := staticMapTokenVerifier{
		tokens: map[string]*identity.LinkedIdentity{
			"tok_alice": alice,
			"tok_bob":   bob,
		},
	}

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name      string
		signed    bool
		withStore bool
	}{
		{name: "unsigned_with_taskstore", signed: false, withStore: true},
		{name: "signed_with_taskstore", signed: true, withStore: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opts := []ServerOption{
				WithTokenVerifier(verifier),
				WithRequireLinkedIdentity(),
				WithWrapperOptions(transport.WithRequireUCPAgent(false)),
			}
			if tc.withStore {
				opts = append(opts, WithTaskStore(NewMemoryTaskStore(32, nil)))
			}
			if tc.signed {
				opts = append(opts, WithVerifySignatures(signing.VerifyOptions{PublicKey: &priv.PublicKey}))
			}
			h := NewHandlerFromHandlers(transport.Handlers{Checkout: stubA2ACheckout{}}, opts...)

			sendRPC := func(bearer, body string) *httptest.ResponseRecorder {
				req := httptest.NewRequest(http.MethodPost, "https://shop.example/", bytes.NewBufferString(body))
				req.Header.Set("Content-Type", "application/json")
				if bearer != "" {
					req.Header.Set("Authorization", "Bearer "+bearer)
				}
				if tc.signed {
					if err := signing.SignRequest(req, signing.SignOptions{
						Signer: priv,
						KeyID:  "agent-k1",
					}); err != nil {
						t.Fatalf("SignRequest: %v", err)
					}
				}
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, req)
				return rec
			}

			// 1. Alice creates a checkout task.
			createBody := `{"jsonrpc":"2.0","id":1,"method":"message/send","params":{"message":{"kind":"message","role":"user","parts":[{"kind":"data","data":{"a2a.ucp.action":"create_checkout","a2a.ucp.checkout":{"currency":"USD","line_items":[{"item":{"id":"sku_1"},"quantity":1}]}}}]}}}`
			recCreate := sendRPC("tok_alice", createBody)
			var createResp RPCResponse
			if err := json.Unmarshal(recCreate.Body.Bytes(), &createResp); err != nil {
				t.Fatalf("unmarshal createResp: %v (body=%s)", err, recCreate.Body.String())
			}
			if createResp.Error != nil {
				t.Fatalf("create failed: %+v", createResp.Error)
			}
			var createdTask Task
			if err := json.Unmarshal(createResp.Result, &createdTask); err != nil {
				t.Fatalf("unmarshal createdTask: %v", err)
			}
			getBody := `{"jsonrpc":"2.0","id":2,"method":"tasks/get","params":{"id":"` + createdTask.ID + `"}}`

			// 2. Unauthenticated tasks/get must fail.
			recUnauth := sendRPC("", getBody)
			var unauthResp RPCResponse
			if err := json.Unmarshal(recUnauth.Body.Bytes(), &unauthResp); err != nil || unauthResp.Error == nil {
				t.Fatalf("expected error on unauthenticated tasks/get, got body=%s", recUnauth.Body.String())
			}

			// 3. Invalid Bearer token on tasks/get must fail.
			recInvalid := sendRPC("tok_bad", getBody)
			var invalidResp RPCResponse
			if err := json.Unmarshal(recInvalid.Body.Bytes(), &invalidResp); err != nil || invalidResp.Error == nil {
				t.Fatalf("expected error on invalid bearer tasks/get, got body=%s", recInvalid.Body.String())
			}

			// 4. Bob cannot read Alice's cached task.
			recBob := sendRPC("tok_bob", getBody)
			var bobResp RPCResponse
			if err := json.Unmarshal(recBob.Body.Bytes(), &bobResp); err != nil || bobResp.Error == nil {
				t.Fatalf("expected error on cross-user tasks/get, got body=%s", recBob.Body.String())
			}

			// 5. Alice can read her own cached task.
			recAlice := sendRPC("tok_alice", getBody)
			var aliceResp RPCResponse
			if err := json.Unmarshal(recAlice.Body.Bytes(), &aliceResp); err != nil {
				t.Fatalf("unmarshal aliceResp: %v (body=%s)", err, recAlice.Body.String())
			}
			if aliceResp.Error != nil {
				t.Fatalf("expected Alice tasks/get to succeed, got error %+v", aliceResp.Error)
			}

			// 6. tasks/cancel must also enforce OAuth2 auth and ownership.
			cancelBody := `{"jsonrpc":"2.0","id":3,"method":"tasks/cancel","params":{"id":"` + createdTask.ID + `"}}`
			for _, deny := range []struct {
				label  string
				bearer string
			}{
				{label: "unauthenticated", bearer: ""},
				{label: "invalid bearer", bearer: "tok_bad"},
				{label: "cross-user", bearer: "tok_bob"},
			} {
				recDeny := sendRPC(deny.bearer, cancelBody)
				var denyResp RPCResponse
				if err := json.Unmarshal(recDeny.Body.Bytes(), &denyResp); err != nil || denyResp.Error == nil {
					t.Fatalf("expected error on %s tasks/cancel, got body=%s", deny.label, recDeny.Body.String())
				}
			}

			// 7. Alice can cancel her own cached task.
			recAliceCancel := sendRPC("tok_alice", cancelBody)
			var aliceCancelResp RPCResponse
			if err := json.Unmarshal(recAliceCancel.Body.Bytes(), &aliceCancelResp); err != nil {
				t.Fatalf("unmarshal aliceCancelResp: %v (body=%s)", err, recAliceCancel.Body.String())
			}
			if aliceCancelResp.Error != nil {
				t.Fatalf("expected Alice tasks/cancel to succeed, got error %+v", aliceCancelResp.Error)
			}
		})
	}
}
