package transport

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/telemetry"
)

type transportEventSpy struct {
	telemetry.NopHook
	events []telemetry.TransportEvent
}

func (s *transportEventSpy) OnTransportCall(_ context.Context, ev telemetry.TransportEvent) {
	s.events = append(s.events, ev)
}

type staticRespRT struct {
	status int
	body   []byte
}

func (rt *staticRespRT) RoundTrip(req *http.Request) (*http.Response, error) {
	return &http.Response{
		StatusCode:    rt.status,
		Header:        http.Header{"Content-Type": []string{"application/json"}},
		Body:          io.NopCloser(bytes.NewReader(rt.body)),
		ContentLength: int64(len(rt.body)),
		Request:       req,
	}, nil
}

func TestSinglePassHotPathSkipsTryDecodeRecoverable(t *testing.T) {
	prev := onTryDecodeRecoverable
	onTryDecodeRecoverable = func() {
		t.Fatalf("TryDecodeRecoverableErrorWithOptions must not be called on 2xx single-pass hot path")
	}
	t.Cleanup(func() { onTryDecodeRecoverable = prev })

	catalogBody := []byte(`{"items":[{"id":"item_1","title":"Shoe","price":{"amount":5000,"currency":"USD"}}],"total":1}`)
	checkoutBody := []byte(`{"id":"chk_1","status":"completed","currency":"USD","line_items":[],"totals":[],"continue_url":"https://merchant.example/c"}`)
	declineBody := []byte(`{"code":"card_declined","severity":"recoverable","message":"Declined for alice@example.com 415-555-0199","continue_url":"https://merchant.example/retry"}`)

	t.Run("DoHTTPAndDecodeWithRetry_Catalog", func(t *testing.T) {
		spy := &transportEventSpy{}
		cfg := HTTPClientConfig{
			AllowPrivateNetworks: true,
			HTTPClient:           &http.Client{Transport: &staticRespRT{status: http.StatusOK, body: catalogBody}},
			TelemetryHook:        spy,
		}
		cfg.Normalize()

		resp, err := DoHTTPAndDecodeWithRetry[schema.CatalogSearchResponse](t.Context(), &cfg, TransportREST, OpSearchCatalog, func(ctx context.Context) (*http.Request, error) {
			return http.NewRequestWithContext(ctx, http.MethodPost, "https://merchant.example/catalog/search", nil)
		})
		if err != nil {
			t.Fatalf("DoHTTPAndDecodeWithRetry: %v", err)
		}
		if len(resp.Items) != 1 || resp.Items[0].ID != "item_1" {
			t.Fatalf("unexpected catalog response: %+v", resp)
		}
		if len(spy.events) != 1 || spy.events[0].StatusCode != http.StatusOK || spy.events[0].RecoverableDecline || spy.events[0].Err != nil {
			t.Fatalf("unexpected telemetry event: %+v", spy.events)
		}
	})

	t.Run("DoHTTPAndDecodeCheckoutWithRetry_Checkout", func(t *testing.T) {
		spy := &transportEventSpy{}
		cfg := HTTPClientConfig{
			AllowPrivateNetworks: true,
			HTTPClient:           &http.Client{Transport: &staticRespRT{status: http.StatusOK, body: checkoutBody}},
			TelemetryHook:        spy,
		}
		cfg.Normalize()

		chk, err := DoHTTPAndDecodeCheckoutWithRetry(t.Context(), &cfg, TransportREST, OpCompleteCheckout, func(ctx context.Context) (*http.Request, error) {
			return http.NewRequestWithContext(ctx, http.MethodPost, "https://merchant.example/checkout-sessions/chk_1/complete", nil)
		})
		if err != nil {
			t.Fatalf("DoHTTPAndDecodeCheckoutWithRetry: %v", err)
		}
		if chk.ID != "chk_1" {
			t.Fatalf("chk.ID = %q, want chk_1", chk.ID)
		}
		if len(spy.events) != 1 || spy.events[0].StatusCode != http.StatusOK || spy.events[0].RecoverableDecline || spy.events[0].Err != nil {
			t.Fatalf("unexpected telemetry event: %+v", spy.events)
		}
	})

	t.Run("DoHTTPAndDecodeCheckoutWithRetry_RecoverableDecline_PIIAndTelemetry", func(t *testing.T) {
		spy := &transportEventSpy{}
		cfg := HTTPClientConfig{
			AllowPrivateNetworks: true,
			HTTPClient:           &http.Client{Transport: &staticRespRT{status: http.StatusOK, body: declineBody}},
			TelemetryHook:        spy,
		}
		cfg.Normalize()

		_, err := DoHTTPAndDecodeCheckoutWithRetry(t.Context(), &cfg, TransportREST, OpCompleteCheckout, func(ctx context.Context) (*http.Request, error) {
			return http.NewRequestWithContext(ctx, http.MethodPost, "https://merchant.example/checkout-sessions/chk_1/complete", nil)
		})
		if !errors.Is(err, ErrRecoverableDecline) {
			t.Fatalf("err = %v, want ErrRecoverableDecline", err)
		}
		if strings.Contains(err.Error(), "alice@example.com") || strings.Contains(err.Error(), "415-555-0199") {
			t.Fatalf("PII leaked in RecoverableError.Error(): %q", err.Error())
		}
		if len(spy.events) != 1 || !spy.events[0].RecoverableDecline || spy.events[0].DeclineCode != "card_declined" || spy.events[0].Err != nil {
			t.Fatalf("unexpected decline telemetry event: %+v", spy.events)
		}
	})

	t.Run("DecodeHelpersDirect_SinglePass", func(t *testing.T) {
		if _, err := DecodeJSONOrRecoverableWithOptions[schema.CatalogSearchResponse](catalogBody, discovery.URLValidationOptions{}); err != nil {
			t.Fatalf("DecodeJSONOrRecoverableWithOptions: %v", err)
		}
		if _, err := DecodeCheckoutResponseWithOptions(checkoutBody, discovery.URLValidationOptions{}); err != nil {
			t.Fatalf("DecodeCheckoutResponseWithOptions: %v", err)
		}
	})
}

func TestDecodeSinglePassEdgeCases(t *testing.T) {
	t.Run("IDWithCodeAndSeverityIsNotRecoverableError", func(t *testing.T) {
		// Checkout has an ID field.
		chkRaw := []byte(`{"id":"chk_1","code":"promo","severity":"recoverable","status":"incomplete","currency":"USD","line_items":[],"totals":[]}`)
		chk, rec, err := DecodeCheckoutSinglePassWithOptions(chkRaw, discovery.URLValidationOptions{})
		if err != nil || rec != nil || chk == nil || chk.ID != "chk_1" {
			t.Fatalf("got (%+v, %+v, %v), want checkout chk_1", chk, rec, err)
		}

		// CatalogSearchResponse has no ID struct field, so "id" lands in Extensions.
		catRaw := []byte(`{"id":"not_decline","code":"promo","severity":"recoverable","items":[],"total":0}`)
		cat, rec, err := DecodeSinglePassWithOptions[schema.CatalogSearchResponse](catRaw, discovery.URLValidationOptions{})
		if err != nil || rec != nil || cat == nil {
			t.Fatalf("got (%+v, %+v, %v), want catalog response", cat, rec, err)
		}
	})

	t.Run("InvalidContinueURLRejected", func(t *testing.T) {
		badRec := []byte(`{"code":"declined","severity":"recoverable","message":"bad","continue_url":"http://127.0.0.1/retry"}`)
		if _, _, err := DecodeCheckoutSinglePassWithOptions(badRec, discovery.URLValidationOptions{}); !errors.Is(err, ErrInvalidContinueURL) {
			t.Fatalf("err = %v, want ErrInvalidContinueURL", err)
		}
		if _, rec, err := DecodeCheckoutSinglePassWithOptions(badRec, discovery.URLValidationOptions{AllowInsecureLoopback: true}); err != nil || rec == nil || rec.Code != "declined" {
			t.Fatalf("loopback allowed got (%+v, %v), want recoverable declined", rec, err)
		}

		badChk := []byte(`{"id":"chk_1","status":"incomplete","currency":"USD","line_items":[],"totals":[],"continue_url":"http://evil.example/c"}`)
		if _, _, err := DecodeCheckoutSinglePassWithOptions(badChk, discovery.URLValidationOptions{}); !errors.Is(err, ErrInvalidContinueURL) {
			t.Fatalf("checkout bad continue_url err = %v, want ErrInvalidContinueURL", err)
		}
	})

	t.Run("NonObjectAndMalformedJSON", func(t *testing.T) {
		for _, raw := range [][]byte{[]byte(`[]`), []byte(`"str"`), []byte(`{`)} {
			if _, _, err := DecodeSinglePassWithOptions[schema.CatalogSearchResponse](raw, discovery.URLValidationOptions{}); !errors.Is(err, ErrInvalidRequest) {
				t.Fatalf("raw=%s err = %v, want ErrInvalidRequest", raw, err)
			}
			if _, _, err := DecodeCheckoutSinglePassWithOptions(raw, discovery.URLValidationOptions{}); !errors.Is(err, ErrInvalidRequest) {
				t.Fatalf("checkout raw=%s err = %v, want ErrInvalidRequest", raw, err)
			}
		}
	})

	t.Run("RecoverableErrorExtensionTypeCollisionFallback", func(t *testing.T) {
		// "items" is []CatalogItem on CatalogSearchResponse, but a string here on a RecoverableError.
		raw := []byte(`{"code":"declined","severity":"recoverable","message":"contact user@example.com","items":"not-an-array"}`)
		out, rec, err := DecodeSinglePassWithOptions[schema.CatalogSearchResponse](raw, discovery.URLValidationOptions{})
		if err != nil || out != nil || rec == nil || rec.Code != "declined" {
			t.Fatalf("got (%+v, %+v, %v), want recoverable error", out, rec, err)
		}
		if strings.Contains(rec.Error(), "user@example.com") {
			t.Fatalf("PII leaked: %q", rec.Error())
		}
	})

	t.Run("NonSchemaCustomTypeFallback", func(t *testing.T) {
		type customResp struct {
			Name string `json:"name"`
		}
		out, rec, err := DecodeSinglePassWithOptions[customResp]([]byte(`{"name":"ok"}`), discovery.URLValidationOptions{})
		if err != nil || rec != nil || out == nil || out.Name != "ok" {
			t.Fatalf("got (%+v, %+v, %v), want customResp{Name:ok}", out, rec, err)
		}
		_, rec, err = DecodeSinglePassWithOptions[customResp]([]byte(`{"code":"declined","severity":"recoverable","message":"nope"}`), discovery.URLValidationOptions{})
		if err != nil || rec == nil || rec.Code != "declined" {
			t.Fatalf("custom decline got (%+v, %v), want declined", rec, err)
		}
	})

	t.Run("NonStringProbeFieldsDoNotTriggerDecline", func(t *testing.T) {
		raw := []byte(`{"code":123,"severity":"recoverable","items":[],"total":0}`)
		out, rec, err := DecodeSinglePassWithOptions[schema.CatalogSearchResponse](raw, discovery.URLValidationOptions{})
		if err != nil || rec != nil || out == nil {
			t.Fatalf("got (%+v, %+v, %v), want catalog response", out, rec, err)
		}
		// Verify json.RawMessage preserved.
		if !json.Valid(out.Extensions["code"]) {
			t.Fatalf("expected valid extension raw json, got %q", out.Extensions["code"])
		}
	})
}
