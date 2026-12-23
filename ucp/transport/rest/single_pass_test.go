package rest_test

import (
	"context"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"strings"
	"testing"

	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/telemetry"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport/rest"
)

type restTelemetrySpy struct {
	telemetry.NopHook
	events []telemetry.TransportEvent
}

func (s *restTelemetrySpy) OnTransportCall(_ context.Context, ev telemetry.TransportEvent) {
	s.events = append(s.events, ev)
}

func TestRESTSinglePassTelemetryAndErrors(t *testing.T) {
	t.Run("200RecoverableDeclineTelemetryAndPIIScrubbing", func(t *testing.T) {
		spy := &restTelemetrySpy{}
		body := []byte(`{"code":"insufficient_funds","severity":"recoverable","message":"Card for bob@example.com https://user:secret@bank.example/auth declined","continue_url":"https://merchant.example/continue"}`)
		cli, err := rest.NewClient(
			"https://merchant.example/ucp",
			rest.WithAllowPrivateNetworks(true),
			rest.WithHTTPClient(&http.Client{Transport: &staticRoundTripper{body: body}}),
			rest.WithTelemetryHook(spy),
		)
		if err != nil {
			t.Fatalf("NewClient: %v", err)
		}
		_, err = cli.CompleteCheckout(t.Context(), "chk_1", &schema.CompleteCheckoutRequest{})
		if !errors.Is(err, transport.ErrRecoverableDecline) {
			t.Fatalf("err = %v, want ErrRecoverableDecline", err)
		}
		if strings.Contains(err.Error(), "bob@example.com") || strings.Contains(err.Error(), "user:secret") {
			t.Fatalf("PII leaked in REST RecoverableError: %q", err.Error())
		}
		if len(spy.events) != 1 {
			t.Fatalf("events = %d, want 1", len(spy.events))
		}
		ev := spy.events[0]
		if ev.StatusCode != http.StatusOK || !ev.RecoverableDecline || ev.DeclineCode != "insufficient_funds" || ev.Err != nil {
			t.Fatalf("unexpected REST telemetry event: %+v", ev)
		}
	})

	t.Run("InvalidContinueURLRecordedInTelemetry", func(t *testing.T) {
		spy := &restTelemetrySpy{}
		body := []byte(`{"id":"chk_1","status":"incomplete","currency":"USD","line_items":[],"totals":[],"continue_url":"http://insecure.example/c"}`)
		cli, err := rest.NewClient(
			"https://merchant.example/ucp",
			rest.WithAllowPrivateNetworks(true),
			rest.WithHTTPClient(&http.Client{Transport: &staticRoundTripper{body: body}}),
			rest.WithTelemetryHook(spy),
		)
		if err != nil {
			t.Fatalf("NewClient: %v", err)
		}
		_, err = cli.GetCheckout(t.Context(), "chk_1")
		if !errors.Is(err, transport.ErrInvalidContinueURL) {
			t.Fatalf("err = %v, want ErrInvalidContinueURL", err)
		}
		if len(spy.events) != 1 || !errors.Is(spy.events[0].Err, transport.ErrInvalidContinueURL) {
			t.Fatalf("expected ErrInvalidContinueURL in telemetry, got %+v", spy.events)
		}
	})
}

func TestRESTHotPathNoDoubleParseRegression(t *testing.T) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "client.go", nil, 0)
	if err != nil {
		t.Fatalf("ParseFile(client.go): %v", err)
	}
	forbidden := map[string]bool{
		"DoHTTPWithRetry":                      true,
		"TryDecodeRecoverableErrorWithOptions": true,
		"DecodeJSONOrRecoverableWithOptions":   true,
		"DecodeCheckoutResponseWithOptions":    true,
	}
	ast.Inspect(file, func(n ast.Node) bool {
		sel, ok := n.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		if forbidden[sel.Sel.Name] {
			t.Errorf("ucp/transport/rest/client.go must not call %s on the REST client hot path (line %d)", sel.Sel.Name, fset.Position(sel.Pos()).Line)
		}
		return true
	})
}
