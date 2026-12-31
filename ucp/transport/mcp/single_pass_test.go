package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"ucp.abcubed3.dev/schema"
	"ucp.abcubed3.dev/telemetry"
	"ucp.abcubed3.dev/transport"
)

type mcpTelemetrySpy struct {
	telemetry.NopHook
	events []telemetry.TransportEvent
}

func (s *mcpTelemetrySpy) OnTransportCall(_ context.Context, ev telemetry.TransportEvent) {
	s.events = append(s.events, ev)
}

type mockMCPRT struct {
	contentType string
	sse         bool
	resultJSON  []byte
}

func (rt *mockMCPRT) RoundTrip(req *http.Request) (*http.Response, error) {
	var rawReq []byte
	if req.Body != nil {
		rawReq, _ = io.ReadAll(req.Body)
		_ = req.Body.Close()
	}
	var rpcReq struct {
		ID     json.RawMessage `json:"id"`
		Method string          `json:"method"`
	}
	_ = json.Unmarshal(rawReq, &rpcReq)

	switch rpcReq.Method {
	case MethodInitialize:
		respBody := fmt.Sprintf(
			`{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":%q,"capabilities":{"tools":{"listChanged":false}},"serverInfo":{"name":"test","version":"0.1.0"}}}`,
			string(rpcReq.ID), ProtocolVersion,
		)
		return &http.Response{
			StatusCode:    http.StatusOK,
			Header:        http.Header{"Content-Type": []string{"application/json"}},
			Body:          io.NopCloser(bytes.NewReader([]byte(respBody))),
			ContentLength: int64(len(respBody)),
			Request:       req,
		}, nil
	case MethodNotificationsInitialized:
		return &http.Response{
			StatusCode: http.StatusAccepted,
			Header:     http.Header{},
			Body:       io.NopCloser(bytes.NewReader(nil)),
			Request:    req,
		}, nil
	default:
		rpcJSON := fmt.Sprintf(`{"jsonrpc":"2.0","id":%s,"result":%s}`, string(rpcReq.ID), string(rt.resultJSON))
		ct := rt.contentType
		if ct == "" {
			ct = "application/json"
		}
		var body []byte
		if rt.sse {
			ct = "text/event-stream; charset=utf-8"
			body = []byte("event: message\ndata: " + rpcJSON + "\n\n")
		} else {
			body = []byte(rpcJSON)
		}
		return &http.Response{
			StatusCode:    http.StatusOK,
			Header:        http.Header{"Content-Type": []string{ct}},
			Body:          io.NopCloser(bytes.NewReader(body)),
			ContentLength: int64(len(body)),
			Request:       req,
		}, nil
	}
}

func makeToolResultJSON(t *testing.T, payload []byte, omitDuplicateText, isError bool) []byte {
	t.Helper()
	type textItem struct {
		Type string `json:"type"`
		Text string `json:"text"`
	}
	res := struct {
		Content           []textItem      `json:"content,omitempty"`
		StructuredContent json.RawMessage `json:"structuredContent,omitempty"`
		IsError           bool            `json:"isError,omitempty"`
	}{
		StructuredContent: json.RawMessage(payload),
		IsError:           isError,
	}
	if !omitDuplicateText {
		res.Content = []textItem{{Type: "text", Text: string(payload)}}
	}
	raw, err := json.Marshal(res)
	if err != nil {
		t.Fatalf("marshal tool result: %v", err)
	}
	return raw
}

func TestMCPHotPathSkipsRoundTripClassifyAndMarshal(t *testing.T) {
	prevClassify := onRoundTripDeclineClassify
	prevMarshal := onExtractMarshalFallback
	t.Cleanup(func() {
		onRoundTripDeclineClassify = prevClassify
		onExtractMarshalFallback = prevMarshal
	})

	catalogPayload := []byte(`{"items":[{"id":"item_1","title":"Shoe","price":{"amount":5000,"currency":"USD"}}],"total":1}`)
	checkoutPayload := []byte(`{"id":"chk_1","status":"completed","currency":"USD","line_items":[],"totals":[],"continue_url":"https://merchant.example/c"}`)

	modes := []struct {
		name              string
		omitDuplicateText bool
		sse               bool
	}{
		{name: "JSON_DefaultDualContent", omitDuplicateText: false, sse: false},
		{name: "JSON_OmitDuplicateText", omitDuplicateText: true, sse: false},
		{name: "SSE_DefaultDualContent", omitDuplicateText: false, sse: true},
		{name: "SSE_OmitDuplicateText", omitDuplicateText: true, sse: true},
	}

	for _, mode := range modes {
		t.Run(mode.name, func(t *testing.T) {
			rt := &mockMCPRT{
				sse:        mode.sse,
				resultJSON: makeToolResultJSON(t, catalogPayload, mode.omitDuplicateText, false),
			}
			cli, err := NewClient(
				"https://merchant.example/mcp",
				WithAllowPrivateNetworks(true),
				WithHTTPClient(&http.Client{Transport: rt}),
			)
			if err != nil {
				t.Fatalf("NewClient: %v", err)
			}
			if _, err := cli.Initialize(t.Context()); err != nil {
				t.Fatalf("Initialize: %v", err)
			}

			// Now arm regression hooks for tool calls.
			onRoundTripDeclineClassify = func() {
				t.Fatalf("classifyMCPDeclineResponseWithOptions must not run in RoundTrip during tool calls (%s)", mode.name)
			}
			onExtractMarshalFallback = func() {
				t.Fatalf("json.Marshal fallback must not run in extractSDKToolPayload during tool calls (%s)", mode.name)
			}

			cat, err := cli.SearchCatalogPage(t.Context(), &schema.CatalogSearchRequest{Query: "shoe"})
			if err != nil {
				t.Fatalf("SearchCatalogPage: %v", err)
			}
			if len(cat.Items) != 1 || cat.Items[0].ID != "item_1" {
				t.Fatalf("unexpected catalog result: %+v", cat)
			}

			rt.resultJSON = makeToolResultJSON(t, checkoutPayload, mode.omitDuplicateText, false)
			chk, err := cli.CompleteCheckout(t.Context(), "chk_1", &schema.CompleteCheckoutRequest{})
			if err != nil {
				t.Fatalf("CompleteCheckout: %v", err)
			}
			if chk.ID != "chk_1" {
				t.Fatalf("chk.ID = %q, want chk_1", chk.ID)
			}

			onRoundTripDeclineClassify = nil
			onExtractMarshalFallback = nil
		})
	}
}

func TestMCPSinglePassOutcomesAndTelemetry(t *testing.T) {
	declinePayload := []byte(`{"code":"payment_declined","severity":"recoverable","message":"Card for alice@example.com declined","continue_url":"https://merchant.example/retry"}`)

	for _, tc := range []struct {
		name              string
		omitDuplicateText bool
		sse               bool
		isError           bool
	}{
		{name: "200Recoverable_DefaultJSON", omitDuplicateText: false, sse: false, isError: false},
		{name: "200Recoverable_OmitTextJSON", omitDuplicateText: true, sse: false, isError: false},
		{name: "200Recoverable_OmitTextSSE", omitDuplicateText: true, sse: true, isError: false},
		{name: "IsErrorRecoverable_DefaultJSON", omitDuplicateText: false, sse: false, isError: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			spy := &mcpTelemetrySpy{}
			rt := &mockMCPRT{
				sse:        tc.sse,
				resultJSON: makeToolResultJSON(t, declinePayload, tc.omitDuplicateText, tc.isError),
			}
			cli, err := NewClient(
				"https://merchant.example/mcp",
				WithAllowPrivateNetworks(true),
				WithHTTPClient(&http.Client{Transport: rt}),
				WithTelemetryHook(spy),
			)
			if err != nil {
				t.Fatalf("NewClient: %v", err)
			}
			if _, err := cli.Initialize(t.Context()); err != nil {
				t.Fatalf("Initialize: %v", err)
			}
			spy.events = nil

			_, err = cli.CompleteCheckout(t.Context(), "chk_1", &schema.CompleteCheckoutRequest{})
			if !errors.Is(err, transport.ErrRecoverableDecline) {
				t.Fatalf("err = %v, want ErrRecoverableDecline", err)
			}
			if strings.Contains(err.Error(), "alice@example.com") {
				t.Fatalf("PII leaked in MCP RecoverableError: %q", err.Error())
			}
			if len(spy.events) != 1 {
				t.Fatalf("events = %d, want 1", len(spy.events))
			}
			ev := spy.events[0]
			if ev.StatusCode != http.StatusOK || !ev.RecoverableDecline || ev.DeclineCode != "payment_declined" || ev.Err != nil {
				t.Fatalf("unexpected MCP decline telemetry: %+v", ev)
			}
		})
	}

	t.Run("IsErrorNonRecoverable", func(t *testing.T) {
		spy := &mcpTelemetrySpy{}
		rt := &mockMCPRT{
			resultJSON: []byte(`{"content":[{"type":"text","text":"tool failed"}],"isError":true}`),
		}
		cli, err := NewClient(
			"https://merchant.example/mcp",
			WithAllowPrivateNetworks(true),
			WithHTTPClient(&http.Client{Transport: rt}),
			WithTelemetryHook(spy),
		)
		if err != nil {
			t.Fatalf("NewClient: %v", err)
		}
		if _, err := cli.Initialize(t.Context()); err != nil {
			t.Fatalf("Initialize: %v", err)
		}
		spy.events = nil

		_, err = cli.GetCheckout(t.Context(), "chk_1")
		if !errors.Is(err, transport.ErrInvalidRequest) {
			t.Fatalf("err = %v, want ErrInvalidRequest", err)
		}
		if len(spy.events) != 1 || spy.events[0].Err == nil || spy.events[0].StatusCode != http.StatusBadRequest {
			t.Fatalf("unexpected IsError telemetry: %+v", spy.events)
		}
	})

	t.Run("InvalidContinueURLRecordedInOuterSpan", func(t *testing.T) {
		spy := &mcpTelemetrySpy{}
		badChk := []byte(`{"id":"chk_1","status":"incomplete","currency":"USD","line_items":[],"totals":[],"continue_url":"http://evil.example/c"}`)
		rt := &mockMCPRT{
			resultJSON: makeToolResultJSON(t, badChk, true, false),
		}
		cli, err := NewClient(
			"https://merchant.example/mcp",
			WithAllowPrivateNetworks(true),
			WithHTTPClient(&http.Client{Transport: rt}),
			WithTelemetryHook(spy),
		)
		if err != nil {
			t.Fatalf("NewClient: %v", err)
		}
		if _, err := cli.Initialize(t.Context()); err != nil {
			t.Fatalf("Initialize: %v", err)
		}
		spy.events = nil

		_, err = cli.GetCheckout(t.Context(), "chk_1")
		if !errors.Is(err, transport.ErrInvalidContinueURL) {
			t.Fatalf("err = %v, want ErrInvalidContinueURL", err)
		}
		if len(spy.events) != 1 || !errors.Is(spy.events[0].Err, transport.ErrInvalidContinueURL) {
			t.Fatalf("expected ErrInvalidContinueURL in outer span telemetry, got %+v", spy.events)
		}
	})

	t.Run("ExtractPayloadMarshalFallbackOnlyWhenNoRawBytes", func(t *testing.T) {
		called := false
		prev := onExtractMarshalFallback
		onExtractMarshalFallback = func() { called = true }
		t.Cleanup(func() { onExtractMarshalFallback = prev })

		got := extractSDKToolPayload(&sdkmcp.CallToolResult{
			StructuredContent: map[string]any{"id": "chk_1"},
		})
		if !called || !bytes.Contains(got, []byte(`"chk_1"`)) {
			t.Fatalf("expected marshal fallback, called=%v got=%s", called, got)
		}
	})
}

func TestMCPHotPathNoDoubleParseRegression(t *testing.T) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "client.go", nil, 0)
	if err != nil {
		t.Fatalf("ParseFile(client.go): %v", err)
	}
	forbidden := map[string]bool{
		"DecodeJSONOrRecoverableWithOptions": true,
		"DecodeCheckoutResponseWithOptions":  true,
	}
	ast.Inspect(file, func(n ast.Node) bool {
		sel, ok := n.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		if forbidden[sel.Sel.Name] {
			t.Errorf("ucp/transport/mcp/client.go must not call %s on the MCP client hot path (line %d)", sel.Sel.Name, fset.Position(sel.Pos()).Line)
		}
		return true
	})
}

type chunkedReadCloser struct {
	data      []byte
	chunkSize int
	closed    atomic.Bool
}

func (c *chunkedReadCloser) Read(p []byte) (int, error) {
	if len(c.data) == 0 {
		return 0, io.EOF
	}
	n := min(len(p), len(c.data))
	if c.chunkSize > 0 && n > c.chunkSize {
		n = c.chunkSize
	}
	copy(p[:n], c.data[:n])
	c.data = c.data[n:]
	if len(c.data) == 0 {
		return n, io.EOF
	}
	return n, nil
}

func (c *chunkedReadCloser) Close() error {
	c.closed.Store(true)
	return nil
}

type trailingEOFSSEMCPRT struct {
	resultJSON []byte
}

func (rt *trailingEOFSSEMCPRT) RoundTrip(req *http.Request) (*http.Response, error) {
	var rawReq []byte
	if req.Body != nil {
		rawReq, _ = io.ReadAll(req.Body)
		_ = req.Body.Close()
	}
	var rpcReq struct {
		ID     json.RawMessage `json:"id"`
		Method string          `json:"method"`
	}
	_ = json.Unmarshal(rawReq, &rpcReq)

	switch rpcReq.Method {
	case MethodInitialize:
		respBody := fmt.Sprintf(
			`{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":%q,"capabilities":{"tools":{"listChanged":false}},"serverInfo":{"name":"test","version":"0.1.0"}}}`,
			string(rpcReq.ID), ProtocolVersion,
		)
		return &http.Response{
			StatusCode:    http.StatusOK,
			Header:        http.Header{"Content-Type": []string{"application/json"}},
			Body:          io.NopCloser(bytes.NewReader([]byte(respBody))),
			ContentLength: int64(len(respBody)),
			Request:       req,
		}, nil
	case MethodNotificationsInitialized:
		return &http.Response{
			StatusCode: http.StatusAccepted,
			Header:     http.Header{},
			Body:       io.NopCloser(bytes.NewReader(nil)),
			Request:    req,
		}, nil
	default:
		rpcJSON := fmt.Sprintf(`{"jsonrpc":"2.0","id":%s,"result":%s}`, string(rpcReq.ID), string(rt.resultJSON))
		// Intentionally omit the trailing blank line so extraction must flush on io.EOF.
		body := []byte("event: message\r\ndata: " + rpcJSON)
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"text/event-stream; charset=utf-8"}},
			Body:       &chunkedReadCloser{data: body, chunkSize: 7},
			Request:    req,
		}, nil
	}
}

func TestMCPPostSSETrailingEOFFlushSkipsMarshalFallback(t *testing.T) {
	prevMarshal := onExtractMarshalFallback
	t.Cleanup(func() { onExtractMarshalFallback = prevMarshal })

	checkoutPayload := []byte(`{"id":"chk_eof_1","status":"completed","currency":"USD","line_items":[],"totals":[]}`)
	rt := &trailingEOFSSEMCPRT{
		resultJSON: makeToolResultJSON(t, checkoutPayload, true, false),
	}
	cli, err := NewClient(
		"https://merchant.example/mcp",
		WithAllowPrivateNetworks(true),
		WithHTTPClient(&http.Client{Transport: rt}),
	)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	if _, err := cli.Initialize(t.Context()); err != nil {
		t.Fatalf("Initialize: %v", err)
	}

	onExtractMarshalFallback = func() {
		t.Fatal("json.Marshal fallback must not run for POST SSE flushed at io.EOF")
	}

	chk, err := cli.GetCheckout(t.Context(), "chk_eof_1")
	if err != nil {
		t.Fatalf("GetCheckout: %v", err)
	}
	if chk.ID != "chk_eof_1" {
		t.Fatalf("chk.ID = %q, want chk_eof_1", chk.ID)
	}
}

func TestSSEStructuredContentParserBoundsFrameMemory(t *testing.T) {
	const limit int64 = 128
	var extracted [][]byte
	p := newSSEStructuredContentParser(limit, func(raw []byte) {
		extracted = append(extracted, raw)
	})

	// Oversized data frame (> limit) should be skipped without exceeding the frame cap.
	oversized := "data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"structuredContent\":{\"pad\":\"" + strings.Repeat("x", 256) + "\"}}}\n\n"
	// Oversized comment line followed by a valid small data frame in the next event.
	hugeComment := ": " + strings.Repeat("c", 512) + "\n"
	valid := "data: {\"jsonrpc\":\"2.0\",\"id\":2,\r\ndata: \"result\":{\"structuredContent\":{\"ok\":true}}}\r\n"

	stream := []byte(oversized + hugeComment + valid)
	for i := 0; i < len(stream); i += 5 {
		p.Write(stream[i:min(i+5, len(stream))])
		if int64(len(p.dataBuf)) > limit {
			t.Fatalf("dataBuf grew to %d > limit %d", len(p.dataBuf), limit)
		}
		if int64(len(p.lineBuf)) > limit+int64(len("data: "))+1 {
			t.Fatalf("lineBuf grew to %d > maxLineBytes", len(p.lineBuf))
		}
	}
	p.Flush()

	if len(extracted) != 1 || string(extracted[0]) != `{"ok":true}` {
		t.Fatalf("extracted = %q, want [{\"ok\":true}]", extracted)
	}
}

type lateHeaderSSERT struct {
	delay time.Duration
	body  *chunkedReadCloser
}

func (rt *lateHeaderSSERT) RoundTrip(req *http.Request) (*http.Response, error) {
	time.Sleep(rt.delay)
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": []string{"text/event-stream"}},
		Body:       rt.body,
		Request:    req,
	}, nil
}

func TestMCPRoundTripperClosesBodyWhenHeaderTimerFiresBeforeStop(t *testing.T) {
	body := &chunkedReadCloser{data: []byte("data: {}\n\n")}
	cfg := &transport.HTTPClientConfig{
		AllowPrivateNetworks: true,
		RequestTimeout:       20 * time.Millisecond,
	}
	cfg.Normalize()
	rt := &ucpMCPRoundTripper{
		cfg:  cfg,
		base: &http.Client{Transport: &lateHeaderSSERT{delay: 60 * time.Millisecond, body: body}},
	}

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://merchant.example/mcp", nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	resp, err := rt.RoundTrip(req)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("RoundTrip err = %v (resp=%v), want context.DeadlineExceeded", err, resp)
	}
	if !body.closed.Load() {
		t.Fatal("expected resp.Body to be closed when header timer fired before Stop")
	}
}
