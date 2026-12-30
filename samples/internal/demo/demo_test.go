package demo

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestEventBusPublishAndHistory(t *testing.T) {
	t.Parallel()
	bus := NewEventBus(2)
	bus.Publish(ProtocolEvent{From: "a", To: "b", Summary: "first"})
	bus.Publish(ProtocolEvent{From: "b", To: "c", Summary: "second"})
	bus.Publish(ProtocolEvent{From: "c", To: "d", Summary: "third"})

	hist := bus.History()
	if len(hist) != 2 {
		t.Fatalf("expected ring buffer cap 2, got %d", len(hist))
	}
	if hist[0].Summary != "second" || hist[1].Summary != "third" {
		t.Fatalf("unexpected history order: %+v", hist)
	}
	if hist[0].ID >= hist[1].ID {
		t.Fatalf("expected strictly increasing IDs, got %d and %d", hist[0].ID, hist[1].ID)
	}
}

func TestWithCORSPreflight(t *testing.T) {
	t.Parallel()
	h := WithCORS(DefaultAllowedOrigins, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodOptions, "/api/chat", nil)
	req.Header.Set("Origin", "https://ap2.abcubed3.dev")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusNoContent {
		t.Fatalf("expected 204 preflight, got %d", rec.Code)
	}
	if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "https://ap2.abcubed3.dev" {
		t.Fatalf("unexpected allow-origin header: %q", got)
	}

	req2 := httptest.NewRequest(http.MethodGet, "/api/state", nil)
	req2.Header.Set("Origin", "https://evil.example")
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	if got := rec2.Header().Get("Access-Control-Allow-Origin"); got != "" {
		t.Fatalf("expected no CORS header for disallowed origin, got %q", got)
	}
}

func TestResolveListenAddr(t *testing.T) {
	t.Setenv("PORT", "9099")
	if got := ResolveListenAddr("127.0.0.1:8091", "127.0.0.1:8091"); got != ":9099" {
		t.Fatalf("expected :9099 from PORT, got %q", got)
	}
	if got := ResolveListenAddr("127.0.0.1:7777", "127.0.0.1:8091"); got != "127.0.0.1:7777" {
		t.Fatalf("expected explicit flag addr to win, got %q", got)
	}
}

func TestFormatUSD(t *testing.T) {
	t.Parallel()
	if got := FormatUSD(14500); got != "$145.00" {
		t.Fatalf("FormatUSD(14500) = %q", got)
	}
	if got := FormatUSD(-250); got != "-$2.50" {
		t.Fatalf("FormatUSD(-250) = %q", got)
	}
}

func TestEventBusListenerAndReset(t *testing.T) {
	t.Parallel()
	bus := NewEventBus(8)
	var got []string
	unsub := bus.AddListener(func(ev ProtocolEvent) {
		got = append(got, ev.Kind)
	})
	bus.Publish(ProtocolEvent{Kind: "hello"})
	bus.Reset()
	unsub()
	bus.Publish(ProtocolEvent{Kind: "after-unsub"})

	if len(got) != 2 || got[0] != "hello" || got[1] != "reset" {
		t.Fatalf("unexpected listener events: %+v", got)
	}
}

func TestInMemRouterRoundTrip(t *testing.T) {
	t.Parallel()
	rt := NewInMemRouter()
	mux := http.NewServeMux()
	mux.HandleFunc("POST /echo", func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		w.Header().Set("X-Echo-URI", r.RequestURI)
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write(b)
	})
	if err := rt.Register("http://127.0.0.1:18001", mux); err != nil {
		t.Fatalf("Register: %v", err)
	}

	client := &http.Client{Transport: rt}
	resp, err := client.Post("http://127.0.0.1:18001/echo?x=1", "text/plain", strings.NewReader("hi"))
	if err != nil {
		t.Fatalf("Post: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusCreated || string(body) != "hi" || resp.Header.Get("X-Echo-URI") != "/echo?x=1" {
		t.Fatalf("unexpected response: status=%d body=%q uri=%q", resp.StatusCode, body, resp.Header.Get("X-Echo-URI"))
	}
}
