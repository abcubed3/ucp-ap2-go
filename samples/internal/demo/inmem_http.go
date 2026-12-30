package demo

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
)

// InMemRouter implements http.RoundTripper by dispatching requests directly to
// registered http.Handlers via httptest.ResponseRecorder without opening any
// TCP sockets. It works identically on native Go and js/wasm targets.
type InMemRouter struct {
	mu       sync.RWMutex
	handlers map[string]http.Handler
}

// NewInMemRouter constructs an empty InMemRouter.
func NewInMemRouter() *InMemRouter {
	return &InMemRouter{
		handlers: make(map[string]http.Handler),
	}
}

// Register binds baseURL's host (for example, "127.0.0.1:18001") to h.
func (rt *InMemRouter) Register(baseURL string, h http.Handler) error {
	u, err := url.Parse(baseURL)
	if err != nil {
		return fmt.Errorf("inmem register %q: %w", baseURL, err)
	}
	if u.Host == "" {
		return fmt.Errorf("inmem register %q: missing host", baseURL)
	}
	rt.mu.Lock()
	rt.handlers[u.Host] = h
	rt.mu.Unlock()
	return nil
}

// RoundTrip dispatches req directly to the matching registered http.Handler.
func (rt *InMemRouter) RoundTrip(req *http.Request) (*http.Response, error) {
	if req == nil || req.URL == nil {
		return nil, fmt.Errorf("inmem: nil request or URL")
	}
	rt.mu.RLock()
	h, ok := rt.handlers[req.URL.Host]
	rt.mu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("inmem: no handler registered for host %q", req.URL.Host)
	}

	cloned := req.Clone(req.Context())
	if req.Body != nil {
		bodyBytes, err := io.ReadAll(req.Body)
		_ = req.Body.Close()
		if err != nil {
			return nil, fmt.Errorf("inmem: read request body: %w", err)
		}
		cloned.Body = io.NopCloser(bytes.NewReader(bodyBytes))
		cloned.GetBody = func() (io.ReadCloser, error) {
			return io.NopCloser(bytes.NewReader(bodyBytes)), nil
		}
		cloned.ContentLength = int64(len(bodyBytes))
	} else {
		cloned.Body = http.NoBody
	}
	cloned.RequestURI = cloned.URL.RequestURI()
	cloned.Host = cloned.URL.Host

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, cloned)
	resp := rec.Result()
	resp.Request = req
	return resp, nil
}
