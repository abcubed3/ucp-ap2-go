package main

import (
	"fmt"
	"io"
	"net/http"

	"github.com/abcubed3/ucp-ap2-go/samples/internal/demo"
)

type noopCloser struct{}

func (noopCloser) Close() error { return nil }

func (h *DealHunter) bindService(mux *http.ServeMux, inMemPort int) (string, io.Closer, error) {
	if h.inMemRouter != nil {
		baseURL := fmt.Sprintf("http://127.0.0.1:%d", inMemPort)
		if err := h.inMemRouter.Register(baseURL, mux); err != nil {
			return "", nil, err
		}
		return baseURL, noopCloser{}, nil
	}
	return h.listenAndServe(mux, inMemPort)
}

// NewInMemoryDealHunter starts all 3 UCP 2026-08-25 merchants (MCP, A2A v1.0,
// Reverse-Proxy REST) and the Agent RFC 9421 webhook receiver using an
// in-memory http.RoundTripper with zero TCP sockets (usable natively and in WASM).
func NewInMemoryDealHunter(bus *demo.EventBus) (*DealHunter, error) {
	return newDealHunterWithMode(bus, demo.NewInMemRouter())
}
