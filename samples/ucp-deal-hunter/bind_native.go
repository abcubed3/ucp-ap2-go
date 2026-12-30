//go:build !js

package main

import (
	"io"
	"net"
	"net/http"

	"github.com/abcubed3/ucp-ap2-go/samples/internal/demo"
)

// NewDealHunter starts all 3 live loopback TCP merchants, the legacy upstream
// server behind ucp/transport/proxy, and the Agent profile/webhook server.
func NewDealHunter(bus *demo.EventBus) (*DealHunter, error) {
	return newDealHunterWithMode(bus, nil)
}

func (h *DealHunter) listenAndServe(mux *http.ServeMux, _ int) (string, io.Closer, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", nil, err
	}
	baseURL := "http://" + ln.Addr().String()
	srv := demo.NewHTTPServer(ln.Addr().String(), mux)
	go func() {
		_ = srv.Serve(ln)
	}()
	return baseURL, srv, nil
}
