//go:build js && wasm

package main

import (
	"io"
	"net/http"

	"github.com/abcubed3/ucp-ap2-go/samples/internal/demo"
)

// NewDealHunter runs all 3 UCP 2026-08-25 merchants and webhooks in-memory via
// demo.InMemRouter when compiled to js/wasm.
func NewDealHunter(bus *demo.EventBus) (*DealHunter, error) {
	return NewInMemoryDealHunter(bus)
}

func (h *DealHunter) listenAndServe(_ *http.ServeMux, _ int) (string, io.Closer, error) {
	panic("listenAndServe must not be called on js/wasm; use InMemRouter")
}
