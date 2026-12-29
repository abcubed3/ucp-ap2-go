package backend_test

import (
	"fmt"

	"ucp.abcubed3.dev/connect/backend"
)

func ExampleNewHandlers() {
	handlers, err := backend.NewHandlers(backend.HandlersConfig{
		CatalogEndpoint:  "https://catalog.internal.example",
		CheckoutEndpoint: "https://checkout.internal.example",
	})
	if err != nil {
		panic(err)
	}
	fmt.Println(handlers.Catalog != nil, handlers.Checkout != nil, handlers.Cart == nil)
	// Output: true true true
}
