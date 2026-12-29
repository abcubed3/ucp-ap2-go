package a2agrpc_test

import (
	"fmt"
	"net/http"

	"ucp.abcubed3.dev/connect/a2agrpc"
	"ucp.abcubed3.dev/transport"
)

func ExampleNewHandler() {
	path, handler := a2agrpc.NewHandlerFromHandlers(transport.Handlers{})
	mux := http.NewServeMux()
	mux.Handle(path, handler)
	fmt.Println(path)
	// Output:
	// /a2a.v1.A2AService/
}
