package ucprpc_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"

	"github.com/abcubed3/ucp-ap2-go/connect/ucprpc"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport"
)

type exampleCheckout struct{}

func (exampleCheckout) CreateCheckout(_ context.Context, req *schema.CreateCheckoutRequest) (*schema.Checkout, error) {
	return &schema.Checkout{ID: "chk_example", Status: "incomplete", Currency: req.Currency}, nil
}

func (exampleCheckout) GetCheckout(_ context.Context, id string) (*schema.Checkout, error) {
	return &schema.Checkout{ID: id, Status: "incomplete", Currency: "USD"}, nil
}

func (exampleCheckout) UpdateCheckout(_ context.Context, id string, _ *schema.UpdateCheckoutRequest) (*schema.Checkout, error) {
	return &schema.Checkout{ID: id, Status: "ready_for_complete", Currency: "USD"}, nil
}

func (exampleCheckout) CompleteCheckout(_ context.Context, id string, _ *schema.CompleteCheckoutRequest) (*schema.Checkout, error) {
	return &schema.Checkout{ID: id, Status: "completed", Currency: "USD"}, nil
}

func (exampleCheckout) CancelCheckout(_ context.Context, id string) (*schema.Checkout, error) {
	return &schema.Checkout{ID: id, Status: "canceled", Currency: "USD"}, nil
}

func ExampleNewHandler() {
	path, handler := ucprpc.NewHandlerFromHandlers(
		transport.Handlers{Checkout: exampleCheckout{}},
		ucprpc.WithWrapperOptions(
			transport.WithRequireUCPAgent(false),
			transport.WithWireValidationMode(transport.WireValidationDisabled),
		),
	)
	mux := http.NewServeMux()
	mux.Handle(path, handler)

	srv := httptest.NewServer(mux)
	defer srv.Close()

	cli, err := ucprpc.NewClient(srv.URL, ucprpc.WithAllowInsecureLoopback(true))
	if err != nil {
		fmt.Println("client error:", err)
		return
	}
	chk, err := cli.CreateCheckout(context.Background(), &schema.CreateCheckoutRequest{Currency: "USD"})
	if err != nil {
		fmt.Println("rpc error:", err)
		return
	}
	fmt.Println(chk.ID, chk.Status, chk.Currency)
	// Output:
	// chk_example incomplete USD
}
