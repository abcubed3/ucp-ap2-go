package embedded_test

import (
	"context"
	"fmt"

	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport/embedded"
)

func ExampleBuildContinueURL() {
	desc := &transport.EmbeddedHandoffDescriptor{
		ContinueURL:    "https://shop.merchant.example/embedded/checkout?session=abc",
		AllowedOrigins: []string{"https://host.platform.example"},
		ECVersion:      schema.SpecVersion,
		Delegate:       []string{embedded.DelegatePaymentCredential, embedded.DelegateBuyerAddress},
	}
	handoffURL, err := embedded.BuildContinueURL(desc)
	if err != nil {
		panic(err)
	}
	parsed, err := embedded.ParseHandoffURL(handoffURL)
	if err != nil {
		panic(err)
	}
	fmt.Println(parsed.ECVersion, parsed.Delegate)
	// Output: 2026-08-25 [payment.credential buyer.address]
}

func ExampleNewHostRouter() {
	router := embedded.NewHostRouter(
		embedded.Handlers{},
		embedded.WithAllowedOrigins("https://shop.merchant.example"),
		embedded.WithDelegatedCapabilities(embedded.DelegatePaymentCredential),
	)
	raw, _ := embedded.EncodeRequest(1, embedded.MethodReady, embedded.ReadyParams{
		SessionID:  "sess_1",
		CheckoutID: "chk_1",
	})
	resp, err := router.Dispatch(context.Background(), "https://shop.merchant.example", raw)
	if err != nil {
		panic(err)
	}
	fmt.Println(resp.JSONRPC, router.State("sess_1"))
	// Output: 2.0 ready
}
