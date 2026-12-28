package ucprpcv1_test

import (
	"fmt"

	"github.com/abcubed3/ucp-ap2-go/connect/gen/ucprpcv1"
)

func ExampleOperationRequest() {
	req := &ucprpcv1.OperationRequest{
		Operation:  "get_checkout",
		ResourceId: "chk_123",
		RawJson:    []byte(`{}`),
	}
	fmt.Println(req.GetOperation(), req.GetResourceId())
	// Output: get_checkout chk_123
}
