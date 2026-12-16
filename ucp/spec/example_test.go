package spec_test

import (
	"fmt"

	"github.com/abcubed3/ucp-ap2-go/ucp/spec"
)

func ExampleDefaultRegistry() {
	reg := spec.DefaultRegistry()
	err := reg.ValidateOperationRequest(
		spec.BuiltinVersion20260825,
		"create_checkout",
		[]byte(`{"currency":"USD","line_items":[{"item":{"id":"sku_espresso"},"quantity":1}]}`),
	)

	fmt.Printf("versions=%v valid=%v\n", reg.SupportedVersions(), err == nil)
	// Output:
	// versions=[2026-08-25] valid=true
}
