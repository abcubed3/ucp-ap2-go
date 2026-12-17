package spec_test

import (
	"fmt"

	"github.com/abcubed3/ucp-ap2-go/ap2/spec"
)

func ExampleDefaultRegistry() {
	reg, err := spec.DefaultRegistry()
	if err != nil {
		panic(err)
	}
	fmt.Println(len(reg.Names()))
	// Output:
	// 13
}
