package spec_test

import (
	"fmt"

	"ap2.abcubed3.dev/spec"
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
