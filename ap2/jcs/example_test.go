package jcs_test

import (
	"fmt"

	"github.com/abcubed3/ucp-ap2-go/ap2/jcs"
)

func ExampleCanonicalizeExcluding() {
	raw := []byte(`{"z":1,"ap2":{"merchant_authorization":"detached.jws"},"a":{"b":2,"a":1}}`)

	canonical, err := jcs.CanonicalizeExcluding(raw, "ap2")
	if err != nil {
		fmt.Println("canonicalize error:", err)
		return
	}

	fmt.Println(string(canonical))
	// Output:
	// {"a":{"a":1,"b":2},"z":1}
}
