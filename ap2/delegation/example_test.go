package delegation_test

import (
	"fmt"

	"github.com/abcubed3/ucp-ap2-go/ap2/delegation"
)

func ExampleNewDPCQueryBuilder() {
	query, _ := delegation.NewDPCQueryBuilder("dpc_cred_1").Build()
	fmt.Println(query.Credentials[0].Format, query.Credentials[0].Meta.VCTValues[0], len(query.Credentials[0].Claims))
	// Output:
	// dc+sd-jwt com.emvco.dpc 3
}
