package connect_test

import (
	"fmt"

	"github.com/abcubed3/ucp-ap2-go/connect"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport/a2a"
)

func ExampleErrorFromTransport() {
	cerr := connect.ErrorFromTransport(a2a.ErrTaskNotFound)
	fmt.Println(cerr.Code(), cerr.Meta().Get(connect.HeaderUCPErrorCode))
	// Output: not_found task_not_found
}
