package main

import (
	"bytes"
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/abcubed3/ucp-ap2-go/ucp/internal/cli"
)

func Example() {
	var stdout, stderr bytes.Buffer
	code := cli.Run(
		context.Background(),
		[]string{"feed", "generate", "--items", "sku-1:true:true,sku-2:false:true"},
		nil,
		&stdout,
		&stderr,
	)
	fmt.Printf("exit=%d\n%s", code, stdout.String())
	// Output:
	// exit=0
	// id	native_commerce(checkout_eligibility:cart_eligibility)
	// sku-1	TRUE:TRUE
	// sku-2	FALSE:TRUE
}

func TestCLIEntrypointWiring(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := cli.Run(t.Context(), []string{"version"}, nil, &stdout, &stderr)
	if code != cli.ExitOK {
		t.Fatalf("version exit = %d, want 0 (stderr=%s)", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "UCP spec version:") {
		t.Fatalf("unexpected version output: %s", stdout.String())
	}
}
