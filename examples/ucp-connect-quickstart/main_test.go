package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestRunConnectQuickstart(t *testing.T) {
	var buf bytes.Buffer
	if err := Run(t.Context(), &buf); err != nil {
		t.Fatalf("Run() error: %v\noutput:\n%s", err, buf.String())
	}
	out := buf.String()
	for _, want := range []string{
		"connect/ucprpc",
		"connect/a2agrpc",
		"connect/backend",
		"ap2_merchant_authorization=verified",
		"All ConnectRPC and gRPC loopback round-trips succeeded.",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q:\n%s", want, out)
		}
	}
}
