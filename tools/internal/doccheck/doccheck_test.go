package doccheck

import "testing"

func TestHelpers(t *testing.T) {
	t.Parallel()
	if !hasInternalSegment("ucp.abcubed3.dev/internal/cli") {
		t.Fatal("expected internal segment match")
	}
	if hasInternalSegment("ucp.abcubed3.dev/discovery") {
		t.Fatal("unexpected internal segment match")
	}
	if !isRepoPackage("ap2.abcubed3.dev/otel") || !isRepoPackage("ucp.abcubed3.dev/connect") {
		t.Fatal("expected vanity packages to be recognized as repo packages")
	}
	if isRepoPackage("github.com/modelcontextprotocol/go-sdk") {
		t.Fatal("external package matched as repo package")
	}
}
