package doccheck

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/abcubed3/ucp-ap2-go/tools/internal/repoctx"
)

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

func TestCheckStateStoreDocs(t *testing.T) {
	t.Parallel()

	pkgs := map[string]*pkgInfo{
		repoctx.UCPModule + "/ucpcheck": {
			symbols: map[string]bool{
				"RunCheckoutSessionStoreSuite": true,
				"RunA2ATaskStoreSuite":         true,
			},
		},
		repoctx.AP2Module + "/ap2check": {
			symbols: map[string]bool{
				"RunMandateStoreSuite": true,
			},
		},
	}

	writeDoc := func(t *testing.T, content string) string {
		t.Helper()
		root := t.TempDir()
		docsDir := filepath.Join(root, "docs")
		if err := os.MkdirAll(docsDir, 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(docsDir, "state-stores.md"), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return root
	}

	t.Run("passes when all suites documented and no removed identifiers", func(t *testing.T) {
		t.Parallel()
		root := writeDoc(t, "ucpcheck.RunCheckoutSessionStoreSuite\nucpcheck.RunA2ATaskStoreSuite\nap2check.RunMandateStoreSuite\nClosedCheckoutReference\nClosedPaymentReference\n")
		if errs := checkStateStoreDocs(root, pkgs); len(errs) != 0 {
			t.Fatalf("unexpected errors: %v", errs)
		}
	})

	t.Run("fails when Run*StoreSuite is missing", func(t *testing.T) {
		t.Parallel()
		root := writeDoc(t, "ucpcheck.RunCheckoutSessionStoreSuite\nap2check.RunMandateStoreSuite\n")
		errs := checkStateStoreDocs(root, pkgs)
		if len(errs) != 1 || !strings.Contains(errs[0], "RunA2ATaskStoreSuite") {
			t.Fatalf("expected missing RunA2ATaskStoreSuite error, got: %v", errs)
		}
	})

	t.Run("fails when removed digest identifiers are reintroduced", func(t *testing.T) {
		t.Parallel()
		root := writeDoc(t, "RunCheckoutSessionStoreSuite\nRunA2ATaskStoreSuite\nRunMandateStoreSuite\nCheckoutMandateHash\nPaymentMandateHash\n")
		errs := checkStateStoreDocs(root, pkgs)
		if len(errs) != 2 || !strings.Contains(strings.Join(errs, "\n"), "CheckoutMandateHash") || !strings.Contains(strings.Join(errs, "\n"), "PaymentMandateHash") {
			t.Fatalf("expected removed identifier errors, got: %v", errs)
		}
	})
}
