package repoctx

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestSemverHelpers(t *testing.T) {
	t.Parallel()
	if !IsValidSemver("v0.4.0") || !IsValidSemver("v1.2.3-rc.1") {
		t.Fatal("expected valid semvers to pass")
	}
	if IsValidSemver("0.4.0") || IsValidSemver("v0.4") {
		t.Fatal("expected invalid semvers to fail")
	}

	got := SortTagsDesc([]string{"ap2/v0.1.5", "ap2/v0.4.0-rc.1", "ap2/v0.4.0", "ap2/v0.2.0"})
	want := []string{"ap2/v0.4.0", "ap2/v0.4.0-rc.1", "ap2/v0.2.0", "ap2/v0.1.5"}
	if !slices.Equal(got, want) {
		t.Fatalf("SortTagsDesc = %v, want %v", got, want)
	}

	if MaxSemver("v0.4.0", "v0.4.1") != "v0.4.1" {
		t.Fatal("MaxSemver did not pick higher version")
	}
	if next, err := BumpSemver("v0.4.0", "patch"); err != nil || next != "v0.4.1" {
		t.Fatalf("BumpSemver patch = (%q, %v)", next, err)
	}
	if next, err := BumpSemver("v0.4.3", "minor"); err != nil || next != "v0.5.0" {
		t.Fatalf("BumpSemver minor = (%q, %v)", next, err)
	}
	if next, err := BumpSemver("v0.4.3", "major"); err != nil || next != "v1.0.0" {
		t.Fatalf("BumpSemver major = (%q, %v)", next, err)
	}
}

func TestReadGoModRequire(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	gomod := filepath.Join(dir, "go.mod")
	content := `module example.com/test

go 1.27

require (
	ap2.abcubed3.dev v0.4.0
	ucp.abcubed3.dev v0.4.1 // comment
)

replace ap2.abcubed3.dev => ../ap2
`
	if err := os.WriteFile(gomod, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	ver, err := ReadGoModRequire(gomod, AP2Module)
	if err != nil || ver != "v0.4.0" {
		t.Fatalf("ReadGoModRequire ap2 = (%q, %v)", ver, err)
	}
	ver, err = ReadGoModRequire(gomod, UCPModule)
	if err != nil || ver != "v0.4.1" {
		t.Fatalf("ReadGoModRequire ucp = (%q, %v)", ver, err)
	}
}

func TestParseCommitEntries(t *testing.T) {
	t.Parallel()
	raw := "abc1234\x1ffeat(ucp): add endpoint\x1ffeat(ucp): add endpoint\n\nBREAKING CHANGE: changed field\x1edef5678\x1ffix(ap2): clamp\x1ffix(ap2): clamp\x1e"
	got := ParseCommitEntries(raw)
	if len(got) != 2 {
		t.Fatalf("len = %d, want 2", len(got))
	}
	if got[0].ShortSHA != "abc1234" || got[0].Subject != "feat(ucp): add endpoint" || !strings.Contains(got[0].Body, "BREAKING CHANGE:") {
		t.Fatalf("unexpected first entry: %+v", got[0])
	}
	if got[1].ShortSHA != "def5678" || got[1].Subject != "fix(ap2): clamp" {
		t.Fatalf("unexpected second entry: %+v", got[1])
	}
}

func TestPromptVersion(t *testing.T) {
	t.Parallel()
	var out bytes.Buffer
	got, err := PromptVersion(strings.NewReader("\n"), &out, "Version: ", "v0.4.1", "v0.4.0")
	if err != nil || got != "v0.4.1" {
		t.Fatalf("default prompt = (%q, %v)", got, err)
	}
	got, err = PromptVersion(strings.NewReader("minor\n"), &out, "Version: ", "v0.4.1", "v0.4.0")
	if err != nil || got != "v0.5.0" {
		t.Fatalf("minor prompt = (%q, %v)", got, err)
	}
	got, err = PromptVersion(strings.NewReader("nope\nv0.6.0\n"), &out, "Version: ", "v0.4.1", "v0.4.0")
	if err != nil || got != "v0.6.0" {
		t.Fatalf("retry+explicit prompt = (%q, %v)", got, err)
	}
	if !strings.Contains(out.String(), "Invalid input") {
		t.Fatalf("expected invalid input hint, got: %s", out.String())
	}
}
