package repoctx

import (
	"os"
	"path/filepath"
	"slices"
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
