package main

import (
	"slices"
	"testing"
)

func TestReorderFlagsWithNoWaitPR(t *testing.T) {
	t.Parallel()

	args := []string{"--auto", "--pr-mode", "--no-wait-pr", "v0.7.0", "--target", "all"}
	got := reorderFlags(args)
	want := []string{"--auto", "--pr-mode", "--no-wait-pr", "--target", "all", "v0.7.0"}
	if !slices.Equal(got, want) {
		t.Fatalf("reorderFlags(%v) = %v, want %v", args, got, want)
	}
}

func TestIsBoolFlagNameIncludesNoWaitPR(t *testing.T) {
	t.Parallel()

	if !isBoolFlagName("--no-wait-pr") {
		t.Fatal("expected --no-wait-pr to be recognized as a boolean flag")
	}
	if isBoolFlagName("--body") {
		t.Fatal("expected --body to be a value flag, not a boolean flag")
	}
}
