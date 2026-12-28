package jsonpath

import (
	"strings"
	"testing"
)

func TestValidateSecurityCases(t *testing.T) {
	if err := Validate("$.a" + strings.Repeat(".b", maxJSONPathLen)); err == nil {
		t.Fatal("expected oversized jsonpath error")
	} else if len(err.Error()) > maxErrSnippet+128 {
		t.Fatalf("error echoed unbounded input: len=%d", len(err.Error()))
	}

	for _, bad := range []string{
		"$[?\x00==1]",
		"$[?@.a==1\r\n]",
		"$[?\x1b==1]",
		"$[?@.a==1;drop]",
		"$[?\x7f]",
	} {
		if err := Validate(bad); err == nil {
			t.Errorf("Validate(%q) = nil, want error", bad)
		}
	}

	for _, ok := range []string{
		"$.line_items[0]",
		"$.line_items[0:2:1]",
		"$[?@.price > 100 && @.name == 'tea']",
	} {
		if err := Validate(ok); err != nil {
			t.Errorf("Validate(%q) unexpected error: %v", ok, err)
		}
	}
}
