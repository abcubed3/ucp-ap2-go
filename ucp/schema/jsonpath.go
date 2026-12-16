package schema

import "github.com/abcubed3/ucp-ap2-go/ucp/internal/jsonpath"

// ValidateJSONPath validates basic RFC 9535 JSONPath syntax: "$" root
// identifier followed by zero or more child/descendant member, wildcard,
// index, slice, or filter segments.
//
// The same parser backs the `"format": "jsonpath"` keyword in the raw-wire
// JSON Schema validator used by spec.Registry, so typed Validate() methods
// and raw-wire validation accept and reject identical expressions.
func ValidateJSONPath(expr string) error {
	return jsonpath.Validate(expr)
}
