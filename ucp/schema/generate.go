// Package schema provides Go domain types generated from UCP 2026-08-25
// JSON Schema snapshots along with lossless extension helpers.
package schema

//go:generate go run ../internal/cmd/ucpgen -spec ../spec/2026-08-25 -spec-root ../spec -draft-spec ../spec/draft -out .
