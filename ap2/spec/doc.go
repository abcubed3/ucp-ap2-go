// Package spec embeds the official AP2 v0.2 Draft 2020-12 JSON Schemas
// (mandates, receipts, and shared types) alongside their SHA-256 lockfile
// integrity manifest (`lock.json`).
//
// Callers inspect schemas via [DefaultRegistry] or [Load], and verify embedded
// integrity with [LoadFromFS].
package spec
