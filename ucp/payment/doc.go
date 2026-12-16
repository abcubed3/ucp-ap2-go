// Package payment implements Universal Commerce Protocol (UCP 2026-08-25)
// payment handler negotiation, INSTRUMENT_ACQUISITION tokenization SPIs,
// typed tokenized payment credential codecs, PCI/Luhn raw-PAN guardrails,
// vendor-agnostic 3DS2 authentication action helpers, and split-payment /
// payment-terms allocation validation.
//
// This package never stores or processes raw cardholder Primary Account Numbers
// (PANs) or CVVs; any Luhn-valid 13-19 digit PAN detected in credential tokens
// or JSON payloads is rejected fail-closed with [ErrRawPANDetected].
package payment
