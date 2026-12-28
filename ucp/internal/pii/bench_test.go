package pii

import "testing"

func BenchmarkSanitizeMessage_Clean(b *testing.B) {
	b.ReportAllocs()
	const msg = "item out of stock"
	for b.Loop() {
		_ = SanitizeMessage(msg)
	}
}

func BenchmarkSanitizeMessage_Dirty(b *testing.B) {
	b.ReportAllocs()
	const msg = "error contacting https://user:pass@api.example for buyer alice@example.com card 4111-1111-1111-1111 phone +1 555-234-5678 from 192.0.2.1"
	for b.Loop() {
		_ = SanitizeMessage(msg)
	}
}

func BenchmarkContainsRawPAN_Clean(b *testing.B) {
	b.ReportAllocs()
	const s = "order_1234567890_550e8400-e29b-41d4-a716-446655440000"
	for b.Loop() {
		_ = ContainsRawPAN(s)
	}
}

func BenchmarkContainsRawPAN_Match(b *testing.B) {
	b.ReportAllocs()
	const s = "payment failed for card 4111-1111-1111-1111"
	for b.Loop() {
		_ = ContainsRawPAN(s)
	}
}

func BenchmarkRedactPANs(b *testing.B) {
	b.ReportAllocs()
	const s = "card 4111-1111-1111-1111 declined on order 1234 4111 1111 1111 1111"
	for b.Loop() {
		_ = RedactPANs(s)
	}
}

func BenchmarkScrubURL(b *testing.B) {
	b.ReportAllocs()
	const raw = "https://user:pass@merchant.example.com/.well-known/ucp?token=secret#frag"
	for b.Loop() {
		_ = ScrubURL(raw)
	}
}
