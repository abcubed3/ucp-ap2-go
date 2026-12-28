package legacy

import "testing"

func BenchmarkDownconvert20260408(b *testing.B) {
	raw := []byte(`{"id":"chk_1","status":"ready_for_complete","currency":"USD","ucp":{"version":"2026-08-25","capabilities":{}},"line_items":[{"id":"li_1","item":{"id":"i1","title":"Tea","price":500},"quantity":1,"totals":[{"type":"total","amount":500}]}],"totals":[{"type":"total","amount":500}]}`)
	b.ReportAllocs()
	for b.Loop() {
		if _, err := downconvertPayload(Version20260408, raw); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkDownconvert20260111(b *testing.B) {
	raw := []byte(`{"id":"chk_1","status":"ready_for_complete","currency":"USD","ucp":{"version":"2026-08-25","capabilities":{}},"line_items":[{"id":"li_1","item":{"id":"i1","title":"Tea","price":500},"quantity":1,"totals":[{"type":"total","amount":500}]}],"totals":[{"type":"total","amount":500}]}`)
	b.ReportAllocs()
	for b.Loop() {
		if _, err := downconvertPayload(Version20260111, raw); err != nil {
			b.Fatal(err)
		}
	}
}
