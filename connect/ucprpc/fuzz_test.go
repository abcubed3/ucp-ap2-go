package ucprpc

import (
	"testing"

	"github.com/abcubed3/ucp-ap2-go/connect/gen/ucprpcv1"
	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
)

func FuzzRecoverableAndStreamPage(f *testing.F) {
	f.Add("declined", "recoverable", "msg", "https://merchant.example/c", []byte(`{"code":"declined","severity":"recoverable"}`), []byte(`{"items":[{"id":"1"}],"next_cursor":"c1"}`), "items")
	f.Add("x", "recoverable", "alice@example.com", "javascript:alert(1)", []byte(`{bad`), []byte(`{bad`), "locations")

	f.Fuzz(func(_ *testing.T, code, severity, msg, contURL string, rawRec, rawPage []byte, field string) {
		_, _ = ProtoToRecoverableError(&ucprpcv1.RecoverableError{
			Code:        code,
			Severity:    severity,
			Message:     msg,
			ContinueUrl: contURL,
			RawJson:     rawRec,
		}, discovery.URLValidationOptions{})
		_, _, _ = extractStreamPage(rawPage, field)
	})
}
