package connect_test

import (
	"errors"
	"strings"
	"testing"

	"connectrpc.com/connect"

	ucpconnect "github.com/abcubed3/ucp-ap2-go/connect"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport"
)

func FuzzErrorRoundTrip(f *testing.F) {
	f.Add(uint32(connect.CodeInvalidArgument), "invalid_request", "bad input alice@example.com", "req_1")
	f.Add(uint32(connect.CodeInternal), "", "secret db password", "req\r\ninjected")
	f.Add(uint32(connect.CodeUnauthenticated), "invalid_token", "token failed", "req_auth")
	f.Add(uint32(connect.CodeNotFound), "task_not_found", "missing task", "")
	f.Add(uint32(connect.CodePermissionDenied), "invalid_token", "spoofed code", "req_2")

	f.Fuzz(func(t *testing.T, rawCode uint32, ucpCode, msg, reqID string) {
		code := connect.Code(rawCode%16 + 1)
		cerr := connect.NewError(code, errors.New(msg))
		if ucpCode != "" {
			cerr.Meta().Set(ucpconnect.HeaderUCPErrorCode, ucpCode)
		}
		if reqID != "" {
			cerr.Meta().Set(transport.HeaderRequestID, reqID)
		}

		sanitized := ucpconnect.ErrorFromTransport(cerr)
		if sanitized == nil {
			t.Fatal("ErrorFromTransport returned nil for non-nil error")
		}
		if strings.ContainsAny(sanitized.Meta().Get(ucpconnect.HeaderUCPErrorCode), "\r\n\x00") {
			t.Fatalf("control chars survived in %s header", ucpconnect.HeaderUCPErrorCode)
		}
		if strings.ContainsAny(sanitized.Meta().Get(transport.HeaderRequestID), "\r\n\x00") {
			t.Fatalf("control chars survived in %s header", transport.HeaderRequestID)
		}

		_ = ucpconnect.TransportErrorFromConnect(sanitized)
	})
}
