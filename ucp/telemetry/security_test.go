package telemetry

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
)

func TestSlogHookSanitizesControlCharsAndKeyID(t *testing.T) {
	var buf bytes.Buffer
	h := NewSlogHook(slog.New(slog.NewJSONHandler(&buf, nil)))
	h.OnSignatureReject(context.Background(), SignatureRejectEvent{
		Transport:  "rest",
		Operation:  "complete_checkout",
		ReasonCode: "invalid_sig",
		KeyID:      "kid-1\r\nX-Injected: yes",
		Err:        errors.New("boom\nline2 " + strings.Repeat("a", 3000)),
	})
	out := buf.String()
	if strings.Contains(out, "\\r\\nX-Injected") {
		t.Fatalf("CRLF was not stripped from key_id log output: %s", out)
	}
	if len(out) > 2500 {
		t.Fatalf("expected bounded log output, got %d bytes", len(out))
	}
}
