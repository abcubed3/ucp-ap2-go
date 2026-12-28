package telemetry_test

import (
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ap2/telemetry"
)

func TestSlogObserverRedactsJWTsPANsCRLFAndTruncates(t *testing.T) {
	ch := &ap2CaptureHandler{minLevel: slog.LevelDebug}
	obs := telemetry.NewSlogObserver(slog.New(ch), telemetry.WithSlogDebug(true))
	ctx := t.Context()

	rawJWT := "eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.c2lnbmF0dXJl"
	// 4111-1111-1111-1111 is Luhn-valid test PAN.
	sensitiveErr := "1x alice@example.com http://user:pass@idp.example/path\r\ninjected Bearer tok123 jwt=" + rawJWT + " pan=4111 1111 1111 1111 " + strings.Repeat("x", 600)

	obs.OnVerify(ctx, telemetry.VerifyEvent{
		Mode:       telemetry.ModeAutonomous,
		VCT:        "urn:ap2:checkout",
		HashMode:   telemetry.HashModeSDHash,
		SDAlg:      "sha-256",
		Outcome:    telemetry.OutcomeFailure,
		ErrCode:    "invalid_credential",
		Err:        errors.New(sensitiveErr),
		Duration:   time.Millisecond,
		ChainDepth: 2,
	})

	if len(ch.records) != 1 {
		t.Fatalf("got %d records, want 1", len(ch.records))
	}
	rec := ch.records[0]
	errStr, _ := rec.Attrs["error"].(string)
	for _, secret := range []string{"alice@example.com", "user:pass@", "tok123", rawJWT, "4111 1111 1111 1111", "\r", "\n"} {
		if strings.Contains(errStr, secret) {
			t.Fatalf("log leaked %q in %q", secret, errStr)
		}
	}
	if !strings.Contains(errStr, "http://[REDACTED]@") {
		t.Fatalf("expected scheme-preserving URL userinfo redaction, got %q", errStr)
	}
	if len(errStr) > 520 {
		t.Fatalf("expected truncated error string (<=520 bytes), got %d", len(errStr))
	}
	if rec.Attrs["vct"] != "urn:ap2:checkout" || rec.Attrs["sd_alg"] != "sha-256" {
		t.Fatalf("clean enum attrs corrupted: vct=%q sd_alg=%q", rec.Attrs["vct"], rec.Attrs["sd_alg"])
	}

	// Nil receivers must not panic.
	var nilSlog *telemetry.SlogObserver
	nilSlog.OnVerify(ctx, telemetry.VerifyEvent{})
	var nilMulti *telemetry.MultiObserver
	//nolint:staticcheck // Intentionally testing nil-context safety.
	nilMulti.OnVerify(nil, telemetry.VerifyEvent{})
}

func TestSlogObserverRedactsSensitiveTokensStraddlingTruncationBoundaries(t *testing.T) {
	ch := &ap2CaptureHandler{minLevel: slog.LevelDebug}
	obs := telemetry.NewSlogObserver(slog.New(ch), telemetry.WithSlogDebug(true))
	ctx := t.Context()

	rawJWT := "eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.c2lnbmF0dXJl"
	cases := []struct {
		name      string
		msg       string
		forbidden []string
	}{
		{
			name:      "pan_straddling_512",
			msg:       strings.Repeat("a", 506) + " 4111-1111-1111-1111 tail",
			forbidden: []string{"4111-1111", "4111-1", "1111-1111"},
		},
		{
			name:      "email_straddling_512",
			msg:       strings.Repeat("a", 504) + " alice@example.com tail",
			forbidden: []string{"alice@", "alice@example.com"},
		},
		{
			name:      "jwt_straddling_512",
			msg:       strings.Repeat("a", 500) + " " + rawJWT + " tail",
			forbidden: []string{"eyJhbGciOi", rawJWT},
		},
		{
			name:      "pan_straddling_8192",
			msg:       strings.Repeat("a", 8186) + " 4111-1111-1111-1111 tail",
			forbidden: []string{"4111", "1111"},
		},
	}

	for _, tc := range cases {
		ch.records = nil
		obs.OnVerify(ctx, telemetry.VerifyEvent{
			Mode:    telemetry.ModeAutonomous,
			Outcome: telemetry.OutcomeFailure,
			ErrCode: "invalid_credential",
			Err:     errors.New(tc.msg),
		})
		if len(ch.records) != 1 {
			t.Fatalf("%s: got %d records, want 1", tc.name, len(ch.records))
		}
		errStr, _ := ch.records[0].Attrs["error"].(string)
		for _, f := range tc.forbidden {
			if strings.Contains(errStr, f) {
				t.Fatalf("%s: leaked %q in %q", tc.name, f, errStr)
			}
		}
		if len(errStr) > 515 {
			t.Fatalf("%s: expected truncated output <= 515 bytes, got %d", tc.name, len(errStr))
		}
	}
}
