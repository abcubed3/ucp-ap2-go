package telemetry_test

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ap2/telemetry"
)

type ap2CapturedRecord struct {
	Level   slog.Level
	Message string
	Attrs   map[string]any
}

type ap2CaptureHandler struct {
	mu       sync.Mutex
	minLevel slog.Level
	records  []ap2CapturedRecord
}

func (h *ap2CaptureHandler) Enabled(_ context.Context, lvl slog.Level) bool {
	return lvl >= h.minLevel
}

func (h *ap2CaptureHandler) Handle(_ context.Context, r slog.Record) error {
	attrs := make(map[string]any)
	r.Attrs(func(a slog.Attr) bool {
		attrs[a.Key] = a.Value.Any()
		return true
	})
	h.mu.Lock()
	h.records = append(h.records, ap2CapturedRecord{
		Level:   r.Level,
		Message: r.Message,
		Attrs:   attrs,
	})
	h.mu.Unlock()
	return nil
}

func (h *ap2CaptureHandler) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h *ap2CaptureHandler) WithGroup(string) slog.Handler      { return h }

func TestSlogObserverLevelsAndSanitization(t *testing.T) {
	ch := &ap2CaptureHandler{minLevel: slog.LevelDebug}
	obs := telemetry.NewSlogObserver(slog.New(ch), telemetry.WithSlogDebug(true))
	ctx := t.Context()

	// Success verify -> Info
	obs.OnVerify(ctx, telemetry.VerifyEvent{
		Mode:       telemetry.ModeAutonomous,
		VCT:        "urn:ap2:checkout",
		ChainDepth: 2,
		HashMode:   telemetry.HashModeSDHash,
		Outcome:    telemetry.OutcomeSuccess,
		Duration:   12 * time.Millisecond,
	})
	// Failure verify with sensitive error -> Error & redacted
	obs.OnVerify(ctx, telemetry.VerifyEvent{
		Mode:    telemetry.ModeDirect,
		Outcome: telemetry.OutcomeFailure,
		ErrCode: "sig_invalid",
		Err:     errors.New("Bearer supersecret-token for buyer@example.com https://u:pass@idp.example"),
	})
	// Role op -> Info
	_, finish := telemetry.StartRoleOp(ctx, obs, telemetry.RoleAgent, "sign_mandate")
	finish(telemetry.RoleEvent{
		Outcome:  telemetry.OutcomeSuccess,
		Duration: 4 * time.Millisecond,
	})

	if len(ch.records) != 3 {
		t.Fatalf("got %d records, want 3", len(ch.records))
	}
	if ch.records[0].Level != slog.LevelInfo || ch.records[0].Message != "ap2.verify" {
		t.Fatalf("rec[0] = (%v, %q), want (INFO, ap2.verify)", ch.records[0].Level, ch.records[0].Message)
	}
	if ch.records[1].Level != slog.LevelError {
		t.Fatalf("rec[1] level = %v, want ERROR", ch.records[1].Level)
	}
	errStr, _ := ch.records[1].Attrs["error"].(string)
	for _, leaked := range []string{"supersecret-token", "buyer@example.com", "u:pass@"} {
		if strings.Contains(errStr, leaked) {
			t.Fatalf("ap2 error log leaked %q: %q", leaked, errStr)
		}
	}
	if ch.records[2].Level != slog.LevelInfo || ch.records[2].Message != "ap2.role_op" {
		t.Fatalf("rec[2] = (%v, %q), want (INFO, ap2.role_op)", ch.records[2].Level, ch.records[2].Message)
	}
}

type spyAP2Observer struct {
	telemetry.NopObserver
	verifyCalls int
	roleCalls   int
}

func (s *spyAP2Observer) StartVerify(ctx context.Context, _ string) (context.Context, func(telemetry.VerifyEvent)) {
	return ctx, func(telemetry.VerifyEvent) { s.verifyCalls++ }
}

func (s *spyAP2Observer) StartRoleOp(ctx context.Context, _, _ string) (context.Context, func(telemetry.RoleEvent)) {
	return ctx, func(telemetry.RoleEvent) { s.roleCalls++ }
}

func TestMultiObserverFanOutAndFlattening(t *testing.T) {
	if _, ok := telemetry.NewMultiObserver(nil, telemetry.Nop(), telemetry.NopObserver{}).(telemetry.NopObserver); !ok {
		t.Fatal("NewMultiObserver(nil, nop) did not return NopObserver")
	}

	ch := &ap2CaptureHandler{minLevel: slog.LevelInfo}
	slogObs := telemetry.NewSlogObserver(slog.New(ch))
	if got := telemetry.NewMultiObserver(nil, slogObs); got != slogObs {
		t.Fatal("NewMultiObserver with 1 active observer did not return it directly")
	}

	spy := &spyAP2Observer{}
	composed := telemetry.NewMultiObserver(spy, telemetry.NewMultiObserver(slogObs))

	_, endVerify := telemetry.StartVerify(t.Context(), composed, telemetry.ModeAutonomous)
	endVerify(telemetry.VerifyEvent{Outcome: telemetry.OutcomeSuccess})

	_, endRole := telemetry.StartRoleOp(t.Context(), composed, telemetry.RoleProcessor, "settle")
	endRole(telemetry.RoleEvent{Outcome: telemetry.OutcomeSuccess})

	if spy.verifyCalls != 1 || spy.roleCalls != 1 {
		t.Fatalf("spy counts = (%d, %d), want (1, 1)", spy.verifyCalls, spy.roleCalls)
	}
	if len(ch.records) != 2 {
		t.Fatalf("slogObs got %d records, want 2", len(ch.records))
	}
}
