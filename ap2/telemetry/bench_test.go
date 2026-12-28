package telemetry_test

import (
	"context"
	"errors"
	"log/slog"
	"testing"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ap2/telemetry"
)

type discardHandler struct {
	minLevel slog.Level
}

func (h discardHandler) Enabled(_ context.Context, lvl slog.Level) bool { return lvl >= h.minLevel }
func (h discardHandler) Handle(context.Context, slog.Record) error      { return nil }
func (h discardHandler) WithAttrs([]slog.Attr) slog.Handler             { return h }
func (h discardHandler) WithGroup(string) slog.Handler                  { return h }

func BenchmarkStartVerifyNop(b *testing.B) {
	b.ReportAllocs()
	ctx := b.Context()
	nop := telemetry.Nop()
	ev := telemetry.VerifyEvent{
		Mode:       telemetry.ModeAutonomous,
		VCT:        "urn:ap2:checkout",
		ChainDepth: 2,
		Outcome:    telemetry.OutcomeSuccess,
	}

	b.ResetTimer()
	for range b.N {
		_, end := telemetry.StartVerify(ctx, nop, telemetry.ModeAutonomous)
		end(ev)
	}
}

func BenchmarkStartRoleOpNop(b *testing.B) {
	b.ReportAllocs()
	ctx := b.Context()
	nop := telemetry.Nop()
	ev := telemetry.RoleEvent{
		Role:      telemetry.RoleAgent,
		Operation: "sign_closed_payment",
		Outcome:   telemetry.OutcomeSuccess,
	}

	b.ResetTimer()
	for range b.N {
		_, end := telemetry.StartRoleOp(ctx, nop, telemetry.RoleAgent, "sign_closed_payment")
		end(ev)
	}
}

func BenchmarkSlogObserverOnVerifyClean(b *testing.B) {
	b.ReportAllocs()
	ctx := b.Context()
	obs := telemetry.NewSlogObserver(slog.New(discardHandler{minLevel: slog.LevelInfo}))
	ev := telemetry.VerifyEvent{
		Mode:       telemetry.ModeAutonomous,
		VCT:        "urn:ap2:checkout",
		ChainDepth: 2,
		HashMode:   telemetry.HashModeSDHash,
		SDAlg:      "sha-256",
		Outcome:    telemetry.OutcomeSuccess,
		Duration:   2 * time.Millisecond,
	}

	b.ResetTimer()
	for range b.N {
		obs.OnVerify(ctx, ev)
	}
}

func BenchmarkSlogObserverOnVerifyDisabled(b *testing.B) {
	b.ReportAllocs()
	ctx := b.Context()
	obs := telemetry.NewSlogObserver(slog.New(discardHandler{minLevel: slog.LevelError}))
	ev := telemetry.VerifyEvent{
		Mode:       telemetry.ModeAutonomous,
		VCT:        "urn:ap2:checkout",
		ChainDepth: 2,
		Outcome:    telemetry.OutcomeSuccess,
		Duration:   2 * time.Millisecond,
	}

	b.ResetTimer()
	for range b.N {
		obs.OnVerify(ctx, ev)
	}
}

func BenchmarkSlogObserverOnVerifySensitiveErr(b *testing.B) {
	b.ReportAllocs()
	ctx := b.Context()
	obs := telemetry.NewSlogObserver(slog.New(discardHandler{minLevel: slog.LevelInfo}))
	ev := telemetry.VerifyEvent{
		Mode:       telemetry.ModeDirect,
		VCT:        "urn:ap2:payment",
		ChainDepth: 1,
		Outcome:    telemetry.OutcomeFailure,
		ErrCode:    "invalid_credential",
		Err:        errors.New("Bearer secret-tok-123 for alice@example.com https://u:p@idp.example"),
		Duration:   5 * time.Millisecond,
	}

	b.ResetTimer()
	for range b.N {
		obs.OnVerify(ctx, ev)
	}
}

func BenchmarkSlogObserverRoleOp(b *testing.B) {
	b.ReportAllocs()
	ctx := b.Context()
	obs := telemetry.NewSlogObserver(slog.New(discardHandler{minLevel: slog.LevelInfo}), telemetry.WithSlogDebug(true))
	ev := telemetry.RoleEvent{
		Role:          telemetry.RoleProcessor,
		Operation:     "verify_and_settle_payment",
		VCT:           "urn:ap2:payment",
		ChainDepth:    2,
		HashMode:      telemetry.HashModeSDHash,
		SDAlg:         "sha-256",
		ReceiptStatus: "Success",
		Outcome:       telemetry.OutcomeSuccess,
		Duration:      3 * time.Millisecond,
	}

	b.ResetTimer()
	for range b.N {
		_, end := telemetry.StartRoleOp(ctx, obs, telemetry.RoleProcessor, "verify_and_settle_payment")
		end(ev)
	}
}

func BenchmarkMultiObserverRoleOp(b *testing.B) {
	b.ReportAllocs()
	ctx := b.Context()
	obs1 := telemetry.NewSlogObserver(slog.New(discardHandler{minLevel: slog.LevelInfo}))
	obs2 := telemetry.NewSlogObserver(slog.New(discardHandler{minLevel: slog.LevelInfo}))
	multi := telemetry.NewMultiObserver(obs1, obs2)
	ev := telemetry.RoleEvent{
		Role:      telemetry.RoleAgent,
		Operation: "sign_closed_payment",
		VCT:       "urn:ap2:payment",
		Outcome:   telemetry.OutcomeSuccess,
		Duration:  time.Millisecond,
	}

	b.ResetTimer()
	for range b.N {
		_, end := telemetry.StartRoleOp(ctx, multi, telemetry.RoleAgent, "sign_closed_payment")
		end(ev)
	}
}
