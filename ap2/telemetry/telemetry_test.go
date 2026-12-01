package telemetry_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ap2/telemetry"
)

type ctxKey string

const testSpanKey ctxKey = "test-span-id"

type postHocObserver struct {
	called bool
	ctx    context.Context
	ev     telemetry.VerifyEvent
}

func (o *postHocObserver) OnVerify(ctx context.Context, ev telemetry.VerifyEvent) {
	o.called = true
	o.ctx = ctx
	o.ev = ev
}

type spanObserverStub struct {
	postHocObserver
	startedMode string
	finished    bool
}

func (s *spanObserverStub) StartVerify(ctx context.Context, mode string) (context.Context, func(telemetry.VerifyEvent)) {
	s.startedMode = mode
	spanCtx := context.WithValue(ctx, testSpanKey, "span-42")
	return spanCtx, func(ev telemetry.VerifyEvent) {
		s.finished = true
		s.ctx = spanCtx
		s.ev = ev
	}
}

type nilReturningSpanObserver struct{}

func (nilReturningSpanObserver) OnVerify(context.Context, telemetry.VerifyEvent) {}

func (nilReturningSpanObserver) StartVerify(context.Context, string) (context.Context, func(telemetry.VerifyEvent)) {
	return nil, nil
}

func TestNopAndSafe(t *testing.T) {
	t.Parallel()

	nop := telemetry.Nop()
	if nop == nil {
		t.Fatal("Nop() returned nil")
	}
	if safeNil := telemetry.Safe(nil); safeNil == nil {
		t.Fatal("Safe(nil) returned nil")
	}

	// Must not panic even with nil context.
	//nolint:staticcheck // Intentionally verifying nil-context panic freedom.
	nop.OnVerify(nil, telemetry.VerifyEvent{Mode: telemetry.ModeDirect})
	//nolint:staticcheck // Intentionally verifying nil-context panic freedom.
	telemetry.Safe(nil).OnVerify(nil, telemetry.VerifyEvent{Mode: telemetry.ModeAutonomous})

	obs := &postHocObserver{}
	if got := telemetry.Safe(obs); got != obs {
		t.Fatalf("Safe(obs) = %v, want %v", got, obs)
	}
}

func TestStartVerifyFallbackToObserver(t *testing.T) {
	t.Parallel()

	obs := &postHocObserver{}
	baseCtx := context.WithValue(t.Context(), ctxKey("req"), "req-1")
	ctx, finish := telemetry.StartVerify(baseCtx, obs, telemetry.ModeDirect)
	if ctx.Value(ctxKey("req")) != "req-1" {
		t.Fatalf("context value lost: %v", ctx.Value(ctxKey("req")))
	}
	if obs.called {
		t.Fatal("OnVerify called before finish callback")
	}

	wantErr := errors.New("boom")
	finish(telemetry.VerifyEvent{
		Outcome:  telemetry.OutcomeFailure,
		ErrCode:  "signature_invalid",
		Err:      wantErr,
		Duration: 12 * time.Millisecond,
	})

	if !obs.called {
		t.Fatal("OnVerify was not called by finish callback")
	}
	if obs.ev.Mode != telemetry.ModeDirect {
		t.Errorf("Mode = %q, want %q", obs.ev.Mode, telemetry.ModeDirect)
	}
	if obs.ev.Outcome != telemetry.OutcomeFailure || obs.ev.ErrCode != "signature_invalid" {
		t.Errorf("unexpected event: %+v", obs.ev)
	}
	if !errors.Is(obs.ev.Err, wantErr) {
		t.Errorf("Err = %v, want %v", obs.ev.Err, wantErr)
	}
	if obs.ev.Duration != 12*time.Millisecond {
		t.Errorf("Duration = %v, want 12ms", obs.ev.Duration)
	}
}

func TestStartVerifySpanObserverAndNilSafety(t *testing.T) {
	t.Parallel()

	stub := &spanObserverStub{}
	ctx, finish := telemetry.StartVerify(t.Context(), stub, telemetry.ModeAutonomous)
	if stub.startedMode != telemetry.ModeAutonomous {
		t.Fatalf("startedMode = %q, want %q", stub.startedMode, telemetry.ModeAutonomous)
	}
	if got := ctx.Value(testSpanKey); got != "span-42" {
		t.Fatalf("span context value = %v, want %q", got, "span-42")
	}
	if stub.finished {
		t.Fatal("span finished before callback")
	}

	finish(telemetry.VerifyEvent{
		Mode:    telemetry.ModeAutonomous,
		Outcome: telemetry.OutcomeSuccess,
	})
	if !stub.finished {
		t.Fatal("span finish callback did not run")
	}
	if stub.called {
		t.Fatal("OnVerify should not be called when SpanObserver.StartVerify handles the span")
	}

	// Nil context, nil observer, and NopObserver must never panic.
	//nolint:staticcheck // Intentionally verifying nil-context panic freedom.
	nilCtx, nilFinish := telemetry.StartVerify(nil, nil, telemetry.ModeDirect)
	if nilCtx == nil {
		t.Fatal("StartVerify(nil, nil, ...) returned nil context")
	}
	nilFinish(telemetry.VerifyEvent{})

	nopCtx, nopFinish := telemetry.StartVerify(t.Context(), telemetry.Nop(), telemetry.ModeDirect)
	if nopCtx == nil {
		t.Fatal("StartVerify with Nop() returned nil context")
	}
	nopFinish(telemetry.VerifyEvent{})

	// Defensive guard if a buggy SpanObserver returns (nil, nil).
	safeCtx, safeFinish := telemetry.StartVerify(t.Context(), nilReturningSpanObserver{}, telemetry.ModeDirect)
	if safeCtx == nil {
		t.Fatal("StartVerify with nil-returning SpanObserver returned nil context")
	}
	safeFinish(telemetry.VerifyEvent{})
}
