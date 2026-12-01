// Package telemetry defines zero-dependency verification lifecycle hooks for ap2.
package telemetry

import (
	"context"
	"time"
)

// Verification mode values recorded on VerifyEvent.Mode.
const (
	ModeDirect     = "direct"
	ModeAutonomous = "autonomous"
)

// Verification outcome values recorded on VerifyEvent.Outcome.
const (
	OutcomeSuccess = "success"
	OutcomeFailure = "failure"
)

// VerifyEvent summarizes a single AP2 mandate chain verification invocation.
type VerifyEvent struct {
	Mode     string
	Outcome  string
	ErrCode  string
	Err      error
	Duration time.Duration
}

// Observer receives read-only notifications when mandate verification finishes.
// Implementations must not mutate verification inputs or panic.
type Observer interface {
	OnVerify(ctx context.Context, ev VerifyEvent)
}

// SpanObserver extends [Observer] with active span lifecycle hooks so adapters
// (such as OpenTelemetry) can attach spans to context.Context before mandate
// verification executes and close them when the returned callback runs.
type SpanObserver interface {
	Observer
	StartVerify(ctx context.Context, mode string) (context.Context, func(VerifyEvent))
}

// NopObserver is a zero-allocation no-op [Observer] implementation.
type NopObserver struct{}

// OnVerify implements [Observer] as a no-op.
func (NopObserver) OnVerify(context.Context, VerifyEvent) {}

var defaultNop Observer = NopObserver{}

func nopFinish(VerifyEvent) {}

// Nop returns a shared zero-allocation no-op [Observer].
func Nop() Observer {
	return defaultNop
}

// Safe returns obs if non-nil, or a shared zero-allocation no-op [Observer] otherwise.
func Safe(obs Observer) Observer {
	if obs == nil {
		return defaultNop
	}
	return obs
}

// StartVerify begins a verification lifecycle scope using obs when it
// implements [SpanObserver], falling back to obs.OnVerify when it only
// implements [Observer], or a no-op when obs is nil or [NopObserver].
func StartVerify(ctx context.Context, obs Observer, mode string) (context.Context, func(VerifyEvent)) {
	if ctx == nil {
		ctx = context.Background()
	}
	obs = Safe(obs)
	if _, isNop := obs.(NopObserver); isNop {
		return ctx, nopFinish
	}
	if so, ok := obs.(SpanObserver); ok {
		spanCtx, finish := so.StartVerify(ctx, mode)
		if spanCtx != nil {
			ctx = spanCtx
		}
		if finish == nil {
			return ctx, nopFinish
		}
		return ctx, finish
	}
	return ctx, func(ev VerifyEvent) {
		if ev.Mode == "" {
			ev.Mode = mode
		}
		obs.OnVerify(ctx, ev)
	}
}
