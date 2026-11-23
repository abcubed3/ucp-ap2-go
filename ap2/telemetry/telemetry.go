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
	Duration time.Duration
}

// Observer receives read-only notifications when mandate verification finishes.
// Implementations must not mutate verification inputs or panic.
type Observer interface {
	OnVerify(ctx context.Context, ev VerifyEvent)
}

// NopObserver is a zero-allocation no-op Observer implementation.
type NopObserver struct{}

// OnVerify implements Observer as a no-op.
func (NopObserver) OnVerify(context.Context, VerifyEvent) {}
