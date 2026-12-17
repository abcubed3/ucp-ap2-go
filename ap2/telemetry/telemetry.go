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

// HashMode values recorded on VerifyEvent.HashMode and RoleEvent.HashMode.
const (
	HashModeSDHash        = "sd_hash"
	HashModeIssuerJWTHash = "issuer_jwt_hash"
	HashModeNone          = "none"
)

// AP2 v0.2 role identifiers recorded on RoleEvent.Role.
const (
	RoleAgent      = "shopping_agent"
	RoleProvider   = "credential_provider"
	RoleProcessor  = "merchant_payment_processor"
	RoleDelegation = "openid4vp_dpc"
	RoleDispute    = "dispute_auditor"
)

// VerifyEvent summarizes a single AP2 mandate chain verification invocation.
type VerifyEvent struct {
	Mode          string
	VCT           string
	ChainDepth    int
	HashMode      string
	SDAlg         string
	ReceiptStatus string
	Outcome       string
	ErrCode       string
	Err           error
	Duration      time.Duration
}

// RoleEvent summarizes an AP2 v0.2 multi-role operation invocation (Shopping
// Agent signing/receipt handling, Credential Provider token issuance, MPP
// settlement, OpenID4VP DPC verification, or 5-step Dispute auditing).
type RoleEvent struct {
	Role          string
	Operation     string
	VCT           string
	ChainDepth    int
	HashMode      string
	SDAlg         string
	ReceiptStatus string
	Outcome       string
	ErrCode       string
	Err           error
	Duration      time.Duration
}

// RoleObserver extends [Observer] with active span lifecycle hooks for AP2
// v0.2 role operations.
type RoleObserver interface {
	Observer
	StartRoleOp(ctx context.Context, role, op string) (context.Context, func(RoleEvent))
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

func nopRoleFinish(RoleEvent) {}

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

// StartRoleOp begins an active role operation span when obs implements
// [RoleObserver], returning a zero-allocation no-op callback otherwise.
func StartRoleOp(ctx context.Context, obs Observer, role, op string) (context.Context, func(RoleEvent)) {
	if ctx == nil {
		ctx = context.Background()
	}
	obs = Safe(obs)
	if _, isNop := obs.(NopObserver); isNop {
		return ctx, nopRoleFinish
	}
	if ro, ok := obs.(RoleObserver); ok {
		spanCtx, finish := ro.StartRoleOp(ctx, role, op)
		if spanCtx != nil {
			ctx = spanCtx
		}
		if finish == nil {
			return ctx, nopRoleFinish
		}
		return ctx, finish
	}
	return ctx, nopRoleFinish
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
