package verify

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ap2/telemetry"
)

// VerifyDirect performs pure, stateless verification of a human-present AP2 v0.2
// Direct Checkout and Payment Mandate pair.
//
//nolint:revive // VerifyDirect name is required by the AP2 SDK specification.
func VerifyDirect(input DirectV2Input, opts ChainVerifyOptions) (*VerifiedChainSummary, error) {
	return VerifyDirectV2Context(context.Background(), input, opts)
}

// VerifyDirectContext performs pure, stateless verification of a human-present
// AP2 v0.2 Direct Checkout and Payment Mandate pair under ctx, propagating active
// spans through [telemetry.StartVerify].
//
//nolint:revive // VerifyDirectContext name is required by the AP2 SDK specification.
func VerifyDirectContext(ctx context.Context, input DirectV2Input, opts ChainVerifyOptions) (*VerifiedChainSummary, error) {
	return VerifyDirectV2Context(effectiveContext(ctx, nil), input, opts)
}

// VerifyAutonomous performs pure, stateless verification of delegated AP2 v0.2
// Autonomous Checkout and Payment `dSD-JWT` chains.
//
//nolint:revive // VerifyAutonomous name is required by the AP2 SDK specification.
func VerifyAutonomous(input AutonomousV2Input, opts ChainVerifyOptions) (*VerifiedChainSummary, error) {
	return VerifyAutonomousV2Context(context.Background(), input, opts)
}

// VerifyAutonomousContext performs pure, stateless verification of delegated
// AP2 v0.2 Autonomous Checkout and Payment `dSD-JWT` chains under ctx,
// propagating active spans through [telemetry.StartVerify].
//
//nolint:revive // VerifyAutonomousContext name is required by the AP2 SDK specification.
func VerifyAutonomousContext(ctx context.Context, input AutonomousV2Input, opts ChainVerifyOptions) (*VerifiedChainSummary, error) {
	return VerifyAutonomousV2Context(effectiveContext(ctx, nil), input, opts)
}

func effectiveContext(primary, fallback context.Context) context.Context {
	if primary != nil {
		return primary
	}
	if fallback != nil {
		return fallback
	}
	return context.Background()
}

func finishVerifyEvent(endSpan func(telemetry.VerifyEvent), ev *telemetry.VerifyEvent, clk func() time.Time, start time.Time, errPtr *error) {
	if ev == nil {
		ev = &telemetry.VerifyEvent{}
	}
	out := *ev
	out.Outcome = telemetry.OutcomeSuccess
	out.Duration = clk().Sub(start)
	if *errPtr != nil {
		out.Outcome = telemetry.OutcomeFailure
		if out.ErrCode == "" {
			out.ErrCode = ErrorCode(*errPtr)
		}
		out.Err = *errPtr
	}
	endSpan(out)
}

func checkMandateExpiration(claims map[string]any, expiresAt int64, now time.Time, skew time.Duration, allowMissing bool) error {
	nowUnix := now.Unix()
	if skew < 0 {
		skew = 0
	}
	skewSec := int64(skew.Seconds())

	if rawNBF, hasNBF := claims["nbf"]; hasNBF {
		nbf, err := parseNumericClaim(rawNBF)
		if err != nil {
			return fmt.Errorf("%w: invalid nbf: %w", ErrNotYetValid, err)
		}
		if nowUnix <= math.MaxInt64-skewSec && nowUnix+skewSec < nbf {
			return fmt.Errorf("%w: current time %d precedes nbf %d", ErrNotYetValid, nowUnix, nbf)
		}
	}

	hasValidExp := false
	if rawExp, hasExp := claims["exp"]; hasExp {
		exp, err := parseNumericClaim(rawExp)
		if err != nil {
			return fmt.Errorf("%w: invalid exp: %w", ErrExpired, err)
		}
		effectiveNow := int64(math.MinInt64)
		if nowUnix >= math.MinInt64+skewSec {
			effectiveNow = nowUnix - skewSec
		}
		if effectiveNow >= exp {
			return fmt.Errorf("%w: current time %d reached exp %d", ErrExpired, nowUnix, exp)
		}
		hasValidExp = true
	}

	if allowMissing || expiresAt > 0 || hasValidExp {
		return nil
	}
	return fmt.Errorf("%w: mandate must declare exp or expires_at", ErrExpired)
}

func parseNumericClaim(v any) (int64, error) {
	switch x := v.(type) {
	case json.Number:
		if i, err := x.Int64(); err == nil {
			return i, nil
		}
		f, err := x.Float64()
		if err != nil {
			return 0, err
		}
		return floatToInt64Checked(f)
	case float64:
		return floatToInt64Checked(x)
	case int64:
		return x, nil
	default:
		return 0, fmt.Errorf("unexpected numeric type %T (RFC 7519 NumericDate must be a JSON number)", v)
	}
}

func floatToInt64Checked(f float64) (int64, error) {
	const (
		minInt64Float = -9223372036854775808.0 // -2^63
		maxInt64Float = 9223372036854775808.0  //  2^63 (exclusive upper bound)
	)
	if math.IsNaN(f) || math.IsInf(f, 0) || f < minInt64Float || f >= maxInt64Float {
		return 0, fmt.Errorf("numeric claim %v out of int64 range", f)
	}
	return int64(f), nil
}
