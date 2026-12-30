package embedded

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"ucp.abcubed3.dev/payment"
	"ucp.abcubed3.dev/schema"
	"ucp.abcubed3.dev/telemetry"
	"ucp.abcubed3.dev/transport"
)

const (
	// DefaultReconcilePollInterval is the initial backoff interval when polling
	// GetCheckout after `action.done`.
	DefaultReconcilePollInterval = 250 * time.Millisecond
	// DefaultReconcileMaxInterval caps per-poll backoff delay during reconciliation.
	DefaultReconcileMaxInterval = 4 * time.Second
	// DefaultReconcileMaxWait bounds GetCheckout reconciliation polling after `action.done`.
	DefaultReconcileMaxWait = 30 * time.Second
)

var (
	// ErrInvalidReconcileInput indicates a missing getter or checkout ID for reconciliation.
	ErrInvalidReconcileInput = errors.New("embedded: invalid action reconciliation input")
)

// ActionTrigger identifies which host or frame event initiated GetCheckout
// reconciliation for an in-flight Embedded Action.
type ActionTrigger string

// Embedded Action reconciliation trigger values accepted by [ReconcileActionOutcome].
const (
	ActionTriggerDone      ActionTrigger = "action.done"
	ActionTriggerError     ActionTrigger = "action.error"
	ActionTriggerTimeout   ActionTrigger = "timeout"
	ActionTriggerDismissed ActionTrigger = "dismissed"
)

// CheckoutGetter fetches the authoritative server-side checkout state during
// Embedded Action reconciliation. Hosts MUST never call UpdateCheckout or
// CompleteCheckout while status is `complete_in_progress`.
type CheckoutGetter func(ctx context.Context, checkoutID string) (*schema.Checkout, error)

// ReconcileConfig configures bounded GetCheckout polling after `action.done`.
type ReconcileConfig struct {
	PollInterval time.Duration
	MaxInterval  time.Duration
	MaxWait      time.Duration
	Clock        func() time.Time
	ActionType   string
	Telemetry    telemetry.Hook
}

func (c ReconcileConfig) normalized() ReconcileConfig {
	if c.PollInterval <= 0 {
		c.PollInterval = DefaultReconcilePollInterval
	}
	if c.MaxInterval <= 0 {
		c.MaxInterval = DefaultReconcileMaxInterval
	}
	if c.MaxInterval < c.PollInterval {
		c.MaxInterval = c.PollInterval
	}
	if c.MaxWait <= 0 {
		c.MaxWait = DefaultReconcileMaxWait
	}
	if c.Clock == nil {
		c.Clock = time.Now
	}
	return c
}

// ReconcileOutcome summarizes the authoritative result of reconciling an
// Embedded Action via GetCheckout.
type ReconcileOutcome struct {
	Checkout            *schema.Checkout
	NextActions         map[string][]schema.PaymentAction
	ContinueURLFallback string
	Polls               int
	Completed           bool
}

// EffectiveActionDeadline computes min(now + actionTimeout, checkoutExpiresAt).
// When checkoutExpiresAt is already at or before now, ok is false.
func EffectiveActionDeadline(now time.Time, actionTimeout time.Duration, checkoutExpiresAt time.Time) (deadline time.Time, ok bool) {
	if !checkoutExpiresAt.IsZero() && !checkoutExpiresAt.After(now) {
		return checkoutExpiresAt, false
	}
	if actionTimeout > 0 {
		deadline = now.Add(actionTimeout)
	}
	if !checkoutExpiresAt.IsZero() && (deadline.IsZero() || checkoutExpiresAt.Before(deadline)) {
		deadline = checkoutExpiresAt
	}
	return deadline, !deadline.IsZero()
}

// ReconcileActionOutcome reconciles an Embedded Action lifecycle trigger using
// read-only GetCheckout queries:
//   - [ActionTriggerError], [ActionTriggerTimeout], and [ActionTriggerDismissed]
//     perform exactly one authoritative GetCheckout call before falling back to
//     checkout.continue_url when not completed.
//   - [ActionTriggerDone] polls GetCheckout with bounded backoff up to cfg.MaxWait
//     (default 30s, clamped to checkout.expires_at) until status transitions away
//     from `complete_in_progress` or a distinct next authentication action appears
//     (for example, DDC -> 3DS Challenge), returning ContinueURLFallback if still pending.
func ReconcileActionOutcome(
	ctx context.Context,
	getCheckout CheckoutGetter,
	checkoutID string,
	currentActionID string,
	trigger ActionTrigger,
	cfg ReconcileConfig,
) (*ReconcileOutcome, error) {
	if getCheckout == nil || strings.TrimSpace(checkoutID) == "" {
		return nil, fmt.Errorf("%w: checkout getter and checkout_id are required", ErrInvalidReconcileInput)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	cfg = cfg.normalized()
	start := cfg.Clock()
	spanCtx, endAction := telemetry.StartPaymentAction(ctx, cfg.Telemetry, cfg.ActionType, telemetry.ActionEventReconciled)
	out, err := reconcileActionOutcomeLoop(spanCtx, getCheckout, checkoutID, currentActionID, trigger, cfg)
	ev := telemetry.PaymentActionEvent{
		ActionType:     cfg.ActionType,
		LifecycleEvent: telemetry.ActionEventReconciled,
		Outcome:        "success",
		Duration:       cfg.Clock().Sub(start),
		Err:            err,
	}
	if err != nil {
		ev.Outcome = "failure"
		if errors.Is(err, context.DeadlineExceeded) {
			ev.DiagnosticCode = "timeout"
		}
	} else if out != nil {
		if len(out.NextActions) > 0 && ev.ActionType == "" {
			for k, list := range out.NextActions {
				ev.ActionType = k
				if len(list) > 0 {
					ev.ActionURL = list[0].Config.URL
				}
				break
			}
		}
		if out.ContinueURLFallback != "" {
			ev.LifecycleEvent = telemetry.ActionEventFallbackContinueURL
			ev.ActionURL = out.ContinueURLFallback
			ev.Outcome = "fallback"
		}
		if trigger == ActionTriggerTimeout {
			ev.DiagnosticCode = "timeout"
		}
	}
	endAction(ev)
	return out, err
}

func reconcileActionOutcomeLoop(
	ctx context.Context,
	getCheckout CheckoutGetter,
	checkoutID string,
	currentActionID string,
	trigger ActionTrigger,
	cfg ReconcileConfig,
) (*ReconcileOutcome, error) {

	switch trigger {
	case ActionTriggerError, ActionTriggerTimeout, ActionTriggerDismissed:
		chk, err := getCheckout(ctx, checkoutID)
		if err != nil {
			return nil, err
		}
		if chk == nil {
			return nil, fmt.Errorf("%w: nil checkout returned", ErrInvalidReconcileInput)
		}
		if chk.ID != "" && chk.ID != checkoutID {
			return nil, fmt.Errorf("%w: returned checkout id %q does not match %q", ErrInvalidReconcileInput, chk.ID, checkoutID)
		}
		nextActions := payment.FindAuthenticationActions(chk.Actions)
		completed := chk.Status == "completed"
		fallback := ""
		if !completed {
			fallback = validatedContinueURLFallback(chk.ContinueURL)
		}
		return &ReconcileOutcome{
			Checkout:            chk,
			NextActions:         nextActions,
			ContinueURLFallback: fallback,
			Polls:               1,
			Completed:           completed,
		}, nil

	case ActionTriggerDone:
		start := cfg.Clock()
		_, hasDeadline := EffectiveActionDeadline(start, cfg.MaxWait, time.Time{})
		interval := cfg.PollInterval
		polls := 0

		for {
			chk, err := getCheckout(ctx, checkoutID)
			if err != nil {
				return nil, err
			}
			if chk == nil {
				return nil, fmt.Errorf("%w: nil checkout returned", ErrInvalidReconcileInput)
			}
			if chk.ID != "" && chk.ID != checkoutID {
				return nil, fmt.Errorf("%w: returned checkout id %q does not match %q", ErrInvalidReconcileInput, chk.ID, checkoutID)
			}
			polls++

			nextActions := payment.FindAuthenticationActions(chk.Actions)
			completed := chk.Status == "completed"
			if chk.Status != "complete_in_progress" || hasNextAuthenticationAction(nextActions, currentActionID) {
				fallback := ""
				if !completed && chk.Status != "complete_in_progress" {
					fallback = validatedContinueURLFallback(chk.ContinueURL)
				}
				return &ReconcileOutcome{
					Checkout:            chk,
					NextActions:         nextActions,
					ContinueURLFallback: fallback,
					Polls:               polls,
					Completed:           completed,
				}, nil
			}

			var checkoutExp time.Time
			if chk.ExpiresAt != "" {
				if parsed, pErr := time.Parse(time.RFC3339Nano, chk.ExpiresAt); pErr == nil {
					checkoutExp = parsed
				}
			}
			now := cfg.Clock()
			deadline, ok := EffectiveActionDeadline(start, cfg.MaxWait, checkoutExp)
			if !ok || (hasDeadline && !now.Before(deadline)) || !now.Before(deadline) {
				return &ReconcileOutcome{
					Checkout:            chk,
					NextActions:         nextActions,
					ContinueURLFallback: validatedContinueURLFallback(chk.ContinueURL),
					Polls:               polls,
					Completed:           false,
				}, nil
			}

			wait := min(interval, deadline.Sub(now))
			if wait <= 0 {
				return &ReconcileOutcome{
					Checkout:            chk,
					NextActions:         nextActions,
					ContinueURLFallback: validatedContinueURLFallback(chk.ContinueURL),
					Polls:               polls,
					Completed:           false,
				}, nil
			}

			timer := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				timer.Stop()
				return nil, ctx.Err()
			case <-timer.C:
			}
			interval = min(interval*2, cfg.MaxInterval)
		}

	default:
		return nil, fmt.Errorf("%w: unsupported trigger %q", ErrInvalidReconcileInput, trigger)
	}
}

func validatedContinueURLFallback(raw string) string {
	if raw == "" {
		return ""
	}
	if _, err := transport.ValidateContinueURL(raw); err != nil {
		return ""
	}
	return raw
}

func hasNextAuthenticationAction(actions map[string][]schema.PaymentAction, currentActionID string) bool {
	for _, list := range actions {
		for _, act := range list {
			if act.ID != "" && act.ID != currentActionID {
				return true
			}
		}
	}
	return false
}
