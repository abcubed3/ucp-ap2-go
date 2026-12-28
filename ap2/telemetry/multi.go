package telemetry

import "context"

// MultiObserver fans out AP2 verification and role operation telemetry to
// multiple [Observer] implementations.
type MultiObserver struct {
	observers []Observer
}

var (
	_ Observer     = (*MultiObserver)(nil)
	_ SpanObserver = (*MultiObserver)(nil)
	_ RoleObserver = (*MultiObserver)(nil)
)

// NewMultiObserver composes observers into a single [Observer]. Nil and
// [NopObserver] entries are ignored, nested [*MultiObserver] values are
// flattened, 0 active observers return [Nop], and 1 active observer is
// returned directly without wrapper overhead.
func NewMultiObserver(observers ...Observer) Observer {
	flat := make([]Observer, 0, len(observers))
	for _, obs := range observers {
		if obs == nil {
			continue
		}
		if _, isNop := obs.(NopObserver); isNop {
			continue
		}
		if mo, ok := obs.(*MultiObserver); ok {
			if mo != nil {
				flat = append(flat, mo.observers...)
			}
			continue
		}
		flat = append(flat, obs)
	}
	switch len(flat) {
	case 0:
		return Nop()
	case 1:
		return flat[0]
	default:
		return &MultiObserver{observers: flat}
	}
}

// OnVerify implements [Observer].
func (m *MultiObserver) OnVerify(ctx context.Context, ev VerifyEvent) {
	if m == nil {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	for _, obs := range m.observers {
		obs.OnVerify(ctx, ev)
	}
}

// StartVerify implements [SpanObserver].
func (m *MultiObserver) StartVerify(ctx context.Context, mode string) (context.Context, func(VerifyEvent)) {
	if m == nil || len(m.observers) == 0 {
		return ctx, nopFinish
	}
	ends := make([]func(VerifyEvent), 0, len(m.observers))
	for _, obs := range m.observers {
		var end func(VerifyEvent)
		ctx, end = StartVerify(ctx, obs, mode)
		ends = append(ends, end)
	}
	return ctx, func(ev VerifyEvent) {
		for i := len(ends) - 1; i >= 0; i-- {
			ends[i](ev)
		}
	}
}

// StartRoleOp implements [RoleObserver].
func (m *MultiObserver) StartRoleOp(ctx context.Context, role, op string) (context.Context, func(RoleEvent)) {
	if m == nil || len(m.observers) == 0 {
		return ctx, nopRoleFinish
	}
	ends := make([]func(RoleEvent), 0, len(m.observers))
	for _, obs := range m.observers {
		var end func(RoleEvent)
		ctx, end = StartRoleOp(ctx, obs, role, op)
		ends = append(ends, end)
	}
	return ctx, func(ev RoleEvent) {
		for i := len(ends) - 1; i >= 0; i-- {
			ends[i](ev)
		}
	}
}
