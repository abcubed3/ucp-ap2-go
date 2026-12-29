package ucpcheck_test

import (
	"testing"
	"time"

	"ucp.abcubed3.dev/ap2bridge"
	"ucp.abcubed3.dev/transport"
	"ucp.abcubed3.dev/transport/a2a"
	"ucp.abcubed3.dev/transport/mcp"
	"ucp.abcubed3.dev/ucpcheck"
	"ucp.abcubed3.dev/webhooks"
)

func TestBuiltinStoreContracts(t *testing.T) {
	t.Parallel()

	t.Run("CheckoutSessionStore", func(t *testing.T) {
		t.Parallel()
		ucpcheck.RunCheckoutSessionStoreSuite(t, func(_ *testing.T, maxEntries int, defaultTTL time.Duration, clock func() time.Time) transport.CheckoutSessionStore {
			return transport.NewMemoryCheckoutSessionStore(maxEntries, defaultTTL, clock)
		})
	})

	t.Run("IdempotencyStore", func(t *testing.T) {
		t.Parallel()
		ucpcheck.RunIdempotencyStoreSuite(t, func(_ *testing.T, maxEntries int, clock func() time.Time) transport.IdempotencyStore {
			return transport.NewMemoryIdempotencyStore(maxEntries, clock)
		})
	})

	t.Run("RedemptionStore", func(t *testing.T) {
		t.Parallel()
		ucpcheck.RunRedemptionStoreSuite(t, func(_ *testing.T, maxEntries int, defaultTTL time.Duration, clock func() time.Time) ap2bridge.RedemptionStore {
			return ap2bridge.NewRedemptionGuard(
				ap2bridge.WithMaxRedemptions(maxEntries),
				ap2bridge.WithDefaultTTL(defaultTTL),
				ap2bridge.WithClock(clock),
			)
		})
	})

	t.Run("DeduplicationStore", func(t *testing.T) {
		t.Parallel()
		ucpcheck.RunDeduplicationStoreSuite(t, func(_ *testing.T, maxEntries int, clock func() time.Time) webhooks.DeduplicationStore {
			return webhooks.NewMemoryDeduplicationStore(maxEntries, clock)
		})
	})

	t.Run("MCPSessionStore", func(t *testing.T) {
		t.Parallel()
		ucpcheck.RunMCPSessionStoreSuite(t, func(_ *testing.T, maxSessions int, clock func() time.Time) mcp.SessionStore {
			return mcp.NewMemorySessionStore(maxSessions, clock)
		})
	})

	t.Run("A2ATaskStore", func(t *testing.T) {
		t.Parallel()
		ucpcheck.RunA2ATaskStoreSuite(t, func(_ *testing.T, maxTasks int, clock func() time.Time) a2a.TaskStore {
			return a2a.NewMemoryTaskStore(maxTasks, clock)
		})
	})
}
