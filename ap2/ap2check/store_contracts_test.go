package ap2check_test

import (
	"testing"
	"time"

	"ap2.abcubed3.dev/agent"
	"ap2.abcubed3.dev/ap2check"
	"ap2.abcubed3.dev/processor"
	"ap2.abcubed3.dev/provider"
)

func TestBuiltinAP2StoreContracts(t *testing.T) {
	t.Parallel()

	t.Run("MandateStore", func(t *testing.T) {
		t.Parallel()
		ap2check.RunMandateStoreSuite(t, func(_ *testing.T, maxEntries int, clock func() time.Time) agent.MandateStore {
			return agent.NewMemoryMandateStoreWithOptions(
				agent.WithMaxMandateEntries(maxEntries),
				agent.WithClock(clock),
			)
		})
	})

	t.Run("PaymentTokenStore", func(t *testing.T) {
		t.Parallel()
		ap2check.RunPaymentTokenStoreSuite(t, func(_ *testing.T, maxEntries int, clock func() time.Time) provider.PaymentTokenStore {
			return provider.NewMemoryPaymentTokenStoreWithOptions(
				provider.WithMaxTokenEntries(maxEntries),
				provider.WithClock(clock),
			)
		})
	})

	t.Run("SettlementStore", func(t *testing.T) {
		t.Parallel()
		ap2check.RunSettlementStoreSuite(t, func(_ *testing.T, maxSettledRefs int) processor.SettlementStore {
			return processor.NewMemorySettlementStoreWithOptions(
				processor.WithMaxSettledRefs(maxSettledRefs),
			)
		})
	})
}

func TestRealClockAndSkipCapacityAP2StoreContracts(t *testing.T) {
	t.Parallel()

	const simulatedUnbounded = 10_000

	t.Run("MandateStore", func(t *testing.T) {
		t.Parallel()
		ap2check.RunMandateStoreSuite(
			t,
			func(_ *testing.T, _ int, _ func() time.Time) agent.MandateStore {
				return agent.NewMemoryMandateStoreWithOptions(
					agent.WithMaxMandateEntries(simulatedUnbounded),
					agent.WithClock(time.Now),
				)
			},
			ap2check.WithRealClock(),
			ap2check.WithSkipCapacityCheck(),
			ap2check.WithClockSkewTolerance(25*time.Millisecond),
		)
	})

	t.Run("PaymentTokenStore", func(t *testing.T) {
		t.Parallel()
		ap2check.RunPaymentTokenStoreSuite(
			t,
			func(_ *testing.T, _ int, _ func() time.Time) provider.PaymentTokenStore {
				return provider.NewMemoryPaymentTokenStoreWithOptions(
					provider.WithMaxTokenEntries(simulatedUnbounded),
					provider.WithClock(time.Now),
				)
			},
			ap2check.WithRealClock(),
			ap2check.WithSkipCapacityCheck(),
			ap2check.WithClockSkewTolerance(25*time.Millisecond),
		)
	})

	t.Run("SettlementStore", func(t *testing.T) {
		t.Parallel()
		ap2check.RunSettlementStoreSuite(
			t,
			func(_ *testing.T, _ int) processor.SettlementStore {
				return processor.NewMemorySettlementStoreWithOptions(
					processor.WithMaxSettledRefs(simulatedUnbounded),
				)
			},
			ap2check.WithRealClock(),
			ap2check.WithSkipCapacityCheck(),
		)
	})
}
