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
