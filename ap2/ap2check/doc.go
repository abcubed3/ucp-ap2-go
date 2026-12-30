// Package ap2check provides reusable contract test suites for verifying custom
// durable implementations of the AP2 v0.2 role storage SPIs:
// [ap2.abcubed3.dev/agent.MandateStore],
// [ap2.abcubed3.dev/provider.PaymentTokenStore], and
// [ap2.abcubed3.dev/processor.SettlementStore].
//
// Run [RunMandateStoreSuite], [RunPaymentTokenStoreSuite], and
// [RunSettlementStoreSuite] with `go test -race` in your store package's test
// suite to validate sentinel errors, state transitions, concurrency safety,
// deterministic expiry, and optional roundtrip-reduction extensions.
package ap2check
