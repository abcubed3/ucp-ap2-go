// Package ap2bridge connects UCP dev.ucp.common.payment.ap2_mandate checkouts
// with AP2 v0.2 mandate verification and signed receipts inside the ucp module.
//
// # Checkout Authorization and Raw-JSON Gateway Helpers
//
// For both typed Go backends and raw-JSON reverse proxies, ap2bridge provides
// RFC 8785 JCS canonicalization excluding only the top-level "ap2" extension
// object ([CanonicalCheckoutWithoutAP2], [CheckoutDigest]), detached JWS
// merchant authorization signing ([SignCheckout], [SignCheckoutRaw]) and
// verification ([VerifyMerchantAuthorization], [VerifyMerchantAuthorizationRaw]),
// raw extraction ([ExtractAP2Block], [ExtractAP2BlockFromJSON]), and receipt
// splicing and verification ([AttachReceipts], [AttachReceiptsRaw],
// [VerifyReceipts], [VerifyReceiptsRaw], [MapVerificationError]).
//
// # Two-Phase Redemption Store and Completion Verification
//
// [VerifyCompletion] enforces UCP AP2 session locking, verifies Direct or
// Autonomous mandate chains (using either canonicalized checkout JSON or the
// [CompletionInput.ExpectedCheckoutDigest] + [CompletionInput.ExpectedTotal]
// fast-path), and emits active spans and structured
// [github.com/abcubed3/ucp-ap2-go/ucp/telemetry.AP2BridgeEvent] telemetry via
// [ucptelemetry.StartAP2Bridge].
//
// [RedemptionStore] and [RedemptionLease] coordinate atomic two-phase anti-replay
// and cumulative autonomous spend reservations across concurrent requests and
// gateway replicas. [RedemptionGuard] provides the default bounded in-memory
// implementation using an O(1)-peek / O(log N)-evict expiry min-heap and retains
// [RedemptionGuard.RecordRedemption] as a [RedemptionHook] adapter.
//
// # Middleware Wrappers
//
// [WrapCheckoutService] and [WrapEnvelopeHandler] wrap [transport.CheckoutService]
// and [transport.EnvelopeHandler] implementations with [CheckoutMiddlewareConfig]:
// passing non-AP2 checkouts through untouched, rejecting unsolicited "ap2"
// blocks with [ErrAP2NotNegotiated], populating "ucp" metadata prior to
// detached JWS signing on pre-completion turns, and enforcing fast-path digest
// verification, [RedemptionStore.Reserve] -> Commit/Release, and receipt
// attachment on CompleteCheckout.
//
// # UCP to AP2 Type Converters
//
// [ToAP2Money], [FromAP2Money], [SigningKeyToJWK], [JWKToSigningKey], and
// [ToAP2PaymentInstrument] convert and validate monetary values, discovery JWK
// signing keys, and payment instruments between ucp/schema, ucp/discovery, and
// ap2 types.
package ap2bridge
