// Package provider implements the AP2 v0.2 Credential Provider (CP) role,
// including atomic budget-reserving [PaymentTokenStore] storage (with
// [NewMemoryPaymentTokenStoreWithOptions], [NewMemoryPaymentTokenStoreWithClock],
// [RecurrencePaymentTokenStore], [CommitAtPaymentTokenStore], and
// [ContextReferenceStore]), scoped composite JWS and opaque payment token
// issuance, and MPP receipt finalization.
package provider
