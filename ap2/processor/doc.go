// Package processor implements the AP2 v0.2 Merchant Payment Processor (MPP)
// verification, pluggable [SettlementStore] replay and double-settlement
// protection (with configurable [NewMemorySettlementStoreWithOptions] and
// bounded [MemorySettlementStore] default), authorization dispatch, error
// surfacing via [Config.OnSettlementStoreError] and
// [SettleResult.SettlementStoreErr], and signed Success/Rejection
// PaymentReceipt issuance flow.
package processor
