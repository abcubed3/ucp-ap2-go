// Package processor implements the AP2 v0.2 Merchant Payment Processor (MPP)
// verification, pluggable [SettlementStore] replay and double-settlement
// protection (with bounded [MemorySettlementStore] default), authorization
// dispatch, and signed Success/Rejection PaymentReceipt issuance flow.
package processor
