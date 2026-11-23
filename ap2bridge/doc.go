// Package ap2bridge connects UCP dev.ucp.common.payment.ap2_mandate checkouts
// with AP2 v0.2 mandate verification and signed receipts without coupling the
// ucp and ap2 module dependency graphs.
//
// It provides RFC 8785 JCS canonicalization over raw checkout JSON payloads
// (excluding only the top-level "ap2" extension object), detached JWS merchant
// authorization signing and verification, UCP AP2 session lock enforcement,
// Direct and Autonomous mandate chain verification with an optional
// RecordRedemption anti-replay and cumulative-budget hook, and CheckoutReceipt /
// PaymentReceipt attachment and verification.
package ap2bridge
