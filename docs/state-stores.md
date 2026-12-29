# Scaling & State Stores Guide

Single-instance Go servers work out of the box with zero external databases using built-in, bounded in-memory defaults.

When running **multiple replicas** behind a load balancer—or when state must survive restarts—plug in shared atomic backends (such as Redis, PostgreSQL, or Cloud Spanner) for the stores below and verify them against the reusable contract suites in `ucp/ucpcheck`.

---

## The 5 pluggable stores

| Store | Package | Key Scope | What it shares across replicas | Typical Serialized Size |
| --- | --- | --- | --- | --- |
| `CheckoutSessionStore` | `ucp/transport` | `(MerchantID, CheckoutID)` | `*negotiate.NegotiatedSession` (`Capabilities`, `CapabilityMap`, `ActiveCapabilities`, `ActiveExtensions`), `AP2Locked`, `CompleteInProgress`, `CheckoutHash`, `TotalAmount`, `Currency`, `LineItemSKUs`, and `ExpiresAt`. | **~1–2 KB** per active checkout |
| `IdempotencyStore` | `ucp/transport` | `(MerchantID, AgentScope, Operation, ResourceID, Key)` | In-flight request leases (with fencing `Token`), JCS request hash, and cached responses. | ~0.5–4 KB (depends on cached response body) |
| `RedemptionStore` | `ucp/ap2bridge` | `(tenantID, JTI \| digest \| openMandateKey)` | Two-phase closed-mandate replay protection and cumulative Autonomous Open Mandate spend ledgers. | ~128–256 bytes per entry |
| `DeduplicationStore` | `ucp/webhooks` | `(event.MerchantID, eventID)` | Webhook event processing leases (with internal token fencing) and processed-event markers. | ~64–128 bytes per event |
| `SessionStore` | `ucp/transport/mcp` | `sessionID` (bound to `Owner`) | `Mcp-Session-Id` ownership, protocol version, and sliding idle timeouts across pods. | ~128–256 bytes per session |

> **Capacity planning note for `CheckoutSessionStore`:** Each `CheckoutSessionRecord` embeds `*negotiate.NegotiatedSession` (containing `Capabilities`, `CapabilityMap`, `ActiveCapabilities`, and `ActiveExtensions` alongside checkout digest, total, currency, `CompleteInProgress`, and line-item SKUs). Budget **~1–2 KB** per active checkout record (plus backend key/index overhead) rather than a minimal hash-only entry.
>
> **AP2 role storage SPIs (`ap2/agent`, `ap2/provider`, `ap2/processor`):**
> - **`ap2/agent.MandateStore`** (default: bounded `agent.MemoryMandateStore`) — acquires exclusive anti-double-spend leases per Open Mandate handle before issuing closed chains and unlocks handles upon verified `unresolved_constraint` Rejection Receipts; implements optional `agent.SignLeaseUsageStore` (`AcquireSignLeaseWithUsage`) to return post-lock `UsageStats` in the same roundtrip.
> - **`ap2/provider.PaymentTokenStore`** (default: bounded `provider.MemoryPaymentTokenStore` / `provider.NewMemoryPaymentTokenStoreWithClock`) — enforces atomic cumulative budget and `max_occurrences` reservation across concurrent token issuances; implements optional `provider.RecurrencePaymentTokenStore` (`ReserveWithRecurrence`) to enforce `max_occurrences` atomically in a single roundtrip and optional `CommitAt(ctx, ref, now)` so `CredentialProvider.RecordPaymentReceipt` stamps `lastUsed` deterministically from the provider `Clock`.
> - **`ap2/processor.SettlementStore`** (default: bounded `processor.MemorySettlementStore`) — enforces atomic `BeginSettlement` / `FinishSettlement` replay and concurrent double-settlement protection keyed by `ClosedPaymentReference` across MPP replicas (`FinishSettlement` runs with `context.WithoutCancel(ctx)` so mid-flight client disconnects cannot strand in-flight locks).

---

## Required invariants, sentinel errors, and HTTP status codes

Every custom backend must return (or wrap with `%w`) the exact sentinel errors below so `transport.HTTPStatusForError`, `ap2bridge.MapVerificationError`, and `webhooks.NewReceiverHandler` map failures to the expected HTTP status codes:

| Store | Sentinel Error | HTTP Status | When to return it |
| --- | --- | --- | --- |
| `transport.CheckoutSessionStore` | `transport.ErrInvalidRequest` | `400` | `UpsertAndLock` called with an empty `key.CheckoutID`. |
| `transport.CheckoutSessionStore` | `negotiate.ErrAP2SessionLockViolation` (`transport.ErrSessionLocked`) | `409` | `UpsertAndLock` attempts to downgrade `AP2Locked` from `true` to `false` on an unexpired record. |
| `transport.CheckoutSessionStore` | `negotiate.ErrAP2SessionStateUnknown` (`transport.ErrAP2SessionStateUnknown`) | `409` | Returned by `EnvelopeEngine` on cache miss when AP2 cannot be ruled out and no `CheckoutStateResolver` resolves the record. |
| `transport.CheckoutSessionStore` | `transport.ErrCapacityExceeded` | `503` | Bounded store is full of unexpired AP2-locked entries and refuses to evict them. |
| `transport.IdempotencyStore` | `transport.ErrIdempotencyMismatch` (wraps `transport.ErrConflict`) | `409` | `Acquire` sees the same 5-tuple key with a different canonical JCS request hash (in-flight or completed). |
| `transport.IdempotencyStore` | `transport.ErrConflict` | `409` | Concurrent in-flight `Acquire` with matching hash, or `Complete` called with a stale/unknown/already-completed `lease.Token`. |
| `transport.IdempotencyStore` | `transport.ErrCapacityExceeded` | `503` | Bounded store is full of active in-flight leases and cannot evict a completed or expired entry. |
| `ap2bridge.RedemptionStore` | `ap2bridge.ErrReplayDetected` | `409` | `Reserve` encounters a duplicate `ClosedCheckoutJTI`, `ClosedPaymentJTI`, `CheckoutMandateHash`, or `PaymentMandateHash` (in-flight or committed) within the same `tenantID`, or a `nil` summary. |
| `ap2bridge.RedemptionStore` | `ap2bridge.ErrCumulativeBudgetExceeded` | `422` | `Reserve` would cause committed + pending Autonomous spend for `(tenantID, openMandateKey)` to exceed `OpenPaymentMaxAmount`, or currencies mismatch. |
| `ap2bridge.RedemptionStore` | `ap2bridge.ErrLeaseExpired` | `409` | `Commit` called after the reservation's `leaseTTL` expired or after `Release`. |
| `ap2bridge.RedemptionStore` | `ap2bridge.ErrCapacityExceeded` | `503` | Bounded table is full of unexpired replay-protection or budget entries (fail closed; never evict unexpired records). |
| `webhooks.DeduplicationStore` | `webhooks.ErrDeduplicationInFlight` | `503` | Another worker holds an active processing lease for `(scope, eventID)` or the store is full of active in-flight leases so the sender retries safely. |
| `mcp.SessionStore` | `transport.ErrInvalidRequest` | `400` | `Create` called with an empty `rec.ID`. |
| `mcp.SessionStore` | `transport.ErrNotFound` | `404` | `ValidateAndTouch` or `Delete` targets an unknown or expired `sessionID`. |
| `mcp.SessionStore` | `transport.ErrUnauthorized` | `401` | `ValidateAndTouch` or `Delete` caller `owner` does not match the non-empty recorded `rec.Owner`. |

---

## Per-store behavioral guarantees

### 1. `transport.CheckoutSessionStore`
* **Key scoping:** Always key by `(MerchantID, CheckoutID)`.
* **AP2 lock monotonicity:** Upgrading `AP2Locked` from `false` to `true` is allowed; downgrading `true` to `false` on an unexpired entry must fail with `negotiate.ErrAP2SessionLockViolation`. Once an entry expires, a new unlocked record may be created.
* **Priority eviction & fail-closed capacity:** Bounded stores must evict unlocked entries before AP2-locked entries. If all slots hold unexpired AP2-locked records, fail closed with `transport.ErrCapacityExceeded`.
* **Terminal cleanup:** Delete the entry when the checkout completes or cancels.
* **Cache-miss recovery & automatic backfill:** If checkouts can outlive your cache TTL, configure `transport.WithCheckoutStateResolver` on `EnvelopeEngine` / `ServiceWrapper` (and optionally `CheckoutMiddlewareConfig.CheckoutStateResolver` for standalone `ap2bridge` wrappers). On a cache miss, `EnvelopeEngine` resolves the record, backfills `CheckoutSessionStore.UpsertAndLock`, and attaches the resolved `*CheckoutSessionRecord` to `transport.CallContext`. `ap2bridge` still fails closed with `verify.ErrMissingCheckoutBinding` (`400`) if the resolver misses or returns a record missing `CheckoutHash` or `Currency`.

### 2. `transport.IdempotencyStore`
* **Key scoping:** Always key by all five fields `(MerchantID, AgentScope, Operation, ResourceID, Key)`.
* **Payload hash enforcement:** Compare the RFC 8785 JCS SHA-256 hash on both in-flight and completed records; reject mismatches with `transport.ErrIdempotencyMismatch`.
* **Expired-lease takeover & token fencing:** If an in-flight lease expires (`now >= lease.ExpiresAt`), a retrying `Acquire` with the matching request hash atomically takes over ownership and mints a **new** `lease.Token`. `Complete` must verify `lease.Token` and `!completed` (returning `transport.ErrConflict` for stale workers). `Abort` must only delete the entry if `!completed && token == lease.Token` so an expired worker cannot release a retry's lease.
* **Capacity:** Bounded stores may evict completed or expired entries, but if full of active in-flight leases must fail with `transport.ErrCapacityExceeded`.

### 3. `ap2bridge.RedemptionStore`
* **Key scoping:** Namespace all JTI (`ClosedCheckoutJTI`, `ClosedPaymentJTI`), digest (`CheckoutMandateHash`, `PaymentMandateHash`), and Open Mandate budget ledger entries by `tenantID`.
* **Two-phase `Reserve` → `Commit` / `Release`:** `Reserve` atomically checks replay tables, cumulative budget (committed + active pending reservations), and table capacity before mutating state. `Commit` promotes entries to mandate retention expiry (mandate `exp` + clock skew, or default TTL) and rejects expired or released leases with `ap2bridge.ErrLeaseExpired`. `Release` rolls back uncommitted JTI/digest entries and pending spend, is idempotent, and is a no-op after `Commit`.
* **Fail-closed capacity:** Never evict unexpired replay-protection or budget entries; return `ap2bridge.ErrCapacityExceeded` when full.

### 4. `webhooks.DeduplicationStore`
* **Key scoping:** Key by `(scope, eventID)`. `webhooks.NewReceiverHandler` passes `event.MerchantID` as `scope`.
* **Duplicate ack vs. in-flight retry:** Once an event is marked processed and unexpired, `TryAcquire` returns `(nil, false, nil)` so the receiver responds with `200 OK` (`"duplicate": true`). While another replica holds an active lease (or when bounded capacity is full of in-flight leases), return `webhooks.ErrDeduplicationInFlight` (`503`) so the webhook sender retries safely.
* **Lease expiry & token fencing:** After `leaseTTL` elapses, a retrying worker may reclaim `(scope, eventID)` with a new internal lease token. `MarkProcessed` and `Release` must verify the lease token so a slow worker whose lease expired cannot mark a newer worker's in-flight event as processed or release the newer worker's lease.

### 5. `mcp.SessionStore`
* **Key scoping & owner rules:** Key by `sessionID` bound to `rec.Owner` (typically the verified `UCP-Agent` profile URL). Reject empty `rec.ID` with `transport.ErrInvalidRequest`.
* **Empty `Owner` handling:** When a session is created with `rec.Owner == ""` (unauthenticated/anonymous session), `ValidateAndTouch` and `Delete` permit any caller `owner`. When `rec.Owner != ""`, both `ValidateAndTouch` and `Delete` must return `transport.ErrUnauthorized` if the caller `owner` does not match.
* **Sliding idle timeout:** `ValidateAndTouch` checks expiry first (returning `transport.ErrNotFound` for missing or expired sessions) and extends `ExpiresAt` to `now + ttl` on success. Configuring `mcp.SessionStore` (or using the MCP proxy) runs the underlying MCP SDK in stateless mode so requests can hit any pod.

---

## Optional AP2 store extensions (reducing remote roundtrips)

Remote multi-replica implementations of `ap2/agent.MandateStore` and `ap2/provider.PaymentTokenStore` remain 100% backwards-compatible without implementing any extra methods. To eliminate extra sequential TOCTOU verification roundtrips on high-latency backends (Redis, PostgreSQL, Cloud Spanner), custom stores can opt in to the extension interfaces below, which `MandateSigner` and `CredentialProvider` detect via type assertion:

### `agent.SignLeaseUsageStore` (`AcquireSignLeaseWithUsage`)
* **Signature:** `AcquireSignLeaseWithUsage(ctx context.Context, id MandateHandleID, now time.Time, amount mandate.Amount, periodKey string) (leaseID string, usage UsageStats, err error)`
* **Atomicity requirement:** Implementations must read the returned `UsageStats` (`PastSpend`, `TotalUses`, `LastUsedAt`, `Currency`) inside the **exact same atomic lock or transaction** (e.g., Redis Lua script, PostgreSQL `SELECT ... FOR UPDATE`, Spanner `ReadWriteTransaction`) that validates handle status and transitions the handle to `StatusInFlight`. Reading usage outside the lock re-opens a TOCTOU window against concurrent `RecordReceipt` calls.
* **Roundtrip reduction & fallback:** Reduces `MandateSigner.SignClosedPayment` from 4 store calls (`Get`, `AcquireSignLease`, `Get`, `AttachLeaseReference`) to 3 (`Get`, `AcquireSignLeaseWithUsage`, `AttachLeaseReference`). When `UsageStats` changed between the initial `Get` and lease acquisition, `MandateSigner` re-runs `EvaluatePayment` and calls `ReleaseLeaseOnSignError` on violation. Stores that do not implement `SignLeaseUsageStore` automatically fall back to `AcquireSignLease` followed by `Get`.

### `provider.RecurrencePaymentTokenStore` (`ReserveWithRecurrence`)
* **Signature:** `ReserveWithRecurrence(ctx context.Context, req BudgetReserveRequest, maxOccurrences *int64, now time.Time) (TokenRecord, error)`
* **Atomicity requirement:** When `maxOccurrences != nil`, implementations must check `committed_uses + reserved_uses >= *maxOccurrences` inside the **exact same atomic lock or transaction** as the `BudgetMax` check and fail with `verify.ErrRecurrenceExceeded` **before** inserting the token record or incrementing reserved spend/uses. Do not create a reservation and roll it back on breach.
* **Roundtrip reduction & fallback:** Reduces recurring `CredentialProvider.IssuePaymentCredential` from 3 store calls (`CommittedAndReservedSpend`, `Reserve`, `CommittedAndReservedSpend`) to 2 (`CommittedAndReservedSpend`, `ReserveWithRecurrence`) on success, and from 4 calls (adding a compensating `Release`) to 2 calls on concurrent `max_occurrences` breaches. Stores that do not implement `RecurrencePaymentTokenStore` automatically retain the post-reserve `CommittedAndReservedSpend` check and compensating `Release`.

---

## Verifying custom stores with `ucp/ucpcheck`

`ucp/ucpcheck` exports five reusable contract test suites that verify concurrency, deterministic TTL expiry, capacity limits, lease fencing, key scoping, and every sentinel error above. Run them in your CI with `go test -race`:

```go
package myredisstore_test

import (
	"testing"
	"time"

	"ucp.abcubed3.dev/ap2bridge"
	"ucp.abcubed3.dev/transport"
	"ucp.abcubed3.dev/transport/mcp"
	"ucp.abcubed3.dev/ucpcheck"
	"ucp.abcubed3.dev/webhooks"
)

func TestRedisStoreContracts(t *testing.T) {
	t.Run("CheckoutSessionStore", func(t *testing.T) {
		ucpcheck.RunCheckoutSessionStoreSuite(t, func(t *testing.T, maxEntries int, defaultTTL time.Duration, clock func() time.Time) transport.CheckoutSessionStore {
			return NewRedisCheckoutSessionStore(t, maxEntries, defaultTTL, clock)
		})
	})

	t.Run("IdempotencyStore", func(t *testing.T) {
		ucpcheck.RunIdempotencyStoreSuite(t, func(t *testing.T, maxEntries int, clock func() time.Time) transport.IdempotencyStore {
			return NewRedisIdempotencyStore(t, maxEntries, clock)
		})
	})

	t.Run("RedemptionStore", func(t *testing.T) {
		ucpcheck.RunRedemptionStoreSuite(t, func(t *testing.T, maxEntries int, defaultTTL time.Duration, clock func() time.Time) ap2bridge.RedemptionStore {
			return NewPostgresRedemptionStore(t, maxEntries, defaultTTL, clock)
		})
	})

	t.Run("DeduplicationStore", func(t *testing.T) {
		ucpcheck.RunDeduplicationStoreSuite(t, func(t *testing.T, maxEntries int, clock func() time.Time) webhooks.DeduplicationStore {
			return NewRedisDeduplicationStore(t, maxEntries, clock)
		})
	})

	t.Run("MCPSessionStore", func(t *testing.T) {
		ucpcheck.RunMCPSessionStoreSuite(t, func(t *testing.T, maxSessions int, clock func() time.Time) mcp.SessionStore {
			return NewRedisMCPSessionStore(t, maxSessions, clock)
		})
	})
}
```

Run with race detection enabled:

```sh
go test -race -v ./...
```

---

## Choosing a database backend

* **Redis:** Implement multi-key checks (`UpsertAndLock`, `Acquire`/`Complete`/`Abort`, `Reserve`/`Commit`/`Release`, `ValidateAndTouch`) with single-eval Lua scripts, millisecond `PX`/`PEXPIRE` TTLs, and `{merchant_id}` / `{tenant_id}` hash tags for Redis Cluster. For high-value Autonomous spend ledgers (`RedemptionStore`), prefer PostgreSQL or Cloud Spanner over single-node Redis.
* **PostgreSQL:** Run check-and-write operations inside `BEGIN ... COMMIT` transactions using `SELECT ... FOR UPDATE` or conditional `INSERT ... ON CONFLICT ... DO UPDATE ... WHERE ...` guards, filter `expires_at > NOW()` on reads, and sweep expired rows periodically.
* **Cloud Spanner:** Execute multi-row checks inside `ReadWriteTransaction`, lead composite primary keys with `TenantID` or `MerchantID` followed by hashed IDs to avoid hotspots, and use Row Deletion Policies on `expires_at` while still filtering `expires_at > CURRENT_TIMESTAMP()` in transactions.

---

## Multi-tenant & clock skew tips

* **Always scope keys by tenant:** Never key shared stores by `CheckoutID`, `Idempotency-Key`, or `EventID` alone—always include `MerchantID` / `TenantID` (and `AgentScope` for idempotency).
* **Pad TTLs for clock skew:** Signature verification allows a default `30s` clock skew; add at least `30s` of buffer to session and redemption TTLs so replay protection outlives token expiry windows.
