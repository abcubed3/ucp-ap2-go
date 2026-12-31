# Scaling & State Stores Guide

Single-instance Go servers work out of the box with zero external databases using built-in, bounded in-memory defaults.

When running **multiple replicas** behind a load balancer—or when state must survive restarts—plug in shared atomic backends (such as Redis, PostgreSQL, or Cloud Spanner) for the stores below and verify them against the reusable contract suites in `ucp/ucpcheck`.

---

## The 6 pluggable stores

| Store | Package | Key Scope | What it shares across replicas | Typical Serialized Size |
| --- | --- | --- | --- | --- |
| `CheckoutSessionStore` | `ucp/transport` | `(MerchantID, CheckoutID)` | `*negotiate.NegotiatedSession` (`Capabilities`, `CapabilityMap`, `ActiveCapabilities`, `ActiveExtensions`), `AP2Locked`, `Status`, `CompleteInProgress`, `CheckoutHash`, `TotalAmount`, `AuthorizedAmount`, `PaymentMode`, `PaymentTerms`, `Currency`, `LineItemSKUs`, and `ExpiresAt`. | **~1–2 KB** per active checkout |
| `IdempotencyStore` | `ucp/transport` | `(MerchantID, AgentScope, Operation, ResourceID, Key)` | In-flight request leases (with fencing `Token`), JCS request hash, and cached responses. | ~0.5–4 KB (depends on cached response body) |
| `RedemptionStore` | `ucp/ap2bridge` | `(tenantID, JTI \| reference \| openMandateKey)` | Two-phase closed-mandate replay protection and cumulative Autonomous Open Mandate spend ledgers. | ~128–256 bytes per entry |
| `DeduplicationStore` | `ucp/webhooks` | `(event.MerchantID, eventID)` | Webhook event processing leases (with internal token fencing) and processed-event markers. | ~64–128 bytes per event |
| `SessionStore` | `ucp/transport/mcp` | `sessionID` (bound to `Owner`) | `Mcp-Session-Id` ownership, protocol version, and sliding idle timeouts across pods. | ~128–256 bytes per session |
| `TaskStore` | `ucp/transport/a2a` | `taskID` (bound to `Owner`) | `a2a.TaskRecord` (`Task`, `Owner`, `Operation`, `ResourceID`, `UpdatedAt`, `ExpiresAt`) for A2A `tasks/get` lookups across pods. | ~0.5–4 KB (depends on task artifacts/status) |

> **Capacity planning note for `CheckoutSessionStore`:** Each `CheckoutSessionRecord` embeds `*negotiate.NegotiatedSession` (containing `Capabilities`, `CapabilityMap`, `ActiveCapabilities`, and `ActiveExtensions` alongside `Status`, `CompleteInProgress`, `CheckoutHash`, `TotalAmount`, `AuthorizedAmount`, `PaymentMode`, `PaymentTerms`, `Currency`, and `LineItemSKUs`). Budget **~1–2 KB** per active checkout record (plus backend key/index overhead) rather than a minimal hash-only entry.
>
> **AP2 role storage SPIs (`ap2/agent`, `ap2/provider`, `ap2/processor`):** See the dedicated [AP2 role stores](#ap2-role-stores-ap2agent-ap2provider-ap2processor) section below for full sentinel-error tables, behavioral guarantees, multi-tenant scoping guidance, and the reusable `ap2/ap2check` contract suites.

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
| `ap2bridge.RedemptionStore` | `ap2bridge.ErrReplayDetected` | `409` | `Reserve` encounters a duplicate `ClosedCheckoutJTI`, `ClosedPaymentJTI`, `ClosedCheckoutReference`, or `ClosedPaymentReference` (in-flight or committed) within the same `tenantID`, or a `nil` summary. |
| `ap2bridge.RedemptionStore` | `ap2bridge.ErrCumulativeBudgetExceeded` | `422` | `Reserve` would cause committed + pending Autonomous spend for `(tenantID, openMandateKey)` to exceed `OpenPaymentMaxAmount`, or currencies mismatch. |
| `ap2bridge.RedemptionStore` | `ap2bridge.ErrLeaseExpired` | `409` | `Commit` called after the reservation's `leaseTTL` expired or after `Release`. |
| `ap2bridge.RedemptionStore` | `ap2bridge.ErrCapacityExceeded` | `503` | Bounded table is full of unexpired replay-protection or budget entries (fail closed; never evict unexpired records). |
| `webhooks.DeduplicationStore` | `webhooks.ErrDeduplicationInFlight` | `503` | Another worker holds an active processing lease for `(scope, eventID)` or the store is full of active in-flight leases so the sender retries safely. |
| `mcp.SessionStore` | `transport.ErrInvalidRequest` | `400` | `Create` called with an empty `rec.ID`. |
| `mcp.SessionStore` | `transport.ErrNotFound` | `404` | `ValidateAndTouch` or `Delete` targets an unknown or expired `sessionID`. |
| `mcp.SessionStore` | `transport.ErrUnauthorized` | `401` | `ValidateAndTouch` or `Delete` caller `owner` does not match the non-empty recorded `rec.Owner`. |
| `a2a.TaskStore` | `transport.ErrInvalidRequest` | `400` | `Put` called with an empty `rec.Task.ID`. |
| `a2a.TaskStore` | `a2a.ErrTaskNotFound` | `404` | `Get` targets an unknown or expired `taskID`. |
| `a2a.TaskStore` | `transport.ErrUnauthorized` | `401` | `Get` or overwriting `Put` caller `owner` does not match the non-empty recorded `rec.Owner`. |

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
* **Key scoping:** Namespace all JTI (`ClosedCheckoutJTI`, `ClosedPaymentJTI`), reference (`ClosedCheckoutReference`, `ClosedPaymentReference`), and Open Mandate budget ledger entries by `tenantID`.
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

### 6. `a2a.TaskStore`
* **Key scoping & owner rules:** Key by `rec.Task.ID` bound to `rec.Owner`. Reject empty `rec.Task.ID` with `transport.ErrInvalidRequest`. When an existing task has a non-empty `rec.Owner`, both `Get` and overwriting `Put` must reject callers with a different `owner` using `transport.ErrUnauthorized`.
* **TTL expiry & priority eviction:** Honor the `ttl` passed to `Put` (configured via `a2a.WithTaskTTL`, default `1h`) and return `a2a.ErrTaskNotFound` for missing or expired tasks. Bounded stores should evict non-checkout tasks before active checkout tasks (`transport.OpCreateCheckout`, `OpUpdateCheckout`, `OpCompleteCheckout`). Durable external backends can enforce TTLs via database expiry policies and skip bounded eviction checks with `ucpcheck.WithSkipCapacityCheck()`.
* **Wiring & stateless fallback:** Wire shared backends with `a2a.WithTaskStore` (and optional `a2a.WithTaskTTL`). When `TaskStore` is `nil`, the A2A server operates statelessly and resolves checkout tasks deterministically via `get_checkout`.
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

### `provider.CommitAtPaymentTokenStore` (`CommitAt`)
* **Signature:** `CommitAt(ctx context.Context, closedPaymentReference string, now time.Time) (TokenRecord, error)`
* **Purpose:** Lets `CredentialProvider.RecordPaymentReceipt` stamp the ledger's `lastUsed` timestamp deterministically from the provider's configured `Clock`. Stores that do not implement `CommitAtPaymentTokenStore` automatically fall back to `PaymentTokenStore.Commit`.

### `provider.ContextReferenceStore` (`HasReferenceContext`)
* **Signature:** `HasReferenceContext(ctx context.Context, closedPaymentReference string) (bool, error)`
* **Purpose:** Replaces the context-free `HasReference(ref string) bool` lookup during `CredentialProvider.RecordPaymentReceipt` so remote backends can honor deadlines, cancellation, trace spans, and distinguish backend outages from missing references. `CredentialProvider` verifies the receipt JWS signature and payload **before** calling `HasReferenceContext` so forged receipts cannot trigger backend queries. Non-nil errors propagate directly; `(false, nil)` maps to `receipt.ErrUnknownReference`.

### `agent.ReclaimableMandateStore` & `provider.ReclaimableTokenStore` (`ReclaimExpired`)
* **Signature:** `ReclaimExpired(ctx context.Context, now time.Time) (int, error)`
* **Purpose:** Lets callers, background sweepers, and `ap2/ap2check` contract tests deterministically expire due active handles (`agent`) or stale `TokenStatusReserved` reservations past `ExpiresAt + grace` (`provider`) and evict terminal records whose retention TTL has elapsed while preserving active/in-flight records and committed budget totals. Both built-in in-memory stores support `WithTerminalRetentionTTL`, `WithSweepInterval` / `StartSweeper` paired with `Close()` (and `WithReservationGrace` on `MemoryPaymentTokenStore`).

---

## AP2 role stores (`ap2/agent`, `ap2/provider`, `ap2/processor`)

The stdlib-only `ap2.abcubed3.dev` module defines three role storage SPIs with configurable bounded in-memory defaults (`NewMemoryMandateStoreWithOptions`, `NewMemoryPaymentTokenStoreWithOptions`, `NewMemorySettlementStoreWithOptions`):

| Store | Package | Key Scope | What it shares across replicas | Optional Extensions |
| --- | --- | --- | --- | --- |
| `MandateStore` | `ap2/agent` | `MandateHandleID` (tenant-scoped in multi-tenant deployments) | Open Mandate handles, lifecycle status, exclusive `SignLease`, cumulative `UsageStats`, and committed `PeriodKey` history. | `SignLeaseUsageStore`, `ReclaimableMandateStore` |
| `PaymentTokenStore` | `ap2/provider` | `TokenID`, `ClosedPaymentReference`, `BudgetKey` | Scoped payment token records, `reserved` + `committed` budget/occurrence ledgers, and recurrence timestamps. | `RecurrencePaymentTokenStore`, `CommitAtPaymentTokenStore`, `ContextReferenceStore`, `ReclaimableTokenStore` |
| `SettlementStore` | `ap2/processor` | `ClosedPaymentReference` | Atomic in-flight settlement locks and settled-reference replay protection across MPP replicas. | — |

### AP2 sentinel errors and receipt/telemetry mapping

| Store | Sentinel Error | Returned When | Caller / Receipt Mapping |
| --- | --- | --- | --- |
| `agent.MandateStore` | `agent.ErrInvalidHandle` | Empty `RawToken`, unsupported `Kind`, zero `ExpiresAt`, duplicate ID, negative amount, currency mismatch, empty `closedReference` / `ConfirmNotExecuted` reason, or bounded capacity reached. | Returned directly by `MandateSigner`. |
| `agent.MandateStore` | `agent.ErrHandleNotFound` | Unknown `MandateHandleID`. | Returned directly by `MandateSigner`. |
| `agent.MandateStore` | `agent.ErrHandleRevoked` / `agent.ErrHandleExpired` / `agent.ErrHandleExhausted` | `AcquireSignLease` targets a revoked, expired, or exhausted one-shot handle. | Returned directly by `MandateSigner`. |
| `agent.MandateStore` | `agent.ErrDoubleSpendInFlight` / `agent.ErrDoubleSpendBlocked` | Active un-rejected lease already exists or `periodKey` was already committed by a prior successful receipt. | Returned directly by `MandateSigner` (blocks double-spend). |
| `agent.MandateStore` | `agent.ErrLeaseMismatch` | Wrong `leaseID`, missing active lease, `ReleaseLeaseOnSignError` after `ClosedReference` was attached, or mismatched `closedReference` in `RecordReceipt`. | Returned directly by `MandateSigner`. |
| `provider.PaymentTokenStore` | `provider.ErrInvalidConfig` | Empty `ClosedPaymentReference` or `TransactionID`, duplicate `TokenID`, or bounded capacity reached. | Rejection receipt (`invalid_mandate`). |
| `provider.PaymentTokenStore` | `provider.ErrDuplicateReference` | `Reserve` sees an existing `ClosedPaymentReference`. | Rejection receipt (`invalid_mandate`). |
| `provider.PaymentTokenStore` | `provider.ErrTokenNotFound` / `provider.ErrTokenAlreadySettled` | `Commit` or `Release` targets a missing or already-finalized (`committed`/`revoked`) token. | Returned by `RecordPaymentReceipt` / `RevokePaymentCredential`. |
| `provider.PaymentTokenStore` | `verify.ErrBudgetExceeded` | `reserved + committed + amount > BudgetMax`, overflow, or currency mismatch. | Rejection receipt (`unresolved_constraint`). |
| `provider.PaymentTokenStore` | `verify.ErrRecurrenceExceeded` | Concurrent recurrence reservation already in flight, waiting window not yet elapsed, or `max_occurrences` reached. | Rejection receipt (`unresolved_constraint`). |
| `provider.PaymentTokenStore` | `verify.ErrUnresolvedConstraint` | Unsupported `RecurrenceFrequency`. | Rejection receipt (`unresolved_constraint`). |
| `processor.SettlementStore` | `verify.ErrPaymentBindingMismatch` | `BeginSettlement` sees `closedReference` already settled or currently in flight. | Rejection receipt (`invalid_mandate`) and telemetry code `payment_binding_mismatch`. |

### AP2 per-store behavioral guarantees

#### 1. `agent.MandateStore`
* **ID & defaults:** Generate a unique, unpredictable `MandateHandleID` (e.g. CSPRNG hex) when `entry.ID == ""`. Default empty `entry.Status` to `StatusActive` and zero `entry.CreatedAt` to the store clock.
* **Status machine & `ListActive`:** `ListActive(ctx, now)` transitions `StatusActive` handles with `ExpiresAt <= now` to `StatusExpired` and returns non-sensitive summaries for **both** `StatusActive` and `StatusInFlight` handles (excluding raw tokens).
* **Lease locking:** `AttachLeaseReference` binds `closedReference` to `leaseID` and rejects attempts to replace an existing non-matching reference with `ErrLeaseMismatch`. `ReleaseLeaseOnSignError` **must fail** with `ErrLeaseMismatch` once `ClosedReference` is attached so an issued presentation cannot be rolled back without a verified Rejection Receipt or explicit `ConfirmNotExecuted`.
* **Receipt transitions:** `RecordReceipt` verifies `closedReference` matches the active lease (use constant-time comparison). On `isSuccess == false`, unlock to `StatusActive` (or `StatusExpired` if due) **without** updating `Usage` or recording `PeriodKey`. On `isSuccess == true`, increment `Usage.TotalUses`, add `lease.Amount` to `Usage.PastSpend` (setting `Usage.Currency` if empty), stamp `Usage.LastUsedAt`, record `lease.PeriodKey`, and transition `OneShot` handles to `StatusExhausted` (or recurring handles to `StatusActive` / `StatusExpired`).
* **Orphan recovery:** `ConfirmNotExecuted(ctx, id, reason)` requires a non-empty `reason` and idempotently clears an active/in-flight lease after an out-of-band non-execution check.

#### 2. `provider.PaymentTokenStore`
* **ID & uniqueness:** Generate a unique, unpredictable `TokenID` when `req.Record.TokenID == ""`, and enforce uniqueness on both `ClosedPaymentReference` (`ErrDuplicateReference`) and `TokenID` (`ErrInvalidConfig`).
* **Budget & recurrence atomicity:** Inside the same atomic lock/transaction as insertion, check `BudgetMax` across `reserved + committed` spend, currency equality, and (when `RecurrenceFrequency` is non-empty and not `"on_demand"`) reject concurrent in-flight reservations and waiting-window violations (`RecurrenceLocation`, defaulting to UTC) with `verify.ErrRecurrenceExceeded`.
* **Finality & `lastUsed`:** `Commit` / `CommitAt` and `Release` only succeed from `TokenStatusReserved` and return `ErrTokenAlreadySettled` otherwise. `CommittedAndReservedSpend` must compute `lastUsed` as the latest timestamp across committed `lastUsed` and active reservation timestamps.
* **Stale-reservation reclamation:** If a reserved token passes `rec.ExpiresAt` without receiving a `PaymentReceipt`, run a periodic background sweeper (with a grace buffer past `ExpiresAt` + clock skew) that releases expired `TokenStatusReserved` entries using an atomic conditional update (`WHERE status = 'reserved' AND expires_at < NOW()`) so abandoned reservations cannot permanently starve a mandate's budget. Never delete committed `ClosedPaymentReference` records before the mandate's expiry + skew window.

#### 3. `processor.SettlementStore`
* **Two-phase settlement lock:** `BeginSettlement` atomically claims `closedReference` before `Authorizer` runs and wraps `verify.ErrPaymentBindingMismatch` on duplicate/in-flight conflicts. `FinishSettlement` runs with `context.WithoutCancel(ctx)`: `approved == true` permanently blocks replays; `approved == false` releases the lock for retry.
* **Error surfacing:** `Processor` captures `FinishSettlement` errors on `SettleResult.SettlementStoreErr` and invokes `Config.OnSettlementStoreError(ctx, closedReference, approved, err)` while still returning the signed `PaymentReceipt` so proof of the PSP outcome is never lost. Alert on any non-nil `SettlementStoreErr` and reconcile against the PSP ledger immediately.
* **Retention & in-flight lock TTLs:** Durable backends should persist approved `closedReference` entries for at least the mandate retention window (mandate `exp` + clock skew, or longer for chargeback auditing) and avoid evicting recent settled references. In contrast to the default bounded 100,000-entry `MemorySettlementStore` FIFO ring, durable SQL/Spanner tables should use TTL/archival policies keyed by expiry rather than small fixed ring eviction. If using an in-flight lease TTL to recover from crashed MPP pods, ensure it exceeds your PSP authorizer timeout and reconcile any expired in-flight record with the PSP before allowing retry.

### Multi-tenant scoping for AP2 stores

Unlike the UCP stores whose key structs carry `MerchantID` / `TenantID`, AP2's `MandateStore`, `PaymentTokenStore`, and `SettlementStore` interfaces do not include a tenant field in every method signature. In multi-tenant services, either:
* Instantiate one store handle per tenant (binding `tenantID` on construction), or
* Carry the authenticated `tenantID` inside `ctx` and prefix every database key (`tenantID + ":" + key`) inside the store implementation (failing closed if `ctx` lacks a tenant ID).

---

## Verifying custom stores with `ucp/ucpcheck` and `ap2/ap2check`

Both modules ship reusable contract test suites that verify concurrency, expiry, lease fencing, key scoping, and sentinel errors. By default, suites use a fast deterministic synthetic clock and enforce bounded-capacity limits for in-memory stores.

When verifying **external databases** (Redis, PostgreSQL, Cloud Spanner) that rely on server wall-clock time (`PX`/`PEXPIRE`, `NOW()`, `CURRENT_TIMESTAMP()`) and unbounded storage, pass `WithRealClock()` and `WithSkipCapacityCheck()` (and optionally `WithClockSkewTolerance(d)` if your test database has measurable clock skew relative to the test runner). Run them in your CI with `go test -race`:

### AP2 role stores (`ap2/ap2check`)

```go
package myap2store_test

import (
	"testing"
	"time"

	"ap2.abcubed3.dev/agent"
	"ap2.abcubed3.dev/ap2check"
	"ap2.abcubed3.dev/processor"
	"ap2.abcubed3.dev/provider"
)

func TestCustomAP2StoreContracts(t *testing.T) {
	opts := []ap2check.SuiteOption{
		ap2check.WithRealClock(),
		ap2check.WithSkipCapacityCheck(), // omit for bounded stores
	}

	t.Run("MandateStore", func(t *testing.T) {
		ap2check.RunMandateStoreSuite(t, func(t *testing.T, maxEntries int, clock func() time.Time) agent.MandateStore {
			return NewPostgresMandateStore(t, maxEntries, clock)
		}, opts...)
	})

	t.Run("PaymentTokenStore", func(t *testing.T) {
		ap2check.RunPaymentTokenStoreSuite(t, func(t *testing.T, maxEntries int, clock func() time.Time) provider.PaymentTokenStore {
			return NewPostgresPaymentTokenStore(t, maxEntries, clock)
		}, opts...)
	})

	t.Run("SettlementStore", func(t *testing.T) {
		ap2check.RunSettlementStoreSuite(t, func(t *testing.T, maxSettledRefs int) processor.SettlementStore {
			return NewPostgresSettlementStore(t, maxSettledRefs)
		}, opts...)
	})
}
```

### UCP stores (`ucp/ucpcheck`)

```go
package myredisstore_test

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

func TestRedisStoreContracts(t *testing.T) {
	opts := []ucpcheck.SuiteOption{
		ucpcheck.WithRealClock(),
		ucpcheck.WithSkipCapacityCheck(), // omit for bounded stores
	}

	t.Run("CheckoutSessionStore", func(t *testing.T) {
		ucpcheck.RunCheckoutSessionStoreSuite(t, func(t *testing.T, maxEntries int, defaultTTL time.Duration, clock func() time.Time) transport.CheckoutSessionStore {
			return NewRedisCheckoutSessionStore(t, maxEntries, defaultTTL, clock)
		}, opts...)
	})

	t.Run("IdempotencyStore", func(t *testing.T) {
		ucpcheck.RunIdempotencyStoreSuite(t, func(t *testing.T, maxEntries int, clock func() time.Time) transport.IdempotencyStore {
			return NewRedisIdempotencyStore(t, maxEntries, clock)
		}, opts...)
	})

	t.Run("RedemptionStore", func(t *testing.T) {
		ucpcheck.RunRedemptionStoreSuite(t, func(t *testing.T, maxEntries int, defaultTTL time.Duration, clock func() time.Time) ap2bridge.RedemptionStore {
			return NewPostgresRedemptionStore(t, maxEntries, defaultTTL, clock)
		}, opts...)
	})

	t.Run("DeduplicationStore", func(t *testing.T) {
		ucpcheck.RunDeduplicationStoreSuite(t, func(t *testing.T, maxEntries int, clock func() time.Time) webhooks.DeduplicationStore {
			return NewRedisDeduplicationStore(t, maxEntries, clock)
		}, opts...)
	})

	t.Run("MCPSessionStore", func(t *testing.T) {
		ucpcheck.RunMCPSessionStoreSuite(t, func(t *testing.T, maxSessions int, clock func() time.Time) mcp.SessionStore {
			return NewRedisMCPSessionStore(t, maxSessions, clock)
		}, opts...)
	})

	t.Run("A2ATaskStore", func(t *testing.T) {
		ucpcheck.RunA2ATaskStoreSuite(t, func(t *testing.T, maxTasks int, clock func() time.Time) a2a.TaskStore {
			return NewRedisA2ATaskStore(t, maxTasks, clock)
		}, opts...)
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
