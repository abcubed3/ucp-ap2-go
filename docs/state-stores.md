# State & Pluggable Store Specification

`ucp-ap2-go` ships zero-dependency, bounded in-memory defaults for single-instance Go merchants while exposing five narrow, `context.Context`-first, error-returning atomic store interfaces (SPIs) for horizontally scaled reverse-proxy gateways and multi-replica deployments.

External database drivers (Redis, PostgreSQL, Cloud Spanner) intentionally live outside this repository so core protocol modules remain lightweight and dependency-free. Any external backend implementing these SPIs must preserve the atomicity, key-scoping, TTL, and fail-closed invariants below.

---

## State-and-Persistence Matrix

| Store SPI (Package) | Key Scoping | Stored State & Footprint | TTL & Cleanup Lifecycle | Required Atomic Invariants | Default In-Memory Behavior |
| --- | --- | --- | --- | --- | --- |
| `CheckoutSessionStore` (`ucp/transport`) | `SessionKey{MerchantID, CheckoutID}` | `CheckoutSessionRecord`: `*negotiate.NegotiatedSession`, `AP2Locked bool`, `CheckoutHash string`, `TotalAmount int64`, `Currency string`, `ExpiresAt time.Time` (~96 bytes fixed; no raw checkout JSON) | Derived from `Checkout.ExpiresAt` (+ clock skew), fallback `DefaultSessionTTL = 30m`. Deleted immediately on `CompleteCheckout`, `CancelCheckout`, or status `"completed"` / `"canceled"`. | `Get` returns `(rec, bool, error)` distinguishing `!Found` from `Found && !AP2Locked`. `UpsertAndLock` must atomically reject clearing `AP2Locked` once `true` (`negotiate.ErrAP2SessionLockViolation`) and fail closed when full (`transport.ErrCapacityExceeded`). | `NewMemoryCheckoutSessionStore(maxEntries, defaultTTL, clock)` evicts expired records before capacity checks and never evicts unexpired AP2-locked sessions. |
| `IdempotencyStore` (`ucp/transport`) | `IdempotencyKey{MerchantID, AgentScope, Operation, ResourceID, Key}` | `IdempotencyLease{Key, Token, ExpiresAt}` + `CachedResponse{StatusCode, Body, Headers, Recoverable}` + `requestJCSHash [32]byte` | Short in-flight `leaseTTL` while request executes; `Abort` deletes lease on unhandled error; `Complete` atomically writes `CachedResponse` with `recordTTL`. | `Acquire` hashes payloads with `ap2/jcs` (`sha256.Sum256(nil)` for empty bodies). Returns `(nil, cached, nil)` on completed hit, `(lease, nil, nil)` on new/expired lease, `transport.ErrConflict` if in-flight, `transport.ErrIdempotencyMismatch` if JCS hash differs. | `NewMemoryIdempotencyStore(maxEntries, clock)` enforces per-agent/operation key isolation and JCS hash matching under mutex. |
| `RedemptionStore` (`ucp/ap2bridge`) | `tenantID` + closed mandate hashes (`CheckoutMandateHash`, `PaymentMandateHash`) + `OpenPaymentMandateHash` (autonomous mode) | Replay-protection keys + cumulative autonomous spend (`AmountMinor` summed against `OpenPaymentMaxAmount`) | Short `leaseTTL` wrapping `CompleteCheckout`; `RedemptionLease.Commit(ctx)` persists spend/replay permanently until mandate expiry; `Release(ctx)` rolls back reserved spend & replay lock on failure. | Two-phase `Reserve` -> upstream call -> `Commit` / `Release` must atomically prevent double-redemption of closed mandate JTIs/hashes and prevent concurrent autonomous checkouts from exceeding `OpenPaymentMaxAmount` in aggregate. | `RedemptionGuard` uses an expiry min-heap (`O(1)` peek, `O(log N)` push/evict) and returns `ErrReplayDetected` (`409`), `ErrCumulativeBudgetExceeded` (`422`), or `ErrCapacityExceeded` (`503`). |
| `DeduplicationStore` (`ucp/webhooks`) | `(scope, eventID)` where `scope` defaults to `event.MerchantID` | `EventLease` tracking in-flight vs. processed state | Short `leaseTTL` during webhook handler execution; extended to dedup retention `ttl` on `MarkProcessed(ctx, ttl)`; freed on `Release(ctx)`. | `TryAcquire` returns `(nil, false, nil)` when already processed (`200 OK` `Ack{Duplicate: true}`). Concurrent in-flight duplicates must return `ErrDeduplicationInFlight` (HTTP `503` for sender retry) or serialize cleanly until `MarkProcessed` finishes. | Default in-memory store awaits in-flight completion channel up to `ctx.Done()` so concurrent in-process duplicates resolve to `200 OK` `Ack{Duplicate: true}`. |
| `SessionStore` (`ucp/transport/mcp`) | `sessionID` (`Mcp-Session-Id`, 128-bit crypto-random hex) bound to `owner` scope | `SessionRecord{ID, Owner, ProtocolVersion, CreatedAt, ExpiresAt}` | Sliding idle `ttl` refreshed on `ValidateAndTouch`; explicitly deleted on `DELETE /mcp` (`204 No Content`). | `Create` persists newly minted session ID on `initialize` `2xx`. `ValidateAndTouch` and `Delete` must check ownership atomically and return `transport.ErrNotFound` on missing/expired sessions and `transport.ErrUnauthorized` on owner mismatch. | Default in-memory store uses `O(1)` LRU eviction + lazy per-key TTL expiration; configuring external `SessionStore` (or proxy mode) sets `Stateless: true` on `modelcontextprotocol/go-sdk`. |

---

## Interface & Protocol Details

### 1. `transport.CheckoutSessionStore`

```go
type SessionKey struct {
    MerchantID string
    CheckoutID string
}

type CheckoutSessionRecord struct {
    Session      *negotiate.NegotiatedSession
    AP2Locked    bool
    CheckoutHash string
    TotalAmount  int64
    Currency     string
    ExpiresAt    time.Time
}

type CheckoutSessionStore interface {
    Get(ctx context.Context, key SessionKey) (CheckoutSessionRecord, bool, error)
    UpsertAndLock(ctx context.Context, key SessionKey, rec CheckoutSessionRecord) error
    Delete(ctx context.Context, key SessionKey) error
}
```

* **Fail-Closed Cache-Miss Rule:** On `UpdateCheckout` or `CompleteCheckout`, if `Get` returns `found == false` (for example after a pod restart or TTL expiration), `EnvelopeEngine` inspects the inbound request's `"ap2"` block and negotiated `dev.ucp.common.payment.ap2_mandate` capability, invoking any configured `CheckoutStateResolver`. If AP2 is present or cannot be ruled out without verifiable prior session state, the engine fails closed with `ErrAP2SessionStateUnknown` (HTTP `409`) rather than permitting an AP2 downgrade.
* **Fast-Path Proxy Verification:** Storing `CheckoutHash` (RFC 8785 JCS SHA-256 base64url digest of the checkout excluding top-level `"ap2"`), `TotalAmount`, and `Currency` allows `Pod B` to verify `CompleteCheckout` mandates via `ExpectedCheckoutDigest` + `ExpectedTotal` without re-fetching raw checkout JSON from the upstream backend.

### 2. `transport.IdempotencyStore`

```go
type IdempotencyStore interface {
    Acquire(ctx context.Context, key IdempotencyKey, requestJCSHash [32]byte, leaseTTL time.Duration) (*IdempotencyLease, *CachedResponse, error)
    Complete(ctx context.Context, lease *IdempotencyLease, resp CachedResponse, ttl time.Duration) error
    Abort(ctx context.Context, lease *IdempotencyLease) error
}
```

* **Lease Token Fencing:** `Complete` and `Abort` must validate `lease.Token` against the currently held in-flight record so a slow pod whose `leaseTTL` expired cannot overwrite or delete a newer retry's record.
* **JCS Hash Comparison:** Because callers hash inbound JSON bodies via `ap2/jcs` (and `sha256.Sum256(nil)` when empty), semantically identical JSON payloads with different whitespace or key ordering share the same `requestJCSHash`.

### 3. `ap2bridge.RedemptionStore`

```go
type RedemptionLease interface {
    Commit(ctx context.Context) error
    Release(ctx context.Context) error
}

type RedemptionStore interface {
    Reserve(ctx context.Context, tenantID string, summary *verify.VerifiedSummary, leaseTTL time.Duration) (RedemptionLease, error)
}
```

* **Two-Phase Budget & Replay Accounting:** `Reserve` must atomically check and hold both:
  1. **Replay protection:** `summary.CheckoutMandateHash` and `summary.PaymentMandateHash` (and JTI uniqueness within `tenantID`) must not be currently reserved or committed.
  2. **Cumulative budget enforcement (autonomous mode):** When `summary.OpenPaymentMandateHash != ""`, `reserved_spend + committed_spend + summary.Amount.AmountMinor <= summary.OpenPaymentMaxAmount` (matching currency).
* **Error Mapping:** `ap2bridge.MapVerificationError` and `transport.HTTPStatusForError` map `ErrReplayDetected` -> `409 Conflict`, `ErrCumulativeBudgetExceeded` -> `422 Unprocessable Entity`, and `ErrCapacityExceeded` -> `503 Service Unavailable`.

### 4. `webhooks.DeduplicationStore`

```go
type EventLease interface {
    MarkProcessed(ctx context.Context, ttl time.Duration) error
    Release(ctx context.Context) error
}

type DeduplicationStore interface {
    TryAcquire(ctx context.Context, scope, eventID string, leaseTTL time.Duration) (lease EventLease, acquired bool, err error)
}
```

* **Multi-Pod Serialization:** If Pod A is currently processing `(merchant_id, event_id)` and Pod B receives a duplicate webhook delivery before `MarkProcessed`, Pod B returns `ErrDeduplicationInFlight` (mapped to HTTP `503`), instructing the UCP webhook sender to retry with exponential backoff until Pod A commits `MarkProcessed` and subsequent deliveries receive `200 OK` `Ack{Duplicate: true}`.

### 5. `mcp.SessionStore`

```go
type SessionStore interface {
    Create(ctx context.Context, rec SessionRecord, ttl time.Duration) error
    ValidateAndTouch(ctx context.Context, sessionID, owner string, ttl time.Duration) error
    Delete(ctx context.Context, sessionID, owner string) error
}
```

* **Stateless SDK Mode:** Setting `sdkmcp.StreamableHTTPOptions{Stateless: true}` inside `ucp/transport/mcp` ensures `initialize` on Pod A and subsequent `tools/call` or `DELETE /mcp` requests on Pod B validate `Mcp-Session-Id` solely through `mcp.SessionStore` without hitting `go-sdk`'s private in-memory session map.

---

## Backend Implementation Invariants (Redis, PostgreSQL, Cloud Spanner)

### Redis

* **Atomicity:** Implement `CheckoutSessionStore.UpsertAndLock`, `IdempotencyStore.Acquire` / `Complete` / `Abort`, `RedemptionStore.Reserve` / `Commit` / `Release`, and `mcp.SessionStore.ValidateAndTouch` / `Delete` using single-eval **Lua scripts** (keeping all keys for an operation in the same Redis Cluster hash slot via `{merchant_id}` or `{tenant_id}:{open_hash}` hash tags).
* **TTL & Persistence:** Always use millisecond `PEXPIRE` / `PX` derived from `ExpiresAt` or `ttl`. Use `SET ... NX PX` for `IdempotencyStore.Acquire` and `DeduplicationStore.TryAcquire`, and compare fence tokens in Lua before `Complete`/`Abort`/`Release`.
* **Caution:** Single-node Redis without `WAIT` or AOF `fsync=always` can lose recent commits on failover; for high-value autonomous spend ledgers (`RedemptionStore`), prefer PostgreSQL or Cloud Spanner.

### PostgreSQL

* **Atomicity:** Run `UpsertAndLock`, `IdempotencyStore.Acquire`/`Complete`, `RedemptionStore.Reserve`/`Commit`/`Release`, and `mcp.SessionStore` mutations inside explicit `BEGIN ... COMMIT` transactions using row-level locking (`SELECT ... FOR UPDATE`) or conditional upserts (`INSERT ... ON CONFLICT ... DO UPDATE ... WHERE ...`).
* **Checkout Session Lock Guard:** Enforce the downgrade invariant in SQL:
  ```sql
  INSERT INTO ucp_checkout_sessions (merchant_id, checkout_id, session_json, ap2_locked, checkout_hash, total_amount, currency, expires_at)
  VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
  ON CONFLICT (merchant_id, checkout_id) DO UPDATE
    SET session_json = EXCLUDED.session_json,
        ap2_locked = ucp_checkout_sessions.ap2_locked OR EXCLUDED.ap2_locked,
        checkout_hash = EXCLUDED.checkout_hash,
        total_amount = EXCLUDED.total_amount,
        currency = EXCLUDED.currency,
        expires_at = EXCLUDED.expires_at
  WHERE ucp_checkout_sessions.expires_at <= NOW()
     OR NOT (ucp_checkout_sessions.ap2_locked AND NOT EXCLUDED.ap2_locked);
  ```
  If `0` rows are affected on an unexpired locked row when `EXCLUDED.ap2_locked = false`, return `negotiate.ErrAP2SessionLockViolation`.
* **Cumulative Spend Accounting:** Maintain an `ap2_open_mandate_budgets (tenant_id, open_payment_hash, max_amount, currency, reserved_amount, committed_amount, expires_at)` row locked with `FOR UPDATE` during `Reserve`, checking `reserved_amount + committed_amount + delta <= max_amount` before inserting the lease row into `ap2_redemptions`.
* **TTL Cleanup:** Filter `expires_at > NOW()` on all reads and run periodic batched `DELETE ... WHERE expires_at <= NOW()` sweeps (or partitioned tables).

### Cloud Spanner

* **Atomicity:** Execute every multi-row check-and-write (`RedemptionStore.Reserve` updating open-mandate budget + inserting closed-mandate replay keys, `IdempotencyStore.Acquire` checking expired leases) inside a `ReadWriteTransaction` (which provides external consistency across regions).
* **Schema & Hotspotting:** Composite primary keys must lead with `(TenantID, ...)` or `(MerchantID, ...)` followed by hashed keys (`OpenPaymentMandateHash`, `CheckoutID`, `EventID`) to avoid monotonic write hotspots.
* **TTL Cleanup:** Attach Spanner Row Deletion Policies (`ROW DELETION POLICY (OLDER_THAN(expires_at, INTERVAL 0 DAY))`) on `expires_at` columns for automatic background garbage collection while still checking `expires_at > CURRENT_TIMESTAMP()` inside transactions so expired records not yet GC'd never block fresh requests.

---

## Multi-Tenant Key Scoping & Clock Skew

* **Namespace Every Key:** Gateway deployments serving multiple merchants must never key stores by `CheckoutID`, `IdempotencyKey.Key`, or `EventID` alone—always prefix with `MerchantID` / `TenantID` and `AgentScope` (`IdempotencyKey`).
* **Clock Skew:** `ap2/verify` and `ucp/signing` allow configurable clock skew (`signing.DefaultClockSkew = 30s`). Add equivalent skew padding when computing `CheckoutSessionRecord.ExpiresAt` and `RedemptionStore` retention TTLs so replay protection outlives the cryptographic validity window of the underlying token.
