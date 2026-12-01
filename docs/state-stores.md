# Scaling & State Stores Guide

Single-instance Go servers work out of the box with zero external databases using built-in, bounded in-memory defaults.

When running **multiple replicas** behind a load balancer—or when state must survive restarts—plug in shared atomic backends (such as Redis, PostgreSQL, or Cloud Spanner) for the stores below.

---

## The 5 pluggable stores

| Store | Package | What it shares across replicas |
| --- | --- | --- |
| `CheckoutSessionStore` | `ucp/transport` | Negotiated session state, AP2 lock status, and checkout digest/total for fast-path verification (~96 bytes per active checkout). |
| `IdempotencyStore` | `ucp/transport` | In-flight request leases and cached responses keyed by `Idempotency-Key`. |
| `RedemptionStore` | `ucp/ap2bridge` | Mandate replay protection and cumulative Autonomous budget tracking. |
| `DeduplicationStore` | `ucp/webhooks` | Webhook event leases so duplicate deliveries are acknowledged once. |
| `SessionStore` | `ucp/transport/mcp` | `Mcp-Session-Id` ownership and sliding idle timeouts across pods. |

---

## What each store implementation must guarantee

* **`transport.CheckoutSessionStore`:** Key by `(MerchantID, CheckoutID)`. Once `AP2Locked` is `true`, reject any update that tries to set it back to `false` (`negotiate.ErrAP2SessionLockViolation`). Delete the entry when the checkout completes or cancels. If sessions can outlive your cache TTL, wire `transport.CheckoutStateResolver` so missing cache entries don't fail closed with `ErrAP2SessionStateUnknown`.
* **`transport.IdempotencyStore`:** Key by `(MerchantID, AgentScope, Operation, ResourceID, Key)`. Reject requests whose canonical JSON hash differs from the original (`transport.ErrIdempotencyMismatch`), reject concurrent in-flight duplicates (`transport.ErrConflict`), and verify `lease.Token` on `Complete` and `Abort` so an expired worker cannot overwrite a retry.
* **`ap2bridge.RedemptionStore`:** Use a two-phase `Reserve` → `Commit` / `Release` flow. Atomically block duplicate closed-mandate hashes/JTIs (`ap2bridge.ErrReplayDetected`) and enforce cumulative Autonomous spending limits (`ap2bridge.ErrCumulativeBudgetExceeded`) before committing.
* **`webhooks.DeduplicationStore`:** Key by `(scope, eventID)`. Return `(nil, false, nil)` once an event is marked processed (returning `200 OK` duplicate ack), and return `webhooks.ErrDeduplicationInFlight` (`503`) while another replica is still processing that event so the sender retries safely.
* **`mcp.SessionStore`:** Key by `sessionID` bound to `owner`. Return `transport.ErrNotFound` for missing/expired sessions and `transport.ErrUnauthorized` if the caller does not match the recorded owner. Configuring `mcp.SessionStore` (or using the MCP proxy) runs the underlying MCP SDK in stateless mode so requests can hit any pod.

---

## Choosing a database backend

* **Redis:** Implement multi-key checks (`UpsertAndLock`, `Acquire`/`Complete`/`Abort`, `Reserve`/`Commit`/`Release`, `ValidateAndTouch`) with single-eval Lua scripts, millisecond `PX`/`PEXPIRE` TTLs, and `{merchant_id}` / `{tenant_id}` hash tags for Redis Cluster. For high-value Autonomous spend ledgers (`RedemptionStore`), prefer PostgreSQL or Cloud Spanner over single-node Redis.
* **PostgreSQL:** Run check-and-write operations inside `BEGIN ... COMMIT` transactions using `SELECT ... FOR UPDATE` or conditional `INSERT ... ON CONFLICT ... DO UPDATE ... WHERE ...` guards, filter `expires_at > NOW()` on reads, and sweep expired rows periodically.
* **Cloud Spanner:** Execute multi-row checks inside `ReadWriteTransaction`, lead composite primary keys with `TenantID` or `MerchantID` followed by hashed IDs to avoid hotspots, and use Row Deletion Policies on `expires_at` while still filtering `expires_at > CURRENT_TIMESTAMP()` in transactions.

---

## Multi-tenant & clock skew tips

* **Always scope keys by tenant:** Never key shared stores by `CheckoutID`, `Idempotency-Key`, or `EventID` alone—always include `MerchantID` / `TenantID` (and `AgentScope` for idempotency).
* **Pad TTLs for clock skew:** Signature verification allows a default `30s` clock skew; add at least `30s` of buffer to session and redemption TTLs so replay protection outlives token expiry windows.
