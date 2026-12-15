# Security Policy

## Supported Versions

`ucp-ap2-go` is pre-1.0 (`v0.x`). Security fixes are provided for the latest minor release series across the three published Go modules:

| Module | Import Path | Supported Versions | Notes |
| --- | --- | --- | --- |
| `ap2` | `github.com/abcubed3/ucp-ap2-go/ap2` | `v0.1.x` | Stdlib-only (`go 1.27+`) |
| `ucp` | `github.com/abcubed3/ucp-ap2-go/ucp` | `v0.1.x` | Includes `ucp/ap2bridge` and `ucp/transport/proxy` |
| `otel` | `github.com/abcubed3/ucp-ap2-go/otel` | `v0.1.x` | Lockstep version with `ucp` |
| `examples` | — | Not published | Demo binaries and integration tests only |

Security advisories and patches are backported only to the active `v0.1.x` line until the next minor release supersedes it.

## Reporting a Vulnerability

**Do not open public GitHub issues, pull requests, or discussions for suspected security vulnerabilities.**

Please report vulnerabilities privately using **GitHub Private Vulnerability Reporting** (`Security` -> `Advisories` -> `Report a vulnerability` on this repository).

When submitting a report, please include:

- Affected module(s) (`ap2`, `ucp`, `otel`) and exact version tag or commit SHA.
- Affected package or protocol surface (e.g., `ap2/vdc`, `ucp/discovery`, `ucp/signing`, `ucp/transport/proxy`, `ucp/ap2bridge`, `ucp/webhooks`).
- Clear reproduction steps, a minimal Go test or redacted wire payload (never include live credentials, private keys, or buyer PII), and the security impact (e.g., signature bypass, SSRF, session-lock downgrade, replay, DoS).

### Response Targets

- **Acknowledgment:** Within 3 business days of report receipt.
- **Triage & Assessment:** Initial severity assessment and remediation plan within 7 business days.
- **Coordinated Disclosure:** We aim to publish patched module tags (`ap2/v0.x.y`, `ucp/v0.x.y`, `otel/v0.x.y`) and a corresponding security advisory before public disclosure, coordinating timelines with reporters when more time is needed for downstream adopters.

---

## Production Security Guidance

### 1. SSRF, HTTPS, and Loopback Controls (`ucp/discovery`, `ucp/transport`)

By default, `ucp/discovery` and all outbound HTTP transports enforce fail-closed SSRF and scheme protections:

- **HTTPS-only URLs:** `/.well-known/ucp` base URLs, service `endpoint` URLs, `spec`/`schema` authority URLs, `continue_url` values, and `UCP-Agent` profile URLs require `https://` and forbid `userinfo` (`user:pass@`). `endpoint` URLs additionally reject trailing slashes, query strings, and fragments.
- **No HTTP redirects:** `discovery.Fetcher` rejects HTTP `3xx` responses (`http.ErrUseLastResponse`).
- **Special-purpose IP blocking (`SSRFDialControl`):** `net.Dialer.Control` blocks all non-global-unicast and special-purpose `netip.Addr` targets, including loopback (`127.0.0.0/8`, `::1`), RFC 1918 private networks (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), link-local (`169.254.0.0/16`, `fe80::/10`), IPv6 ULA (`fc00::/7`), CGNAT (`100.64.0.0/10`), `0.0.0.0/8`, NAT64 (`64:ff9b::/96`, `64:ff9b:1::/48`), Teredo (`2001::/32`), and 6to4 (`2002::/16`). `SSRFDialControl` is preserved even when callers supply a custom `*http.Client` that omits an explicit `DialContext`.
- **Outbound DoS protection:** `discovery.Fetcher` bounds response bodies (`1 MiB` default), sets a fallback per-request deadline (`10s`), coalesces concurrent fetches for the same URL via singleflight, limits total concurrent outbound fetches via a semaphore (`WithMaxConcurrentFetches`, default `64`), and isolates negative results in a separate `256`-entry, `15s`-TTL negative-cache ring so unauthenticated `UCP-Agent` floods cannot evict valid cached profiles.

**Production rules for opt-out flags:**

- **`WithAllowPrivateNetworks(true)`:** For caller-influenced URLs (`UCP-Agent` profile discovery, webhook targets, and general `ucp/discovery` fetchers), this flag is intended **only** for local test harnesses (such as `ucpcheck`) and must **never** be enabled in production. By contrast, `proxy.WithAllowPrivateNetworks(true)` on `proxy.NewRESTProxyHandler` / `proxy.NewMCPProxyHandler` is scoped exclusively to the operator-configured static reverse-proxy upstream client (for example, an internal HTTPS backend on an RFC 1918 / VPC address) and may be enabled in production while keeping caller `UCP-Agent` discovery, webhooks, and other outbound discovery fetches fail-closed under `SSRFDialControl`.
- **`WithAllowInsecureLoopback(true)`:** Strictly scoped to plain `http://localhost`, `http://127.0.0.1`, and `http://[::1]` (keeping public and RFC 1918 HTTP blocked). Only enable it in local development or on a reverse-proxy gateway talking to a trusted local upstream sidecar over loopback; never expose a gateway configured with `WithAllowInsecureLoopback(true)` to untrusted `UCP-Agent` profile URLs pointing at unrelated local services on the same host.

### 2. KMS & Asymmetric Signing Key Handling (`ap2/vdc`, `ucp/signing`)

- **Algorithm and curve separation:**
  - **UCP HTTP Message Signatures (RFC 9421):** Strictly requires **ECDSA P-256** (`ecdsa-p256-sha256`). Validate signers eagerly at startup with `signing.ValidateP256Signer` (`CachedP256Signer`). Ed25519 keys are rejected for RFC 9421.
  - **AP2 Mandates, Detached `merchant_authorization`, and Receipts (JWS / SD-JWT):** Supports **ECDSA P-256** (`ES256`) and **Ed25519** (`EdDSA`). Wrap signers with `vdc.NewCachedPublicKeySigner` so `Public()` is validated once and cached rather than invoking a KMS `GetPublicKey` RPC on every signature.
- **Fail-closed JOSE & RFC 9421 rules:** `alg: "none"`, unrecognized `crit` headers, duplicate JSON keys, missing `kb+jwt` bindings, non-`sig` JWK `use` values, and ambiguous empty `kid` headers when multiple signing keys exist are rejected.
- **Operational hygiene:** Keep private keys inside Cloud KMS / HSMs (implementing `crypto.Signer`), enforce bounded signing context timeouts, and never commit private keys or live signing credentials to source control. See [docs/kms-signing.md](docs/kms-signing.md) for curve rules, timeout budgeting, and per-checkout KMS QPS sizing.

### 3. Stateful Replay, Budget, Session-Lock, and Deduplication Obligations

`ap2/verify` is intentionally **pure and stateless**. Within a valid `iat`/`exp` window, signature verification alone cannot detect:

- Replayed Closed or Open Mandate `jti` values / token digests.
- Concurrent Autonomous Closed Mandates whose cumulative spend exceeds an `OpenPaymentMandate`'s `MaxAmount`.
- AP2 session downgrades (`dev.ucp.common.payment.ap2_mandate` dropped between `CreateCheckout` and `CompleteCheckout`) across gateway pods or process restarts.
- Concurrent duplicate webhook deliveries or idempotent request races.

Production merchants and multi-replica gateways **must** wire durable, atomic stores for all five storage SPIs (`transport.CheckoutSessionStore`, `transport.IdempotencyStore`, `ap2bridge.RedemptionStore`, `webhooks.DeduplicationStore`, and `mcp.SessionStore`), and preserve fail-closed `ErrAP2SessionStateUnknown` behavior when pre-completion state cannot be verified. See [docs/state-stores.md](docs/state-stores.md) for exact atomicity, key-scoping, and TTL invariants.

### 4. PII & Telemetry Hygiene

- Recoverable error messages passed through `transport.SanitizeMessage` / `SanitizeRecoverableError` scrub email addresses, phone numbers, URL `userinfo` credentials, and Luhn-validated payment card numbers (PANs) so `RecoverableError.Error()` never leaks buyer PII.
- Discovery and transport URLs attached to telemetry events/spans are scrubbed via `discovery.ScrubURLForTelemetry` (stripping `userinfo` and truncating at 512 bytes).
