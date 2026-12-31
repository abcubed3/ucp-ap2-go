# Security Policy

## Supported Versions

`ucp-ap2-go` is pre-1.0 (`v0.x`). Security fixes are provided for the latest minor release series across the five published Go modules:

| Module | Import Path | Supported Versions | Notes |
| --- | --- | --- | --- |
| `ap2` | `ap2.abcubed3.dev` | `v0.7.x` | Stdlib-only (`go 1.27+`) |
| `otel/ap2` | `ap2.abcubed3.dev/otel` | `v0.7.x` | Lockstep with `ap2`; zero `ucp` / `otel/sdk` |
| `ucp` | `ucp.abcubed3.dev` | `v0.7.x` | Includes `ucp/ap2bridge` and `ucp/transport/proxy` |
| `otel/ucp` | `ucp.abcubed3.dev/otel` | `v0.7.x` | Lockstep with `ucp`; zero `otel/sdk` |
| `connect` | `ucp.abcubed3.dev/connect` | `v0.7.x` | Lockstep with `ucp`; zero `otel/sdk` |
| `examples` | — | Not published | Demo binaries and integration tests only |

Security advisories and patches are backported only to the active `v0.7.x` line until the next minor release supersedes it.

## Reporting a Vulnerability

**Do not open public GitHub issues, pull requests, or discussions for suspected security vulnerabilities.**

Please report vulnerabilities privately using **GitHub Private Vulnerability Reporting** (`Security` -> `Advisories` -> `Report a vulnerability` on this repository).

When submitting a report, please include:

- Affected module(s) (`ap2`, `otel/ap2`, `ucp`, `otel/ucp`, `connect`) and exact version tag or commit SHA.
- Affected package or protocol surface (e.g., `ap2/vdc`, `ucp/discovery`, `ucp/signing`, `ucp/transport/proxy`, `ucp/ap2bridge`, `ucp/webhooks`).
- Clear reproduction steps, a minimal Go test or redacted wire payload (never include live credentials, private keys, or buyer PII), and the security impact (e.g., signature bypass, SSRF, session-lock downgrade, replay, DoS).

### Response Targets

- **Acknowledgment:** Within 3 business days of report receipt.
- **Triage & Assessment:** Initial severity assessment and remediation plan within 7 business days.
- **Coordinated Disclosure:** We aim to publish patched module tags (`ap2/v0.x.y`, `otel/ap2/v0.x.y`, `ucp/v0.x.y`, `otel/ucp/v0.x.y`, `connect/v0.x.y`) and a corresponding security advisory before public disclosure, coordinating timelines with reporters when more time is needed for downstream adopters.

---

## Production Security Guidance

### 1. SSRF, HTTPS, and Loopback Controls (`ucp/discovery`, `ucp/transport`)

By default, `ucp/discovery` and all outbound HTTP transports enforce fail-closed SSRF and scheme protections:

- **HTTPS-only URLs:** `/.well-known/ucp` base URLs, service `endpoint` URLs, `spec`/`schema` authority URLs, `continue_url` values, and `UCP-Agent` profile URLs require `https://` and forbid `userinfo` (`user:pass@`). `endpoint` URLs additionally reject trailing slashes, query strings, and fragments.
- **No HTTP redirects:** `discovery.Fetcher` rejects HTTP `3xx` responses (`http.ErrUseLastResponse`).
- **Special-purpose IP blocking (`SSRFDialControl`):** `net.Dialer.Control` blocks all non-global-unicast and special-purpose `netip.Addr` targets, including loopback (`127.0.0.0/8`, `::1`), RFC 1918 private networks (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), link-local (`169.254.0.0/16`, `fe80::/10`), IPv6 ULA (`fc00::/7`), CGNAT (`100.64.0.0/10`), `0.0.0.0/8`, NAT64 (`64:ff9b::/96`, `64:ff9b:1::/48`), Teredo (`2001::/32`), and 6to4 (`2002::/16`). `SSRFDialControl` is preserved even when callers supply a custom `*http.Client` that omits an explicit `DialContext` or clones `http.DefaultTransport` (`http.DefaultTransport.Clone()`).
- **Outbound DoS protection:** `discovery.Fetcher` bounds response bodies (`1 MiB` default), sets a fallback per-request deadline (`10s`), coalesces concurrent fetches for the same URL via singleflight, limits total concurrent outbound fetches via a semaphore (`WithMaxConcurrentFetches`, default `64`), and isolates negative results in a separate `256`-entry, `15s`-TTL negative-cache ring so unauthenticated `UCP-Agent` floods cannot evict valid cached profiles. `ucp/catalogfeed` also enforces bounded gzip decompression when streaming feeds.

**Production rules for opt-out flags:**

- **`WithAllowPrivateNetworks(true)`:** For caller-influenced URLs (`UCP-Agent` profile discovery, webhook targets, and general `ucp/discovery` fetchers), this flag is intended **only** for local test harnesses (such as `ucpcheck`) and must **never** be enabled in production. By contrast, `proxy.WithAllowPrivateNetworks(true)` on `proxy.NewRESTProxyHandler` / `proxy.NewMCPProxyHandler` is scoped exclusively to the operator-configured static reverse-proxy upstream client (for example, an internal HTTPS backend on an RFC 1918 / VPC address) and may be enabled in production while keeping caller `UCP-Agent` discovery, webhooks, and other outbound discovery fetches fail-closed under `SSRFDialControl`.
- **`WithAllowInsecureLoopback(true)`:** Strictly scoped to plain `http://localhost`, `http://127.0.0.1`, and `http://[::1]` (keeping public and RFC 1918 HTTP blocked). Only enable it in local development or on a reverse-proxy gateway talking to a trusted local upstream sidecar over loopback; never expose a gateway configured with `WithAllowInsecureLoopback(true)` to untrusted `UCP-Agent` profile URLs pointing at unrelated local services on the same host.

### 2. KMS & Asymmetric Signing Key Handling (`ap2/vdc`, `ucp/signing`)

- **Algorithm and curve separation:**
  - **UCP HTTP Message Signatures (RFC 9421):** Strictly requires **ECDSA P-256** (`ecdsa-p256-sha256`). Validate signers eagerly at startup with `signing.ValidateP256Signer` (`CachedP256Signer`). Ed25519 keys are rejected for RFC 9421.
  - **AP2 Mandates, Detached `merchant_authorization`, and Receipts (JWS / SD-JWT):** Supports **ECDSA** (`ES256`, `ES384`, `ES512` per AP2 `v0.2` conformance vectors) and **Ed25519** (`EdDSA`). Wrap signers with `vdc.NewCachedPublicKeySigner` so `Public()` is validated once and cached rather than invoking a KMS `GetPublicKey` RPC on every signature.
- **Fail-closed JOSE & RFC 9421 rules:** `alg: "none"`, unrecognized/duplicate or standard-parameter `crit` headers, duplicate JSON keys (including inside mandate, receipt, DCQL, and composite-token payloads), missing `kb+jwt` bindings, non-`sig` JWK `use` / invalid `key_ops`, `x5c` chains longer than `16` or missing DNS SAN issuer binding, `"_sd_alg": null` / non-string values, unknown receipt JSON fields (preventing Checkout/Payment Rejection Receipt cross-type confusion), and ambiguous empty `kid` headers when multiple signing keys exist are rejected. In `ucp/ap2bridge`, `PaymentMandateExtraction.Composite` is left `nil` unless `CredentialProviderPublicKey` is configured and the composite JWS signature verifies via `provider.ParseCompositePaymentToken`; when `CredentialProviderPublicKey` is configured, raw unverified JSON objects and raw `~` mandate chains are rejected (`ErrMandateInvalidSignature`), payment amount binding is enforced unconditionally, and `ExpectedSKUs` are checked even without an embedded checkout payload.
- **Strict JSON parsing & transport session binding:** `ucp/schema`, `ucp/spec`, `ucp/payment`, `ucp/webhooks`, `ucp/transport/mcp`, `ucp/transport/a2a`, and `ucp/transport/proxy` use Go `1.27` `encoding/json/v2` with duplicate-key rejection and case-sensitive member matching (plus case-folding duplicate protocol-key checks on JSON-RPC envelopes). Inbound REST/MCP/A2A/Proxy/Embedded handlers validate resource and idempotency IDs, avoid unauthenticated body peeking on `401`, emit `X-Content-Type-Options: nosniff` on errors, strip untrusted forwarding and proxy-managed identity headers, and enforce owner/session binding (including `defaultSessionID` pinning on descriptor-configured `embedded.HostRouter` instances).
- **Operational hygiene:** Keep private keys inside Cloud KMS / HSMs (implementing `crypto.Signer`), enforce bounded signing context timeouts, and never commit private keys or live signing credentials to source control. See [docs/kms-signing.md](docs/kms-signing.md) for curve rules, timeout budgeting, and per-checkout KMS QPS sizing.

### 3. Stateful Replay, Budget, Session-Lock, and Deduplication Obligations

`ap2/verify` is intentionally **pure and stateless**. Within a valid `iat`/`exp` window, signature verification alone cannot detect:

- Replayed Closed or Open Mandate `jti` values / token digests.
- Concurrent Autonomous Closed Mandates whose cumulative spend exceeds an `OpenPaymentMandate`'s `MaxAmount`.
- AP2 session downgrades (`dev.ucp.common.payment.ap2_mandate` dropped between `CreateCheckout` and `CompleteCheckout`) across gateway pods or process restarts.
- Concurrent duplicate webhook deliveries or idempotent request races.

Production merchants and multi-replica gateways **must** wire durable, atomic stores for all six UCP storage SPIs (`transport.CheckoutSessionStore`, `transport.IdempotencyStore`, `ap2bridge.RedemptionStore`, `webhooks.DeduplicationStore`, `mcp.SessionStore`, and `a2a.TaskStore`), and multi-replica AP2 role services should wire `agent.MandateStore`, `provider.PaymentTokenStore`, and `processor.SettlementStore`, preserving fail-closed `ErrAP2SessionStateUnknown` behavior when pre-completion state cannot be verified. See [docs/state-stores.md](docs/state-stores.md) for exact atomicity, key-scoping, and TTL invariants.

### 4. Mutual TLS & RFC 9421 Response Signing (`ucp/signing`)

- **Mutual TLS (`ucp/signing/mtls.go`):** Both `NewMTLSTransport` and `NewMTLSServerTLSConfig` enforce **TLS 1.3 (`tls.VersionTLS13`) by default** and reject any minimum TLS version below TLS 1.2. Legacy peers that require TLS 1.2 must explicitly opt down via `MTLSConfig.AllowTLS12` / `MTLSConfig.MinVersion` on clients or `WithAllowTLS12(true)` / `WithMinTLSVersion` on servers. Use `ClientCertProvider`, `RootCAsProvider`, `WithServerCertProvider`, and `WithClientCAsProvider` for zero-downtime live certificate and CA bundle rotation; dynamic server CA providers also re-verify resumed TLS sessions against the fresh client CA pool so revoked CAs cannot authenticate via session tickets. `MTLSConfig.AllowPrivateNetworks` disables SSRF dialer controls and is strictly for local testing.
- **RFC 9421 Response Signing (`ucp/signing/httpsig.go`):** `SignResponse`, `SignResponseHeaders`, `NewResponseSigningMiddleware`, and `VerifyResponse` enforce ECDSA P-256 (`ecdsa-p256-sha256`) and a fail-closed default covered-component baseline of `@status` and `content-digest` (plus request-bound `;req` components such as `"@method";req` or `"@authority";req` when the paired `*http.Request` is supplied). `SignResponseHeaders` strips stale `Content-Length`, `Content-Digest`, `Signature`, and `Signature-Input` headers before computing fresh signatures over buffered response bodies.

### 5. OAuth 2.0 Identity Linking (`ucp/identity`)

- **PKCE & Client Authentication:** UCP OAuth 2.0 authorization code flows require **PKCE `S256`** (`CodeChallengeMethodS256`), and token endpoint authentication supports asymmetric `private_key_jwt` (`AuthMethodPrivateKeyJWT`) client assertions.
- **Inbound Bearer Verification:** Servers and proxies verify inbound `Authorization: Bearer` tokens via `identity.TokenVerifier`, returning `ErrInvalidToken` for missing/expired/unverified tokens and `ErrInsufficientScope` when required operation scopes are absent.
- **RFC 8414 Metadata SSRF Controls:** `MetadataFetcher` (`/.well-known/oauth-authorization-server`) enforces HTTPS-only URLs, bounded response bodies, and SSRF dialer protections by default. `identity.WithAllowPrivateNetworks(true)` and `identity.WithAllowInsecureLoopback(true)` are strictly for local development and test harnesses and must not be enabled for untrusted caller-controlled metadata URLs in production.

### 6. Embedded Checkout & 3DS Action CSP (`ucp/transport/embedded`, `ucp/payment`)

- **Origin Allowlists & `frame-ancestors`:** `CanonicalizeOrigin`, `ValidateOrigin`, and `MatchAllowedOrigin` enforce fail-closed `postMessage` / WebView origin allowlists requiring `https://` by default and rejecting wildcards (`*`), `"null"`, `userinfo`, paths, trailing slashes, queries, and fragments. `OriginOptions.AllowInsecureLoopback` and `embedded.WithAllowInsecureLoopback(true)` are strictly for local development and tests. Emit strict CSP framing headers using `FrameAncestorsDirective` (which defaults to `frame-ancestors 'none'` when the allowlist is empty).
- **PCI & Authoritative Completion:** `embedded.HostRouter` enforces per-method delegation gating, lifecycle state checks, and Luhn-validated PCI raw-PAN rejection; use `MerchantBridge` / `VerifyEmbeddedCompletion` for authoritative server-side checkout completion verification against `EnvelopeEngine` and `CheckoutSessionStore`.
- **3DS Payment Actions & `frame-src` CSP:** Restrict 3DS challenge and device-data-collection action URLs to HTTPS and declared handler origins via `payment.WithAllowedOrigins` (keeping `payment.WithAllowInsecureLoopback(true)` strictly for local dev/tests). Build deterministic CSP `frame-src` directives covering validated HTTPS action URLs and handler allowed origins with `embedded.BuildActionCSPFrameSrc` / `BuildActionCSPFrameSrcWithOptions` (defaulting to `frame-src 'none'`).

### 7. OpenID4VP Delegation Verification (`ap2/delegation`)

- `VerifyDPCDelegationResponse` verifies wallet-returned OpenID4VP `vp_token` (`dSD-JWT`) responses anchored at a `com.emvco.dpc` root issuer credential, enforcing an exact 2-hop chain (DPC root + wallet delegation) with mandatory expiration checks.
- Callers must supply non-empty `ExpectedNonce`, `ExpectedAudience`, and `ExpectedTransactionData` (cross-checking UI vs. mandate `transaction_data_hashes` parity, failing with `ErrTransactionDataMismatch`), and should bind the delegated Shopping Agent key via `ExpectedAgentJWK` (failing with `ErrAgentKeyBindingMismatch` if `cnf.jwk` does not match).

### 8. PII & Telemetry Hygiene

- Recoverable error messages passed through `transport.SanitizeMessage` / `SanitizeRecoverableError` scrub email addresses, phone numbers, URL `userinfo` credentials, and Luhn-validated payment card numbers (PANs) so `RecoverableError.Error()` never leaks buyer PII.
- AP2 verification and role logs emitted by `ap2/telemetry.SlogObserver` scrub auth headers, URL `userinfo`, emails, compact JWTs/SD-JWTs, Luhn-validated PANs, and CRLF characters **before** UTF-8-safe 512-byte truncation (also trimming any partial `[REDACTED...` marker straddling the truncation boundary).
- Discovery and transport URLs attached to telemetry events/spans are scrubbed via `discovery.ScrubURLForTelemetry` (stripping `userinfo` and truncating at 512 bytes).
