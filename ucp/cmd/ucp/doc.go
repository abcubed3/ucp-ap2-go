// Command ucp provides a pure-Go merchant integration CLI for the Google
// Universal Commerce Protocol (UCP), built on top of
// [ucp.abcubed3.dev/google].
//
// Install with:
//
//	go install ucp.abcubed3.dev/cmd/ucp@latest
//
// Subcommands cover ECDSA P-256 key generation (keygen), merchant scaffolding
// (init), offline and live readiness validation (validate), Order Lifecycle
// webhook validation and RFC 9421 signed delivery (webhook), Merchant Center
// supplemental feed helpers (feed), Google UCP Root CA verification and NGINX
// mTLS configuration (mtls), a local sandbox merchant server (serve), and
// version reporting (version).
package main
