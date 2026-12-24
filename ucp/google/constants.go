package google

import (
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/abcubed3/ucp-ap2-go/ucp/payment"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema/legacy"
)

// UCP specification versions used across Google UCP integrations.
const (
	// Version20260825 is the canonical UCP 2026-08-25 specification version.
	Version20260825 = schema.SpecVersion
	// Version20260408 is the UCP 2026-04-08 specification version.
	Version20260408 = legacy.Version20260408
	// Version20260123 is the UCP 2026-01-23 specification version used by Google Pay
	// payment handler configs and early Google order webhook integrations.
	Version20260123 = "2026-01-23"
	// Version20260111 is the initial UCP 2026-01-11 baseline specification version.
	Version20260111 = legacy.Version20260111
)

// Google UCP platform agent profile URLs.
const (
	// AgentProfileURL is Google's standard UCP agent discovery profile URL.
	AgentProfileURL = "https://ucp.goog/.well-known/ucp.json"
	// AgentMinifiedProfileURL is Google's minified UCP agent discovery profile URL.
	AgentMinifiedProfileURL = "https://ucp.goog/profiles/ucp.json"
)

// Google Pay UCP payment handler constants.
const (
	// GooglePayHandlerName is the reverse-domain payment handler key for Google Pay.
	GooglePayHandlerName = payment.HandlerGooglePay
	// GooglePaySpecVersion is the pinned Google Pay UCP payment handler version.
	GooglePaySpecVersion = Version20260123
	// GooglePaySpecURL is the canonical Google Pay UCP payment handler spec URL.
	GooglePaySpecURL = "https://pay.google.com/gp/p/ucp/2026-01-23/"
	// GooglePayConfigSchemaURL is the canonical Google Pay UCP config JSON Schema URL.
	GooglePayConfigSchemaURL = "https://pay.google.com/gp/p/ucp/2026-01-23/schemas/config.json"
)

// Google Order Lifecycle webhook endpoint base URL.
const (
	// OrderWebhookBaseURL is the base URL for Google's Shopping Data Integration
	// order lifecycle webhook partner endpoints.
	OrderWebhookBaseURL = "https://shoppingdataintegration.googleapis.com/v1/webhooks/partners"
)

// Google UCP Root CA metadata for inbound mutual TLS verification.
const (
	// RootCAURL is the official download URL for the Google UCP Root CA certificate.
	RootCAURL = "https://ucp.goog/certs/google_ucp_root_ca.crt"
	// RootCASHA256Fingerprint is the colon-separated uppercase SHA-256 fingerprint
	// of the official Google UCP Root CA certificate across all environments.
	RootCASHA256Fingerprint = "6E:B1:D7:72:57:86:32:42:8B:8C:FF:F3:4F:76:60:D6:3A:FA:62:E6:FC:F2:DA:F7:4D:CA:9A:A7:7D:F3:D0:93"
	// RootCASubject is the expected X.509 subject of the Google UCP Root CA.
	RootCASubject = "CN=Google UCP Root CA, O=Google LLC"
)

// Mode identifies a merchant's Google UCP integration mode.
type Mode string

const (
	// ModeNativeCheckout enables Native Checkout on Google (checkout sessions,
	// com.google.pay payment handler, and order lifecycle webhooks).
	ModeNativeCheckout Mode = "native_checkout"
	// ModeCart enables Universal Cart handoff (dev.ucp.shopping.cart).
	ModeCart Mode = "cart"
	// ModeFull enables both Native Checkout and Universal Cart capabilities.
	ModeFull Mode = "full"
)

// Valid reports whether m is a recognized Google UCP integration [Mode].
func (m Mode) Valid() bool {
	switch m {
	case ModeNativeCheckout, ModeCart, ModeFull:
		return true
	default:
		return false
	}
}

// IncludesNativeCheckout reports whether m includes Native Checkout on Google.
func (m Mode) IncludesNativeCheckout() bool {
	return m == ModeNativeCheckout || m == ModeFull
}

// IncludesCart reports whether m includes Universal Cart handoff.
func (m Mode) IncludesCart() bool {
	return m == ModeCart || m == ModeFull
}

// VersionedAgentProfileURL constructs Google's version-specific UCP agent
// profile URL (https://ucp.goog/.well-known/{YYYY-MM-DD}/ucp.json) after
// validating that version matches YYYY-MM-DD.
func VersionedAgentProfileURL(version string) (string, error) {
	v := strings.TrimSpace(version)
	if !isValidDateVersion(v) {
		return "", fmt.Errorf("google: invalid UCP version %q (expected YYYY-MM-DD)", version)
	}
	return "https://ucp.goog/.well-known/" + v + "/ucp.json", nil
}

// OrderWebhookURL builds the Google order lifecycle webhook URL for partnerID:
// https://shoppingdataintegration.googleapis.com/v1/webhooks/partners/{PARTNER_ID}/events/order.
func OrderWebhookURL(partnerID string) (string, error) {
	pid := strings.TrimSpace(partnerID)
	if pid == "" {
		return "", errors.New("google: partner ID is required")
	}
	if pid == "." || pid == ".." {
		return "", fmt.Errorf("google: invalid partner ID %q", partnerID)
	}
	if strings.ContainsAny(pid, "/\\?# \t\r\n") {
		return "", fmt.Errorf("google: invalid partner ID %q", partnerID)
	}
	for i := range len(pid) {
		if pid[i] < 0x21 || pid[i] > 0x7e {
			return "", fmt.Errorf("google: invalid character in partner ID %q", partnerID)
		}
	}
	return OrderWebhookBaseURL + "/" + url.PathEscape(pid) + "/events/order", nil
}

func isValidDateVersion(v string) bool {
	if len(v) != 10 || v[4] != '-' || v[7] != '-' {
		return false
	}
	for i, c := range []byte(v) {
		if i == 4 || i == 7 {
			continue
		}
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}
