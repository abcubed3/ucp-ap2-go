package mandate

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"strings"
	"sync"
)

// ErrInstrumentBindingFailed indicates an extensible payment instrument failed
// profile validation or cryptographic mandate binding checks.
var ErrInstrumentBindingFailed = errors.New("mandate: instrument binding validation failed")

// InstrumentBinder defines an extension point for validating custom
// [PaymentInstrument.Type] metadata (e.g. `"x402"`, `"bank_push"`) and
// verifying cryptographic instrument-to-mandate bindings without introducing
// external dependencies into `./ap2`.
type InstrumentBinder interface {
	ValidateInstrument(pi PaymentInstrument) error
	VerifyBinding(pi PaymentInstrument, pm *PaymentMandate, chainToken string) error
}

// InstrumentBinderRegistry maps `PaymentInstrument.Type` strings to custom
// [InstrumentBinder] implementations.
type InstrumentBinderRegistry struct {
	mu      sync.RWMutex
	binders map[string]InstrumentBinder
}

// NewInstrumentBinderRegistry creates an empty [InstrumentBinderRegistry].
func NewInstrumentBinderRegistry() *InstrumentBinderRegistry {
	return &InstrumentBinderRegistry{
		binders: make(map[string]InstrumentBinder),
	}
}

// DefaultInstrumentBinderRegistry returns an [InstrumentBinderRegistry]
// pre-registered with the built-in `x402` binder (`[X402InstrumentValidator]`).
func DefaultInstrumentBinderRegistry() *InstrumentBinderRegistry {
	r := NewInstrumentBinderRegistry()
	_ = r.Register("x402", X402InstrumentValidator{})
	return r
}

// Register binds instrumentType (case-insensitive trimmed) to binder.
func (r *InstrumentBinderRegistry) Register(instrumentType string, binder InstrumentBinder) error {
	if r == nil {
		return fmt.Errorf("%w: nil registry", ErrInstrumentBindingFailed)
	}
	key := normalizeInstrumentKey(instrumentType)
	if key == "" || binder == nil {
		return fmt.Errorf("%w: non-empty instrument type and binder are required", ErrInstrumentBindingFailed)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.binders == nil {
		r.binders = make(map[string]InstrumentBinder)
	}
	r.binders[key] = binder
	return nil
}

// Snapshot returns a copy of registered binder keys.
func (r *InstrumentBinderRegistry) Snapshot() map[string]InstrumentBinder {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return maps.Clone(r.binders)
}

// ValidateAndBind runs registered [InstrumentBinder] validation and binding
// checks for `pi.Type` when registered. Unregistered instrument types (such as
// standard `"card"` or `"dpc"`) pass through cleanly.
func (r *InstrumentBinderRegistry) ValidateAndBind(pi PaymentInstrument, pm *PaymentMandate, chainToken string) error {
	if r == nil {
		return nil
	}
	key := normalizeInstrumentKey(pi.Type)
	r.mu.RLock()
	binder, ok := r.binders[key]
	r.mu.RUnlock()
	if !ok {
		return nil
	}
	if err := binder.ValidateInstrument(pi); err != nil {
		return err
	}
	if pm != nil {
		if err := binder.VerifyBinding(pi, pm, chainToken); err != nil {
			return err
		}
	}
	return nil
}

// DeriveMandateNonce32 deterministically computes the 32-byte authorization
// nonce (`SHA-256(paymentMandateChain)`) and its lowercase `"0x"`-prefixed hex
// string for binding push/EIP-3009 payment authorizations to an exact `PaymentMandate` chain.
func DeriveMandateNonce32(paymentMandateChain string) ([32]byte, string) {
	sum := sha256.Sum256([]byte(paymentMandateChain))
	return sum, "0x" + hex.EncodeToString(sum[:])
}

// X402Instrument captures typed `x402` extension fields carried inside
// `PaymentInstrument.Extensions`.
type X402Instrument struct {
	Network            string `json:"network"`
	Asset              string `json:"asset"`
	PayeeAddress       string `json:"payee_address"`
	Facilitator        string `json:"facilitator"`
	AuthorizationNonce string `json:"authorization_nonce,omitzero"`
}

// ParseX402Instrument extracts and validates [X402Instrument] metadata from
// `pi.Extensions`.
func ParseX402Instrument(pi PaymentInstrument) (X402Instrument, error) {
	if !strings.EqualFold(strings.TrimSpace(pi.Type), "x402") {
		return X402Instrument{}, fmt.Errorf("%w: instrument type %q is not x402", ErrInstrumentBindingFailed, pi.Type)
	}
	if len(pi.Extensions) == 0 {
		return X402Instrument{}, fmt.Errorf("%w: x402 instrument requires network, asset, payee_address, and facilitator extensions", ErrInstrumentBindingFailed)
	}
	var out X402Instrument
	if err := decodeExtensionString(pi.Extensions, "network", &out.Network); err != nil {
		return X402Instrument{}, err
	}
	if err := decodeExtensionString(pi.Extensions, "asset", &out.Asset); err != nil {
		return X402Instrument{}, err
	}
	if err := decodeExtensionString(pi.Extensions, "payee_address", &out.PayeeAddress); err != nil {
		return X402Instrument{}, err
	}
	if err := decodeExtensionString(pi.Extensions, "facilitator", &out.Facilitator); err != nil {
		return X402Instrument{}, err
	}
	if rawNonce, ok := pi.Extensions["authorization_nonce"]; ok {
		if err := json.Unmarshal(rawNonce, &out.AuthorizationNonce); err != nil {
			return X402Instrument{}, fmt.Errorf("%w: invalid x402 authorization_nonce: %w", ErrInstrumentBindingFailed, err)
		}
	}
	if strings.TrimSpace(out.Network) == "" || strings.TrimSpace(out.Asset) == "" || strings.TrimSpace(out.PayeeAddress) == "" || strings.TrimSpace(out.Facilitator) == "" {
		return X402Instrument{}, fmt.Errorf("%w: x402 network, asset, payee_address, and facilitator must all be non-empty", ErrInstrumentBindingFailed)
	}
	return out, nil
}

func decodeExtensionString(exts map[string]json.RawMessage, key string, dst *string) error {
	raw, ok := exts[key]
	if !ok {
		return fmt.Errorf("%w: missing x402 extension %q", ErrInstrumentBindingFailed, key)
	}
	if err := json.Unmarshal(raw, dst); err != nil {
		return fmt.Errorf("%w: invalid x402 extension %q: %w", ErrInstrumentBindingFailed, key, err)
	}
	return nil
}

// X402InstrumentValidator implements [InstrumentBinder] for `"x402"` payment
// instruments, enforcing required metadata fields and verifying optional
// `authorization_nonce` equality with [DeriveMandateNonce32].
type X402InstrumentValidator struct{}

// ValidateInstrument parses and validates `network`, `asset`, `payee_address`,
// and `facilitator` on `pi`.
func (X402InstrumentValidator) ValidateInstrument(pi PaymentInstrument) error {
	_, err := ParseX402Instrument(pi)
	return err
}

// VerifyBinding verifies `pi`'s x402 metadata and, when `authorization_nonce`
// and `chainToken` are present, asserts case-insensitive equality against
// `DeriveMandateNonce32(chainToken)`.
func (X402InstrumentValidator) VerifyBinding(pi PaymentInstrument, _ *PaymentMandate, chainToken string) error {
	parsed, err := ParseX402Instrument(pi)
	if err != nil {
		return err
	}
	if parsed.AuthorizationNonce != "" && chainToken != "" {
		_, expectedHex := DeriveMandateNonce32(chainToken)
		gotLower := strings.ToLower(strings.TrimSpace(parsed.AuthorizationNonce))
		if subtle.ConstantTimeCompare([]byte(gotLower), []byte(expectedHex)) != 1 {
			return fmt.Errorf("%w: x402 authorization_nonce %q != mandate nonce %q", ErrInstrumentBindingFailed, parsed.AuthorizationNonce, expectedHex)
		}
	}
	return nil
}

func normalizeInstrumentKey(s string) string {
	trimmed := strings.TrimSpace(s)
	for i := range len(trimmed) {
		if trimmed[i] >= 'A' && trimmed[i] <= 'Z' {
			return strings.ToLower(trimmed)
		}
	}
	return trimmed
}
