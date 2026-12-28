package payment

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/abcubed3/ucp-ap2-go/ucp/internal/pii"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
)

// DelegationInstrumentAcquisition identifies the UCP payment delegation mode
// where a platform or processor acquires a tokenized payment instrument.
const DelegationInstrumentAcquisition = "INSTRUMENT_ACQUISITION"

var (
	// ErrRawPANDetected indicates an unmasked 13-19 digit Luhn-valid payment
	// card PAN was detected and rejected to preserve PCI-DSS safety.
	ErrRawPANDetected = errors.New("payment: raw card PAN detected and rejected")
	// ErrInvalidCredential indicates a payment credential payload is malformed
	// or fails required field validation.
	ErrInvalidCredential = errors.New("payment: invalid payment credential")
	// ErrUnsupportedHandler indicates a tokenizer does not support the requested
	// payment handler entry.
	ErrUnsupportedHandler = errors.New("payment: unsupported payment handler")
	// ErrInvalidAuthAction indicates a 3DS2 authentication action or config is
	// missing required fields or fails URL hygiene validation.
	ErrInvalidAuthAction = errors.New("payment: invalid payment authentication action")
	// ErrInvalidSplitAllocation indicates split-payment instrument allocations
	// or payment terms do not match the authorized checkout amount or currency.
	ErrInvalidSplitAllocation = errors.New("payment: invalid split payment allocation")
)

// AcquireInstrumentRequest carries checkout context into a [PlatformTokenizer]
// or [ProcessorTokenizer] during INSTRUMENT_ACQUISITION.
type AcquireInstrumentRequest struct {
	CheckoutID     string                `json:"checkout_id,omitzero"`
	Amount         *schema.Money         `json:"amount,omitzero"`
	ScheduleID     string                `json:"schedule_id,omitzero"`
	BillingAddress *schema.PostalAddress `json:"billing_address,omitzero"`
	BuyerEmail     string                `json:"buyer_email,omitzero"`
	IdempotencyKey string                `json:"idempotency_key,omitzero"`
	DelegationMode string                `json:"delegation_mode,omitzero"`
	Metadata       map[string]string     `json:"metadata,omitzero"`
}

// AcquiredInstrument represents a tokenized payment instrument produced by an
// INSTRUMENT_ACQUISITION flow prior to attachment on a checkout completion.
type AcquiredInstrument struct {
	ID         string          `json:"id,omitzero"`
	HandlerID  string          `json:"handler_id"`
	Type       string          `json:"type"`
	Token      string          `json:"token,omitzero"`
	Credential json.RawMessage `json:"credential,omitzero"`
	Amount     *schema.Money   `json:"amount,omitzero"`
	ScheduleID string          `json:"schedule_id,omitzero"`
}

// ToPaymentInstrument validates PCI safety and converts a to a
// [*schema.PaymentInstrument].
func (a *AcquiredInstrument) ToPaymentInstrument() (*schema.PaymentInstrument, error) {
	if a == nil {
		return nil, fmt.Errorf("%w: nil acquired instrument", ErrInvalidCredential)
	}
	inst := &schema.PaymentInstrument{
		ID:         a.ID,
		HandlerID:  a.HandlerID,
		Type:       a.Type,
		Token:      a.Token,
		Credential: bytes.Clone(a.Credential),
		ScheduleID: a.ScheduleID,
	}
	if a.Amount != nil {
		amt := *a.Amount
		inst.Amount = &amt
	}
	if err := ValidateInstrument(inst); err != nil {
		return nil, err
	}
	return inst, nil
}

// PlatformTokenizer acquires a tokenized [schema.PaymentInstrument] from a
// platform wallet or network token vault (for example Google Pay or Shop Pay)
// for the negotiated merchant payment handler.
type PlatformTokenizer interface {
	AcquireInstrument(ctx context.Context, handler schema.PaymentHandlerEntry, req AcquireInstrumentRequest) (*schema.PaymentInstrument, error)
}

// ProcessorTokenizer acquires or exchanges a tokenized [schema.PaymentInstrument]
// through a payment service provider / processor vault without exposing raw PANs.
type ProcessorTokenizer interface {
	AcquireInstrument(ctx context.Context, handler schema.PaymentHandlerEntry, req AcquireInstrumentRequest) (*schema.PaymentInstrument, error)
}

// PlatformTokenizerFunc adapts a function into a [PlatformTokenizer].
type PlatformTokenizerFunc func(ctx context.Context, handler schema.PaymentHandlerEntry, req AcquireInstrumentRequest) (*schema.PaymentInstrument, error)

// AcquireInstrument implements [PlatformTokenizer].
func (f PlatformTokenizerFunc) AcquireInstrument(ctx context.Context, handler schema.PaymentHandlerEntry, req AcquireInstrumentRequest) (*schema.PaymentInstrument, error) {
	return f(ctx, handler, req)
}

// ProcessorTokenizerFunc adapts a function into a [ProcessorTokenizer].
type ProcessorTokenizerFunc func(ctx context.Context, handler schema.PaymentHandlerEntry, req AcquireInstrumentRequest) (*schema.PaymentInstrument, error)

// AcquireInstrument implements [ProcessorTokenizer].
func (f ProcessorTokenizerFunc) AcquireInstrument(ctx context.Context, handler schema.PaymentHandlerEntry, req AcquireInstrumentRequest) (*schema.PaymentInstrument, error) {
	return f(ctx, handler, req)
}

// AcquireWithGuard invokes tokenizer (either [PlatformTokenizer] or
// [ProcessorTokenizer]) and enforces [ValidateInstrument] (schema constraints
// plus PCI raw-PAN rejection) on the returned instrument.
func AcquireWithGuard(
	ctx context.Context,
	tokenizer PlatformTokenizer,
	handler schema.PaymentHandlerEntry,
	req AcquireInstrumentRequest,
) (*schema.PaymentInstrument, error) {
	if tokenizer == nil {
		return nil, fmt.Errorf("%w: nil tokenizer", ErrUnsupportedHandler)
	}
	if err := handler.Validate(); err != nil {
		return nil, fmt.Errorf("%w: invalid handler: %w", ErrUnsupportedHandler, err)
	}
	if req.DelegationMode == "" {
		req.DelegationMode = DelegationInstrumentAcquisition
	}
	if req.Amount != nil {
		if err := req.Amount.Validate(); err != nil {
			return nil, fmt.Errorf("%w: invalid request amount: %w", ErrInvalidCredential, err)
		}
	}
	inst, err := tokenizer.AcquireInstrument(ctx, handler, req)
	if err != nil {
		return nil, sanitizePaymentError(err)
	}
	if err := ValidateInstrument(inst); err != nil {
		return nil, err
	}
	return inst, nil
}

// ValidateInstrument checks schema validity and rejects any raw Luhn-valid card
// PAN in Token, Credential, or extension fields without echoing sensitive values.
func ValidateInstrument(inst *schema.PaymentInstrument) error {
	if inst == nil {
		return fmt.Errorf("%w: nil payment instrument", ErrInvalidCredential)
	}
	if err := inst.Validate(); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidCredential, err)
	}
	if pii.ContainsRawPAN(inst.ID) {
		return fmt.Errorf("%w: payment instrument id", ErrRawPANDetected)
	}
	if pii.ContainsRawPAN(inst.HandlerID) {
		return fmt.Errorf("%w: payment instrument handler_id", ErrRawPANDetected)
	}
	if pii.ContainsRawPAN(inst.Type) {
		return fmt.Errorf("%w: payment instrument type", ErrRawPANDetected)
	}
	if pii.ContainsRawPAN(inst.ScheduleID) {
		return fmt.Errorf("%w: payment instrument schedule_id", ErrRawPANDetected)
	}
	if pii.ContainsRawPAN(inst.Token) {
		return fmt.Errorf("%w: payment instrument token", ErrRawPANDetected)
	}
	if len(bytes.TrimSpace(inst.Credential)) > 0 {
		if err := ValidateRawJSONNoPAN(inst.Credential); err != nil {
			return err
		}
	}
	for k, raw := range inst.Extensions {
		if pii.ContainsRawPAN(k) {
			return fmt.Errorf("%w: extension key", ErrRawPANDetected)
		}
		if err := ValidateRawJSONNoPAN(raw); err != nil {
			return fmt.Errorf("%w: extension value", ErrRawPANDetected)
		}
	}
	return nil
}

// sanitizePaymentError redacts any raw Luhn-valid PAN from downstream tokenizer
// errors while preserving wrapped sentinel errors when no redaction is needed.
func sanitizePaymentError(err error) error {
	if err == nil {
		return nil
	}
	msg := err.Error()
	redacted := pii.RedactPANs(msg)
	if redacted == msg {
		return err
	}
	if strings.Contains(redacted, "[REDACTED]") {
		return fmt.Errorf("%w: %s", ErrRawPANDetected, redacted)
	}
	return errors.New(redacted)
}
