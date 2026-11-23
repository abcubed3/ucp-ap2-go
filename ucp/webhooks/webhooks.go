// Package webhooks implements RFC 9421 and RFC 9530 signed UCP 2026-08-25
// order lifecycle webhook delivery, verification, idempotent deduplication,
// and retry handling.
package webhooks

import (
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/signing"
)

// Standard UCP order lifecycle webhook event types.
const (
	EventOrderCreated   = "order.created"
	EventOrderUpdated   = "order.updated"
	EventOrderFulfilled = "order.fulfilled"
	EventOrderCanceled  = "order.canceled"
	EventOrderRefunded  = "order.refunded"
)

// Protocol defaults for signed webhook delivery and verification.
const (
	HeaderIdempotencyKey   = "Idempotency-Key"
	DefaultMaxAttempts     = 4
	DefaultMaxSignatureAge = signing.DefaultMaxSignatureAge
	DefaultMaxBodyBytes    = 1 << 20
	DefaultRequestTimeout  = 10 * time.Second
)

var (
	// ErrInvalidEvent indicates a malformed or incomplete webhook Event.
	ErrInvalidEvent = errors.New("webhooks: invalid webhook event")
	// ErrDeliveryRejected indicates the receiver returned a non-retryable 4xx response.
	ErrDeliveryRejected = errors.New("webhooks: delivery rejected by receiver")
	// ErrDeliveryFailed indicates webhook delivery failed after exhausting retry attempts.
	ErrDeliveryFailed = errors.New("webhooks: delivery failed after retries")
	// ErrMissingIdempotencyKey indicates a webhook request omitted Idempotency-Key.
	ErrMissingIdempotencyKey = errors.New("webhooks: missing Idempotency-Key header")
	// ErrInvalidWebhookSignature indicates RFC 9421 / Content-Digest verification failed.
	ErrInvalidWebhookSignature = errors.New("webhooks: invalid webhook signature")
)

// Event represents a UCP 2026-08-25 order lifecycle webhook notification.
type Event struct {
	EventID    string          `json:"event_id"`
	EventType  string          `json:"event_type"`
	OccurredAt time.Time       `json:"occurred_at"`
	MerchantID string          `json:"merchant_id,omitzero"`
	OrderID    string          `json:"order_id,omitzero"`
	CheckoutID string          `json:"checkout_id,omitzero"`
	Order      *schema.Order   `json:"order,omitzero"`
	Data       json.RawMessage `json:"data,omitzero"`
}

// Validate checks required fields and nested Order schema constraints on e.
func (e *Event) Validate() error {
	if e == nil {
		return fmt.Errorf("%w: nil event", ErrInvalidEvent)
	}
	if e.EventID == "" {
		return fmt.Errorf("%w: event_id is required", ErrInvalidEvent)
	}
	if e.EventType == "" {
		return fmt.Errorf("%w: event_type is required", ErrInvalidEvent)
	}
	if e.OccurredAt.IsZero() {
		return fmt.Errorf("%w: occurred_at is required", ErrInvalidEvent)
	}
	if e.Order != nil {
		if err := e.Order.Validate(); err != nil {
			return fmt.Errorf("%w: order: %w", ErrInvalidEvent, err)
		}
	}
	return nil
}

// Ack represents the structured HTTP 200 OK acknowledgment returned by a
// UCP webhook receiver.
type Ack struct {
	Status     string    `json:"status"`
	EventID    string    `json:"event_id"`
	Duplicate  bool      `json:"duplicate,omitzero"`
	ReceivedAt time.Time `json:"received_at,omitzero"`
}

// DeliveryError captures a non-2xx HTTP status returned by a webhook receiver.
type DeliveryError struct {
	StatusCode int
	Body       string
	Err        error
}

// Error implements error.
func (e *DeliveryError) Error() string {
	if e == nil {
		return "<nil>"
	}
	if e.Body != "" {
		return fmt.Sprintf("webhooks: HTTP %d: %s", e.StatusCode, e.Body)
	}
	return fmt.Sprintf("webhooks: HTTP %d", e.StatusCode)
}

// Unwrap exposes the underlying sentinel error.
func (e *DeliveryError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

func shouldRetryStatus(statusCode int) bool {
	return statusCode == 429 || (statusCode >= 500 && statusCode <= 599)
}
