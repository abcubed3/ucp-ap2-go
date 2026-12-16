// Package webhooks implements RFC 9421 and RFC 9530 signed UCP 2026-08-25
// order lifecycle webhook delivery, verification, idempotent deduplication,
// and retry handling.
package webhooks

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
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
	// ErrMissingUCPAgent indicates a webhook request omitted the required UCP-Agent header.
	ErrMissingUCPAgent = errors.New("webhooks: missing UCP-Agent header")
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

// ResolveOrderWebhookURL extracts and validates config.webhook_url from the
// dev.ucp.shopping.order capability entry in profile using strict HTTPS URL
// validation (no userinfo, HTTPS-only).
func ResolveOrderWebhookURL(profile *discovery.Profile) (string, bool, error) {
	return ResolveOrderWebhookURLWithOptions(profile, discovery.URLValidationOptions{})
}

// ResolveOrderWebhookURLWithOptions extracts and validates config.webhook_url
// from the dev.ucp.shopping.order capability entry in profile using opts.
func ResolveOrderWebhookURLWithOptions(profile *discovery.Profile, opts discovery.URLValidationOptions) (string, bool, error) {
	if profile == nil {
		return "", false, nil
	}
	entries := profile.UCP.Capabilities[schema.CapabilityOrderID]
	for _, entry := range entries {
		trimmed := bytes.TrimSpace(entry.Config)
		if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
			continue
		}
		var cfg struct {
			WebhookURL string `json:"webhook_url"`
		}
		if err := json.Unmarshal(trimmed, &cfg); err != nil {
			return "", false, fmt.Errorf("webhooks: decoding %s config: %w", schema.CapabilityOrderID, err)
		}
		rawURL := strings.TrimSpace(cfg.WebhookURL)
		if rawURL == "" {
			continue
		}
		u, err := discovery.ValidateURLWithOptions(rawURL, opts)
		if err != nil {
			return "", false, fmt.Errorf("webhooks: invalid %s config.webhook_url: %w", schema.CapabilityOrderID, err)
		}
		return u.String(), true, nil
	}
	return "", false, nil
}

func eventTypeForOrder(order *schema.Order) string {
	if order == nil {
		return EventOrderUpdated
	}
	switch order.Status {
	case "fulfilled":
		return EventOrderFulfilled
	case "canceled":
		return EventOrderCanceled
	case "refunded":
		return EventOrderRefunded
	case "confirmed":
		if len(order.Adjustments) == 0 &&
			(order.Fulfillment == nil || len(order.Fulfillment.Events) == 0) &&
			(order.UpdatedAt == "" || order.UpdatedAt == order.CreatedAt) {
			return EventOrderCreated
		}
		return EventOrderUpdated
	default:
		return EventOrderUpdated
	}
}
