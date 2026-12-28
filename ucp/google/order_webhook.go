package google

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/signing"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport"
)

// Order webhook header and delivery defaults.
const (
	HeaderGoogAPIKey       = "X-Goog-Api-Key" // #nosec G101 -- HTTP header name, not a secret
	HeaderWebhookID        = "Webhook-Id"
	HeaderWebhookTimestamp = "Webhook-Timestamp"
	HeaderIdempotencyKey   = "Idempotency-Key"

	DefaultOrderWebhookTimeout     = 10 * time.Second
	DefaultOrderWebhookMaxAttempts = 4
	defaultMaxOrderWebhookRespSize = 1 << 20
	maxOrderWebhookErrBodyBytes    = 1024

	maxOrderIDLength         = 2048
	maxShippingDescRuneCount = 200
)

var defaultOrderWebhookBackoffs = []time.Duration{
	200 * time.Millisecond,
	400 * time.Millisecond,
	800 * time.Millisecond,
}

var (
	// ErrOrderWebhookRejected indicates Google rejected the webhook with a
	// non-retryable 4xx HTTP status.
	ErrOrderWebhookRejected = errors.New("google: order webhook rejected")
	// ErrOrderWebhookFailed indicates order webhook delivery failed after
	// exhausting retry attempts.
	ErrOrderWebhookFailed = errors.New("google: order webhook delivery failed after retries")
)

// ValidationIssue describes a structured validation finding returned by
// [ValidateOrderWebhook] and [ParseNativeCommerceFeedTSV].
type ValidationIssue struct {
	Field   string `json:"field"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

// String formats issue concisely for diagnostics.
func (v ValidationIssue) String() string {
	if v.Field != "" {
		return fmt.Sprintf("%s [%s]: %s", v.Field, v.Code, v.Message)
	}
	return fmt.Sprintf("[%s]: %s", v.Code, v.Message)
}

// googleAllowedAdjustmentTypes enumerates the adjustment types accepted by
// Google's Order Lifecycle webhook guide. Note that "credit" and
// "price_adjustment" are Google extensions beyond
// schema.OrderAdjustment.Validate()'s canonical UCP enum set.
var googleAllowedAdjustmentTypes = map[string]struct{}{
	"refund":           {},
	"return":           {},
	"credit":           {},
	"price_adjustment": {},
	"dispute":          {},
	"cancellation":     {},
}

var googleAllowedOrderStatuses = map[string]struct{}{
	"confirmed":  {},
	"processing": {},
	"fulfilled":  {},
	"canceled":   {},
	"refunded":   {},
}

var googleAllowedAdjustmentStatuses = map[string]struct{}{
	"pending":   {},
	"completed": {},
	"failed":    {},
}

type orderValidationConfig struct {
	taxInclusive bool
}

// OrderValidationOption configures [ValidateOrderWebhook].
type OrderValidationOption func(*orderValidationConfig)

// WithTaxInclusivePricing enables Google's tax-inclusive total consistency
// checks in [ValidateOrderWebhook] (requiring no separate "tax" total entry and
// a tax-inclusive subtotal display_text).
func WithTaxInclusivePricing(enabled bool) OrderValidationOption {
	return func(c *orderValidationConfig) {
		c.taxInclusive = enabled
	}
}

// ValidateOrderWebhook checks order against Google's Order Lifecycle webhook
// validation and rejection rules, returning all detected [ValidationIssue]
// entries (empty slice when valid).
func ValidateOrderWebhook(order *schema.Order, opts ...OrderValidationOption) []ValidationIssue {
	var cfg orderValidationConfig
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}

	var issues []ValidationIssue
	add := func(field, code, msg string) {
		issues = append(issues, ValidationIssue{Field: field, Code: code, Message: msg})
	}

	if order == nil {
		add("order", "required", "order payload must not be nil")
		return issues
	}

	if strings.TrimSpace(order.ID) == "" {
		add("id", "required", "order id is required")
	} else if len(order.ID) > maxOrderIDLength {
		add("id", "max_length", fmt.Sprintf("order id length %d exceeds maximum %d", len(order.ID), maxOrderIDLength))
	}

	if strings.TrimSpace(order.CheckoutID) == "" {
		add("checkout_id", "required", "checkout_id is required")
	}

	if strings.TrimSpace(order.Status) == "" {
		add("status", "required", "order status is required")
	} else if _, ok := googleAllowedOrderStatuses[order.Status]; !ok {
		add("status", "invalid_enum", fmt.Sprintf("unsupported order status %q", order.Status))
	}

	if strings.TrimSpace(order.Currency) == "" {
		add("currency", "required", "order currency is required")
	} else if !isISO4217Currency(order.Currency) {
		add("currency", "invalid_format", fmt.Sprintf("currency %q must be a 3-letter uppercase ISO 4217 code", order.Currency))
	}

	if len(order.Totals) == 0 {
		add("totals", "required", "at least one total entry is required")
	} else {
		hasTotal := false
		for _, t := range order.Totals {
			if t.Type == "total" {
				hasTotal = true
				break
			}
		}
		if !hasTotal {
			add("totals", "missing_total", `totals must include an entry with type "total"`)
		}
	}

	if len(order.LineItems) == 0 {
		add("line_items", "required", "at least one line item is required")
	}
	lineItemIDs := make(map[string]struct{}, len(order.LineItems))
	for i := range order.LineItems {
		li := &order.LineItems[i]
		if strings.TrimSpace(li.ID) == "" {
			add(fmt.Sprintf("line_items[%d].id", i), "required", "line item id is required")
		} else if _, dup := lineItemIDs[li.ID]; dup {
			add(fmt.Sprintf("line_items[%d].id", i), "duplicate_id", fmt.Sprintf("duplicate line item id %q", li.ID))
		} else {
			lineItemIDs[li.ID] = struct{}{}
		}
		if strings.TrimSpace(li.Item.ID) == "" {
			add(fmt.Sprintf("line_items[%d].item.id", i), "required", "line item item.id is required")
		}
		if strings.TrimSpace(li.Item.Title) == "" {
			add(fmt.Sprintf("line_items[%d].item.title", i), "required", "line item item.title is required")
		}
		if li.Item.Price < 0 {
			add(fmt.Sprintf("line_items[%d].item.price", i), "min_value", "line item item.price must be >= 0")
		}
		if li.Quantity.Total < 0 {
			add(fmt.Sprintf("line_items[%d].quantity.total", i), "min_value", "quantity.total must be >= 0")
		}
		if li.Quantity.Fulfilled < 0 {
			add(fmt.Sprintf("line_items[%d].quantity.fulfilled", i), "min_value", "quantity.fulfilled must be >= 0")
		}
		if li.Quantity.Total >= 0 && li.Quantity.Fulfilled > li.Quantity.Total {
			add(fmt.Sprintf("line_items[%d].quantity.fulfilled", i), "exceeds_total", fmt.Sprintf("quantity.fulfilled (%d) exceeds quantity.total (%d)", li.Quantity.Fulfilled, li.Quantity.Total))
		}
		if li.Status != "" {
			expectedStatus := li.Quantity.FulfillmentStatus()
			allowedRemoved := li.Status == "removed" && li.Quantity.Total == 0
			if li.Status != expectedStatus && !allowedRemoved {
				add(fmt.Sprintf("line_items[%d].status", i), "status_mismatch", fmt.Sprintf("status %q inconsistent with quantity total=%d fulfilled=%d (expected %q)", li.Status, li.Quantity.Total, li.Quantity.Fulfilled, expectedStatus))
			}
		}
	}

	if order.Fulfillment != nil {
		for i := range order.Fulfillment.Options {
			if utf8.RuneCountInString(order.Fulfillment.Options[i].Description) > maxShippingDescRuneCount {
				add(fmt.Sprintf("fulfillment.options[%d].description", i), "max_length", fmt.Sprintf("shipping description exceeds %d characters", maxShippingDescRuneCount))
			}
		}
		for i := range order.Fulfillment.Expectations {
			if utf8.RuneCountInString(order.Fulfillment.Expectations[i].Description) > maxShippingDescRuneCount {
				add(fmt.Sprintf("fulfillment.expectations[%d].description", i), "max_length", fmt.Sprintf("shipping description exceeds %d characters", maxShippingDescRuneCount))
			}
		}

		if len(order.Fulfillment.Events) > 0 {
			var (
				hasShipped       bool
				earliestShipTime time.Time
				hasShipTime      bool
				shippedItemTimes map[string]time.Time
				shippedItems     map[string]bool
				evTimes          = make([]time.Time, len(order.Fulfillment.Events))
				evHasTime        = make([]bool, len(order.Fulfillment.Events))
			)

			// Pass 1: validate event fields, timestamps, line-item references, and index all shipped events
			// so delivered-before-shipped checks do not depend on slice ordering.
			for i := range order.Fulfillment.Events {
				ev := &order.Fulfillment.Events[i]
				if utf8.RuneCountInString(ev.Description) > maxShippingDescRuneCount {
					add(fmt.Sprintf("fulfillment.events[%d].description", i), "max_length", fmt.Sprintf("shipping event description exceeds %d characters", maxShippingDescRuneCount))
				}

				if strings.TrimSpace(ev.OccurredAt) == "" {
					add(fmt.Sprintf("fulfillment.events[%d].occurred_at", i), "required", "fulfillment event occurred_at is required")
				} else if t, ok := parseRFC3339Time(ev.OccurredAt); ok {
					evTimes[i] = t
					evHasTime[i] = true
				} else {
					add(fmt.Sprintf("fulfillment.events[%d].occurred_at", i), "invalid_format", fmt.Sprintf("fulfillment event occurred_at %q must be RFC 3339", ev.OccurredAt))
				}

				if ev.Type == schema.FulfillmentEventShipped {
					hasShipped = true
					if evHasTime[i] && (!hasShipTime || evTimes[i].Before(earliestShipTime)) {
						earliestShipTime = evTimes[i]
						hasShipTime = true
					}
					if strings.TrimSpace(ev.TrackingNumber) == "" {
						add(fmt.Sprintf("fulfillment.events[%d].tracking_number", i), "required", "shipped fulfillment event requires tracking_number")
					}
					if strings.TrimSpace(ev.TrackingURL) == "" {
						add(fmt.Sprintf("fulfillment.events[%d].tracking_url", i), "required", "shipped fulfillment event requires tracking_url")
					} else if _, err := discovery.ValidateHTTPSURL(ev.TrackingURL); err != nil {
						add(fmt.Sprintf("fulfillment.events[%d].tracking_url", i), "invalid_url", fmt.Sprintf("tracking_url must be a valid HTTPS URL: %v", err))
					}
					if len(ev.LineItems) > 0 && shippedItems == nil {
						shippedItems = make(map[string]bool, len(ev.LineItems))
						shippedItemTimes = make(map[string]time.Time, len(ev.LineItems))
					}
					for _, ref := range ev.LineItems {
						shippedItems[ref.ID] = true
						if evHasTime[i] {
							prev, ok := shippedItemTimes[ref.ID]
							if !ok || evTimes[i].Before(prev) {
								shippedItemTimes[ref.ID] = evTimes[i]
							}
						}
					}
				}

				for j, ref := range ev.LineItems {
					if len(lineItemIDs) > 0 {
						if _, exists := lineItemIDs[ref.ID]; !exists {
							add(fmt.Sprintf("fulfillment.events[%d].line_items[%d].id", i, j), "unknown_line_item", fmt.Sprintf("event references unknown line item %q", ref.ID))
						}
					}
				}
			}

			// Pass 2: validate delivered events against indexed shipped events.
			for i := range order.Fulfillment.Events {
				ev := &order.Fulfillment.Events[i]
				if ev.Type != schema.FulfillmentEventDelivered {
					continue
				}
				if !hasShipped {
					add(fmt.Sprintf("fulfillment.events[%d].type", i), "invalid_sequence", "delivered event must be preceded by a shipped event")
					continue
				}
				if evHasTime[i] && hasShipTime && evTimes[i].Before(earliestShipTime) {
					add(fmt.Sprintf("fulfillment.events[%d].occurred_at", i), "invalid_sequence", "delivered event timestamp precedes shipped event")
				}
				for _, ref := range ev.LineItems {
					if len(shippedItems) > 0 && !shippedItems[ref.ID] {
						add(fmt.Sprintf("fulfillment.events[%d].line_items", i), "invalid_sequence", fmt.Sprintf("delivered line item %q was not previously marked shipped", ref.ID))
					} else if st, ok := shippedItemTimes[ref.ID]; ok && evHasTime[i] && evTimes[i].Before(st) {
						add(fmt.Sprintf("fulfillment.events[%d].occurred_at", i), "invalid_sequence", fmt.Sprintf("delivered timestamp for line item %q precedes shipped timestamp", ref.ID))
					}
				}
			}
		}
	}

	for i := range order.Adjustments {
		adj := &order.Adjustments[i]
		prefix := fmt.Sprintf("adjustments[%d]", i)
		if strings.TrimSpace(adj.ID) == "" {
			add(prefix+".id", "required", "adjustment id is required")
		}
		if _, ok := googleAllowedAdjustmentTypes[adj.Type]; !ok {
			add(prefix+".type", "invalid_enum", fmt.Sprintf("unsupported adjustment type %q", adj.Type))
		}
		if strings.TrimSpace(adj.Status) == "" {
			add(prefix+".status", "required", "adjustment status is required")
		} else if _, ok := googleAllowedAdjustmentStatuses[adj.Status]; !ok {
			add(prefix+".status", "invalid_enum", fmt.Sprintf("unsupported adjustment status %q", adj.Status))
		}
		if strings.TrimSpace(adj.OccurredAt) == "" {
			add(prefix+".occurred_at", "required", "adjustment occurred_at is required")
		} else if _, ok := parseRFC3339Time(adj.OccurredAt); !ok {
			add(prefix+".occurred_at", "invalid_format", fmt.Sprintf("adjustment occurred_at %q must be RFC 3339", adj.OccurredAt))
		}
	}

	if cfg.taxInclusive {
		hasSubtotal := false
		for i, t := range order.Totals {
			if t.Type == "tax" {
				add(fmt.Sprintf("totals[%d].type", i), "tax_inclusive_conflict", "tax-inclusive orders must not include a separate tax total entry")
			}
			if t.Type == "subtotal" {
				hasSubtotal = true
				if !strings.Contains(strings.ToLower(t.DisplayText), "including tax") {
					add(fmt.Sprintf("totals[%d].display_text", i), "tax_inclusive_label", `tax-inclusive subtotal display_text should indicate taxes are included (e.g. "Subtotal (including taxes)")`)
				}
			}
		}
		if !hasSubtotal {
			add("totals", "tax_inclusive_subtotal", "tax-inclusive orders require a subtotal entry with tax-inclusive display_text")
		}
	}

	return issues
}

// ApplyTaxInclusiveTotals converts totals into Google's tax-inclusive format by
// folding any separate "tax" total amount into the "subtotal" entry, omitting
// separate "tax" entries, and setting subtotal's display_text to
// "Subtotal (including taxes)" if not already labeled as tax-inclusive.
func ApplyTaxInclusiveTotals(totals []schema.Total) []schema.Total {
	if len(totals) == 0 {
		return nil
	}
	var taxSum int64
	for _, t := range totals {
		if t.Type == "tax" {
			taxSum += t.Amount
		}
	}
	out := make([]schema.Total, 0, len(totals))
	subtotalIdx := -1
	for _, t := range totals {
		if t.Type == "tax" {
			continue
		}
		if t.Type == "subtotal" && subtotalIdx < 0 {
			subtotalIdx = len(out)
		}
		out = append(out, t)
	}
	if subtotalIdx >= 0 {
		out[subtotalIdx].Amount += taxSum
		if !strings.Contains(strings.ToLower(out[subtotalIdx].DisplayText), "including tax") {
			out[subtotalIdx].DisplayText = "Subtotal (including taxes)"
		}
	} else {
		sub := schema.Total{
			Type:        "subtotal",
			DisplayText: "Subtotal (including taxes)",
			Amount:      taxSum,
		}
		out = append([]schema.Total{sub}, out...)
	}
	return out
}

// OrderWebhookConfig configures [NewOrderWebhookClient].
type OrderWebhookConfig struct {
	// PartnerID is the Google Merchant Center / Shopping partner ID used to
	// derive the default endpoint URL when EndpointURL is empty.
	PartnerID string
	// EndpointURL optionally overrides the target webhook URL.
	EndpointURL string
	// APIKey is the Google Shopping Data Integration API key.
	APIKey string
	// APIKeyInQuery sends the API key as a ?key= query parameter instead of the
	// default X-Goog-Api-Key header.
	APIKeyInQuery bool
	// KeyID is the RFC 9421 signing key identifier (matching a P-256 JWK kid in
	// the merchant's /.well-known/ucp profile).
	KeyID string
	// PrivateKey is the merchant's ECDSA P-256 signing key. Either PrivateKey or
	// Signer must be provided.
	PrivateKey *ecdsa.PrivateKey
	// Signer is an ECDSA P-256 crypto.Signer (e.g. KMS or HSM), validated and
	// cached via signing.ValidateP256Signer at construction time.
	Signer crypto.Signer
	// MerchantProfileURL is the merchant's /.well-known/ucp profile URL sent in
	// the UCP-Agent header.
	MerchantProfileURL string
	// Timeout is the per-attempt HTTP timeout when ctx carries no deadline
	// (default 10s).
	Timeout time.Duration
	// MaxAttempts is the total number of delivery attempts on transient errors
	// (default 4).
	MaxAttempts int
	// BackoffSchedule overrides retry delays between failed attempts.
	BackoffSchedule []time.Duration
	// Clock overrides time.Now for timestamps, signatures, and retry timing.
	Clock func() time.Time
	// HTTPClient injects a custom *http.Client (redirects remain blocked and
	// SSRFDialControl remains enforced unless AllowPrivateNetworks is true).
	HTTPClient *http.Client
	// AllowInsecureLoopback permits plain HTTP loopback endpoints for local dev/testing.
	AllowInsecureLoopback bool
	// AllowPrivateNetworks permits private network targets (test-only).
	AllowPrivateNetworks bool
}

// OrderWebhookResponse captures a successful order webhook delivery response.
type OrderWebhookResponse struct {
	StatusCode int
	EventID    string
	Body       []byte
	Attempts   int
}

// OrderWebhookError captures a non-2xx HTTP status returned by Google's order
// webhook endpoint.
type OrderWebhookError struct {
	StatusCode int
	Body       string
	Attempts   int
	Err        error
}

// Error implements error.
func (e *OrderWebhookError) Error() string {
	if e == nil {
		return "<nil>"
	}
	if e.Body != "" {
		return fmt.Sprintf("google: order webhook HTTP %d: %s", e.StatusCode, e.Body)
	}
	return fmt.Sprintf("google: order webhook HTTP %d", e.StatusCode)
}

// Unwrap returns the sentinel error ([ErrOrderWebhookRejected] or [ErrOrderWebhookFailed]).
func (e *OrderWebhookError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// OrderWebhookClient builds and delivers RFC 9421 signed UCP Order Lifecycle
// webhook snapshots to Google's Shopping Data Integration API.
type OrderWebhookClient struct {
	endpointURL   string
	apiKey        string
	apiKeyInQuery bool
	keyID         string
	signer        *signing.CachedP256Signer
	ucpAgentHdr   string
	timeout       time.Duration
	maxAttempts   int
	backoffs      []time.Duration
	clock         func() time.Time
	client        *http.Client
	maxRespBytes  int64
}

// NewOrderWebhookClient validates cfg (including eagerly verifying the P-256
// signer via [signing.ValidateP256Signer]) and constructs an
// [*OrderWebhookClient].
func NewOrderWebhookClient(cfg OrderWebhookConfig) (*OrderWebhookClient, error) {
	endpoint := strings.TrimSpace(cfg.EndpointURL)
	if endpoint == "" {
		var err error
		endpoint, err = OrderWebhookURL(cfg.PartnerID)
		if err != nil {
			return nil, fmt.Errorf("google: order webhook endpoint: %w", err)
		}
	}
	urlOpts := discovery.URLValidationOptions{AllowInsecureLoopback: cfg.AllowInsecureLoopback}
	parsedURL, err := discovery.ValidateURLWithOptions(endpoint, urlOpts)
	if err != nil {
		return nil, fmt.Errorf("google: invalid order webhook URL %q: %w", scrubWebhookURL(endpoint), err)
	}

	apiKey := strings.TrimSpace(cfg.APIKey)
	if apiKey == "" {
		return nil, errors.New("google: order webhook API key is required")
	}
	if strings.ContainsAny(apiKey, "\r\n") {
		return nil, errors.New("google: order webhook API key contains invalid characters")
	}

	keyID := strings.TrimSpace(cfg.KeyID)
	if keyID == "" {
		return nil, errors.New("google: order webhook signing key ID is required")
	}

	rawSigner := cfg.Signer
	if rawSigner == nil && cfg.PrivateKey != nil {
		rawSigner = cfg.PrivateKey
	}
	cachedSigner, err := signing.ValidateP256Signer(rawSigner)
	if err != nil {
		return nil, fmt.Errorf("google: invalid order webhook signer: %w", err)
	}

	var ucpAgentHdr string
	if profileURL := strings.TrimSpace(cfg.MerchantProfileURL); profileURL != "" {
		ucpAgentHdr, err = signing.FormatUCPAgentWithOptions(profileURL, "", cfg.AllowInsecureLoopback)
		if err != nil {
			return nil, fmt.Errorf("google: invalid merchant profile URL %q: %w", discovery.ScrubURLForTelemetry(profileURL), err)
		}
	}

	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = DefaultOrderWebhookTimeout
	}
	maxAttempts := cfg.MaxAttempts
	if maxAttempts <= 0 {
		maxAttempts = DefaultOrderWebhookMaxAttempts
	}
	backoffs := slices.Clone(cfg.BackoffSchedule)
	if backoffs == nil {
		backoffs = slices.Clone(defaultOrderWebhookBackoffs)
	}
	clk := cfg.Clock
	if clk == nil {
		clk = time.Now
	}

	return &OrderWebhookClient{
		endpointURL:   parsedURL.String(),
		apiKey:        apiKey,
		apiKeyInQuery: cfg.APIKeyInQuery,
		keyID:         keyID,
		signer:        cachedSigner,
		ucpAgentHdr:   ucpAgentHdr,
		timeout:       timeout,
		maxAttempts:   maxAttempts,
		backoffs:      backoffs,
		clock:         clk,
		client:        transport.BuildSafeHTTPClientWithOptions(cfg.HTTPClient, cfg.AllowPrivateNetworks, cfg.AllowInsecureLoopback),
		maxRespBytes:  defaultMaxOrderWebhookRespSize,
	}, nil
}

// BuildSignedRequest constructs and RFC 9421-signs the outbound HTTP POST
// request for order without transmitting it (useful for CLI --dry-run
// inspection and unit tests). If eventID is empty, a random UUID v4 identifier
// is generated.
func (c *OrderWebhookClient) BuildSignedRequest(ctx context.Context, order *schema.Order, eventID string) (*http.Request, []byte, error) {
	if c == nil {
		return nil, nil, errors.New("google: nil OrderWebhookClient")
	}
	if order == nil {
		return nil, nil, errors.New("google: order payload is required")
	}
	payload, err := json.Marshal(order)
	if err != nil {
		return nil, nil, fmt.Errorf("google: marshaling order webhook payload: %w", err)
	}
	id := strings.TrimSpace(eventID)
	if id == "" {
		id, err = generateWebhookEventID()
		if err != nil {
			return nil, nil, err
		}
	}
	req, err := c.buildSignedPayloadRequest(ctx, payload, id)
	if err != nil {
		return nil, nil, err
	}
	return req, payload, nil
}

// SendOrder signs and delivers order to Google's Order Lifecycle webhook
// endpoint. It reuses the exact same Webhook-Id and Idempotency-Key across all
// retries, retrying with exponential backoff ONLY on network errors, per-attempt
// timeouts, and HTTP 5xx responses — never retrying any 4xx response.
func (c *OrderWebhookClient) SendOrder(ctx context.Context, order *schema.Order, eventID string) (*OrderWebhookResponse, error) {
	if c == nil {
		return nil, errors.New("google: nil OrderWebhookClient")
	}
	if order == nil {
		return nil, errors.New("google: order payload is required")
	}
	payload, err := json.Marshal(order)
	if err != nil {
		return nil, fmt.Errorf("google: marshaling order webhook payload: %w", err)
	}
	id := strings.TrimSpace(eventID)
	if id == "" {
		id, err = generateWebhookEventID()
		if err != nil {
			return nil, err
		}
	}

	var lastErr error
	for attempt := 1; attempt <= c.maxAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		resp, retry, retryAfter, attemptErr := c.deliverOnce(ctx, payload, id, attempt)
		if attemptErr == nil {
			return resp, nil
		}
		lastErr = attemptErr
		if !retry || attempt >= c.maxAttempts {
			if retry {
				var whErr *OrderWebhookError
				if errors.As(lastErr, &whErr) {
					return nil, whErr
				}
				return nil, fmt.Errorf("%w: %w", ErrOrderWebhookFailed, lastErr)
			}
			return nil, lastErr
		}

		delay := c.backoffForAttempt(attempt)
		if retryAfter > delay {
			delay = retryAfter
		}
		if err := sleepWithContext(ctx, delay); err != nil {
			return nil, err
		}
	}
	return nil, fmt.Errorf("%w: %w", ErrOrderWebhookFailed, lastErr)
}

func (c *OrderWebhookClient) buildSignedPayloadRequest(ctx context.Context, payload []byte, eventID string) (*http.Request, error) {
	target := c.endpointURL
	if c.apiKeyInQuery {
		u, err := url.Parse(target)
		if err != nil {
			return nil, fmt.Errorf("google: parsing endpoint URL: %s", scrubAPIKey(err.Error(), c.apiKey))
		}
		q := u.Query()
		q.Set("key", c.apiKey)
		u.RawQuery = q.Encode()
		target = u.String()
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(payload))
	if err != nil {
		return nil, fmt.Errorf("google: building order webhook request: %s", scrubAPIKey(err.Error(), c.apiKey))
	}
	req.Host = req.URL.Host
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set(HeaderWebhookID, eventID)
	req.Header.Set(HeaderWebhookTimestamp, c.clock().UTC().Format(time.RFC3339))
	req.Header.Set(HeaderIdempotencyKey, eventID)
	if !c.apiKeyInQuery {
		req.Header.Set(HeaderGoogAPIKey, c.apiKey)
	}
	if c.ucpAgentHdr != "" {
		req.Header.Set("UCP-Agent", c.ucpAgentHdr)
	}

	covered := []string{"@method", "@authority", "@path"}
	if req.URL != nil && req.URL.RawQuery != "" {
		covered = append(covered, "@query")
	}
	covered = append(covered,
		"content-digest",
		"webhook-id",
		"webhook-timestamp",
		"idempotency-key",
	)
	if c.ucpAgentHdr != "" {
		covered = append(covered, "ucp-agent")
	}

	if err := signing.SignRequest(req, signing.SignOptions{
		KeyID:             c.keyID,
		Signer:            c.signer,
		Clock:             c.clock,
		CoveredComponents: covered,
	}); err != nil {
		return nil, fmt.Errorf("google: signing order webhook request: %s", scrubAPIKey(err.Error(), c.apiKey))
	}
	return req, nil
}

func (c *OrderWebhookClient) deliverOnce(ctx context.Context, payload []byte, eventID string, attempt int) (*OrderWebhookResponse, bool, time.Duration, error) {
	reqCtx := ctx
	var cancel context.CancelFunc
	if c.timeout > 0 {
		reqCtx, cancel = context.WithTimeout(ctx, c.timeout)
		defer cancel()
	}

	req, err := c.buildSignedPayloadRequest(reqCtx, payload, eventID)
	if err != nil {
		return nil, false, 0, err
	}

	resp, err := c.client.Do(req) // #nosec G107,G704 -- URL validated via discovery.ValidateURLWithOptions and dialer hardened by SSRFDialControl
	if err != nil {
		safeErr := sanitizeHTTPClientError(err, c.apiKey)
		if errors.Is(err, discovery.ErrSSRFBlocked) {
			return nil, false, 0, safeErr
		}
		// Do not retry if the caller's parent context was canceled/expired.
		if ctx.Err() != nil {
			return nil, false, 0, ctx.Err()
		}
		// Network errors and per-attempt timeouts are retryable.
		return nil, true, 0, safeErr
	}

	body, readErr := io.ReadAll(io.LimitReader(resp.Body, c.maxRespBytes+1))
	_, _ = io.CopyN(io.Discard, resp.Body, 4096)
	_ = resp.Body.Close()

	if readErr != nil {
		if ctx.Err() != nil {
			return nil, false, 0, ctx.Err()
		}
		return nil, true, 0, fmt.Errorf("google: reading order webhook response: %s", scrubAPIKey(readErr.Error(), c.apiKey))
	}
	if int64(len(body)) > c.maxRespBytes {
		return nil, false, 0, fmt.Errorf("google: order webhook response exceeds %d bytes", c.maxRespBytes)
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return nil, false, 0, fmt.Errorf("%w: HTTP %d", discovery.ErrRedirectBlocked, resp.StatusCode)
	}
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return &OrderWebhookResponse{
			StatusCode: resp.StatusCode,
			EventID:    eventID,
			Body:       body,
			Attempts:   attempt,
		}, false, 0, nil
	}

	snippet := truncateUTF8(transport.SanitizeMessage(scrubAPIKey(string(body), c.apiKey)), maxOrderWebhookErrBodyBytes)
	// Retry strictly on 5xx; NEVER retry any 4xx response.
	if resp.StatusCode >= 500 && resp.StatusCode <= 599 {
		retryAfter, _ := transport.ParseRetryAfter(resp.Header.Get("Retry-After"), c.clock())
		return nil, true, retryAfter, &OrderWebhookError{
			StatusCode: resp.StatusCode,
			Body:       snippet,
			Attempts:   attempt,
			Err:        ErrOrderWebhookFailed,
		}
	}

	return nil, false, 0, &OrderWebhookError{
		StatusCode: resp.StatusCode,
		Body:       snippet,
		Attempts:   attempt,
		Err:        ErrOrderWebhookRejected,
	}
}

func (c *OrderWebhookClient) backoffForAttempt(attempt int) time.Duration {
	if len(c.backoffs) == 0 {
		return 0
	}
	idx := attempt - 1
	if idx < 0 {
		idx = 0
	}
	if idx >= len(c.backoffs) {
		idx = len(c.backoffs) - 1
	}
	return c.backoffs[idx]
}

func sleepWithContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func parseRFC3339Time(raw string) (time.Time, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return time.Time{}, false
	}
	if t, err := time.Parse(time.RFC3339Nano, trimmed); err == nil {
		return t, true
	}
	return time.Time{}, false
}

func isISO4217Currency(raw string) bool {
	if len(raw) != 3 {
		return false
	}
	for i := range 3 {
		if raw[i] < 'A' || raw[i] > 'Z' {
			return false
		}
	}
	return true
}

func generateWebhookEventID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("google: generating webhook event ID: %w", err)
	}
	// RFC 4122 UUID v4 layout.
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}

func scrubWebhookURL(raw string) string {
	scrubbed := discovery.ScrubURLForTelemetry(raw)
	if u, err := url.Parse(scrubbed); err == nil && u != nil {
		u.User = nil
		u.RawQuery = ""
		u.ForceQuery = false
		u.Fragment = ""
		return discovery.ScrubURLForTelemetry(u.String())
	}
	if idx := strings.IndexAny(scrubbed, "?#"); idx >= 0 {
		scrubbed = scrubbed[:idx]
	}
	return scrubbed
}

func scrubAPIKey(s, apiKey string) string {
	if apiKey == "" || s == "" {
		return s
	}
	s = strings.ReplaceAll(s, apiKey, "[REDACTED]")
	if esc := url.QueryEscape(apiKey); esc != apiKey {
		s = strings.ReplaceAll(s, esc, "[REDACTED]")
	}
	return s
}

func sanitizeHTTPClientError(err error, apiKey string) error {
	if err == nil {
		return nil
	}
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		cp := *urlErr
		cp.URL = scrubWebhookURL(urlErr.URL)
		if cp.Err != nil && apiKey != "" {
			cp.Err = errors.New(scrubAPIKey(cp.Err.Error(), apiKey))
		}
		return &cp
	}
	if apiKey != "" {
		return errors.New(scrubAPIKey(err.Error(), apiKey))
	}
	return err
}

func truncateUTF8(s string, maxBytes int) string {
	if maxBytes <= 0 || len(s) <= maxBytes {
		return s
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}
