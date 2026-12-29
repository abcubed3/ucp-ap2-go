package ucpcheck

import (
	"cmp"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport"
	"github.com/abcubed3/ucp-ap2-go/ucp/webhooks"
)

const (
	// HeaderSimulationSecret is the HTTP header carrying the opt-in
	// conformance simulation secret on POST /testing/simulate-shipping/{id}.
	HeaderSimulationSecret = "Simulation-Secret"

	// OutOfStockItemID is the synthetic catalog item ID rejected as out of
	// stock when opt-in conformance simulation mode is enabled.
	OutOfStockItemID = "sku_out_of_stock"

	// maxSimulatedLineItemQty caps single line-item quantities when opt-in
	// conformance simulation mode is enabled so upstream inventory validation
	// conformance tests observe a stock error.
	maxSimulatedLineItemQty int64 = 1000
)

// WithConformanceSimulationSecret enables the opt-in upstream conformance
// simulation hook (`POST /testing/simulate-shipping/{id}` guarded by
// [HeaderSimulationSecret]) and automatic RFC 9421 full-order snapshot webhook
// delivery to caller agent profiles advertising `dev.ucp.shopping.order`
// `config.webhook_url`.
//
// When secret is empty (the default), the simulation endpoint is not mounted
// and returns 404. Never enable this option in production servers.
func WithConformanceSimulationSecret(secret string) Option {
	return func(o *serverOptions) {
		o.simulationSecret = strings.TrimSpace(secret)
	}
}

// WithWebhookHTTPClient injects a custom [*http.Client] used by the opt-in
// conformance webhook sender (for example, an httptest TLS client).
func WithWebhookHTTPClient(client *http.Client) Option {
	return func(o *serverOptions) {
		o.webhookHTTPClient = client
	}
}

type conformanceSimulation struct {
	secret        string
	merchant      *Merchant
	sender        *webhooks.Sender
	urlOpts       discovery.URLValidationOptions
	eventSeq      atomic.Int64
	mu            sync.Mutex
	chkWebhooks   map[string]string
	orderWebhooks map[string]string
}

func newConformanceSimulation(
	secret string,
	merchant *Merchant,
	sender *webhooks.Sender,
	allowInsecureLoopback bool,
) *conformanceSimulation {
	return &conformanceSimulation{
		secret:   secret,
		merchant: merchant,
		sender:   sender,
		urlOpts: discovery.URLValidationOptions{
			AllowInsecureLoopback: allowInsecureLoopback,
		},
		chkWebhooks:   make(map[string]string),
		orderWebhooks: make(map[string]string),
	}
}

func (cs *conformanceSimulation) resolveCallerWebhookURL(ctx context.Context) string {
	call, ok := transport.CallFromContext(ctx)
	if !ok || call == nil || call.AgentProfile == nil {
		return ""
	}
	u, found, err := webhooks.ResolveOrderWebhookURLWithOptions(call.AgentProfile, cs.urlOpts)
	if err != nil || !found {
		return ""
	}
	return u
}

func (cs *conformanceSimulation) recordCheckoutWebhook(checkoutID, webhookURL string) {
	if checkoutID == "" || webhookURL == "" {
		return
	}
	cs.mu.Lock()
	cs.chkWebhooks[checkoutID] = webhookURL
	cs.mu.Unlock()
}

func (cs *conformanceSimulation) bindOrderWebhook(checkoutID, orderID, callerWebhookURL string) string {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	target := callerWebhookURL
	if target == "" && checkoutID != "" {
		target = cs.chkWebhooks[checkoutID]
	}
	if orderID != "" && target != "" {
		cs.orderWebhooks[orderID] = target
	}
	return target
}

func (cs *conformanceSimulation) webhookForOrder(orderID string) string {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	return cs.orderWebhooks[orderID]
}

func (cs *conformanceSimulation) deliverOrderSnapshot(ctx context.Context, targetURL string, ord *schema.Order, reason string) error {
	if cs.sender == nil || targetURL == "" || ord == nil {
		return nil
	}
	seq := cs.eventSeq.Add(1)
	eventID := fmt.Sprintf("evt_%s_%s_%d", ord.ID, reason, seq)
	deliverCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	_, err := cs.sender.DeliverOrderSnapshot(deliverCtx, targetURL, ord, eventID)
	return err
}

func (cs *conformanceSimulation) handleSimulateShipping(w http.ResponseWriter, r *http.Request) {
	gotSecret := r.Header.Get(HeaderSimulationSecret)
	if gotSecret == "" || subtle.ConstantTimeCompare([]byte(gotSecret), []byte(cs.secret)) != 1 {
		transport.WriteJSONError(w, fmt.Errorf("%w: invalid or missing simulation secret", transport.ErrUnauthorized))
		return
	}

	orderID := strings.TrimSpace(r.PathValue("id"))
	if orderID == "" {
		transport.WriteJSONError(w, fmt.Errorf("%w: order id is required", transport.ErrInvalidRequest))
		return
	}

	updated, err := cs.merchant.simulateShipOrder(orderID)
	if err != nil {
		transport.WriteJSONError(w, err)
		return
	}

	if webhookURL := cs.webhookForOrder(orderID); webhookURL != "" {
		_ = cs.deliverOrderSnapshot(r.Context(), webhookURL, updated, "shipped")
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"status":   "shipped",
		"order_id": updated.ID,
	})
}

type simulationCheckoutService struct {
	next transport.CheckoutService
	sim  *conformanceSimulation
}

func (s *simulationCheckoutService) CreateCheckout(ctx context.Context, req *schema.CreateCheckoutRequest) (*schema.Checkout, error) {
	if req != nil {
		if err := validateSimulatedInventory(req.LineItems); err != nil {
			return nil, err
		}
	}
	chk, err := s.next.CreateCheckout(ctx, req)
	if err != nil {
		return nil, err
	}
	if chk != nil {
		if webhookURL := s.sim.resolveCallerWebhookURL(ctx); webhookURL != "" {
			s.sim.recordCheckoutWebhook(chk.ID, webhookURL)
		}
	}
	return chk, nil
}

func (s *simulationCheckoutService) GetCheckout(ctx context.Context, id string) (*schema.Checkout, error) {
	return s.next.GetCheckout(ctx, id)
}

func (s *simulationCheckoutService) UpdateCheckout(ctx context.Context, id string, req *schema.UpdateCheckoutRequest) (*schema.Checkout, error) {
	if req != nil {
		if err := validateSimulatedInventory(req.LineItems); err != nil {
			return nil, err
		}
	}
	chk, err := s.next.UpdateCheckout(ctx, id, req)
	if err != nil {
		return nil, err
	}
	if chk != nil {
		if webhookURL := s.sim.resolveCallerWebhookURL(ctx); webhookURL != "" {
			s.sim.recordCheckoutWebhook(chk.ID, webhookURL)
		}
	}
	return chk, nil
}

func (s *simulationCheckoutService) CompleteCheckout(ctx context.Context, id string, req *schema.CompleteCheckoutRequest) (*schema.Checkout, error) {
	if existing, getErr := s.next.GetCheckout(ctx, id); getErr == nil && existing != nil && existing.Status != "completed" && existing.Fulfillment == nil {
		return nil, transport.NewStatusError(http.StatusUnprocessableEntity, "fulfillment_required", "fulfillment must be selected before completing checkout", transport.ErrUnprocessable)
	}
	chk, err := s.next.CompleteCheckout(ctx, id, req)
	if err != nil {
		var tRec *transport.RecoverableError
		var sRec *schema.RecoverableError
		switch {
		case errors.As(err, &tRec) && tRec != nil:
			return nil, transport.NewStatusError(http.StatusUnprocessableEntity, cmp.Or(tRec.Code, "payment_declined"), tRec.Message, transport.ErrUnprocessable)
		case errors.As(err, &sRec) && sRec != nil:
			return nil, transport.NewStatusError(http.StatusUnprocessableEntity, cmp.Or(sRec.Code, "payment_declined"), sRec.Message, transport.ErrUnprocessable)
		}
		return nil, err
	}
	if chk != nil && chk.Order != nil && chk.Order.ID != "" {
		callerURL := s.sim.resolveCallerWebhookURL(ctx)
		targetURL := s.sim.bindOrderWebhook(chk.ID, chk.Order.ID, callerURL)
		if targetURL != "" {
			_ = s.sim.deliverOrderSnapshot(ctx, targetURL, chk.Order, "created")
		}
	}
	return chk, nil
}

func (s *simulationCheckoutService) CancelCheckout(ctx context.Context, id string) (*schema.Checkout, error) {
	return s.next.CancelCheckout(ctx, id)
}

func validateSimulatedInventory(items []schema.LineItemInput) error {
	for _, li := range items {
		if li.Item.ID == OutOfStockItemID {
			return transport.NewStatusError(http.StatusConflict, "out_of_stock", fmt.Sprintf("item %q is out of stock", li.Item.ID), transport.ErrConflict)
		}
		if li.Quantity > maxSimulatedLineItemQty {
			return transport.NewStatusError(http.StatusConflict, "out_of_stock", fmt.Sprintf("requested quantity %d for item %q exceeds available stock", li.Quantity, li.Item.ID), transport.ErrConflict)
		}
	}
	return nil
}

// simulateShipOrder transitions an existing order by recording a shipped
// fulfillment event for remaining line items and reconciling fulfilled counts.
// It is called strictly from the opt-in conformance simulation handler.
func (m *Merchant) simulateShipOrder(id string) (*schema.Order, error) {
	if m == nil {
		return nil, errors.New("ucpcheck: nil merchant")
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	ord, ok := m.orders[id]
	if !ok {
		return nil, fmt.Errorf("%w: order %q", transport.ErrNotFound, id)
	}
	if ord.Status == "canceled" || ord.Status == "refunded" {
		return nil, fmt.Errorf("%w: order %q is %s and cannot be shipped", transport.ErrConflict, id, ord.Status)
	}

	nowStr := m.clock().UTC().Format(time.RFC3339)
	refs := make([]schema.OrderLineItemRef, 0, len(ord.LineItems))
	for _, li := range ord.LineItems {
		remaining := li.Quantity.Total - li.Quantity.Fulfilled
		if remaining > 0 {
			refs = append(refs, schema.OrderLineItemRef{
				ID:       li.ID,
				Quantity: remaining,
			})
		}
	}
	if len(refs) == 0 {
		for _, li := range ord.LineItems {
			if li.Quantity.Total > 0 {
				refs = append(refs, schema.OrderLineItemRef{
					ID:       li.ID,
					Quantity: li.Quantity.Total,
				})
			}
		}
	}

	if ord.Fulfillment == nil {
		ord.Fulfillment = &schema.OrderFulfillment{}
	}
	ord.Fulfillment.Events = append(ord.Fulfillment.Events, schema.FulfillmentEvent{
		ID:             m.nextID("fevt_ship"),
		OccurredAt:     nowStr,
		Type:           schema.FulfillmentEventShipped,
		LineItems:      refs,
		TrackingNumber: "TRK-" + strings.ToUpper(id),
		Carrier:        "MockCarrier",
		Description:    "Simulated conformance shipment",
	})
	reconcileOrderFulfillmentCounts(&ord)
	if allOrderLineItemsFulfilled(ord.LineItems) {
		ord.Status = "fulfilled"
	} else if ord.Status == "confirmed" {
		ord.Status = "processing"
	}
	ord.UpdatedAt = nowStr

	m.orders[id] = cloneOrderValue(ord)
	cp := cloneOrderValue(ord)
	return &cp, nil
}
