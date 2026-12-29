package schema

import "slices"

// Standard UCP order line-item fulfillment statuses derived from
// [OrderLineItemQuantity].
const (
	OrderLineItemStatusProcessing = "processing"
	OrderLineItemStatusPartial    = "partial"
	OrderLineItemStatusFulfilled  = "fulfilled"
	OrderLineItemStatusRemoved    = "removed"
)

// Standard UCP fulfillment event types.
const (
	FulfillmentEventShipped        = "shipped"
	FulfillmentEventInTransit      = "in_transit"
	FulfillmentEventOutForDelivery = "out_for_delivery"
	FulfillmentEventDelivered      = "delivered"
	FulfillmentEventCanceled       = "canceled"
	FulfillmentEventReturned       = "returned"
	FulfillmentEventReadyForPickup = "ready_for_pickup"
	FulfillmentEventPickedUp       = "picked_up"
)

// Standard UCP order adjustment types and statuses.
const (
	OrderAdjustmentTypeCancellation = "cancellation"
	OrderAdjustmentTypeReturn       = "return"
	OrderAdjustmentTypeRefund       = "refund"
	OrderAdjustmentTypeDispute      = "dispute"

	OrderAdjustmentStatusPending   = "pending"
	OrderAdjustmentStatusCompleted = "completed"
	OrderAdjustmentStatusFailed    = "failed"
)

// FulfillmentStatus derives the UCP order line-item fulfillment status from
// Total and Fulfilled counts:
//   - "removed" when Total <= 0
//   - "fulfilled" when Total > 0 and Fulfilled >= Total
//   - "partial" when Total > 0 and Fulfilled > 0 and Fulfilled < Total
//   - "processing" when Total > 0 and Fulfilled <= 0
func (q OrderLineItemQuantity) FulfillmentStatus() string {
	if q.Total <= 0 {
		return OrderLineItemStatusRemoved
	}
	if q.Fulfilled >= q.Total {
		return OrderLineItemStatusFulfilled
	}
	if q.Fulfilled > 0 {
		return OrderLineItemStatusPartial
	}
	return OrderLineItemStatusProcessing
}

// OrderLineItemsFromCheckout converts checkout/cart [LineItem] entries into
// initial [OrderLineItem] entries with Fulfilled=0 and status "processing".
func OrderLineItemsFromCheckout(items []LineItem) []OrderLineItem {
	if items == nil {
		return nil
	}
	out := make([]OrderLineItem, len(items))
	for i, it := range items {
		qty := OrderLineItemQuantity{
			Total:     it.Quantity,
			Fulfilled: 0,
		}
		item := it.Item
		item.Extensions = CloneExtensions(it.Item.Extensions)
		out[i] = OrderLineItem{
			ID:         it.ID,
			Item:       item,
			Quantity:   qty,
			Totals:     slices.Clone(it.Totals),
			Status:     qty.FulfillmentStatus(),
			Extensions: CloneExtensions(it.Extensions),
		}
	}
	return out
}

// OrderFulfillmentFromFulfillment clones a checkout [Fulfillment] into an
// [OrderFulfillment] ready for order expectations and fulfillment events.
func OrderFulfillmentFromFulfillment(f *Fulfillment) *OrderFulfillment {
	if f == nil {
		return nil
	}
	var dest *PostalAddress
	if f.Destination != nil {
		cp := *f.Destination
		dest = &cp
	}
	var tw *FulfillmentTimeWindow
	if f.TimeWindow != nil {
		cp := *f.TimeWindow
		tw = &cp
	}
	ext := CloneExtensions(f.Extensions)
	if ext != nil {
		delete(ext, "methods")
		if len(ext) == 0 {
			ext = nil
		}
	}
	return &OrderFulfillment{
		Methods:          slices.Clone(f.Methods),
		SelectedOptionID: f.SelectedOptionID,
		Options:          slices.Clone(f.Options),
		Destination:      dest,
		LocationID:       f.LocationID,
		Instructions:     f.Instructions,
		TimeWindow:       tw,
		Groups:           slices.Clone(f.Groups),
		Extensions:       ext,
	}
}
