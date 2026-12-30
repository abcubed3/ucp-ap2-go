package embedded

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"ucp.abcubed3.dev/ap2bridge"
	"ucp.abcubed3.dev/discovery"
	"ucp.abcubed3.dev/payment"
	"ucp.abcubed3.dev/schema"
	"ucp.abcubed3.dev/transport"
)

// Canonical UCP Embedded Checkout Protocol (ECP) and Embedded Cart Protocol
// JSON-RPC 2.0 method names.
const (
	// Lifecycle methods.
	MethodReady    = "ec.ready"
	MethodAuth     = "ec.auth"
	MethodStart    = "ec.start"
	MethodComplete = "ec.complete"
	MethodError    = "ec.error"
	MethodResize   = "ec.resize"

	// Checkout and cart mutation / change notification methods.
	MethodCheckoutUpdate      = "ec.checkout.update"
	MethodFulfillmentChange   = "ec.fulfillment.change"
	MethodMessagesChange      = "ec.messages.change"
	MethodLineItemsChange     = "ec.line_items.change"
	MethodBuyerChange         = "ec.buyer.change"
	MethodTotalsChange        = "ec.totals.change"
	MethodPaymentChange       = "ec.payment.change"
	MethodWindowOpenRequest   = "ec.window.open_request"
	MethodCartReady           = "ep.cart.ready"
	MethodCartAuth            = "ep.cart.auth"
	MethodCartError           = "ep.cart.error"
	MethodCartStart           = "ep.cart.start"
	MethodCartComplete        = "ep.cart.complete"
	MethodCartLineItemsChange = "ep.cart.line_items.change"
	MethodCartBuyerChange     = "ep.cart.buyer.change"
	MethodCartMessagesChange  = "ep.cart.messages.change"
	MethodCartGet             = "ep.cart.get"
	MethodCartUpdate          = "ep.cart.update"

	// UI delegation request methods.
	MethodPaymentCredentialRequest        = "ec.payment.credential_request" // #nosec G101 -- ECP JSON-RPC method name
	MethodPaymentInstrumentsChangeRequest = "ec.payment.instruments_change_request"
	MethodFulfillmentAddressChangeRequest = "ec.fulfillment.address_change_request"

	// TelemetryOperationUnknown is the bounded fallback operation label recorded
	// when an inbound JSON-RPC frame carries an unrecognized method name.
	TelemetryOperationUnknown = "unknown"
)

// Canonical ECP delegation scopes advertised via ec_delegate and binding config.
const (
	DelegatePaymentCredential  = "payment.credential"
	DelegatePaymentInstruments = "payment.instruments"
	DelegateBuyerAddress             = "buyer.address"
	DelegateFulfillmentAddress       = "fulfillment.address"
	DelegateFulfillmentAddressChange = "fulfillment.address_change"
	DelegateBuyerContact             = "buyer.contact"
	DelegateBuyerIdentity      = "buyer.identity"
)

const maxResizeDimension = 16384

// IsKnownMethod reports whether method is a recognized UCP ECP or ep.cart.* method.
func IsKnownMethod(method string) bool {
	return TelemetryOperation(method) != TelemetryOperationUnknown
}

// TelemetryOperation maps method onto a fixed, bounded-cardinality enum of
// recognized ECP/cart methods, returning [TelemetryOperationUnknown] for any
// untrusted or unknown method name to prevent OTel metric cardinality explosion.
func TelemetryOperation(method string) string {
	switch method {
	case MethodReady,
		MethodAuth,
		MethodStart,
		MethodComplete,
		MethodError,
		MethodResize,
		MethodCheckoutUpdate,
		MethodFulfillmentChange,
		MethodMessagesChange,
		MethodLineItemsChange,
		MethodBuyerChange,
		MethodTotalsChange,
		MethodPaymentChange,
		MethodWindowOpenRequest,
		MethodCartReady,
		MethodCartAuth,
		MethodCartError,
		MethodCartStart,
		MethodCartComplete,
		MethodCartLineItemsChange,
		MethodCartBuyerChange,
		MethodCartMessagesChange,
		MethodCartGet,
		MethodCartUpdate,
		MethodPaymentCredentialRequest,
		MethodPaymentInstrumentsChangeRequest,
		MethodFulfillmentAddressChangeRequest,
		MethodActionReady,
		MethodActionDone,
		MethodActionError:
		return method
	default:
		return TelemetryOperationUnknown
	}
}

// RequiredDelegatesForMethod returns the delegation scope identifiers that
// authorize calling method (any one matching scope authorizes the call). It
// returns nil for methods that do not require explicit UI delegation.
func RequiredDelegatesForMethod(method string) []string {
	switch method {
	case MethodPaymentCredentialRequest:
		return []string{DelegatePaymentCredential, MethodPaymentCredentialRequest}
	case MethodPaymentInstrumentsChangeRequest:
		return []string{DelegatePaymentInstruments, MethodPaymentInstrumentsChangeRequest}
	case MethodFulfillmentAddressChangeRequest:
		return []string{DelegateBuyerAddress, DelegateFulfillmentAddress, DelegateFulfillmentAddressChange, MethodFulfillmentAddressChangeRequest}
	default:
		return nil
	}
}

// IsMethodDelegated reports whether granted authorizes invoking method.
func IsMethodDelegated(method string, granted []string) bool {
	required := RequiredDelegatesForMethod(method)
	if len(required) == 0 {
		return true
	}
	for _, g := range granted {
		trimmed := strings.TrimSpace(g)
		if slices.Contains(required, trimmed) {
			return true
		}
	}
	return false
}

// ReadyParams is the parameter payload for the ec.ready lifecycle method.
type ReadyParams struct {
	ECVersion    string   `json:"ec_version,omitzero"`
	SessionID    string   `json:"session_id,omitzero"`
	CheckoutID   string   `json:"checkout_id,omitzero"`
	CartID       string   `json:"cart_id,omitzero"`
	Capabilities []string `json:"capabilities,omitzero"`
	Delegate     []string `json:"delegate,omitzero"`
	Upgrade      []string `json:"upgrade,omitzero"`
}

// ReadyResult is the response payload returned by the host for ec.ready.
type ReadyResult struct {
	ECVersion      string           `json:"ec_version,omitzero"`
	SessionID      string           `json:"session_id,omitzero"`
	Checkout       *schema.Checkout `json:"checkout,omitzero"`
	Cart           *schema.Cart     `json:"cart,omitzero"`
	Delegate       []string         `json:"delegate,omitzero"`
	DelegateConfig map[string]any   `json:"delegate_config,omitzero"`
	Accepted       bool             `json:"accepted"`
}

// StartParams is the parameter payload for the ec.start lifecycle method.
type StartParams struct {
	CheckoutID string           `json:"checkout_id,omitzero"`
	SessionID  string           `json:"session_id,omitzero"`
	Checkout   *schema.Checkout `json:"checkout,omitzero"`
	Buyer      *schema.Buyer    `json:"buyer,omitzero"`
	Delegate   []string         `json:"delegate,omitzero"`
}

// StartResult is the response payload returned for ec.start.
type StartResult struct {
	CheckoutID string           `json:"checkout_id,omitzero"`
	SessionID  string           `json:"session_id,omitzero"`
	Status     string           `json:"status,omitzero"`
	Checkout   *schema.Checkout `json:"checkout,omitzero"`
	Started    bool             `json:"started"`
}

// CompleteParams is the parameter payload sent by the embedded frame on ec.complete.
// Hosts MUST verify authoritative completion server-side via [VerifyEmbeddedCompletion]
// rather than trusting Status or Checkout directly from the frame.
type CompleteParams struct {
	CheckoutID string                      `json:"checkout_id"`
	SessionID  string                      `json:"session_id,omitzero"`
	Status     string                      `json:"status,omitzero"`
	OrderID    string                      `json:"order_id,omitzero"`
	Order      *schema.Order               `json:"order,omitzero"`
	Checkout   *schema.Checkout            `json:"checkout,omitzero"`
	AP2        *ap2bridge.AP2CheckoutBlock `json:"ap2,omitzero"`
}

// Validate verifies required identifiers on CompleteParams.
func (p *CompleteParams) Validate() error {
	if p == nil {
		return fmt.Errorf("ec.complete params are nil")
	}
	if strings.TrimSpace(p.CheckoutID) == "" {
		if p.Checkout != nil && strings.TrimSpace(p.Checkout.ID) != "" {
			p.CheckoutID = strings.TrimSpace(p.Checkout.ID)
		} else {
			return fmt.Errorf("ec.complete requires checkout_id")
		}
	}
	return nil
}

// CompleteResult is the response payload returned for ec.complete after
// authoritative server verification.
type CompleteResult struct {
	CheckoutID string           `json:"checkout_id"`
	SessionID  string           `json:"session_id,omitzero"`
	Status     string           `json:"status"`
	OrderID    string           `json:"order_id,omitzero"`
	Verified   bool             `json:"verified"`
	Checkout   *schema.Checkout `json:"checkout,omitzero"`
	Order      *schema.Order    `json:"order,omitzero"`
}

// ErrorParams is the parameter payload for the ec.error lifecycle method.
type ErrorParams struct {
	CheckoutID string `json:"checkout_id,omitzero"`
	SessionID  string `json:"session_id,omitzero"`
	Code       string `json:"code"`
	Severity   string `json:"severity,omitzero"`
	Message    string `json:"message,omitzero"`
	Path       string `json:"path,omitzero"`
	Retryable  bool   `json:"retryable,omitzero"`
	Fatal      bool   `json:"fatal,omitzero"`
}

// Sanitize returns a copy of p with Message scrubbed of buyer PII, raw PANs,
// bearer tokens, and URL userinfo via [transport.SanitizeMessage].
func (p ErrorParams) Sanitize() ErrorParams {
	cp := p
	cp.Message = transport.SanitizeMessage(p.Message)
	if strings.TrimSpace(cp.Code) == "" {
		cp.Code = "embedded_error"
	}
	return cp
}

// ErrorResult is the response payload returned by the host for ec.error.
type ErrorResult struct {
	Acknowledged bool   `json:"acknowledged"`
	Action       string `json:"action,omitzero"`
}

// ResizeParams is the parameter payload for the ec.resize lifecycle method.
type ResizeParams struct {
	CheckoutID string `json:"checkout_id,omitzero"`
	SessionID  string `json:"session_id,omitzero"`
	Width      int    `json:"width,omitzero"`
	Height     int    `json:"height"`
}

// Validate checks dimension bounds on ResizeParams.
func (p *ResizeParams) Validate() error {
	if p == nil {
		return fmt.Errorf("ec.resize params are nil")
	}
	if p.Width < 0 || p.Height < 0 {
		return fmt.Errorf("ec.resize width and height must be non-negative")
	}
	if p.Width > maxResizeDimension || p.Height > maxResizeDimension {
		return fmt.Errorf("ec.resize dimensions exceed maximum %d", maxResizeDimension)
	}
	return nil
}

// ResizeResult is the response payload returned for ec.resize.
type ResizeResult struct {
	Accepted bool `json:"accepted"`
	Width    int  `json:"width,omitzero"`
	Height   int  `json:"height"`
}

// CheckoutUpdateParams is the parameter payload for ec.checkout.update.
type CheckoutUpdateParams struct {
	CheckoutID string                        `json:"checkout_id"`
	SessionID  string                        `json:"session_id,omitzero"`
	Checkout   *schema.Checkout              `json:"checkout,omitzero"`
	Update     *schema.UpdateCheckoutRequest `json:"update,omitzero"`
	Changes    []string                      `json:"changes,omitzero"`
}

// Validate checks identifiers on CheckoutUpdateParams.
func (p *CheckoutUpdateParams) Validate() error {
	if p == nil {
		return fmt.Errorf("ec.checkout.update params are nil")
	}
	if strings.TrimSpace(p.CheckoutID) == "" {
		if p.Checkout != nil && strings.TrimSpace(p.Checkout.ID) != "" {
			p.CheckoutID = strings.TrimSpace(p.Checkout.ID)
		} else {
			return fmt.Errorf("ec.checkout.update requires checkout_id")
		}
	}
	return nil
}

// CheckoutUpdateResult is the response payload returned for ec.checkout.update.
type CheckoutUpdateResult struct {
	Checkout     *schema.Checkout `json:"checkout,omitzero"`
	Acknowledged bool             `json:"acknowledged"`
}

// CartGetParams is the parameter payload for ep.cart.get.
type CartGetParams struct {
	CartID    string `json:"cart_id"`
	SessionID string `json:"session_id,omitzero"`
}

// Validate verifies required identifiers on CartGetParams.
func (p *CartGetParams) Validate() error {
	if p == nil || strings.TrimSpace(p.CartID) == "" {
		return fmt.Errorf("ep.cart.get requires cart_id")
	}
	return nil
}

// CartGetResult is the response payload returned for ep.cart.get.
type CartGetResult struct {
	Cart *schema.Cart `json:"cart"`
}

// CartUpdateParams is the parameter payload for ep.cart.update.
type CartUpdateParams struct {
	CartID    string                    `json:"cart_id"`
	SessionID string                    `json:"session_id,omitzero"`
	Update    *schema.UpdateCartRequest `json:"update,omitzero"`
	Cart      *schema.Cart              `json:"cart,omitzero"`
}

// Validate verifies required identifiers and update payload on CartUpdateParams.
func (p *CartUpdateParams) Validate() error {
	if p == nil {
		return fmt.Errorf("ep.cart.update params are nil")
	}
	if strings.TrimSpace(p.CartID) == "" {
		if p.Cart != nil && strings.TrimSpace(p.Cart.ID) != "" {
			p.CartID = strings.TrimSpace(p.Cart.ID)
		} else {
			return fmt.Errorf("ep.cart.update requires cart_id")
		}
	}
	if p.Update == nil && p.Cart == nil {
		return fmt.Errorf("ep.cart.update requires update or cart payload")
	}
	return nil
}

// CartUpdateResult is the response payload returned for ep.cart.update.
type CartUpdateResult struct {
	Cart *schema.Cart `json:"cart"`
}

// PaymentCredentialRequestParams is the parameter payload for
// ec.payment.credential_request. Monetary amounts use int64 minor units.
type PaymentCredentialRequestParams struct {
	CheckoutID           string                                  `json:"checkout_id"`
	SessionID            string                                  `json:"session_id,omitzero"`
	HandlerID            string                                  `json:"handler_id,omitzero"`
	InstrumentID         string                                  `json:"instrument_id,omitzero"`
	Amount               *schema.Money                           `json:"amount,omitzero"`
	Currency             string                                  `json:"currency,omitzero"`
	PaymentHandlers      map[string][]schema.PaymentHandlerEntry `json:"payment_handlers,omitzero"`
	PaymentTerms         *schema.PaymentTerms                    `json:"payment_terms,omitzero"`
	AuthenticationAction *schema.PaymentAction                   `json:"authentication_action,omitzero"`
	AP2Required          bool                                    `json:"ap2_required,omitzero"`
}

// Validate verifies identifiers, minor-unit money constraints, and optional
// 3DS2 action/payment-terms constraints on PaymentCredentialRequestParams.
func (p *PaymentCredentialRequestParams) Validate() error {
	if p == nil {
		return fmt.Errorf("ec.payment.credential_request params are nil")
	}
	if strings.TrimSpace(p.CheckoutID) == "" {
		return fmt.Errorf("ec.payment.credential_request requires checkout_id")
	}
	if p.Amount != nil {
		if err := p.Amount.Validate(); err != nil {
			return fmt.Errorf("amount: %w", err)
		}
		if p.Currency != "" && p.Currency != p.Amount.Currency {
			return fmt.Errorf("currency %q does not match amount.currency %q", p.Currency, p.Amount.Currency)
		}
	}
	if p.PaymentTerms != nil {
		if err := p.PaymentTerms.Validate(); err != nil {
			return fmt.Errorf("payment_terms: %w", err)
		}
	}
	if p.AuthenticationAction != nil {
		if err := p.AuthenticationAction.Validate(); err != nil {
			return fmt.Errorf("authentication_action: %w", err)
		}
	}
	return nil
}

// PaymentCredentialResponse is the host response returned for
// ec.payment.credential_request, carrying tokenized PaymentInstrument(s) and
// optional AP2 mandates.
type PaymentCredentialResponse struct {
	Instrument     *schema.PaymentInstrument   `json:"instrument,omitzero"`
	Instruments    []schema.PaymentInstrument  `json:"instruments,omitzero"`
	AP2            *ap2bridge.AP2CheckoutBlock `json:"ap2,omitzero"`
	BillingAddress *schema.PostalAddress       `json:"billing_address,omitzero"`
	Metadata       map[string]any              `json:"metadata,omitzero"`
}

// Validate enforces schema validity and strict PCI raw-PAN rejection on r.
func (r *PaymentCredentialResponse) Validate() error {
	if r == nil {
		return fmt.Errorf("%w: nil PaymentCredentialResponse", payment.ErrInvalidCredential)
	}
	if r.Instrument == nil && len(r.Instruments) == 0 {
		return fmt.Errorf("%w: credential response requires instrument or instruments", payment.ErrInvalidCredential)
	}
	if r.Instrument != nil {
		if err := validatePaymentInstrumentNoPAN(r.Instrument); err != nil {
			return err
		}
	}
	for i := range r.Instruments {
		if err := validatePaymentInstrumentNoPAN(&r.Instruments[i]); err != nil {
			return fmt.Errorf("instruments[%d]: %w", i, err)
		}
	}
	if r.BillingAddress != nil {
		if err := r.BillingAddress.Validate(); err != nil {
			return fmt.Errorf("billing_address: %w", err)
		}
	}
	if len(r.Metadata) > 0 {
		raw, err := json.Marshal(r.Metadata)
		if err != nil {
			return fmt.Errorf("metadata: %w", err)
		}
		if err := payment.ValidateRawJSONNoPAN(raw); err != nil {
			return err
		}
	}
	return nil
}

// HasAP2DelegationProof reports whether block carries buyer AP2 mandate tokens
// (Direct closed checkout+payment mandates or Autonomous open+closed mandates)
// sufficient to prevent AP2 downgrade during embedded payment delegation.
func HasAP2DelegationProof(block *ap2bridge.AP2CheckoutBlock) bool {
	if block == nil {
		return false
	}
	hasClosed := strings.TrimSpace(block.CheckoutMandate) != "" && strings.TrimSpace(block.PaymentMandate) != ""
	if hasClosed {
		return true
	}
	hasOpen := strings.TrimSpace(block.OpenCheckoutMandate) != "" && strings.TrimSpace(block.OpenPaymentMandate) != ""
	return hasOpen
}

// PaymentInstrumentsChangeParams is the parameter payload for
// ec.payment.instruments_change_request.
type PaymentInstrumentsChangeParams struct {
	CheckoutID           string                     `json:"checkout_id"`
	SessionID            string                     `json:"session_id,omitzero"`
	SelectedInstrumentID string                     `json:"selected_instrument_id,omitzero"`
	HandlerID            string                     `json:"handler_id,omitzero"`
	Instruments          []schema.PaymentInstrument `json:"instruments,omitzero"`
	Reason               string                     `json:"reason,omitzero"`
}

// Validate enforces required identifiers and PCI raw-PAN rejection on p.
func (p *PaymentInstrumentsChangeParams) Validate() error {
	if p == nil {
		return fmt.Errorf("ec.payment.instruments_change_request params are nil")
	}
	if strings.TrimSpace(p.CheckoutID) == "" {
		return fmt.Errorf("ec.payment.instruments_change_request requires checkout_id")
	}
	for i := range p.Instruments {
		if err := validatePaymentInstrumentNoPAN(&p.Instruments[i]); err != nil {
			return fmt.Errorf("instruments[%d]: %w", i, err)
		}
	}
	return nil
}

// PaymentInstrumentsChangeResult is the response payload returned for
// ec.payment.instruments_change_request.
type PaymentInstrumentsChangeResult struct {
	SelectedInstrumentID string                    `json:"selected_instrument_id,omitzero"`
	Instrument           *schema.PaymentInstrument `json:"instrument,omitzero"`
	Checkout             *schema.Checkout          `json:"checkout,omitzero"`
	Updated              bool                      `json:"updated"`
}

// FulfillmentAddressChangeParams is the parameter payload for
// ec.fulfillment.address_change_request.
type FulfillmentAddressChangeParams struct {
	CheckoutID    string                `json:"checkout_id"`
	SessionID     string                `json:"session_id,omitzero"`
	DestinationID string                `json:"destination_id,omitzero"`
	Address       *schema.PostalAddress `json:"address,omitzero"`
	Buyer         *schema.Buyer         `json:"buyer,omitzero"`
}

// Validate enforces required identifiers and optional address schema checks on p.
func (p *FulfillmentAddressChangeParams) Validate() error {
	if p == nil {
		return fmt.Errorf("ec.fulfillment.address_change_request params are nil")
	}
	if strings.TrimSpace(p.CheckoutID) == "" {
		return fmt.Errorf("ec.fulfillment.address_change_request requires checkout_id")
	}
	if p.Address != nil {
		if err := p.Address.Validate(); err != nil {
			return fmt.Errorf("address: %w", err)
		}
	}
	if p.Buyer != nil {
		if err := p.Buyer.Validate(); err != nil {
			return fmt.Errorf("buyer: %w", err)
		}
	}
	return nil
}

// FulfillmentAddressChangeResult is the response payload returned for
// ec.fulfillment.address_change_request.
type FulfillmentAddressChangeResult struct {
	Address  *schema.PostalAddress `json:"address,omitzero"`
	Checkout *schema.Checkout      `json:"checkout,omitzero"`
	Updated  bool                  `json:"updated"`
}

// AuthParams is the parameter payload for ec.auth / ep.cart.auth.
type AuthParams struct {
	Type       string `json:"type,omitzero"`
	SessionID  string `json:"session_id,omitzero"`
	CheckoutID string `json:"checkout_id,omitzero"`
	CartID     string `json:"cart_id,omitzero"`
}

// AuthResult is the response payload for ec.auth / ep.cart.auth.
type AuthResult struct {
	Credential string `json:"credential,omitzero"`
	Accepted   bool   `json:"accepted"`
}

// CheckoutChangeParams is the parameter payload for ec.fulfillment.change and
// sibling ec.*.change notifications carrying the current checkout snapshot.
type CheckoutChangeParams struct {
	CheckoutID string           `json:"checkout_id,omitzero"`
	SessionID  string           `json:"session_id,omitzero"`
	Checkout   *schema.Checkout `json:"checkout"`
}

// Validate checks required checkout payload on p.
func (p *CheckoutChangeParams) Validate() error {
	if p == nil || p.Checkout == nil {
		return fmt.Errorf("checkout change notification requires checkout")
	}
	return nil
}

// WindowOpenRequestParams is the parameter payload for ec.window.open_request.
type WindowOpenRequestParams struct {
	URL        string `json:"url"`
	SessionID  string `json:"session_id,omitzero"`
	CheckoutID string `json:"checkout_id,omitzero"`
	Target     string `json:"target,omitzero"`
}

// Validate verifies that p carries a valid HTTPS URL without userinfo or
// whitespace.
func (p *WindowOpenRequestParams) Validate() error {
	return p.ValidateWithOptions(discovery.URLValidationOptions{})
}

// ValidateWithOptions verifies that p carries a valid URL under opts,
// rejecting non-HTTPS schemes (unless loopback HTTP is explicitly allowed),
// userinfo credentials, whitespace, and invalid hostnames.
func (p *WindowOpenRequestParams) ValidateWithOptions(opts discovery.URLValidationOptions) error {
	if p == nil || strings.TrimSpace(p.URL) == "" {
		return fmt.Errorf("ec.window.open_request requires url")
	}
	if _, err := discovery.ValidateURLWithOptions(p.URL, opts); err != nil {
		return fmt.Errorf("ec.window.open_request invalid url: %w", err)
	}
	return nil
}

// WindowOpenResult is the response payload for ec.window.open_request.
type WindowOpenResult struct {
	Opened bool `json:"opened"`
}

// CartChangeParams is the parameter payload for ep.cart.* lifecycle and change
// notifications.
type CartChangeParams struct {
	CartID    string       `json:"cart_id,omitzero"`
	SessionID string       `json:"session_id,omitzero"`
	Cart      *schema.Cart `json:"cart,omitzero"`
}

func validatePaymentInstrumentNoPAN(inst *schema.PaymentInstrument) error {
	if inst == nil {
		return fmt.Errorf("%w: nil PaymentInstrument", payment.ErrInvalidCredential)
	}
	if err := inst.Validate(); err != nil {
		return fmt.Errorf("%w: %w", payment.ErrInvalidCredential, err)
	}
	raw, err := json.Marshal(inst)
	if err != nil {
		return fmt.Errorf("%w: marshaling instrument: %w", payment.ErrInvalidCredential, err)
	}
	if err := payment.ValidateRawJSONNoPAN(raw); err != nil {
		return err
	}
	if len(bytes.TrimSpace(inst.Credential)) > 0 {
		if err := payment.ValidateRawJSONNoPAN(inst.Credential); err != nil {
			return err
		}
	}
	return nil
}
