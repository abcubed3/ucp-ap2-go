package google

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
)

// GooglePayEnvironment identifies the Google Pay operating environment.
type GooglePayEnvironment string //nolint:revive // Google Pay is a proper product name

const (
	// GooglePayEnvTest configures Google Pay for sandbox/test transactions.
	GooglePayEnvTest GooglePayEnvironment = "TEST"
	// GooglePayEnvProduction configures Google Pay for live production transactions.
	GooglePayEnvProduction GooglePayEnvironment = "PRODUCTION"
)

// Google Pay payment method, tokenization, processing, and billing address constants.
const (
	GooglePayMethodCard    = "CARD"
	GooglePayMethodEWallet = "EWALLET"

	GooglePayAuthMethodPANOnly       = "PAN_ONLY"
	GooglePayAuthMethodCryptogram3DS = "CRYPTOGRAM_3DS"

	GooglePayTokenizationGateway = "PAYMENT_GATEWAY"
	GooglePayTokenizationDirect  = "DIRECT"
	GooglePayDirectProtocolECv2  = "ECv2"

	GooglePayProcessingShopeePay = "SHOPEE_PAY"
	GooglePayProcessingTouchNGo  = "TOUCH_N_GO"

	GooglePayBillingFormatMIN         = "MIN"
	GooglePayBillingFormatFULL        = "FULL"
	GooglePayBillingFormatFULLISO3166 = "FULL-ISO3166"
)

var validGooglePayCardNetworks = map[string]struct{}{
	"AMEX":       {},
	"DISCOVER":   {},
	"ELECTRON":   {},
	"ELO":        {},
	"ELO_DEBIT":  {},
	"INTERAC":    {},
	"JCB":        {},
	"MAESTRO":    {},
	"MASTERCARD": {},
	"VISA":       {},
}

var defaultGooglePayCardNetworks = []string{
	"VISA",
	"MASTERCARD",
	"AMEX",
	"DISCOVER",
}

// GooglePayMerchantInfo identifies the merchant to Google Pay.
type GooglePayMerchantInfo struct { //nolint:revive // Google Pay is a proper product name
	MerchantID     string `json:"merchant_id"`
	MerchantName   string `json:"merchant_name"`
	MerchantOrigin string `json:"merchant_origin,omitzero"`
	AuthJWT        string `json:"auth_jwt,omitzero"`
}

// GooglePayBillingAddressParams configures optional billing address collection
// on Google Pay CARD payment methods.
type GooglePayBillingAddressParams struct { //nolint:revive // Google Pay is a proper product name
	Format              string `json:"format,omitzero"`
	PhoneNumberRequired bool   `json:"phone_number_required,omitzero"`
}

// GooglePayCardParameters configures allowed card auth methods, card networks,
// card funding options, and billing address rules for CARD payment methods.
type GooglePayCardParameters struct { //nolint:revive // Google Pay is a proper product name
	AllowedAuthMethods       []string                       `json:"allowed_auth_methods"`
	AllowedCardNetworks      []string                       `json:"allowed_card_networks"`
	AllowPrepaidCards        *bool                          `json:"allow_prepaid_cards,omitzero"`
	AllowCreditCards         *bool                          `json:"allow_credit_cards,omitzero"`
	BillingAddressRequired   bool                           `json:"billing_address_required,omitzero"`
	BillingAddressParameters *GooglePayBillingAddressParams `json:"billing_address_parameters,omitzero"`
}

// GooglePayTokenizationSpec specifies PAYMENT_GATEWAY or DIRECT tokenization
// for Google Pay CARD payment methods.
type GooglePayTokenizationSpec struct { //nolint:revive // Google Pay is a proper product name
	Type       string            `json:"type"`
	Parameters map[string]string `json:"parameters"`
}

// GooglePayProcessingSpec specifies processing parameters for Google Pay
// EWALLET payment methods (SHOPEE_PAY or TOUCH_N_GO).
type GooglePayProcessingSpec struct { //nolint:revive // Google Pay is a proper product name
	Type       string            `json:"type"`
	Parameters map[string]string `json:"parameters"`
}

// GooglePayPaymentMethod describes an allowed CARD or EWALLET payment method
// inside [GooglePayConfig].
type GooglePayPaymentMethod struct { //nolint:revive // Google Pay is a proper product name
	Type                      string                     `json:"type"`
	Parameters                *GooglePayCardParameters   `json:"parameters,omitzero"`
	TokenizationSpecification *GooglePayTokenizationSpec `json:"tokenization_specification,omitzero"`
	ProcessingSpecification   *GooglePayProcessingSpec   `json:"processing_specification,omitzero"`
}

// GooglePayConfig models the JSON config object for the com.google.pay UCP
// payment handler (https://pay.google.com/gp/p/ucp/2026-01-23/schemas/config.json).
type GooglePayConfig struct { //nolint:revive // Google Pay is a proper product name
	APIVersion            int                      `json:"api_version"`
	APIVersionMinor       int                      `json:"api_version_minor"`
	Environment           GooglePayEnvironment     `json:"environment"`
	MerchantInfo          GooglePayMerchantInfo    `json:"merchant_info"`
	AllowedPaymentMethods []GooglePayPaymentMethod `json:"allowed_payment_methods"`
}

// GooglePayHandler models a complete com.google.pay UCP payment handler
// declaration for both /.well-known/ucp profiles and checkout responses.
type GooglePayHandler struct { //nolint:revive // Google Pay is a proper product name
	ID      string          `json:"id"`
	Version string          `json:"version"`
	Spec    string          `json:"spec"`
	Schema  string          `json:"schema"`
	Config  GooglePayConfig `json:"config"`
}

// NewGatewayGooglePayHandler builds a com.google.pay [GooglePayHandler] using
// PAYMENT_GATEWAY tokenization. If allowedNetworks is empty, it defaults to
// VISA, MASTERCARD, AMEX, and DISCOVER.
func NewGatewayGooglePayHandler(
	id string,
	env GooglePayEnvironment,
	merchant GooglePayMerchantInfo,
	gateway, gatewayMerchantID string,
	allowedNetworks []string,
) *GooglePayHandler {
	networks := slices.Clone(allowedNetworks)
	if len(networks) == 0 {
		networks = slices.Clone(defaultGooglePayCardNetworks)
	}
	return &GooglePayHandler{
		ID:      id,
		Version: GooglePaySpecVersion,
		Spec:    GooglePaySpecURL,
		Schema:  GooglePayConfigSchemaURL,
		Config: GooglePayConfig{
			APIVersion:      2,
			APIVersionMinor: 0,
			Environment:     env,
			MerchantInfo:    merchant,
			AllowedPaymentMethods: []GooglePayPaymentMethod{
				{
					Type: GooglePayMethodCard,
					Parameters: &GooglePayCardParameters{
						AllowedAuthMethods:  []string{GooglePayAuthMethodPANOnly},
						AllowedCardNetworks: networks,
					},
					TokenizationSpecification: &GooglePayTokenizationSpec{
						Type: GooglePayTokenizationGateway,
						Parameters: map[string]string{
							"gateway":           gateway,
							"gatewayMerchantId": gatewayMerchantID,
						},
					},
				},
			},
		},
	}
}

// NewDirectGooglePayHandler builds a com.google.pay [GooglePayHandler] using
// DIRECT ECv2 tokenization. If allowedNetworks is empty, it defaults to VISA,
// MASTERCARD, AMEX, and DISCOVER.
func NewDirectGooglePayHandler(
	id string,
	env GooglePayEnvironment,
	merchant GooglePayMerchantInfo,
	publicKey string,
	allowedNetworks []string,
) *GooglePayHandler {
	networks := slices.Clone(allowedNetworks)
	if len(networks) == 0 {
		networks = slices.Clone(defaultGooglePayCardNetworks)
	}
	return &GooglePayHandler{
		ID:      id,
		Version: GooglePaySpecVersion,
		Spec:    GooglePaySpecURL,
		Schema:  GooglePayConfigSchemaURL,
		Config: GooglePayConfig{
			APIVersion:      2,
			APIVersionMinor: 0,
			Environment:     env,
			MerchantInfo:    merchant,
			AllowedPaymentMethods: []GooglePayPaymentMethod{
				{
					Type: GooglePayMethodCard,
					Parameters: &GooglePayCardParameters{
						AllowedAuthMethods:  []string{GooglePayAuthMethodPANOnly},
						AllowedCardNetworks: networks,
					},
					TokenizationSpecification: &GooglePayTokenizationSpec{
						Type: GooglePayTokenizationDirect,
						Parameters: map[string]string{
							"protocolVersion": GooglePayDirectProtocolECv2,
							"publicKey":       publicKey,
						},
					},
				},
			},
		},
	}
}

// Validate enforces Google's com.google.pay UCP payment handler specification
// rules on h.
func (h *GooglePayHandler) Validate() error {
	if h == nil {
		return errors.New("google: nil GooglePayHandler")
	}
	var errs []error
	if strings.TrimSpace(h.ID) == "" {
		errs = append(errs, errors.New("id: required"))
	}
	if h.Version != GooglePaySpecVersion {
		errs = append(errs, fmt.Errorf("version: must be %q (got %q)", GooglePaySpecVersion, h.Version))
	}
	if h.Spec != GooglePaySpecURL {
		errs = append(errs, fmt.Errorf("spec: must be %q (got %q)", GooglePaySpecURL, h.Spec))
	}
	if h.Schema != GooglePayConfigSchemaURL {
		errs = append(errs, fmt.Errorf("schema: must be %q (got %q)", GooglePayConfigSchemaURL, h.Schema))
	}
	if err := h.Config.Validate(); err != nil {
		errs = append(errs, fmt.Errorf("config: %w", err))
	}
	return errors.Join(errs...)
}

// Validate enforces Google's com.google.pay config JSON Schema constraints on c.
func (c *GooglePayConfig) Validate() error {
	if c == nil {
		return errors.New("nil GooglePayConfig")
	}
	var errs []error
	if c.APIVersion != 2 {
		errs = append(errs, fmt.Errorf("api_version: must be 2 (got %d)", c.APIVersion))
	}
	if c.APIVersionMinor != 0 {
		errs = append(errs, fmt.Errorf("api_version_minor: must be 0 (got %d)", c.APIVersionMinor))
	}
	switch c.Environment {
	case GooglePayEnvTest, GooglePayEnvProduction:
	default:
		errs = append(errs, fmt.Errorf("environment: must be %q or %q (got %q)", GooglePayEnvTest, GooglePayEnvProduction, c.Environment))
	}

	if err := validateGooglePayMerchantInfo(c.MerchantInfo); err != nil {
		errs = append(errs, fmt.Errorf("merchant_info: %w", err))
	}

	if len(c.AllowedPaymentMethods) == 0 {
		errs = append(errs, errors.New("allowed_payment_methods: at least one payment method is required"))
	}
	for i := range c.AllowedPaymentMethods {
		if err := validateGooglePayPaymentMethod(&c.AllowedPaymentMethods[i]); err != nil {
			errs = append(errs, fmt.Errorf("allowed_payment_methods[%d]: %w", i, err))
		}
	}
	return errors.Join(errs...)
}

func validateGooglePayMerchantInfo(m GooglePayMerchantInfo) error {
	var errs []error
	if strings.TrimSpace(m.MerchantID) == "" {
		errs = append(errs, errors.New("merchant_id: required"))
	}
	if strings.TrimSpace(m.MerchantName) == "" {
		errs = append(errs, errors.New("merchant_name: required"))
	}
	origin := strings.TrimSpace(m.MerchantOrigin)
	if origin != "" && strings.ContainsAny(origin, " \t\r\n@") {
		errs = append(errs, fmt.Errorf("merchant_origin: invalid origin %q", m.MerchantOrigin))
	}
	return errors.Join(errs...)
}

func validateGooglePayPaymentMethod(pm *GooglePayPaymentMethod) error {
	switch pm.Type {
	case GooglePayMethodCard:
		var errs []error
		if pm.Parameters == nil {
			errs = append(errs, errors.New("parameters: required for CARD payment method"))
		} else if err := validateGooglePayCardParams(pm.Parameters); err != nil {
			errs = append(errs, fmt.Errorf("parameters: %w", err))
		}
		if pm.TokenizationSpecification == nil {
			errs = append(errs, errors.New("tokenization_specification: required for CARD payment method"))
		} else if err := validateGooglePayTokenization(pm.TokenizationSpecification); err != nil {
			errs = append(errs, fmt.Errorf("tokenization_specification: %w", err))
		}
		if pm.ProcessingSpecification != nil {
			errs = append(errs, errors.New("processing_specification: not permitted for CARD payment method"))
		}
		return errors.Join(errs...)

	case GooglePayMethodEWallet:
		var errs []error
		if pm.Parameters != nil {
			errs = append(errs, errors.New("parameters: not permitted for EWALLET payment method"))
		}
		if pm.ProcessingSpecification == nil {
			errs = append(errs, errors.New("processing_specification: required for EWALLET payment method"))
		} else if err := validateGooglePayProcessing(pm.ProcessingSpecification); err != nil {
			errs = append(errs, fmt.Errorf("processing_specification: %w", err))
		}
		if pm.TokenizationSpecification != nil {
			errs = append(errs, errors.New("tokenization_specification: not permitted for EWALLET payment method"))
		}
		return errors.Join(errs...)

	default:
		return fmt.Errorf("type: must be %q or %q (got %q)", GooglePayMethodCard, GooglePayMethodEWallet, pm.Type)
	}
}

func validateGooglePayCardParams(p *GooglePayCardParameters) error {
	var errs []error
	if len(p.AllowedAuthMethods) == 0 {
		errs = append(errs, errors.New("allowed_auth_methods: must include PAN_ONLY"))
	} else {
		hasPANOnly := false
		for i, method := range p.AllowedAuthMethods {
			switch method {
			case GooglePayAuthMethodPANOnly:
				hasPANOnly = true
			case GooglePayAuthMethodCryptogram3DS:
			default:
				errs = append(errs, fmt.Errorf("allowed_auth_methods[%d]: unsupported value %q (supported: PAN_ONLY, CRYPTOGRAM_3DS)", i, method))
			}
		}
		if !hasPANOnly {
			errs = append(errs, errors.New("allowed_auth_methods: PAN_ONLY is required"))
		}
	}

	if len(p.AllowedCardNetworks) == 0 {
		errs = append(errs, errors.New("allowed_card_networks: at least one card network is required"))
	} else {
		for i, net := range p.AllowedCardNetworks {
			if _, ok := validGooglePayCardNetworks[net]; !ok {
				errs = append(errs, fmt.Errorf("allowed_card_networks[%d]: unsupported card network %q", i, net))
			}
		}
	}

	if p.BillingAddressParameters != nil {
		if f := p.BillingAddressParameters.Format; f != "" {
			switch f {
			case GooglePayBillingFormatMIN, GooglePayBillingFormatFULL, GooglePayBillingFormatFULLISO3166:
			default:
				errs = append(errs, fmt.Errorf("billing_address_parameters.format: invalid value %q", f))
			}
		}
	}
	return errors.Join(errs...)
}

func validateGooglePayTokenization(t *GooglePayTokenizationSpec) error {
	switch t.Type {
	case GooglePayTokenizationGateway:
		var errs []error
		if strings.TrimSpace(t.Parameters["gateway"]) == "" {
			errs = append(errs, errors.New("parameters.gateway: required for PAYMENT_GATEWAY tokenization"))
		}
		extraParams := 0
		for _, k := range slices.Sorted(maps.Keys(t.Parameters)) {
			if strings.TrimSpace(k) == "" {
				errs = append(errs, errors.New("parameters: empty key"))
				continue
			}
			if strings.TrimSpace(t.Parameters[k]) == "" {
				errs = append(errs, fmt.Errorf("parameters.%s: must not be empty", k))
				continue
			}
			if k != "gateway" {
				extraParams++
			}
		}
		if extraParams == 0 {
			errs = append(errs, errors.New("parameters: at least one gateway-specific parameter (e.g. gatewayMerchantId) is required"))
		}
		return errors.Join(errs...)

	case GooglePayTokenizationDirect:
		var errs []error
		if pv := t.Parameters["protocolVersion"]; pv != GooglePayDirectProtocolECv2 {
			errs = append(errs, fmt.Errorf("parameters.protocolVersion: must be %q (got %q)", GooglePayDirectProtocolECv2, pv))
		}
		if err := validateGooglePayDirectPublicKey(t.Parameters["publicKey"]); err != nil {
			errs = append(errs, fmt.Errorf("parameters.publicKey: %w", err))
		}
		return errors.Join(errs...)

	default:
		return fmt.Errorf("type: must be %q or %q (got %q)", GooglePayTokenizationGateway, GooglePayTokenizationDirect, t.Type)
	}
}

func validateGooglePayProcessing(p *GooglePayProcessingSpec) error {
	var errs []error
	switch p.Type {
	case GooglePayProcessingShopeePay, GooglePayProcessingTouchNGo:
	default:
		errs = append(errs, fmt.Errorf("type: must be %q or %q (got %q)", GooglePayProcessingShopeePay, GooglePayProcessingTouchNGo, p.Type))
	}
	for _, key := range []string{"ewallet_merchant_name", "ewallet_merchant_account"} {
		if strings.TrimSpace(p.Parameters[key]) == "" {
			errs = append(errs, fmt.Errorf("parameters.%s: required for EWALLET processing", key))
		}
	}
	if ref, exists := p.Parameters["psp_transaction_reference"]; exists && strings.TrimSpace(ref) == "" {
		errs = append(errs, errors.New("parameters.psp_transaction_reference: must not be empty when specified"))
	}
	return errors.Join(errs...)
}

func validateGooglePayDirectPublicKey(raw string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return errors.New("required for DIRECT tokenization")
	}
	var decoded []byte
	var err error
	if decoded, err = base64.StdEncoding.DecodeString(trimmed); err != nil {
		decoded, err = base64.RawStdEncoding.DecodeString(trimmed)
	}
	if err != nil {
		return errors.New("must be valid base64-encoded EC P-256 public key (SPKI or uncompressed point)")
	}
	if pub, parseErr := x509.ParsePKIXPublicKey(decoded); parseErr == nil {
		ecPub, ok := pub.(*ecdsa.PublicKey)
		if !ok || ecPub.Curve != elliptic.P256() {
			return errors.New("SPKI public key must be ECDSA P-256")
		}
		return nil
	}
	if _, ecdhErr := ecdh.P256().NewPublicKey(decoded); ecdhErr == nil && len(decoded) == 65 {
		return nil
	}
	return errors.New("must decode to a valid EC P-256 SPKI public key or 65-byte uncompressed P-256 point")
}

// ToSchemaHandler validates h and converts it into a [schema.PaymentHandlerEntry]
// suitable for /.well-known/ucp profiles and checkout UCP metadata.
func (h *GooglePayHandler) ToSchemaHandler() (schema.PaymentHandlerEntry, error) {
	if err := h.Validate(); err != nil {
		return schema.PaymentHandlerEntry{}, fmt.Errorf("google: invalid Google Pay handler: %w", err)
	}
	rawCfg, err := json.Marshal(h.Config)
	if err != nil {
		return schema.PaymentHandlerEntry{}, fmt.Errorf("google: marshaling Google Pay config: %w", err)
	}
	return schema.PaymentHandlerEntry{
		ID:      h.ID,
		Version: h.Version,
		Spec:    h.Spec,
		Schema:  h.Schema,
		Config:  rawCfg,
	}, nil
}

// ToPaymentHandlerRef validates h and converts it into a [schema.PaymentHandlerRef]
// suitable for checkout payment.handlers declarations.
func (h *GooglePayHandler) ToPaymentHandlerRef() (schema.PaymentHandlerRef, error) {
	if err := h.Validate(); err != nil {
		return schema.PaymentHandlerRef{}, fmt.Errorf("google: invalid Google Pay handler: %w", err)
	}
	rawCfg, err := json.Marshal(h.Config)
	if err != nil {
		return schema.PaymentHandlerRef{}, fmt.Errorf("google: marshaling Google Pay config: %w", err)
	}
	return schema.PaymentHandlerRef{
		ID:      h.ID,
		Name:    GooglePayHandlerName,
		Version: h.Version,
		Config:  rawCfg,
	}, nil
}

// ParseGooglePayHandler decodes and validates a com.google.pay
// [schema.PaymentHandlerEntry] into a strongly-typed [*GooglePayHandler].
func ParseGooglePayHandler(entry schema.PaymentHandlerEntry) (*GooglePayHandler, error) {
	trimmed := bytes.TrimSpace(entry.Config)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil, errors.New("google: com.google.pay handler config is required")
	}
	var cfg GooglePayConfig
	if err := json.Unmarshal(trimmed, &cfg); err != nil {
		return nil, fmt.Errorf("google: decoding com.google.pay config: %w", err)
	}
	h := &GooglePayHandler{
		ID:      entry.ID,
		Version: entry.Version,
		Spec:    entry.Spec,
		Schema:  entry.Schema,
		Config:  cfg,
	}
	if err := h.Validate(); err != nil {
		return nil, fmt.Errorf("google: invalid com.google.pay handler: %w", err)
	}
	return h, nil
}
