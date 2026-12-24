package google

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"strings"
	"testing"

	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
)

func TestConstantsAndURLBuilders(t *testing.T) {
	if AgentProfileURL != "https://ucp.goog/.well-known/ucp.json" {
		t.Fatalf("unexpected AgentProfileURL: %q", AgentProfileURL)
	}
	if AgentMinifiedProfileURL != "https://ucp.goog/profiles/ucp.json" {
		t.Fatalf("unexpected AgentMinifiedProfileURL: %q", AgentMinifiedProfileURL)
	}
	if GooglePayHandlerName != "com.google.pay" {
		t.Fatalf("unexpected GooglePayHandlerName: %q", GooglePayHandlerName)
	}
	if GooglePaySpecVersion != "2026-01-23" {
		t.Fatalf("unexpected GooglePaySpecVersion: %q", GooglePaySpecVersion)
	}

	gotVerURL, err := VersionedAgentProfileURL(Version20260408)
	if err != nil {
		t.Fatalf("VersionedAgentProfileURL: %v", err)
	}
	if want := "https://ucp.goog/.well-known/2026-04-08/ucp.json"; gotVerURL != want {
		t.Fatalf("VersionedAgentProfileURL = %q, want %q", gotVerURL, want)
	}
	for _, badVer := range []string{"", "2026-4-8", "../evil", "2026-04-08/foo", "latest"} {
		if _, err := VersionedAgentProfileURL(badVer); err == nil {
			t.Errorf("VersionedAgentProfileURL(%q) unexpectedly succeeded", badVer)
		}
	}

	whURL, err := OrderWebhookURL("partner_123")
	if err != nil {
		t.Fatalf("OrderWebhookURL: %v", err)
	}
	wantWH := "https://shoppingdataintegration.googleapis.com/v1/webhooks/partners/partner_123/events/order"
	if whURL != wantWH {
		t.Fatalf("OrderWebhookURL = %q, want %q", whURL, wantWH)
	}
	for _, badPartner := range []string{"", ".", "..", "a/b", "a?b", "a#b", "a b", "a\nb"} {
		if _, err := OrderWebhookURL(badPartner); err == nil {
			t.Errorf("OrderWebhookURL(%q) unexpectedly succeeded", badPartner)
		}
	}

	if !ModeNativeCheckout.Valid() || !ModeCart.Valid() || !ModeFull.Valid() {
		t.Fatal("expected built-in modes to be valid")
	}
	if Mode("invalid").Valid() {
		t.Fatal("expected invalid mode to fail Valid()")
	}
	if !ModeNativeCheckout.IncludesNativeCheckout() || ModeNativeCheckout.IncludesCart() {
		t.Fatal("ModeNativeCheckout flags wrong")
	}
	if ModeCart.IncludesNativeCheckout() || !ModeCart.IncludesCart() {
		t.Fatal("ModeCart flags wrong")
	}
	if !ModeFull.IncludesNativeCheckout() || !ModeFull.IncludesCart() {
		t.Fatal("ModeFull flags wrong")
	}
}

func TestGooglePayHandlerGatewayDirectAndEWallet(t *testing.T) {
	merchant := GooglePayMerchantInfo{
		MerchantID:     "BCR2DN4T00000001",
		MerchantName:   "Test Merchant",
		MerchantOrigin: "shop.example.com",
	}

	gw := NewGatewayGooglePayHandler("gp_1", GooglePayEnvTest, merchant, "stripe", "acct_test", nil)
	if err := gw.Validate(); err != nil {
		t.Fatalf("gateway Validate: %v", err)
	}
	entry, err := gw.ToSchemaHandler()
	if err != nil {
		t.Fatalf("ToSchemaHandler: %v", err)
	}
	parsed, err := ParseGooglePayHandler(entry)
	if err != nil {
		t.Fatalf("ParseGooglePayHandler: %v", err)
	}
	if parsed.ID != "gp_1" || parsed.Config.Environment != GooglePayEnvTest {
		t.Fatalf("round-trip mismatch: %+v", parsed)
	}
	ref, err := gw.ToPaymentHandlerRef()
	if err != nil {
		t.Fatalf("ToPaymentHandlerRef: %v", err)
	}
	if ref.Name != GooglePayHandlerName || ref.ID != "gp_1" {
		t.Fatalf("unexpected PaymentHandlerRef: %+v", ref)
	}

	directPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	spkiDER, err := x509.MarshalPKIXPublicKey(&directPriv.PublicKey)
	if err != nil {
		t.Fatalf("MarshalPKIXPublicKey: %v", err)
	}
	spkiB64 := base64.StdEncoding.EncodeToString(spkiDER)

	direct := NewDirectGooglePayHandler("gp_direct", GooglePayEnvProduction, merchant, spkiB64, []string{"VISA", "AMEX", "ELO_DEBIT"})
	if err := direct.Validate(); err != nil {
		t.Fatalf("direct SPKI Validate: %v", err)
	}

	// Uncompressed 65-byte P-256 point is also accepted.
	ecdhPub, err := directPriv.PublicKey.ECDH()
	if err != nil {
		t.Fatalf("ECDH: %v", err)
	}
	uncompressedB64 := base64.StdEncoding.EncodeToString(ecdhPub.Bytes())
	directPoint := NewDirectGooglePayHandler("gp_direct_pt", GooglePayEnvProduction, merchant, uncompressedB64, nil)
	if err := directPoint.Validate(); err != nil {
		t.Fatalf("direct uncompressed point Validate: %v", err)
	}

	// Optional merchant_origin and CRYPTOGRAM_3DS alongside PAN_ONLY are accepted.
	optOrigin := NewGatewayGooglePayHandler("gp_opt", GooglePayEnvTest, GooglePayMerchantInfo{
		MerchantID:   "m_opt",
		MerchantName: "Opt Origin Shop",
	}, "stripe", "acct_opt", []string{"VISA"})
	optOrigin.Config.AllowedPaymentMethods[0].Parameters.AllowedAuthMethods = []string{
		GooglePayAuthMethodPANOnly,
		GooglePayAuthMethodCryptogram3DS,
	}
	if err := optOrigin.Validate(); err != nil {
		t.Fatalf("optional merchant_origin + CRYPTOGRAM_3DS Validate: %v", err)
	}

	prepaid := false
	direct.Config.AllowedPaymentMethods[0].Parameters.AllowPrepaidCards = &prepaid
	direct.Config.AllowedPaymentMethods[0].Parameters.BillingAddressRequired = true
	direct.Config.AllowedPaymentMethods[0].Parameters.BillingAddressParameters = &GooglePayBillingAddressParams{
		Format:              GooglePayBillingFormatFULLISO3166,
		PhoneNumberRequired: true,
	}
	if err := direct.Validate(); err != nil {
		t.Fatalf("direct with billing params Validate: %v", err)
	}

	ewallet := &GooglePayHandler{
		ID:      "gp_ewallet",
		Version: GooglePaySpecVersion,
		Spec:    GooglePaySpecURL,
		Schema:  GooglePayConfigSchemaURL,
		Config: GooglePayConfig{
			APIVersion:      2,
			APIVersionMinor: 0,
			Environment:     GooglePayEnvProduction,
			MerchantInfo:    merchant,
			AllowedPaymentMethods: []GooglePayPaymentMethod{
				{
					Type: GooglePayMethodEWallet,
					ProcessingSpecification: &GooglePayProcessingSpec{
						Type: GooglePayProcessingShopeePay,
						Parameters: map[string]string{
							"ewallet_merchant_name":     "Example Shop",
							"ewallet_merchant_account":  "acct_99",
							"psp_transaction_reference": "ref_123",
						},
					},
				},
			},
		},
	}
	if err := ewallet.Validate(); err != nil {
		t.Fatalf("ewallet Validate: %v", err)
	}
}

func TestGooglePayHandlerValidationRejections(t *testing.T) {
	base := func() *GooglePayHandler {
		return NewGatewayGooglePayHandler("gp_1", GooglePayEnvTest, GooglePayMerchantInfo{
			MerchantID:     "m1",
			MerchantName:   "Shop",
			MerchantOrigin: "shop.example.com",
		}, "adyen", "merc_1", []string{"VISA"})
	}

	cases := []struct {
		name   string
		mutate func(*GooglePayHandler)
		want   string
	}{
		{"empty id", func(h *GooglePayHandler) { h.ID = "" }, "id: required"},
		{"bad version", func(h *GooglePayHandler) { h.Version = "2026-08-25" }, "version: must be"},
		{"bad spec", func(h *GooglePayHandler) { h.Spec = "https://evil.example/" }, "spec: must be"},
		{"bad schema", func(h *GooglePayHandler) { h.Schema = "https://evil.example/schema.json" }, "schema: must be"},
		{"bad api_version", func(h *GooglePayHandler) { h.Config.APIVersion = 1 }, "api_version: must be 2"},
		{"bad api_version_minor", func(h *GooglePayHandler) { h.Config.APIVersionMinor = 1 }, "api_version_minor: must be 0"},
		{"bad environment", func(h *GooglePayHandler) { h.Config.Environment = "STAGING" }, "environment: must be"},
		{"missing merchant_id", func(h *GooglePayHandler) { h.Config.MerchantInfo.MerchantID = "" }, "merchant_id: required"},
		{"missing merchant_name", func(h *GooglePayHandler) { h.Config.MerchantInfo.MerchantName = "" }, "merchant_name: required"},
		{"bad merchant_origin", func(h *GooglePayHandler) { h.Config.MerchantInfo.MerchantOrigin = "user@shop.example.com" }, "merchant_origin: invalid"},
		{"no payment methods", func(h *GooglePayHandler) { h.Config.AllowedPaymentMethods = nil }, "allowed_payment_methods"},
		{"unsupported method type", func(h *GooglePayHandler) { h.Config.AllowedPaymentMethods[0].Type = "CRYPTO" }, "CARD"},
		{"cryptogram_3ds without pan_only rejected", func(h *GooglePayHandler) {
			h.Config.AllowedPaymentMethods[0].Parameters.AllowedAuthMethods = []string{"CRYPTOGRAM_3DS"}
		}, "PAN_ONLY"},
		{"unknown auth method rejected", func(h *GooglePayHandler) {
			h.Config.AllowedPaymentMethods[0].Parameters.AllowedAuthMethods = []string{"PAN_ONLY", "MAGIC"}
		}, "unsupported value"},
		{"direct invalid base64 publicKey", func(h *GooglePayHandler) {
			h.Config.AllowedPaymentMethods[0].TokenizationSpecification = &GooglePayTokenizationSpec{
				Type:       GooglePayTokenizationDirect,
				Parameters: map[string]string{"protocolVersion": "ECv2", "publicKey": "not-base64!!!"},
			}
		}, "valid base64"},
		{"card with processing_specification", func(h *GooglePayHandler) {
			h.Config.AllowedPaymentMethods[0].ProcessingSpecification = &GooglePayProcessingSpec{
				Type: GooglePayProcessingShopeePay,
			}
		}, "not permitted for CARD"},
		{"ewallet with parameters", func(h *GooglePayHandler) {
			h.Config.AllowedPaymentMethods = []GooglePayPaymentMethod{{
				Type:       GooglePayMethodEWallet,
				Parameters: &GooglePayCardParameters{},
				ProcessingSpecification: &GooglePayProcessingSpec{
					Type: GooglePayProcessingTouchNGo,
					Parameters: map[string]string{
						"ewallet_merchant_name":    "Shop",
						"ewallet_merchant_account": "acct_1",
					},
				},
			}}
		}, "not permitted for EWALLET"},
		{"ewallet with tokenization_specification", func(h *GooglePayHandler) {
			h.Config.AllowedPaymentMethods = []GooglePayPaymentMethod{{
				Type: GooglePayMethodEWallet,
				TokenizationSpecification: &GooglePayTokenizationSpec{
					Type: GooglePayTokenizationGateway,
				},
				ProcessingSpecification: &GooglePayProcessingSpec{
					Type: GooglePayProcessingTouchNGo,
					Parameters: map[string]string{
						"ewallet_merchant_name":    "Shop",
						"ewallet_merchant_account": "acct_1",
					},
				},
			}}
		}, "not permitted for EWALLET"},
		{"unknown card network", func(h *GooglePayHandler) {
			h.Config.AllowedPaymentMethods[0].Parameters.AllowedCardNetworks = []string{"DINERS"}
		}, "unsupported card network"},
		{"bad billing format", func(h *GooglePayHandler) {
			h.Config.AllowedPaymentMethods[0].Parameters.BillingAddressParameters = &GooglePayBillingAddressParams{Format: "SHORT"}
		}, "billing_address_parameters.format"},
		{"missing gateway merchant id", func(h *GooglePayHandler) {
			h.Config.AllowedPaymentMethods[0].TokenizationSpecification.Parameters = map[string]string{"gateway": "stripe"}
		}, "gateway-specific parameter"},
		{"direct wrong protocolVersion", func(h *GooglePayHandler) {
			h.Config.AllowedPaymentMethods[0].TokenizationSpecification = &GooglePayTokenizationSpec{
				Type:       GooglePayTokenizationDirect,
				Parameters: map[string]string{"protocolVersion": "ECv1", "publicKey": "abc"},
			}
		}, "ECv2"},
		{"direct missing publicKey", func(h *GooglePayHandler) {
			h.Config.AllowedPaymentMethods[0].TokenizationSpecification = &GooglePayTokenizationSpec{
				Type:       GooglePayTokenizationDirect,
				Parameters: map[string]string{"protocolVersion": "ECv2"},
			}
		}, "publicKey"},
		{"ewallet missing params", func(h *GooglePayHandler) {
			h.Config.AllowedPaymentMethods = []GooglePayPaymentMethod{{
				Type: GooglePayMethodEWallet,
				ProcessingSpecification: &GooglePayProcessingSpec{
					Type:       GooglePayProcessingTouchNGo,
					Parameters: map[string]string{"ewallet_merchant_name": "Shop"},
				},
			}}
		}, "ewallet_merchant_account"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := base()
			tc.mutate(h)
			err := h.Validate()
			if err == nil {
				t.Fatalf("expected validation error containing %q, got nil", tc.want)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %q, want substring %q", err.Error(), tc.want)
			}
		})
	}

	var nilHandler *GooglePayHandler
	if err := nilHandler.Validate(); err == nil {
		t.Fatal("expected error for nil GooglePayHandler.Validate()")
	}
	if _, err := ParseGooglePayHandler(schema.PaymentHandlerEntry{ID: "gp_1", Version: GooglePaySpecVersion}); err == nil {
		t.Fatal("expected error for missing config in ParseGooglePayHandler")
	}
	if _, err := ParseGooglePayHandler(schema.PaymentHandlerEntry{ID: "gp_1", Version: GooglePaySpecVersion, Config: []byte("null")}); err == nil {
		t.Fatal("expected error for null config in ParseGooglePayHandler")
	}
	if _, err := ParseGooglePayHandler(schema.PaymentHandlerEntry{ID: "gp_1", Version: GooglePaySpecVersion, Config: []byte("{bad")}); err == nil {
		t.Fatal("expected error for malformed JSON config in ParseGooglePayHandler")
	}
}
