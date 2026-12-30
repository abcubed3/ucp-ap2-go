package transport_test

import (
	"slices"
	"testing"

	"ucp.abcubed3.dev/schema"
	"ucp.abcubed3.dev/transport"
)

func TestBuildMerchantProfileExtensionOptions(t *testing.T) {
	t.Parallel()
	one := 1
	prof, err := transport.BuildMerchantProfile(
		"https://merchant.example",
		schema.SpecVersion,
		transport.Handlers{},
		transport.WithProfileRESTEndpoint("https://merchant.example/ucp"),
		transport.WithProfileFulfillment(
			&schema.BusinessFulfillmentConfig{
				MultiDestination:   []schema.FulfillmentMultiDestinationRule{{Method: "shipping"}},
				MethodCombinations: [][]string{{"shipping"}, {"shipping", "pickup"}},
			},
			schema.CapabilityCheckoutID,
			schema.CapabilityCatalogSearchID,
		),
		transport.WithProfileBuyerConsent(),
		transport.WithProfileSplitPayments(&schema.BusinessSplitPaymentsConfig{
			AllowedCombinations: [][]schema.InstrumentGroup{
				{{Types: []string{"card"}, Min: &one, Max: &one}},
			},
		}),
		transport.WithProfilePaymentTerms(),
		transport.WithProfileDiscount(),
		transport.WithProfileLoyalty(),
	)
	if err != nil {
		t.Fatalf("BuildMerchantProfile: %v", err)
	}

	caps := prof.UCP.Capabilities
	fulEntries := caps[schema.FulfillmentExtensionID]
	if len(fulEntries) != 1 {
		t.Fatalf("missing fulfillment capability: %+v", caps)
	}
	fulCfg, err := schema.ParseBusinessFulfillmentConfig(fulEntries[0])
	if err != nil || len(fulCfg.MultiDestination) != 1 || len(fulCfg.MethodCombinations) != 2 {
		t.Fatalf("ParseBusinessFulfillmentConfig = (%+v, %v)", fulCfg, err)
	}
	if !slices.Equal(fulEntries[0].Extends, []string{schema.CapabilityCheckoutID, schema.CapabilityCatalogSearchID}) {
		t.Fatalf("fulfillment extends = %v", fulEntries[0].Extends)
	}

	if !slices.Equal(caps[schema.BuyerConsentExtensionID][0].Extends, []string{schema.CapabilityCartID, schema.CapabilityCheckoutID}) {
		t.Fatalf("buyer_consent extends = %v", caps[schema.BuyerConsentExtensionID][0].Extends)
	}

	splitCfg, err := schema.ParseBusinessSplitPaymentsConfig(caps[schema.SplitPaymentsExtensionID][0])
	if err != nil || len(splitCfg.AllowedCombinations) != 1 {
		t.Fatalf("ParseBusinessSplitPaymentsConfig = (%+v, %v)", splitCfg, err)
	}
	if !slices.Equal(caps[schema.PaymentTermsExtensionID][0].Extends, []string{schema.CapabilityCheckoutID, schema.CapabilityOrderID}) {
		t.Fatalf("payment.terms extends = %v", caps[schema.PaymentTermsExtensionID][0].Extends)
	}
	if !slices.Equal(caps[schema.DiscountExtensionID][0].Extends, []string{schema.CapabilityCartID, schema.CapabilityCheckoutID}) {
		t.Fatalf("discount extends = %v", caps[schema.DiscountExtensionID][0].Extends)
	}
	wantLoyaltyExtends := []string{
		schema.CapabilityCatalogSearchID,
		schema.CapabilityCatalogLookupID,
		schema.CapabilityCartID,
		schema.CapabilityCheckoutID,
	}
	if !slices.Equal(caps[schema.LoyaltyExtensionID][0].Extends, wantLoyaltyExtends) {
		t.Fatalf("loyalty extends = %v, want %v", caps[schema.LoyaltyExtensionID][0].Extends, wantLoyaltyExtends)
	}
}
