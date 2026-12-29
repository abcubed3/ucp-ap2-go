package payment_test

import (
	"fmt"

	"ucp.abcubed3.dev/discovery"
	"ucp.abcubed3.dev/payment"
	"ucp.abcubed3.dev/schema"
)

func ExampleNegotiatePaymentHandlers() {
	profile := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version: schema.SpecVersion,
			PaymentHandlers: map[string][]schema.PaymentHandlerEntry{
				"com.example.card":       {{ID: "card_1", Version: "1.0"}},
				payment.HandlerGooglePay: {{ID: "gpay_1", Version: "2.0"}},
			},
			MapOrder: map[string][]string{
				"payment_handlers": {payment.HandlerGooglePay, "com.example.card"},
			},
		},
	}

	matched := payment.NegotiatePaymentHandlers(profile, []string{"com.example.card", payment.HandlerGooglePay})
	fmt.Println(matched[0].ID, matched[1].ID)
	// Output: gpay_1 card_1
}
