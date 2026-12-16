package payment_test

import (
	"fmt"

	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/payment"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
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
