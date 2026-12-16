package ucpcheck_test

import (
	"context"
	"fmt"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/ucpcheck"
)

func ExampleNewMerchant() {
	fixedClock := func() time.Time { return time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC) }
	merchant := ucpcheck.NewMerchant("https://merchant.example", fixedClock)

	chk, err := merchant.CreateCheckout(context.Background(), &schema.CreateCheckoutRequest{
		Currency:  "USD",
		LineItems: []schema.LineItemInput{{Item: schema.ItemRefInput{ID: "sku_espresso"}, Quantity: 1}},
	})
	if err != nil {
		fmt.Println("checkout error:", err)
		return
	}

	fmt.Printf("id=%s status=%s currency=%s\n", chk.ID, chk.Status, chk.Currency)
	// Output:
	// id=chk_1 status=ready_for_complete currency=USD
}
