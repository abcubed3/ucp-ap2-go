package permalink_test

import (
	"fmt"
	"net/http"

	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/permalink"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
)

func ExampleBuildURL() {
	entry, err := permalink.CapabilityEntry(schema.SpecVersion, "https://shop.merchant.example/cart/permalink")
	if err != nil {
		panic(err)
	}
	prof := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version: schema.SpecVersion,
			Capabilities: map[string][]discovery.CapabilityEntry{
				permalink.CapabilityPermalinkID: {entry},
			},
		},
	}

	u, err := permalink.BuildURL(prof, permalink.PermalinkIntent{
		Items: []schema.LineItemInput{
			{Item: schema.ItemRefInput{ID: "sku_espresso"}, Quantity: 2},
		},
		DiscountCodes: []string{"SAVE10"},
		LocationID:    "loc_nyc",
		UTM:           map[string]string{"utm_source": "agent"},
	})
	if err != nil {
		panic(err)
	}
	fmt.Println(u)

	req, err := http.NewRequest(http.MethodGet, u, nil)
	if err != nil {
		panic(err)
	}
	parsed, err := permalink.ParseRequest(req)
	if err != nil {
		panic(err)
	}
	fmt.Printf("items=%d qty=%d loc=%s\n", len(parsed.Items), parsed.Items[0].Quantity, parsed.LocationID)
	// Output:
	// https://shop.merchant.example/cart/permalink?discount=SAVE10&item=sku_espresso%3A2&location_id=loc_nyc&utm_source=agent
	// items=1 qty=2 loc=loc_nyc
}
