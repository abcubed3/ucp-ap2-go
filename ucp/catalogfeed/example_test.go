package catalogfeed_test

import (
	"bytes"
	"fmt"
	"slices"

	"github.com/abcubed3/ucp-ap2-go/ucp/catalogfeed"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
)

func ExampleStreamJSONL() {
	items := []*schema.CatalogItem{
		{
			ID:    "sku_espresso",
			SKU:   "COF-ESP-001",
			Title: "Single Origin Espresso",
			Price: schema.Money{Amount: 1850, Currency: "USD"},
		},
	}

	var buf bytes.Buffer
	if err := catalogfeed.WriteJSONL(&buf, true, slices.Values(items)); err != nil {
		panic(err)
	}

	for item, err := range catalogfeed.StreamJSONL(&buf, true) {
		if err != nil {
			panic(err)
		}
		fmt.Printf("%s: %s (%d %s)\n", item.ID, item.Title, item.Price.Amount, item.Price.Currency)
	}
	// Output:
	// sku_espresso: Single Origin Espresso (1850 USD)
}
