package legacy_test

import (
	"fmt"

	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema/legacy"
)

func ExampleCodec20260111() {
	codec := legacy.Codec20260111{}
	legacyReq := []byte(`{"currency":"USD","line_items":[{"item_id":"sku_1","title":"Widget","unit_price":1500,"quantity":2}]}`)

	var canonical schema.CreateCheckoutRequest
	if err := codec.DecodeRequest("create_checkout", legacyReq, &canonical); err != nil {
		fmt.Println("decode error:", err)
		return
	}

	fmt.Printf("version=%s item=%s qty=%d\n", codec.Version(), canonical.LineItems[0].Item.ID, canonical.LineItems[0].Quantity)
	// Output:
	// version=2026-01-11 item=sku_1 qty=2
}
