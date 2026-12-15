package schema_test

import (
	"encoding/json"
	"fmt"

	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
)

func ExampleSpliceTopLevelFields() {
	raw := []byte(`{"id":"chk_1","merchant_custom":{"tier":"vip"}}`)
	spliced, err := schema.SpliceTopLevelFields(raw, map[string]json.RawMessage{
		"ucp": json.RawMessage(`{"version":"2026-08-25"}`),
	})
	if err != nil {
		fmt.Println("splice error:", err)
		return
	}

	env, err := schema.ParseTopLevelEnvelope(spliced)
	if err != nil {
		fmt.Println("parse error:", err)
		return
	}

	fmt.Printf("id=%s custom=%s ucp=%s\n", env["id"], env["merchant_custom"], env["ucp"])
	// Output:
	// id="chk_1" custom={"tier":"vip"} ucp={"version":"2026-08-25"}
}
