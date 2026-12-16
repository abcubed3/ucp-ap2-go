package spec_test

import (
	"encoding/json"
	"slices"
	"testing"

	"github.com/abcubed3/ucp-ap2-go/ucp/spec"
)

func TestDefaultRegistryOpenRPCToolsShopping(t *testing.T) {
	t.Parallel()

	reg := spec.DefaultRegistry()
	tools, err := reg.OpenRPCTools(spec.BuiltinVersion20260825, spec.DefaultShoppingServiceName)
	if err != nil {
		t.Fatalf("OpenRPCTools(2026-08-25, shopping): %v", err)
	}

	wantNames := []string{
		"search_catalog",
		"lookup_catalog",
		"get_product",
		"lookup_catalog_item",
		"search_locations",
		"lookup_location",
		"create_cart",
		"get_cart",
		"update_cart",
		"cancel_cart",
		"create_checkout",
		"get_checkout",
		"update_checkout",
		"complete_checkout",
		"cancel_checkout",
		"get_order",
		"update_order",
		"cancel_order",
	}
	gotNames := make([]string, len(tools))
	for i, tool := range tools {
		gotNames[i] = tool.Name
		if tool.Description == "" {
			t.Fatalf("tool %q has empty description", tool.Name)
		}
		var schemaObj struct {
			Type       string                     `json:"type"`
			Properties map[string]json.RawMessage `json:"properties"`
			Required   []string                   `json:"required"`
		}
		if err := json.Unmarshal(tool.InputSchema, &schemaObj); err != nil {
			t.Fatalf("tool %q invalid inputSchema JSON: %v", tool.Name, err)
		}
		if schemaObj.Type != "object" {
			t.Fatalf("tool %q inputSchema.type = %q, want object", tool.Name, schemaObj.Type)
		}
		rawMeta, hasMeta := schemaObj.Properties["meta"]
		if !hasMeta {
			t.Fatalf("tool %q inputSchema missing meta property: %s", tool.Name, tool.InputSchema)
		}
		var metaSchema struct {
			Type       string                     `json:"type"`
			Properties map[string]json.RawMessage `json:"properties"`
		}
		if err := json.Unmarshal(rawMeta, &metaSchema); err != nil {
			t.Fatalf("tool %q invalid meta schema: %v", tool.Name, err)
		}
		if _, ok := metaSchema.Properties["ucp-agent"]; !ok {
			t.Fatalf("tool %q meta schema missing ucp-agent property: %s", tool.Name, rawMeta)
		}
		if _, ok := metaSchema.Properties["idempotency-key"]; !ok {
			t.Fatalf("tool %q meta schema missing idempotency-key property: %s", tool.Name, rawMeta)
		}
	}
	if !slices.Equal(gotNames, wantNames) {
		t.Fatalf("OpenRPCTools names = %v, want %v", gotNames, wantNames)
	}

	// Verify dev.ucp.shopping alias and defensive cloning.
	aliasTools, err := reg.OpenRPCTools(spec.BuiltinVersion20260825, "dev.ucp.shopping")
	if err != nil || len(aliasTools) != len(tools) {
		t.Fatalf("OpenRPCTools(dev.ucp.shopping) = (%d, %v), want %d", len(aliasTools), err, len(tools))
	}
	tools[0].InputSchema[0] = 'X'
	fresh, err := reg.OpenRPCTools(spec.BuiltinVersion20260825, "shopping")
	if err != nil || fresh[0].InputSchema[0] != '{' {
		t.Fatalf("OpenRPCTools did not clone InputSchema defensively: %q (err=%v)", string(fresh[0].InputSchema[:1]), err)
	}

	// Unknown version / service / empty service errors.
	if _, err := reg.OpenRPCTools("2099-01-01", "shopping"); err == nil {
		t.Fatal("expected error for unknown version")
	}
	if _, err := reg.OpenRPCTools(spec.BuiltinVersion20260825, "unknown_service"); err == nil {
		t.Fatal("expected error for unknown service")
	}
	if _, err := reg.OpenRPCTools(spec.BuiltinVersion20260825, ""); err == nil {
		t.Fatal("expected error for empty service")
	}
}

func TestDefaultRegistryOpenRPCToolsCommon(t *testing.T) {
	t.Parallel()

	reg := spec.DefaultRegistry()
	tools, err := reg.OpenRPCTools(spec.BuiltinVersion20260825, spec.DefaultCommonServiceName)
	if err != nil {
		t.Fatalf("OpenRPCTools(2026-08-25, common): %v", err)
	}
	wantNames := []string{
		"search_locations",
		"lookup_location",
		"lookup_locations",
		"ask",
	}
	gotNames := make([]string, len(tools))
	for i, tool := range tools {
		gotNames[i] = tool.Name
	}
	if !slices.Equal(gotNames, wantNames) {
		t.Fatalf("OpenRPCTools(common) names = %v, want %v", gotNames, wantNames)
	}
	aliasTools, err := reg.OpenRPCTools(spec.BuiltinVersion20260825, "dev.ucp.common")
	if err != nil || len(aliasTools) != len(tools) {
		t.Fatalf("OpenRPCTools(dev.ucp.common) = (%d, %v), want %d", len(aliasTools), err, len(tools))
	}
}

func TestOpenRPCParserValidationErrors(t *testing.T) {
	t.Parallel()

	minimalSchema := map[string][]byte{
		"ping": []byte(`{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object"}`),
	}
	cases := []struct {
		name    string
		relPath string
		doc     string
	}{
		{
			name:    "invalid_json",
			relPath: "shopping/mcp.openrpc.json",
			doc:     `{bad`,
		},
		{
			name:    "missing_openrpc_version",
			relPath: "shopping/mcp.openrpc.json",
			doc:     `{"methods":[{"name":"ping"}]}`,
		},
		{
			name:    "no_methods",
			relPath: "shopping/mcp.openrpc.json",
			doc:     `{"openrpc":"1.3.2","methods":[]}`,
		},
		{
			name:    "duplicate_method",
			relPath: "shopping/mcp.openrpc.json",
			doc:     `{"openrpc":"1.3.2","methods":[{"name":"ping"},{"name":"ping"}]}`,
		},
		{
			name:    "unresolved_content_descriptor",
			relPath: "shopping/mcp.openrpc.json",
			doc:     `{"openrpc":"1.3.2","methods":[{"name":"ping","params":[{"$ref":"#/components/contentDescriptors/Missing"}]}]}`,
		},
		{
			name:    "cyclic_schema_ref",
			relPath: "shopping/mcp.openrpc.json",
			doc:     `{"openrpc":"1.3.2","methods":[{"name":"ping","params":[{"name":"a","schema":{"$ref":"#/components/schemas/A"}}]}],"components":{"schemas":{"A":{"$ref":"#/components/schemas/B"},"B":{"$ref":"#/components/schemas/A"}}}}`,
		},
		{
			name:    "top_level_file_without_service_dir",
			relPath: "mcp.openrpc.json",
			doc:     `{"openrpc":"1.3.2","methods":[{"name":"ping"}]}`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			reg := spec.NewRegistry()
			err := reg.Register(spec.Bundle{
				Version:  "2026-08-25",
				Schemas:  minimalSchema,
				Services: map[string][]byte{tc.relPath: []byte(tc.doc)},
			})
			if err == nil {
				t.Fatalf("Register(%s) succeeded, want error", tc.name)
			}
		})
	}
}
