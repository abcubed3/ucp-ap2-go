package spec

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"path"
	"slices"
	"strings"
)

// DefaultShoppingServiceName is the canonical service directory name for UCP
// shopping MCP OpenRPC definitions (services/shopping/mcp.openrpc.json).
const DefaultShoppingServiceName = "shopping"

// DefaultCommonServiceName is the canonical service directory name for UCP
// common MCP OpenRPC definitions (services/common/mcp.openrpc.json).
const DefaultCommonServiceName = "common"

// OpenRPCTool represents a single MCP tool definition parsed from a versioned
// UCP OpenRPC service manifest (services/<service>/mcp.openrpc.json).
type OpenRPCTool struct {
	Name        string          `json:"name"`
	Summary     string          `json:"summary,omitempty"`
	Description string          `json:"description,omitempty"`
	InputSchema json.RawMessage `json:"inputSchema"`
}

type openRPCDocument struct {
	OpenRPC    string             `json:"openrpc"`
	Info       openRPCInfo        `json:"info"`
	Methods    []openRPCMethod    `json:"methods"`
	Components *openRPCComponents `json:"components,omitempty"`
}

type openRPCInfo struct {
	Title       string `json:"title"`
	Version     string `json:"version"`
	Description string `json:"description,omitempty"`
}

type openRPCMethod struct {
	Name        string         `json:"name"`
	Summary     string         `json:"summary,omitempty"`
	Description string         `json:"description,omitempty"`
	Params      []openRPCParam `json:"params,omitempty"`
}

type openRPCParam struct {
	Ref         string          `json:"$ref,omitempty"`
	Name        string          `json:"name,omitempty"`
	Description string          `json:"description,omitempty"`
	Required    bool            `json:"required,omitempty"`
	Schema      json.RawMessage `json:"schema,omitempty"`
}

type openRPCComponents struct {
	ContentDescriptors map[string]openRPCParam    `json:"contentDescriptors,omitempty"`
	Schemas            map[string]json.RawMessage `json:"schemas,omitempty"`
}

type mcpToolInputSchema struct {
	Type       string                     `json:"type"`
	Properties map[string]json.RawMessage `json:"properties,omitempty"`
	Required   []string                   `json:"required,omitempty"`
}

// OpenRPCTools returns the MCP tool definitions parsed from the OpenRPC
// specification registered for (version, service), such as
// ("2026-08-25", "shopping").
func (r *Registry) OpenRPCTools(version, service string) ([]OpenRPCTool, error) {
	b, err := r.lookupBundle(version)
	if err != nil {
		return nil, err
	}
	svcKey := normalizeOpenRPCServiceKey(service)
	if svcKey == "" {
		return nil, fmt.Errorf("spec: empty service name for OpenRPC lookup in version %q", version)
	}
	tools, ok := b.openRPCTools[svcKey]
	if !ok {
		if short, trimmed := strings.CutPrefix(svcKey, "dev.ucp."); trimmed && short != "" {
			tools, ok = b.openRPCTools[short]
		}
	}
	if !ok {
		return nil, fmt.Errorf("spec: no OpenRPC tools registered for version %q service %q", version, service)
	}
	return cloneOpenRPCTools(tools), nil
}

func cloneOpenRPCTools(src []OpenRPCTool) []OpenRPCTool {
	if len(src) == 0 {
		return nil
	}
	out := make([]OpenRPCTool, len(src))
	for i, t := range src {
		out[i] = OpenRPCTool{
			Name:        t.Name,
			Summary:     t.Summary,
			Description: t.Description,
			InputSchema: bytes.Clone(t.InputSchema),
		}
	}
	return out
}

func normalizeOpenRPCServiceKey(service string) string {
	clean := path.Clean(strings.TrimSpace(service))
	clean = strings.TrimPrefix(clean, "./")
	clean = strings.TrimPrefix(clean, "services/")
	clean = strings.TrimSuffix(clean, "/mcp.openrpc.json")
	clean = strings.Trim(clean, "/")
	if clean == "." {
		return ""
	}
	return clean
}

func parseBundleOpenRPCTools(version string, services map[string][]byte) (map[string][]OpenRPCTool, error) {
	if len(services) == 0 {
		return nil, nil
	}
	out := make(map[string][]OpenRPCTool)
	for _, relPath := range slices.Sorted(maps.Keys(services)) {
		clean := path.Clean(strings.TrimPrefix(strings.TrimSpace(relPath), "./"))
		clean = strings.TrimPrefix(clean, "services/")
		if !strings.HasSuffix(clean, ".openrpc.json") {
			continue
		}
		dir := path.Dir(clean)
		if dir == "." || dir == "" {
			return nil, fmt.Errorf("spec: %s OpenRPC file %q must be nested under a service directory", version, relPath)
		}
		if _, dup := out[dir]; dup {
			return nil, fmt.Errorf("spec: %s duplicate OpenRPC manifest for service directory %q", version, dir)
		}
		tools, err := parseOpenRPCDocument(version, clean, services[relPath])
		if err != nil {
			return nil, err
		}
		out[dir] = tools
	}
	if len(out) == 0 {
		return nil, nil
	}
	return out, nil
}

func parseOpenRPCDocument(version, relPath string, raw []byte) ([]OpenRPCTool, error) {
	var doc openRPCDocument
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("spec: parsing %s services/%s: %w", version, relPath, err)
	}
	if strings.TrimSpace(doc.OpenRPC) == "" {
		return nil, fmt.Errorf("spec: %s services/%s missing openrpc version field", version, relPath)
	}
	if len(doc.Methods) == 0 {
		return nil, fmt.Errorf("spec: %s services/%s contains no methods", version, relPath)
	}

	seenMethods := make(map[string]struct{}, len(doc.Methods))
	tools := make([]OpenRPCTool, 0, len(doc.Methods))
	for i, m := range doc.Methods {
		name := strings.TrimSpace(m.Name)
		if name == "" {
			return nil, fmt.Errorf("spec: %s services/%s method[%d] missing name", version, relPath, i)
		}
		if _, dup := seenMethods[name]; dup {
			return nil, fmt.Errorf("spec: %s services/%s duplicate method %q", version, relPath, name)
		}
		seenMethods[name] = struct{}{}

		inputSchema, err := buildMethodInputSchema(m, doc.Components)
		if err != nil {
			return nil, fmt.Errorf("spec: %s services/%s method %q: %w", version, relPath, name, err)
		}
		tools = append(tools, OpenRPCTool{
			Name:        name,
			Summary:     strings.TrimSpace(m.Summary),
			Description: cmp.Or(strings.TrimSpace(m.Description), strings.TrimSpace(m.Summary)),
			InputSchema: inputSchema,
		})
	}
	return tools, nil
}

func buildMethodInputSchema(m openRPCMethod, comps *openRPCComponents) (json.RawMessage, error) {
	props := make(map[string]json.RawMessage, len(m.Params))
	var required []string
	seenParams := make(map[string]struct{}, len(m.Params))

	const (
		maxOpenRPCRefDepth = 64
		maxOpenRPCNodes    = 10000
		maxOpenRPCBytes    = 2 << 20
	)
	budget := &openRPCBudget{
		maxDepth: maxOpenRPCRefDepth,
		maxNodes: maxOpenRPCNodes,
		parsed:   make(map[string]any),
	}
	for i, p := range m.Params {
		resolved, err := resolveOpenRPCParam(p, comps, nil, 0)
		if err != nil {
			return nil, fmt.Errorf("param[%d]: %w", i, err)
		}
		paramName := strings.TrimSpace(resolved.Name)
		if paramName == "" {
			return nil, fmt.Errorf("param[%d] missing name", i)
		}
		if _, dup := seenParams[paramName]; dup {
			return nil, fmt.Errorf("duplicate param %q", paramName)
		}
		seenParams[paramName] = struct{}{}

		schemaBytes := bytes.TrimSpace(resolved.Schema)
		if len(schemaBytes) == 0 {
			schemaBytes = []byte(`{}`)
		}
		inlined, err := inlineOpenRPCSchemaRefs(schemaBytes, comps, nil, budget)
		if err != nil {
			return nil, fmt.Errorf("param %q schema: %w", paramName, err)
		}
		budget.bytes += len(inlined)
		if budget.bytes > maxOpenRPCBytes {
			return nil, fmt.Errorf("param %q schema: expanded OpenRPC schema exceeds %d bytes", paramName, maxOpenRPCBytes)
		}
		props[paramName] = inlined
		if resolved.Required {
			required = append(required, paramName)
		}
	}

	schemaObj := mcpToolInputSchema{
		Type:       "object",
		Properties: props,
		Required:   required,
	}
	encoded, err := json.Marshal(schemaObj)
	if err != nil {
		return nil, fmt.Errorf("marshaling inputSchema: %w", err)
	}
	return encoded, nil
}

type openRPCBudget struct {
	maxDepth int
	maxNodes int
	nodes    int
	bytes    int
	parsed   map[string]any
}

func resolveOpenRPCParam(p openRPCParam, comps *openRPCComponents, visited map[string]bool, depth int) (openRPCParam, error) {
	if p.Ref == "" {
		return p, nil
	}
	if depth > 64 {
		return openRPCParam{}, errors.New("contentDescriptor $ref recursion limit exceeded")
	}
	const prefix = "#/components/contentDescriptors/"
	refName, ok := strings.CutPrefix(p.Ref, prefix)
	if !ok || refName == "" {
		return openRPCParam{}, fmt.Errorf("unsupported contentDescriptor $ref %q", p.Ref)
	}
	if visited[refName] {
		return openRPCParam{}, fmt.Errorf("cyclic contentDescriptor $ref %q", p.Ref)
	}
	if comps == nil || len(comps.ContentDescriptors) == 0 {
		return openRPCParam{}, fmt.Errorf("missing components.contentDescriptors for $ref %q", p.Ref)
	}
	target, exists := comps.ContentDescriptors[refName]
	if !exists {
		return openRPCParam{}, fmt.Errorf("unresolved contentDescriptor $ref %q", p.Ref)
	}
	nextVisited := maps.Clone(visited)
	if nextVisited == nil {
		nextVisited = make(map[string]bool, 1)
	}
	nextVisited[refName] = true
	return resolveOpenRPCParam(target, comps, nextVisited, depth+1)
}

func inlineOpenRPCSchemaRefs(raw []byte, comps *openRPCComponents, visited map[string]bool, budget *openRPCBudget) (json.RawMessage, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, errors.New("empty schema")
	}
	var node any
	if err := json.Unmarshal(trimmed, &node); err != nil {
		return nil, fmt.Errorf("invalid schema JSON: %w", err)
	}
	resolved, err := resolveSchemaNode(node, comps, visited, budget, 0)
	if err != nil {
		return nil, err
	}
	out, err := json.Marshal(resolved)
	if err != nil {
		return nil, fmt.Errorf("marshaling resolved schema: %w", err)
	}
	return out, nil
}

func resolveSchemaNode(node any, comps *openRPCComponents, visited map[string]bool, budget *openRPCBudget, depth int) (any, error) {
	if budget != nil {
		if depth > budget.maxDepth {
			return nil, errors.New("OpenRPC schema $ref depth limit exceeded")
		}
		budget.nodes++
		if budget.nodes > budget.maxNodes {
			return nil, errors.New("OpenRPC schema expansion node limit exceeded")
		}
	}
	switch v := node.(type) {
	case map[string]any:
		if refStr, ok := v["$ref"].(string); ok && refStr != "" {
			const prefix = "#/components/schemas/"
			schemaName, isLocal := strings.CutPrefix(refStr, prefix)
			if !isLocal || schemaName == "" {
				return nil, fmt.Errorf("unsupported schema $ref %q", refStr)
			}
			if visited[schemaName] {
				return nil, fmt.Errorf("cyclic schema $ref %q", refStr)
			}
			if comps == nil || len(comps.Schemas) == 0 {
				return nil, fmt.Errorf("missing components.schemas for $ref %q", refStr)
			}
			targetRaw, exists := comps.Schemas[schemaName]
			if !exists {
				return nil, fmt.Errorf("unresolved schema $ref %q", refStr)
			}
			var targetNode any
			if budget != nil {
				if cached, ok := budget.parsed[schemaName]; ok {
					targetNode = cached
				}
			}
			if targetNode == nil {
				if err := json.Unmarshal(targetRaw, &targetNode); err != nil {
					return nil, fmt.Errorf("invalid referenced schema %q: %w", schemaName, err)
				}
				if budget != nil {
					budget.parsed[schemaName] = targetNode
				}
			}
			nextVisited := maps.Clone(visited)
			if nextVisited == nil {
				nextVisited = make(map[string]bool, 1)
			}
			nextVisited[schemaName] = true
			resolvedTarget, err := resolveSchemaNode(targetNode, comps, nextVisited, budget, depth+1)
			if err != nil {
				return nil, err
			}
			// Merge any sibling keywords (e.g., description) onto the resolved target object.
			if len(v) > 1 {
				if targetObj, ok := resolvedTarget.(map[string]any); ok {
					merged := maps.Clone(targetObj)
					for k, sv := range v {
						if k == "$ref" {
							continue
						}
						resolvedSibling, err := resolveSchemaNode(sv, comps, visited, budget, depth+1)
						if err != nil {
							return nil, err
						}
						merged[k] = resolvedSibling
					}
					return merged, nil
				}
			}
			return resolvedTarget, nil
		}

		out := make(map[string]any, len(v))
		for k, val := range v {
			resolvedVal, err := resolveSchemaNode(val, comps, visited, budget, depth+1)
			if err != nil {
				return nil, err
			}
			out[k] = resolvedVal
		}
		return out, nil

	case []any:
		out := make([]any, len(v))
		for i, item := range v {
			resolvedItem, err := resolveSchemaNode(item, comps, visited, budget, depth+1)
			if err != nil {
				return nil, err
			}
			out[i] = resolvedItem
		}
		return out, nil

	default:
		return node, nil
	}
}
