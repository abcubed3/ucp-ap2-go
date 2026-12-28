package schematest

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"
)

// Direction selects which UCP directional schema annotations to resolve.
type Direction string

const (
	// DirectionRequest resolves "ucp_request" directional annotations.
	DirectionRequest Direction = "request"
	// DirectionResponse resolves "ucp_response" directional annotations.
	DirectionResponse Direction = "response"
)

func (d Direction) annotationKeyword() (string, error) {
	switch d {
	case DirectionRequest:
		return "ucp_request", nil
	case DirectionResponse:
		return "ucp_response", nil
	default:
		return "", fmt.Errorf("schema: unsupported direction %q", d)
	}
}

type visibility string

const (
	visibilityInherit  visibility = ""
	visibilityOmit     visibility = "omit"
	visibilityRequired visibility = "required"
	visibilityOptional visibility = "optional"
)

// LookupSchema resolves a logical schema name, relative path, or $id URI in b.
func (b *Bundle) LookupSchema(ref string) (*Schema, bool) {
	if b == nil {
		return nil, false
	}
	trimmed := strings.TrimSpace(ref)
	if trimmed == "" {
		return nil, false
	}
	if s, ok := b.docs[trimmed]; ok {
		return s, true
	}
	norm := normalizeURI(trimmed)
	if s, ok := b.byID[norm]; ok {
		return s, true
	}
	clean := path.Clean(strings.TrimPrefix(norm, "./"))
	if s, ok := b.byID[clean]; ok {
		return s, true
	}
	return nil, false
}

// MarshalRootJSON marshals the compiled root schema AST into JSON bytes.
func (s *Schema) MarshalRootJSON() ([]byte, error) {
	if s == nil || s.root == nil {
		return nil, errors.New("schema: nil schema")
	}
	return json.Marshal(s.root)
}

// ResolveDirectionalSchema resolves ucp_request or ucp_response directional
// annotations starting from rootRef within bundle, returning a self-contained
// compiled *Schema without mutating bundle or recompiling bundled regexes.
func ResolveDirectionalSchema(bundle *Bundle, rootRef string, direction Direction, op string) (*Schema, error) {
	if bundle == nil {
		return nil, errors.New("schema: nil bundle")
	}
	keyword, err := direction.annotationKeyword()
	if err != nil {
		return nil, err
	}
	trimmedRef := strings.TrimSpace(rootRef)
	if trimmedRef == "" {
		return nil, errors.New("schema: rootRef is required")
	}

	targetDoc, targetNode, targetPtr, err := bundle.resolveBundleRef(trimmedRef)
	if err != nil {
		return nil, err
	}

	r := newDirectionalResolver(bundle, direction, keyword, op)
	rootKey := refMemoKey{
		docKey:    targetDoc.canonicalKey(),
		pointer:   targetPtr,
		direction: direction,
		op:        op,
	}
	r.memo[rootKey] = "#"

	transformed, err := r.transformSubschema(targetDoc, targetNode)
	if err != nil {
		return nil, err
	}
	return r.finishSchema(trimmedRef, transformed)
}

// ComposeDirectionalSchema composes a synthetic Draft 2020-12 root schema
// {"allOf": [{"$ref": ref0}, ...]} over refs within bundle and resolves
// directional annotations for (direction, op).
func ComposeDirectionalSchema(bundle *Bundle, refs []string, direction Direction, op string) (*Schema, error) {
	if len(refs) == 0 {
		return nil, errors.New("schema: at least one schema reference is required for composition")
	}
	if len(refs) == 1 {
		return ResolveDirectionalSchema(bundle, refs[0], direction, op)
	}
	branches := make([]any, 0, len(refs))
	for _, ref := range refs {
		trimmed := strings.TrimSpace(ref)
		if trimmed == "" {
			return nil, errors.New("schema: empty schema reference in composition")
		}
		branches = append(branches, map[string]any{"$ref": trimmed})
	}
	return ResolveDirectionalRoot(bundle, map[string]any{"allOf": branches}, direction, op)
}

// ResolveDirectionalRoot resolves directional annotations on a synthetic root
// schema map (such as a composed allOf wrapper) against bundle without mutating
// bundle or root.
func ResolveDirectionalRoot(bundle *Bundle, root map[string]any, direction Direction, op string) (*Schema, error) {
	if bundle == nil {
		return nil, errors.New("schema: nil bundle")
	}
	if root == nil {
		return nil, errors.New("schema: nil root schema")
	}
	keyword, err := direction.annotationKeyword()
	if err != nil {
		return nil, err
	}

	r := newDirectionalResolver(bundle, direction, keyword, op)
	transformed, err := r.transformSubschema(nil, root)
	if err != nil {
		return nil, err
	}
	return r.finishSchema("", transformed)
}

func (b *Bundle) resolveBundleRef(ref string) (*Schema, any, string, error) {
	docRef, fragment, hasFrag := strings.Cut(ref, "#")
	if docRef == "" {
		return nil, nil, "", fmt.Errorf("schema: bundle ref %q missing document identifier", ref)
	}
	targetDoc, ok := b.LookupSchema(docRef)
	if !ok {
		return nil, nil, "", fmt.Errorf("schema: unknown schema %q", docRef)
	}
	if !hasFrag || fragment == "" {
		return targetDoc, targetDoc.root, "", nil
	}
	if !strings.HasPrefix(fragment, "/") {
		return nil, nil, "", fmt.Errorf("schema: unsupported $ref fragment %q", ref)
	}
	node, err := resolveJSONPointer(targetDoc.root, fragment, ref)
	if err != nil {
		return nil, nil, "", err
	}
	return targetDoc, node, fragment, nil
}

func (s *Schema) canonicalKey() string {
	if s == nil {
		return ""
	}
	if s.baseURI != "" {
		return s.baseURI
	}
	if s.name != "" {
		return s.name
	}
	return fmt.Sprintf("%p", s)
}

type refMemoKey struct {
	docKey    string
	pointer   string
	direction Direction
	op        string
}

type directionalResolver struct {
	bundle    *Bundle
	direction Direction
	keyword   string
	op        string
	memo      map[refMemoKey]string
	defs      map[string]any
	usedDefs  map[string]bool
	patterns  map[string]*regexp.Regexp
}

func newDirectionalResolver(bundle *Bundle, direction Direction, keyword, op string) *directionalResolver {
	return &directionalResolver{
		bundle:    bundle,
		direction: direction,
		keyword:   keyword,
		op:        strings.TrimSpace(op),
		memo:      make(map[refMemoKey]string),
		defs:      make(map[string]any),
		usedDefs:  make(map[string]bool),
	}
}

func (r *directionalResolver) finishSchema(name string, transformed any) (*Schema, error) {
	var rootMap map[string]any
	switch typed := transformed.(type) {
	case map[string]any:
		rootMap = typed
	case bool:
		rootMap = map[string]any{"allOf": []any{typed}}
	default:
		return nil, fmt.Errorf("schema: unexpected resolved root type %T", transformed)
	}

	if len(r.defs) > 0 {
		rootMap["$defs"] = r.defs
	}

	patterns := r.patterns
	if patterns == nil {
		patterns = r.bundle.patterns
	}
	s := &Schema{
		name:     name,
		root:     rootMap,
		patterns: patterns,
	}
	s.finalize()
	return s, nil
}

func (r *directionalResolver) resolveRefFrom(curDoc *Schema, ref string) (*Schema, any, string, error) {
	if curDoc == nil {
		return r.bundle.resolveBundleRef(ref)
	}
	docRef, fragment, hasFrag := strings.Cut(ref, "#")
	targetDoc := curDoc
	if docRef != "" {
		resolvedDoc, ok := curDoc.lookupDocument(docRef)
		if !ok {
			if fallback, ok2 := r.bundle.LookupSchema(docRef); ok2 {
				resolvedDoc = fallback
			} else {
				return nil, nil, "", fmt.Errorf("schema: unsupported external $ref %q", ref)
			}
		}
		targetDoc = resolvedDoc
	}
	if !hasFrag || fragment == "" {
		return targetDoc, targetDoc.root, "", nil
	}
	if !strings.HasPrefix(fragment, "/") {
		return nil, nil, "", fmt.Errorf("schema: unsupported $ref fragment %q", ref)
	}
	node, err := resolveJSONPointer(targetDoc.root, fragment, ref)
	if err != nil {
		return nil, nil, "", err
	}
	return targetDoc, node, fragment, nil
}

func (r *directionalResolver) resolveDefRef(curDoc *Schema, ref string) (string, error) {
	targetDoc, targetNode, targetPtr, err := r.resolveRefFrom(curDoc, ref)
	if err != nil {
		return "", err
	}

	key := refMemoKey{
		docKey:    targetDoc.canonicalKey(),
		pointer:   targetPtr,
		direction: r.direction,
		op:        r.op,
	}
	if existing, ok := r.memo[key]; ok {
		return existing, nil
	}

	defName := r.allocateDefName(targetDoc, targetPtr)
	defRef := "#/$defs/" + escapeJSONPointerToken(defName)
	r.memo[key] = defRef

	transformed, err := r.transformSubschema(targetDoc, targetNode)
	if err != nil {
		return "", err
	}
	r.defs[defName] = transformed
	return defRef, nil
}

func (r *directionalResolver) allocateDefName(doc *Schema, pointer string) string {
	base := ""
	if pointer != "" {
		parts := strings.Split(strings.TrimPrefix(pointer, "/"), "/")
		last := parts[len(parts)-1]
		base = unescapeJSONPointerToken(last)
	}
	if base == "" && doc != nil {
		if doc.name != "" {
			clean := path.Clean(strings.TrimPrefix(doc.name, "./"))
			clean = strings.TrimSuffix(clean, ".schema.json")
			clean = strings.TrimSuffix(clean, ".json")
			base = strings.ReplaceAll(clean, "/", "_")
		} else if doc.baseURI != "" {
			clean := path.Base(doc.baseURI)
			clean = strings.TrimSuffix(clean, ".schema.json")
			clean = strings.TrimSuffix(clean, ".json")
			base = clean
		}
	}
	if base == "" {
		base = "Def"
	}
	candidate := base
	for i := 2; r.usedDefs[candidate]; i++ {
		candidate = fmt.Sprintf("%s_%d", base, i)
	}
	r.usedDefs[candidate] = true
	return candidate
}

func escapeJSONPointerToken(tok string) string {
	tok = strings.ReplaceAll(tok, "~", "~0")
	tok = strings.ReplaceAll(tok, "/", "~1")
	return tok
}

func unescapeJSONPointerToken(tok string) string {
	tok = strings.ReplaceAll(tok, "~1", "/")
	tok = strings.ReplaceAll(tok, "~0", "~")
	return tok
}

func (r *directionalResolver) ensurePattern(pat string) error {
	if pat == "" {
		return nil
	}
	if _, ok := r.bundle.patterns[pat]; ok {
		return nil
	}
	if r.patterns == nil {
		r.patterns = maps.Clone(r.bundle.patterns)
		if r.patterns == nil {
			r.patterns = make(map[string]*regexp.Regexp)
		}
	}
	if _, ok := r.patterns[pat]; ok {
		return nil
	}
	re, err := regexp.Compile(pat)
	if err != nil {
		return fmt.Errorf("schema: invalid pattern %q: %w", pat, err)
	}
	r.patterns[pat] = re
	return nil
}

func (r *directionalResolver) transformSubschema(doc *Schema, node any) (any, error) {
	switch typed := node.(type) {
	case bool:
		return typed, nil
	case map[string]any:
		return r.transformObjectNode(doc, typed)
	default:
		return cloneJSONValue(node), nil
	}
}

func (r *directionalResolver) transformObjectNode(doc *Schema, node map[string]any) (map[string]any, error) {
	if rawAnn, exists := node[r.keyword]; exists {
		if _, err := parseVisibility(r.keyword, rawAnn, r.op); err != nil {
			return nil, err
		}
	}

	out := make(map[string]any, len(node))
	hasPropsOrReq := false

	for _, k := range slices.Sorted(maps.Keys(node)) {
		if strings.HasPrefix(k, "ucp_") {
			continue
		}
		v := node[k]
		switch k {
		case "$defs", "definitions", "$id":
			// Reachable definitions are emitted into the resolved root $defs.
			continue
		case "$ref":
			refStr, ok := v.(string)
			if !ok || strings.TrimSpace(refStr) == "" {
				out[k] = cloneJSONValue(v)
				continue
			}
			resolvedRef, err := r.resolveDefRef(doc, refStr)
			if err != nil {
				return nil, err
			}
			out[k] = resolvedRef
		case "properties", "required", "dependentRequired":
			hasPropsOrReq = true
		case "items", "additionalProperties", "unevaluatedProperties", "contains", "not", "if", "then", "else", "propertyNames", "unevaluatedItems":
			sub, err := r.transformSubschema(doc, v)
			if err != nil {
				return nil, err
			}
			out[k] = sub
		case "allOf", "anyOf", "oneOf", "prefixItems":
			arr, ok := v.([]any)
			if !ok {
				out[k] = cloneJSONValue(v)
				continue
			}
			cloned := make([]any, len(arr))
			for i, elem := range arr {
				sub, err := r.transformSubschema(doc, elem)
				if err != nil {
					return nil, err
				}
				cloned[i] = sub
			}
			out[k] = cloned
		case "patternProperties", "dependentSchemas":
			subMap, ok := v.(map[string]any)
			if !ok {
				out[k] = cloneJSONValue(v)
				continue
			}
			cloned := make(map[string]any, len(subMap))
			for _, pat := range slices.Sorted(maps.Keys(subMap)) {
				if k == "patternProperties" {
					if err := r.ensurePattern(pat); err != nil {
						return nil, err
					}
				}
				sub, err := r.transformSubschema(doc, subMap[pat])
				if err != nil {
					return nil, err
				}
				cloned[pat] = sub
			}
			out[k] = cloned
		case "pattern":
			if pat, ok := v.(string); ok {
				if err := r.ensurePattern(pat); err != nil {
					return nil, err
				}
			}
			out[k] = cloneJSONValue(v)
		default:
			out[k] = cloneJSONValue(v)
		}
	}

	if hasPropsOrReq {
		if err := r.transformPropertiesAndRequired(doc, node, out); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func (r *directionalResolver) transformPropertiesAndRequired(doc *Schema, node, out map[string]any) error {
	var reqOrder []string
	reqSet := make(map[string]bool)
	if rawReq, ok := node["required"].([]any); ok {
		for _, item := range rawReq {
			reqName, ok := item.(string)
			if !ok || reqSet[reqName] {
				continue
			}
			reqSet[reqName] = true
			reqOrder = append(reqOrder, reqName)
		}
	}

	omitted := make(map[string]bool)
	if rawProps, ok := node["properties"].(map[string]any); ok {
		newProps := make(map[string]any, len(rawProps))
		for _, propName := range slices.Sorted(maps.Keys(rawProps)) {
			propNode := rawProps[propName]
			vis, err := r.peekPropertyVisibility(doc, propNode)
			if err != nil {
				return fmt.Errorf("schema: property %q: %w", propName, err)
			}
			switch vis {
			case visibilityOmit:
				omitted[propName] = true
				delete(reqSet, propName)
				continue
			case visibilityRequired:
				if !reqSet[propName] {
					reqSet[propName] = true
					reqOrder = append(reqOrder, propName)
				}
			case visibilityOptional:
				delete(reqSet, propName)
			case visibilityInherit:
			}
			transformedProp, err := r.transformSubschema(doc, propNode)
			if err != nil {
				return err
			}
			newProps[propName] = transformedProp
		}
		out["properties"] = newProps
	}

	if len(reqOrder) > 0 {
		finalReq := make([]any, 0, len(reqOrder))
		for _, name := range reqOrder {
			if reqSet[name] && !omitted[name] {
				finalReq = append(finalReq, name)
			}
		}
		if len(finalReq) > 0 {
			out["required"] = finalReq
		}
	}

	if depRaw, ok := node["dependentRequired"].(map[string]any); ok {
		newDep := make(map[string]any, len(depRaw))
		for _, trigger := range slices.Sorted(maps.Keys(depRaw)) {
			if omitted[trigger] {
				continue
			}
			reqs, ok := depRaw[trigger].([]any)
			if !ok {
				newDep[trigger] = cloneJSONValue(depRaw[trigger])
				continue
			}
			filtered := make([]any, 0, len(reqs))
			for _, item := range reqs {
				if name, isStr := item.(string); isStr && omitted[name] {
					continue
				}
				filtered = append(filtered, cloneJSONValue(item))
			}
			if len(filtered) > 0 {
				newDep[trigger] = filtered
			}
		}
		if len(newDep) > 0 {
			out["dependentRequired"] = newDep
		}
	}

	if len(omitted) > 0 {
		if ap, isBool := out["additionalProperties"].(bool); !isBool || ap {
			keys := slices.Sorted(maps.Keys(omitted))
			var forbid map[string]any
			if len(keys) == 1 {
				forbid = map[string]any{"required": []any{keys[0]}}
			} else {
				anyBranches := make([]any, len(keys))
				for i, k := range keys {
					anyBranches[i] = map[string]any{"required": []any{k}}
				}
				forbid = map[string]any{"anyOf": anyBranches}
			}
			if out["not"] == nil {
				out["not"] = forbid
			} else {
				existingAllOf, _ := out["allOf"].([]any)
				out["allOf"] = append(existingAllOf, map[string]any{"not": forbid})
			}
		}
	}

	return nil
}

func (r *directionalResolver) peekPropertyVisibility(doc *Schema, propNode any) (visibility, error) {
	propMap, ok := propNode.(map[string]any)
	if !ok {
		return visibilityInherit, nil
	}
	if raw, exists := propMap[r.keyword]; exists {
		return parseVisibility(r.keyword, raw, r.op)
	}

	curDoc := doc
	curMap := propMap
	var visited map[string]bool
	for range maxRefDepth {
		refStr, ok := curMap["$ref"].(string)
		if !ok || strings.TrimSpace(refStr) == "" {
			return visibilityInherit, nil
		}
		nextDoc, nextNode, nextPtr, err := r.resolveRefFrom(curDoc, refStr)
		if err != nil {
			// Surface actual $ref error during full node transformation.
			return visibilityInherit, nil
		}
		if visited == nil {
			visited = make(map[string]bool, 4)
		}
		visitKey := nextDoc.canonicalKey() + "#" + nextPtr
		if visited[visitKey] {
			return visibilityInherit, nil
		}
		visited[visitKey] = true

		nextMap, ok := nextNode.(map[string]any)
		if !ok {
			return visibilityInherit, nil
		}
		if raw, exists := nextMap[r.keyword]; exists {
			return parseVisibility(r.keyword, raw, r.op)
		}
		curDoc = nextDoc
		curMap = nextMap
	}
	return visibilityInherit, nil
}

func parseVisibility(keyword string, raw any, op string) (visibility, error) {
	if raw == nil {
		return visibilityInherit, nil
	}
	switch typed := raw.(type) {
	case string:
		return parseVisibilityString(keyword, typed)
	case map[string]any:
		// Validate every operation entry eagerly so malformed annotations fail closed.
		parsed := make(map[string]visibility, len(typed))
		for _, k := range slices.Sorted(maps.Keys(typed)) {
			valStr, ok := typed[k].(string)
			if !ok {
				return "", fmt.Errorf("schema: invalid %s map value for %q: expected string, got %T", keyword, k, typed[k])
			}
			v, err := parseVisibilityString(keyword, valStr)
			if err != nil {
				return "", err
			}
			parsed[k] = v
		}
		if op != "" {
			if v, ok := parsed[op]; ok {
				return v, nil
			}
			if verb, _, hasUnderscore := strings.Cut(op, "_"); hasUnderscore {
				if v, ok := parsed[verb]; ok {
					return v, nil
				}
			}
		}
		if v, ok := parsed["*"]; ok {
			return v, nil
		}
		if v, ok := parsed["default"]; ok {
			return v, nil
		}
		return visibilityInherit, nil
	default:
		return "", fmt.Errorf("schema: invalid %s annotation type %T", keyword, raw)
	}
}

func parseVisibilityString(keyword, raw string) (visibility, error) {
	switch visibility(strings.TrimSpace(raw)) {
	case visibilityOmit:
		return visibilityOmit, nil
	case visibilityRequired:
		return visibilityRequired, nil
	case visibilityOptional:
		return visibilityOptional, nil
	default:
		return "", fmt.Errorf("schema: invalid %s visibility %q", keyword, raw)
	}
}

func cloneJSONValue(v any) any {
	switch typed := v.(type) {
	case map[string]any:
		cp := make(map[string]any, len(typed))
		for k, elem := range typed {
			cp[k] = cloneJSONValue(elem)
		}
		return cp
	case []any:
		cp := make([]any, len(typed))
		for i, elem := range typed {
			cp[i] = cloneJSONValue(elem)
		}
		return cp
	default:
		return typed
	}
}
