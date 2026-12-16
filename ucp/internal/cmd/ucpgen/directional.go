package main

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"maps"
	"path"
	"slices"
	"strings"

	"github.com/abcubed3/ucp-ap2-go/ucp/internal/schematest"
)

func generateDirectionalTypes(
	bundle *bundleIndex,
	rawSchemas map[string][]byte,
	overlay OverlayConfig,
	resolvedDefs map[string]*defRecord,
) error {
	if len(overlay.DirectionalTypes) == 0 && !bundleHasDirectionalAnnotations(bundle) {
		return nil
	}

	compiledBundle, err := schematest.CompileBundle(rawSchemas)
	if err != nil {
		return fmt.Errorf("compiling bundle for directional resolution: %w", err)
	}

	stemToTypeName := make(map[string]string, len(bundle.docs)*2)
	for _, doc := range bundle.docs {
		name := ""
		if doc.root.Ref != "" {
			if targetName, _, _, err := bundle.resolveRefTarget(doc, doc.root.Ref); err == nil {
				name = targetName
			}
		} else if isObjectSchemaNode(doc.root) {
			name = rootTypeName(doc)
		}
		if name != "" {
			stemToTypeName[doc.stem] = name
			stemToTypeName[strings.ReplaceAll(doc.stem, "/", "_")] = name
		}
	}

	sigByName := make(map[string]string, len(resolvedDefs))
	for name, rec := range resolvedDefs {
		sigByName[name] = structSignature(rec.node)
	}

	// 1. Normalize canonical entity structs that declare ucp_response annotations.
	for _, doc := range bundle.docs {
		entityName, rootNode := docRootEntity(bundle, doc)
		if entityName == "" || rootNode == nil {
			continue
		}
		if !nodeHasDirectionAnnotation(bundle, doc, rootNode, schematest.DirectionResponse) {
			continue
		}
		resolved, err := schematest.ResolveDirectionalSchema(compiledBundle, doc.stem, schematest.DirectionResponse, "")
		if err != nil {
			return fmt.Errorf("resolving response schema for %s (%s): %w", entityName, doc.stem, err)
		}
		if err := importResolvedDirectionalType(
			entityName,
			doc.stem,
			schematest.DirectionResponse,
			resolved,
			stemToTypeName,
			overlay,
			resolvedDefs,
			sigByName,
			true,
		); err != nil {
			return fmt.Errorf("importing response type %s: %w", entityName, err)
		}
	}

	// 2. Auto-derive directional request structs from ucp_request annotations.
	for _, doc := range bundle.docs {
		entityName, rootNode := docRootEntity(bundle, doc)
		if entityName == "" || rootNode == nil {
			continue
		}
		hasReq, ops := collectUCPRequestOps(bundle, doc, rootNode)
		if !hasReq {
			continue
		}
		if len(ops) > 0 {
			for _, op := range ops {
				reqName := deriveDirectionalRequestName(entityName, op)
				if _, exists := resolvedDefs[reqName]; exists {
					continue
				}
				if _, explicit := overlay.DirectionalTypes[reqName]; explicit {
					continue
				}
				resolved, err := schematest.ResolveDirectionalSchema(compiledBundle, doc.stem, schematest.DirectionRequest, op)
				if err != nil {
					return fmt.Errorf("resolving directional request %s (%s op=%s): %w", reqName, doc.stem, op, err)
				}
				if err := importResolvedDirectionalType(
					reqName,
					doc.stem,
					schematest.DirectionRequest,
					resolved,
					stemToTypeName,
					overlay,
					resolvedDefs,
					sigByName,
					false,
				); err != nil {
					return fmt.Errorf("importing directional request %s: %w", reqName, err)
				}
			}
			continue
		}

		reqName := entityName + "Request"
		if _, exists := resolvedDefs[reqName]; exists {
			continue
		}
		if _, explicit := overlay.DirectionalTypes[reqName]; explicit {
			continue
		}
		resolved, err := schematest.ResolveDirectionalSchema(compiledBundle, doc.stem, schematest.DirectionRequest, "")
		if err != nil {
			return fmt.Errorf("resolving directional request %s (%s): %w", reqName, doc.stem, err)
		}
		if err := importResolvedDirectionalType(
			reqName,
			doc.stem,
			schematest.DirectionRequest,
			resolved,
			stemToTypeName,
			overlay,
			resolvedDefs,
			sigByName,
			false,
		); err != nil {
			return fmt.Errorf("importing directional request %s: %w", reqName, err)
		}
	}

	// 3. Process explicit directional_types declared in overlay.json.
	for _, typeName := range slices.Sorted(maps.Keys(overlay.DirectionalTypes)) {
		spec := overlay.DirectionalTypes[typeName]
		if strings.TrimSpace(spec.Source) == "" {
			return fmt.Errorf("directional_types.%s missing source", typeName)
		}
		var dir schematest.Direction
		switch strings.ToLower(strings.TrimSpace(spec.Direction)) {
		case "", "request":
			dir = schematest.DirectionRequest
		case "response":
			dir = schematest.DirectionResponse
		default:
			return fmt.Errorf("directional_types.%s has invalid direction %q", typeName, spec.Direction)
		}
		resolved, err := schematest.ResolveDirectionalSchema(compiledBundle, spec.Source, dir, spec.Operation)
		if err != nil {
			return fmt.Errorf("resolving directional_types.%s (%s): %w", typeName, spec.Source, err)
		}
		ownerStem := strings.TrimSpace(spec.Owner)
		if ownerStem == "" {
			srcDoc, _, _ := strings.Cut(spec.Source, "#")
			ownerStem = schemaStemFromRelPath(strings.TrimPrefix(srcDoc, "./"))
		}
		if err := importResolvedDirectionalType(
			typeName,
			ownerStem,
			dir,
			resolved,
			stemToTypeName,
			overlay,
			resolvedDefs,
			sigByName,
			true,
		); err != nil {
			return fmt.Errorf("importing directional_types.%s: %w", typeName, err)
		}
	}

	return nil
}

func docRootEntity(bundle *bundleIndex, doc *schemaDoc) (string, *schemaNode) {
	if doc == nil || doc.root == nil {
		return "", nil
	}
	if doc.root.Ref != "" {
		name, targetNode, _, err := bundle.resolveRefTarget(doc, doc.root.Ref)
		if err != nil || !isObjectSchemaNode(targetNode) {
			return "", nil
		}
		return name, targetNode
	}
	if isObjectSchemaNode(doc.root) {
		return rootTypeName(doc), doc.root
	}
	return "", nil
}

func bundleHasDirectionalAnnotations(bundle *bundleIndex) bool {
	for _, doc := range bundle.docs {
		if nodeTreeHasRawDirectional(doc.root) {
			return true
		}
		for _, def := range doc.root.Defs {
			if nodeTreeHasRawDirectional(def) {
				return true
			}
		}
	}
	return false
}

func nodeTreeHasRawDirectional(n *schemaNode) bool {
	if n == nil {
		return false
	}
	if len(bytes.TrimSpace(n.UCPRequest)) > 0 || len(bytes.TrimSpace(n.UCPResponse)) > 0 {
		return true
	}
	for _, k := range n.Properties.order {
		if nodeTreeHasRawDirectional(n.Properties.m[k]) {
			return true
		}
	}
	if nodeTreeHasRawDirectional(n.Items) {
		return true
	}
	for _, sub := range n.AllOf {
		if nodeTreeHasRawDirectional(sub) {
			return true
		}
	}
	for _, sub := range n.AnyOf {
		if nodeTreeHasRawDirectional(sub) {
			return true
		}
	}
	for _, sub := range n.OneOf {
		if nodeTreeHasRawDirectional(sub) {
			return true
		}
	}
	return false
}

func nodeHasDirectionAnnotation(bundle *bundleIndex, doc *schemaDoc, root *schemaNode, dir schematest.Direction) bool {
	visited := make(map[*schemaNode]bool)
	var walk func(curDoc *schemaDoc, n *schemaNode) bool
	walk = func(curDoc *schemaDoc, n *schemaNode) bool {
		if n == nil || visited[n] {
			return false
		}
		visited[n] = true
		if dir == schematest.DirectionRequest && len(bytes.TrimSpace(n.UCPRequest)) > 0 {
			return true
		}
		if dir == schematest.DirectionResponse && len(bytes.TrimSpace(n.UCPResponse)) > 0 {
			return true
		}
		if n.Ref != "" {
			if _, target, targetDoc, err := bundle.resolveRefTarget(curDoc, n.Ref); err == nil {
				if walk(targetDoc, target) {
					return true
				}
			}
		}
		for _, k := range n.Properties.order {
			if walk(curDoc, n.Properties.m[k]) {
				return true
			}
		}
		if walk(curDoc, n.Items) {
			return true
		}
		for _, sub := range n.AllOf {
			if walk(curDoc, sub) {
				return true
			}
		}
		for _, sub := range n.AnyOf {
			if walk(curDoc, sub) {
				return true
			}
		}
		for _, sub := range n.OneOf {
			if walk(curDoc, sub) {
				return true
			}
		}
		return false
	}
	return walk(doc, root)
}

func collectUCPRequestOps(bundle *bundleIndex, doc *schemaDoc, root *schemaNode) (bool, []string) {
	visited := make(map[*schemaNode]bool)
	hasReq := false
	opSet := make(map[string]struct{})

	var walk func(curDoc *schemaDoc, n *schemaNode)
	walk = func(curDoc *schemaDoc, n *schemaNode) {
		if n == nil || visited[n] {
			return
		}
		visited[n] = true
		if raw := bytes.TrimSpace(n.UCPRequest); len(raw) > 0 {
			hasReq = true
			if raw[0] == '{' {
				var m map[string]string
				if err := json.Unmarshal(raw, &m); err == nil {
					for k := range m {
						if k != "*" && k != "default" && strings.TrimSpace(k) != "" {
							opSet[strings.TrimSpace(k)] = struct{}{}
						}
					}
				}
			}
		}
		if n.Ref != "" {
			if _, target, targetDoc, err := bundle.resolveRefTarget(curDoc, n.Ref); err == nil {
				walk(targetDoc, target)
			}
		}
		for _, k := range n.Properties.order {
			walk(curDoc, n.Properties.m[k])
		}
		walk(curDoc, n.Items)
		for _, sub := range n.AllOf {
			walk(curDoc, sub)
		}
		for _, sub := range n.AnyOf {
			walk(curDoc, sub)
		}
		for _, sub := range n.OneOf {
			walk(curDoc, sub)
		}
	}

	walk(doc, root)
	return hasReq, slices.Sorted(maps.Keys(opSet))
}

func deriveDirectionalRequestName(entityName, op string) string {
	clean := strings.TrimSpace(op)
	if strings.Contains(clean, "_") {
		return goIdentifier(clean) + "Request"
	}
	return goIdentifier(clean) + entityName + "Request"
}

func importResolvedDirectionalType(
	typeName string,
	ownerStem string,
	dir schematest.Direction,
	resolved *schematest.Schema,
	stemToTypeName map[string]string,
	overlay OverlayConfig,
	resolvedDefs map[string]*defRecord,
	sigByName map[string]string,
	allowOverwrite bool,
) error {
	raw, err := resolved.MarshalRootJSON()
	if err != nil {
		return err
	}
	var root schemaNode
	if err := json.Unmarshal(raw, &root); err != nil {
		return err
	}

	defsMap := root.Defs
	targetRoot := &root
	skipDefKey := ""
	if root.Ref != "" {
		if defKey, ok := strings.CutPrefix(root.Ref, "#/$defs/"); ok {
			unescaped := unescapePointerSegment(defKey)
			if defNode, exists := defsMap[unescaped]; exists {
				targetRoot = defNode
				skipDefKey = unescaped
			}
		}
	}

	synthDoc := &schemaDoc{
		relPath: ownerStem + ".json",
		stem:    ownerStem,
		root: &schemaNode{
			Defs: defsMap,
		},
	}
	synthBundle := &bundleIndex{
		byID: make(map[string]*schemaDoc, 4),
	}
	synthBundle.addDoc(synthDoc)

	suffix := "Request"
	if dir == schematest.DirectionResponse {
		suffix = "Response"
	}

	// Process nested $defs in post-order so child refs are remapped before parent
	// structural comparison against canonical types.
	refRemap := make(map[string]string, len(defsMap))
	if skipDefKey != "" {
		refRemap[skipDefKey] = typeName
	}
	visited := make(map[string]bool, len(defsMap))
	inProgress := make(map[string]bool, len(defsMap))

	var processDef func(defKey string) error
	processDef = func(defKey string) error {
		if visited[defKey] || inProgress[defKey] || defKey == skipDefKey {
			return nil
		}
		subNode, ok := defsMap[defKey]
		if !ok || subNode == nil {
			visited[defKey] = true
			return nil
		}
		if !isObjectSchemaNode(subNode) {
			visited[defKey] = true
			return nil
		}

		inProgress[defKey] = true
		for _, childRef := range collectLocalDefRefs(subNode) {
			if childRef != defKey {
				if err := processDef(childRef); err != nil {
					return err
				}
			}
		}

		flatSub, err := flattenDirectionalNode(synthBundle, synthDoc, subNode, 0)
		if err != nil {
			return err
		}
		baseGoName := resolveDefBaseGoName(defKey, subNode, stemToTypeName, resolvedDefs)
		// Provisional self-ref mapping in case of direct recursion.
		tempRemap := maps.Clone(refRemap)
		tempRemap[defKey] = baseGoName
		remapDirectionalRefs(flatSub, typeName, tempRemap, defsMap)

		subSig := structSignature(flatSub)
		if canonSig, exists := sigByName[baseGoName]; exists && canonSig == subSig {
			refRemap[defKey] = baseGoName
			inProgress[defKey] = false
			visited[defKey] = true
			return nil
		}

		chosen := chooseDirectionalDefName(baseGoName, suffix, subSig, resolvedDefs, sigByName)
		if chosen != baseGoName {
			// Re-remap direct self-references if the chosen name differs from baseGoName.
			fixSelfRef(flatSub, baseGoName, chosen)
		}
		refRemap[defKey] = chosen
		if _, exists := resolvedDefs[chosen]; !exists {
			applyTypeOverlay(chosen, flatSub, overlay)
			resolvedDefs[chosen] = &defRecord{
				name:   chosen,
				node:   flatSub,
				files:  []string{ownerStem},
				rootIn: []string{ownerStem},
			}
			sigByName[chosen] = subSig
		}
		inProgress[defKey] = false
		visited[defKey] = true
		return nil
	}

	for _, defKey := range slices.Sorted(maps.Keys(defsMap)) {
		if err := processDef(defKey); err != nil {
			return err
		}
	}

	flatRoot, err := flattenDirectionalNode(synthBundle, synthDoc, targetRoot, 0)
	if err != nil {
		return err
	}
	remapDirectionalRefs(flatRoot, typeName, refRemap, defsMap)
	applyTypeOverlay(typeName, flatRoot, overlay)

	if _, exists := resolvedDefs[typeName]; exists && !allowOverwrite {
		return nil
	}
	rec := &defRecord{
		name:   typeName,
		node:   flatRoot,
		files:  []string{ownerStem},
		rootIn: []string{ownerStem},
	}
	if prev, exists := resolvedDefs[typeName]; exists && len(prev.files) > 0 {
		rec.files = prev.files
		rec.rootIn = prev.rootIn
	}
	resolvedDefs[typeName] = rec
	sigByName[typeName] = structSignature(flatRoot)
	return nil
}

func resolveDefBaseGoName(defKey string, node *schemaNode, stemToTypeName map[string]string, resolvedDefs map[string]*defRecord) string {
	if _, exists := resolvedDefs[defKey]; exists {
		return defKey
	}
	if node != nil && strings.TrimSpace(node.Title) != "" {
		return goTypeNameFromTitle(node.Title)
	}
	if mapped, ok := stemToTypeName[defKey]; ok {
		return mapped
	}
	base := path.Base(strings.ReplaceAll(defKey, "_", "/"))
	return goIdentifier(base)
}

func chooseDirectionalDefName(baseGoName, suffix, sig string, resolvedDefs map[string]*defRecord, sigByName map[string]string) string {
	if _, exists := resolvedDefs[baseGoName]; !exists {
		return baseGoName
	}
	candidate := baseGoName + suffix
	if existingSig, exists := sigByName[candidate]; !exists || existingSig == sig {
		return candidate
	}
	for i := 2; ; i++ {
		numbered := fmt.Sprintf("%s%d", candidate, i)
		if existingSig, exists := sigByName[numbered]; !exists || existingSig == sig {
			return numbered
		}
	}
}

func flattenDirectionalNode(bundle *bundleIndex, doc *schemaDoc, n *schemaNode, depth int) (*schemaNode, error) {
	if n == nil {
		return nil, nil
	}
	if depth > 32 {
		return nil, fmt.Errorf("directional allOf/$ref composition recursion limit exceeded")
	}
	out := cloneNode(n)
	if len(out.AllOf) == 0 {
		return out, nil
	}

	merged := &schemaNode{
		Title:                out.Title,
		Description:          out.Description,
		Type:                 out.Type,
		AdditionalProperties: out.AdditionalProperties,
		Extensible:           out.Extensible,
		RawJSON:              out.RawJSON,
		GoType:               out.GoType,
		GoPointer:            out.GoPointer,
		Properties:           orderedProps{m: make(map[string]*schemaNode)},
	}
	reqSeen := make(map[string]bool)
	appendBranch := func(branch *schemaNode) error {
		if branch == nil {
			return nil
		}
		if branch.Ref != "" {
			if defKey, ok := strings.CutPrefix(branch.Ref, "#/$defs/"); ok {
				if target, exists := doc.root.Defs[unescapePointerSegment(defKey)]; exists {
					var err error
					branch, err = flattenDirectionalNode(bundle, doc, target, depth+1)
					if err != nil {
						return err
					}
				}
			}
		} else if len(branch.AllOf) > 0 {
			var err error
			branch, err = flattenDirectionalNode(bundle, doc, branch, depth+1)
			if err != nil {
				return err
			}
		}
		if merged.Type.primary() == "" && branch.Type.primary() != "" {
			merged.Type = branch.Type
		}
		for _, r := range branch.Required {
			if !reqSeen[r] {
				reqSeen[r] = true
				merged.Required = append(merged.Required, r)
			}
		}
		for _, propName := range branch.Properties.order {
			prop := cloneNode(branch.Properties.m[propName])
			if _, exists := merged.Properties.m[propName]; !exists {
				merged.Properties.order = append(merged.Properties.order, propName)
			}
			merged.Properties.m[propName] = prop
		}
		return nil
	}
	for _, sub := range out.AllOf {
		if err := appendBranch(sub); err != nil {
			return nil, err
		}
	}
	for _, r := range out.Required {
		if !reqSeen[r] {
			reqSeen[r] = true
			merged.Required = append(merged.Required, r)
		}
	}
	for _, propName := range out.Properties.order {
		prop := cloneNode(out.Properties.m[propName])
		if _, exists := merged.Properties.m[propName]; !exists {
			merged.Properties.order = append(merged.Properties.order, propName)
		}
		merged.Properties.m[propName] = prop
	}
	return merged, nil
}

func collectLocalDefRefs(n *schemaNode) []string {
	var refs []string
	var walk func(cur *schemaNode)
	walk = func(cur *schemaNode) {
		if cur == nil {
			return
		}
		if defKey, ok := strings.CutPrefix(cur.Ref, "#/$defs/"); ok {
			refs = append(refs, unescapePointerSegment(defKey))
		}
		for _, k := range cur.Properties.order {
			walk(cur.Properties.m[k])
		}
		walk(cur.Items)
		for _, sub := range cur.AllOf {
			walk(sub)
		}
		for _, sub := range cur.AnyOf {
			walk(sub)
		}
		for _, sub := range cur.OneOf {
			walk(sub)
		}
	}
	walk(n)
	slices.Sort(refs)
	return slices.Compact(refs)
}

func remapDirectionalRefs(n *schemaNode, rootTypeName string, refRemap map[string]string, defsMap map[string]*schemaNode) {
	if n == nil {
		return
	}
	if n.Ref == "#" {
		n.Ref = "#/$defs/" + rootTypeName
	} else if defKey, ok := strings.CutPrefix(n.Ref, "#/$defs/"); ok {
		unescaped := unescapePointerSegment(defKey)
		if targetName, mapped := refRemap[unescaped]; mapped {
			n.Ref = "#/$defs/" + targetName
		} else if defNode, exists := defsMap[unescaped]; exists && !isObjectSchemaNode(defNode) {
			inlined := cloneNode(defNode)
			remapDirectionalRefs(inlined, rootTypeName, refRemap, defsMap)
			inlined.GoType = cmp.Or(n.GoType, inlined.GoType)
			inlined.GoPointer = n.GoPointer || inlined.GoPointer
			inlined.Description = cmp.Or(n.Description, inlined.Description)
			*n = *inlined
			return
		}
	}
	for _, propName := range n.Properties.order {
		remapDirectionalRefs(n.Properties.m[propName], rootTypeName, refRemap, defsMap)
	}
	if n.Items != nil {
		remapDirectionalRefs(n.Items, rootTypeName, refRemap, defsMap)
	}
	if len(n.AdditionalProperties) > 0 {
		trimmed := bytes.TrimSpace(n.AdditionalProperties)
		if len(trimmed) > 0 && trimmed[0] == '{' {
			var sub schemaNode
			if err := json.Unmarshal(trimmed, &sub); err == nil && (sub.Ref != "" || (sub.Items != nil && sub.Items.Ref != "")) {
				remapDirectionalRefs(&sub, rootTypeName, refRemap, defsMap)
				if b, err := json.Marshal(&sub); err == nil {
					n.AdditionalProperties = b
				}
			}
		}
	}
	for _, sub := range n.AnyOf {
		remapDirectionalRefs(sub, rootTypeName, refRemap, defsMap)
	}
	for _, sub := range n.OneOf {
		remapDirectionalRefs(sub, rootTypeName, refRemap, defsMap)
	}
}

func fixSelfRef(n *schemaNode, oldName, newName string) {
	if n == nil {
		return
	}
	if n.Ref == "#/$defs/"+oldName {
		n.Ref = "#/$defs/" + newName
	}
	for _, k := range n.Properties.order {
		fixSelfRef(n.Properties.m[k], oldName, newName)
	}
	if n.Items != nil {
		fixSelfRef(n.Items, oldName, newName)
	}
	for _, sub := range n.AnyOf {
		fixSelfRef(sub, oldName, newName)
	}
	for _, sub := range n.OneOf {
		fixSelfRef(sub, oldName, newName)
	}
}

func structSignature(n *schemaNode) string {
	if n == nil {
		return ""
	}
	cp := cloneNode(n)
	stripMetadataForSignature(cp)
	b, _ := json.Marshal(cp)
	return string(b)
}

func stripMetadataForSignature(n *schemaNode) {
	if n == nil {
		return
	}
	n.Schema = ""
	n.ID = ""
	n.Title = ""
	n.Description = ""
	n.Defs = nil
	n.UCPRequest = nil
	n.UCPResponse = nil
	n.Extensible = false
	n.RawJSON = false
	n.GoType = ""
	n.GoPointer = false
	slices.Sort(n.Required)
	for _, k := range n.Properties.order {
		stripMetadataForSignature(n.Properties.m[k])
	}
	stripMetadataForSignature(n.Items)
	for _, sub := range n.AllOf {
		stripMetadataForSignature(sub)
	}
	for _, sub := range n.AnyOf {
		stripMetadataForSignature(sub)
	}
	for _, sub := range n.OneOf {
		stripMetadataForSignature(sub)
	}
}
