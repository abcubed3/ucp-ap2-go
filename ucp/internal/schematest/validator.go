// Package schematest implements a pure-Go JSON Schema Draft 2020-12
// validator shared by runtime wire payload validation in [ucp/spec] and
// schema conformance tests in [ucp/schema].
package schematest

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"math/big"
	"net/mail"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/abcubed3/ucp-ap2-go/ucp/internal/jsonpath"
)

// Bundle represents a compiled set of interconnected Draft 2020-12 JSON Schema
// documents indexed by logical name, $id URI, and relative URI paths.
type Bundle struct {
	docs     map[string]*Schema
	byID     map[string]*Schema
	patterns map[string]*regexp.Regexp
}

// Schema represents a compiled JSON Schema Draft 2020-12 document.
type Schema struct {
	name     string
	baseURI  string
	root     map[string]any
	patterns map[string]*regexp.Regexp
	bundle   *Bundle
}

// Compile parses a single Draft 2020-12 JSON Schema document and pre-compiles
// all "pattern" and "patternProperties" regular expressions so runtime
// validation performs no regexp.Compile calls.
func Compile(raw []byte) (*Schema, error) {
	b, err := CompileBundle(map[string][]byte{"": raw})
	if err != nil {
		return nil, err
	}
	return b.docs[""], nil
}

// CompileBundle parses and indexes a multi-document Draft 2020-12 schema bundle
// in memory, pre-compiling all regular expressions and indexing every document
// and embedded resource by $id URI and relative path. No network calls are made.
func CompileBundle(docs map[string][]byte) (*Bundle, error) {
	if len(docs) == 0 {
		return nil, errors.New("schema: bundle contains no documents")
	}
	bundle := &Bundle{
		docs:     make(map[string]*Schema, len(docs)),
		byID:     make(map[string]*Schema, len(docs)*2),
		patterns: make(map[string]*regexp.Regexp),
	}

	for _, name := range slices.Sorted(maps.Keys(docs)) {
		raw := docs[name]
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.UseNumber()
		var doc map[string]any
		if err := dec.Decode(&doc); err != nil {
			return nil, fmt.Errorf("schema: invalid schema JSON: %w", err)
		}
		if doc == nil {
			return nil, errors.New("schema: schema must be a JSON object")
		}
		if err := collectPatterns(doc, bundle.patterns); err != nil {
			return nil, err
		}

		baseURI := ""
		if id, ok := doc["$id"].(string); ok {
			baseURI = normalizeURI(id)
		}
		s := &Schema{
			name:     name,
			baseURI:  baseURI,
			root:     doc,
			patterns: bundle.patterns,
			bundle:   bundle,
		}
		bundle.docs[name] = s

		if baseURI != "" {
			bundle.byID[baseURI] = s
		}
		if name != "" {
			cleanName := path.Clean(strings.TrimPrefix(name, "./"))
			bundle.byID[cleanName] = s
			base := path.Base(cleanName)
			if _, exists := bundle.byID[base]; !exists {
				bundle.byID[base] = s
			}
			switch {
			case strings.HasSuffix(cleanName, ".schema.json"):
				stem := strings.TrimSuffix(cleanName, ".schema.json")
				if _, exists := bundle.byID[stem]; !exists {
					bundle.byID[stem] = s
				}
				bundle.byID["schemas/"+cleanName] = s
			case strings.HasSuffix(cleanName, ".json"):
				stem := strings.TrimSuffix(cleanName, ".json")
				if _, exists := bundle.byID[stem]; !exists {
					bundle.byID[stem] = s
				}
				bundle.byID["schemas/"+cleanName] = s
			default:
				bundle.byID[cleanName+".schema.json"] = s
				bundle.byID[cleanName+".json"] = s
				bundle.byID["schemas/"+cleanName+".schema.json"] = s
				bundle.byID["schemas/"+cleanName+".json"] = s
			}
		}

		// Index embedded sub-schema resources declaring their own $id.
		indexEmbeddedIDs(bundle, s, baseURI, doc, true)
	}

	return bundle, nil
}

// Schema returns the compiled document registered under name.
func (b *Bundle) Schema(name string) (*Schema, bool) {
	if b == nil {
		return nil, false
	}
	s, ok := b.docs[name]
	return s, ok
}

func indexEmbeddedIDs(bundle *Bundle, parent *Schema, baseURI string, node any, isRoot bool) {
	switch typed := node.(type) {
	case map[string]any:
		curBase := baseURI
		if !isRoot {
			if rawID, ok := typed["$id"].(string); ok && strings.TrimSpace(rawID) != "" {
				resolved := resolveURIString(baseURI, rawID)
				if resolved != "" {
					sub := &Schema{
						name:     parent.name,
						baseURI:  resolved,
						root:     typed,
						patterns: bundle.patterns,
						bundle:   bundle,
					}
					bundle.byID[resolved] = sub
					curBase = resolved
				}
			}
		}
		for _, k := range slices.Sorted(maps.Keys(typed)) {
			indexEmbeddedIDs(bundle, parent, curBase, typed[k], false)
		}
	case []any:
		for _, elem := range typed {
			indexEmbeddedIDs(bundle, parent, baseURI, elem, false)
		}
	}
}

func normalizeURI(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	if idx := strings.IndexByte(trimmed, '#'); idx >= 0 {
		trimmed = trimmed[:idx]
	}
	return trimmed
}

func resolveURIString(baseURI, ref string) string {
	ref = normalizeURI(ref)
	if ref == "" {
		return baseURI
	}
	if baseURI == "" {
		return ref
	}
	baseParsed, err := url.Parse(baseURI)
	if err != nil {
		return ref
	}
	refParsed, err := url.Parse(ref)
	if err != nil {
		return ref
	}
	return normalizeURI(baseParsed.ResolveReference(refParsed).String())
}

func collectPatterns(node any, out map[string]*regexp.Regexp) error {
	switch typed := node.(type) {
	case map[string]any:
		if pat, ok := typed["pattern"].(string); ok && pat != "" {
			if _, exists := out[pat]; !exists {
				re, err := regexp.Compile(pat)
				if err != nil {
					return fmt.Errorf("schema: invalid pattern %q: %w", pat, err)
				}
				out[pat] = re
			}
		}
		if patProps, ok := typed["patternProperties"].(map[string]any); ok {
			for _, pat := range slices.Sorted(maps.Keys(patProps)) {
				if _, exists := out[pat]; !exists {
					re, err := regexp.Compile(pat)
					if err != nil {
						return fmt.Errorf("schema: invalid patternProperties key %q: %w", pat, err)
					}
					out[pat] = re
				}
			}
		}
		for _, v := range typed {
			if err := collectPatterns(v, out); err != nil {
				return err
			}
		}
	case []any:
		for _, elem := range typed {
			if err := collectPatterns(elem, out); err != nil {
				return err
			}
		}
	}
	return nil
}

// Validate compiles schemaBytes and validates instanceBytes against the schema root.
func Validate(schemaBytes, instanceBytes []byte) error {
	s, err := Compile(schemaBytes)
	if err != nil {
		return err
	}
	return s.ValidateJSON(instanceBytes)
}

// ValidateJSON validates a JSON payload against the root schema.
func (s *Schema) ValidateJSON(instance []byte) error {
	val, err := decodeJSON(instance)
	if err != nil {
		return err
	}
	_, err = s.validateNode("$", s.root, val, 0)
	return err
}

// ValidateDefJSON validates a JSON payload against #/$defs/<defName>.
func (s *Schema) ValidateDefJSON(defName string, instance []byte) error {
	return s.ValidatePointerJSON("#/$defs/"+defName, instance)
}

// ValidatePointerJSON validates a JSON payload against a JSON pointer fragment
// (such as "#" or "#/$defs/Order") within s.
func (s *Schema) ValidatePointerJSON(pointer string, instance []byte) error {
	val, err := decodeJSON(instance)
	if err != nil {
		return err
	}
	targetSchema, targetNode, err := s.resolveRef(pointer)
	if err != nil {
		return err
	}
	_, err = targetSchema.validateSubschema("$", targetNode, val, 0)
	return err
}

func decodeJSON(raw []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, fmt.Errorf("schema: invalid instance JSON: %w", err)
	}
	if dec.More() {
		return nil, errors.New("schema: trailing JSON data")
	}
	var extra any
	if err := dec.Decode(&extra); err == nil {
		return nil, errors.New("schema: trailing JSON token")
	}
	return v, nil
}

const maxRefDepth = 64

type evalAnnotations struct {
	props map[string]bool
}

func (a *evalAnnotations) markProp(k string) {
	if a.props == nil {
		a.props = make(map[string]bool)
	}
	a.props[k] = true
}

func (a *evalAnnotations) merge(other evalAnnotations) {
	if len(other.props) == 0 {
		return
	}
	if a.props == nil {
		a.props = make(map[string]bool, len(other.props))
	}
	for k := range other.props {
		a.props[k] = true
	}
}

func (s *Schema) validateSubschema(path string, sub any, val any, depth int) (evalAnnotations, error) {
	switch typed := sub.(type) {
	case bool:
		if !typed {
			return evalAnnotations{}, fmt.Errorf("%s: value disallowed by false schema", path)
		}
		return evalAnnotations{}, nil
	case map[string]any:
		return s.validateNode(path, typed, val, depth)
	default:
		return evalAnnotations{}, nil
	}
}

func (s *Schema) validateNode(path string, schema map[string]any, val any, depth int) (evalAnnotations, error) {
	if depth > maxRefDepth {
		return evalAnnotations{}, fmt.Errorf("%s: schema $ref recursion limit exceeded", path)
	}

	var ann evalAnnotations

	if ref, ok := schema["$ref"].(string); ok && ref != "" {
		targetDoc, targetNode, err := s.resolveRef(ref)
		if err != nil {
			return evalAnnotations{}, fmt.Errorf("%s: %w", path, err)
		}
		refAnn, err := targetDoc.validateSubschema(path, targetNode, val, depth+1)
		if err != nil {
			return evalAnnotations{}, err
		}
		ann.merge(refAnn)
	}

	combAnn, err := s.validateCombinators(path, schema, val, depth)
	if err != nil {
		return evalAnnotations{}, err
	}
	ann.merge(combAnn)

	condAnn, err := s.validateConditionals(path, schema, val, depth)
	if err != nil {
		return evalAnnotations{}, err
	}
	ann.merge(condAnn)

	if err := validateConstAndEnum(path, schema, val); err != nil {
		return evalAnnotations{}, err
	}
	if err := validateType(path, schema, val); err != nil {
		return evalAnnotations{}, err
	}

	switch typed := val.(type) {
	case string:
		if err := s.validateString(path, schema, typed); err != nil {
			return evalAnnotations{}, err
		}
	case json.Number:
		if err := validateNumber(path, schema, typed); err != nil {
			return evalAnnotations{}, err
		}
	case []any:
		if err := s.validateArray(path, schema, typed, depth); err != nil {
			return evalAnnotations{}, err
		}
	case map[string]any:
		objAnn, err := s.validateObject(path, schema, typed, depth, &ann)
		if err != nil {
			return evalAnnotations{}, err
		}
		ann.merge(objAnn)
	}
	return ann, nil
}

func (s *Schema) resolveRef(ref string) (*Schema, any, error) {
	docRef, fragment, hasFrag := strings.Cut(ref, "#")

	targetDoc := s
	if docRef != "" {
		resolvedDoc, ok := s.lookupDocument(docRef)
		if !ok {
			return nil, nil, fmt.Errorf("unsupported external $ref %q", ref)
		}
		targetDoc = resolvedDoc
	}

	if !hasFrag || fragment == "" {
		return targetDoc, targetDoc.root, nil
	}
	if !strings.HasPrefix(fragment, "/") {
		return nil, nil, fmt.Errorf("unsupported $ref fragment %q", ref)
	}
	node, err := resolveJSONPointer(targetDoc.root, fragment, ref)
	if err != nil {
		return nil, nil, err
	}
	return targetDoc, node, nil
}

func (s *Schema) lookupDocument(docRef string) (*Schema, bool) {
	if s.bundle == nil {
		return nil, false
	}
	norm := normalizeURI(docRef)
	if target, ok := s.bundle.byID[norm]; ok {
		return target, true
	}
	if s.baseURI != "" {
		resolved := resolveURIString(s.baseURI, norm)
		if target, ok := s.bundle.byID[resolved]; ok {
			return target, true
		}
	}
	if s.name != "" {
		dir := path.Dir(s.name)
		rel := path.Clean(path.Join(dir, norm))
		if target, ok := s.bundle.byID[rel]; ok {
			return target, true
		}
	}
	clean := path.Clean(strings.TrimPrefix(norm, "./"))
	if target, ok := s.bundle.byID[clean]; ok {
		return target, true
	}
	return nil, false
}

func resolveJSONPointer(root map[string]any, fragment, fullRef string) (any, error) {
	parts := strings.Split(fragment[1:], "/")
	var cur any = root
	for _, p := range parts {
		p = strings.ReplaceAll(strings.ReplaceAll(p, "~1", "/"), "~0", "~")
		switch typed := cur.(type) {
		case map[string]any:
			next, exists := typed[p]
			if !exists {
				return nil, fmt.Errorf("missing $ref target %q", fullRef)
			}
			cur = next
		case []any:
			idx, err := strconv.Atoi(p)
			if err != nil || idx < 0 || idx >= len(typed) {
				return nil, fmt.Errorf("missing $ref target %q", fullRef)
			}
			cur = typed[idx]
		default:
			return nil, fmt.Errorf("cannot resolve $ref %q", fullRef)
		}
	}
	switch cur.(type) {
	case map[string]any, bool:
		return cur, nil
	default:
		return nil, fmt.Errorf("$ref %q does not resolve to schema object", fullRef)
	}
}

func (s *Schema) validateCombinators(path string, schema map[string]any, val any, depth int) (evalAnnotations, error) {
	var ann evalAnnotations
	if allOf, ok := schema["allOf"].([]any); ok {
		for _, sub := range allOf {
			if _, isMap := sub.(map[string]any); !isMap {
				if _, isBool := sub.(bool); !isBool {
					continue
				}
			}
			subAnn, err := s.validateSubschema(path, sub, val, depth+1)
			if err != nil {
				return evalAnnotations{}, err
			}
			ann.merge(subAnn)
		}
	}
	if anyOf, ok := schema["anyOf"].([]any); ok {
		matched := false
		for _, sub := range anyOf {
			if _, isMap := sub.(map[string]any); !isMap {
				if _, isBool := sub.(bool); !isBool {
					continue
				}
			}
			if subAnn, err := s.validateSubschema(path, sub, val, depth+1); err == nil {
				matched = true
				ann.merge(subAnn)
			}
		}
		if !matched {
			return evalAnnotations{}, fmt.Errorf("%s: value did not match anyOf schemas", path)
		}
	}
	if oneOf, ok := schema["oneOf"].([]any); ok {
		matches := 0
		var matchedAnn evalAnnotations
		for _, sub := range oneOf {
			if _, isMap := sub.(map[string]any); !isMap {
				if _, isBool := sub.(bool); !isBool {
					continue
				}
			}
			if subAnn, err := s.validateSubschema(path, sub, val, depth+1); err == nil {
				matches++
				matchedAnn = subAnn
			}
		}
		if matches != 1 {
			return evalAnnotations{}, fmt.Errorf("%s: value matched %d oneOf schemas, want 1", path, matches)
		}
		ann.merge(matchedAnn)
	}
	if notRaw, exists := schema["not"]; exists {
		if _, isMap := notRaw.(map[string]any); isMap {
			if _, err := s.validateSubschema(path, notRaw, val, depth+1); err == nil {
				return evalAnnotations{}, fmt.Errorf("%s: value matched disallowed 'not' schema", path)
			}
		} else if b, isBool := notRaw.(bool); isBool {
			if b {
				return evalAnnotations{}, fmt.Errorf("%s: value matched disallowed 'not' schema", path)
			}
		}
	}
	return ann, nil
}

func (s *Schema) validateConditionals(path string, schema map[string]any, val any, depth int) (evalAnnotations, error) {
	ifRaw, hasIf := schema["if"]
	if !hasIf {
		return evalAnnotations{}, nil
	}
	var ann evalAnnotations
	ifAnn, ifErr := s.validateSubschema(path, ifRaw, val, depth+1)
	if ifErr == nil {
		ann.merge(ifAnn)
		if thenRaw, hasThen := schema["then"]; hasThen {
			thenAnn, err := s.validateSubschema(path, thenRaw, val, depth+1)
			if err != nil {
				return evalAnnotations{}, err
			}
			ann.merge(thenAnn)
		}
	} else {
		if elseRaw, hasElse := schema["else"]; hasElse {
			elseAnn, err := s.validateSubschema(path, elseRaw, val, depth+1)
			if err != nil {
				return evalAnnotations{}, err
			}
			ann.merge(elseAnn)
		}
	}
	return ann, nil
}

func validateConstAndEnum(path string, schema map[string]any, val any) error {
	if cVal, ok := schema["const"]; ok {
		if !jsonEqual(cVal, val) {
			return fmt.Errorf("%s: value does not match const", path)
		}
	}
	if enumList, ok := schema["enum"].([]any); ok {
		for _, cand := range enumList {
			if jsonEqual(cand, val) {
				return nil
			}
		}
		return fmt.Errorf("%s: value %v not in enum", path, val)
	}
	return nil
}

func validateType(path string, schema map[string]any, val any) error {
	rawType, exists := schema["type"]
	if !exists {
		return nil
	}
	var allowed []string
	switch t := rawType.(type) {
	case string:
		allowed = []string{t}
	case []any:
		for _, elem := range t {
			if s, ok := elem.(string); ok {
				allowed = append(allowed, s)
			}
		}
	}
	for _, want := range allowed {
		if matchesType(want, val) {
			return nil
		}
	}
	return fmt.Errorf("%s: type mismatch, got %T, want %v", path, val, allowed)
}

func matchesType(want string, val any) bool {
	switch want {
	case "null":
		return val == nil
	case "boolean":
		_, ok := val.(bool)
		return ok
	case "string":
		_, ok := val.(string)
		return ok
	case "array":
		_, ok := val.([]any)
		return ok
	case "object":
		_, ok := val.(map[string]any)
		return ok
	case "number":
		_, ok := val.(json.Number)
		return ok
	case "integer":
		num, ok := val.(json.Number)
		if !ok {
			return false
		}
		if _, err := strconv.ParseInt(num.String(), 10, 64); err == nil {
			return true
		}
		f, err := num.Float64()
		return err == nil && !math.IsNaN(f) && !math.IsInf(f, 0) && math.Trunc(f) == f
	default:
		return false
	}
}

func (s *Schema) validateString(path string, schema map[string]any, val string) error {
	runeLen := utf8.RuneCountInString(val)
	if minLen, ok := toInt(schema["minLength"]); ok && runeLen < minLen {
		return fmt.Errorf("%s: string length %d < minLength %d", path, runeLen, minLen)
	}
	if maxLen, ok := toInt(schema["maxLength"]); ok && runeLen > maxLen {
		return fmt.Errorf("%s: string length %d > maxLength %d", path, runeLen, maxLen)
	}
	if pat, ok := schema["pattern"].(string); ok && pat != "" {
		re, exists := s.patterns[pat]
		if !exists {
			return fmt.Errorf("%s: uncompiled schema pattern %q", path, pat)
		}
		if !re.MatchString(val) {
			return fmt.Errorf("%s: string %q does not match pattern %q", path, val, pat)
		}
	}
	if formatName, ok := schema["format"].(string); ok {
		if err := validateFormat(path, formatName, val); err != nil {
			return err
		}
	}
	return nil
}

func validateFormat(path, formatName, val string) error {
	switch formatName {
	case "uri":
		u, err := url.Parse(val)
		if err != nil || u.Scheme == "" {
			return fmt.Errorf("%s: invalid uri %q", path, val)
		}
	case "uri-reference":
		if strings.ContainsAny(val, " \t\r\n<>\"{}|\\^`") {
			return fmt.Errorf("%s: invalid uri-reference %q", path, val)
		}
		if _, err := url.Parse(val); err != nil {
			return fmt.Errorf("%s: invalid uri-reference %q", path, val)
		}
	case "email":
		if _, err := mail.ParseAddress(val); err != nil {
			return fmt.Errorf("%s: invalid email %q", path, val)
		}
	case "date-time":
		if _, err := time.Parse(time.RFC3339, val); err != nil {
			return fmt.Errorf("%s: invalid date-time %q", path, val)
		}
	case "date":
		if len(val) != 10 {
			return fmt.Errorf("%s: invalid date %q", path, val)
		}
		if _, err := time.Parse("2006-01-02", val); err != nil {
			return fmt.Errorf("%s: invalid date %q", path, val)
		}
	case "uuid":
		if !isValidUUID(val) {
			return fmt.Errorf("%s: invalid uuid %q", path, val)
		}
	case "jsonpath":
		if err := jsonpath.Validate(val); err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
	}
	return nil
}

func isValidUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := range 36 {
		c := s[i]
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		default:
			if (c < '0' || c > '9') && (c < 'a' || c > 'f') && (c < 'A' || c > 'F') {
				return false
			}
		}
	}
	return true
}

func validateNumber(path string, schema map[string]any, num json.Number) error {
	val, err := num.Float64()
	if err != nil {
		return fmt.Errorf("%s: invalid number %q", path, num.String())
	}
	if minVal, ok := toFloat(schema["minimum"]); ok && val < minVal {
		return fmt.Errorf("%s: %v < minimum %v", path, val, minVal)
	}
	if maxVal, ok := toFloat(schema["maximum"]); ok && val > maxVal {
		return fmt.Errorf("%s: %v > maximum %v", path, val, maxVal)
	}
	if exMin, ok := toFloat(schema["exclusiveMinimum"]); ok && val <= exMin {
		return fmt.Errorf("%s: %v <= exclusiveMinimum %v", path, val, exMin)
	}
	if exMax, ok := toFloat(schema["exclusiveMaximum"]); ok && val >= exMax {
		return fmt.Errorf("%s: %v >= exclusiveMaximum %v", path, val, exMax)
	}
	if multRaw, exists := schema["multipleOf"]; exists {
		multNum, ok := multRaw.(json.Number)
		if ok {
			valRat, ok1 := new(big.Rat).SetString(num.String())
			multRat, ok2 := new(big.Rat).SetString(multNum.String())
			if !ok1 || !ok2 || multRat.Sign() <= 0 {
				return fmt.Errorf("%s: invalid multipleOf %q", path, multNum.String())
			}
			quot := new(big.Rat).Quo(valRat, multRat)
			if !quot.IsInt() {
				return fmt.Errorf("%s: %s is not a multipleOf %s", path, num.String(), multNum.String())
			}
		}
	}
	return nil
}

func (s *Schema) validateArray(path string, schema map[string]any, arr []any, depth int) error {
	if minItems, ok := toInt(schema["minItems"]); ok && len(arr) < minItems {
		return fmt.Errorf("%s: array length %d < minItems %d", path, len(arr), minItems)
	}
	if maxItems, ok := toInt(schema["maxItems"]); ok && len(arr) > maxItems {
		return fmt.Errorf("%s: array length %d > maxItems %d", path, len(arr), maxItems)
	}
	if unique, ok := schema["uniqueItems"].(bool); ok && unique {
		for i := range arr {
			for j := i + 1; j < len(arr); j++ {
				if jsonEqual(arr[i], arr[j]) {
					return fmt.Errorf("%s: duplicate array items at indices %d and %d", path, i, j)
				}
			}
		}
	}

	prefixCount := 0
	if prefixItems, ok := schema["prefixItems"].([]any); ok {
		prefixCount = len(prefixItems)
		for i := 0; i < len(prefixItems) && i < len(arr); i++ {
			elemPath := fmt.Sprintf("%s[%d]", path, i)
			if _, err := s.validateSubschema(elemPath, prefixItems[i], arr[i], depth+1); err != nil {
				return err
			}
		}
	}

	if itemSchema, exists := schema["items"]; exists {
		for i := prefixCount; i < len(arr); i++ {
			elemPath := fmt.Sprintf("%s[%d]", path, i)
			if _, err := s.validateSubschema(elemPath, itemSchema, arr[i], depth+1); err != nil {
				return err
			}
		}
	}

	if containsSchema, exists := schema["contains"]; exists {
		matches := 0
		for i, elem := range arr {
			elemPath := fmt.Sprintf("%s[%d]", path, i)
			if _, err := s.validateSubschema(elemPath, containsSchema, elem, depth+1); err == nil {
				matches++
			}
		}
		minContains := 1
		if mc, ok := toInt(schema["minContains"]); ok {
			minContains = mc
		}
		if matches < minContains {
			return fmt.Errorf("%s: array contains %d matching item(s), want at least %d", path, matches, minContains)
		}
		if maxContains, ok := toInt(schema["maxContains"]); ok && matches > maxContains {
			return fmt.Errorf("%s: array contains %d matching item(s), want at most %d", path, matches, maxContains)
		}
	}
	return nil
}

func (s *Schema) validateObject(path string, schema map[string]any, obj map[string]any, depth int, priorAnn *evalAnnotations) (evalAnnotations, error) {
	var localAnn evalAnnotations

	if reqList, ok := schema["required"].([]any); ok {
		for _, r := range reqList {
			reqKey, ok := r.(string)
			if !ok {
				continue
			}
			if _, exists := obj[reqKey]; !exists {
				return evalAnnotations{}, fmt.Errorf("%s: missing required property %q", path, reqKey)
			}
		}
	}

	if depReq, ok := schema["dependentRequired"].(map[string]any); ok {
		for _, trigger := range slices.Sorted(maps.Keys(depReq)) {
			if _, present := obj[trigger]; !present {
				continue
			}
			reqs, ok := depReq[trigger].([]any)
			if !ok {
				continue
			}
			for _, r := range reqs {
				reqKey, ok := r.(string)
				if !ok {
					continue
				}
				if _, exists := obj[reqKey]; !exists {
					return evalAnnotations{}, fmt.Errorf("%s: property %q requires dependent property %q", path, trigger, reqKey)
				}
			}
		}
	}

	props, _ := schema["properties"].(map[string]any)
	patProps, _ := schema["patternProperties"].(map[string]any)
	var sortedPatKeys []string
	if len(patProps) > 0 {
		sortedPatKeys = slices.Sorted(maps.Keys(patProps))
	}

	for _, k := range slices.Sorted(maps.Keys(obj)) {
		v := obj[k]
		propPath := path + "." + k
		matched := false

		if props != nil {
			if pSchema, exists := props[k]; exists {
				matched = true
				if _, err := s.validateSubschema(propPath, pSchema, v, depth+1); err != nil {
					return evalAnnotations{}, err
				}
				localAnn.markProp(k)
			}
		}

		for _, pat := range sortedPatKeys {
			re, exists := s.patterns[pat]
			if !exists {
				return evalAnnotations{}, fmt.Errorf("%s: uncompiled patternProperties regex %q", path, pat)
			}
			if re.MatchString(k) {
				matched = true
				if _, err := s.validateSubschema(propPath, patProps[pat], v, depth+1); err != nil {
					return evalAnnotations{}, err
				}
				localAnn.markProp(k)
			}
		}

		if !matched {
			if addProp, exists := schema["additionalProperties"]; exists {
				switch ap := addProp.(type) {
				case bool:
					if !ap {
						return evalAnnotations{}, fmt.Errorf("%s: unexpected additional property %q", path, k)
					}
					localAnn.markProp(k)
				case map[string]any:
					if _, err := s.validateNode(propPath, ap, v, depth+1); err != nil {
						return evalAnnotations{}, err
					}
					localAnn.markProp(k)
				}
			}
		}
	}

	if uneval, exists := schema["unevaluatedProperties"]; exists {
		for _, k := range slices.Sorted(maps.Keys(obj)) {
			if priorAnn.props[k] || localAnn.props[k] {
				continue
			}
			propPath := path + "." + k
			switch ue := uneval.(type) {
			case bool:
				if !ue {
					return evalAnnotations{}, fmt.Errorf("%s: unexpected unevaluated property %q", path, k)
				}
				localAnn.markProp(k)
			case map[string]any:
				if _, err := s.validateNode(propPath, ue, obj[k], depth+1); err != nil {
					return evalAnnotations{}, err
				}
				localAnn.markProp(k)
			}
		}
	}

	return localAnn, nil
}

func toInt(v any) (int, bool) {
	num, ok := v.(json.Number)
	if !ok {
		return 0, false
	}
	n, err := strconv.Atoi(num.String())
	if err != nil {
		return 0, false
	}
	return n, true
}

func toFloat(v any) (float64, bool) {
	num, ok := v.(json.Number)
	if !ok {
		return 0, false
	}
	f, err := num.Float64()
	if err != nil {
		return 0, false
	}
	return f, true
}

func jsonEqual(a, b any) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	switch va := a.(type) {
	case bool:
		vb, ok := b.(bool)
		return ok && va == vb
	case string:
		vb, ok := b.(string)
		return ok && va == vb
	case json.Number:
		vb, ok := b.(json.Number)
		if !ok {
			return false
		}
		ra, ok1 := new(big.Rat).SetString(va.String())
		rb, ok2 := new(big.Rat).SetString(vb.String())
		if ok1 && ok2 {
			return ra.Cmp(rb) == 0
		}
		fa, err1 := va.Float64()
		fb, err2 := vb.Float64()
		return err1 == nil && err2 == nil && fa == fb
	case []any:
		vb, ok := b.([]any)
		if !ok || len(va) != len(vb) {
			return false
		}
		for i := range va {
			if !jsonEqual(va[i], vb[i]) {
				return false
			}
		}
		return true
	case map[string]any:
		vb, ok := b.(map[string]any)
		if !ok || len(va) != len(vb) {
			return false
		}
		for k, elemA := range va {
			elemB, exists := vb[k]
			if !exists || !jsonEqual(elemA, elemB) {
				return false
			}
		}
		return true
	default:
		ba, err1 := json.Marshal(a)
		bb, err2 := json.Marshal(b)
		return err1 == nil && err2 == nil && bytes.Equal(ba, bb)
	}
}
