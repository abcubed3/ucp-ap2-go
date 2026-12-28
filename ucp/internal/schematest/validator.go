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

type resolvedRefTarget struct {
	doc  *Schema
	node any
}

// Schema represents a compiled JSON Schema Draft 2020-12 document.
type Schema struct {
	name                string
	baseURI             string
	root                map[string]any
	patterns            map[string]*regexp.Regexp
	bundle              *Bundle
	resolvedRefs        map[string]resolvedRefTarget
	hasUnevaluatedProps bool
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

	uniqueSchemas := make(map[*Schema]struct{}, len(bundle.docs)+len(bundle.byID))
	bundleHasUneval := false
	for _, s := range bundle.docs {
		uniqueSchemas[s] = struct{}{}
		if !bundleHasUneval && containsUnevaluatedProperties(s.root) {
			bundleHasUneval = true
		}
	}
	for _, s := range bundle.byID {
		if _, seen := uniqueSchemas[s]; !seen {
			uniqueSchemas[s] = struct{}{}
			if !bundleHasUneval && containsUnevaluatedProperties(s.root) {
				bundleHasUneval = true
			}
		}
	}
	for s := range uniqueSchemas {
		s.hasUnevaluatedProps = bundleHasUneval
		s.preResolveRefs()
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
	var ps pathStack
	_, err = s.validateNode(&ps, s.root, val, 0, false)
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
	var targetSchema *Schema
	var targetNode any
	if target, ok := s.resolvedRefs[pointer]; ok {
		targetSchema, targetNode = target.doc, target.node
	} else {
		targetSchema, targetNode, err = s.resolveRef(pointer)
		if err != nil {
			return err
		}
	}
	var ps pathStack
	_, err = targetSchema.validateSubschema(&ps, targetNode, val, 0, false)
	return err
}

func (s *Schema) finalize() {
	s.hasUnevaluatedProps = containsUnevaluatedProperties(s.root)
	s.preResolveRefs()
}

func (s *Schema) preResolveRefs() {
	var refs map[string]resolvedRefTarget
	var walk func(node any)
	walk = func(node any) {
		switch typed := node.(type) {
		case map[string]any:
			if ref, ok := typed["$ref"].(string); ok && ref != "" {
				if _, exists := refs[ref]; !exists {
					if targetDoc, targetNode, err := s.resolveRef(ref); err == nil {
						if refs == nil {
							refs = make(map[string]resolvedRefTarget)
						}
						refs[ref] = resolvedRefTarget{doc: targetDoc, node: targetNode}
					}
				}
			}
			for _, v := range typed {
				walk(v)
			}
		case []any:
			for _, elem := range typed {
				walk(elem)
			}
		}
	}
	walk(s.root)
	s.resolvedRefs = refs
}

func containsUnevaluatedProperties(node any) bool {
	switch typed := node.(type) {
	case map[string]any:
		if _, exists := typed["unevaluatedProperties"]; exists {
			return true
		}
		for _, v := range typed {
			if containsUnevaluatedProperties(v) {
				return true
			}
		}
	case []any:
		for _, elem := range typed {
			if containsUnevaluatedProperties(elem) {
				return true
			}
		}
	}
	return false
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

type pathSegment struct {
	key   string
	index int
}

type pathStack struct {
	buf [32]pathSegment
	n   int
	ext []pathSegment
}

func (p *pathStack) pushKey(k string) {
	seg := pathSegment{key: k, index: -1}
	if p.n < len(p.buf) {
		p.buf[p.n] = seg
	} else {
		p.ext = append(p.ext, seg)
	}
	p.n++
}

func (p *pathStack) pushIndex(i int) {
	seg := pathSegment{index: i}
	if p.n < len(p.buf) {
		p.buf[p.n] = seg
	} else {
		p.ext = append(p.ext, seg)
	}
	p.n++
}

func (p *pathStack) pop() {
	p.n--
	if p.n >= len(p.buf) {
		p.ext = p.ext[:len(p.ext)-1]
	}
}

func (p *pathStack) format() string {
	if p == nil || p.n == 0 {
		return "$"
	}
	var b strings.Builder
	b.WriteByte('$')
	fixed := min(p.n, len(p.buf))
	for i := range fixed {
		writePathSegment(&b, p.buf[i])
	}
	for _, seg := range p.ext {
		writePathSegment(&b, seg)
	}
	return b.String()
}

func writePathSegment(b *strings.Builder, seg pathSegment) {
	if seg.index >= 0 {
		b.WriteByte('[')
		b.WriteString(strconv.Itoa(seg.index))
		b.WriteByte(']')
		return
	}
	b.WriteByte('.')
	b.WriteString(seg.key)
}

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

func (s *Schema) validateSubschema(path *pathStack, sub any, val any, depth int, collectAnnotations bool) (evalAnnotations, error) {
	return s.validateSubschemaMode(path, sub, val, depth, collectAnnotations, false)
}

func (s *Schema) validateSubschemaMode(path *pathStack, sub any, val any, depth int, collectAnnotations, deterministic bool) (evalAnnotations, error) {
	switch typed := sub.(type) {
	case bool:
		if !typed {
			return evalAnnotations{}, fmt.Errorf("%s: value disallowed by false schema", path.format())
		}
		return evalAnnotations{}, nil
	case map[string]any:
		return s.validateNodeMode(path, typed, val, depth, collectAnnotations, deterministic)
	default:
		return evalAnnotations{}, nil
	}
}

func (s *Schema) validateNode(path *pathStack, schema map[string]any, val any, depth int, collectAnnotations bool) (evalAnnotations, error) {
	return s.validateNodeMode(path, schema, val, depth, collectAnnotations, false)
}

func (s *Schema) validateNodeMode(path *pathStack, schema map[string]any, val any, depth int, collectAnnotations, deterministic bool) (evalAnnotations, error) {
	if depth > maxRefDepth {
		return evalAnnotations{}, fmt.Errorf("%s: schema $ref recursion limit exceeded", path.format())
	}

	needAnn := collectAnnotations
	if !needAnn && s.hasUnevaluatedProps {
		_, needAnn = schema["unevaluatedProperties"]
	}

	var ann evalAnnotations

	if ref, ok := schema["$ref"].(string); ok && ref != "" {
		var targetDoc *Schema
		var targetNode any
		if target, ok := s.resolvedRefs[ref]; ok {
			targetDoc, targetNode = target.doc, target.node
		} else {
			var err error
			targetDoc, targetNode, err = s.resolveRef(ref)
			if err != nil {
				return evalAnnotations{}, fmt.Errorf("%s: %w", path.format(), err)
			}
		}
		refAnn, err := targetDoc.validateSubschemaMode(path, targetNode, val, depth+1, needAnn, deterministic)
		if err != nil {
			return evalAnnotations{}, err
		}
		if needAnn {
			ann.merge(refAnn)
		}
	}

	combAnn, err := s.validateCombinatorsMode(path, schema, val, depth, needAnn, deterministic)
	if err != nil {
		return evalAnnotations{}, err
	}
	if needAnn {
		ann.merge(combAnn)
	}

	condAnn, err := s.validateConditionalsMode(path, schema, val, depth, needAnn, deterministic)
	if err != nil {
		return evalAnnotations{}, err
	}
	if needAnn {
		ann.merge(condAnn)
	}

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
		if err := s.validateArrayMode(path, schema, typed, depth, deterministic); err != nil {
			return evalAnnotations{}, err
		}
	case map[string]any:
		objAnn, err := s.validateObjectMode(path, schema, typed, depth, &ann, needAnn, deterministic)
		if err != nil {
			return evalAnnotations{}, err
		}
		if needAnn {
			ann.merge(objAnn)
		}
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

func (s *Schema) validateCombinatorsMode(path *pathStack, schema map[string]any, val any, depth int, collectAnnotations, deterministic bool) (evalAnnotations, error) {
	var ann evalAnnotations
	if allOf, ok := schema["allOf"].([]any); ok {
		for _, sub := range allOf {
			if _, isMap := sub.(map[string]any); !isMap {
				if _, isBool := sub.(bool); !isBool {
					continue
				}
			}
			subAnn, err := s.validateSubschemaMode(path, sub, val, depth+1, collectAnnotations, deterministic)
			if err != nil {
				return evalAnnotations{}, err
			}
			if collectAnnotations {
				ann.merge(subAnn)
			}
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
			if subAnn, err := s.validateSubschemaMode(path, sub, val, depth+1, collectAnnotations, deterministic); err == nil {
				matched = true
				if collectAnnotations {
					ann.merge(subAnn)
				}
			}
		}
		if !matched {
			return evalAnnotations{}, fmt.Errorf("%s: value did not match anyOf schemas", path.format())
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
			if subAnn, err := s.validateSubschemaMode(path, sub, val, depth+1, collectAnnotations, deterministic); err == nil {
				matches++
				if collectAnnotations {
					matchedAnn = subAnn
				}
			}
		}
		if matches != 1 {
			return evalAnnotations{}, fmt.Errorf("%s: value matched %d oneOf schemas, want 1", path.format(), matches)
		}
		if collectAnnotations {
			ann.merge(matchedAnn)
		}
	}
	if notRaw, exists := schema["not"]; exists {
		if _, isMap := notRaw.(map[string]any); isMap {
			if _, err := s.validateSubschemaMode(path, notRaw, val, depth+1, false, deterministic); err == nil {
				return evalAnnotations{}, fmt.Errorf("%s: value matched disallowed 'not' schema", path.format())
			}
		} else if b, isBool := notRaw.(bool); isBool {
			if b {
				return evalAnnotations{}, fmt.Errorf("%s: value matched disallowed 'not' schema", path.format())
			}
		}
	}
	return ann, nil
}

func (s *Schema) validateConditionalsMode(path *pathStack, schema map[string]any, val any, depth int, collectAnnotations, deterministic bool) (evalAnnotations, error) {
	ifRaw, hasIf := schema["if"]
	if !hasIf {
		return evalAnnotations{}, nil
	}
	var ann evalAnnotations
	ifAnn, ifErr := s.validateSubschemaMode(path, ifRaw, val, depth+1, collectAnnotations, deterministic)
	if ifErr == nil {
		if collectAnnotations {
			ann.merge(ifAnn)
		}
		if thenRaw, hasThen := schema["then"]; hasThen {
			thenAnn, err := s.validateSubschemaMode(path, thenRaw, val, depth+1, collectAnnotations, deterministic)
			if err != nil {
				return evalAnnotations{}, err
			}
			if collectAnnotations {
				ann.merge(thenAnn)
			}
		}
	} else {
		if elseRaw, hasElse := schema["else"]; hasElse {
			elseAnn, err := s.validateSubschemaMode(path, elseRaw, val, depth+1, collectAnnotations, deterministic)
			if err != nil {
				return evalAnnotations{}, err
			}
			if collectAnnotations {
				ann.merge(elseAnn)
			}
		}
	}
	return ann, nil
}

func validateConstAndEnum(path *pathStack, schema map[string]any, val any) error {
	if cVal, ok := schema["const"]; ok {
		if !jsonEqual(cVal, val) {
			return fmt.Errorf("%s: value does not match const", path.format())
		}
	}
	if enumList, ok := schema["enum"].([]any); ok {
		for _, cand := range enumList {
			if jsonEqual(cand, val) {
				return nil
			}
		}
		return fmt.Errorf("%s: value %v not in enum", path.format(), val)
	}
	return nil
}

func validateType(path *pathStack, schema map[string]any, val any) error {
	rawType, exists := schema["type"]
	if !exists {
		return nil
	}
	switch t := rawType.(type) {
	case string:
		if matchesType(t, val) {
			return nil
		}
		return fmt.Errorf("%s: type mismatch, got %T, want [%s]", path.format(), val, t)
	case []any:
		for _, elem := range t {
			if want, ok := elem.(string); ok && matchesType(want, val) {
				return nil
			}
		}
		allowed := make([]string, 0, len(t))
		for _, elem := range t {
			if s, ok := elem.(string); ok {
				allowed = append(allowed, s)
			}
		}
		return fmt.Errorf("%s: type mismatch, got %T, want %v", path.format(), val, allowed)
	default:
		return fmt.Errorf("%s: type mismatch, got %T, want []", path.format(), val)
	}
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
		return isJSONInteger(num.String())
	default:
		return false
	}
}

func (s *Schema) validateString(path *pathStack, schema map[string]any, val string) error {
	minLen, hasMin := toInt(schema["minLength"])
	maxLen, hasMax := toInt(schema["maxLength"])
	if hasMin || hasMax {
		runeLen := utf8.RuneCountInString(val)
		if hasMin && runeLen < minLen {
			return fmt.Errorf("%s: string length %d < minLength %d", path.format(), runeLen, minLen)
		}
		if hasMax && runeLen > maxLen {
			return fmt.Errorf("%s: string length %d > maxLength %d", path.format(), runeLen, maxLen)
		}
	}
	if pat, ok := schema["pattern"].(string); ok && pat != "" {
		re, exists := s.patterns[pat]
		if !exists {
			return fmt.Errorf("%s: uncompiled schema pattern %q", path.format(), pat)
		}
		if !re.MatchString(val) {
			return fmt.Errorf("%s: string %q does not match pattern %q", path.format(), val, pat)
		}
	}
	if formatName, ok := schema["format"].(string); ok {
		if err := validateFormat(path, formatName, val); err != nil {
			return err
		}
	}
	return nil
}

func validateFormat(path *pathStack, formatName, val string) error {
	switch formatName {
	case "uri":
		if strings.ContainsAny(val, " \t\r\n<>\"{}|\\^`") {
			return fmt.Errorf("%s: invalid uri %q", path.format(), val)
		}
		u, err := url.Parse(val)
		if err != nil || u.Scheme == "" {
			return fmt.Errorf("%s: invalid uri %q", path.format(), val)
		}
	case "uri-reference":
		if strings.ContainsAny(val, " \t\r\n<>\"{}|\\^`") {
			return fmt.Errorf("%s: invalid uri-reference %q", path.format(), val)
		}
		if _, err := url.Parse(val); err != nil {
			return fmt.Errorf("%s: invalid uri-reference %q", path.format(), val)
		}
	case "email":
		addr, err := mail.ParseAddress(val)
		if err != nil || addr.Name != "" || addr.Address != val || strings.ContainsAny(val, "<> \t\r\n") {
			return fmt.Errorf("%s: invalid email %q", path.format(), val)
		}
	case "date-time":
		if _, err := time.Parse(time.RFC3339, val); err != nil {
			return fmt.Errorf("%s: invalid date-time %q", path.format(), val)
		}
	case "date":
		if len(val) != 10 {
			return fmt.Errorf("%s: invalid date %q", path.format(), val)
		}
		if _, err := time.Parse("2006-01-02", val); err != nil {
			return fmt.Errorf("%s: invalid date %q", path.format(), val)
		}
	case "uuid":
		if !isValidUUID(val) {
			return fmt.Errorf("%s: invalid uuid %q", path.format(), val)
		}
	case "jsonpath":
		if err := jsonpath.Validate(val); err != nil {
			return fmt.Errorf("%s: %w", path.format(), err)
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

func validateNumber(path *pathStack, schema map[string]any, num json.Number) error {
	raw := num.String()
	dec, ok := parseJSONDecimal(raw)
	if !ok {
		return fmt.Errorf("%s: invalid number %q", path.format(), raw)
	}
	if minNum, ok := schema["minimum"].(json.Number); ok {
		if minDec, ok := parseJSONDecimal(minNum.String()); ok && compareJSONDecimals(dec, minDec) < 0 {
			return fmt.Errorf("%s: %s < minimum %s", path.format(), raw, minNum.String())
		}
	}
	if maxNum, ok := schema["maximum"].(json.Number); ok {
		if maxDec, ok := parseJSONDecimal(maxNum.String()); ok && compareJSONDecimals(dec, maxDec) > 0 {
			return fmt.Errorf("%s: %s > maximum %s", path.format(), raw, maxNum.String())
		}
	}
	if exMinNum, ok := schema["exclusiveMinimum"].(json.Number); ok {
		if exMinDec, ok := parseJSONDecimal(exMinNum.String()); ok && compareJSONDecimals(dec, exMinDec) <= 0 {
			return fmt.Errorf("%s: %s <= exclusiveMinimum %s", path.format(), raw, exMinNum.String())
		}
	}
	if exMaxNum, ok := schema["exclusiveMaximum"].(json.Number); ok {
		if exMaxDec, ok := parseJSONDecimal(exMaxNum.String()); ok && compareJSONDecimals(dec, exMaxDec) >= 0 {
			return fmt.Errorf("%s: %s >= exclusiveMaximum %s", path.format(), raw, exMaxNum.String())
		}
	}
	if multRaw, exists := schema["multipleOf"]; exists {
		multNum, ok := multRaw.(json.Number)
		if ok {
			multDec, okM := parseJSONDecimal(multNum.String())
			if !okM || multDec.neg || len(multDec.sig) == 0 {
				return fmt.Errorf("%s: invalid multipleOf %q", path.format(), multNum.String())
			}
			// Guard big.Rat against CPU/OOM DoS from giant scientific exponents.
			const maxMultipleOfExp = 1000
			if len(raw) > 1024 || len(multNum.String()) > 1024 ||
				dec.exp > maxMultipleOfExp || dec.exp < -maxMultipleOfExp ||
				multDec.exp > maxMultipleOfExp || multDec.exp < -maxMultipleOfExp {
				return fmt.Errorf("%s: number exponent out of bounds for multipleOf", path.format())
			}
			valRat, ok1 := new(big.Rat).SetString(raw)
			multRat, ok2 := new(big.Rat).SetString(multNum.String())
			if !ok1 || !ok2 || multRat.Sign() <= 0 {
				return fmt.Errorf("%s: invalid multipleOf %q", path.format(), multNum.String())
			}
			quot := new(big.Rat).Quo(valRat, multRat)
			if !quot.IsInt() {
				return fmt.Errorf("%s: %s is not a multipleOf %s", path.format(), raw, multNum.String())
			}
		}
	}
	return nil
}

func (s *Schema) validateArrayMode(path *pathStack, schema map[string]any, arr []any, depth int, deterministic bool) error {
	if minItems, ok := toInt(schema["minItems"]); ok && len(arr) < minItems {
		return fmt.Errorf("%s: array length %d < minItems %d", path.format(), len(arr), minItems)
	}
	if maxItems, ok := toInt(schema["maxItems"]); ok && len(arr) > maxItems {
		return fmt.Errorf("%s: array length %d > maxItems %d", path.format(), len(arr), maxItems)
	}
	if unique, ok := schema["uniqueItems"].(bool); ok && unique {
		if err := checkUniqueItems(path, arr); err != nil {
			return err
		}
	}

	prefixCount := 0
	if prefixItems, ok := schema["prefixItems"].([]any); ok {
		prefixCount = len(prefixItems)
		for i := 0; i < len(prefixItems) && i < len(arr); i++ {
			path.pushIndex(i)
			_, err := s.validateSubschemaMode(path, prefixItems[i], arr[i], depth+1, false, deterministic)
			path.pop()
			if err != nil {
				return err
			}
		}
	}

	evaluatedAll := false
	if itemSchema, exists := schema["items"]; exists {
		evaluatedAll = true
		for i := prefixCount; i < len(arr); i++ {
			path.pushIndex(i)
			_, err := s.validateSubschemaMode(path, itemSchema, arr[i], depth+1, false, deterministic)
			path.pop()
			if err != nil {
				return err
			}
		}
	}

	var matchedIndices []bool
	if containsSchema, exists := schema["contains"]; exists {
		matches := 0
		for i, elem := range arr {
			path.pushIndex(i)
			_, err := s.validateSubschemaMode(path, containsSchema, elem, depth+1, false, deterministic)
			path.pop()
			if err == nil {
				matches++
				if _, hasUneval := schema["unevaluatedItems"]; hasUneval {
					if matchedIndices == nil {
						matchedIndices = make([]bool, len(arr))
					}
					matchedIndices[i] = true
				}
			}
		}
		minContains := 1
		if mc, ok := toInt(schema["minContains"]); ok {
			minContains = mc
		}
		if matches < minContains {
			return fmt.Errorf("%s: array contains %d matching item(s), want at least %d", path.format(), matches, minContains)
		}
		if maxContains, ok := toInt(schema["maxContains"]); ok && matches > maxContains {
			return fmt.Errorf("%s: array contains %d matching item(s), want at most %d", path.format(), matches, maxContains)
		}
	}

	if unevalItems, exists := schema["unevaluatedItems"]; exists && !evaluatedAll {
		for i := prefixCount; i < len(arr); i++ {
			if matchedIndices != nil && matchedIndices[i] {
				continue
			}
			path.pushIndex(i)
			_, err := s.validateSubschemaMode(path, unevalItems, arr[i], depth+1, false, deterministic)
			path.pop()
			if err != nil {
				return err
			}
		}
	}
	return nil
}

func checkUniqueItems(path *pathStack, arr []any) error {
	if len(arr) <= 1 {
		return nil
	}
	// Fast O(N) hash-set path when all items are primitives.
	allPrim := true
	for _, elem := range arr {
		switch elem.(type) {
		case nil, bool, string, json.Number:
		default:
			allPrim = false
		}
		if !allPrim {
			break
		}
	}
	if allPrim {
		seenNull := -1
		var seenTrue, seenFalse = -1, -1
		var seenStr map[string]int
		var seenNum map[jsonDecimalKey]int
		for i, elem := range arr {
			switch v := elem.(type) {
			case nil:
				if seenNull >= 0 {
					return fmt.Errorf("%s: duplicate array items at indices %d and %d", path.format(), seenNull, i)
				}
				seenNull = i
			case bool:
				if v {
					if seenTrue >= 0 {
						return fmt.Errorf("%s: duplicate array items at indices %d and %d", path.format(), seenTrue, i)
					}
					seenTrue = i
				} else {
					if seenFalse >= 0 {
						return fmt.Errorf("%s: duplicate array items at indices %d and %d", path.format(), seenFalse, i)
					}
					seenFalse = i
				}
			case string:
				if seenStr == nil {
					seenStr = make(map[string]int, len(arr))
				}
				if prev, dup := seenStr[v]; dup {
					return fmt.Errorf("%s: duplicate array items at indices %d and %d", path.format(), prev, i)
				}
				seenStr[v] = i
			case json.Number:
				dec, ok := parseJSONDecimal(v.String())
				if !ok {
					continue
				}
				key := jsonDecimalKey(dec)
				if seenNum == nil {
					seenNum = make(map[jsonDecimalKey]int, len(arr))
				}
				if prev, dup := seenNum[key]; dup {
					return fmt.Errorf("%s: duplicate array items at indices %d and %d", path.format(), prev, i)
				}
				seenNum[key] = i
			}
		}
		return nil
	}
	for i := range arr {
		for j := i + 1; j < len(arr); j++ {
			if jsonEqual(arr[i], arr[j]) {
				return fmt.Errorf("%s: duplicate array items at indices %d and %d", path.format(), i, j)
			}
		}
	}
	return nil
}

func (s *Schema) validateObjectMode(path *pathStack, schema map[string]any, obj map[string]any, depth int, priorAnn *evalAnnotations, collectAnnotations, deterministic bool) (evalAnnotations, error) {
	var localAnn evalAnnotations

	if minProps, ok := toInt(schema["minProperties"]); ok && len(obj) < minProps {
		return evalAnnotations{}, fmt.Errorf("%s: object has %d properties < minProperties %d", path.format(), len(obj), minProps)
	}
	if maxProps, ok := toInt(schema["maxProperties"]); ok && len(obj) > maxProps {
		return evalAnnotations{}, fmt.Errorf("%s: object has %d properties > maxProperties %d", path.format(), len(obj), maxProps)
	}

	if reqList, ok := schema["required"].([]any); ok {
		for _, r := range reqList {
			reqKey, ok := r.(string)
			if !ok {
				continue
			}
			if _, exists := obj[reqKey]; !exists {
				return evalAnnotations{}, fmt.Errorf("%s: missing required property %q", path.format(), reqKey)
			}
		}
	}

	if depReq, ok := schema["dependentRequired"].(map[string]any); ok {
		if err := validateDependentRequired(path, depReq, obj); err != nil {
			return evalAnnotations{}, err
		}
	}

	if depSchemas, ok := schema["dependentSchemas"].(map[string]any); ok {
		for _, trigger := range slices.Sorted(maps.Keys(depSchemas)) {
			if _, present := obj[trigger]; !present {
				continue
			}
			depAnn, err := s.validateSubschemaMode(path, depSchemas[trigger], obj, depth+1, collectAnnotations, deterministic)
			if err != nil {
				return evalAnnotations{}, err
			}
			if collectAnnotations {
				localAnn.merge(depAnn)
			}
		}
	}

	if propNamesSchema, exists := schema["propertyNames"]; exists {
		for k := range obj {
			if _, err := s.validateSubschemaMode(path, propNamesSchema, k, depth+1, false, deterministic); err != nil {
				return evalAnnotations{}, fmt.Errorf("%s: property name %q invalid: %w", path.format(), k, err)
			}
		}
	}

	props, _ := schema["properties"].(map[string]any)
	patProps, _ := schema["patternProperties"].(map[string]any)
	var sortedPatKeys []string
	var singlePatKey [1]string
	switch len(patProps) {
	case 0:
	case 1:
		for k := range patProps {
			singlePatKey[0] = k
		}
		sortedPatKeys = singlePatKey[:]
	default:
		sortedPatKeys = slices.Sorted(maps.Keys(patProps))
	}
	addProp, hasAddProp := schema["additionalProperties"]

	if deterministic {
		for _, sk := range slices.Sorted(maps.Keys(obj)) {
			if err := s.validateObjectPropertyMode(path, props, patProps, sortedPatKeys, addProp, hasAddProp, sk, obj[sk], depth, collectAnnotations, true, &localAnn); err != nil {
				return evalAnnotations{}, err
			}
		}
	} else {
		for k, v := range obj {
			if err := s.validateObjectPropertyMode(path, props, patProps, sortedPatKeys, addProp, hasAddProp, k, v, depth, collectAnnotations, false, &localAnn); err != nil {
				if len(obj) <= 1 {
					return evalAnnotations{}, err
				}
				for _, sk := range slices.Sorted(maps.Keys(obj)) {
					if sortedErr := s.validateObjectPropertyMode(path, props, patProps, sortedPatKeys, addProp, hasAddProp, sk, obj[sk], depth, false, true, nil); sortedErr != nil {
						return evalAnnotations{}, sortedErr
					}
				}
				return evalAnnotations{}, err
			}
		}
	}

	if s.hasUnevaluatedProps {
		if uneval, exists := schema["unevaluatedProperties"]; exists {
			if deterministic {
				for _, sk := range slices.Sorted(maps.Keys(obj)) {
					if priorAnn.props[sk] || localAnn.props[sk] {
						continue
					}
					if err := s.validateUnevaluatedPropertyMode(path, uneval, sk, obj[sk], depth, collectAnnotations, true, &localAnn); err != nil {
						return evalAnnotations{}, err
					}
				}
			} else {
				for k, v := range obj {
					if priorAnn.props[k] || localAnn.props[k] {
						continue
					}
					if err := s.validateUnevaluatedPropertyMode(path, uneval, k, v, depth, collectAnnotations, false, &localAnn); err != nil {
						if len(obj) <= 1 {
							return evalAnnotations{}, err
						}
						for _, sk := range slices.Sorted(maps.Keys(obj)) {
							if priorAnn.props[sk] || localAnn.props[sk] {
								continue
							}
							if sortedErr := s.validateUnevaluatedPropertyMode(path, uneval, sk, obj[sk], depth, false, true, nil); sortedErr != nil {
								return evalAnnotations{}, sortedErr
							}
						}
						return evalAnnotations{}, err
					}
				}
			}
		}
	}

	return localAnn, nil
}

func validateDependentRequired(path *pathStack, depReq, obj map[string]any) error {
	for trigger, rawReqs := range depReq {
		if _, present := obj[trigger]; !present {
			continue
		}
		reqs, ok := rawReqs.([]any)
		if !ok {
			continue
		}
		for _, r := range reqs {
			reqKey, ok := r.(string)
			if !ok {
				continue
			}
			if _, exists := obj[reqKey]; !exists {
				if len(depReq) <= 1 {
					return fmt.Errorf("%s: property %q requires dependent property %q", path.format(), trigger, reqKey)
				}
				for _, sortedTrigger := range slices.Sorted(maps.Keys(depReq)) {
					if _, p := obj[sortedTrigger]; !p {
						continue
					}
					sReqs, ok := depReq[sortedTrigger].([]any)
					if !ok {
						continue
					}
					for _, sr := range sReqs {
						sReqKey, ok := sr.(string)
						if !ok {
							continue
						}
						if _, ex := obj[sReqKey]; !ex {
							return fmt.Errorf("%s: property %q requires dependent property %q", path.format(), sortedTrigger, sReqKey)
						}
					}
				}
				return fmt.Errorf("%s: property %q requires dependent property %q", path.format(), trigger, reqKey)
			}
		}
	}
	return nil
}

func (s *Schema) validateObjectPropertyMode(
	path *pathStack,
	props map[string]any,
	patProps map[string]any,
	sortedPatKeys []string,
	addProp any,
	hasAddProp bool,
	k string,
	v any,
	depth int,
	collectAnnotations bool,
	deterministic bool,
	localAnn *evalAnnotations,
) error {
	matched := false

	if props != nil {
		if pSchema, exists := props[k]; exists {
			matched = true
			path.pushKey(k)
			_, err := s.validateSubschemaMode(path, pSchema, v, depth+1, false, deterministic)
			path.pop()
			if err != nil {
				return err
			}
			if collectAnnotations {
				localAnn.markProp(k)
			}
		}
	}

	for _, pat := range sortedPatKeys {
		re, exists := s.patterns[pat]
		if !exists {
			return fmt.Errorf("%s: uncompiled patternProperties regex %q", path.format(), pat)
		}
		if re.MatchString(k) {
			matched = true
			path.pushKey(k)
			_, err := s.validateSubschemaMode(path, patProps[pat], v, depth+1, false, deterministic)
			path.pop()
			if err != nil {
				return err
			}
			if collectAnnotations {
				localAnn.markProp(k)
			}
		}
	}

	if !matched && hasAddProp {
		switch ap := addProp.(type) {
		case bool:
			if !ap {
				return fmt.Errorf("%s: unexpected additional property %q", path.format(), k)
			}
			if collectAnnotations {
				localAnn.markProp(k)
			}
		case map[string]any:
			path.pushKey(k)
			_, err := s.validateNodeMode(path, ap, v, depth+1, false, deterministic)
			path.pop()
			if err != nil {
				return err
			}
			if collectAnnotations {
				localAnn.markProp(k)
			}
		}
	}

	return nil
}

func (s *Schema) validateUnevaluatedPropertyMode(
	path *pathStack,
	uneval any,
	k string,
	v any,
	depth int,
	collectAnnotations bool,
	deterministic bool,
	localAnn *evalAnnotations,
) error {
	switch ue := uneval.(type) {
	case bool:
		if !ue {
			return fmt.Errorf("%s: unexpected unevaluated property %q", path.format(), k)
		}
		if collectAnnotations {
			localAnn.markProp(k)
		}
	case map[string]any:
		path.pushKey(k)
		_, err := s.validateNodeMode(path, ue, v, depth+1, false, deterministic)
		path.pop()
		if err != nil {
			return err
		}
		if collectAnnotations {
			localAnn.markProp(k)
		}
	}
	return nil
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

type jsonDecimal struct {
	neg bool
	sig string // significant digits without leading or trailing '0'; "" means zero
	exp int64  // value = (-1)^neg * int(sig) * 10^exp
}

type jsonDecimalKey struct {
	neg bool
	sig string
	exp int64
}

// parseJSONDecimal parses an RFC 8259 JSON number lexically into normalized
// decimal form in O(len(s)) time and O(1) memory without big.Rat exponentiation.
func parseJSONDecimal(s string) (jsonDecimal, bool) {
	if len(s) == 0 {
		return jsonDecimal{}, false
	}
	i := 0
	neg := false
	if s[i] == '-' {
		neg = true
		i++
		if i >= len(s) {
			return jsonDecimal{}, false
		}
	}
	intStart := i
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	intEnd := i
	if intEnd == intStart {
		return jsonDecimal{}, false
	}
	fracStart, fracEnd := i, i
	if i < len(s) && s[i] == '.' {
		i++
		fracStart = i
		for i < len(s) && s[i] >= '0' && s[i] <= '9' {
			i++
		}
		fracEnd = i
		if fracEnd == fracStart {
			return jsonDecimal{}, false
		}
	}
	var exp int64
	if i < len(s) && (s[i] == 'e' || s[i] == 'E') {
		i++
		if i >= len(s) {
			return jsonDecimal{}, false
		}
		expNeg := false
		switch s[i] {
		case '-':
			expNeg = true
			i++
		case '+':
			i++
		}
		expStart := i
		for i < len(s) && s[i] >= '0' && s[i] <= '9' {
			i++
		}
		if i == expStart {
			return jsonDecimal{}, false
		}
		parsedExp, err := strconv.ParseInt(s[expStart:i], 10, 64)
		if err != nil {
			// Clamp huge exponents safely within int64 range while preserving sign.
			parsedExp = math.MaxInt64 / 2
		}
		if expNeg {
			exp = -parsedExp
		} else {
			exp = parsedExp
		}
	}
	if i != len(s) {
		return jsonDecimal{}, false
	}

	// Build trimmed significant digit string and adjust exp accordingly.
	intPart := s[intStart:intEnd]
	fracPart := s[fracStart:fracEnd]
	// Fast-path: no fractional digits and no leading zero.
	if len(fracPart) == 0 {
		trimmed := strings.TrimLeft(intPart, "0")
		if trimmed == "" {
			return jsonDecimal{}, true
		}
		trimmedEnd := strings.TrimRight(trimmed, "0")
		trailingZeros := int64(len(trimmed) - len(trimmedEnd))
		return jsonDecimal{neg: neg, sig: trimmedEnd, exp: exp + trailingZeros}, true
	}

	combined := intPart + fracPart
	firstNZ := 0
	for firstNZ < len(combined) && combined[firstNZ] == '0' {
		firstNZ++
	}
	if firstNZ == len(combined) {
		return jsonDecimal{}, true
	}
	lastNZ := len(combined) - 1
	for lastNZ > firstNZ && combined[lastNZ] == '0' {
		lastNZ--
	}
	trailingZeros := int64(len(combined) - 1 - lastNZ)
	return jsonDecimal{
		neg: neg,
		sig: combined[firstNZ : lastNZ+1],
		exp: exp - int64(len(fracPart)) + trailingZeros,
	}, true
}

func isJSONInteger(s string) bool {
	dec, ok := parseJSONDecimal(s)
	if !ok {
		return false
	}
	if dec.sig == "" {
		return true
	}
	return dec.exp >= 0
}

func compareJSONDecimals(a, b jsonDecimal) int {
	aZero := a.sig == ""
	bZero := b.sig == ""
	if aZero && bZero {
		return 0
	}
	if aZero {
		if b.neg {
			return 1
		}
		return -1
	}
	if bZero {
		if a.neg {
			return -1
		}
		return 1
	}
	if a.neg != b.neg {
		if a.neg {
			return -1
		}
		return 1
	}
	// Compare magnitudes using floor(log10(|x|)) = exp + len(sig) - 1.
	aMag := a.exp + int64(len(a.sig)) - 1
	bMag := b.exp + int64(len(b.sig)) - 1
	cmp := 0
	switch {
	case aMag < bMag:
		cmp = -1
	case aMag > bMag:
		cmp = 1
	default:
		// Same order of magnitude: lexicographic compare of normalized significant digits!
		cmp = strings.Compare(a.sig, b.sig)
	}
	if a.neg {
		return -cmp
	}
	return cmp
}

func compareJSONNumbers(a, b string) (int, bool) {
	if a == b {
		return 0, true
	}
	da, ok1 := parseJSONDecimal(a)
	db, ok2 := parseJSONDecimal(b)
	if !ok1 || !ok2 {
		return 0, false
	}
	return compareJSONDecimals(da, db), true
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
		cmp, ok := compareJSONNumbers(va.String(), vb.String())
		return ok && cmp == 0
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
