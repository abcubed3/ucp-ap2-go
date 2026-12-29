// Package schematest implements a pure-Go JSON Schema Draft 2020-12
// validator shared by runtime wire payload validation in [ucp/spec] and
// schema conformance tests in [ucp/schema].
package schematest

import (
	"bytes"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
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
	"sync"
	"time"
	"unicode/utf8"

	"ucp.abcubed3.dev/internal/jsonpath"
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

// ValidateJSON validates a JSON payload against the root schema by streaming
// raw JSON tokens directly with encoding/json/jsontext.
//
// Duplicate JSON object keys are rejected strictly per RFC 7493 / RFC 8259
// (jsontext.AllowDuplicateNames(false)).
func (s *Schema) ValidateJSON(instance []byte) error {
	return s.validateRootStream(s.root, instance)
}

// ValidateDefJSON validates a JSON payload against #/$defs/<defName>.
func (s *Schema) ValidateDefJSON(defName string, instance []byte) error {
	return s.ValidatePointerJSON("#/$defs/"+defName, instance)
}

// ValidatePointerJSON validates a JSON payload against a JSON pointer fragment
// (such as "#" or "#/$defs/Order") within s.
func (s *Schema) ValidatePointerJSON(pointer string, instance []byte) error {
	var targetSchema *Schema
	var targetNode any
	if target, ok := s.resolvedRefs[pointer]; ok {
		targetSchema, targetNode = target.doc, target.node
	} else {
		var err error
		targetSchema, targetNode, err = s.resolveRef(pointer)
		if err != nil {
			if !jsontext.Value(instance).IsValid() {
				return validateJSONSyntax(instance)
			}
			return err
		}
	}
	return targetSchema.validateRootStream(targetNode, instance)
}

func (s *Schema) validateRootStream(targetNode any, instance []byte) error {
	p := acquireDecoder(instance)
	defer releaseDecoder(p, len(instance))

	if p.dec.PeekKind() == 0 {
		_, err := p.dec.ReadToken()
		return wrapJSONSyntaxErr(err)
	}

	var ps pathStack
	_, err := s.validateStreamSubschema(&ps, targetNode, p.dec, instance, 0, false, false)
	if err != nil {
		var synErr *jsonSyntaxError
		if errors.As(err, &synErr) {
			return err
		}
		// Ensure malformed JSON syntax, duplicate keys, or trailing data
		// anywhere in the payload are reported as syntax errors.
		if !jsontext.Value(instance).IsValid() {
			return validateJSONSyntax(instance)
		}
		return err
	}

	if _, trailErr := p.dec.ReadToken(); !errors.Is(trailErr, io.EOF) {
		if trailErr == nil {
			return errors.New("schema: trailing JSON token")
		}
		return wrapJSONSyntaxErr(trailErr)
	}
	return nil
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

const maxPooledPayloadSize = 1 << 20 // 1 MiB

type pooledDecoder struct {
	reader bytes.Reader
	dec    *jsontext.Decoder
}

var decoderPool = sync.Pool{
	New: func() any {
		p := &pooledDecoder{}
		p.dec = jsontext.NewDecoder(&p.reader)
		return p
	},
}

func acquireDecoder(src []byte) *pooledDecoder {
	p := decoderPool.Get().(*pooledDecoder)
	p.reader.Reset(src)
	p.dec.Reset(&p.reader)
	return p
}

func releaseDecoder(p *pooledDecoder, payloadLen int) {
	p.reader.Reset(nil)
	if payloadLen <= maxPooledPayloadSize {
		decoderPool.Put(p)
	}
}

type jsonSyntaxError struct {
	err error
}

func (e *jsonSyntaxError) Error() string {
	return fmt.Sprintf("schema: invalid instance JSON: %v", e.err)
}

func (e *jsonSyntaxError) Unwrap() error {
	return e.err
}

func wrapJSONSyntaxErr(err error) error {
	if err == nil {
		return nil
	}
	return &jsonSyntaxError{err: err}
}

func validateJSONSyntax(raw []byte) error {
	p := acquireDecoder(raw)
	defer releaseDecoder(p, len(raw))
	if err := p.dec.SkipValue(); err != nil {
		return wrapJSONSyntaxErr(err)
	}
	if _, trailErr := p.dec.ReadToken(); !errors.Is(trailErr, io.EOF) {
		if trailErr == nil {
			return errors.New("schema: trailing JSON token")
		}
		return wrapJSONSyntaxErr(trailErr)
	}
	return errors.New("schema: invalid instance JSON")
}

const maxRefDepth = 64

type pathSegment struct {
	key      string
	keyBytes []byte
	index    int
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

func (p *pathStack) pushKeyBytes(kb []byte) {
	seg := pathSegment{keyBytes: kb, index: -1}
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
	if len(seg.keyBytes) > 0 {
		b.Write(seg.keyBytes)
		return
	}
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

func isNonValidationSchemaKey(k string) bool {
	switch k {
	case "$schema", "$id", "$defs", "definitions", "$comment",
		"title", "description", "default", "examples",
		"readOnly", "writeOnly", "deprecated", "$anchor", "$vocabulary":
		return true
	default:
		return false
	}
}

func isPureRefSchema(schema map[string]any) bool {
	for k := range schema {
		if k == "$ref" || isNonValidationSchemaKey(k) {
			continue
		}
		return false
	}
	return true
}

func hasLocalValidationKeywords(schema map[string]any) bool {
	for k := range schema {
		switch k {
		case "$ref", "allOf", "anyOf", "oneOf", "not", "if", "then", "else":
			continue
		default:
			if !isNonValidationSchemaKey(k) {
				return true
			}
		}
	}
	return false
}

func needsMultiPass(schema map[string]any) bool {
	if _, ok := schema["allOf"]; ok {
		return true
	}
	if _, ok := schema["anyOf"]; ok {
		return true
	}
	if _, ok := schema["oneOf"]; ok {
		return true
	}
	if _, ok := schema["not"]; ok {
		return true
	}
	if _, ok := schema["if"]; ok {
		return true
	}
	if ref, ok := schema["$ref"].(string); ok && ref != "" {
		return !isPureRefSchema(schema)
	}
	return false
}

func (s *Schema) validateStreamSubschema(
	path *pathStack,
	sub any,
	dec *jsontext.Decoder,
	src []byte,
	depth int,
	collectAnnotations, deterministic bool,
) (evalAnnotations, error) {
	switch typed := sub.(type) {
	case bool:
		if !typed {
			return evalAnnotations{}, fmt.Errorf("%s: value disallowed by false schema", path.format())
		}
		if err := dec.SkipValue(); err != nil {
			return evalAnnotations{}, wrapJSONSyntaxErr(err)
		}
		return evalAnnotations{}, nil
	case map[string]any:
		return s.validateStreamNode(path, typed, dec, src, depth, collectAnnotations, deterministic)
	default:
		if err := dec.SkipValue(); err != nil {
			return evalAnnotations{}, wrapJSONSyntaxErr(err)
		}
		return evalAnnotations{}, nil
	}
}

func (s *Schema) validateStreamSubschemaRaw(
	path *pathStack,
	sub any,
	rawVal []byte,
	depth int,
	collectAnnotations, deterministic bool,
) (evalAnnotations, error) {
	switch typed := sub.(type) {
	case bool:
		if !typed {
			return evalAnnotations{}, fmt.Errorf("%s: value disallowed by false schema", path.format())
		}
		return evalAnnotations{}, nil
	case map[string]any:
		p := acquireDecoder(rawVal)
		defer releaseDecoder(p, len(rawVal))
		return s.validateStreamNode(path, typed, p.dec, rawVal, depth, collectAnnotations, deterministic)
	default:
		return evalAnnotations{}, nil
	}
}

func (s *Schema) validateStreamNode(
	path *pathStack,
	schema map[string]any,
	dec *jsontext.Decoder,
	src []byte,
	depth int,
	collectAnnotations, deterministic bool,
) (evalAnnotations, error) {
	if depth > maxRefDepth {
		return evalAnnotations{}, fmt.Errorf("%s: schema $ref recursion limit exceeded", path.format())
	}

	needAnn := collectAnnotations
	if !needAnn && s.hasUnevaluatedProps {
		_, needAnn = schema["unevaluatedProperties"]
	}

	// Fast path: pure $ref node with no sibling validation keywords streams directly.
	if ref, ok := schema["$ref"].(string); ok && ref != "" && isPureRefSchema(schema) {
		targetDoc, targetNode, err := s.lookupResolvedRef(ref)
		if err != nil {
			return evalAnnotations{}, fmt.Errorf("%s: %w", path.format(), err)
		}
		return targetDoc.validateStreamSubschema(path, targetNode, dec, src, depth+1, needAnn, deterministic)
	}

	// Multi-pass path: capture current raw value via ReadValue and evaluate
	// $ref, combinators, conditionals, and local keywords against the slice.
	if needsMultiPass(schema) {
		rawVal, err := dec.ReadValue()
		if err != nil {
			return evalAnnotations{}, wrapJSONSyntaxErr(err)
		}
		return s.validateStreamNodeRaw(path, schema, rawVal, depth, needAnn, deterministic)
	}

	return s.validateStreamLocal(path, schema, dec, src, depth, nil, needAnn, deterministic)
}

func (s *Schema) lookupResolvedRef(ref string) (*Schema, any, error) {
	if target, ok := s.resolvedRefs[ref]; ok {
		return target.doc, target.node, nil
	}
	return s.resolveRef(ref)
}

func (s *Schema) validateStreamNodeRaw(
	path *pathStack,
	schema map[string]any,
	rawVal []byte,
	depth int,
	needAnn, deterministic bool,
) (evalAnnotations, error) {
	var ann evalAnnotations

	if ref, ok := schema["$ref"].(string); ok && ref != "" {
		targetDoc, targetNode, err := s.lookupResolvedRef(ref)
		if err != nil {
			return evalAnnotations{}, fmt.Errorf("%s: %w", path.format(), err)
		}
		refAnn, err := targetDoc.validateStreamSubschemaRaw(path, targetNode, rawVal, depth+1, needAnn, deterministic)
		if err != nil {
			return evalAnnotations{}, err
		}
		if needAnn {
			ann.merge(refAnn)
		}
	}

	combAnn, err := s.validateCombinatorsRaw(path, schema, rawVal, depth, needAnn, deterministic)
	if err != nil {
		return evalAnnotations{}, err
	}
	if needAnn {
		ann.merge(combAnn)
	}

	condAnn, err := s.validateConditionalsRaw(path, schema, rawVal, depth, needAnn, deterministic)
	if err != nil {
		return evalAnnotations{}, err
	}
	if needAnn {
		ann.merge(condAnn)
	}

	if !hasLocalValidationKeywords(schema) {
		return ann, nil
	}

	p := acquireDecoder(rawVal)
	defer releaseDecoder(p, len(rawVal))

	localAnn, err := s.validateStreamLocal(path, schema, p.dec, rawVal, depth, &ann, needAnn, deterministic)
	if err != nil {
		return evalAnnotations{}, err
	}
	if needAnn {
		ann.merge(localAnn)
	}
	return ann, nil
}

func (s *Schema) validateStreamLocal(
	path *pathStack,
	schema map[string]any,
	dec *jsontext.Decoder,
	src []byte,
	depth int,
	priorAnn *evalAnnotations,
	needAnn, deterministic bool,
) (evalAnnotations, error) {
	kind := dec.PeekKind()
	if kind == 0 {
		_, err := dec.ReadToken()
		return evalAnnotations{}, wrapJSONSyntaxErr(err)
	}

	_, hasConst := schema["const"]
	_, hasEnum := schema["enum"]

	switch kind {
	case 'n':
		if _, err := dec.ReadToken(); err != nil {
			return evalAnnotations{}, wrapJSONSyntaxErr(err)
		}
		if hasConst || hasEnum {
			if err := validateConstAndEnumPrimitive(path, schema, 'n', false, nil, "", false); err != nil {
				return evalAnnotations{}, err
			}
		}
		if err := validateTypeStream(path, schema, 'n', nil); err != nil {
			return evalAnnotations{}, err
		}
		return evalAnnotations{}, nil

	case 't', 'f':
		tok, err := dec.ReadToken()
		if err != nil {
			return evalAnnotations{}, wrapJSONSyntaxErr(err)
		}
		bVal := tok.Bool()
		if hasConst || hasEnum {
			if err := validateConstAndEnumPrimitive(path, schema, kind, bVal, nil, "", false); err != nil {
				return evalAnnotations{}, err
			}
		}
		if err := validateTypeStream(path, schema, kind, nil); err != nil {
			return evalAnnotations{}, err
		}
		return evalAnnotations{}, nil

	case '"':
		rawBytes, escStr, isEscaped, err := readStreamString(dec, src)
		if err != nil {
			return evalAnnotations{}, err
		}
		if hasConst || hasEnum {
			if err := validateConstAndEnumPrimitive(path, schema, '"', false, rawBytes, escStr, isEscaped); err != nil {
				return evalAnnotations{}, err
			}
		}
		if err := validateTypeStream(path, schema, '"', nil); err != nil {
			return evalAnnotations{}, err
		}
		if err := s.validateStringStream(path, schema, rawBytes, escStr, isEscaped); err != nil {
			return evalAnnotations{}, err
		}
		return evalAnnotations{}, nil

	case '0':
		rawNum, err := dec.ReadValue()
		if err != nil {
			return evalAnnotations{}, wrapJSONSyntaxErr(err)
		}
		if hasConst || hasEnum {
			if err := validateConstAndEnumPrimitive(path, schema, '0', false, rawNum, "", false); err != nil {
				return evalAnnotations{}, err
			}
		}
		if err := validateTypeStream(path, schema, '0', rawNum); err != nil {
			return evalAnnotations{}, err
		}
		if err := validateNumberBytes(path, schema, rawNum); err != nil {
			return evalAnnotations{}, err
		}
		return evalAnnotations{}, nil

	case '[':
		if hasConst || hasEnum {
			rawArr, err := dec.ReadValue()
			if err != nil {
				return evalAnnotations{}, wrapJSONSyntaxErr(err)
			}
			if err := validateConstAndEnumRaw(path, schema, rawArr); err != nil {
				return evalAnnotations{}, err
			}
			if err := validateTypeStream(path, schema, '[', nil); err != nil {
				return evalAnnotations{}, err
			}
			p := acquireDecoder(rawArr)
			defer releaseDecoder(p, len(rawArr))
			if err := s.validateStreamArray(path, schema, p.dec, rawArr, depth, deterministic); err != nil {
				return evalAnnotations{}, err
			}
			return evalAnnotations{}, nil
		}
		if err := validateTypeStream(path, schema, '[', nil); err != nil {
			return evalAnnotations{}, err
		}
		if err := s.validateStreamArray(path, schema, dec, src, depth, deterministic); err != nil {
			return evalAnnotations{}, err
		}
		return evalAnnotations{}, nil

	case '{':
		if hasConst || hasEnum {
			rawObj, err := dec.ReadValue()
			if err != nil {
				return evalAnnotations{}, wrapJSONSyntaxErr(err)
			}
			if err := validateConstAndEnumRaw(path, schema, rawObj); err != nil {
				return evalAnnotations{}, err
			}
			if err := validateTypeStream(path, schema, '{', nil); err != nil {
				return evalAnnotations{}, err
			}
			p := acquireDecoder(rawObj)
			defer releaseDecoder(p, len(rawObj))
			return s.validateStreamObject(path, schema, p.dec, rawObj, depth, priorAnn, needAnn, deterministic)
		}
		if err := validateTypeStream(path, schema, '{', nil); err != nil {
			return evalAnnotations{}, err
		}
		return s.validateStreamObject(path, schema, dec, src, depth, priorAnn, needAnn, deterministic)

	default:
		_, err := dec.ReadToken()
		return evalAnnotations{}, wrapJSONSyntaxErr(err)
	}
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

func (s *Schema) validateCombinatorsRaw(
	path *pathStack,
	schema map[string]any,
	rawVal []byte,
	depth int,
	collectAnnotations, deterministic bool,
) (evalAnnotations, error) {
	var ann evalAnnotations
	if allOf, ok := schema["allOf"].([]any); ok {
		for _, sub := range allOf {
			if _, isMap := sub.(map[string]any); !isMap {
				if _, isBool := sub.(bool); !isBool {
					continue
				}
			}
			subAnn, err := s.validateStreamSubschemaRaw(path, sub, rawVal, depth+1, collectAnnotations, deterministic)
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
			if subAnn, err := s.validateStreamSubschemaRaw(path, sub, rawVal, depth+1, collectAnnotations, deterministic); err == nil {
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
			if subAnn, err := s.validateStreamSubschemaRaw(path, sub, rawVal, depth+1, collectAnnotations, deterministic); err == nil {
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
			if _, err := s.validateStreamSubschemaRaw(path, notRaw, rawVal, depth+1, false, deterministic); err == nil {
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

func (s *Schema) validateConditionalsRaw(
	path *pathStack,
	schema map[string]any,
	rawVal []byte,
	depth int,
	collectAnnotations, deterministic bool,
) (evalAnnotations, error) {
	ifRaw, hasIf := schema["if"]
	if !hasIf {
		return evalAnnotations{}, nil
	}
	var ann evalAnnotations
	ifAnn, ifErr := s.validateStreamSubschemaRaw(path, ifRaw, rawVal, depth+1, collectAnnotations, deterministic)
	if ifErr == nil {
		if collectAnnotations {
			ann.merge(ifAnn)
		}
		if thenRaw, hasThen := schema["then"]; hasThen {
			thenAnn, err := s.validateStreamSubschemaRaw(path, thenRaw, rawVal, depth+1, collectAnnotations, deterministic)
			if err != nil {
				return evalAnnotations{}, err
			}
			if collectAnnotations {
				ann.merge(thenAnn)
			}
		}
	} else {
		if elseRaw, hasElse := schema["else"]; hasElse {
			elseAnn, err := s.validateStreamSubschemaRaw(path, elseRaw, rawVal, depth+1, collectAnnotations, deterministic)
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

func readStreamString(dec *jsontext.Decoder, src []byte) (rawBytes []byte, escStr string, isEscaped bool, err error) {
	raw, err := dec.ReadValue()
	if err != nil {
		return nil, "", false, wrapJSONSyntaxErr(err)
	}
	if len(raw) < 2 || raw[0] != '"' || raw[len(raw)-1] != '"' {
		return nil, "", false, wrapJSONSyntaxErr(errors.New("expected string token"))
	}
	inner := raw[1 : len(raw)-1]
	if bytes.IndexByte(inner, '\\') < 0 {
		endOff := dec.InputOffset()
		startOff := endOff - int64(len(raw))
		if startOff >= 0 && endOff <= int64(len(src)) && src[startOff] == '"' && src[endOff-1] == '"' {
			return src[startOff+1 : endOff-1], "", false, nil
		}
		return inner, "", false, nil
	}
	unescaped, err := unescapeJSONString(raw)
	if err != nil {
		return nil, "", false, wrapJSONSyntaxErr(err)
	}
	return nil, unescaped, true, nil
}

func unescapeJSONString(raw []byte) (string, error) {
	p := acquireDecoder(raw)
	defer releaseDecoder(p, len(raw))
	tok, err := p.dec.ReadToken()
	if err != nil {
		return "", err
	}
	return tok.String(), nil
}

func validateConstAndEnumPrimitive(
	path *pathStack,
	schema map[string]any,
	kind jsontext.Kind,
	bVal bool,
	rawBytes []byte,
	escStr string,
	isEscaped bool,
) error {
	if cVal, ok := schema["const"]; ok {
		if !jsonEqualPrimitive(cVal, kind, bVal, rawBytes, escStr, isEscaped) {
			return fmt.Errorf("%s: value does not match const", path.format())
		}
	}
	if enumList, ok := schema["enum"].([]any); ok {
		for _, cand := range enumList {
			if jsonEqualPrimitive(cand, kind, bVal, rawBytes, escStr, isEscaped) {
				return nil
			}
		}
		return fmt.Errorf("%s: value not in enum", path.format())
	}
	return nil
}

func validateConstAndEnumRaw(path *pathStack, schema map[string]any, rawVal []byte) error {
	if cVal, ok := schema["const"]; ok {
		if !jsonEqualSchemaAndRaw(cVal, rawVal) {
			return fmt.Errorf("%s: value does not match const", path.format())
		}
	}
	if enumList, ok := schema["enum"].([]any); ok {
		for _, cand := range enumList {
			if jsonEqualSchemaAndRaw(cand, rawVal) {
				return nil
			}
		}
		return fmt.Errorf("%s: value not in enum", path.format())
	}
	return nil
}

func jsonKindName(kind jsontext.Kind) string {
	switch kind {
	case 'n':
		return "null"
	case 't', 'f':
		return "boolean"
	case '"':
		return "string"
	case '0':
		return "number"
	case '[':
		return "array"
	case '{':
		return "object"
	default:
		return "unknown"
	}
}

func validateTypeStream(path *pathStack, schema map[string]any, kind jsontext.Kind, rawNum []byte) error {
	rawType, exists := schema["type"]
	if !exists {
		return nil
	}
	switch t := rawType.(type) {
	case string:
		if matchesTypeKind(t, kind, rawNum) {
			return nil
		}
		return fmt.Errorf("%s: type mismatch, got %s, want [%s]", path.format(), jsonKindName(kind), t)
	case []any:
		for _, elem := range t {
			if want, ok := elem.(string); ok && matchesTypeKind(want, kind, rawNum) {
				return nil
			}
		}
		allowed := make([]string, 0, len(t))
		for _, elem := range t {
			if s, ok := elem.(string); ok {
				allowed = append(allowed, s)
			}
		}
		return fmt.Errorf("%s: type mismatch, got %s, want %v", path.format(), jsonKindName(kind), allowed)
	default:
		return fmt.Errorf("%s: type mismatch, got %s, want []", path.format(), jsonKindName(kind))
	}
}

func matchesTypeKind(want string, kind jsontext.Kind, rawNum []byte) bool {
	switch want {
	case "null":
		return kind == 'n'
	case "boolean":
		return kind == 't' || kind == 'f'
	case "string":
		return kind == '"'
	case "array":
		return kind == '['
	case "object":
		return kind == '{'
	case "number":
		return kind == '0'
	case "integer":
		if kind != '0' {
			return false
		}
		return isJSONIntegerBytes(rawNum)
	default:
		return false
	}
}

func isJSONIntegerBytes(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	i := 0
	if b[0] == '-' {
		i = 1
		if i >= len(b) {
			return false
		}
	}
	allDigits := true
	for ; i < len(b); i++ {
		if b[i] < '0' || b[i] > '9' {
			allDigits = false
			break
		}
	}
	if allDigits {
		return true
	}
	return isJSONInteger(string(b))
}

func (s *Schema) validateStringStream(path *pathStack, schema map[string]any, rawBytes []byte, escStr string, isEscaped bool) error {
	if isEscaped {
		return s.validateString(path, schema, escStr)
	}
	minLen, hasMin := toInt(schema["minLength"])
	maxLen, hasMax := toInt(schema["maxLength"])
	if hasMin || hasMax {
		runeLen := utf8.RuneCount(rawBytes)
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
		if !re.Match(rawBytes) {
			return fmt.Errorf("%s: string %q does not match pattern %q", path.format(), string(rawBytes), pat)
		}
	}
	if formatName, ok := schema["format"].(string); ok {
		if err := validateFormat(path, formatName, string(rawBytes)); err != nil {
			return err
		}
	}
	return nil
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

func parseSimpleInt64(b []byte) (int64, bool) {
	if len(b) == 0 || len(b) > 19 {
		return 0, false
	}
	i := 0
	if b[0] == '-' {
		i = 1
		if i >= len(b) {
			return 0, false
		}
	}
	for ; i < len(b); i++ {
		if b[i] < '0' || b[i] > '9' {
			return 0, false
		}
	}
	v, err := strconv.ParseInt(string(b), 10, 64)
	return v, err == nil
}

func parseSimpleInt64String(s string) (int64, bool) {
	if len(s) == 0 || len(s) > 19 {
		return 0, false
	}
	i := 0
	if s[0] == '-' {
		i = 1
		if i >= len(s) {
			return 0, false
		}
	}
	for ; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
	}
	v, err := strconv.ParseInt(s, 10, 64)
	return v, err == nil
}

func validateNumberBytes(path *pathStack, schema map[string]any, rawNum []byte) error {
	minNum, hasMin := schema["minimum"].(json.Number)
	maxNum, hasMax := schema["maximum"].(json.Number)
	exMinNum, hasExMin := schema["exclusiveMinimum"].(json.Number)
	exMaxNum, hasExMax := schema["exclusiveMaximum"].(json.Number)
	multRaw, hasMult := schema["multipleOf"]
	if !hasMin && !hasMax && !hasExMin && !hasExMax && !hasMult {
		return nil
	}

	// Fast path: zero-allocation int64 comparison when both value and bounds are simple integers.
	if !hasMult {
		if v, ok := parseSimpleInt64(rawNum); ok {
			fastOK := true
			if hasMin {
				if mv, ok2 := parseSimpleInt64String(minNum.String()); ok2 {
					if v < mv {
						return fmt.Errorf("%s: %s < minimum %s", path.format(), string(rawNum), minNum.String())
					}
				} else {
					fastOK = false
				}
			}
			if fastOK && hasMax {
				if mv, ok2 := parseSimpleInt64String(maxNum.String()); ok2 {
					if v > mv {
						return fmt.Errorf("%s: %s > maximum %s", path.format(), string(rawNum), maxNum.String())
					}
				} else {
					fastOK = false
				}
			}
			if fastOK && hasExMin {
				if mv, ok2 := parseSimpleInt64String(exMinNum.String()); ok2 {
					if v <= mv {
						return fmt.Errorf("%s: %s <= exclusiveMinimum %s", path.format(), string(rawNum), exMinNum.String())
					}
				} else {
					fastOK = false
				}
			}
			if fastOK && hasExMax {
				if mv, ok2 := parseSimpleInt64String(exMaxNum.String()); ok2 {
					if v >= mv {
						return fmt.Errorf("%s: %s >= exclusiveMaximum %s", path.format(), string(rawNum), exMaxNum.String())
					}
				} else {
					fastOK = false
				}
			}
			if fastOK {
				return nil
			}
		}
	}

	raw := string(rawNum)
	dec, ok := parseJSONDecimal(raw)
	if !ok {
		return fmt.Errorf("%s: invalid number %q", path.format(), raw)
	}
	if hasMin {
		if minDec, ok := parseJSONDecimal(minNum.String()); ok && compareJSONDecimals(dec, minDec) < 0 {
			return fmt.Errorf("%s: %s < minimum %s", path.format(), raw, minNum.String())
		}
	}
	if hasMax {
		if maxDec, ok := parseJSONDecimal(maxNum.String()); ok && compareJSONDecimals(dec, maxDec) > 0 {
			return fmt.Errorf("%s: %s > maximum %s", path.format(), raw, maxNum.String())
		}
	}
	if hasExMin {
		if exMinDec, ok := parseJSONDecimal(exMinNum.String()); ok && compareJSONDecimals(dec, exMinDec) <= 0 {
			return fmt.Errorf("%s: %s <= exclusiveMinimum %s", path.format(), raw, exMinNum.String())
		}
	}
	if hasExMax {
		if exMaxDec, ok := parseJSONDecimal(exMaxNum.String()); ok && compareJSONDecimals(dec, exMaxDec) >= 0 {
			return fmt.Errorf("%s: %s >= exclusiveMaximum %s", path.format(), raw, exMaxNum.String())
		}
	}
	if hasMult {
		if multNum, ok := multRaw.(json.Number); ok {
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

type uniqueItemsTracker struct {
	seenNull  int
	seenTrue  int
	seenFalse int
	seenStr   map[string]int
	seenNum   map[jsonDecimalKey]int
	compounds []indexedRawValue
}

type indexedRawValue struct {
	index int
	raw   []byte
}

func newUniqueItemsTracker() uniqueItemsTracker {
	return uniqueItemsTracker{
		seenNull:  -1,
		seenTrue:  -1,
		seenFalse: -1,
	}
}

func (u *uniqueItemsTracker) checkAndAdd(path *pathStack, idx int, rawElem []byte) error {
	kind := jsontext.Value(rawElem).Kind()
	switch kind {
	case 'n':
		if u.seenNull >= 0 {
			return fmt.Errorf("%s: duplicate array items at indices %d and %d", path.format(), u.seenNull, idx)
		}
		u.seenNull = idx
	case 't':
		if u.seenTrue >= 0 {
			return fmt.Errorf("%s: duplicate array items at indices %d and %d", path.format(), u.seenTrue, idx)
		}
		u.seenTrue = idx
	case 'f':
		if u.seenFalse >= 0 {
			return fmt.Errorf("%s: duplicate array items at indices %d and %d", path.format(), u.seenFalse, idx)
		}
		u.seenFalse = idx
	case '"':
		var str string
		inner := rawElem[1 : len(rawElem)-1]
		if bytes.IndexByte(inner, '\\') < 0 {
			str = string(inner)
		} else {
			var err error
			str, err = unescapeJSONString(rawElem)
			if err != nil {
				return wrapJSONSyntaxErr(err)
			}
		}
		if u.seenStr == nil {
			u.seenStr = make(map[string]int, 8)
		}
		if prev, dup := u.seenStr[str]; dup {
			return fmt.Errorf("%s: duplicate array items at indices %d and %d", path.format(), prev, idx)
		}
		u.seenStr[str] = idx
	case '0':
		dec, ok := parseJSONDecimal(string(rawElem))
		if !ok {
			return nil
		}
		key := jsonDecimalKey(dec)
		if u.seenNum == nil {
			u.seenNum = make(map[jsonDecimalKey]int, 8)
		}
		if prev, dup := u.seenNum[key]; dup {
			return fmt.Errorf("%s: duplicate array items at indices %d and %d", path.format(), prev, idx)
		}
		u.seenNum[key] = idx
	default:
		for _, prev := range u.compounds {
			if jsonEqualRawValues(prev.raw, rawElem) {
				return fmt.Errorf("%s: duplicate array items at indices %d and %d", path.format(), prev.index, idx)
			}
		}
		u.compounds = append(u.compounds, indexedRawValue{index: idx, raw: bytes.Clone(rawElem)})
	}
	return nil
}

func (s *Schema) validateStreamArray(
	path *pathStack,
	schema map[string]any,
	dec *jsontext.Decoder,
	src []byte,
	depth int,
	deterministic bool,
) error {
	minItems, hasMin := toInt(schema["minItems"])
	maxItems, hasMax := toInt(schema["maxItems"])
	unique, _ := schema["uniqueItems"].(bool)
	prefixItems, _ := schema["prefixItems"].([]any)
	itemSchema, hasItems := schema["items"]
	containsSchema, hasContains := schema["contains"]
	unevalItems, hasUnevalItems := schema["unevaluatedItems"]

	// Fast skip if no array constraints at all.
	if !hasMin && !hasMax && !unique && len(prefixItems) == 0 && !hasItems && !hasContains && !hasUnevalItems {
		if err := dec.SkipValue(); err != nil {
			return wrapJSONSyntaxErr(err)
		}
		return nil
	}

	if _, err := dec.ReadToken(); err != nil {
		return wrapJSONSyntaxErr(err)
	}

	var tracker uniqueItemsTracker
	if unique {
		tracker = newUniqueItemsTracker()
	}
	containsMatches := 0
	count := 0

	for dec.PeekKind() != ']' {
		if dec.PeekKind() == 0 {
			_, err := dec.ReadToken()
			return wrapJSONSyntaxErr(err)
		}

		var elemSchema any
		hasElemSchema := false
		if count < len(prefixItems) {
			elemSchema = prefixItems[count]
			hasElemSchema = true
		} else if hasItems {
			elemSchema = itemSchema
			hasElemSchema = true
		}

		if !unique && !hasContains {
			// Single-pass streaming path: no ReadValue buffering needed.
			switch {
			case hasElemSchema:
				path.pushIndex(count)
				_, err := s.validateStreamSubschema(path, elemSchema, dec, src, depth+1, false, deterministic)
				path.pop()
				if err != nil {
					return err
				}
			case hasUnevalItems:
				path.pushIndex(count)
				_, err := s.validateStreamSubschema(path, unevalItems, dec, src, depth+1, false, deterministic)
				path.pop()
				if err != nil {
					return err
				}
			default:
				if err := dec.SkipValue(); err != nil {
					return wrapJSONSyntaxErr(err)
				}
			}
		} else {
			rawElem, err := dec.ReadValue()
			if err != nil {
				return wrapJSONSyntaxErr(err)
			}
			if unique {
				if err := tracker.checkAndAdd(path, count, rawElem); err != nil {
					return err
				}
			}
			if hasElemSchema {
				path.pushIndex(count)
				_, err := s.validateStreamSubschemaRaw(path, elemSchema, rawElem, depth+1, false, deterministic)
				path.pop()
				if err != nil {
					return err
				}
			}
			matchedContains := false
			if hasContains {
				path.pushIndex(count)
				_, cErr := s.validateStreamSubschemaRaw(path, containsSchema, rawElem, depth+1, false, deterministic)
				path.pop()
				if cErr == nil {
					containsMatches++
					matchedContains = true
				}
			}
			if !hasElemSchema && !matchedContains && hasUnevalItems {
				path.pushIndex(count)
				_, err := s.validateStreamSubschemaRaw(path, unevalItems, rawElem, depth+1, false, deterministic)
				path.pop()
				if err != nil {
					return err
				}
			}
		}
		count++
	}

	if _, err := dec.ReadToken(); err != nil {
		return wrapJSONSyntaxErr(err)
	}

	if hasMin && count < minItems {
		return fmt.Errorf("%s: array length %d < minItems %d", path.format(), count, minItems)
	}
	if hasMax && count > maxItems {
		return fmt.Errorf("%s: array length %d > maxItems %d", path.format(), count, maxItems)
	}
	if hasContains {
		minContains := 1
		if mc, ok := toInt(schema["minContains"]); ok {
			minContains = mc
		}
		if containsMatches < minContains {
			return fmt.Errorf("%s: array contains %d matching item(s), want at least %d", path.format(), containsMatches, minContains)
		}
		if maxContains, ok := toInt(schema["maxContains"]); ok && containsMatches > maxContains {
			return fmt.Errorf("%s: array contains %d matching item(s), want at most %d", path.format(), containsMatches, maxContains)
		}
	}
	return nil
}

type keyBitset struct {
	bits uint64
	ext  []bool
}

func (b *keyBitset) init(n int) {
	if n > 64 {
		b.ext = make([]bool, n)
	}
}

func (b *keyBitset) set(idx int) {
	if idx >= 0 && idx < 64 {
		b.bits |= uint64(1) << idx
	} else if idx >= 64 {
		b.ext[idx] = true
	}
}

func (b *keyBitset) has(idx int) bool {
	if idx >= 0 && idx < 64 {
		return (b.bits & (uint64(1) << idx)) != 0
	}
	if idx >= 64 {
		return b.ext[idx]
	}
	return false
}

func keyMatches(kb []byte, kEsc string, isEsc bool, target string) bool {
	if isEsc {
		return kEsc == target
	}
	return string(kb) == target
}

func keyAsString(kb []byte, kEsc string, isEsc bool) string {
	if isEsc {
		return kEsc
	}
	return string(kb)
}

func (a *evalAnnotations) hasKey(kb []byte, kEsc string, isEsc bool) bool {
	if a == nil || len(a.props) == 0 {
		return false
	}
	if isEsc {
		return a.props[kEsc]
	}
	return a.props[string(kb)]
}

func isUnconstrainedObjectSchema(schema map[string]any) bool {
	for k := range schema {
		switch k {
		case "minProperties", "maxProperties", "required",
			"dependentRequired", "dependentSchemas", "propertyNames",
			"properties", "patternProperties", "additionalProperties",
			"unevaluatedProperties":
			return false
		}
	}
	return true
}

func (s *Schema) validatePropertyName(path *pathStack, propNamesSchema any, kb []byte, kEsc string, isEsc bool, depth int, deterministic bool) error {
	var rawBuf [128]byte
	var rawKey []byte
	if !isEsc {
		if len(kb)+2 <= len(rawBuf) {
			rawBuf[0] = '"'
			copy(rawBuf[1:], kb)
			rawBuf[len(kb)+1] = '"'
			rawKey = rawBuf[:len(kb)+2]
		} else {
			rawKey = make([]byte, len(kb)+2)
			rawKey[0] = '"'
			copy(rawKey[1:], kb)
			rawKey[len(kb)+1] = '"'
		}
	} else {
		var err error
		rawKey, err = json.Marshal(kEsc)
		if err != nil {
			return err
		}
	}
	if _, err := s.validateStreamSubschemaRaw(path, propNamesSchema, rawKey, depth+1, false, deterministic); err != nil {
		return fmt.Errorf("%s: property name %q invalid: %w", path.format(), keyAsString(kb, kEsc, isEsc), err)
	}
	return nil
}

func (s *Schema) validateStreamObject(
	path *pathStack,
	schema map[string]any,
	dec *jsontext.Decoder,
	src []byte,
	depth int,
	priorAnn *evalAnnotations,
	collectAnnotations, deterministic bool,
) (evalAnnotations, error) {
	if !collectAnnotations && isUnconstrainedObjectSchema(schema) {
		if err := dec.SkipValue(); err != nil {
			return evalAnnotations{}, wrapJSONSyntaxErr(err)
		}
		return evalAnnotations{}, nil
	}

	if deterministic {
		rawObj, err := dec.ReadValue()
		if err != nil {
			return evalAnnotations{}, wrapJSONSyntaxErr(err)
		}
		return s.validateObjectDeterministic(path, schema, rawObj, depth, priorAnn, collectAnnotations)
	}

	if _, err := dec.ReadToken(); err != nil {
		return evalAnnotations{}, wrapJSONSyntaxErr(err)
	}
	objStart := dec.InputOffset() - 1

	minProps, hasMinProps := toInt(schema["minProperties"])
	maxProps, hasMaxProps := toInt(schema["maxProperties"])
	reqList, _ := schema["required"].([]any)
	depReq, _ := schema["dependentRequired"].(map[string]any)
	depSchemas, _ := schema["dependentSchemas"].(map[string]any)
	propNamesSchema, hasPropNames := schema["propertyNames"]
	props, _ := schema["properties"].(map[string]any)
	patProps, _ := schema["patternProperties"].(map[string]any)
	addProp, hasAddProp := schema["additionalProperties"]
	var unevalProp any
	var hasUnevalProp bool
	if s.hasUnevaluatedProps {
		unevalProp, hasUnevalProp = schema["unevaluatedProperties"]
	}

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

	var reqSeen keyBitset
	reqSeen.init(len(reqList))

	// Compact stack-allocated tracking for dependentRequired keys.
	var depReqKeysBuf [16]string
	depReqKeys := depReqKeysBuf[:0]
	var depReqSeen keyBitset
	if len(depReq) > 0 {
		addDepKey := func(k string) {
			if !slices.Contains(depReqKeys, k) {
				depReqKeys = append(depReqKeys, k)
			}
		}
		for trigger, rawReqs := range depReq {
			addDepKey(trigger)
			if reqs, ok := rawReqs.([]any); ok {
				for _, r := range reqs {
					if rk, ok := r.(string); ok {
						addDepKey(rk)
					}
				}
			}
		}
		depReqSeen.init(len(depReqKeys))
	}

	// Compact stack-allocated tracking for dependentSchemas triggers.
	var depSchemaTriggers []string
	var singleDepTrigger [1]string
	var depSchemaSeen keyBitset
	if len(depSchemas) > 0 {
		if len(depSchemas) == 1 {
			for k := range depSchemas {
				singleDepTrigger[0] = k
			}
			depSchemaTriggers = singleDepTrigger[:]
		} else {
			depSchemaTriggers = slices.Sorted(maps.Keys(depSchemas))
		}
		depSchemaSeen.init(len(depSchemaTriggers))
	}

	var localAnn evalAnnotations
	propCount := 0
	var matchedPatsBuf [4]string

	for dec.PeekKind() != '}' {
		if dec.PeekKind() == 0 {
			_, err := dec.ReadToken()
			return evalAnnotations{}, wrapJSONSyntaxErr(err)
		}

		kb, kEsc, isEsc, err := readStreamString(dec, src)
		if err != nil {
			return evalAnnotations{}, err
		}
		propCount++

		for idx, r := range reqList {
			if rk, ok := r.(string); ok && keyMatches(kb, kEsc, isEsc, rk) {
				reqSeen.set(idx)
				break
			}
		}
		for idx, dk := range depReqKeys {
			if keyMatches(kb, kEsc, isEsc, dk) {
				depReqSeen.set(idx)
				break
			}
		}
		for idx, trig := range depSchemaTriggers {
			if keyMatches(kb, kEsc, isEsc, trig) {
				depSchemaSeen.set(idx)
				break
			}
		}

		if hasPropNames {
			if err := s.validatePropertyName(path, propNamesSchema, kb, kEsc, isEsc, depth, false); err != nil {
				return s.reEvalObjectDeterministic(path, schema, src, objStart, depth, priorAnn, err)
			}
		}

		var pSchema any
		var hasProp bool
		if props != nil {
			if isEsc {
				pSchema, hasProp = props[kEsc]
			} else {
				pSchema, hasProp = props[string(kb)]
			}
		}

		matchedPats := matchedPatsBuf[:0]
		for _, pat := range sortedPatKeys {
			re, exists := s.patterns[pat]
			if !exists {
				return evalAnnotations{}, fmt.Errorf("%s: uncompiled patternProperties regex %q", path.format(), pat)
			}
			var matched bool
			if isEsc {
				matched = re.MatchString(kEsc)
			} else {
				matched = re.Match(kb)
			}
			if matched {
				matchedPats = append(matchedPats, pat)
			}
		}

		if !hasProp && len(matchedPats) == 0 {
			switch {
			case hasAddProp:
				switch ap := addProp.(type) {
				case bool:
					if !ap {
						err := fmt.Errorf("%s: unexpected additional property %q", path.format(), keyAsString(kb, kEsc, isEsc))
						return s.reEvalObjectDeterministic(path, schema, src, objStart, depth, priorAnn, err)
					}
					if err := dec.SkipValue(); err != nil {
						return evalAnnotations{}, wrapJSONSyntaxErr(err)
					}
					if collectAnnotations {
						localAnn.markProp(keyAsString(kb, kEsc, isEsc))
					}
				case map[string]any:
					if isEsc {
						path.pushKey(kEsc)
					} else {
						path.pushKeyBytes(kb)
					}
					_, err := s.validateStreamNode(path, ap, dec, src, depth+1, false, false)
					path.pop()
					if err != nil {
						return s.reEvalObjectDeterministic(path, schema, src, objStart, depth, priorAnn, err)
					}
					if collectAnnotations {
						localAnn.markProp(keyAsString(kb, kEsc, isEsc))
					}
				default:
					if err := dec.SkipValue(); err != nil {
						return evalAnnotations{}, wrapJSONSyntaxErr(err)
					}
				}
			case hasUnevalProp && len(depSchemas) == 0:
				if priorAnn.hasKey(kb, kEsc, isEsc) {
					if err := dec.SkipValue(); err != nil {
						return evalAnnotations{}, wrapJSONSyntaxErr(err)
					}
				} else {
					switch ue := unevalProp.(type) {
					case bool:
						if !ue {
							err := fmt.Errorf("%s: unexpected unevaluated property %q", path.format(), keyAsString(kb, kEsc, isEsc))
							return s.reEvalObjectDeterministic(path, schema, src, objStart, depth, priorAnn, err)
						}
						if err := dec.SkipValue(); err != nil {
							return evalAnnotations{}, wrapJSONSyntaxErr(err)
						}
						if collectAnnotations {
							localAnn.markProp(keyAsString(kb, kEsc, isEsc))
						}
					case map[string]any:
						if isEsc {
							path.pushKey(kEsc)
						} else {
							path.pushKeyBytes(kb)
						}
						_, err := s.validateStreamNode(path, ue, dec, src, depth+1, false, false)
						path.pop()
						if err != nil {
							return s.reEvalObjectDeterministic(path, schema, src, objStart, depth, priorAnn, err)
						}
						if collectAnnotations {
							localAnn.markProp(keyAsString(kb, kEsc, isEsc))
						}
					default:
						if err := dec.SkipValue(); err != nil {
							return evalAnnotations{}, wrapJSONSyntaxErr(err)
						}
					}
				}
			default:
				// No property, patternProperties, additionalProperties, or inline unevaluatedProperties applies: skip!
				if err := dec.SkipValue(); err != nil {
					return evalAnnotations{}, wrapJSONSyntaxErr(err)
				}
			}
			continue
		}

		// Matched properties and/or patternProperties.
		totalSubs := len(matchedPats)
		if hasProp {
			totalSubs++
		}
		if totalSubs == 1 {
			var sub any
			if hasProp {
				sub = pSchema
			} else {
				sub = patProps[matchedPats[0]]
			}
			if isEsc {
				path.pushKey(kEsc)
			} else {
				path.pushKeyBytes(kb)
			}
			_, err := s.validateStreamSubschema(path, sub, dec, src, depth+1, false, false)
			path.pop()
			if err != nil {
				return s.reEvalObjectDeterministic(path, schema, src, objStart, depth, priorAnn, err)
			}
		} else {
			valRaw, err := dec.ReadValue()
			if err != nil {
				return evalAnnotations{}, wrapJSONSyntaxErr(err)
			}
			if isEsc {
				path.pushKey(kEsc)
			} else {
				path.pushKeyBytes(kb)
			}
			if hasProp {
				if _, err := s.validateStreamSubschemaRaw(path, pSchema, valRaw, depth+1, false, false); err != nil {
					path.pop()
					return s.reEvalObjectDeterministic(path, schema, src, objStart, depth, priorAnn, err)
				}
			}
			for _, pat := range matchedPats {
				if _, err := s.validateStreamSubschemaRaw(path, patProps[pat], valRaw, depth+1, false, false); err != nil {
					path.pop()
					return s.reEvalObjectDeterministic(path, schema, src, objStart, depth, priorAnn, err)
				}
			}
			path.pop()
		}
		if collectAnnotations {
			localAnn.markProp(keyAsString(kb, kEsc, isEsc))
		}
	}

	if _, err := dec.ReadToken(); err != nil {
		return evalAnnotations{}, wrapJSONSyntaxErr(err)
	}
	objEnd := dec.InputOffset()

	if hasMinProps && propCount < minProps {
		return evalAnnotations{}, fmt.Errorf("%s: object has %d properties < minProperties %d", path.format(), propCount, minProps)
	}
	if hasMaxProps && propCount > maxProps {
		return evalAnnotations{}, fmt.Errorf("%s: object has %d properties > maxProperties %d", path.format(), propCount, maxProps)
	}

	for idx, r := range reqList {
		rk, ok := r.(string)
		if !ok {
			continue
		}
		if !reqSeen.has(idx) {
			return evalAnnotations{}, fmt.Errorf("%s: missing required property %q", path.format(), rk)
		}
	}

	if len(depReq) > 0 {
		if err := checkDependentRequiredBitset(path, depReq, depReqKeys, &depReqSeen); err != nil {
			return evalAnnotations{}, err
		}
	}

	if len(depSchemas) > 0 {
		rawObj := src[objStart:objEnd]
		for idx, trig := range depSchemaTriggers {
			if !depSchemaSeen.has(idx) {
				continue
			}
			depAnn, err := s.validateStreamSubschemaRaw(path, depSchemas[trig], rawObj, depth+1, collectAnnotations, false)
			if err != nil {
				return evalAnnotations{}, err
			}
			if collectAnnotations {
				localAnn.merge(depAnn)
			}
		}
		if hasUnevalProp {
			if err := s.validateUnevaluatedOnRawObject(path, unevalProp, rawObj, depth, priorAnn, &localAnn, collectAnnotations, false); err != nil {
				return evalAnnotations{}, err
			}
		}
	}

	return localAnn, nil
}

func (s *Schema) reEvalObjectDeterministic(
	path *pathStack,
	schema map[string]any,
	src []byte,
	objStart int64,
	depth int,
	priorAnn *evalAnnotations,
	origErr error,
) (evalAnnotations, error) {
	var synErr *jsonSyntaxError
	if errors.As(origErr, &synErr) {
		return evalAnnotations{}, origErr
	}
	if objStart < 0 || objStart >= int64(len(src)) || src[objStart] != '{' {
		return evalAnnotations{}, origErr
	}
	if _, detErr := s.validateObjectDeterministic(path, schema, src[objStart:], depth, priorAnn, false); detErr != nil {
		return evalAnnotations{}, detErr
	}
	return evalAnnotations{}, origErr
}

type rawObjectEntry struct {
	key    string
	rawVal []byte
}

func (s *Schema) validateObjectDeterministic(
	path *pathStack,
	schema map[string]any,
	objTail []byte,
	depth int,
	priorAnn *evalAnnotations,
	collectAnnotations bool,
) (evalAnnotations, error) {
	p := acquireDecoder(objTail)
	defer releaseDecoder(p, len(objTail))

	if _, err := p.dec.ReadToken(); err != nil {
		return evalAnnotations{}, wrapJSONSyntaxErr(err)
	}

	var entries []rawObjectEntry
	for p.dec.PeekKind() != '}' {
		if p.dec.PeekKind() == 0 {
			_, err := p.dec.ReadToken()
			return evalAnnotations{}, wrapJSONSyntaxErr(err)
		}
		kt, err := p.dec.ReadToken()
		if err != nil {
			return evalAnnotations{}, wrapJSONSyntaxErr(err)
		}
		k := kt.String()
		rawVal, err := p.dec.ReadValue()
		if err != nil {
			return evalAnnotations{}, wrapJSONSyntaxErr(err)
		}
		endOff := p.dec.InputOffset()
		startOff := endOff - int64(len(rawVal))
		var valSlice []byte
		if startOff >= 0 && endOff <= int64(len(objTail)) && len(rawVal) > 0 && objTail[startOff] == rawVal[0] && objTail[endOff-1] == rawVal[len(rawVal)-1] {
			valSlice = objTail[startOff:endOff]
		} else {
			valSlice = bytes.Clone(rawVal)
		}
		entries = append(entries, rawObjectEntry{key: k, rawVal: valSlice})
	}
	if _, err := p.dec.ReadToken(); err != nil {
		return evalAnnotations{}, wrapJSONSyntaxErr(err)
	}
	objEnd := p.dec.InputOffset()
	rawObj := objTail[:objEnd]

	slices.SortFunc(entries, func(a, b rawObjectEntry) int {
		return strings.Compare(a.key, b.key)
	})

	hasKey := func(target string) bool {
		_, found := slices.BinarySearchFunc(entries, target, func(e rawObjectEntry, t string) int {
			return strings.Compare(e.key, t)
		})
		return found
	}

	var localAnn evalAnnotations
	trackAnn := collectAnnotations
	if !trackAnn && s.hasUnevaluatedProps {
		_, trackAnn = schema["unevaluatedProperties"]
	}

	if minProps, ok := toInt(schema["minProperties"]); ok && len(entries) < minProps {
		return evalAnnotations{}, fmt.Errorf("%s: object has %d properties < minProperties %d", path.format(), len(entries), minProps)
	}
	if maxProps, ok := toInt(schema["maxProperties"]); ok && len(entries) > maxProps {
		return evalAnnotations{}, fmt.Errorf("%s: object has %d properties > maxProperties %d", path.format(), len(entries), maxProps)
	}

	if reqList, ok := schema["required"].([]any); ok {
		for _, r := range reqList {
			reqKey, ok := r.(string)
			if !ok {
				continue
			}
			if !hasKey(reqKey) {
				return evalAnnotations{}, fmt.Errorf("%s: missing required property %q", path.format(), reqKey)
			}
		}
	}

	if depReq, ok := schema["dependentRequired"].(map[string]any); ok {
		for _, trigger := range slices.Sorted(maps.Keys(depReq)) {
			if !hasKey(trigger) {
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
				if !hasKey(reqKey) {
					return evalAnnotations{}, fmt.Errorf("%s: property %q requires dependent property %q", path.format(), trigger, reqKey)
				}
			}
		}
	}

	if depSchemas, ok := schema["dependentSchemas"].(map[string]any); ok {
		for _, trigger := range slices.Sorted(maps.Keys(depSchemas)) {
			if !hasKey(trigger) {
				continue
			}
			depAnn, err := s.validateStreamSubschemaRaw(path, depSchemas[trigger], rawObj, depth+1, trackAnn, true)
			if err != nil {
				return evalAnnotations{}, err
			}
			if trackAnn {
				localAnn.merge(depAnn)
			}
		}
	}

	if propNamesSchema, exists := schema["propertyNames"]; exists {
		for _, e := range entries {
			if err := s.validatePropertyName(path, propNamesSchema, nil, e.key, true, depth, true); err != nil {
				return evalAnnotations{}, err
			}
		}
	}

	props, _ := schema["properties"].(map[string]any)
	patProps, _ := schema["patternProperties"].(map[string]any)
	var sortedPatKeys []string
	if len(patProps) > 0 {
		sortedPatKeys = slices.Sorted(maps.Keys(patProps))
	}
	addProp, hasAddProp := schema["additionalProperties"]

	for _, e := range entries {
		matched := false
		if props != nil {
			if pSchema, exists := props[e.key]; exists {
				matched = true
				path.pushKey(e.key)
				_, err := s.validateStreamSubschemaRaw(path, pSchema, e.rawVal, depth+1, false, true)
				path.pop()
				if err != nil {
					return evalAnnotations{}, err
				}
				if trackAnn {
					localAnn.markProp(e.key)
				}
			}
		}
		for _, pat := range sortedPatKeys {
			re, exists := s.patterns[pat]
			if !exists {
				return evalAnnotations{}, fmt.Errorf("%s: uncompiled patternProperties regex %q", path.format(), pat)
			}
			if re.MatchString(e.key) {
				matched = true
				path.pushKey(e.key)
				_, err := s.validateStreamSubschemaRaw(path, patProps[pat], e.rawVal, depth+1, false, true)
				path.pop()
				if err != nil {
					return evalAnnotations{}, err
				}
				if trackAnn {
					localAnn.markProp(e.key)
				}
			}
		}
		if !matched && hasAddProp {
			switch ap := addProp.(type) {
			case bool:
				if !ap {
					return evalAnnotations{}, fmt.Errorf("%s: unexpected additional property %q", path.format(), e.key)
				}
				if trackAnn {
					localAnn.markProp(e.key)
				}
			case map[string]any:
				path.pushKey(e.key)
				_, err := s.validateStreamSubschemaRaw(path, ap, e.rawVal, depth+1, false, true)
				path.pop()
				if err != nil {
					return evalAnnotations{}, err
				}
				if trackAnn {
					localAnn.markProp(e.key)
				}
			}
		}
	}

	if s.hasUnevaluatedProps {
		if uneval, exists := schema["unevaluatedProperties"]; exists {
			for _, e := range entries {
				if priorAnn.hasKey(nil, e.key, true) || localAnn.hasKey(nil, e.key, true) {
					continue
				}
				switch ue := uneval.(type) {
				case bool:
					if !ue {
						return evalAnnotations{}, fmt.Errorf("%s: unexpected unevaluated property %q", path.format(), e.key)
					}
					if collectAnnotations {
						localAnn.markProp(e.key)
					}
				case map[string]any:
					path.pushKey(e.key)
					_, err := s.validateStreamSubschemaRaw(path, ue, e.rawVal, depth+1, false, true)
					path.pop()
					if err != nil {
						return evalAnnotations{}, err
					}
					if collectAnnotations {
						localAnn.markProp(e.key)
					}
				}
			}
		}
	}

	return localAnn, nil
}

func (s *Schema) validateUnevaluatedOnRawObject(
	path *pathStack,
	uneval any,
	rawObj []byte,
	depth int,
	priorAnn, localAnn *evalAnnotations,
	collectAnnotations, deterministic bool,
) error {
	p := acquireDecoder(rawObj)
	defer releaseDecoder(p, len(rawObj))
	if _, err := p.dec.ReadToken(); err != nil {
		return wrapJSONSyntaxErr(err)
	}
	var entries []rawObjectEntry
	for p.dec.PeekKind() != '}' {
		kt, err := p.dec.ReadToken()
		if err != nil {
			return wrapJSONSyntaxErr(err)
		}
		k := kt.String()
		if priorAnn.hasKey(nil, k, true) || localAnn.hasKey(nil, k, true) {
			if err := p.dec.SkipValue(); err != nil {
				return wrapJSONSyntaxErr(err)
			}
			continue
		}
		rawVal, err := p.dec.ReadValue()
		if err != nil {
			return wrapJSONSyntaxErr(err)
		}
		entries = append(entries, rawObjectEntry{key: k, rawVal: bytes.Clone(rawVal)})
	}
	if _, err := p.dec.ReadToken(); err != nil {
		return wrapJSONSyntaxErr(err)
	}
	if len(entries) == 0 {
		return nil
	}
	slices.SortFunc(entries, func(a, b rawObjectEntry) int {
		return strings.Compare(a.key, b.key)
	})
	for _, e := range entries {
		switch ue := uneval.(type) {
		case bool:
			if !ue {
				return fmt.Errorf("%s: unexpected unevaluated property %q", path.format(), e.key)
			}
			if collectAnnotations {
				localAnn.markProp(e.key)
			}
		case map[string]any:
			path.pushKey(e.key)
			_, err := s.validateStreamSubschemaRaw(path, ue, e.rawVal, depth+1, false, deterministic)
			path.pop()
			if err != nil {
				return err
			}
			if collectAnnotations {
				localAnn.markProp(e.key)
			}
		}
	}
	return nil
}

func checkDependentRequiredBitset(path *pathStack, depReq map[string]any, keys []string, seen *keyBitset) error {
	hasKey := func(target string) bool {
		for idx, k := range keys {
			if k == target {
				return seen.has(idx)
			}
		}
		return false
	}
	for trigger, rawReqs := range depReq {
		if !hasKey(trigger) {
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
			if !hasKey(reqKey) {
				if len(depReq) <= 1 {
					return fmt.Errorf("%s: property %q requires dependent property %q", path.format(), trigger, reqKey)
				}
				for _, sortedTrigger := range slices.Sorted(maps.Keys(depReq)) {
					if !hasKey(sortedTrigger) {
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
						if !hasKey(sReqKey) {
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

func jsonEqualPrimitive(schemaVal any, kind jsontext.Kind, bVal bool, rawBytes []byte, escStr string, isEscaped bool) bool {
	switch kind {
	case 'n':
		return schemaVal == nil
	case 't', 'f':
		sb, ok := schemaVal.(bool)
		return ok && sb == bVal
	case '"':
		ss, ok := schemaVal.(string)
		if !ok {
			return false
		}
		if isEscaped {
			return ss == escStr
		}
		return ss == string(rawBytes)
	case '0':
		snum, ok := schemaVal.(json.Number)
		if !ok {
			return false
		}
		if snum.String() == string(rawBytes) {
			return true
		}
		cmp, ok := compareJSONNumbers(snum.String(), string(rawBytes))
		return ok && cmp == 0
	default:
		return false
	}
}

func jsonEqualSchemaAndRaw(schemaVal any, rawVal []byte) bool {
	p := acquireDecoder(rawVal)
	defer releaseDecoder(p, len(rawVal))
	return jsonEqualSchemaAndDecoder(schemaVal, p.dec)
}

func jsonEqualSchemaAndDecoder(schemaVal any, dec *jsontext.Decoder) bool {
	kind := dec.PeekKind()
	switch kind {
	case 'n':
		if _, err := dec.ReadToken(); err != nil {
			return false
		}
		return schemaVal == nil
	case 't', 'f':
		tok, err := dec.ReadToken()
		if err != nil {
			return false
		}
		sb, ok := schemaVal.(bool)
		return ok && sb == tok.Bool()
	case '"':
		tok, err := dec.ReadToken()
		if err != nil {
			return false
		}
		ss, ok := schemaVal.(string)
		return ok && ss == tok.String()
	case '0':
		rawNum, err := dec.ReadValue()
		if err != nil {
			return false
		}
		snum, ok := schemaVal.(json.Number)
		if !ok {
			return false
		}
		if snum.String() == string(rawNum) {
			return true
		}
		cmp, ok := compareJSONNumbers(snum.String(), string(rawNum))
		return ok && cmp == 0
	case '[':
		sa, ok := schemaVal.([]any)
		if !ok {
			return false
		}
		if _, err := dec.ReadToken(); err != nil {
			return false
		}
		idx := 0
		for dec.PeekKind() != ']' {
			if idx >= len(sa) {
				return false
			}
			if !jsonEqualSchemaAndDecoder(sa[idx], dec) {
				return false
			}
			idx++
		}
		if _, err := dec.ReadToken(); err != nil {
			return false
		}
		return idx == len(sa)
	case '{':
		sm, ok := schemaVal.(map[string]any)
		if !ok {
			return false
		}
		if _, err := dec.ReadToken(); err != nil {
			return false
		}
		seen := 0
		for dec.PeekKind() != '}' {
			kt, err := dec.ReadToken()
			if err != nil {
				return false
			}
			k := kt.String()
			expected, exists := sm[k]
			if !exists {
				return false
			}
			if !jsonEqualSchemaAndDecoder(expected, dec) {
				return false
			}
			seen++
		}
		if _, err := dec.ReadToken(); err != nil {
			return false
		}
		return seen == len(sm)
	default:
		return false
	}
}

func jsonEqualRawValues(a, b []byte) bool {
	if bytes.Equal(a, b) {
		return true
	}
	pa := acquireDecoder(a)
	defer releaseDecoder(pa, len(a))
	pb := acquireDecoder(b)
	defer releaseDecoder(pb, len(b))
	return jsonEqualDecoders(pa.dec, pb.dec)
}

func jsonEqualDecoders(da, db *jsontext.Decoder) bool {
	ka := da.PeekKind()
	kb := db.PeekKind()
	if ka != kb {
		return false
	}
	switch ka {
	case 'n':
		_, errA := da.ReadToken()
		_, errB := db.ReadToken()
		return errA == nil && errB == nil
	case 't', 'f':
		ta, errA := da.ReadToken()
		tb, errB := db.ReadToken()
		return errA == nil && errB == nil && ta.Bool() == tb.Bool()
	case '"':
		ta, errA := da.ReadToken()
		tb, errB := db.ReadToken()
		return errA == nil && errB == nil && ta.String() == tb.String()
	case '0':
		ra, errA := da.ReadValue()
		rb, errB := db.ReadValue()
		if errA != nil || errB != nil {
			return false
		}
		if bytes.Equal(ra, rb) {
			return true
		}
		cmp, ok := compareJSONNumbers(string(ra), string(rb))
		return ok && cmp == 0
	case '[':
		if _, err := da.ReadToken(); err != nil {
			return false
		}
		if _, err := db.ReadToken(); err != nil {
			return false
		}
		for {
			endA := da.PeekKind() == ']'
			endB := db.PeekKind() == ']'
			if endA || endB {
				if endA != endB {
					return false
				}
				_, errA := da.ReadToken()
				_, errB := db.ReadToken()
				return errA == nil && errB == nil
			}
			if !jsonEqualDecoders(da, db) {
				return false
			}
		}
	case '{':
		entriesA, err := readSortedRawObjectEntries(da)
		if err != nil {
			return false
		}
		entriesB, err := readSortedRawObjectEntries(db)
		if err != nil {
			return false
		}
		if len(entriesA) != len(entriesB) {
			return false
		}
		for i := range entriesA {
			if entriesA[i].key != entriesB[i].key {
				return false
			}
			if !jsonEqualRawValues(entriesA[i].rawVal, entriesB[i].rawVal) {
				return false
			}
		}
		return true
	default:
		return false
	}
}

func readSortedRawObjectEntries(dec *jsontext.Decoder) ([]rawObjectEntry, error) {
	if _, err := dec.ReadToken(); err != nil {
		return nil, err
	}
	var entries []rawObjectEntry
	for dec.PeekKind() != '}' {
		kt, err := dec.ReadToken()
		if err != nil {
			return nil, err
		}
		key := kt.String()
		rawVal, err := dec.ReadValue()
		if err != nil {
			return nil, err
		}
		entries = append(entries, rawObjectEntry{
			key:    key,
			rawVal: bytes.Clone(rawVal),
		})
	}
	if _, err := dec.ReadToken(); err != nil {
		return nil, err
	}
	slices.SortFunc(entries, func(a, b rawObjectEntry) int {
		return strings.Compare(a.key, b.key)
	})
	return entries, nil
}
