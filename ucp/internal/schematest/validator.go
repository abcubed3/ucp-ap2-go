// Package schematest implements a pure-Go JSON Schema Draft 2020-12 subset
// validator shared by runtime wire payload validation in [ucp/spec] and
// schema conformance tests in [ucp/schema].
package schematest

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/mail"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// Schema represents a compiled JSON Schema Draft 2020-12 document.
type Schema struct {
	root     map[string]any
	patterns map[string]*regexp.Regexp
}

// Compile parses a Draft 2020-12 JSON Schema document and pre-compiles all
// "pattern" regular expressions so runtime validation performs no regexp.Compile calls.
func Compile(raw []byte) (*Schema, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var doc map[string]any
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("schema: invalid schema JSON: %w", err)
	}
	if doc == nil {
		return nil, errors.New("schema: schema must be a JSON object")
	}
	patterns := make(map[string]*regexp.Regexp)
	if err := collectPatterns(doc, patterns); err != nil {
		return nil, err
	}
	return &Schema{
		root:     doc,
		patterns: patterns,
	}, nil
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
	return s.validateNode("$", s.root, val, 0)
}

// ValidateDefJSON validates a JSON payload against #/$defs/<defName>.
func (s *Schema) ValidateDefJSON(defName string, instance []byte) error {
	val, err := decodeJSON(instance)
	if err != nil {
		return err
	}
	target, err := s.resolvePointer("#/$defs/" + defName)
	if err != nil {
		return err
	}
	return s.validateNode("$", target, val, 0)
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

func (s *Schema) validateNode(path string, schema map[string]any, val any, depth int) error {
	if depth > maxRefDepth {
		return fmt.Errorf("%s: schema $ref recursion limit exceeded", path)
	}

	if ref, ok := schema["$ref"].(string); ok && ref != "" {
		target, err := s.resolvePointer(ref)
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		if err := s.validateNode(path, target, val, depth+1); err != nil {
			return err
		}
	}

	if err := s.validateCombinators(path, schema, val, depth); err != nil {
		return err
	}
	if err := validateConstAndEnum(path, schema, val); err != nil {
		return err
	}
	if err := validateType(path, schema, val); err != nil {
		return err
	}

	switch typed := val.(type) {
	case string:
		return s.validateString(path, schema, typed)
	case json.Number:
		return validateNumber(path, schema, typed)
	case []any:
		return s.validateArray(path, schema, typed, depth)
	case map[string]any:
		return s.validateObject(path, schema, typed, depth)
	default:
		return nil
	}
}

func (s *Schema) resolvePointer(ref string) (map[string]any, error) {
	if !strings.HasPrefix(ref, "#/") {
		return nil, fmt.Errorf("unsupported external $ref %q", ref)
	}
	parts := strings.Split(ref[2:], "/")
	var cur any = s.root
	for _, p := range parts {
		p = strings.ReplaceAll(strings.ReplaceAll(p, "~1", "/"), "~0", "~")
		m, ok := cur.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("cannot resolve $ref %q", ref)
		}
		next, exists := m[p]
		if !exists {
			return nil, fmt.Errorf("missing $ref target %q", ref)
		}
		cur = next
	}
	res, ok := cur.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("$ref %q does not resolve to schema object", ref)
	}
	return res, nil
}

func (s *Schema) validateCombinators(path string, schema map[string]any, val any, depth int) error {
	if allOf, ok := schema["allOf"].([]any); ok {
		for _, sub := range allOf {
			sm, ok := sub.(map[string]any)
			if !ok {
				continue
			}
			if err := s.validateNode(path, sm, val, depth+1); err != nil {
				return err
			}
		}
	}
	if anyOf, ok := schema["anyOf"].([]any); ok {
		matched := false
		for _, sub := range anyOf {
			sm, ok := sub.(map[string]any)
			if !ok {
				continue
			}
			if s.validateNode(path, sm, val, depth+1) == nil {
				matched = true
				break
			}
		}
		if !matched {
			return fmt.Errorf("%s: value did not match anyOf schemas", path)
		}
	}
	if oneOf, ok := schema["oneOf"].([]any); ok {
		matches := 0
		for _, sub := range oneOf {
			sm, ok := sub.(map[string]any)
			if !ok {
				continue
			}
			if s.validateNode(path, sm, val, depth+1) == nil {
				matches++
			}
		}
		if matches != 1 {
			return fmt.Errorf("%s: value matched %d oneOf schemas, want 1", path, matches)
		}
	}
	if notRaw, ok := schema["not"].(map[string]any); ok {
		if s.validateNode(path, notRaw, val, depth+1) == nil {
			return fmt.Errorf("%s: value matched disallowed 'not' schema", path)
		}
	}
	return nil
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
	case "email":
		if _, err := mail.ParseAddress(val); err != nil {
			return fmt.Errorf("%s: invalid email %q", path, val)
		}
	case "date-time":
		if _, err := time.Parse(time.RFC3339, val); err != nil {
			return fmt.Errorf("%s: invalid date-time %q", path, val)
		}
	}
	return nil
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
	return nil
}

func (s *Schema) validateArray(path string, schema map[string]any, arr []any, depth int) error {
	if minItems, ok := toInt(schema["minItems"]); ok && len(arr) < minItems {
		return fmt.Errorf("%s: array length %d < minItems %d", path, len(arr), minItems)
	}
	if maxItems, ok := toInt(schema["maxItems"]); ok && len(arr) > maxItems {
		return fmt.Errorf("%s: array length %d > maxItems %d", path, len(arr), maxItems)
	}
	if itemSchema, ok := schema["items"].(map[string]any); ok {
		for i, elem := range arr {
			elemPath := fmt.Sprintf("%s[%d]", path, i)
			if err := s.validateNode(elemPath, itemSchema, elem, depth+1); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *Schema) validateObject(path string, schema map[string]any, obj map[string]any, depth int) error {
	if reqList, ok := schema["required"].([]any); ok {
		for _, r := range reqList {
			reqKey, ok := r.(string)
			if !ok {
				continue
			}
			if _, exists := obj[reqKey]; !exists {
				return fmt.Errorf("%s: missing required property %q", path, reqKey)
			}
		}
	}

	props, _ := schema["properties"].(map[string]any)
	for k, v := range obj {
		propPath := path + "." + k
		if props != nil {
			if pSchema, ok := props[k].(map[string]any); ok {
				if err := s.validateNode(propPath, pSchema, v, depth+1); err != nil {
					return err
				}
				continue
			}
		}
		if addProp, exists := schema["additionalProperties"]; exists {
			switch ap := addProp.(type) {
			case bool:
				if !ap {
					return fmt.Errorf("%s: unexpected additional property %q", path, k)
				}
			case map[string]any:
				if err := s.validateNode(propPath, ap, v, depth+1); err != nil {
					return err
				}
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
	ba, err1 := json.Marshal(a)
	bb, err2 := json.Marshal(b)
	return err1 == nil && err2 == nil && bytes.Equal(ba, bb)
}
