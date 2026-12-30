// Package jcs implements RFC 8785 JSON Canonicalization Scheme (JCS)
// with UTF-16 code-unit object key sorting, duplicate-key rejection,
// ECMAScript number formatting, and copy-safe sync.Pool buffer reuse.
package jcs

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"strconv"
	"sync"
	"unicode/utf16"
	"unicode/utf8"
)

const (
	maxNestingDepth     = 512
	maxPooledBufferCap  = 64 * 1024
	maxPooledNodesCap   = 512
	maxPooledMembersCap = 512
	maxPooledScratchCap = maxPooledBufferCap
	maxPooledFrameDepth = 32
)

var (
	// ErrInvalidJSON indicates malformed JSON input or invalid UTF-8.
	ErrInvalidJSON = errors.New("jcs: invalid JSON")
	// ErrDuplicateKey indicates an object contains duplicate member names.
	ErrDuplicateKey = errors.New("jcs: duplicate object key")
	// ErrInvalidNumber indicates a non-finite or unparseable JSON number.
	ErrInvalidNumber = errors.New("jcs: invalid JSON number")
	// ErrMaxDepthExceeded indicates JSON nesting exceeded maxNestingDepth.
	ErrMaxDepthExceeded = errors.New("jcs: maximum nesting depth exceeded")
)

var bufPool = sync.Pool{
	New: func() any {
		return bytes.NewBuffer(make([]byte, 0, 1024))
	},
}

type parserState struct {
	nodes     []jcsNode
	members   []member
	scratch   []byte
	arrFrames [][]jcsNode
	objFrames [][]member
}

var parserPool = sync.Pool{
	New: func() any {
		return &parserState{
			nodes:     make([]jcsNode, 0, 32),
			members:   make([]member, 0, 32),
			scratch:   make([]byte, 0, 256),
			arrFrames: make([][]jcsNode, 0, 8),
			objFrames: make([][]member, 0, 8),
		}
	},
}

func putParserState(s *parserState, hadErr bool) {
	if cap(s.nodes) > maxPooledNodesCap ||
		cap(s.members) > maxPooledMembersCap ||
		cap(s.scratch) > maxPooledScratchCap ||
		len(s.arrFrames) > maxPooledFrameDepth ||
		len(s.objFrames) > maxPooledFrameDepth {
		return
	}
	for i := range s.arrFrames {
		if cap(s.arrFrames[i]) > maxPooledNodesCap {
			return
		}
		if hadErr {
			f := s.arrFrames[i]
			clear(f[:cap(f)])
			s.arrFrames[i] = f[:0]
		}
	}
	for i := range s.objFrames {
		if cap(s.objFrames[i]) > maxPooledMembersCap {
			return
		}
		if hadErr {
			f := s.objFrames[i]
			clear(f[:cap(f)])
			s.objFrames[i] = f[:0]
		}
	}
	clear(s.nodes)
	s.nodes = s.nodes[:0]
	clear(s.members)
	s.members = s.members[:0]
	clear(s.scratch)
	s.scratch = s.scratch[:0]
	parserPool.Put(s)
}

// Canonicalize parses raw JSON and returns its RFC 8785 canonical byte slice.
// It rejects invalid UTF-8, duplicate object keys, lone surrogates, and
// non-finite numbers. The returned slice is always a fresh allocation safe
// from sync.Pool aliasing.
func Canonicalize(raw []byte) ([]byte, error) {
	return canonicalize(raw, "", false)
}

// CanonicalizeExcluding parses raw as a top-level JSON object, excludes
// top-level member excludeTopLevelKey (if present, while still rejecting
// duplicate occurrences of that key), and returns its RFC 8785 canonical byte
// slice. Nested objects with keys matching excludeTopLevelKey are preserved.
// The returned slice is always a fresh allocation safe from sync.Pool aliasing.
func CanonicalizeExcluding(raw []byte, excludeTopLevelKey string) ([]byte, error) {
	return canonicalize(raw, excludeTopLevelKey, true)
}

func canonicalize(raw []byte, excludeKey string, requireObject bool) ([]byte, error) {
	buf := bufPool.Get().(*bytes.Buffer)
	buf.Reset()
	defer func() {
		buf.Reset()
		if buf.Cap() <= maxPooledBufferCap {
			bufPool.Put(buf)
		}
	}()

	if err := canonicalizeInto(raw, buf, excludeKey, requireObject); err != nil {
		return nil, err
	}

	out := make([]byte, buf.Len())
	copy(out, buf.Bytes())
	return out, nil
}

// DigestSHA256Base64URL canonicalizes raw JSON per RFC 8785 and returns the
// unpadded base64url-encoded SHA-256 digest of the canonical representation.
func DigestSHA256Base64URL(raw []byte) (string, error) {
	return digestSHA256Base64URL(raw, "", false)
}

// DigestSHA256Base64URLExcluding canonicalizes raw as a top-level JSON object
// excluding excludeTopLevelKey per RFC 8785 and returns the unpadded
// base64url-encoded SHA-256 digest without allocating a separate output copy.
func DigestSHA256Base64URLExcluding(raw []byte, excludeTopLevelKey string) (string, error) {
	return digestSHA256Base64URL(raw, excludeTopLevelKey, true)
}

func digestSHA256Base64URL(raw []byte, excludeKey string, requireObject bool) (string, error) {
	buf := bufPool.Get().(*bytes.Buffer)
	buf.Reset()
	defer func() {
		buf.Reset()
		if buf.Cap() <= maxPooledBufferCap {
			bufPool.Put(buf)
		}
	}()

	if err := canonicalizeInto(raw, buf, excludeKey, requireObject); err != nil {
		return "", err
	}

	sum := sha256.Sum256(buf.Bytes())
	return base64.RawURLEncoding.EncodeToString(sum[:]), nil
}

func canonicalizeInto(raw []byte, buf *bytes.Buffer, excludeKey string, requireObject bool) (err error) {
	if !utf8.Valid(raw) {
		return fmt.Errorf("%w: invalid UTF-8", ErrInvalidJSON)
	}
	state := parserPool.Get().(*parserState)
	defer func() {
		putParserState(state, err != nil)
	}()

	p := parser{src: raw, state: state}
	node, err := p.parseDocument(excludeKey, requireObject)
	if err != nil {
		return err
	}
	writeNode(buf, node)
	return nil
}

// Validate checks that raw is valid RFC 8785 JSON without sorting object keys,
// formatting numbers, or allocating an output buffer. It enforces the same
// rules as [Canonicalize]: valid UTF-8, no duplicate object keys at any depth,
// no lone UTF-16 surrogates, finite RFC 8785 numbers, nesting depth <= 512,
// and no trailing bytes.
func Validate(raw []byte) (err error) {
	if !utf8.Valid(raw) {
		return fmt.Errorf("%w: invalid UTF-8", ErrInvalidJSON)
	}
	state := parserPool.Get().(*parserState)
	defer func() {
		putParserState(state, err != nil)
	}()

	p := parser{src: raw, state: state}
	p.skipWS()
	if p.pos >= len(p.src) {
		return fmt.Errorf("%w: empty input", ErrInvalidJSON)
	}
	if err := p.validateValue(); err != nil {
		return err
	}
	p.skipWS()
	if p.pos != len(p.src) {
		return fmt.Errorf("%w: trailing byte at offset %d", ErrInvalidJSON, p.pos)
	}
	return nil
}

// DecodeObject validates raw against the same RFC 8785 rules as [Canonicalize]
// and decodes the top-level JSON object directly into a map[string]any with
// [json.Number] values in a single pass. All returned strings and numbers are
// freshly copied and safe from input or sync.Pool aliasing.
func DecodeObject(raw []byte) (obj map[string]any, err error) {
	if !utf8.Valid(raw) {
		return nil, fmt.Errorf("%w: invalid UTF-8", ErrInvalidJSON)
	}
	state := parserPool.Get().(*parserState)
	defer func() {
		putParserState(state, err != nil)
	}()

	p := parser{src: raw, state: state}
	p.skipWS()
	if p.pos >= len(p.src) {
		return nil, fmt.Errorf("%w: empty input", ErrInvalidJSON)
	}
	if p.src[p.pos] != '{' {
		return nil, fmt.Errorf("%w: expected top-level JSON object", ErrInvalidJSON)
	}
	obj, err = p.decodeObject()
	if err != nil {
		return nil, err
	}
	p.skipWS()
	if p.pos != len(p.src) {
		return nil, fmt.Errorf("%w: trailing byte at offset %d", ErrInvalidJSON, p.pos)
	}
	return obj, nil
}

// DecodeArray validates raw against the same RFC 8785 rules as [Canonicalize]
// and decodes the top-level JSON array directly into a []any with [json.Number]
// values in a single pass. All returned strings and numbers are freshly copied
// and safe from input or sync.Pool aliasing.
func DecodeArray(raw []byte) (arr []any, err error) {
	if !utf8.Valid(raw) {
		return nil, fmt.Errorf("%w: invalid UTF-8", ErrInvalidJSON)
	}
	state := parserPool.Get().(*parserState)
	defer func() {
		putParserState(state, err != nil)
	}()

	p := parser{src: raw, state: state}
	p.skipWS()
	if p.pos >= len(p.src) {
		return nil, fmt.Errorf("%w: empty input", ErrInvalidJSON)
	}
	if p.src[p.pos] != '[' {
		return nil, fmt.Errorf("%w: expected top-level JSON array", ErrInvalidJSON)
	}
	arr, err = p.decodeArray()
	if err != nil {
		return nil, err
	}
	p.skipWS()
	if p.pos != len(p.src) {
		return nil, fmt.Errorf("%w: trailing byte at offset %d", ErrInvalidJSON, p.pos)
	}
	return arr, nil
}

type nodeKind uint8

const (
	kindNull nodeKind = iota
	kindBool
	kindNumber
	kindString
	kindArray
	kindObject
)

type member struct {
	key []byte
	val jcsNode
}

type jcsNode struct {
	kind    nodeKind
	boolean bool
	num     float64
	str     []byte
	arr     []jcsNode
	obj     []member
}

type parser struct {
	src   []byte
	pos   int
	depth int
	state *parserState
}

func (p *parser) parseDocument(excludeKey string, requireObject bool) (jcsNode, error) {
	p.skipWS()
	if p.pos >= len(p.src) {
		return jcsNode{}, fmt.Errorf("%w: empty input", ErrInvalidJSON)
	}
	var node jcsNode
	var err error
	if requireObject {
		if p.src[p.pos] != '{' {
			return jcsNode{}, fmt.Errorf("%w: expected top-level JSON object", ErrInvalidJSON)
		}
		node, err = p.parseObject(excludeKey)
	} else {
		node, err = p.parseValue()
	}
	if err != nil {
		return jcsNode{}, err
	}
	p.skipWS()
	if p.pos != len(p.src) {
		return jcsNode{}, fmt.Errorf("%w: trailing byte at offset %d", ErrInvalidJSON, p.pos)
	}
	return node, nil
}

func (p *parser) skipWS() {
	for p.pos < len(p.src) {
		switch p.src[p.pos] {
		case ' ', '\t', '\n', '\r':
			p.pos++
		default:
			return
		}
	}
}

func (p *parser) parseValue() (jcsNode, error) {
	p.skipWS()
	if p.pos >= len(p.src) {
		return jcsNode{}, fmt.Errorf("%w: unexpected EOF", ErrInvalidJSON)
	}
	switch p.src[p.pos] {
	case '{':
		return p.parseObject("")
	case '[':
		return p.parseArray()
	case '"':
		s, err := p.parseString()
		if err != nil {
			return jcsNode{}, err
		}
		return jcsNode{kind: kindString, str: s}, nil
	case 't':
		return p.parseLiteral("true", jcsNode{kind: kindBool, boolean: true})
	case 'f':
		return p.parseLiteral("false", jcsNode{kind: kindBool, boolean: false})
	case 'n':
		return p.parseLiteral("null", jcsNode{kind: kindNull})
	default:
		if p.src[p.pos] == '-' || (p.src[p.pos] >= '0' && p.src[p.pos] <= '9') {
			num, err := p.parseNumber()
			if err != nil {
				return jcsNode{}, err
			}
			return jcsNode{kind: kindNumber, num: num}, nil
		}
		return jcsNode{}, fmt.Errorf("%w: unexpected token %q at offset %d", ErrInvalidJSON, p.src[p.pos], p.pos)
	}
}

func (p *parser) parseLiteral(lit string, node jcsNode) (jcsNode, error) {
	if p.pos+len(lit) > len(p.src) || string(p.src[p.pos:p.pos+len(lit)]) != lit {
		return jcsNode{}, fmt.Errorf("%w: invalid literal at offset %d", ErrInvalidJSON, p.pos)
	}
	p.pos += len(lit)
	return node, nil
}

func (p *parser) parseObject(excludeKey string) (jcsNode, error) {
	if p.depth >= maxNestingDepth {
		return jcsNode{}, ErrMaxDepthExceeded
	}
	depth := p.depth
	p.depth++

	p.pos++ // skip '{'
	p.skipWS()
	if p.pos >= len(p.src) {
		return jcsNode{}, fmt.Errorf("%w: unterminated object", ErrInvalidJSON)
	}
	if p.src[p.pos] == '}' {
		p.pos++
		p.depth--
		return jcsNode{kind: kindObject}, nil
	}

	for len(p.state.objFrames) <= depth {
		p.state.objFrames = append(p.state.objFrames, nil)
	}
	frame := p.state.objFrames[depth][:0]
	var seen map[string]struct{}
	excludedSeen := false

	for {
		p.skipWS()
		if p.pos >= len(p.src) || p.src[p.pos] != '"' {
			return jcsNode{}, fmt.Errorf("%w: expected object key string at offset %d", ErrInvalidJSON, p.pos)
		}
		key, err := p.parseString()
		if err != nil {
			return jcsNode{}, err
		}

		isExcluded := excludeKey != "" && len(key) == len(excludeKey) && string(key) == excludeKey
		switch {
		case isExcluded:
			if excludedSeen {
				return jcsNode{}, fmt.Errorf("%w: %q", ErrDuplicateKey, key)
			}
			excludedSeen = true
		case seen != nil:
			if _, dup := seen[string(key)]; dup {
				return jcsNode{}, fmt.Errorf("%w: %q", ErrDuplicateKey, key)
			}
			seen[string(key)] = struct{}{}
		default:
			for i := range frame {
				if bytes.Equal(frame[i].key, key) {
					return jcsNode{}, fmt.Errorf("%w: %q", ErrDuplicateKey, key)
				}
			}
			if len(frame) >= 8 {
				seen = make(map[string]struct{}, len(frame)+4)
				for i := range frame {
					seen[string(frame[i].key)] = struct{}{}
				}
				seen[string(key)] = struct{}{}
			}
		}

		p.skipWS()
		if p.pos >= len(p.src) || p.src[p.pos] != ':' {
			return jcsNode{}, fmt.Errorf("%w: expected ':' at offset %d", ErrInvalidJSON, p.pos)
		}
		p.pos++

		val, err := p.parseValue()
		if err != nil {
			return jcsNode{}, err
		}
		if !isExcluded {
			frame = append(frame, member{key: key, val: val})
		}

		p.skipWS()
		if p.pos >= len(p.src) {
			return jcsNode{}, fmt.Errorf("%w: unterminated object", ErrInvalidJSON)
		}
		switch p.src[p.pos] {
		case ',':
			p.pos++
		case '}':
			p.pos++
			start := len(p.state.members)
			p.state.members = append(p.state.members, frame...)
			obj := p.state.members[start:len(p.state.members):len(p.state.members)]
			clear(frame)
			p.state.objFrames[depth] = frame[:0]
			p.depth--
			slices.SortFunc(obj, compareMemberKey)
			return jcsNode{kind: kindObject, obj: obj}, nil
		default:
			return jcsNode{}, fmt.Errorf("%w: expected ',' or '}' at offset %d", ErrInvalidJSON, p.pos)
		}
	}
}

func (p *parser) parseArray() (jcsNode, error) {
	if p.depth >= maxNestingDepth {
		return jcsNode{}, ErrMaxDepthExceeded
	}
	depth := p.depth
	p.depth++

	p.pos++ // skip '['
	p.skipWS()
	if p.pos >= len(p.src) {
		return jcsNode{}, fmt.Errorf("%w: unterminated array", ErrInvalidJSON)
	}
	if p.src[p.pos] == ']' {
		p.pos++
		p.depth--
		return jcsNode{kind: kindArray}, nil
	}

	for len(p.state.arrFrames) <= depth {
		p.state.arrFrames = append(p.state.arrFrames, nil)
	}
	frame := p.state.arrFrames[depth][:0]
	for {
		val, err := p.parseValue()
		if err != nil {
			return jcsNode{}, err
		}
		frame = append(frame, val)

		p.skipWS()
		if p.pos >= len(p.src) {
			return jcsNode{}, fmt.Errorf("%w: unterminated array", ErrInvalidJSON)
		}
		switch p.src[p.pos] {
		case ',':
			p.pos++
		case ']':
			p.pos++
			start := len(p.state.nodes)
			p.state.nodes = append(p.state.nodes, frame...)
			arr := p.state.nodes[start:len(p.state.nodes):len(p.state.nodes)]
			clear(frame)
			p.state.arrFrames[depth] = frame[:0]
			p.depth--
			return jcsNode{kind: kindArray, arr: arr}, nil
		default:
			return jcsNode{}, fmt.Errorf("%w: expected ',' or ']' at offset %d", ErrInvalidJSON, p.pos)
		}
	}
}

func (p *parser) parseString() ([]byte, error) {
	p.pos++ // skip opening '"'
	start := p.pos
	hasEscape := false

	for p.pos < len(p.src) {
		b := p.src[p.pos]
		if b == '"' {
			raw := p.src[start:p.pos]
			p.pos++
			if !hasEscape {
				return raw, nil
			}
			return p.unescapeString(raw)
		}
		if b == '\\' {
			hasEscape = true
			p.pos += 2
			continue
		}
		if b < 0x20 {
			return nil, fmt.Errorf("%w: unescaped control character 0x%02x", ErrInvalidJSON, b)
		}
		p.pos++
	}
	return nil, fmt.Errorf("%w: unterminated string", ErrInvalidJSON)
}

func (p *parser) unescapeString(raw []byte) ([]byte, error) {
	start := len(p.state.scratch)
	out := p.state.scratch

	for i := 0; i < len(raw); {
		if raw[i] != '\\' {
			r, size := utf8.DecodeRune(raw[i:])
			if r == utf8.RuneError && size == 1 {
				return nil, fmt.Errorf("%w: invalid UTF-8 in string", ErrInvalidJSON)
			}
			out = append(out, raw[i:i+size]...)
			i += size
			continue
		}
		i++ // skip '\\'
		if i >= len(raw) {
			return nil, fmt.Errorf("%w: trailing backslash", ErrInvalidJSON)
		}
		switch raw[i] {
		case '"', '\\', '/':
			out = append(out, raw[i])
			i++
		case 'b':
			out = append(out, '\b')
			i++
		case 'f':
			out = append(out, '\f')
			i++
		case 'n':
			out = append(out, '\n')
			i++
		case 'r':
			out = append(out, '\r')
			i++
		case 't':
			out = append(out, '\t')
			i++
		case 'u':
			if i+5 > len(raw) {
				return nil, fmt.Errorf("%w: truncated \\u escape", ErrInvalidJSON)
			}
			r1, ok := parseHex4(raw[i+1 : i+5])
			if !ok {
				return nil, fmt.Errorf("%w: invalid \\u hex escape", ErrInvalidJSON)
			}
			i += 5
			if r1 >= 0xD800 && r1 <= 0xDBFF {
				if i+6 > len(raw) || raw[i] != '\\' || raw[i+1] != 'u' {
					return nil, fmt.Errorf("%w: lone high surrogate", ErrInvalidJSON)
				}
				r2, ok := parseHex4(raw[i+2 : i+6])
				if !ok || r2 < 0xDC00 || r2 > 0xDFFF {
					return nil, fmt.Errorf("%w: invalid low surrogate", ErrInvalidJSON)
				}
				out = utf8.AppendRune(out, utf16.DecodeRune(r1, r2))
				i += 6
				continue
			}
			if r1 >= 0xDC00 && r1 <= 0xDFFF {
				return nil, fmt.Errorf("%w: lone low surrogate", ErrInvalidJSON)
			}
			out = utf8.AppendRune(out, r1)
		default:
			return nil, fmt.Errorf("%w: invalid escape \\%c", ErrInvalidJSON, raw[i])
		}
	}
	p.state.scratch = out
	return out[start:len(out):len(out)], nil
}

func parseHex4(b []byte) (rune, bool) {
	if len(b) != 4 {
		return 0, false
	}
	var val rune
	for _, c := range b {
		val <<= 4
		switch {
		case c >= '0' && c <= '9':
			val |= rune(c - '0')
		case c >= 'a' && c <= 'f':
			val |= rune(c - 'a' + 10)
		case c >= 'A' && c <= 'F':
			val |= rune(c - 'A' + 10)
		default:
			return 0, false
		}
	}
	return val, true
}

func (p *parser) scanNumber() ([]byte, float64, error) {
	start := p.pos
	if p.src[p.pos] == '-' {
		p.pos++
		if p.pos >= len(p.src) {
			return nil, 0, fmt.Errorf("%w: lone '-'", ErrInvalidNumber)
		}
	}
	switch {
	case p.src[p.pos] == '0':
		p.pos++
		if p.pos < len(p.src) && p.src[p.pos] >= '0' && p.src[p.pos] <= '9' {
			return nil, 0, fmt.Errorf("%w: leading zero", ErrInvalidNumber)
		}
	case p.src[p.pos] >= '1' && p.src[p.pos] <= '9':
		p.pos++
		for p.pos < len(p.src) && p.src[p.pos] >= '0' && p.src[p.pos] <= '9' {
			p.pos++
		}
	default:
		return nil, 0, fmt.Errorf("%w: expected digit at offset %d", ErrInvalidNumber, p.pos)
	}

	if p.pos < len(p.src) && p.src[p.pos] == '.' {
		p.pos++
		if p.pos >= len(p.src) || p.src[p.pos] < '0' || p.src[p.pos] > '9' {
			return nil, 0, fmt.Errorf("%w: missing fractional digits", ErrInvalidNumber)
		}
		for p.pos < len(p.src) && p.src[p.pos] >= '0' && p.src[p.pos] <= '9' {
			p.pos++
		}
	}

	if p.pos < len(p.src) && (p.src[p.pos] == 'e' || p.src[p.pos] == 'E') {
		p.pos++
		if p.pos < len(p.src) && (p.src[p.pos] == '+' || p.src[p.pos] == '-') {
			p.pos++
		}
		if p.pos >= len(p.src) || p.src[p.pos] < '0' || p.src[p.pos] > '9' {
			return nil, 0, fmt.Errorf("%w: missing exponent digits", ErrInvalidNumber)
		}
		for p.pos < len(p.src) && p.src[p.pos] >= '0' && p.src[p.pos] <= '9' {
			p.pos++
		}
	}

	raw := p.src[start:p.pos]
	f, err := strconv.ParseFloat(string(raw), 64)
	if err != nil {
		if !errors.Is(err, strconv.ErrRange) || math.IsInf(f, 0) {
			return nil, 0, fmt.Errorf("%w: %w", ErrInvalidNumber, err)
		}
	}
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return nil, 0, fmt.Errorf("%w: non-finite value", ErrInvalidNumber)
	}
	return raw, f, nil
}

func (p *parser) parseNumber() (float64, error) {
	_, f, err := p.scanNumber()
	return f, err
}

func (p *parser) skipLiteral(lit string) error {
	if p.pos+len(lit) > len(p.src) || string(p.src[p.pos:p.pos+len(lit)]) != lit {
		return fmt.Errorf("%w: invalid literal at offset %d", ErrInvalidJSON, p.pos)
	}
	p.pos += len(lit)
	return nil
}

func (p *parser) validateValue() error {
	p.skipWS()
	if p.pos >= len(p.src) {
		return fmt.Errorf("%w: unexpected EOF", ErrInvalidJSON)
	}
	switch p.src[p.pos] {
	case '{':
		return p.validateObject()
	case '[':
		return p.validateArray()
	case '"':
		_, err := p.parseString()
		return err
	case 't':
		return p.skipLiteral("true")
	case 'f':
		return p.skipLiteral("false")
	case 'n':
		return p.skipLiteral("null")
	default:
		if p.src[p.pos] == '-' || (p.src[p.pos] >= '0' && p.src[p.pos] <= '9') {
			_, _, err := p.scanNumber()
			return err
		}
		return fmt.Errorf("%w: unexpected token %q at offset %d", ErrInvalidJSON, p.src[p.pos], p.pos)
	}
}

func (p *parser) validateObject() error {
	if p.depth >= maxNestingDepth {
		return ErrMaxDepthExceeded
	}
	depth := p.depth
	p.depth++

	p.pos++ // skip '{'
	p.skipWS()
	if p.pos >= len(p.src) {
		return fmt.Errorf("%w: unterminated object", ErrInvalidJSON)
	}
	if p.src[p.pos] == '}' {
		p.pos++
		p.depth--
		return nil
	}

	for len(p.state.objFrames) <= depth {
		p.state.objFrames = append(p.state.objFrames, nil)
	}
	frame := p.state.objFrames[depth][:0]
	var seen map[string]struct{}

	for {
		p.skipWS()
		if p.pos >= len(p.src) || p.src[p.pos] != '"' {
			return fmt.Errorf("%w: expected object key string at offset %d", ErrInvalidJSON, p.pos)
		}
		key, err := p.parseString()
		if err != nil {
			return err
		}

		if seen != nil {
			if _, dup := seen[string(key)]; dup {
				return fmt.Errorf("%w: %q", ErrDuplicateKey, key)
			}
			seen[string(key)] = struct{}{}
		} else {
			for i := range frame {
				if bytes.Equal(frame[i].key, key) {
					return fmt.Errorf("%w: %q", ErrDuplicateKey, key)
				}
			}
			if len(frame) >= 8 {
				seen = make(map[string]struct{}, len(frame)+4)
				for i := range frame {
					seen[string(frame[i].key)] = struct{}{}
				}
				seen[string(key)] = struct{}{}
			}
			frame = append(frame, member{key: key})
		}

		p.skipWS()
		if p.pos >= len(p.src) || p.src[p.pos] != ':' {
			return fmt.Errorf("%w: expected ':' at offset %d", ErrInvalidJSON, p.pos)
		}
		p.pos++

		if err := p.validateValue(); err != nil {
			return err
		}

		p.skipWS()
		if p.pos >= len(p.src) {
			return fmt.Errorf("%w: unterminated object", ErrInvalidJSON)
		}
		switch p.src[p.pos] {
		case ',':
			p.pos++
		case '}':
			p.pos++
			clear(frame)
			p.state.objFrames[depth] = frame[:0]
			p.depth--
			return nil
		default:
			return fmt.Errorf("%w: expected ',' or '}' at offset %d", ErrInvalidJSON, p.pos)
		}
	}
}

func (p *parser) validateArray() error {
	if p.depth >= maxNestingDepth {
		return ErrMaxDepthExceeded
	}
	p.depth++

	p.pos++ // skip '['
	p.skipWS()
	if p.pos >= len(p.src) {
		return fmt.Errorf("%w: unterminated array", ErrInvalidJSON)
	}
	if p.src[p.pos] == ']' {
		p.pos++
		p.depth--
		return nil
	}

	for {
		if err := p.validateValue(); err != nil {
			return err
		}

		p.skipWS()
		if p.pos >= len(p.src) {
			return fmt.Errorf("%w: unterminated array", ErrInvalidJSON)
		}
		switch p.src[p.pos] {
		case ',':
			p.pos++
		case ']':
			p.pos++
			p.depth--
			return nil
		default:
			return fmt.Errorf("%w: expected ',' or ']' at offset %d", ErrInvalidJSON, p.pos)
		}
	}
}

func (p *parser) decodeValue() (any, error) {
	p.skipWS()
	if p.pos >= len(p.src) {
		return nil, fmt.Errorf("%w: unexpected EOF", ErrInvalidJSON)
	}
	switch p.src[p.pos] {
	case '{':
		return p.decodeObject()
	case '[':
		return p.decodeArray()
	case '"':
		s, err := p.parseString()
		if err != nil {
			return nil, err
		}
		out := string(s)
		p.state.scratch = p.state.scratch[:0]
		return out, nil
	case 't':
		if err := p.skipLiteral("true"); err != nil {
			return nil, err
		}
		return true, nil
	case 'f':
		if err := p.skipLiteral("false"); err != nil {
			return nil, err
		}
		return false, nil
	case 'n':
		if err := p.skipLiteral("null"); err != nil {
			return nil, err
		}
		return nil, nil
	default:
		if p.src[p.pos] == '-' || (p.src[p.pos] >= '0' && p.src[p.pos] <= '9') {
			rawNum, _, err := p.scanNumber()
			if err != nil {
				return nil, err
			}
			return json.Number(string(rawNum)), nil
		}
		return nil, fmt.Errorf("%w: unexpected token %q at offset %d", ErrInvalidJSON, p.src[p.pos], p.pos)
	}
}

func (p *parser) decodeObject() (map[string]any, error) {
	if p.depth >= maxNestingDepth {
		return nil, ErrMaxDepthExceeded
	}
	p.depth++

	p.pos++ // skip '{'
	p.skipWS()
	if p.pos >= len(p.src) {
		return nil, fmt.Errorf("%w: unterminated object", ErrInvalidJSON)
	}
	if p.src[p.pos] == '}' {
		p.pos++
		p.depth--
		return map[string]any{}, nil
	}

	obj := make(map[string]any, 8)
	for {
		p.skipWS()
		if p.pos >= len(p.src) || p.src[p.pos] != '"' {
			return nil, fmt.Errorf("%w: expected object key string at offset %d", ErrInvalidJSON, p.pos)
		}
		keyBytes, err := p.parseString()
		if err != nil {
			return nil, err
		}
		key := string(keyBytes)
		p.state.scratch = p.state.scratch[:0]

		if _, dup := obj[key]; dup {
			return nil, fmt.Errorf("%w: %q", ErrDuplicateKey, key)
		}

		p.skipWS()
		if p.pos >= len(p.src) || p.src[p.pos] != ':' {
			return nil, fmt.Errorf("%w: expected ':' at offset %d", ErrInvalidJSON, p.pos)
		}
		p.pos++

		val, err := p.decodeValue()
		if err != nil {
			return nil, err
		}
		obj[key] = val

		p.skipWS()
		if p.pos >= len(p.src) {
			return nil, fmt.Errorf("%w: unterminated object", ErrInvalidJSON)
		}
		switch p.src[p.pos] {
		case ',':
			p.pos++
		case '}':
			p.pos++
			p.depth--
			return obj, nil
		default:
			return nil, fmt.Errorf("%w: expected ',' or '}' at offset %d", ErrInvalidJSON, p.pos)
		}
	}
}

func (p *parser) decodeArray() ([]any, error) {
	if p.depth >= maxNestingDepth {
		return nil, ErrMaxDepthExceeded
	}
	p.depth++

	p.pos++ // skip '['
	p.skipWS()
	if p.pos >= len(p.src) {
		return nil, fmt.Errorf("%w: unterminated array", ErrInvalidJSON)
	}
	if p.src[p.pos] == ']' {
		p.pos++
		p.depth--
		return []any{}, nil
	}

	arr := make([]any, 0, 4)
	for {
		val, err := p.decodeValue()
		if err != nil {
			return nil, err
		}
		arr = append(arr, val)

		p.skipWS()
		if p.pos >= len(p.src) {
			return nil, fmt.Errorf("%w: unterminated array", ErrInvalidJSON)
		}
		switch p.src[p.pos] {
		case ',':
			p.pos++
		case ']':
			p.pos++
			p.depth--
			return arr, nil
		default:
			return nil, fmt.Errorf("%w: expected ',' or ']' at offset %d", ErrInvalidJSON, p.pos)
		}
	}
}

func compareMemberKey(a, b member) int {
	return compareUTF16(a.key, b.key)
}

// compareUTF16 compares two valid UTF-8 byte slices by UTF-16 code-unit order
// per RFC 8785 §3.2.3 without allocating UTF-16 slices.
func compareUTF16(a, b []byte) int {
	ia, ib := 0, 0
	for ia < len(a) && ib < len(b) {
		ba, bb := a[ia], b[ib]
		if ba < utf8.RuneSelf && bb < utf8.RuneSelf {
			if ba != bb {
				return cmp.Compare(ba, bb)
			}
			ia++
			ib++
			continue
		}
		ra, sa := utf8.DecodeRune(a[ia:])
		rb, sb := utf8.DecodeRune(b[ib:])
		if ra != rb {
			ua := firstUTF16Unit(ra)
			ub := firstUTF16Unit(rb)
			if ua != ub {
				return cmp.Compare(ua, ub)
			}
			return cmp.Compare(ra, rb)
		}
		ia += sa
		ib += sb
	}
	return cmp.Compare(len(a)-ia, len(b)-ib)
}

func firstUTF16Unit(r rune) int32 {
	if r < 0x10000 {
		return r
	}
	return 0xD800 + ((r - 0x10000) >> 10)
}

func writeNode(buf *bytes.Buffer, n jcsNode) {
	switch n.kind {
	case kindNull:
		buf.WriteString("null")
	case kindBool:
		if n.boolean {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
	case kindNumber:
		writeECMAScriptNumber(buf, n.num)
	case kindString:
		writeCanonicalString(buf, n.str)
	case kindArray:
		buf.WriteByte('[')
		for i, item := range n.arr {
			if i > 0 {
				buf.WriteByte(',')
			}
			writeNode(buf, item)
		}
		buf.WriteByte(']')
	case kindObject:
		buf.WriteByte('{')
		for i, m := range n.obj {
			if i > 0 {
				buf.WriteByte(',')
			}
			writeCanonicalString(buf, m.key)
			buf.WriteByte(':')
			writeNode(buf, m.val)
		}
		buf.WriteByte('}')
	}
}

func writeCanonicalString(buf *bytes.Buffer, s []byte) {
	const hex = "0123456789abcdef"
	buf.WriteByte('"')
	start := 0
	for i := 0; i < len(s); i++ {
		b := s[i]
		if b >= 0x20 && b != '"' && b != '\\' {
			continue
		}
		if start < i {
			buf.Write(s[start:i])
		}
		switch b {
		case '"':
			buf.WriteString(`\"`)
		case '\\':
			buf.WriteString(`\\`)
		case '\b':
			buf.WriteString(`\b`)
		case '\f':
			buf.WriteString(`\f`)
		case '\n':
			buf.WriteString(`\n`)
		case '\r':
			buf.WriteString(`\r`)
		case '\t':
			buf.WriteString(`\t`)
		default:
			buf.WriteString(`\u00`)
			buf.WriteByte(hex[b>>4])
			buf.WriteByte(hex[b&0x0F])
		}
		start = i + 1
	}
	if start < len(s) {
		buf.Write(s[start:])
	}
	buf.WriteByte('"')
}

// writeECMAScriptNumber formats f according to RFC 8785 §3.2.2.3 (ECMAScript
// Number::toString).
func writeECMAScriptNumber(buf *bytes.Buffer, f float64) {
	if f == 0 {
		buf.WriteByte('0')
		return
	}
	if f < 0 {
		buf.WriteByte('-')
		f = -f
	}

	var scratch [32]byte
	formatted := strconv.AppendFloat(scratch[:0], f, 'e', -1, 64)

	eIdx := bytes.IndexByte(formatted, 'e')
	mantissa := formatted[:eIdx]
	expBytes := formatted[eIdx+1:]

	exp := parseExp(expBytes)
	var digitsBuf [24]byte
	k := 0
	for _, c := range mantissa {
		if c != '.' {
			digitsBuf[k] = c
			k++
		}
	}
	digits := digitsBuf[:k]
	n := exp + 1

	switch {
	case k <= n && n <= 21:
		buf.Write(digits)
		for range n - k {
			buf.WriteByte('0')
		}
	case 0 < n && n <= 21:
		buf.Write(digits[:n])
		buf.WriteByte('.')
		buf.Write(digits[n:])
	case -6 < n && n <= 0:
		buf.WriteString("0.")
		for range -n {
			buf.WriteByte('0')
		}
		buf.Write(digits)
	default:
		if k == 1 {
			buf.Write(digits)
		} else {
			buf.WriteByte(digits[0])
			buf.WriteByte('.')
			buf.Write(digits[1:])
		}
		buf.WriteByte('e')
		if n-1 >= 0 {
			buf.WriteByte('+')
		} else {
			buf.WriteByte('-')
		}
		expVal := n - 1
		if expVal < 0 {
			expVal = -expVal
		}
		var expScratch [8]byte
		buf.Write(strconv.AppendInt(expScratch[:0], int64(expVal), 10))
	}
}

func parseExp(b []byte) int {
	neg := false
	i := 0
	switch b[0] {
	case '-':
		neg = true
		i++
	case '+':
		i++
	}
	v := 0
	for ; i < len(b); i++ {
		v = v*10 + int(b[i]-'0')
	}
	if neg {
		return -v
	}
	return v
}
