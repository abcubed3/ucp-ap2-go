// Package jcs implements RFC 8785 JSON Canonicalization Scheme (JCS)
// with UTF-16 code-unit object key sorting, duplicate-key rejection,
// ECMAScript number formatting, and copy-safe sync.Pool buffer reuse.
package jcs

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/base64"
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
	maxNestingDepth    = 512
	maxPooledBufferCap = 64 * 1024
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

func canonicalizeInto(raw []byte, buf *bytes.Buffer, excludeKey string, requireObject bool) error {
	if !utf8.Valid(raw) {
		return fmt.Errorf("%w: invalid UTF-8", ErrInvalidJSON)
	}
	p := parser{src: raw}
	node, err := p.parseDocument(excludeKey, requireObject)
	if err != nil {
		return err
	}
	writeNode(buf, node)
	return nil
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
	key string
	val jcsNode
}

type jcsNode struct {
	kind    nodeKind
	boolean bool
	num     float64
	str     string
	arr     []jcsNode
	obj     []member
}

type parser struct {
	src   []byte
	pos   int
	depth int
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
	p.depth++
	if p.depth > maxNestingDepth {
		return jcsNode{}, ErrMaxDepthExceeded
	}
	defer func() { p.depth-- }()

	p.pos++ // skip '{'
	p.skipWS()
	if p.pos >= len(p.src) {
		return jcsNode{}, fmt.Errorf("%w: unterminated object", ErrInvalidJSON)
	}
	if p.src[p.pos] == '}' {
		p.pos++
		return jcsNode{kind: kindObject}, nil
	}

	var members []member
	var seen map[string]struct{}

	for {
		p.skipWS()
		if p.pos >= len(p.src) || p.src[p.pos] != '"' {
			return jcsNode{}, fmt.Errorf("%w: expected object key string at offset %d", ErrInvalidJSON, p.pos)
		}
		key, err := p.parseString()
		if err != nil {
			return jcsNode{}, err
		}

		if seen != nil {
			if _, dup := seen[key]; dup {
				return jcsNode{}, fmt.Errorf("%w: %q", ErrDuplicateKey, key)
			}
			seen[key] = struct{}{}
		} else {
			for i := range members {
				if members[i].key == key {
					return jcsNode{}, fmt.Errorf("%w: %q", ErrDuplicateKey, key)
				}
			}
			if (excludeKey != "" && key == excludeKey) || len(members) >= 8 {
				seen = make(map[string]struct{}, len(members)+4)
				for i := range members {
					seen[members[i].key] = struct{}{}
				}
				seen[key] = struct{}{}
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
		if excludeKey == "" || key != excludeKey {
			members = append(members, member{key: key, val: val})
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
			slices.SortFunc(members, func(a, b member) int {
				return compareUTF16(a.key, b.key)
			})
			return jcsNode{kind: kindObject, obj: members}, nil
		default:
			return jcsNode{}, fmt.Errorf("%w: expected ',' or '}' at offset %d", ErrInvalidJSON, p.pos)
		}
	}
}

func (p *parser) parseArray() (jcsNode, error) {
	p.depth++
	if p.depth > maxNestingDepth {
		return jcsNode{}, ErrMaxDepthExceeded
	}
	defer func() { p.depth-- }()

	p.pos++ // skip '['
	p.skipWS()
	if p.pos >= len(p.src) {
		return jcsNode{}, fmt.Errorf("%w: unterminated array", ErrInvalidJSON)
	}
	if p.src[p.pos] == ']' {
		p.pos++
		return jcsNode{kind: kindArray}, nil
	}

	var items []jcsNode
	for {
		val, err := p.parseValue()
		if err != nil {
			return jcsNode{}, err
		}
		items = append(items, val)

		p.skipWS()
		if p.pos >= len(p.src) {
			return jcsNode{}, fmt.Errorf("%w: unterminated array", ErrInvalidJSON)
		}
		switch p.src[p.pos] {
		case ',':
			p.pos++
		case ']':
			p.pos++
			return jcsNode{kind: kindArray, arr: items}, nil
		default:
			return jcsNode{}, fmt.Errorf("%w: expected ',' or ']' at offset %d", ErrInvalidJSON, p.pos)
		}
	}
}

func (p *parser) parseString() (string, error) {
	p.pos++ // skip opening '"'
	start := p.pos
	hasEscape := false

	for p.pos < len(p.src) {
		b := p.src[p.pos]
		if b == '"' {
			raw := p.src[start:p.pos]
			p.pos++
			if !hasEscape {
				return string(raw), nil
			}
			return unescapeString(raw)
		}
		if b == '\\' {
			hasEscape = true
			p.pos += 2
			continue
		}
		if b < 0x20 {
			return "", fmt.Errorf("%w: unescaped control character 0x%02x", ErrInvalidJSON, b)
		}
		p.pos++
	}
	return "", fmt.Errorf("%w: unterminated string", ErrInvalidJSON)
}

func unescapeString(raw []byte) (string, error) {
	var out bytes.Buffer
	out.Grow(len(raw))

	for i := 0; i < len(raw); {
		if raw[i] != '\\' {
			r, size := utf8.DecodeRune(raw[i:])
			if r == utf8.RuneError && size == 1 {
				return "", fmt.Errorf("%w: invalid UTF-8 in string", ErrInvalidJSON)
			}
			out.WriteRune(r)
			i += size
			continue
		}
		i++ // skip '\\'
		if i >= len(raw) {
			return "", fmt.Errorf("%w: trailing backslash", ErrInvalidJSON)
		}
		switch raw[i] {
		case '"', '\\', '/':
			out.WriteByte(raw[i])
			i++
		case 'b':
			out.WriteByte('\b')
			i++
		case 'f':
			out.WriteByte('\f')
			i++
		case 'n':
			out.WriteByte('\n')
			i++
		case 'r':
			out.WriteByte('\r')
			i++
		case 't':
			out.WriteByte('\t')
			i++
		case 'u':
			if i+5 > len(raw) {
				return "", fmt.Errorf("%w: truncated \\u escape", ErrInvalidJSON)
			}
			r1, ok := parseHex4(raw[i+1 : i+5])
			if !ok {
				return "", fmt.Errorf("%w: invalid \\u hex escape", ErrInvalidJSON)
			}
			i += 5
			if r1 >= 0xD800 && r1 <= 0xDBFF {
				if i+6 > len(raw) || raw[i] != '\\' || raw[i+1] != 'u' {
					return "", fmt.Errorf("%w: lone high surrogate", ErrInvalidJSON)
				}
				r2, ok := parseHex4(raw[i+2 : i+6])
				if !ok || r2 < 0xDC00 || r2 > 0xDFFF {
					return "", fmt.Errorf("%w: invalid low surrogate", ErrInvalidJSON)
				}
				out.WriteRune(utf16.DecodeRune(r1, r2))
				i += 6
				continue
			}
			if r1 >= 0xDC00 && r1 <= 0xDFFF {
				return "", fmt.Errorf("%w: lone low surrogate", ErrInvalidJSON)
			}
			out.WriteRune(r1)
		default:
			return "", fmt.Errorf("%w: invalid escape \\%c", ErrInvalidJSON, raw[i])
		}
	}
	return out.String(), nil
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

func (p *parser) parseNumber() (float64, error) {
	start := p.pos
	if p.src[p.pos] == '-' {
		p.pos++
		if p.pos >= len(p.src) {
			return 0, fmt.Errorf("%w: lone '-'", ErrInvalidNumber)
		}
	}
	switch {
	case p.src[p.pos] == '0':
		p.pos++
		if p.pos < len(p.src) && p.src[p.pos] >= '0' && p.src[p.pos] <= '9' {
			return 0, fmt.Errorf("%w: leading zero", ErrInvalidNumber)
		}
	case p.src[p.pos] >= '1' && p.src[p.pos] <= '9':
		p.pos++
		for p.pos < len(p.src) && p.src[p.pos] >= '0' && p.src[p.pos] <= '9' {
			p.pos++
		}
	default:
		return 0, fmt.Errorf("%w: expected digit at offset %d", ErrInvalidNumber, p.pos)
	}

	if p.pos < len(p.src) && p.src[p.pos] == '.' {
		p.pos++
		if p.pos >= len(p.src) || p.src[p.pos] < '0' || p.src[p.pos] > '9' {
			return 0, fmt.Errorf("%w: missing fractional digits", ErrInvalidNumber)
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
			return 0, fmt.Errorf("%w: missing exponent digits", ErrInvalidNumber)
		}
		for p.pos < len(p.src) && p.src[p.pos] >= '0' && p.src[p.pos] <= '9' {
			p.pos++
		}
	}

	f, err := strconv.ParseFloat(string(p.src[start:p.pos]), 64)
	if err != nil {
		if !errors.Is(err, strconv.ErrRange) || math.IsInf(f, 0) {
			return 0, fmt.Errorf("%w: %w", ErrInvalidNumber, err)
		}
	}
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return 0, fmt.Errorf("%w: non-finite value", ErrInvalidNumber)
	}
	return f, nil
}

// compareUTF16 compares two valid UTF-8 strings by UTF-16 code-unit order
// per RFC 8785 §3.2.3 without allocating UTF-16 slices.
func compareUTF16(a, b string) int {
	ia, ib := 0, 0
	for ia < len(a) && ib < len(b) {
		ra, sa := utf8.DecodeRuneInString(a[ia:])
		rb, sb := utf8.DecodeRuneInString(b[ib:])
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

func writeCanonicalString(buf *bytes.Buffer, s string) {
	const hex = "0123456789abcdef"
	buf.WriteByte('"')
	for i := 0; i < len(s); {
		b := s[i]
		if b < 0x80 {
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
				if b < 0x20 {
					buf.WriteString(`\u00`)
					buf.WriteByte(hex[b>>4])
					buf.WriteByte(hex[b&0x0F])
				} else {
					buf.WriteByte(b)
				}
			}
			i++
			continue
		}
		_, size := utf8.DecodeRuneInString(s[i:])
		buf.WriteString(s[i : i+size])
		i += size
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
