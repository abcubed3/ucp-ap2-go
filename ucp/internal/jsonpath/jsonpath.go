// Package jsonpath implements a stdlib-only RFC 9535 JSONPath syntax
// validator shared by ucp/schema typed validation and the raw-wire JSON
// Schema validator (format "jsonpath").
package jsonpath

import (
	"errors"
	"fmt"
	"strconv"
	"unicode/utf8"
)

const (
	// RFC 9535 Section 2.1 I-JSON integer bounds [-(2^53)+1, (2^53)-1].
	jsonPathMaxInt int64 = (1 << 53) - 1
	jsonPathMinInt int64 = -jsonPathMaxInt
	maxJSONPathLen       = 4096
	maxErrSnippet        = 128
)

func snippet(s string) string {
	if len(s) <= maxErrSnippet {
		return s
	}
	return s[:maxErrSnippet] + "..."
}

// Validate validates basic RFC 9535 JSONPath syntax: "$" root
// identifier followed by zero or more child/descendant member, wildcard,
// index, slice, or filter segments.
func Validate(expr string) error {
	if expr == "" {
		return errors.New("jsonpath: must not be empty")
	}
	if len(expr) > maxJSONPathLen {
		return fmt.Errorf("jsonpath: expression length %d exceeds maximum %d", len(expr), maxJSONPathLen)
	}
	if !utf8.ValidString(expr) {
		return errors.New("jsonpath: invalid UTF-8")
	}
	p := jsonPathParser{s: expr}
	if err := p.parseQuery(); err != nil {
		return fmt.Errorf("invalid jsonpath %q: %w", snippet(expr), err)
	}
	return nil
}

type jsonPathParser struct {
	s   string
	pos int
}

func (p *jsonPathParser) eof() bool {
	return p.pos >= len(p.s)
}

func (p *jsonPathParser) peek() byte {
	return p.s[p.pos]
}

func (p *jsonPathParser) skipS() {
	for !p.eof() {
		switch p.s[p.pos] {
		case ' ', '\t', '\n', '\r':
			p.pos++
		default:
			return
		}
	}
}

func (p *jsonPathParser) parseQuery() error {
	if p.eof() || p.peek() != '$' {
		return errors.New("must start with '$'")
	}
	p.pos++
	for !p.eof() {
		beforeWS := p.pos
		p.skipS()
		if p.eof() {
			if p.pos > beforeWS {
				return errors.New("trailing whitespace")
			}
			break
		}
		if err := p.parseSegment(); err != nil {
			return err
		}
	}
	return nil
}

func (p *jsonPathParser) parseSegment() error {
	switch p.peek() {
	case '[':
		return p.parseBracketedSelection()
	case '.':
		p.pos++
		if p.eof() {
			return errors.New("unexpected end after '.'")
		}
		if p.peek() == '.' {
			// Descendant segment: ".." (bracketed-selection / wildcard / member-name-shorthand)
			p.pos++
			if p.eof() {
				return errors.New("unexpected end after '..'")
			}
			if p.peek() == '[' {
				return p.parseBracketedSelection()
			}
			if p.peek() == '*' {
				p.pos++
				return nil
			}
			return p.parseMemberNameShorthand()
		}
		if p.peek() == '*' {
			p.pos++
			return nil
		}
		return p.parseMemberNameShorthand()
	default:
		return fmt.Errorf("unexpected character %q at offset %d", p.peek(), p.pos)
	}
}

func (p *jsonPathParser) parseMemberNameShorthand() error {
	if p.eof() {
		return errors.New("expected member name")
	}
	r, size := utf8.DecodeRuneInString(p.s[p.pos:])
	if !isJSONPathNameFirst(r) {
		return fmt.Errorf("invalid member name start %q at offset %d", r, p.pos)
	}
	p.pos += size
	for !p.eof() {
		r, size = utf8.DecodeRuneInString(p.s[p.pos:])
		if !isJSONPathNameChar(r) {
			break
		}
		p.pos += size
	}
	return nil
}

func isJSONPathNameFirst(r rune) bool {
	return (r >= 'a' && r <= 'z') ||
		(r >= 'A' && r <= 'Z') ||
		r == '_' ||
		(r >= 0x80 && r <= 0xD7FF) ||
		(r >= 0xE000 && r <= 0x10FFFF)
}

func isJSONPathNameChar(r rune) bool {
	return isJSONPathNameFirst(r) || (r >= '0' && r <= '9')
}

func (p *jsonPathParser) parseBracketedSelection() error {
	if p.eof() || p.peek() != '[' {
		return errors.New("expected '['")
	}
	p.pos++
	p.skipS()
	if p.eof() {
		return errors.New("unclosed '['")
	}
	if p.peek() == ']' {
		return errors.New("empty bracketed selection")
	}
	for {
		if err := p.parseSelector(); err != nil {
			return err
		}
		p.skipS()
		if p.eof() {
			return errors.New("unclosed '['")
		}
		if p.peek() == ']' {
			p.pos++
			return nil
		}
		if p.peek() != ',' {
			return fmt.Errorf("expected ',' or ']' at offset %d", p.pos)
		}
		p.pos++
		p.skipS()
		if p.eof() || p.peek() == ']' {
			return errors.New("trailing ',' in bracketed selection")
		}
	}
}

func (p *jsonPathParser) parseSelector() error {
	if p.eof() {
		return errors.New("expected selector")
	}
	switch p.peek() {
	case '\'', '"':
		return p.parseStringLiteral()
	case '*':
		p.pos++
		return nil
	case '?':
		return p.parseFilterSelector()
	case ':', '-', '0', '1', '2', '3', '4', '5', '6', '7', '8', '9':
		return p.parseIndexOrSliceSelector()
	default:
		return fmt.Errorf("invalid selector starting with %q at offset %d", p.peek(), p.pos)
	}
}

func (p *jsonPathParser) parseStringLiteral() error {
	quote := p.peek()
	p.pos++
	for !p.eof() {
		c := p.s[p.pos]
		if c == quote {
			p.pos++
			return nil
		}
		if c < 0x20 {
			return fmt.Errorf("unescaped control character 0x%02x in string literal", c)
		}
		if c == '\\' {
			p.pos++
			if p.eof() {
				return errors.New("unterminated escape sequence in string literal")
			}
			esc := p.s[p.pos]
			switch esc {
			case 'b', 'f', 'n', 'r', 't', '/', '\\':
				p.pos++
			case '"':
				if quote != '"' {
					return errors.New("invalid escape '\\\"' inside single-quoted string")
				}
				p.pos++
			case '\'':
				if quote != '\'' {
					return errors.New("invalid escape \"\\'\" inside double-quoted string")
				}
				p.pos++
			case 'u':
				p.pos++
				code, err := p.parseHex4()
				if err != nil {
					return err
				}
				if code >= 0xD800 && code <= 0xDBFF {
					if p.pos+2 > len(p.s) || p.s[p.pos] != '\\' || p.s[p.pos+1] != 'u' {
						return errors.New("unpaired high surrogate in string literal")
					}
					p.pos += 2
					low, err := p.parseHex4()
					if err != nil {
						return err
					}
					if low < 0xDC00 || low > 0xDFFF {
						return errors.New("invalid low surrogate in string literal")
					}
				} else if code >= 0xDC00 && code <= 0xDFFF {
					return errors.New("unpaired low surrogate in string literal")
				}
			default:
				return fmt.Errorf("invalid escape sequence '\\%c' in string literal", esc)
			}
			continue
		}
		_, size := utf8.DecodeRuneInString(p.s[p.pos:])
		p.pos += size
	}
	return errors.New("unterminated string literal")
}

func (p *jsonPathParser) parseHex4() (uint16, error) {
	if p.pos+4 > len(p.s) {
		return 0, errors.New("incomplete \\u escape")
	}
	v, err := strconv.ParseUint(p.s[p.pos:p.pos+4], 16, 16)
	if err != nil {
		return 0, fmt.Errorf("invalid \\u escape %q", p.s[p.pos:p.pos+4])
	}
	p.pos += 4
	return uint16(v), nil
}

func (p *jsonPathParser) parseIndexOrSliceSelector() error {
	if p.peek() != ':' {
		if err := p.parseInt(); err != nil {
			return err
		}
		p.skipS()
		if p.eof() || p.peek() != ':' {
			return nil
		}
	}
	// Slice selector: [start S] ":" S [end S] [":" [S step]]
	p.pos++ // consume first ':'
	p.skipS()
	if !p.eof() && isIntStart(p.peek()) {
		if err := p.parseInt(); err != nil {
			return err
		}
		p.skipS()
	}
	if !p.eof() && p.peek() == ':' {
		p.pos++ // consume second ':'
		p.skipS()
		if !p.eof() && isIntStart(p.peek()) {
			if err := p.parseInt(); err != nil {
				return err
			}
		}
	}
	return nil
}

func isIntStart(c byte) bool {
	return c == '-' || (c >= '0' && c <= '9')
}

func (p *jsonPathParser) parseInt() error {
	start := p.pos
	if p.eof() {
		return errors.New("expected integer")
	}
	if p.peek() == '0' {
		p.pos++
		if !p.eof() && p.peek() >= '0' && p.peek() <= '9' {
			return errors.New("leading zero not allowed in integer selector")
		}
		return nil
	}
	if p.peek() == '-' {
		p.pos++
		if p.eof() {
			return errors.New("incomplete negative integer")
		}
		if p.peek() == '0' {
			return errors.New("'-0' is not allowed in integer selector")
		}
	}
	if p.eof() || p.peek() < '1' || p.peek() > '9' {
		return fmt.Errorf("invalid integer at offset %d", start)
	}
	for !p.eof() && p.peek() >= '0' && p.peek() <= '9' {
		p.pos++
	}
	val, err := strconv.ParseInt(p.s[start:p.pos], 10, 64)
	if err != nil || val < jsonPathMinInt || val > jsonPathMaxInt {
		return fmt.Errorf("integer selector %q out of RFC 9535 range", p.s[start:p.pos])
	}
	return nil
}

func (p *jsonPathParser) parseFilterSelector() error {
	p.pos++ // consume '?'
	p.skipS()
	start := p.pos
	parenDepth := 0
	bracketDepth := 0
	for !p.eof() {
		c := p.peek()
		if c == '\'' || c == '"' {
			if err := p.parseStringLiteral(); err != nil {
				return err
			}
			continue
		}
		switch c {
		case '(':
			parenDepth++
			p.pos++
		case ')':
			if parenDepth == 0 {
				return errors.New("unmatched ')' in filter selector")
			}
			parenDepth--
			p.pos++
		case '[':
			bracketDepth++
			p.pos++
		case ']':
			if bracketDepth == 0 {
				if parenDepth != 0 {
					return errors.New("unclosed '(' in filter selector")
				}
				if p.pos == start {
					return errors.New("empty filter selector")
				}
				return nil
			}
			bracketDepth--
			p.pos++
		case ',':
			if parenDepth == 0 && bracketDepth == 0 {
				if p.pos == start {
					return errors.New("empty filter selector")
				}
				return nil
			}
			p.pos++
		default:
			if c < 0x20 || c == 0x7f {
				return fmt.Errorf("invalid control character 0x%02x in filter selector", c)
			}
			if c == ';' {
				return errors.New("invalid character ';' in filter selector")
			}
			p.pos++
		}
	}
	return errors.New("unterminated filter selector")
}
