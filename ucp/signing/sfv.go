// Package signing implements RFC 8941 Structured Field Values (including
// UCP-Agent), RFC 9530 Content-Digest, RFC 9421 HTTP Message Signatures
// (ecdsa-p256-sha256), and mutual TLS transport configuration.
package signing

import (
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

	"ucp.abcubed3.dev/discovery"
)

var (
	// ErrMalformedSFV indicates an invalid RFC 8941 Structured Field Value.
	ErrMalformedSFV = errors.New("signing: malformed RFC 8941 structured field")
	// ErrMalformedUCPAgent indicates an invalid or insecure UCP-Agent header.
	ErrMalformedUCPAgent = errors.New("signing: malformed UCP-Agent header")
	// ErrContentDigestMismatch indicates Content-Digest verification failed.
	ErrContentDigestMismatch = errors.New("signing: Content-Digest mismatch")
)

// SFVKind identifies the RFC 8941 bare item type.
type SFVKind uint8

const (
	// KindString identifies an RFC 8941 String item.
	KindString SFVKind = iota
	// KindToken identifies an RFC 8941 Token item.
	KindToken
	// KindByteSeq identifies an RFC 8941 Byte Sequence item.
	KindByteSeq
	// KindInteger identifies an RFC 8941 Integer item.
	KindInteger
	// KindBoolean identifies an RFC 8941 Boolean item.
	KindBoolean
	// KindDecimal identifies an RFC 8941 Decimal item.
	KindDecimal
)

// SFVParam represents a structured field parameter (;key or ;key=val).
type SFVParam struct {
	Key    string
	HasVal bool
	Value  SFVItem
	Raw    string
}

// SFVItem represents a bare item with optional parameters.
type SFVItem struct {
	Kind    SFVKind
	Str     string
	Bytes   []byte
	Int     int64
	Decimal float64
	Bool    bool
	Raw     string
	Params  []SFVParam
}

// SFVMember represents one key=value entry in an RFC 8941 Dictionary.
type SFVMember struct {
	Key         string
	IsInnerList bool
	Item        SFVItem
	InnerList   []SFVItem
	Params      []SFVParam
	RawValue    string
}

// Dictionary maps RFC 8941 dictionary member keys to parsed members in order.
type Dictionary struct {
	Members []SFVMember
	ByKey   map[string]SFVMember
}

// UCPAgent represents a parsed UCP-Agent RFC 8941 dictionary header.
type UCPAgent struct {
	Profile string
	Version string
	Members map[string]SFVMember
}

// FormatUCPAgent validates profileURL as HTTPS without userinfo and returns an
// RFC 8941 dictionary header string (`profile="https://..."`).
func FormatUCPAgent(profileURL string) (string, error) {
	return FormatUCPAgentWithOptions(profileURL, "", false)
}

// FormatUCPAgentWithVersion validates profileURL as HTTPS without userinfo and
// optional YYYY-MM-DD version, returning `profile="<url>", version="<YYYY-MM-DD>"`
// when version is non-empty or `profile="<url>"` when empty.
func FormatUCPAgentWithVersion(profileURL, version string) (string, error) {
	return FormatUCPAgentWithOptions(profileURL, version, false)
}

// FormatUCPAgentWithOptions validates profileURL (permitting HTTP loopback when
// allowInsecureLoopback is true) and optional YYYY-MM-DD version, returning an
// RFC 8941 UCP-Agent dictionary header string.
func FormatUCPAgentWithOptions(profileURL, version string, allowInsecureLoopback bool) (string, error) {
	u, err := discovery.ValidateURLWithOptions(profileURL, discovery.URLValidationOptions{
		AllowInsecureLoopback: allowInsecureLoopback,
	})
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrMalformedUCPAgent, err)
	}
	s := u.String()
	for i := range len(s) {
		if s[i] < 0x20 || s[i] > 0x7e {
			return "", fmt.Errorf("%w: non-ASCII character in profile URL", ErrMalformedUCPAgent)
		}
	}
	if version == "" {
		return "profile=" + formatSFVString(s), nil
	}
	if !isValidUCPVersion(version) {
		return "", fmt.Errorf("%w: invalid version %q (expected YYYY-MM-DD)", ErrMalformedUCPAgent, version)
	}
	return "profile=" + formatSFVString(s) + ", version=" + formatSFVString(version), nil
}

// ParseUCPAgent parses and validates an RFC 8941 UCP-Agent dictionary header
// enforcing HTTPS-only profile URLs.
func ParseUCPAgent(header string) (UCPAgent, error) {
	return ParseUCPAgentWithOptions(header, false)
}

// ParseUCPAgentWithOptions parses and validates an RFC 8941 UCP-Agent dictionary
// header, validating profile URLs via [discovery.ValidateURLWithOptions],
// extracting optional YYYY-MM-DD version from either the dictionary member or
// profile item parameter, and preserving dictionary members in Members.
func ParseUCPAgentWithOptions(header string, allowInsecureLoopback bool) (UCPAgent, error) {
	if strings.TrimSpace(header) == "" {
		return UCPAgent{}, fmt.Errorf("%w: empty UCP-Agent header", ErrMalformedUCPAgent)
	}
	dict, err := ParseDictionary(header)
	if err != nil {
		return UCPAgent{}, fmt.Errorf("%w: %w", ErrMalformedUCPAgent, err)
	}
	m, ok := dict.ByKey["profile"]
	if !ok {
		return UCPAgent{}, fmt.Errorf("%w: missing profile member", ErrMalformedUCPAgent)
	}
	if m.IsInnerList || m.Item.Kind != KindString {
		return UCPAgent{}, fmt.Errorf("%w: profile must be an RFC 8941 string", ErrMalformedUCPAgent)
	}
	u, err := discovery.ValidateURLWithOptions(m.Item.Str, discovery.URLValidationOptions{
		AllowInsecureLoopback: allowInsecureLoopback,
	})
	if err != nil {
		return UCPAgent{}, fmt.Errorf("%w: invalid profile URL: %w", ErrMalformedUCPAgent, err)
	}

	var memberVer string
	var hasMemberVer bool
	if vm, ok := dict.ByKey["version"]; ok {
		if vm.IsInnerList || vm.Item.Kind != KindString {
			return UCPAgent{}, fmt.Errorf("%w: version member must be an RFC 8941 string", ErrMalformedUCPAgent)
		}
		if !isValidUCPVersion(vm.Item.Str) {
			return UCPAgent{}, fmt.Errorf("%w: invalid version %q (expected YYYY-MM-DD)", ErrMalformedUCPAgent, vm.Item.Str)
		}
		memberVer = vm.Item.Str
		hasMemberVer = true
	}

	var paramVer string
	var hasParamVer bool
	for _, p := range m.Params {
		if p.Key != "version" {
			continue
		}
		if !p.HasVal || p.Value.Kind != KindString {
			return UCPAgent{}, fmt.Errorf("%w: profile version parameter must be an RFC 8941 string", ErrMalformedUCPAgent)
		}
		if !isValidUCPVersion(p.Value.Str) {
			return UCPAgent{}, fmt.Errorf("%w: invalid profile version parameter %q (expected YYYY-MM-DD)", ErrMalformedUCPAgent, p.Value.Str)
		}
		if hasParamVer && paramVer != p.Value.Str {
			return UCPAgent{}, fmt.Errorf("%w: conflicting profile version parameters", ErrMalformedUCPAgent)
		}
		paramVer = p.Value.Str
		hasParamVer = true
	}

	if hasMemberVer && hasParamVer && memberVer != paramVer {
		return UCPAgent{}, fmt.Errorf("%w: conflicting version member %q and profile parameter %q", ErrMalformedUCPAgent, memberVer, paramVer)
	}
	ver := memberVer
	if ver == "" {
		ver = paramVer
	}

	return UCPAgent{
		Profile: u.String(),
		Version: ver,
		Members: dict.ByKey,
	}, nil
}

func isValidUCPVersion(v string) bool {
	if len(v) != 10 || v[4] != '-' || v[7] != '-' {
		return false
	}
	for i := range len(v) {
		if i == 4 || i == 7 {
			continue
		}
		if v[i] < '0' || v[i] > '9' {
			return false
		}
	}
	_, err := time.Parse("2006-01-02", v)
	return err == nil
}

// ComputeContentDigest computes the RFC 9530 sha-256 Content-Digest header value.
func ComputeContentDigest(body []byte) string {
	sum := sha256.Sum256(body)
	return "sha-256=:" + base64.StdEncoding.EncodeToString(sum[:]) + ":"
}

// VerifyContentDigest validates an RFC 9530 Content-Digest header against body.
func VerifyContentDigest(header string, body []byte) error {
	if strings.TrimSpace(header) == "" {
		return fmt.Errorf("%w: empty Content-Digest header", ErrContentDigestMismatch)
	}
	dict, err := ParseDictionary(header)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrContentDigestMismatch, err)
	}

	verified := false
	if m, ok := dict.ByKey["sha-256"]; ok {
		if m.IsInnerList || m.Item.Kind != KindByteSeq || len(m.Item.Bytes) != sha256.Size {
			return fmt.Errorf("%w: invalid sha-256 byte sequence", ErrContentDigestMismatch)
		}
		sum := sha256.Sum256(body)
		if subtle.ConstantTimeCompare(m.Item.Bytes, sum[:]) != 1 {
			return fmt.Errorf("%w: sha-256 digest does not match body", ErrContentDigestMismatch)
		}
		verified = true
	}
	if m, ok := dict.ByKey["sha-512"]; ok {
		if m.IsInnerList || m.Item.Kind != KindByteSeq || len(m.Item.Bytes) != sha512.Size {
			return fmt.Errorf("%w: invalid sha-512 byte sequence", ErrContentDigestMismatch)
		}
		sum := sha512.Sum512(body)
		if subtle.ConstantTimeCompare(m.Item.Bytes, sum[:]) != 1 {
			return fmt.Errorf("%w: sha-512 digest does not match body", ErrContentDigestMismatch)
		}
		verified = true
	}
	if !verified {
		return fmt.Errorf("%w: missing supported sha-256 or sha-512 digest", ErrContentDigestMismatch)
	}
	return nil
}

const (
	// Defensive bounds on untrusted RFC 8941 Structured Field Value inputs.
	sfvMaxInputBytes        = 64 * 1024
	sfvMaxDictionaryMembers = 256
	sfvMaxListElements      = 256
	sfvMaxInnerListItems    = 256
	sfvMaxParams            = 64
)

// ParseDictionary parses an RFC 8941 Section 4.2.2 Dictionary string.
func ParseDictionary(input string) (Dictionary, error) {
	return parseDictionary(input, false)
}

func parseDictionary(input string, allowDuplicates bool) (Dictionary, error) {
	if len(input) > sfvMaxInputBytes {
		return Dictionary{}, fmt.Errorf("%w: input exceeds maximum length of %d bytes", ErrMalformedSFV, sfvMaxInputBytes)
	}
	p := sfvParser{s: input}
	p.skipOWS()
	if p.eof() {
		return Dictionary{}, fmt.Errorf("%w: empty dictionary", ErrMalformedSFV)
	}

	var members []SFVMember
	byKey := make(map[string]SFVMember)
	var idxByKey map[string]int
	if allowDuplicates {
		idxByKey = make(map[string]int)
	}

	memberCount := 0
	for {
		memberCount++
		if memberCount > sfvMaxDictionaryMembers {
			return Dictionary{}, fmt.Errorf("%w: dictionary exceeds maximum of %d members", ErrMalformedSFV, sfvMaxDictionaryMembers)
		}
		key, err := p.parseKey()
		if err != nil {
			return Dictionary{}, err
		}

		var mem SFVMember
		mem.Key = key

		if !p.eof() && p.peek() == '=' {
			p.pos++
			valStart := p.pos
			if !p.eof() && p.peek() == '(' {
				items, params, err := p.parseInnerList()
				if err != nil {
					return Dictionary{}, err
				}
				mem.IsInnerList = true
				mem.InnerList = items
				mem.Params = params
			} else {
				item, err := p.parseItem()
				if err != nil {
					return Dictionary{}, err
				}
				mem.Item = item
				mem.Params = item.Params
			}
			mem.RawValue = p.s[valStart:p.pos]
		} else {
			params, err := p.parseParams()
			if err != nil {
				return Dictionary{}, err
			}
			mem.Item = SFVItem{Kind: KindBoolean, Bool: true, Params: params}
			mem.Params = params
		}

		if allowDuplicates {
			if prevIdx, dup := idxByKey[key]; dup {
				members[prevIdx] = mem
				byKey[key] = mem
			} else {
				idxByKey[key] = len(members)
				members = append(members, mem)
				byKey[key] = mem
			}
		} else {
			if _, dup := byKey[key]; dup {
				return Dictionary{}, fmt.Errorf("%w: duplicate dictionary key %q", ErrMalformedSFV, key)
			}
			members = append(members, mem)
			byKey[key] = mem
		}

		p.skipOWS()
		if p.eof() {
			break
		}
		if p.peek() != ',' {
			return Dictionary{}, fmt.Errorf("%w: expected ',' at offset %d", ErrMalformedSFV, p.pos)
		}
		p.pos++
		p.skipOWS()
		if p.eof() {
			return Dictionary{}, fmt.Errorf("%w: trailing comma in dictionary", ErrMalformedSFV)
		}
	}

	return Dictionary{Members: members, ByKey: byKey}, nil
}

type sfvListElem struct {
	IsInnerList bool
	Item        SFVItem
	InnerList   []SFVItem
	Params      []SFVParam
}

func parseList(input string) ([]sfvListElem, error) {
	if len(input) > sfvMaxInputBytes {
		return nil, fmt.Errorf("%w: input exceeds maximum length of %d bytes", ErrMalformedSFV, sfvMaxInputBytes)
	}
	p := sfvParser{s: input}
	p.skipOWS()
	if p.eof() {
		return nil, fmt.Errorf("%w: empty list", ErrMalformedSFV)
	}

	var elems []sfvListElem
	for {
		if len(elems) >= sfvMaxListElements {
			return nil, fmt.Errorf("%w: list exceeds maximum of %d elements", ErrMalformedSFV, sfvMaxListElements)
		}
		var elem sfvListElem
		if !p.eof() && p.peek() == '(' {
			items, params, err := p.parseInnerList()
			if err != nil {
				return nil, err
			}
			elem.IsInnerList = true
			elem.InnerList = items
			elem.Params = params
		} else {
			item, err := p.parseItem()
			if err != nil {
				return nil, err
			}
			elem.Item = item
			elem.Params = item.Params
		}
		elems = append(elems, elem)

		p.skipOWS()
		if p.eof() {
			break
		}
		if p.peek() != ',' {
			return nil, fmt.Errorf("%w: expected ',' at offset %d", ErrMalformedSFV, p.pos)
		}
		p.pos++
		p.skipOWS()
		if p.eof() {
			return nil, fmt.Errorf("%w: trailing comma in list", ErrMalformedSFV)
		}
	}

	return elems, nil
}

func parseSingleItem(input string) (SFVItem, error) {
	if len(input) > sfvMaxInputBytes {
		return SFVItem{}, fmt.Errorf("%w: input exceeds maximum length of %d bytes", ErrMalformedSFV, sfvMaxInputBytes)
	}
	p := sfvParser{s: input}
	p.skipOWS()
	if p.eof() {
		return SFVItem{}, fmt.Errorf("%w: empty item", ErrMalformedSFV)
	}
	item, err := p.parseItem()
	if err != nil {
		return SFVItem{}, err
	}
	p.skipOWS()
	if !p.eof() {
		return SFVItem{}, fmt.Errorf("%w: unexpected trailing data at offset %d", ErrMalformedSFV, p.pos)
	}
	return item, nil
}

type sfvParser struct {
	s   string
	pos int
}

func (p *sfvParser) eof() bool {
	return p.pos >= len(p.s)
}

func (p *sfvParser) peek() byte {
	return p.s[p.pos]
}

func (p *sfvParser) skipOWS() {
	for !p.eof() && (p.s[p.pos] == ' ' || p.s[p.pos] == '\t') {
		p.pos++
	}
}

func isKeyStart(c byte) bool {
	return (c >= 'a' && c <= 'z') || c == '*'
}

func isBase64Byte(c byte) bool {
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '/' || c == '='
}

func (p *sfvParser) parseKey() (string, error) {
	if p.eof() {
		return "", fmt.Errorf("%w: expected key", ErrMalformedSFV)
	}
	c := p.peek()
	if !isKeyStart(c) {
		return "", fmt.Errorf("%w: invalid key start %q", ErrMalformedSFV, c)
	}
	start := p.pos
	p.pos++
	for !p.eof() {
		c = p.peek()
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.' || c == '*' {
			p.pos++
			continue
		}
		break
	}
	return p.s[start:p.pos], nil
}

func (p *sfvParser) parseInnerList() ([]SFVItem, []SFVParam, error) {
	if p.eof() || p.peek() != '(' {
		return nil, nil, fmt.Errorf("%w: expected '('", ErrMalformedSFV)
	}
	p.pos++
	var items []SFVItem
	for {
		p.skipSP()
		if p.eof() {
			return nil, nil, fmt.Errorf("%w: unterminated inner list", ErrMalformedSFV)
		}
		if p.peek() == ')' {
			p.pos++
			params, err := p.parseParams()
			if err != nil {
				return nil, nil, err
			}
			return items, params, nil
		}
		if len(items) >= sfvMaxInnerListItems {
			return nil, nil, fmt.Errorf("%w: inner list exceeds maximum of %d items", ErrMalformedSFV, sfvMaxInnerListItems)
		}
		item, err := p.parseItem()
		if err != nil {
			return nil, nil, err
		}
		items = append(items, item)
		if !p.eof() && p.peek() != ' ' && p.peek() != ')' {
			return nil, nil, fmt.Errorf("%w: inner list items must be space-separated", ErrMalformedSFV)
		}
	}
}

func (p *sfvParser) skipSP() {
	for !p.eof() && p.s[p.pos] == ' ' {
		p.pos++
	}
}

func (p *sfvParser) parseItem() (SFVItem, error) {
	item, err := p.parseBareItem()
	if err != nil {
		return SFVItem{}, err
	}
	params, err := p.parseParams()
	if err != nil {
		return SFVItem{}, err
	}
	item.Params = params
	return item, nil
}

func (p *sfvParser) parseBareItem() (SFVItem, error) {
	if p.eof() {
		return SFVItem{}, fmt.Errorf("%w: expected bare item", ErrMalformedSFV)
	}
	start := p.pos
	c := p.peek()
	switch {
	case c == '"':
		s, err := p.parseString()
		if err != nil {
			return SFVItem{}, err
		}
		return SFVItem{Kind: KindString, Str: s, Raw: p.s[start:p.pos]}, nil
	case c == ':':
		b, err := p.parseByteSeq()
		if err != nil {
			return SFVItem{}, err
		}
		return SFVItem{Kind: KindByteSeq, Bytes: b, Raw: p.s[start:p.pos]}, nil
	case c == '?':
		b, err := p.parseBool()
		if err != nil {
			return SFVItem{}, err
		}
		return SFVItem{Kind: KindBoolean, Bool: b, Raw: p.s[start:p.pos]}, nil
	case c == '-' || (c >= '0' && c <= '9'):
		item, err := p.parseNumber()
		if err != nil {
			return SFVItem{}, err
		}
		item.Raw = p.s[start:p.pos]
		return item, nil
	case (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '*':
		tok, err := p.parseToken()
		if err != nil {
			return SFVItem{}, err
		}
		return SFVItem{Kind: KindToken, Str: tok, Raw: p.s[start:p.pos]}, nil
	default:
		return SFVItem{}, fmt.Errorf("%w: unexpected item char %q", ErrMalformedSFV, c)
	}
}

func (p *sfvParser) parseString() (string, error) {
	p.pos++ // skip opening '"'
	start := p.pos
	for !p.eof() {
		c := p.peek()
		if c == '"' {
			end := p.pos
			p.pos++
			return p.s[start:end], nil
		}
		if c == '\\' {
			// Pre-scan to the closing quote to validate escapes/characters and
			// compute the exact unescaped length so we only allocate for this
			// string rather than the remainder of the header.
			exactLen := p.pos - start
			closePos := -1
			for i := p.pos; i < len(p.s); {
				ch := p.s[i]
				if ch == '"' {
					closePos = i
					break
				}
				if ch == '\\' {
					if i+1 >= len(p.s) {
						return "", fmt.Errorf("%w: dangling escape in string", ErrMalformedSFV)
					}
					esc := p.s[i+1]
					if esc != '"' && esc != '\\' {
						return "", fmt.Errorf("%w: invalid escape \\%c", ErrMalformedSFV, esc)
					}
					exactLen++
					i += 2
					continue
				}
				if ch < 0x20 || ch > 0x7e {
					return "", fmt.Errorf("%w: invalid char 0x%02x in string", ErrMalformedSFV, ch)
				}
				exactLen++
				i++
			}
			if closePos < 0 {
				return "", fmt.Errorf("%w: unterminated string", ErrMalformedSFV)
			}

			var out strings.Builder
			out.Grow(exactLen)
			out.WriteString(p.s[start:p.pos])
			for j := p.pos; j < closePos; {
				if p.s[j] == '\\' {
					out.WriteByte(p.s[j+1])
					j += 2
					continue
				}
				out.WriteByte(p.s[j])
				j++
			}
			p.pos = closePos + 1
			return out.String(), nil
		}
		if c < 0x20 || c > 0x7e {
			return "", fmt.Errorf("%w: invalid char 0x%02x in string", ErrMalformedSFV, c)
		}
		p.pos++
	}
	return "", fmt.Errorf("%w: unterminated string", ErrMalformedSFV)
}

func (p *sfvParser) parseByteSeq() ([]byte, error) {
	p.pos++ // skip opening ':'
	start := p.pos
	for !p.eof() && p.peek() != ':' {
		c := p.peek()
		if !isBase64Byte(c) {
			return nil, fmt.Errorf("%w: invalid base64 char %q in byte sequence", ErrMalformedSFV, c)
		}
		p.pos++
	}
	if p.eof() {
		return nil, fmt.Errorf("%w: unterminated byte sequence", ErrMalformedSFV)
	}
	b64 := p.s[start:p.pos]
	p.pos++ // skip closing ':'
	dec, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid base64 byte sequence: %w", ErrMalformedSFV, err)
	}
	return dec, nil
}

func (p *sfvParser) parseBool() (bool, error) {
	p.pos++ // skip '?'
	if p.eof() {
		return false, fmt.Errorf("%w: truncated boolean", ErrMalformedSFV)
	}
	c := p.peek()
	p.pos++
	switch c {
	case '1':
		return true, nil
	case '0':
		return false, nil
	default:
		return false, fmt.Errorf("%w: invalid boolean ?%c", ErrMalformedSFV, c)
	}
}

func (p *sfvParser) parseNumber() (SFVItem, error) {
	start := p.pos
	if p.peek() == '-' {
		p.pos++
	}
	intStart := p.pos
	for !p.eof() && p.peek() >= '0' && p.peek() <= '9' {
		p.pos++
	}
	intLen := p.pos - intStart
	if intLen == 0 {
		return SFVItem{}, fmt.Errorf("%w: invalid number", ErrMalformedSFV)
	}

	if !p.eof() && p.peek() == '.' {
		if intLen > 12 {
			return SFVItem{}, fmt.Errorf("%w: decimal integer part exceeds 12 digits", ErrMalformedSFV)
		}
		p.pos++ // consume '.'
		fracStart := p.pos
		for !p.eof() && p.peek() >= '0' && p.peek() <= '9' {
			p.pos++
		}
		fracLen := p.pos - fracStart
		if fracLen == 0 || fracLen > 3 {
			return SFVItem{}, fmt.Errorf("%w: decimal fractional part must be 1 to 3 digits", ErrMalformedSFV)
		}
		if !p.eof() && p.peek() == '.' {
			return SFVItem{}, fmt.Errorf("%w: unexpected '.' in decimal", ErrMalformedSFV)
		}
		f, err := strconv.ParseFloat(p.s[start:p.pos], 64)
		if err != nil {
			return SFVItem{}, fmt.Errorf("%w: %w", ErrMalformedSFV, err)
		}
		if f == 0 {
			f = 0
		}
		return SFVItem{Kind: KindDecimal, Decimal: f}, nil
	}

	if intLen > 15 {
		return SFVItem{}, fmt.Errorf("%w: integer exceeds 15 digits", ErrMalformedSFV)
	}
	n, err := strconv.ParseInt(p.s[start:p.pos], 10, 64)
	if err != nil {
		return SFVItem{}, fmt.Errorf("%w: %w", ErrMalformedSFV, err)
	}
	return SFVItem{Kind: KindInteger, Int: n}, nil
}

func (p *sfvParser) parseToken() (string, error) {
	start := p.pos
	p.pos++
	for !p.eof() && isTokenChar(p.peek()) {
		p.pos++
	}
	return p.s[start:p.pos], nil
}

func isTokenChar(c byte) bool {
	if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') {
		return true
	}
	switch c {
	case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~', ':', '/':
		return true
	default:
		return false
	}
}

func (p *sfvParser) parseParams() ([]SFVParam, error) {
	var params []SFVParam
	for !p.eof() && p.peek() == ';' {
		if len(params) >= sfvMaxParams {
			return nil, fmt.Errorf("%w: parameters exceed maximum of %d", ErrMalformedSFV, sfvMaxParams)
		}
		p.pos++
		p.skipSP()
		key, err := p.parseKey()
		if err != nil {
			return nil, err
		}
		param := SFVParam{Key: key}
		if !p.eof() && p.peek() == '=' {
			p.pos++
			valStart := p.pos
			val, err := p.parseBareItem()
			if err != nil {
				return nil, err
			}
			param.HasVal = true
			param.Value = val
			param.Raw = p.s[valStart:p.pos]
		} else {
			param.Value = SFVItem{Kind: KindBoolean, Bool: true}
		}
		params = append(params, param)
	}
	return params, nil
}

func formatSFVString(s string) string {
	var b strings.Builder
	b.Grow(len(s) + 2)
	b.WriteByte('"')
	for i := range len(s) {
		c := s[i]
		if c == '"' || c == '\\' {
			b.WriteByte('\\')
		}
		b.WriteByte(c)
	}
	b.WriteByte('"')
	return b.String()
}

func isValidSFVString(s string) bool {
	for i := range len(s) {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

func isValidSFVKey(s string) bool {
	if s == "" || !isKeyStart(s[0]) {
		return false
	}
	for i := 1; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.' || c == '*' {
			continue
		}
		return false
	}
	return true
}

func isValidSFVToken(s string) bool {
	if s == "" {
		return false
	}
	c0 := s[0]
	if (c0 < 'A' || c0 > 'Z') && (c0 < 'a' || c0 > 'z') && c0 != '*' {
		return false
	}
	for i := 1; i < len(s); i++ {
		if !isTokenChar(s[i]) {
			return false
		}
	}
	return true
}

const (
	sfvMaxInteger       int64 = 999_999_999_999_999
	sfvMinInteger       int64 = -999_999_999_999_999
	sfvMaxScaledDecimal int64 = 999_999_999_999_999
)

func serializeSFVString(s string) (string, error) {
	if !isValidSFVString(s) {
		return "", fmt.Errorf("%w: invalid character in SFV string", ErrMalformedSFV)
	}
	return formatSFVString(s), nil
}

func serializeSFVToken(s string) (string, error) {
	if !isValidSFVToken(s) {
		return "", fmt.Errorf("%w: invalid SFV token %q", ErrMalformedSFV, s)
	}
	return s, nil
}

func serializeSFVByteSeq(b []byte) string {
	return ":" + base64.StdEncoding.EncodeToString(b) + ":"
}

func serializeSFVInteger(n int64) (string, error) {
	if n < sfvMinInteger || n > sfvMaxInteger {
		return "", fmt.Errorf("%w: integer %d out of RFC 8941 range", ErrMalformedSFV, n)
	}
	return strconv.FormatInt(n, 10), nil
}

func serializeSFVDecimal(v float64) (string, error) {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return "", fmt.Errorf("%w: non-finite decimal value", ErrMalformedSFV)
	}
	if math.Abs(v) >= 1e12 {
		return "", fmt.Errorf("%w: decimal %g out of RFC 8941 range", ErrMalformedSFV, v)
	}
	rounded := math.RoundToEven(v * 1000)
	if math.Abs(rounded) > float64(sfvMaxScaledDecimal) {
		return "", fmt.Errorf("%w: rounded decimal %g out of RFC 8941 range", ErrMalformedSFV, v)
	}
	scaled := int64(rounded)
	if scaled == 0 {
		return "0.0", nil
	}
	var b strings.Builder
	if scaled < 0 {
		b.WriteByte('-')
		scaled = -scaled
	}
	intPart := scaled / 1000
	fracPart := scaled % 1000
	b.WriteString(strconv.FormatInt(intPart, 10))
	b.WriteByte('.')
	if fracPart == 0 {
		b.WriteByte('0')
	} else {
		b.WriteString(strings.TrimRight(fmt.Sprintf("%03d", fracPart), "0"))
	}
	return b.String(), nil
}

func serializeSFVBoolean(b bool) string {
	if b {
		return "?1"
	}
	return "?0"
}

func serializeSFVBareItem(item SFVItem) (string, error) {
	switch item.Kind {
	case KindString:
		return serializeSFVString(item.Str)
	case KindToken:
		return serializeSFVToken(item.Str)
	case KindByteSeq:
		return serializeSFVByteSeq(item.Bytes), nil
	case KindInteger:
		return serializeSFVInteger(item.Int)
	case KindDecimal:
		return serializeSFVDecimal(item.Decimal)
	case KindBoolean:
		return serializeSFVBoolean(item.Bool), nil
	default:
		return "", fmt.Errorf("%w: unsupported SFV item kind %d", ErrMalformedSFV, item.Kind)
	}
}

func serializeSFVParams(params []SFVParam) (string, error) {
	if len(params) == 0 {
		return "", nil
	}
	var b strings.Builder
	for _, p := range params {
		if !isValidSFVKey(p.Key) {
			return "", fmt.Errorf("%w: invalid SFV parameter key %q", ErrMalformedSFV, p.Key)
		}
		b.WriteByte(';')
		b.WriteString(p.Key)
		if !p.HasVal || (p.Value.Kind == KindBoolean && p.Value.Bool) {
			continue
		}
		val, err := serializeSFVBareItem(p.Value)
		if err != nil {
			return "", err
		}
		b.WriteByte('=')
		b.WriteString(val)
	}
	return b.String(), nil
}

func serializeSFVItem(item SFVItem) (string, error) {
	bare, err := serializeSFVBareItem(item)
	if err != nil {
		return "", err
	}
	params, err := serializeSFVParams(item.Params)
	if err != nil {
		return "", err
	}
	return bare + params, nil
}

func serializeSFVInnerList(items []SFVItem, params []SFVParam) (string, error) {
	var b strings.Builder
	b.WriteByte('(')
	for i, item := range items {
		if i > 0 {
			b.WriteByte(' ')
		}
		s, err := serializeSFVItem(item)
		if err != nil {
			return "", err
		}
		b.WriteString(s)
	}
	b.WriteByte(')')
	pStr, err := serializeSFVParams(params)
	if err != nil {
		return "", err
	}
	b.WriteString(pStr)
	return b.String(), nil
}

func serializeSFVDictionary(dict Dictionary) (string, error) {
	var b strings.Builder
	for i, m := range dict.Members {
		if i > 0 {
			b.WriteString(", ")
		}
		if !isValidSFVKey(m.Key) {
			return "", fmt.Errorf("%w: invalid SFV dictionary key %q", ErrMalformedSFV, m.Key)
		}
		b.WriteString(m.Key)
		switch {
		case m.IsInnerList:
			il, err := serializeSFVInnerList(m.InnerList, m.Params)
			if err != nil {
				return "", err
			}
			b.WriteByte('=')
			b.WriteString(il)
		case m.Item.Kind == KindBoolean && m.Item.Bool:
			pStr, err := serializeSFVParams(m.Params)
			if err != nil {
				return "", err
			}
			b.WriteString(pStr)
		default:
			bare, err := serializeSFVBareItem(m.Item)
			if err != nil {
				return "", err
			}
			pStr, err := serializeSFVParams(m.Params)
			if err != nil {
				return "", err
			}
			b.WriteByte('=')
			b.WriteString(bare)
			b.WriteString(pStr)
		}
	}
	return b.String(), nil
}

func serializeSFVList(elems []sfvListElem) (string, error) {
	var b strings.Builder
	for i, e := range elems {
		if i > 0 {
			b.WriteString(", ")
		}
		if e.IsInnerList {
			il, err := serializeSFVInnerList(e.InnerList, e.Params)
			if err != nil {
				return "", err
			}
			b.WriteString(il)
		} else {
			s, err := serializeSFVItem(e.Item)
			if err != nil {
				return "", err
			}
			b.WriteString(s)
		}
	}
	return b.String(), nil
}

func canonicalizeStructuredField(raw string) (string, error) {
	if len(raw) > sfvMaxInputBytes {
		return "", fmt.Errorf("%w: input exceeds maximum length of %d bytes", ErrMalformedSFV, sfvMaxInputBytes)
	}
	if strings.TrimSpace(raw) == "" {
		return "", nil
	}
	if dict, err := parseDictionary(raw, false); err == nil {
		return serializeSFVDictionary(dict)
	}
	if elems, err := parseList(raw); err == nil {
		return serializeSFVList(elems)
	}
	if dict, err := parseDictionary(raw, true); err == nil {
		return serializeSFVDictionary(dict)
	}
	return "", fmt.Errorf("%w: cannot parse structured field value", ErrMalformedSFV)
}
