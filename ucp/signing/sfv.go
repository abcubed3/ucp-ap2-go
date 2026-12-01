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
	"strconv"
	"strings"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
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
	Kind   SFVKind
	Str    string
	Bytes  []byte
	Int    int64
	Bool   bool
	Raw    string
	Params []SFVParam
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

// ParseDictionary parses an RFC 8941 Section 4.2.2 Dictionary string.
func ParseDictionary(input string) (Dictionary, error) {
	p := sfvParser{s: input}
	p.skipOWS()
	if p.eof() {
		return Dictionary{}, fmt.Errorf("%w: empty dictionary", ErrMalformedSFV)
	}

	var members []SFVMember
	byKey := make(map[string]SFVMember)

	for {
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

		if _, dup := byKey[key]; dup {
			return Dictionary{}, fmt.Errorf("%w: duplicate dictionary key %q", ErrMalformedSFV, key)
		}
		members = append(members, mem)
		byKey[key] = mem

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
		n, err := p.parseInteger()
		if err != nil {
			return SFVItem{}, err
		}
		return SFVItem{Kind: KindInteger, Int: n, Raw: p.s[start:p.pos]}, nil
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
	var out strings.Builder
	for !p.eof() {
		c := p.peek()
		if c == '"' {
			p.pos++
			return out.String(), nil
		}
		if c == '\\' {
			p.pos++
			if p.eof() {
				return "", fmt.Errorf("%w: dangling escape in string", ErrMalformedSFV)
			}
			esc := p.peek()
			if esc != '"' && esc != '\\' {
				return "", fmt.Errorf("%w: invalid escape \\%c", ErrMalformedSFV, esc)
			}
			out.WriteByte(esc)
			p.pos++
			continue
		}
		if c < 0x20 || c > 0x7e {
			return "", fmt.Errorf("%w: invalid char 0x%02x in string", ErrMalformedSFV, c)
		}
		out.WriteByte(c)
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

func (p *sfvParser) parseInteger() (int64, error) {
	start := p.pos
	if p.peek() == '-' {
		p.pos++
	}
	digitStart := p.pos
	for !p.eof() && p.peek() >= '0' && p.peek() <= '9' {
		p.pos++
	}
	if p.pos == digitStart || p.pos-digitStart > 15 {
		return 0, fmt.Errorf("%w: invalid integer", ErrMalformedSFV)
	}
	if !p.eof() && p.peek() == '.' {
		return 0, fmt.Errorf("%w: decimal numbers unsupported in integer context", ErrMalformedSFV)
	}
	n, err := strconv.ParseInt(p.s[start:p.pos], 10, 64)
	if err != nil {
		return 0, fmt.Errorf("%w: %w", ErrMalformedSFV, err)
	}
	return n, nil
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
