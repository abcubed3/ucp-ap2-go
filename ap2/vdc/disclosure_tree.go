package vdc

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/abcubed3/ucp-ap2-go/ap2/jcs"
)

// Supported RFC 9901 _sd_alg values and structural safety bounds.
const (
	HashAlgSHA256 = "sha-256"
	HashAlgSHA384 = "sha-384"
	HashAlgSHA512 = "sha-512"

	// MaxSDNestingDepth caps recursive nested _sd and array-disclosure expansion.
	MaxSDNestingDepth = 16
	// MaxDisclosures caps total disclosures accepted in a single SD-JWT.
	MaxDisclosures = 256
	// MaxDecoyDigests caps decoy digests added to a single _sd array.
	MaxDecoyDigests = 256
)

// SupportedSDAlg reports whether alg is a supported RFC 9901 _sd_alg identifier.
func SupportedSDAlg(alg string) bool {
	switch alg {
	case HashAlgSHA256, HashAlgSHA384, HashAlgSHA512:
		return true
	default:
		return false
	}
}

// DigestByAlg returns the unpadded base64url digest of data using alg
// ("sha-256", "sha-384", or "sha-512"; empty defaults to "sha-256").
func DigestByAlg(alg string, data []byte) (string, error) {
	switch alg {
	case "", HashAlgSHA256:
		sum := sha256.Sum256(data)
		return base64.RawURLEncoding.EncodeToString(sum[:]), nil
	case HashAlgSHA384:
		sum := sha512.Sum384(data)
		return base64.RawURLEncoding.EncodeToString(sum[:]), nil
	case HashAlgSHA512:
		sum := sha512.Sum512(data)
		return base64.RawURLEncoding.EncodeToString(sum[:]), nil
	default:
		return "", fmt.Errorf("%w: unsupported _sd_alg %q", ErrDisclosureTampered, alg)
	}
}

// DigestTokenWithAlg computes the unpadded base64url digest of an ASCII token
// string under the specified _sd_alg.
func DigestTokenWithAlg(alg, token string) (string, error) {
	return DigestByAlg(alg, []byte(token))
}

// DisclosureSpec declaratively specifies which object fields and array elements
// should be emitted as selectively disclosable claims during SD-JWT issuance.
type DisclosureSpec struct {
	SDKeys           []string
	SDArrayIndices   []int
	DiscloseAll      bool
	Children         map[string]*DisclosureSpec
	ArrayChildren    map[int]*DisclosureSpec
	AllArrayChildren *DisclosureSpec
}

// DisclosureNode describes a decoded disclosure's position and value during
// [SelectDisclosuresTree] filtering.
type DisclosureNode struct {
	Path    []string
	Name    string
	Index   int
	IsArray bool
	Value   any
	Digest  string
	Raw     string
}

type decodedDisclosure struct {
	raw     string
	digest  string
	salt    string
	name    string
	value   any
	isArray bool
}

type resolveConfig struct {
	strictSalt bool
	maxDepth   int
}

// ResolveDisclosures expands RFC 9901 3-element object-property disclosures
// (`[salt, name, value]`) and 2-element array-element disclosures (`[salt, value]`)
// recursively across claims, stripping `_sd` and `_sd_alg` from the reconstructed
// claims view. It returns the top-level disclosed claims map, the count of
// unresolved digests (decoys or redacted disclosures), and any validation error.
func ResolveDisclosures(claims map[string]any, rawDisclosures []string) (map[string]any, int, error) {
	return resolveDisclosuresTree(claims, rawDisclosures, resolveConfig{
		maxDepth: MaxSDNestingDepth,
	})
}

func resolveDisclosuresTree(claims map[string]any, rawDisclosures []string, cfg resolveConfig) (map[string]any, int, error) {
	if claims == nil {
		return nil, 0, fmt.Errorf("%w: nil claims map", ErrDisclosureTampered)
	}
	if len(rawDisclosures) > MaxDisclosures {
		return nil, 0, fmt.Errorf("%w: disclosure count %d exceeds max %d", ErrDisclosureTampered, len(rawDisclosures), MaxDisclosures)
	}

	sdAlg := HashAlgSHA256
	if rawAlg, hasAlg := claims["_sd_alg"]; hasAlg {
		algStr, ok := rawAlg.(string)
		if !ok || !SupportedSDAlg(algStr) {
			return nil, 0, fmt.Errorf("%w: unsupported _sd_alg %v", ErrDisclosureTampered, rawAlg)
		}
		sdAlg = algStr
		delete(claims, "_sd_alg")
	}

	discByDigest := make(map[string]decodedDisclosure, len(rawDisclosures))
	for _, enc := range rawDisclosures {
		dd, err := parseAnyDisclosure(enc, sdAlg, cfg.strictSalt)
		if err != nil {
			return nil, 0, err
		}
		if _, dup := discByDigest[dd.digest]; dup {
			return nil, 0, fmt.Errorf("%w: duplicate disclosure digest %q", ErrDisclosureTampered, dd.digest)
		}
		discByDigest[dd.digest] = dd
	}

	state := &treeWalkState{
		sdAlg:        sdAlg,
		discByDigest: discByDigest,
		seenDigests:  make(map[string]struct{}),
		usedDigests:  make(map[string]struct{}, len(rawDisclosures)),
		topDisclosed: make(map[string]any),
		maxDepth:     cfg.maxDepth,
	}
	if state.maxDepth <= 0 {
		state.maxDepth = MaxSDNestingDepth
	}

	if err := state.walkObject(claims, 0, true, false); err != nil {
		return nil, 0, err
	}

	if len(state.usedDigests) != len(discByDigest) {
		return nil, 0, fmt.Errorf("%w: %d unreferenced disclosure(s) in token", ErrDisclosureTampered, len(discByDigest)-len(state.usedDigests))
	}
	return state.topDisclosed, state.unresolved, nil
}

type treeWalkState struct {
	sdAlg        string
	discByDigest map[string]decodedDisclosure
	seenDigests  map[string]struct{}
	usedDigests  map[string]struct{}
	topDisclosed map[string]any
	unresolved   int
	maxDepth     int
}

func (s *treeWalkState) recordDigest(d string) error {
	if d == "" {
		return fmt.Errorf("%w: empty disclosure digest", ErrDisclosureTampered)
	}
	if _, dup := s.seenDigests[d]; dup {
		return fmt.Errorf("%w: duplicate disclosure digest %q in claim tree", ErrDisclosureTampered, d)
	}
	s.seenDigests[d] = struct{}{}
	return nil
}

func (s *treeWalkState) walkValue(val any, depth int, inDelegatePayload bool) (any, error) {
	if depth > s.maxDepth {
		return nil, fmt.Errorf("%w: selective disclosure nesting exceeds max depth %d", ErrDisclosureTampered, s.maxDepth)
	}
	switch v := val.(type) {
	case map[string]any:
		if err := s.walkObject(v, depth, false, inDelegatePayload); err != nil {
			return nil, err
		}
		return v, nil
	case []any:
		return s.walkArray(v, depth, inDelegatePayload)
	default:
		return val, nil
	}
}

func (s *treeWalkState) walkObject(m map[string]any, depth int, isTopLevel bool, inDelegatePayload bool) error {
	if depth > s.maxDepth {
		return fmt.Errorf("%w: selective disclosure nesting exceeds max depth %d", ErrDisclosureTampered, s.maxDepth)
	}
	if !isTopLevel {
		delete(m, "_sd_alg")
	}

	// Collect existing keys before resolving _sd so a disclosure cannot overwrite
	// a cleartext claim already present in the object.
	var sdDigests []string
	if rawSD, hasSD := m["_sd"]; hasSD {
		arr, ok := rawSD.([]any)
		if !ok {
			return fmt.Errorf("%w: _sd must be an array", ErrDisclosureTampered)
		}
		sdDigests = make([]string, 0, len(arr))
		for _, item := range arr {
			d, ok := item.(string)
			if !ok || d == "" {
				return fmt.Errorf("%w: invalid _sd digest entry", ErrDisclosureTampered)
			}
			if err := s.recordDigest(d); err != nil {
				return err
			}
			sdDigests = append(sdDigests, d)
		}
		delete(m, "_sd")
	}

	// Walk pre-existing cleartext properties first.
	if len(m) == 1 {
		for k, v := range m {
			childDelegate := inDelegatePayload || (isTopLevel && k == "delegate_payload")
			nextVal, err := s.walkValue(v, depth+1, childDelegate)
			if err != nil {
				return err
			}
			m[k] = nextVal
		}
	} else if len(m) > 1 {
		keys := slices.Sorted(maps.Keys(m))
		for _, k := range keys {
			childDelegate := inDelegatePayload || (isTopLevel && k == "delegate_payload")
			nextVal, err := s.walkValue(m[k], depth+1, childDelegate)
			if err != nil {
				return err
			}
			m[k] = nextVal
		}
	}

	// Expand _sd digests in deterministic order.
	for _, d := range sdDigests {
		dd, ok := s.discByDigest[d]
		if !ok {
			s.unresolved++
			continue
		}
		if dd.isArray {
			return fmt.Errorf("%w: array disclosure %q cannot appear in _sd object list", ErrDisclosureTampered, d)
		}
		if _, exists := m[dd.name]; exists {
			return fmt.Errorf("%w: disclosure overwrites existing claim %q", ErrDisclosureTampered, dd.name)
		}
		s.usedDigests[d] = struct{}{}

		childDelegate := inDelegatePayload || (isTopLevel && dd.name == "delegate_payload")
		resolvedVal, err := s.walkValue(dd.value, depth+1, childDelegate)
		if err != nil {
			return err
		}
		m[dd.name] = resolvedVal
		if isTopLevel || depth == 0 {
			s.topDisclosed[dd.name] = resolvedVal
		}
	}
	return nil
}

func (s *treeWalkState) walkArray(arr []any, depth int, inDelegatePayload bool) ([]any, error) {
	if depth > s.maxDepth {
		return nil, fmt.Errorf("%w: selective disclosure nesting exceeds max depth %d", ErrDisclosureTampered, s.maxDepth)
	}
	out := make([]any, 0, len(arr))
	for _, elem := range arr {
		if elemMap, ok := elem.(map[string]any); ok {
			if rawDigest, hasDots := elemMap["..."]; hasDots && len(elemMap) == 1 {
				d, ok := rawDigest.(string)
				if !ok || d == "" {
					return nil, fmt.Errorf("%w: invalid array disclosure placeholder '...'", ErrDisclosureTampered)
				}
				if err := s.recordDigest(d); err != nil {
					return nil, err
				}
				dd, present := s.discByDigest[d]
				if !present {
					s.unresolved++
					continue
				}
				if !dd.isArray {
					return nil, fmt.Errorf("%w: object disclosure %q cannot appear in array '...' placeholder", ErrDisclosureTampered, d)
				}
				s.usedDigests[d] = struct{}{}
				resolvedElem, err := s.walkValue(dd.value, depth+1, inDelegatePayload)
				if err != nil {
					return nil, err
				}
				out = append(out, resolvedElem)
				continue
			}
		}

		// CMWallet compatibility: delegate_payload arrays may contain raw digest
		// strings referencing 2-element array disclosures directly.
		if inDelegatePayload {
			if d, ok := elem.(string); ok {
				if dd, present := s.discByDigest[d]; present {
					if !dd.isArray {
						return nil, fmt.Errorf("%w: object disclosure %q cannot appear as raw digest in delegate_payload array", ErrDisclosureTampered, d)
					}
					if err := s.recordDigest(d); err != nil {
						return nil, err
					}
					s.usedDigests[d] = struct{}{}
					resolvedElem, err := s.walkValue(dd.value, depth+1, true)
					if err != nil {
						return nil, err
					}
					out = append(out, resolvedElem)
					continue
				}
			}
		}

		resolvedElem, err := s.walkValue(elem, depth+1, inDelegatePayload)
		if err != nil {
			return nil, err
		}
		out = append(out, resolvedElem)
	}
	return out, nil
}

func parseAnyDisclosure(enc, sdAlg string, strictSalt bool) (decodedDisclosure, error) {
	raw, err := decodeStrictBase64URL(enc)
	if err != nil {
		return decodedDisclosure{}, fmt.Errorf("%w: invalid base64url disclosure: %w", ErrDisclosureTampered, err)
	}
	if _, err := jcs.Canonicalize(raw); err != nil {
		return decodedDisclosure{}, fmt.Errorf("%w: malformed disclosure JSON: %w", ErrDisclosureTampered, err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var arr []any
	if err := dec.Decode(&arr); err != nil {
		return decodedDisclosure{}, fmt.Errorf("%w: decoding disclosure array: %w", ErrDisclosureTampered, err)
	}

	var salt, name string
	var val any
	var isArray bool

	switch len(arr) {
	case 2:
		isArray = true
		val = arr[1]
	case 3:
		claimName, ok := arr[1].(string)
		if !ok || isDisallowedDisclosureClaim(claimName) {
			return decodedDisclosure{}, fmt.Errorf("%w: invalid disclosed claim name %v", ErrDisclosureTampered, arr[1])
		}
		name = claimName
		val = arr[2]
	default:
		return decodedDisclosure{}, fmt.Errorf("%w: disclosure array must have 2 or 3 elements, got %d", ErrDisclosureTampered, len(arr))
	}

	s, ok := arr[0].(string)
	if !ok {
		return decodedDisclosure{}, fmt.Errorf("%w: disclosure salt must be a string", ErrDisclosureTampered)
	}
	if err := validateDisclosureSalt(s, strictSalt); err != nil {
		return decodedDisclosure{}, err
	}
	salt = s

	digest, err := DigestByAlg(sdAlg, []byte(enc))
	if err != nil {
		return decodedDisclosure{}, err
	}
	return decodedDisclosure{
		raw:     enc,
		digest:  digest,
		salt:    salt,
		name:    name,
		value:   val,
		isArray: isArray,
	}, nil
}

func validateDisclosureSalt(salt string, strict bool) error {
	if salt == "" || strings.ContainsAny(salt, " \t\r\n") {
		return fmt.Errorf("%w: disclosure salt must be a non-empty string without whitespace", ErrDisclosureTampered)
	}
	minLen := 4
	if strict {
		minLen = 22 // 16 random bytes base64url-encoded
	}
	if len(salt) < minLen {
		return fmt.Errorf("%w: disclosure salt length %d below minimum %d", ErrDisclosureTampered, len(salt), minLen)
	}
	return nil
}

func generateSalt() (string, error) {
	var salt [16]byte
	if _, err := rand.Read(salt[:]); err != nil {
		return "", fmt.Errorf("generating disclosure salt: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(salt[:]), nil
}

func generateDecoyDigests(sdAlg string, count int) ([]string, error) {
	if count <= 0 {
		return nil, nil
	}
	if count > MaxDecoyDigests {
		return nil, fmt.Errorf("%w: decoy count %d exceeds max %d", ErrDisclosureTampered, count, MaxDecoyDigests)
	}
	out := make([]string, 0, count)
	var buf [32]byte
	for range count {
		if _, err := rand.Read(buf[:]); err != nil {
			return nil, fmt.Errorf("generating decoy digest: %w", err)
		}
		d, err := DigestByAlg(sdAlg, buf[:])
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, nil
}

type sdEmitter struct {
	sdAlg       string
	disclosures []string
}

func (e *sdEmitter) emitObjectProp(name string, val any) (string, error) {
	if isDisallowedDisclosureClaim(name) {
		return "", fmt.Errorf("%w: cannot selectively disclose reserved claim %q", ErrDisclosureTampered, name)
	}
	salt, err := generateSalt()
	if err != nil {
		return "", err
	}
	raw, err := json.Marshal([]any{salt, name, val})
	if err != nil {
		return "", fmt.Errorf("encoding disclosure for %q: %w", name, err)
	}
	enc := base64.RawURLEncoding.EncodeToString(raw)
	digest, err := DigestByAlg(e.sdAlg, []byte(enc))
	if err != nil {
		return "", err
	}
	e.disclosures = append(e.disclosures, enc)
	return digest, nil
}

func (e *sdEmitter) emitArrayElem(val any) (string, error) {
	salt, err := generateSalt()
	if err != nil {
		return "", err
	}
	raw, err := json.Marshal([]any{salt, val})
	if err != nil {
		return "", fmt.Errorf("encoding array disclosure: %w", err)
	}
	enc := base64.RawURLEncoding.EncodeToString(raw)
	digest, err := DigestByAlg(e.sdAlg, []byte(enc))
	if err != nil {
		return "", err
	}
	e.disclosures = append(e.disclosures, enc)
	return digest, nil
}

func (e *sdEmitter) applyToObject(obj map[string]any, spec *DisclosureSpec, depth int) (map[string]any, error) {
	if depth > MaxSDNestingDepth {
		return nil, fmt.Errorf("%w: disclosure spec exceeds max depth %d", ErrDisclosureTampered, MaxSDNestingDepth)
	}
	out := make(map[string]any, len(obj)+2)
	var digests []string

	var sdKeySet map[string]bool
	if spec != nil && len(spec.SDKeys) > 0 {
		sdKeySet = make(map[string]bool, len(spec.SDKeys))
		for _, k := range spec.SDKeys {
			sdKeySet[k] = true
		}
	}

	for _, k := range slices.Sorted(maps.Keys(obj)) {
		v := obj[k]
		var childSpec *DisclosureSpec
		if spec != nil && spec.Children != nil {
			childSpec = spec.Children[k]
		}
		if childSpec != nil {
			var err error
			v, err = e.applyToValue(v, childSpec, depth+1)
			if err != nil {
				return nil, err
			}
		}

		shouldSD := spec != nil && (spec.DiscloseAll || sdKeySet[k])
		if shouldSD {
			d, err := e.emitObjectProp(k, v)
			if err != nil {
				return nil, err
			}
			digests = append(digests, d)
		} else {
			out[k] = v
		}
	}

	if len(digests) > 0 {
		slices.Sort(digests)
		out["_sd"] = digests
	}
	return out, nil
}

func (e *sdEmitter) applyToArray(arr []any, spec *DisclosureSpec, depth int) ([]any, error) {
	if depth > MaxSDNestingDepth {
		return nil, fmt.Errorf("%w: disclosure spec exceeds max depth %d", ErrDisclosureTampered, MaxSDNestingDepth)
	}
	out := make([]any, 0, len(arr))
	var sdIdxSet map[int]bool
	if spec != nil && len(spec.SDArrayIndices) > 0 {
		sdIdxSet = make(map[int]bool, len(spec.SDArrayIndices))
		for _, idx := range spec.SDArrayIndices {
			sdIdxSet[idx] = true
		}
	}

	for i, elem := range arr {
		var childSpec *DisclosureSpec
		if spec != nil {
			if spec.ArrayChildren != nil {
				childSpec = spec.ArrayChildren[i]
			}
			if childSpec == nil {
				childSpec = spec.AllArrayChildren
			}
		}
		if childSpec != nil {
			var err error
			elem, err = e.applyToValue(elem, childSpec, depth+1)
			if err != nil {
				return nil, err
			}
		}

		shouldSD := spec != nil && (spec.DiscloseAll || sdIdxSet[i])
		if shouldSD {
			d, err := e.emitArrayElem(elem)
			if err != nil {
				return nil, err
			}
			out = append(out, map[string]any{"...": d})
		} else {
			out = append(out, elem)
		}
	}
	return out, nil
}

func (e *sdEmitter) applyToValue(val any, spec *DisclosureSpec, depth int) (any, error) {
	if spec == nil {
		return val, nil
	}
	switch v := val.(type) {
	case map[string]any:
		return e.applyToObject(v, spec, depth)
	case []any:
		return e.applyToArray(v, spec, depth)
	default:
		return val, nil
	}
}

// SelectDisclosuresTree filters an SD-JWT presentation's disclosures recursively
// using keep(node), preserving only kept disclosures whose ancestor containers
// are also kept (removing any prior trailing KB-JWT).
func SelectDisclosuresTree(sdJWT string, keep func(node DisclosureNode) bool) (string, error) {
	if keep == nil {
		return "", fmt.Errorf("%w: nil disclosure predicate", ErrDisclosureTampered)
	}
	parts := strings.Split(sdJWT, "~")
	if len(parts) < 2 || parts[0] == "" {
		return "", fmt.Errorf("%w: invalid SD-JWT structure", ErrDisclosureTampered)
	}
	for _, d := range parts[1 : len(parts)-1] {
		if d == "" {
			return "", fmt.Errorf("%w: empty disclosure segment", ErrDisclosureTampered)
		}
	}

	jwtParts := strings.Split(parts[0], ".")
	if len(jwtParts) != 3 {
		return "", fmt.Errorf("%w: invalid issuer JWT in SD-JWT", ErrDisclosureTampered)
	}
	payloadBytes, err := decodeStrictBase64URL(jwtParts[1])
	if err != nil {
		return "", fmt.Errorf("%w: decoding SD-JWT payload: %w", ErrDisclosureTampered, err)
	}
	if _, err := jcs.Canonicalize(payloadBytes); err != nil {
		return "", fmt.Errorf("%w: malformed SD-JWT payload JSON: %w", ErrDisclosureTampered, err)
	}
	claims, err := decodeJSONMap(payloadBytes)
	if err != nil {
		return "", fmt.Errorf("%w: decoding SD-JWT claims: %w", ErrDisclosureTampered, err)
	}

	sdAlg := HashAlgSHA256
	if rawAlg, hasAlg := claims["_sd_alg"]; hasAlg {
		algStr, ok := rawAlg.(string)
		if !ok || !SupportedSDAlg(algStr) {
			return "", fmt.Errorf("%w: unsupported _sd_alg %v", ErrDisclosureTampered, rawAlg)
		}
		sdAlg = algStr
	}

	rawDisclosures := parts[1 : len(parts)-1]
	if len(rawDisclosures) > MaxDisclosures {
		return "", fmt.Errorf("%w: disclosure count %d exceeds max %d", ErrDisclosureTampered, len(rawDisclosures), MaxDisclosures)
	}
	discByDigest := make(map[string]decodedDisclosure, len(rawDisclosures))
	for _, enc := range rawDisclosures {
		dd, err := parseAnyDisclosure(enc, sdAlg, false)
		if err != nil {
			return "", err
		}
		if _, dup := discByDigest[dd.digest]; dup {
			return "", fmt.Errorf("%w: duplicate disclosure digest %q", ErrDisclosureTampered, dd.digest)
		}
		discByDigest[dd.digest] = dd
	}

	sel := &treeSelectState{
		discByDigest: discByDigest,
		seenDigests:  make(map[string]struct{}, len(rawDisclosures)),
		keepFn:       keep,
		keptSet:      make(map[string]bool, len(rawDisclosures)),
	}
	if err := sel.walkObject(claims, nil, 0, false); err != nil {
		return "", err
	}

	var sb strings.Builder
	sb.WriteString(parts[0])
	sb.WriteByte('~')
	for _, enc := range rawDisclosures {
		if sel.keptSet[enc] {
			sb.WriteString(enc)
			sb.WriteByte('~')
		}
	}
	return sb.String(), nil
}

type treeSelectState struct {
	discByDigest map[string]decodedDisclosure
	seenDigests  map[string]struct{}
	keepFn       func(DisclosureNode) bool
	keptSet      map[string]bool
}

func (s *treeSelectState) walkValue(val any, path []string, depth int, inDelegatePayload bool) error {
	if depth > MaxSDNestingDepth {
		return fmt.Errorf("%w: selective disclosure nesting exceeds max depth %d", ErrDisclosureTampered, MaxSDNestingDepth)
	}
	switch v := val.(type) {
	case map[string]any:
		return s.walkObject(v, path, depth, inDelegatePayload)
	case []any:
		return s.walkArray(v, path, depth, inDelegatePayload)
	default:
		return nil
	}
}

func (s *treeSelectState) walkObject(m map[string]any, path []string, depth int, inDelegatePayload bool) error {
	if depth > MaxSDNestingDepth {
		return fmt.Errorf("%w: selective disclosure nesting exceeds max depth %d", ErrDisclosureTampered, MaxSDNestingDepth)
	}
	for _, k := range slices.Sorted(maps.Keys(m)) {
		if k == "_sd" || k == "_sd_alg" {
			continue
		}
		childPath := append(slices.Clone(path), k)
		childDelegate := inDelegatePayload || (depth == 0 && k == "delegate_payload")
		if err := s.walkValue(m[k], childPath, depth+1, childDelegate); err != nil {
			return err
		}
	}
	if rawSD, hasSD := m["_sd"]; hasSD {
		arr, ok := rawSD.([]any)
		if !ok {
			return fmt.Errorf("%w: _sd must be an array", ErrDisclosureTampered)
		}
		for _, item := range arr {
			d, ok := item.(string)
			if !ok {
				continue
			}
			if _, dup := s.seenDigests[d]; dup {
				return fmt.Errorf("%w: duplicate disclosure digest %q in claim tree", ErrDisclosureTampered, d)
			}
			s.seenDigests[d] = struct{}{}
			dd, present := s.discByDigest[d]
			if !present || dd.isArray {
				continue
			}
			node := DisclosureNode{
				Path:   slices.Clone(path),
				Name:   dd.name,
				Index:  -1,
				Value:  cloneJSONValue(dd.value),
				Digest: dd.digest,
				Raw:    dd.raw,
			}
			if !s.keepFn(node) {
				continue
			}
			s.keptSet[dd.raw] = true
			childPath := append(slices.Clone(path), dd.name)
			childDelegate := inDelegatePayload || (depth == 0 && dd.name == "delegate_payload")
			if err := s.walkValue(dd.value, childPath, depth+1, childDelegate); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *treeSelectState) walkArray(arr []any, path []string, depth int, inDelegatePayload bool) error {
	if depth > MaxSDNestingDepth {
		return fmt.Errorf("%w: selective disclosure nesting exceeds max depth %d", ErrDisclosureTampered, MaxSDNestingDepth)
	}
	for idx, elem := range arr {
		elemPath := append(slices.Clone(path), strconv.Itoa(idx))
		var digest string
		if elemMap, ok := elem.(map[string]any); ok {
			if rawDigest, hasDots := elemMap["..."]; hasDots && len(elemMap) == 1 {
				if d, ok := rawDigest.(string); ok {
					digest = d
				}
			}
		} else if inDelegatePayload {
			if d, ok := elem.(string); ok {
				if dd, present := s.discByDigest[d]; present {
					if !dd.isArray {
						return fmt.Errorf("%w: object disclosure %q cannot appear as raw digest in delegate_payload array", ErrDisclosureTampered, d)
					}
					digest = d
				}
			}
		}

		if digest != "" {
			if _, dup := s.seenDigests[digest]; dup {
				return fmt.Errorf("%w: duplicate disclosure digest %q in claim tree", ErrDisclosureTampered, digest)
			}
			s.seenDigests[digest] = struct{}{}
			dd, present := s.discByDigest[digest]
			if !present {
				continue
			}
			node := DisclosureNode{
				Path:    slices.Clone(path),
				Index:   idx,
				IsArray: true,
				Value:   cloneJSONValue(dd.value),
				Digest:  dd.digest,
				Raw:     dd.raw,
			}
			if !s.keepFn(node) {
				continue
			}
			s.keptSet[dd.raw] = true
			if err := s.walkValue(dd.value, elemPath, depth+1, inDelegatePayload); err != nil {
				return err
			}
			continue
		}

		if err := s.walkValue(elem, elemPath, depth+1, inDelegatePayload); err != nil {
			return err
		}
	}
	return nil
}

func cloneJSONValue(v any) any {
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			out[k] = cloneJSONValue(val)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, val := range x {
			out[i] = cloneJSONValue(val)
		}
		return out
	default:
		return x
	}
}
