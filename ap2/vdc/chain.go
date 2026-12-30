package vdc

import (
	"context"
	"crypto"
	"crypto/hmac"
	"errors"
	"fmt"
	"maps"
	"strings"
	"time"
)

// Delegation SD-JWT (dSD-JWT) constants per draft-gco-oauth-delegate-sd-jwt-00
// and AP2 v0.2.
const (
	TypKBSDJWT   = "kb+sd-jwt"
	TypKBSDJWTKB = "kb+sd-jwt+kb"

	// HashModeSDHash binds a KB-SD-JWT hop to `<prev_jwt>~<disclosures>~`.
	HashModeSDHash = "sd_hash"
	// HashModeIssuerJWTHash binds a KB-SD-JWT hop solely to `<prev_jwt>`,
	// permitting upstream disclosure redaction without invalidating downstream hops.
	HashModeIssuerJWTHash = "issuer_jwt_hash"

	// MaxDelegationHops bounds the number of `~~`-separated hops in a dSD-JWT chain.
	MaxDelegationHops = 8
)

var (
	// ErrInvalidChain indicates malformed `~~` chain framing, hop limits, or typ rules.
	ErrInvalidChain = errors.New("vdc: invalid dSD-JWT chain")
	// ErrMissingAudienceOrNonce indicates missing expected aud/nonce on a key-bound presentation.
	ErrMissingAudienceOrNonce = errors.New("vdc: missing expected audience or nonce on key-bound presentation")
)

// ChainHop represents a single parsed segment within a `~~`-joined dSD-JWT chain.
type ChainHop struct {
	Index         int
	Raw           string
	IssuerJWT     string
	Disclosures   []string
	KBJWT         string
	SDJWTNoKB     string
	Header        JWSHeader
	SDAlg         string
	HashMode      string
	Claims        map[string]any
	DelegateItems []map[string]any
	CNF           *JWK
}

// ParsedChain contains all verified hops and effective payloads of a dSD-JWT chain.
type ParsedChain struct {
	Raw          string
	Hops         []ChainHop
	TerminalHop  ChainHop
	HashMode     string
	EffectivePayloads []map[string]any
}

// DelegateHopOptions configures issuing a `KB-SD-JWT` (`kb+sd-jwt+kb` or `kb+sd-jwt`)
// delegation hop onto an existing SD-JWT or `dSD-JWT` chain.
type DelegateHopOptions struct {
	KeyID               string
	Audience            string
	Nonce               string
	IssuedAt            int64
	HashMode            string
	SDAlg               string
	DecoyCount          int
	DelegatePayloadSpec *DisclosureSpec
	ExtraClaims         map[string]any
}

// VerifyChainOptions configures verification of a 1-hop SD-JWT[+kb] or
// multi-hop `~~`-joined `dSD-JWT` delegation chain.
type VerifyChainOptions struct {
	RootKey          crypto.PublicKey
	RootKeyProvider  KeyProvider
	AllowEmbeddedJWK bool
	Now              time.Time
	ClockSkew        time.Duration
	AllowedAlgs      []string
	SupportedCrit    []string
	ExpectedAudience string
	ExpectedNonce    string
	// AllowMissingExpectedAudNonce relaxes the fail-closed check when
	// ExpectedAudience or ExpectedNonce is empty on a key-bound presentation.
	AllowMissingExpectedAudNonce bool
	RequireExpiration            bool
	MaxKeyBindingAge             time.Duration
	MaxHops                int
	StrictSaltEntropy      bool
	AllowPendingDelegation bool
	// AllowHighSECDSA opts into accepting non-canonical high-S (S > N/2) ECDSA
	// signatures from external RFC 7515 signers. Defaults to false.
	AllowHighSECDSA bool
}

// ClosedMandateJWT extracts the compact JWT (`header.payload.signature`, excluding
// trailing `~` disclosures) from the final `~~`-separated hop of a single SD-JWT
// or `dSD-JWT` delegation chain.
func ClosedMandateJWT(chainToken string) (string, error) {
	if chainToken == "" || strings.ContainsAny(chainToken, " \t\r\n") {
		return "", fmt.Errorf("%w: empty or whitespace-containing token", ErrInvalidChain)
	}
	segments := strings.Split(chainToken, "~~")
	if len(segments) == 0 || len(segments) > MaxDelegationHops {
		return "", fmt.Errorf("%w: hop count %d out of range [1, %d]", ErrInvalidChain, len(segments), MaxDelegationHops)
	}
	for i, seg := range segments {
		if seg == "" {
			return "", fmt.Errorf("%w: empty hop %d", ErrInvalidChain, i)
		}
		norm := canonicalChainSegment(seg, i, len(segments))
		if !strings.Contains(norm, "~") {
			return "", fmt.Errorf("%w: malformed hop %d", ErrInvalidChain, i)
		}
	}
	lastSeg := segments[len(segments)-1]
	jwtPart, _, _ := strings.Cut(lastSeg, "~")
	parts := strings.Split(jwtPart, ".")
	if len(parts) != 3 || parts[0] == "" || parts[2] == "" {
		return "", fmt.Errorf("%w: terminal hop missing compact JWT", ErrInvalidChain)
	}
	if _, err := decodeStrictBase64URL(parts[0]); err != nil {
		return "", fmt.Errorf("%w: invalid terminal JWT header: %w", ErrInvalidChain, err)
	}
	if _, err := decodeStrictBase64URLAllowEmpty(parts[1]); err != nil {
		return "", fmt.Errorf("%w: invalid terminal JWT payload: %w", ErrInvalidChain, err)
	}
	if _, err := decodeStrictBase64URL(parts[2]); err != nil {
		return "", fmt.Errorf("%w: invalid terminal JWT signature: %w", ErrInvalidChain, err)
	}
	return jwtPart, nil
}

// DelegateHop appends a signed `KB-SD-JWT` hop (`kb+sd-jwt+kb` when any element
// of delegatePayloads contains `cnf`, or terminal `kb+sd-jwt` otherwise) to
// prevChainToken, separated by `"~~"`.
func DelegateHop(prevChainToken string, holderSigner crypto.Signer, delegatePayloads []map[string]any, opts DelegateHopOptions) (string, error) {
	if holderSigner == nil {
		return "", fmt.Errorf("%w: nil holder signer", ErrSignatureInvalid)
	}
	if opts.Audience == "" || opts.Nonce == "" {
		return "", fmt.Errorf("%w: aud and nonce are required for KB-SD-JWT hops", ErrMissingAudienceOrNonce)
	}
	if len(delegatePayloads) == 0 {
		return "", fmt.Errorf("%w: delegate_payload must contain at least one element", ErrInvalidChain)
	}

	segments, err := splitChainSegments(prevChainToken, MaxDelegationHops-1)
	if err != nil {
		return "", err
	}
	prevRaw := segments[len(segments)-1]
	prevParts, err := splitSDJWTSegments(prevRaw)
	if err != nil {
		return "", err
	}
	if prevParts.kbJWT != "" {
		return "", fmt.Errorf("%w: cannot delegate from a token that already carries a trailing kb+jwt", ErrInvalidChain)
	}

	prevSDAlg, err := extractSDAlgFromCompactJWT(prevParts.issuerJWT)
	if err != nil {
		return "", err
	}

	hashMode := opts.HashMode
	if hashMode == "" {
		hashMode = HashModeSDHash
	}
	var bindingClaim, bindingValue string
	switch hashMode {
	case HashModeSDHash:
		bindingClaim = HashModeSDHash
		bindingValue, err = DigestTokenWithAlg(prevSDAlg, prevParts.sdJWTNoKB)
	case HashModeIssuerJWTHash:
		bindingClaim = HashModeIssuerJWTHash
		bindingValue, err = DigestTokenWithAlg(prevSDAlg, prevParts.issuerJWT)
	default:
		return "", fmt.Errorf("%w: unsupported hash mode %q", ErrInvalidChain, hashMode)
	}
	if err != nil {
		return "", err
	}

	hasCNF := false
	firstCNFThumb := ""
	for _, dp := range delegatePayloads {
		if dp == nil {
			return "", fmt.Errorf("%w: nil delegate_payload entry", ErrInvalidChain)
		}
		if cnf, err := extractCNF(dp); err != nil {
			return "", err
		} else if cnf != nil {
			hasCNF = true
			thumb, err := cnf.thumbprintValidated()
			if err != nil {
				return "", fmt.Errorf("%w: invalid delegate_payload cnf: %w", ErrCNFKeyMismatch, err)
			}
			if firstCNFThumb == "" {
				firstCNFThumb = thumb
			} else if firstCNFThumb != thumb {
				return "", fmt.Errorf("%w: delegate_payload entries carry conflicting cnf.jwk keys", ErrCNFKeyMismatch)
			}
		}
	}

	typ := TypKBSDJWT
	if hasCNF {
		typ = TypKBSDJWTKB
	}

	iat := opts.IssuedAt
	if iat == 0 {
		iat = time.Now().Unix()
	}

	dpAny := make([]any, len(delegatePayloads))
	for i, item := range delegatePayloads {
		dpAny[i] = item
	}

	claims := make(map[string]any, len(opts.ExtraClaims)+6)
	maps.Copy(claims, opts.ExtraClaims)
	claims["iat"] = iat
	claims["aud"] = opts.Audience
	claims["nonce"] = opts.Nonce
	claims[bindingClaim] = bindingValue
	claims["delegate_payload"] = dpAny

	dpSpec := &DisclosureSpec{
		DiscloseAll:      true,
		AllArrayChildren: opts.DelegatePayloadSpec,
	}
	rootSpec := &DisclosureSpec{
		Children: map[string]*DisclosureSpec{
			"delegate_payload": dpSpec,
		},
	}

	hopToken, err := IssueSDJWT(holderSigner, claims, IssueOptions{
		Type:           typ,
		KeyID:          opts.KeyID,
		SDAlg:          opts.SDAlg,
		DecoyCount:     opts.DecoyCount,
		DisclosureSpec: rootSpec,
	})
	if err != nil {
		return "", err
	}

	joinedPrev := strings.TrimSuffix(prevChainToken, "~")
	if strings.HasSuffix(joinedPrev, "~") {
		return "", fmt.Errorf("%w: malformed trailing '~' separator on previous hop", ErrInvalidChain)
	}
	return joinedPrev + "~~" + hopToken, nil
}

// PresentChain updates disclosures on a specific hopIndex within a `~~`-joined
// chain using keep(node) without re-signing downstream hops (valid when downstream
// hops bind via `issuer_jwt_hash`).
func PresentChain(chainToken string, hopIndex int, keep func(node DisclosureNode) bool) (string, error) {
	segments, err := splitChainSegments(chainToken, MaxDelegationHops)
	if err != nil {
		return "", err
	}
	if hopIndex < 0 || hopIndex >= len(segments) {
		return "", fmt.Errorf("%w: hop index %d out of range [0, %d)", ErrInvalidChain, hopIndex, len(segments))
	}
	segParts, err := splitSDJWTSegments(segments[hopIndex])
	if err != nil {
		return "", err
	}
	if segParts.kbJWT != "" {
		return "", fmt.Errorf("%w: cannot redact disclosures on hop %d with trailing kb+jwt without re-binding", ErrInvalidChain, hopIndex)
	}
	filtered, err := SelectDisclosuresTree(segments[hopIndex], keep)
	if err != nil {
		return "", err
	}
	segments[hopIndex] = filtered
	for i := 0; i < len(segments)-1; i++ {
		segments[i] = strings.TrimSuffix(segments[i], "~")
	}
	return strings.Join(segments, "~~"), nil
}

// VerifyChain parses and cryptographically verifies a 1-hop SD-JWT[+kb] or
// multi-hop `~~`-joined `dSD-JWT` delegation chain from root to terminal hop.
func VerifyChain(ctx context.Context, chainToken string, opts VerifyChainOptions) (*ParsedChain, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	maxHops := opts.MaxHops
	if maxHops <= 0 {
		maxHops = MaxDelegationHops
	}

	segments, err := splitChainSegments(chainToken, maxHops)
	if err != nil {
		return nil, err
	}

	now := opts.Now
	if now.IsZero() {
		now = time.Now()
	}
	skew := max(opts.ClockSkew, 0)

	// Resolve root key via explicit RootKey or KeyProvider (x5c/kid).
	rootParts, err := splitSDJWTSegments(segments[0])
	if err != nil {
		return nil, err
	}
	rootPub := opts.RootKey
	var rootState *jwsVerifyState
	counters, _ := ctx.Value(verifyDebugCountersKey{}).(*verifyDebugCounters)
	if rootPub == nil && opts.RootKeyProvider != nil {
		preDecoded, err := parseUnverifiedJWSHeaderWithRaw(rootParts.issuerJWT)
		if err != nil {
			return nil, err
		}
		if counters != nil {
			counters.headerDecodes.Add(1)
		}
		var carrier *verifiedX5CCarrier
		resolveCtx := ctx
		if len(preDecoded.header.X5C) > 0 {
			carrier = &verifiedX5CCarrier{}
			resolveCtx = context.WithValue(ctx, verifiedX5CContextKey{}, carrier)
		}
		rootPub, err = opts.RootKeyProvider.ResolveKey(resolveCtx, preDecoded.header, now)
		if err != nil {
			return nil, err
		}
		var verifiedX5C *verifiedX5CState
		if carrier != nil {
			verifiedX5C = carrier.state
		}
		rootState = &jwsVerifyState{
			preDecoded:  preDecoded,
			verifiedX5C: verifiedX5C,
			counters:    counters,
		}
	} else if counters != nil {
		rootState = &jwsVerifyState{counters: counters}
	}

	hops := make([]ChainHop, 0, len(segments))
	effectivePayloads := make([]map[string]any, 0, len(segments))

	// Verify Hop 0 (root SD-JWT).
	isSingleHop := len(segments) == 1
	rootVerifyOpts := VerifySDJWTOptions{
		IssuerKey:         rootPub,
		AllowEmbeddedJWK:  opts.AllowEmbeddedJWK,
		Now:               now,
		ClockSkew:         skew,
		AllowedAlgs:       opts.AllowedAlgs,
		SupportedCrit:     opts.SupportedCrit,
		MaxKeyBindingAge:  opts.MaxKeyBindingAge,
		StrictSaltEntropy: opts.StrictSaltEntropy,
		AllowHighSECDSA:   opts.AllowHighSECDSA,
	}
	if isSingleHop {
		if rootParts.kbJWT != "" {
			if !opts.AllowMissingExpectedAudNonce && (opts.ExpectedAudience == "" || opts.ExpectedNonce == "") {
				return nil, fmt.Errorf("%w: single-hop kb+jwt requires ExpectedAudience and ExpectedNonce", ErrMissingAudienceOrNonce)
			}
			rootVerifyOpts.RequireKeyBinding = true
			rootVerifyOpts.ExpectedAudience = opts.ExpectedAudience
			rootVerifyOpts.ExpectedNonce = opts.ExpectedNonce
		} else {
			rootVerifyOpts.ExpectedAudience = opts.ExpectedAudience
			rootVerifyOpts.ExpectedNonce = opts.ExpectedNonce
		}
	}

	rootParsed, err := parseAndVerifySDJWT(segments[0], rootVerifyOpts, rootState)
	if err != nil {
		return nil, fmt.Errorf("hop 0: %w", err)
	}
	rootDelegateItems, err := extractDelegateItems(rootParsed.Claims, !isSingleHop, 0)
	if err != nil {
		return nil, err
	}
	if err := validatePayloadListTimes(rootDelegateItems, now, skew, 0); err != nil {
		return nil, err
	}
	if opts.RequireExpiration && !claimsHaveExpiration(rootParsed.Claims, rootDelegateItems) {
		return nil, fmt.Errorf("hop 0: %w: missing required exp claim", ErrExpired)
	}
	rootCNF, err := resolveHopCNF(rootParsed.Claims, rootDelegateItems)
	if err != nil {
		return nil, fmt.Errorf("hop 0: %w", err)
	}
	if !isSingleHop && rootCNF == nil {
		return nil, fmt.Errorf("%w: hop 0 missing cnf.jwk required for delegation", ErrCNFKeyMismatch)
	}

	rootHop := ChainHop{
		Index:         0,
		Raw:           segments[0],
		IssuerJWT:     rootParts.issuerJWT,
		Disclosures:   rootParts.disclosures,
		KBJWT:         rootParts.kbJWT,
		SDJWTNoKB:     rootParsed.RawWithoutKB,
		Header:        rootParsed.Header,
		SDAlg:         rootParsed.SDAlg,
		Claims:        rootParsed.Claims,
		DelegateItems: rootDelegateItems,
		CNF:           rootCNF,
	}
	hops = append(hops, rootHop)
	if len(rootDelegateItems) > 0 {
		effectivePayloads = append(effectivePayloads, rootDelegateItems...)
	} else {
		effectivePayloads = append(effectivePayloads, rootParsed.Claims)
	}

	// Verify Hop 1..N-1 (KB-SD-JWT hops).
	lastHashMode := ""
	for i := 1; i < len(segments); i++ {
		isLast := i == len(segments)-1
		prevHop := hops[i-1]
		if prevHop.CNF == nil {
			return nil, fmt.Errorf("%w: hop %d missing preceding cnf.jwk", ErrCNFKeyMismatch, i)
		}
		prevPub, err := prevHop.CNF.PublicKey()
		if err != nil {
			return nil, fmt.Errorf("%w: hop %d preceding cnf.jwk: %w", ErrCNFKeyMismatch, i, err)
		}

		hopParts, err := splitSDJWTSegments(segments[i])
		if err != nil {
			return nil, fmt.Errorf("hop %d: %w", i, err)
		}
		if hopParts.kbJWT != "" {
			return nil, fmt.Errorf("%w: hop %d KB-SD-JWT must not carry a trailing plain kb+jwt", ErrInvalidChain, i)
		}

		hopParsed, err := ParseAndVerifySDJWT(segments[i], VerifySDJWTOptions{
			IssuerKey:         prevPub,
			Now:               now,
			ClockSkew:         skew,
			AllowedAlgs:       opts.AllowedAlgs,
			SupportedCrit:     opts.SupportedCrit,
			StrictSaltEntropy: opts.StrictSaltEntropy,
			AllowHighSECDSA:   opts.AllowHighSECDSA,
		})
		if err != nil {
			return nil, fmt.Errorf("hop %d: %w", i, err)
		}

		if err := validateKBSDJWTTyp(hopParsed.Header.Typ, isLast, opts.AllowPendingDelegation, i); err != nil {
			return nil, err
		}

		if _, hasIAT := hopParsed.Claims["iat"]; !hasIAT {
			return nil, fmt.Errorf("%w: hop %d KB-SD-JWT missing required iat claim", ErrSignatureInvalid, i)
		}
		if isLast && !opts.AllowPendingDelegation {
			if err := validateKBTimes(hopParsed.Claims, now, skew, opts.MaxKeyBindingAge); err != nil {
				return nil, fmt.Errorf("hop %d: %w", i, err)
			}
		}

		hopHashMode, err := verifyHopBinding(hopParsed.Claims, prevHop, i)
		if err != nil {
			return nil, err
		}
		lastHashMode = hopHashMode

		delegateItems, err := extractDelegateItems(hopParsed.Claims, false, i)
		if err != nil {
			return nil, err
		}
		if err := validatePayloadListTimes(delegateItems, now, skew, i); err != nil {
			return nil, err
		}
		if opts.RequireExpiration && !claimsHaveExpiration(hopParsed.Claims, delegateItems) {
			return nil, fmt.Errorf("hop %d: %w: missing required exp claim", i, ErrExpired)
		}

		hopCNF, err := resolveHopCNF(hopParsed.Claims, delegateItems)
		if err != nil {
			return nil, fmt.Errorf("hop %d: %w", i, err)
		}
		if isLast {
			if hopCNF != nil && !opts.AllowPendingDelegation {
				return nil, fmt.Errorf("%w: terminal hop %d must not carry cnf", ErrCNFKeyMismatch, i)
			}
			if err := verifyTerminalAudAndNonce(hopParsed.Claims, opts, i); err != nil {
				return nil, err
			}
		} else if hopCNF == nil {
			return nil, fmt.Errorf("%w: intermediate hop %d (%s) requires cnf.jwk", ErrCNFKeyMismatch, i, hopParsed.Header.Typ)
		}

		hop := ChainHop{
			Index:         i,
			Raw:           segments[i],
			IssuerJWT:     hopParts.issuerJWT,
			Disclosures:   hopParts.disclosures,
			KBJWT:         hopParts.kbJWT,
			SDJWTNoKB:     hopParsed.RawWithoutKB,
			Header:        hopParsed.Header,
			SDAlg:         hopParsed.SDAlg,
			HashMode:      hopHashMode,
			Claims:        hopParsed.Claims,
			DelegateItems: delegateItems,
			CNF:           hopCNF,
		}
		hops = append(hops, hop)
		if len(delegateItems) > 0 {
			effectivePayloads = append(effectivePayloads, delegateItems...)
		} else {
			effectivePayloads = append(effectivePayloads, hopParsed.Claims)
		}
	}

	return &ParsedChain{
		Raw:               chainToken,
		Hops:              hops,
		TerminalHop:       hops[len(hops)-1],
		HashMode:          lastHashMode,
		EffectivePayloads: effectivePayloads,
	}, nil
}

type rawSDJWTSegments struct {
	issuerJWT   string
	disclosures []string
	kbJWT       string
	sdJWTNoKB   string
}

func splitChainSegments(chainToken string, maxHops int) ([]string, error) {
	if chainToken == "" || strings.ContainsAny(chainToken, " \t\r\n") {
		return nil, fmt.Errorf("%w: empty or whitespace-containing dSD-JWT chain", ErrInvalidChain)
	}
	segments := strings.Split(chainToken, "~~")
	if len(segments) == 0 || len(segments) > maxHops {
		return nil, fmt.Errorf("%w: hop count %d out of range [1, %d]", ErrInvalidChain, len(segments), maxHops)
	}
	for i, seg := range segments {
		if seg == "" {
			return nil, fmt.Errorf("%w: empty hop %d", ErrInvalidChain, i)
		}
		if strings.HasPrefix(seg, "~") {
			return nil, fmt.Errorf("%w: hop %d has unexpected leading '~' (triple tilde)", ErrInvalidChain, i)
		}
		norm := canonicalChainSegment(seg, i, len(segments))
		if !strings.Contains(norm, "~") {
			return nil, fmt.Errorf("%w: hop %d missing '~' separator", ErrInvalidChain, i)
		}
		segments[i] = norm
	}
	return segments, nil
}

// canonicalChainSegment restores the trailing '~' that is replaced by '~~'
// when joining dSD-JWT segments (`<sd_jwt_without_trailing_tilde>~~<next_hop>`).
func canonicalChainSegment(segment string, index, total int) string {
	if index == total-1 || strings.HasSuffix(segment, "~") {
		return segment
	}
	if !strings.Contains(segment, "~") {
		// Bare `<header.payload.sig>` whose trailing '~' was replaced by '~~'.
		return segment + "~"
	}
	idx := strings.LastIndexByte(segment, '~')
	lastPart := segment[idx+1:]
	if len(strings.Split(lastPart, ".")) == 3 {
		// Segment already ends with a compact KB-JWT.
		return segment
	}
	return segment + "~"
}

func splitSDJWTSegments(token string) (rawSDJWTSegments, error) {
	parts := strings.Split(token, "~")
	if len(parts) < 2 || parts[0] == "" {
		return rawSDJWTSegments{}, fmt.Errorf("%w: invalid SD-JWT framing", ErrInvalidChain)
	}
	disclosures := parts[1 : len(parts)-1]
	for _, d := range disclosures {
		if d == "" {
			return rawSDJWTSegments{}, fmt.Errorf("%w: empty disclosure segment", ErrDisclosureTampered)
		}
	}
	kbJWT := parts[len(parts)-1]
	if kbJWT != "" && len(strings.Split(kbJWT, ".")) != 3 {
		return rawSDJWTSegments{}, fmt.Errorf("%w: malformed trailing kb+jwt", ErrSignatureInvalid)
	}
	return rawSDJWTSegments{
		issuerJWT:   parts[0],
		disclosures: disclosures,
		kbJWT:       kbJWT,
		sdJWTNoKB:   strings.Join(parts[:len(parts)-1], "~") + "~",
	}, nil
}

func validateKBSDJWTTyp(typ string, isLast, allowPending bool, hopIdx int) error {
	if isLast {
		switch typ {
		case TypKBSDJWT, "kb-sd-jwt":
			return nil
		case TypKBSDJWTKB, "kb-sd-jwt+kb":
			if allowPending {
				return nil
			}
		}
		return fmt.Errorf("%w: terminal hop %d unexpected typ %q (want %q)", ErrInvalidChain, hopIdx, typ, TypKBSDJWT)
	}
	switch typ {
	case TypKBSDJWTKB, "kb-sd-jwt+kb":
		return nil
	default:
		return fmt.Errorf("%w: intermediate hop %d unexpected typ %q (want %q)", ErrInvalidChain, hopIdx, typ, TypKBSDJWTKB)
	}
}

func verifyHopBinding(claims map[string]any, prevHop ChainHop, hopIdx int) (string, error) {
	rawSDHash, hasSD := claims[HashModeSDHash]
	rawIssHash, hasIss := claims[HashModeIssuerJWTHash]
	if hasSD == hasIss {
		return "", fmt.Errorf("%w: hop %d must carry exclusively one of sd_hash or issuer_jwt_hash (sd_hash=%t, issuer_jwt_hash=%t)", ErrDisclosureTampered, hopIdx, hasSD, hasIss)
	}
	if hasSD {
		actual, ok := rawSDHash.(string)
		if !ok || actual == "" {
			return "", fmt.Errorf("%w: hop %d invalid sd_hash", ErrDisclosureTampered, hopIdx)
		}
		expected, err := DigestTokenWithAlg(prevHop.SDAlg, prevHop.SDJWTNoKB)
		if err != nil {
			return "", err
		}
		if !hmac.Equal([]byte(actual), []byte(expected)) {
			return "", fmt.Errorf("%w: hop %d sd_hash mismatch", ErrDisclosureTampered, hopIdx)
		}
		return HashModeSDHash, nil
	}
	actual, ok := rawIssHash.(string)
	if !ok || actual == "" {
		return "", fmt.Errorf("%w: hop %d invalid issuer_jwt_hash", ErrDisclosureTampered, hopIdx)
	}
	expected, err := DigestTokenWithAlg(prevHop.SDAlg, prevHop.IssuerJWT)
	if err != nil {
		return "", err
	}
	if !hmac.Equal([]byte(actual), []byte(expected)) {
		return "", fmt.Errorf("%w: hop %d issuer_jwt_hash mismatch", ErrDisclosureTampered, hopIdx)
	}
	return HashModeIssuerJWTHash, nil
}

func verifyTerminalAudAndNonce(claims map[string]any, opts VerifyChainOptions, hopIdx int) error {
	if !opts.AllowMissingExpectedAudNonce && (opts.ExpectedAudience == "" || opts.ExpectedNonce == "") {
		return fmt.Errorf("%w: terminal hop %d requires ExpectedAudience and ExpectedNonce", ErrMissingAudienceOrNonce, hopIdx)
	}
	if opts.ExpectedAudience != "" {
		rawAud, ok := claims["aud"]
		if !ok || !audienceMatches(rawAud, opts.ExpectedAudience) {
			return fmt.Errorf("%w: terminal hop %d aud mismatch", ErrSignatureInvalid, hopIdx)
		}
	}
	if opts.ExpectedNonce != "" {
		nonce, ok := claims["nonce"].(string)
		if !ok || !hmac.Equal([]byte(nonce), []byte(opts.ExpectedNonce)) {
			return fmt.Errorf("%w: terminal hop %d nonce mismatch", ErrSignatureInvalid, hopIdx)
		}
	}
	return nil
}

func extractDelegateItems(claims map[string]any, requireSingle bool, hopIdx int) ([]map[string]any, error) {
	rawDP, hasDP := claims["delegate_payload"]
	if !hasDP || rawDP == nil {
		return nil, nil
	}
	arr, ok := rawDP.([]any)
	if !ok {
		return nil, fmt.Errorf("%w: hop %d delegate_payload must be an array", ErrInvalidChain, hopIdx)
	}
	items := make([]map[string]any, 0, len(arr))
	for _, elem := range arr {
		m, ok := elem.(map[string]any)
		if !ok {
			continue
		}
		items = append(items, m)
	}
	if requireSingle && len(items) > 1 {
		return nil, fmt.Errorf("%w: hop %d intermediate delegate_payload has %d items, expected at most 1", ErrInvalidChain, hopIdx, len(items))
	}
	return items, nil
}

func validatePayloadListTimes(items []map[string]any, now time.Time, skew time.Duration, hopIdx int) error {
	for idx, item := range items {
		if err := validateJWTTimes(item, now, skew, false); err != nil {
			return fmt.Errorf("hop %d delegate_payload[%d]: %w", hopIdx, idx, err)
		}
	}
	return nil
}

func claimsHaveExpiration(outer map[string]any, delegateItems []map[string]any) bool {
	if _, ok := outer["exp"]; ok {
		return true
	}
	if len(delegateItems) == 0 {
		return false
	}
	for _, item := range delegateItems {
		if _, ok := item["exp"]; !ok {
			return false
		}
	}
	return true
}

func resolveHopCNF(claims map[string]any, delegateItems []map[string]any) (*JWK, error) {
	var first *JWK
	firstThumb := ""
	for _, item := range delegateItems {
		cnf, err := extractCNF(item)
		if err != nil {
			return nil, err
		}
		if cnf == nil {
			continue
		}
		thumb, err := cnf.thumbprintValidated()
		if err != nil {
			return nil, fmt.Errorf("%w: invalid delegate_payload cnf.jwk: %w", ErrCNFKeyMismatch, err)
		}
		if first == nil {
			first = cnf
			firstThumb = thumb
		} else if thumb != firstThumb {
			return nil, fmt.Errorf("%w: conflicting cnf.jwk thumbprints in delegate_payload", ErrCNFKeyMismatch)
		}
	}
	if first != nil {
		return first, nil
	}
	return extractCNF(claims)
}
