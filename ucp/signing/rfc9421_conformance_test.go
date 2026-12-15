package signing

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/base64"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestSFVDecimalParsingAndCanonicalSerialization(t *testing.T) {
	dict, err := ParseDictionary(`a=1.500, b=-0.0, c=999999999999.999, d=-999999999999.999, e=42;weight=0.250;flag=?1`)
	if err != nil {
		t.Fatalf("ParseDictionary(decimals): %v", err)
	}
	if dict.ByKey["a"].Item.Kind != KindDecimal || dict.ByKey["a"].Item.Decimal != 1.5 {
		t.Fatalf("a = %+v, want KindDecimal 1.5", dict.ByKey["a"].Item)
	}
	if dict.ByKey["b"].Item.Kind != KindDecimal || dict.ByKey["b"].Item.Decimal != 0 {
		t.Fatalf("b = %+v, want KindDecimal 0", dict.ByKey["b"].Item)
	}
	if dict.ByKey["c"].Item.Kind != KindDecimal || dict.ByKey["c"].Item.Decimal != 999999999999.999 {
		t.Fatalf("c = %+v, want KindDecimal 999999999999.999", dict.ByKey["c"].Item)
	}
	if dict.ByKey["d"].Item.Kind != KindDecimal || dict.ByKey["d"].Item.Decimal != -999999999999.999 {
		t.Fatalf("d = %+v, want KindDecimal -999999999999.999", dict.ByKey["d"].Item)
	}
	if len(dict.ByKey["e"].Params) != 2 || dict.ByKey["e"].Params[0].Value.Kind != KindDecimal || dict.ByKey["e"].Params[0].Value.Decimal != 0.25 {
		t.Fatalf("e params = %+v, want weight=0.25", dict.ByKey["e"].Params)
	}

	gotSer, err := serializeSFVDictionary(dict)
	if err != nil {
		t.Fatalf("serializeSFVDictionary: %v", err)
	}
	wantSer := `a=1.5, b=0.0, c=999999999999.999, d=-999999999999.999, e=42;weight=0.25;flag`
	if gotSer != wantSer {
		t.Fatalf("serializeSFVDictionary =\n  %q\nwant:\n  %q", gotSer, wantSer)
	}

	// Reject invalid RFC 8941 decimal precision and syntax.
	for _, bad := range []string{
		`x=1234567890123.1`, // 13 integer digits
		`x=1.2345`,          // 4 fractional digits
		`x=12.`,             // trailing dot
		`x=.5`,              // missing integer part
		`x=1.2.3`,           // multiple dots
		`x=-.5`,             // negative missing integer part
	} {
		if _, err := ParseDictionary(bad); !errors.Is(err, ErrMalformedSFV) {
			t.Fatalf("ParseDictionary(%q) err = %v, want ErrMalformedSFV", bad, err)
		}
	}

	// Verify RFC 8941 §4.1.5 round-half-to-even decimal serialization.
	decCases := []struct {
		in   float64
		want string
	}{
		{0.0, "0.0"},
		{math.Copysign(0, -1), "0.0"},
		{-0.0001, "0.0"},
		{1.0, "1.0"},
		{1.5, "1.5"},
		{1.2345, "1.234"}, // round-half-to-even
		{1.2355, "1.236"}, // round-half-to-even
		{-42.05, "-42.05"},
		{999999999999.999, "999999999999.999"},
	}
	for _, tc := range decCases {
		got, err := serializeSFVDecimal(tc.in)
		if err != nil {
			t.Fatalf("serializeSFVDecimal(%v) err = %v", tc.in, err)
		}
		if got != tc.want {
			t.Fatalf("serializeSFVDecimal(%v) = %q, want %q", tc.in, got, tc.want)
		}
	}
	for _, bad := range []float64{math.NaN(), math.Inf(1), math.Inf(-1), 1e12, -1e12} {
		if _, err := serializeSFVDecimal(bad); !errors.Is(err, ErrMalformedSFV) {
			t.Fatalf("serializeSFVDecimal(%v) err = %v, want ErrMalformedSFV", bad, err)
		}
	}

	// Verify canonical serialization of all RFC 8941 bare types, parameters, and inner lists.
	il, err := serializeSFVInnerList(
		[]SFVItem{
			{Kind: KindString, Str: `a"b\c`, Params: []SFVParam{{Key: "sf", HasVal: true, Value: SFVItem{Kind: KindBoolean, Bool: true}}}},
			{Kind: KindToken, Str: "foo/bar"},
			{Kind: KindByteSeq, Bytes: []byte("hi")},
			{Kind: KindInteger, Int: -42},
			{Kind: KindDecimal, Decimal: 3.100},
			{Kind: KindBoolean, Bool: false},
		},
		[]SFVParam{
			{Key: "flag", HasVal: true, Value: SFVItem{Kind: KindBoolean, Bool: true}},
			{Key: "off", HasVal: true, Value: SFVItem{Kind: KindBoolean, Bool: false}},
			{Key: "q", HasVal: true, Value: SFVItem{Kind: KindDecimal, Decimal: 0.5}},
		},
	)
	if err != nil {
		t.Fatalf("serializeSFVInnerList: %v", err)
	}
	wantIL := `("a\"b\\c";sf foo/bar :aGk=: -42 3.1 ?0);flag;off=?0;q=0.5`
	if il != wantIL {
		t.Fatalf("serializeSFVInnerList = %q, want %q", il, wantIL)
	}
}

func TestRFC9421AppendixBRequestVerificationVectors(t *testing.T) {
	// RFC 9421 Appendix B.2 example request:
	//   POST /foo?param=Value&Pet=dog HTTP/1.1
	//   Host: example.com
	//   Date: Tue, 20 Apr 2021 02:07:55 GMT
	//   Content-Type: application/json
	//   Content-Digest: sha-512=:WZDPaVn/7XgHaAy8pmojAkGWoRx2UFChF41A2svX+TaPm+AbwAgBWnrIiYllu7BNNyealdVLvRwEmTHWXvJwew==:
	//   Content-Length: 18
	//   {"hello": "world"}
	b2Body := []byte(`{"hello": "world"}`)
	b2Digest := "sha-512=:WZDPaVn/7XgHaAy8pmojAkGWoRx2UFChF41A2svX+TaPm+AbwAgBWnrIiYllu7BNNyealdVLvRwEmTHWXvJwew==:"
	if err := VerifyContentDigest(b2Digest, b2Body); err != nil {
		t.Fatalf("RFC 9421 Appendix B.2 Content-Digest failed: %v", err)
	}

	priv := generateTestP256Key(t)
	created := time.Unix(1618884473, 0).UTC()
	clock := func() time.Time { return created }

	// Appendix B.2.4 style request: omitted alg, date + @authority + content-type, label sig-b24.
	t.Run("Appendix_B24_OmittedAlg", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "https://example.com/foo?param=Value&Pet=dog", bytes.NewReader(b2Body))
		req.Host = "example.com"
		req.Header.Set("Date", "Tue, 20 Apr 2021 02:07:55 GMT")
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Content-Digest", b2Digest)

		sigParams := `("date" "@authority" "content-type");created=1618884473;keyid="test-key-ecc-p256"`
		wantBase := strings.Join([]string{
			`"date": Tue, 20 Apr 2021 02:07:55 GMT`,
			`"@authority": example.com`,
			`"content-type": application/json`,
			`"@signature-params": ` + sigParams,
		}, "\n")

		base, err := buildSignatureBase(req, []string{"date", "@authority", "content-type"}, sigParams)
		if err != nil {
			t.Fatalf("buildSignatureBase: %v", err)
		}
		if string(base) != wantBase {
			t.Fatalf("signature base mismatch:\ngot:\n%s\nwant:\n%s", string(base), wantBase)
		}

		sig, err := signECDSAP256(priv, base)
		if err != nil {
			t.Fatalf("signECDSAP256: %v", err)
		}
		req.Header.Set("Signature-Input", "sig-b24="+sigParams)
		req.Header.Set("Signature", "sig-b24=:"+base64.StdEncoding.EncodeToString(sig)+":")

		res, err := VerifyRequest(req, VerifyOptions{
			Resolver:           StaticKeyResolver("test-key-ecc-p256", &priv.PublicKey),
			Clock:              clock,
			RequiredComponents: []string{"date", "@authority", "content-type"},
		})
		if err != nil {
			t.Fatalf("VerifyRequest(B.2.4): %v", err)
		}
		if res.Label != "sig-b24" || res.KeyID != "test-key-ecc-p256" || res.Algorithm != AlgECDSAP256SHA256 {
			t.Fatalf("unexpected VerifyResult: %+v", res)
		}
	})

	// Appendix B.2.1 / B.2.2 / B.2.3 parameterized components: ;sf, ;key, ;bs, @query-param, host.
	t.Run("ParameterizedComponents_SF_Key_BS_QueryParam", func(t *testing.T) {
		req := httptest.NewRequest(
			http.MethodPost,
			"https://example.com/foo?param=Value&Pet=dog&var=this+is+a%20big%0d%0avalue&empty=",
			bytes.NewReader(b2Body),
		)
		req.Host = "example.com"
		req.Header.Set("Content-Digest", b2Digest)
		req.Header.Set("Example-Dict", "a=1,    b=2;x=1;y=2,   c=(a   b    c),   d")
		req.Header.Add("Example-Header", "value, with, lots")
		req.Header.Add("Example-Header", "of, commas")

		coveredSpecs := []string{
			"@method",
			"@authority",
			"host",
			`"example-dict";sf`,
			`"example-dict";key="a"`,
			`"example-dict";key="b"`,
			`"example-dict";key="c"`,
			`"example-dict";key="d"`,
			`"example-header";bs`,
			`"@query-param";name="Pet"`,
			`"@query-param";name="param"`,
			`"@query-param";name="var"`,
			`"@query-param";name="empty"`,
		}

		parsed, err := parseCoveredComponentSpecs(coveredSpecs)
		if err != nil {
			t.Fatalf("parseCoveredComponentSpecs: %v", err)
		}
		sigParams, err := buildSignatureParamsFromComponents(parsed, created.Unix(), SignOptions{KeyID: "test-key-ecc-p256"})
		if err != nil {
			t.Fatalf("buildSignatureParamsFromComponents: %v", err)
		}
		base, err := buildSignatureBaseComponents(req, parsed, sigParams)
		if err != nil {
			t.Fatalf("buildSignatureBaseComponents: %v", err)
		}

		wantLines := []string{
			`"@method": POST`,
			`"@authority": example.com`,
			`"host": example.com`,
			`"example-dict";sf: a=1, b=2;x=1;y=2, c=(a b c), d`,
			`"example-dict";key="a": 1`,
			`"example-dict";key="b": 2;x=1;y=2`,
			`"example-dict";key="c": (a b c)`,
			`"example-dict";key="d": ?1`,
			`"example-header";bs: :dmFsdWUsIHdpdGgsIGxvdHM=:, :b2YsIGNvbW1hcw==:`,
			`"@query-param";name="Pet": dog`,
			`"@query-param";name="param": Value`,
			`"@query-param";name="var": this%20is%20a%20big%0D%0Avalue`,
			`"@query-param";name="empty": `,
			`"@signature-params": ` + sigParams,
		}
		wantBase := strings.Join(wantLines, "\n")
		if string(base) != wantBase {
			t.Fatalf("signature base mismatch:\ngot:\n%s\nwant:\n%s", string(base), wantBase)
		}

		if err := SignRequest(req, SignOptions{
			KeyID:             "test-key-ecc-p256",
			PrivateKey:        priv,
			Clock:             clock,
			CoveredComponents: coveredSpecs,
		}); err != nil {
			t.Fatalf("SignRequest(parameterized): %v", err)
		}

		res, err := VerifyRequest(req, VerifyOptions{
			Resolver: StaticKeyResolver("test-key-ecc-p256", &priv.PublicKey),
			Clock:    clock,
			RequiredComponents: []string{
				"@method",
				"@authority",
				"host",
				`"example-dict";sf`,
				`"example-dict";key="d"`,
				`"example-header";bs`,
				`"@query-param";name="Pet"`,
				`"@query-param";name="param"`,
			},
		})
		if err != nil {
			t.Fatalf("VerifyRequest(parameterized): %v", err)
		}
		if len(res.CoveredComponents) != len(coveredSpecs) {
			t.Fatalf("CoveredComponents len = %d, want %d", len(res.CoveredComponents), len(coveredSpecs))
		}
	})
}

func TestVerifyRequestRejectsUnsupportedComponentParamCombinations(t *testing.T) {
	priv := generateTestP256Key(t)
	now := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)

	badComponentLists := []string{
		`("@query-param")`,                               // missing ;name
		`("@query-param";name=123)`,                      // non-string ;name
		`("@query-param";name="a";sf)`,                   // extra param on @query-param
		`("@method";sf)`,                                 // ;sf on derived component
		`("example-dict";sf;bs)`,                         // incompatible ;sf + ;bs
		`("example-dict";sf;key="a")`,                    // incompatible ;sf + ;key
		`("example-dict";bs;key="a")`,                    // incompatible ;bs + ;key
		`("example-dict";sf=?0)`,                         // ;sf=?0 invalid
		`("example-dict";bs=?0)`,                         // ;bs=?0 invalid
		`("example-dict";key=123)`,                       // non-string ;key
		`("example-dict";name="a")`,                      // ;name on HTTP field
		`("example-dict";req)`,                           // unsupported ;req
		`("example-dict";tr)`,                            // unsupported ;tr
		`("example-dict";unknown=1)`,                     // unknown param
		`("@query-param";name="a" "@query-param";name="a")`, // duplicate identical component id
	}

	for _, compList := range badComponentLists {
		t.Run(compList, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "https://example.com/test?a=1", nil)
			req.Host = "example.com"
			req.Header.Set("Example-Dict", "a=1")
			req.Header.Set("Signature-Input", fmt.Sprintf(`sig1=%s;created=%d;keyid="k1"`, compList, now.Unix()))
			req.Header.Set("Signature", "sig1=:"+base64.StdEncoding.EncodeToString(make([]byte, 64))+":")

			if _, err := VerifyRequest(req, VerifyOptions{
				PublicKey:          &priv.PublicKey,
				Clock:              func() time.Time { return now },
				RequiredComponents: []string{},
			}); err == nil {
				t.Fatalf("VerifyRequest(%s) succeeded, want error", compList)
			}
		})
	}

	// Duplicate query parameter in request URL must be rejected for @query-param.
	dupReq := httptest.NewRequest(http.MethodGet, "https://example.com/test?order_id=1&order_id=2", nil)
	dupReq.Host = "example.com"
	if err := SignRequest(dupReq, SignOptions{
		KeyID:             "k1",
		PrivateKey:        priv,
		Clock:             func() time.Time { return now },
		CoveredComponents: []string{`"@query-param";name="order_id"`},
	}); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("SignRequest(duplicate query param) err = %v, want ErrInvalidSignature", err)
	}
}

func TestVerifyRequestHostFallbackAndOptionalAlg(t *testing.T) {
	priv := generateTestP256Key(t)
	now := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	// Inbound Go http.Request has req.Host set and Host omitted from req.Header.
	req := httptest.NewRequest(http.MethodGet, "https://merchant.example.com/ucp/items", nil)
	req.Host = "merchant.example.com"
	req.Header.Del("Host")
	if got := req.Header.Values("Host"); len(got) != 0 {
		t.Fatalf("expected Host header to be absent, got %v", got)
	}

	// Manually sign with omitted alg and covering "host".
	sigParams := fmt.Sprintf(`("@method" "host" "@path");created=%d;keyid="agent-k1"`, now.Unix())
	base, err := buildSignatureBase(req, []string{"@method", "host", "@path"}, sigParams)
	if err != nil {
		t.Fatalf("buildSignatureBase: %v", err)
	}
	sig, err := signECDSAP256(priv, base)
	if err != nil {
		t.Fatalf("signECDSAP256: %v", err)
	}
	req.Header.Set("Signature-Input", "sig1="+sigParams)
	req.Header.Set("Signature", "sig1=:"+base64.StdEncoding.EncodeToString(sig)+":")

	res, err := VerifyRequest(req, VerifyOptions{
		Resolver:           StaticKeyResolver("agent-k1", &priv.PublicKey),
		Clock:              clock,
		RequiredComponents: []string{"@method", "host", "@path"},
	})
	if err != nil {
		t.Fatalf("VerifyRequest(host fallback + omitted alg): %v", err)
	}
	if res.Algorithm != AlgECDSAP256SHA256 {
		t.Fatalf("res.Algorithm = %q, want %q", res.Algorithm, AlgECDSAP256SHA256)
	}

	// Explicit unsupported alg must still be rejected.
	for _, badAlg := range []string{`""`, `"rsa-pss-sha512"`, `"ed25519"`} {
		badReq := req.Clone(t.Context())
		badReq.Header.Set("Signature-Input", fmt.Sprintf(`sig1=("@method" "host" "@path");created=%d;keyid="agent-k1";alg=%s`, now.Unix(), badAlg))
		if _, err := VerifyRequest(badReq, VerifyOptions{
			Resolver:           StaticKeyResolver("agent-k1", &priv.PublicKey),
			Clock:              clock,
			RequiredComponents: []string{"@method", "host", "@path"},
		}); !errors.Is(err, ErrUnsupportedAlgorithm) {
			t.Fatalf("VerifyRequest(alg=%s) err = %v, want ErrUnsupportedAlgorithm", badAlg, err)
		}
	}

	// Non-P-256 key must be rejected when alg is omitted.
	p384Priv, err := ecdsa.GenerateKey(elliptic.P384(), bytes.NewReader(make([]byte, 128)))
	if err == nil {
		if _, err := VerifyRequest(req, VerifyOptions{
			PublicKey:          &p384Priv.PublicKey,
			Clock:              clock,
			RequiredComponents: []string{"@method", "host", "@path"},
		}); !errors.Is(err, ErrUnsupportedAlgorithm) {
			t.Fatalf("VerifyRequest(P-384 key, omitted alg) err = %v, want ErrUnsupportedAlgorithm", err)
		}
	}
}

func TestVerifyRequestCanonicalSignatureParamsWithExtraOWS(t *testing.T) {
	priv := generateTestP256Key(t)
	now := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	req := httptest.NewRequest(http.MethodGet, "https://merchant.example.com/ucp/catalog", nil)
	req.Host = "merchant.example.com"

	if err := SignRequest(req, SignOptions{
		KeyID:             "k1",
		PrivateKey:        priv,
		Clock:             clock,
		CoveredComponents: []string{"@method", "@authority", "@path"},
	}); err != nil {
		t.Fatalf("SignRequest: %v", err)
	}

	// Inject RFC 8941 optional whitespace into Signature-Input wire header.
	req.Header.Set(
		"Signature-Input",
		fmt.Sprintf(`  sig1=(  "@method"   "@authority"   "@path"  ); created=%d; keyid="k1"; alg="ecdsa-p256-sha256"  `, now.Unix()),
	)

	if _, err := VerifyRequest(req, VerifyOptions{
		Resolver:           StaticKeyResolver("k1", &priv.PublicKey),
		Clock:              clock,
		RequiredComponents: []string{"@method", "@authority", "@path"},
	}); err != nil {
		t.Fatalf("VerifyRequest(extra OWS in Signature-Input): %v", err)
	}
}

func TestVerifyRequestMultiLabelAndBoundedWork(t *testing.T) {
	proxyPriv := generateTestP256Key(t)
	clientPriv := generateTestP256Key(t)
	now := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	body := []byte(`{"item":"espresso"}`)
	req := httptest.NewRequest(http.MethodPost, "https://merchant.example.com/ucp/carts", bytes.NewReader(body))
	req.Host = "merchant.example.com"

	// Sign with proxy label first, then sign with client label, and combine both in headers.
	if err := SignRequest(req, SignOptions{
		Label:      "proxy",
		KeyID:      "proxy-edge-key",
		PrivateKey: proxyPriv,
		Clock:      clock,
	}); err != nil {
		t.Fatalf("SignRequest(proxy): %v", err)
	}
	proxyIn := req.Header.Get("Signature-Input")
	proxySig := req.Header.Get("Signature")

	if err := SignRequest(req, SignOptions{
		Label:      "sig1",
		KeyID:      "agent-key-1",
		PrivateKey: clientPriv,
		Clock:      clock,
	}); err != nil {
		t.Fatalf("SignRequest(sig1): %v", err)
	}
	clientIn := req.Header.Get("Signature-Input")
	clientSig := req.Header.Get("Signature")

	req.Header.Set("Signature-Input", proxyIn+", "+clientIn)
	req.Header.Set("Signature", proxySig+", "+clientSig)

	// Verifier only knows agent-key-1; proxy label fails key lookup, sig1 succeeds!
	res, err := VerifyRequest(req, VerifyOptions{
		Resolver: StaticKeyResolver("agent-key-1", &clientPriv.PublicKey),
		Clock:    clock,
	})
	if err != nil {
		t.Fatalf("VerifyRequest(proxy + client): %v", err)
	}
	if res.Label != "sig1" || res.KeyID != "agent-key-1" {
		t.Fatalf("unexpected VerifyResult: %+v", res)
	}

	// VerifyOptions.Label restricts verification to the requested label.
	if _, err := VerifyRequest(req, VerifyOptions{
		Label:    "proxy",
		Resolver: StaticKeyResolver("agent-key-1", &clientPriv.PublicKey),
		Clock:    clock,
	}); !errors.Is(err, ErrKeyNotFound) {
		t.Fatalf("VerifyRequest(Label=proxy) err = %v, want ErrKeyNotFound", err)
	}
	if res, err := VerifyRequest(req, VerifyOptions{
		Label:    "sig1",
		Resolver: StaticKeyResolver("agent-key-1", &clientPriv.PublicKey),
		Clock:    clock,
	}); err != nil || res.Label != "sig1" {
		t.Fatalf("VerifyRequest(Label=sig1) = (%+v, %v), want sig1", res, err)
	}

	// Hostile header with 25 matching labels must bound key-resolver calls to maxVerifyLabels.
	var inParts, sigParts []string
	fakeSig := ":" + base64.StdEncoding.EncodeToString(make([]byte, 64)) + ":"
	for i := range 25 {
		lbl := fmt.Sprintf("lbl%d", i)
		inParts = append(inParts, fmt.Sprintf(`%s=("@method" "@authority" "@path");created=%d;keyid="k%d"`, lbl, now.Unix(), i))
		sigParts = append(sigParts, lbl+"="+fakeSig)
	}
	hostileReq := httptest.NewRequest(http.MethodGet, "https://merchant.example.com/ucp/items", nil)
	hostileReq.Host = "merchant.example.com"
	hostileReq.Header.Set("Signature-Input", strings.Join(inParts, ", "))
	hostileReq.Header.Set("Signature", strings.Join(sigParts, ", "))

	var lookups atomic.Int32
	_, err = VerifyRequest(hostileReq, VerifyOptions{
		Resolver: func(_ context.Context, keyID string) (*ecdsa.PublicKey, error) {
			lookups.Add(1)
			return nil, fmt.Errorf("%w: %s", ErrKeyNotFound, keyID)
		},
		Clock: clock,
	})
	if !errors.Is(err, ErrKeyNotFound) {
		t.Fatalf("VerifyRequest(hostile) err = %v, want ErrKeyNotFound", err)
	}
	if got := int(lookups.Load()); got != maxVerifyLabels {
		t.Fatalf("key resolver called %d times on 25 labels, want %d", got, maxVerifyLabels)
	}
}
