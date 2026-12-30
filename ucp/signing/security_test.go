package signing

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestSecurityMultiUCPAgentHeaderAndLowercaseComponents(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_700_000_000, 0).UTC()
	req := httptest.NewRequest(http.MethodPost, "https://merchant.example/ucp/checkout-sessions", bytes.NewReader([]byte(`{}`)))
	if err := SignRequest(req, SignOptions{
		Signer:            priv,
		KeyID:             "k1",
		Clock:             func() time.Time { return now },
		CoveredComponents: []string{"@method", "@authority", "@path", "content-digest"},
	}); err != nil {
		t.Fatal(err)
	}
	// Smuggle empty first UCP-Agent header + attacker second UCP-Agent header.
	req.Header.Add("UCP-Agent", "")
	req.Header.Add("UCP-Agent", `profile="https://attacker.example/ucp"`)
	if _, err := VerifyRequest(req, VerifyOptions{
		PublicKey: &priv.PublicKey,
		Clock:     func() time.Time { return now },
	}); err == nil {
		t.Fatal("VerifyRequest allowed unsigned second UCP-Agent header")
	}
}

func TestSecurityExpiresBeforeCreatedRejected(t *testing.T) {
	now := time.Unix(1_700_000_000, 0).UTC()
	params := sigParams{
		hasCreated: true,
		created:    now.Unix(),
		hasExpires: true,
		expires:    now.Unix() - 10,
	}
	if _, err := validateSignatureTimestamps(params, VerifyOptions{
		Clock: func() time.Time { return now },
	}); err == nil {
		t.Fatal("expected error when expires < created")
	}
}

func TestSecurityResponseSigningMiddlewarePassthroughStripsStale(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	mw, err := NewResponseSigningMiddleware(SignOptions{
		Signer:       priv,
		KeyID:        "k1",
		MaxBodyBytes: 8,
	})
	if err != nil {
		t.Fatal(err)
	}
	h := mw(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Signature", "sig1=:stale:")
		w.Header().Set("Signature-Input", `sig1=("@status")`)
		w.Header().Set("Content-Digest", "sha-256=:stale:")
		_, _ = w.Write([]byte("0123456789abcdef"))
	}))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://merchant.example/x", nil))
	if rec.Header().Get("Signature") != "" || rec.Header().Get("Signature-Input") != "" || rec.Header().Get("Content-Digest") != "" {
		t.Fatalf("stale signature headers leaked on passthrough: %v", rec.Header())
	}
}

func TestSecurityP256OrderConstantMatchesCurve(t *testing.T) {
	var got [32]byte
	elliptic.P256().Params().N.FillBytes(got[:])
	if got != p256Order {
		t.Fatalf("p256Order mismatch: got %x, want %x", p256Order, got)
	}
}

func TestSecuritySFVParseStringLinearAllocation(t *testing.T) {
	const (
		escapedCount = 120
		tailSize     = 32 * 1024
		runs         = 10
	)

	var dictBuf strings.Builder
	for i := range escapedCount {
		if i > 0 {
			dictBuf.WriteString(", ")
		}
		if i%2 == 0 {
			fmt.Fprintf(&dictBuf, `k%d="\""`, i)
		} else {
			fmt.Fprintf(&dictBuf, `k%d="\\"`, i)
		}
	}
	dictBuf.WriteString(`, tail="`)
	dictBuf.WriteString(strings.Repeat("x", tailSize))
	dictBuf.WriteByte('"')
	input := dictBuf.String()

	dict, err := ParseDictionary(input)
	if err != nil {
		t.Fatalf("ParseDictionary(escaped input): %v", err)
	}
	if len(dict.Members) != escapedCount+1 {
		t.Fatalf("len(dict.Members) = %d, want %d", len(dict.Members), escapedCount+1)
	}
	for i := range escapedCount {
		want := `"`
		if i%2 == 1 {
			want = `\`
		}
		if got := dict.Members[i].Item.Str; got != want {
			t.Fatalf("member k%d = %q, want %q", i, got, want)
		}
	}

	// Measure total heap allocation per run. Before the fix, each of the 120
	// short escaped strings pre-allocated ~32 KiB (> 3.8 MiB/op, >100x input).
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	for range runs {
		d, parseErr := ParseDictionary(input)
		if parseErr != nil {
			t.Fatalf("ParseDictionary: %v", parseErr)
		}
		if len(d.Members) != escapedCount+1 {
			t.Fatalf("unexpected member count %d", len(d.Members))
		}
	}
	runtime.ReadMemStats(&after)
	bytesPerRun := (after.TotalAlloc - before.TotalAlloc) / runs
	maxLinearBytes := uint64(len(input)) * 16
	if bytesPerRun > maxLinearBytes {
		t.Fatalf("ParseDictionary allocated %d bytes/run for %d-byte input (limit %d); quadratic allocation regression", bytesPerRun, len(input), maxLinearBytes)
	}

	// Exercise the unauthenticated VerifyRequest entry point with repeated
	// escaped keyid strings followed by a large trailing dictionary member.
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var sigInputBuf strings.Builder
	for i := range escapedCount {
		if i > 0 {
			sigInputBuf.WriteString(", ")
		}
		fmt.Fprintf(&sigInputBuf, `s%d=("@method");keyid="\""`, i)
	}
	sigInputBuf.WriteString(`, pad="`)
	sigInputBuf.WriteString(strings.Repeat("y", tailSize))
	sigInputBuf.WriteByte('"')
	sigInput := sigInputBuf.String()

	req := httptest.NewRequest(http.MethodGet, "https://merchant.example/ucp", nil)
	req.Header.Set("Signature-Input", sigInput)
	req.Header.Set("Signature", "s0=:AAAA:")

	opts := VerifyOptions{
		PublicKey: &priv.PublicKey,
		Clock:     func() time.Time { return time.Unix(1_700_000_000, 0).UTC() },
	}
	if _, err := VerifyRequest(req, opts); err == nil {
		t.Fatal("VerifyRequest unexpectedly succeeded on invalid signature")
	}

	runtime.GC()
	runtime.ReadMemStats(&before)
	for range runs {
		if _, verifyErr := VerifyRequest(req, opts); verifyErr == nil {
			t.Fatal("VerifyRequest unexpectedly succeeded")
		}
	}
	runtime.ReadMemStats(&after)
	verifyBytesPerRun := (after.TotalAlloc - before.TotalAlloc) / runs
	maxVerifyBytes := uint64(len(sigInput)) * 16
	if verifyBytesPerRun > maxVerifyBytes {
		t.Fatalf("VerifyRequest allocated %d bytes/run for %d-byte Signature-Input (limit %d); quadratic allocation regression", verifyBytesPerRun, len(sigInput), maxVerifyBytes)
	}
}

func TestSecuritySFVParserLimits(t *testing.T) {
	t.Run("input_size_limit", func(t *testing.T) {
		// Exact limit: `a="` (3 bytes) + payload + `"` (1 byte) = sfvMaxInputBytes.
		atLimit := `a="` + strings.Repeat("a", sfvMaxInputBytes-4) + `"`
		if len(atLimit) != sfvMaxInputBytes {
			t.Fatalf("len(atLimit) = %d, want %d", len(atLimit), sfvMaxInputBytes)
		}
		if _, err := ParseDictionary(atLimit); err != nil {
			t.Fatalf("ParseDictionary at exact size limit failed: %v", err)
		}
		overLimit := `a="` + strings.Repeat("a", sfvMaxInputBytes-3) + `"`
		if _, err := ParseDictionary(overLimit); !errors.Is(err, ErrMalformedSFV) {
			t.Fatalf("ParseDictionary(overLimit) err = %v, want ErrMalformedSFV", err)
		}

		listAtLimit := `"` + strings.Repeat("a", sfvMaxInputBytes-2) + `"`
		if _, err := parseList(listAtLimit); err != nil {
			t.Fatalf("parseList at exact size limit failed: %v", err)
		}
		listOverLimit := `"` + strings.Repeat("a", sfvMaxInputBytes-1) + `"`
		if _, err := parseList(listOverLimit); !errors.Is(err, ErrMalformedSFV) {
			t.Fatalf("parseList(overLimit) err = %v, want ErrMalformedSFV", err)
		}

		if _, err := parseSingleItem(listAtLimit); err != nil {
			t.Fatalf("parseSingleItem at exact size limit failed: %v", err)
		}
		if _, err := parseSingleItem(listOverLimit); !errors.Is(err, ErrMalformedSFV) {
			t.Fatalf("parseSingleItem(overLimit) err = %v, want ErrMalformedSFV", err)
		}

		if _, err := canonicalizeStructuredField(overLimit); !errors.Is(err, ErrMalformedSFV) {
			t.Fatalf("canonicalizeStructuredField(overLimit) err = %v, want ErrMalformedSFV", err)
		}

		// Verify unauthenticated entry points fail closed with wrapped ErrMalformedSFV.
		oversizedAgent := `profile="https://agent.example/` + strings.Repeat("a", sfvMaxInputBytes) + `"`
		if _, err := ParseUCPAgent(oversizedAgent); !errors.Is(err, ErrMalformedUCPAgent) || !errors.Is(err, ErrMalformedSFV) {
			t.Fatalf("ParseUCPAgent(oversized) err = %v, want ErrMalformedUCPAgent wrapping ErrMalformedSFV", err)
		}
		if err := VerifyContentDigest(overLimit, []byte("{}")); !errors.Is(err, ErrContentDigestMismatch) || !errors.Is(err, ErrMalformedSFV) {
			t.Fatalf("VerifyContentDigest(oversized) err = %v, want ErrContentDigestMismatch wrapping ErrMalformedSFV", err)
		}

		req := httptest.NewRequest(http.MethodGet, "https://merchant.example/ucp", nil)
		req.Header.Set("Signature-Input", overLimit)
		req.Header.Set("Signature", "sig1=:AAAA:")
		if _, err := VerifyRequest(req, VerifyOptions{}); !errors.Is(err, ErrInvalidSignature) || !errors.Is(err, ErrMalformedSFV) {
			t.Fatalf("VerifyRequest(oversized Signature-Input) err = %v, want ErrInvalidSignature wrapping ErrMalformedSFV", err)
		}
	})

	t.Run("dictionary_member_limit", func(t *testing.T) {
		buildDict := func(n int) string {
			var b strings.Builder
			for i := range n {
				if i > 0 {
					b.WriteString(", ")
				}
				fmt.Fprintf(&b, "k%d=1", i)
			}
			return b.String()
		}
		if _, err := ParseDictionary(buildDict(sfvMaxDictionaryMembers)); err != nil {
			t.Fatalf("ParseDictionary at exact member limit failed: %v", err)
		}
		if _, err := ParseDictionary(buildDict(sfvMaxDictionaryMembers + 1)); !errors.Is(err, ErrMalformedSFV) {
			t.Fatalf("ParseDictionary(over member limit) err = %v, want ErrMalformedSFV", err)
		}

		// Duplicate keys with allowDuplicates=true must also be bounded.
		dupOver := strings.TrimSuffix(strings.Repeat("a=1, ", sfvMaxDictionaryMembers+1), ", ")
		if _, err := parseDictionary(dupOver, true); !errors.Is(err, ErrMalformedSFV) {
			t.Fatalf("parseDictionary(duplicate keys over limit) err = %v, want ErrMalformedSFV", err)
		}
	})

	t.Run("list_element_limit", func(t *testing.T) {
		atLimit := strings.TrimSuffix(strings.Repeat("1, ", sfvMaxListElements), ", ")
		if _, err := parseList(atLimit); err != nil {
			t.Fatalf("parseList at exact element limit failed: %v", err)
		}
		overLimit := strings.TrimSuffix(strings.Repeat("1, ", sfvMaxListElements+1), ", ")
		if _, err := parseList(overLimit); !errors.Is(err, ErrMalformedSFV) {
			t.Fatalf("parseList(over element limit) err = %v, want ErrMalformedSFV", err)
		}
	})

	t.Run("inner_list_item_limit", func(t *testing.T) {
		atLimit := "a=(" + strings.TrimSuffix(strings.Repeat("1 ", sfvMaxInnerListItems), " ") + ")"
		if _, err := ParseDictionary(atLimit); err != nil {
			t.Fatalf("ParseDictionary at exact inner list limit failed: %v", err)
		}
		overLimit := "a=(" + strings.TrimSuffix(strings.Repeat("1 ", sfvMaxInnerListItems+1), " ") + ")"
		if _, err := ParseDictionary(overLimit); !errors.Is(err, ErrMalformedSFV) {
			t.Fatalf("ParseDictionary(over inner list limit) err = %v, want ErrMalformedSFV", err)
		}
	})

	t.Run("param_limit", func(t *testing.T) {
		buildParams := func(n int) string {
			var b strings.Builder
			b.WriteString("a=1")
			for i := range n {
				fmt.Fprintf(&b, ";p%d=1", i)
			}
			return b.String()
		}
		if _, err := ParseDictionary(buildParams(sfvMaxParams)); err != nil {
			t.Fatalf("ParseDictionary at exact param limit failed: %v", err)
		}
		if _, err := ParseDictionary(buildParams(sfvMaxParams + 1)); !errors.Is(err, ErrMalformedSFV) {
			t.Fatalf("ParseDictionary(over param limit) err = %v, want ErrMalformedSFV", err)
		}
	})
}

func TestSecuritySFVParseStringEscapesAndErrors(t *testing.T) {
	valid := []struct {
		in   string
		want string
	}{
		{`a=""`, ``},
		{`a="plain"`, `plain`},
		{`a="\""`, `"`},
		{`a="\\"`, `\`},
		{`a="hello \"world\" \\ end"`, `hello "world" \ end`},
		{`a="\\\"\\\\"`, `\"\\`},
	}
	for _, tc := range valid {
		dict, err := ParseDictionary(tc.in)
		if err != nil {
			t.Fatalf("ParseDictionary(%q): %v", tc.in, err)
		}
		if got := dict.ByKey["a"].Item.Str; got != tc.want {
			t.Fatalf("ParseDictionary(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	invalid := []string{
		`a="unterminated`,
		`a="\"`,
		`a="dangling\`,
		`a="bad\n"`,
		`a="bad\t"`,
		"a=\"ctrl\x00\"",
		"a=\"esc\\\"ctrl\x01\"",
		"a=\"del\x7f\"",
		"a=\"esc\\\"del\x7f\"",
	}
	for _, bad := range invalid {
		if _, err := ParseDictionary(bad); !errors.Is(err, ErrMalformedSFV) {
			t.Fatalf("ParseDictionary(%q) err = %v, want ErrMalformedSFV", bad, err)
		}
	}
}
