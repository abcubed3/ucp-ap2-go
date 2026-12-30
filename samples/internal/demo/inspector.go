package demo

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"strings"
)

// DecodedDisclosure holds one base64url-decoded SD-JWT disclosure tuple.
type DecodedDisclosure struct {
	Raw   string `json:"raw"`
	Salt  string `json:"salt"`
	Claim string `json:"claim,omitempty"`
	Value any    `json:"value"`
}

// DecodedHop represents a single SD-JWT hop inside a ~~-delimited dSD-JWT chain.
type DecodedHop struct {
	Index             int                 `json:"index"`
	Header            map[string]any      `json:"header,omitempty"`
	Payload           map[string]any      `json:"payload,omitempty"`
	Disclosures       []DecodedDisclosure `json:"disclosures,omitempty"`
	KBHeader          map[string]any      `json:"kb_header,omitempty"`
	KBPayload         map[string]any      `json:"kb_payload,omitempty"`
	RedactedDigestCnt int                 `json:"redacted_digest_count"`
}

// DecodedChain is a human-inspectable view of an AP2 SD-JWT / dSD-JWT chain.
type DecodedChain struct {
	HopCount        int          `json:"hop_count"`
	Hops            []DecodedHop `json:"hops"`
	TotalRedactions int          `json:"total_redactions"`
}

// InspectSDJWTChain decodes a single JWT, SD-JWT, or ~~-delimited dSD-JWT
// chain for live UI inspection without mutating the underlying token.
func InspectSDJWTChain(chain string) DecodedChain {
	chain = strings.TrimSpace(chain)
	if chain == "" {
		return DecodedChain{}
	}
	rawHops := strings.Split(chain, "~~")
	out := DecodedChain{
		HopCount: len(rawHops),
		Hops:     make([]DecodedHop, 0, len(rawHops)),
	}
	for i, rawHop := range rawHops {
		parts := strings.Split(rawHop, "~")
		hop := DecodedHop{Index: i}
		if len(parts) > 0 && parts[0] != "" {
			hop.Header, hop.Payload = decodeJWTJSON(parts[0])
			if hop.Payload != nil {
				hop.RedactedDigestCnt = countRedactionDigests(hop.Payload)
			}
		}
		for j := 1; j < len(parts); j++ {
			seg := parts[j]
			if seg == "" {
				continue
			}
			// A dotted segment at the end of a hop is the kb+jwt key-binding JWT.
			if strings.Count(seg, ".") == 2 && j == len(parts)-1 {
				hop.KBHeader, hop.KBPayload = decodeJWTJSON(seg)
				continue
			}
			if disc, ok := decodeDisclosure(seg); ok {
				hop.Disclosures = append(hop.Disclosures, disc)
			}
		}
		out.TotalRedactions += hop.RedactedDigestCnt
		out.Hops = append(out.Hops, hop)
	}
	return out
}

func decodeJWTJSON(token string) (map[string]any, map[string]any) {
	segs := strings.Split(token, ".")
	if len(segs) != 3 {
		return nil, nil
	}
	hdr := decodeB64Map(segs[0])
	pay := decodeB64Map(segs[1])
	return hdr, pay
}

func decodeB64Map(seg string) map[string]any {
	raw, err := base64.RawURLEncoding.DecodeString(seg)
	if err != nil {
		return nil
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil
	}
	return m
}

func decodeDisclosure(seg string) (DecodedDisclosure, bool) {
	raw, err := base64.RawURLEncoding.DecodeString(seg)
	if err != nil {
		return DecodedDisclosure{}, false
	}
	var arr []any
	if err := json.Unmarshal(raw, &arr); err != nil || len(arr) < 2 {
		return DecodedDisclosure{}, false
	}
	d := DecodedDisclosure{Raw: seg}
	if s, ok := arr[0].(string); ok {
		d.Salt = s
	}
	if len(arr) == 3 {
		if k, ok := arr[1].(string); ok {
			d.Claim = k
		}
		d.Value = arr[2]
	} else {
		d.Value = arr[1]
	}
	return d, true
}

func countRedactionDigests(v any) int {
	switch x := v.(type) {
	case map[string]any:
		cnt := 0
		if _, ok := x["..."]; ok && len(x) == 1 {
			cnt++
		}
		if sd, ok := x["_sd"].([]any); ok {
			cnt += len(sd)
		}
		for k, child := range x {
			if k == "_sd" {
				continue
			}
			cnt += countRedactionDigests(child)
		}
		return cnt
	case []any:
		cnt := 0
		for _, item := range x {
			cnt += countRedactionDigests(item)
		}
		return cnt
	default:
		return 0
	}
}

// PrivacyField shows whether a sensitive attribute is visible or redacted to a role.
type PrivacyField struct {
	Field     string `json:"field"`
	Wallet    string `json:"wallet"`
	Merchant  string `json:"merchant"`
	Processor string `json:"processor"`
	Redacted  bool   `json:"redacted"`
}

// PrivacyMatrix captures selective-disclosure guarantees proven against the
// actual wire tokens emitted in a transaction.
type PrivacyMatrix struct {
	RedactedMerchantHidden bool           `json:"redacted_merchant_hidden"`
	UnusedInstrumentHidden bool           `json:"unused_instrument_hidden"`
	CheckoutDigestCount    int            `json:"checkout_digest_count"`
	PaymentDigestCount     int            `json:"payment_digest_count"`
	Rows                   []PrivacyField `json:"rows"`
}

// BuildPrivacyMatrix inspects the real emitted checkout and payment chains to
// construct the 3-role visibility comparison matrix.
func BuildPrivacyMatrix(
	checkoutChain, paymentChain string,
	selectedMerchant, hiddenMerchant string,
	selectedInstrument, unusedInstrument string,
	lineItemSummary, amountFormatted string,
) PrivacyMatrix {
	chkDecoded := InspectSDJWTChain(checkoutChain)
	payDecoded := InspectSDJWTChain(paymentChain)

	merchantHidden := hiddenMerchant != "" &&
		!chainContainsString(checkoutChain, hiddenMerchant) &&
		!chainContainsString(paymentChain, hiddenMerchant)
	instrumentHidden := unusedInstrument != "" &&
		!chainContainsString(paymentChain, unusedInstrument) &&
		payDecoded.TotalRedactions > 0

	unusedStatus := "VISIBLE"
	if instrumentHidden {
		unusedStatus = `{"...": "<sha256-digest>"}`
	}
	hiddenMerchStatus := "VISIBLE"
	if merchantHidden {
		hiddenMerchStatus = `{"...": "<sha256-digest>"}`
	}

	return PrivacyMatrix{
		RedactedMerchantHidden: merchantHidden,
		UnusedInstrumentHidden: instrumentHidden,
		CheckoutDigestCount:    chkDecoded.TotalRedactions,
		PaymentDigestCount:     payDecoded.TotalRedactions,
		Rows: []PrivacyField{
			{
				Field:     "Line-Item SKUs & Cart Details",
				Wallet:    lineItemSummary,
				Merchant:  lineItemSummary,
				Processor: "Not disclosed (checkout_hash only)",
				Redacted:  true,
			},
			{
				Field:     "Selected Merchant",
				Wallet:    selectedMerchant,
				Merchant:  selectedMerchant,
				Processor: selectedMerchant,
				Redacted:  false,
			},
			{
				Field:     "Other Authorized Merchant",
				Wallet:    hiddenMerchant,
				Merchant:  hiddenMerchStatus,
				Processor: hiddenMerchStatus,
				Redacted:  merchantHidden,
			},
			{
				Field:     "Chosen Payment Instrument",
				Wallet:    selectedInstrument,
				Merchant:  "Not disclosed (token reference only)",
				Processor: selectedInstrument,
				Redacted:  true,
			},
			{
				Field:     "Unused Backup Card",
				Wallet:    unusedInstrument,
				Merchant:  "Never shared",
				Processor: unusedStatus,
				Redacted:  instrumentHidden,
			},
			{
				Field:     "Authorized Total",
				Wallet:    amountFormatted,
				Merchant:  amountFormatted,
				Processor: amountFormatted,
				Redacted:  false,
			},
		},
	}
}

func chainContainsString(chain, needle string) bool {
	if needle == "" || chain == "" {
		return false
	}
	for hop := range strings.SplitSeq(chain, "~~") {
		parts := strings.Split(hop, "~")
		for _, p := range parts {
			if p == "" {
				continue
			}
			segs := strings.Split(p, ".")
			for _, seg := range segs {
				raw, err := base64.RawURLEncoding.DecodeString(seg)
				if err == nil && bytes.Contains(raw, []byte(needle)) {
					return true
				}
			}
		}
	}
	return false
}
