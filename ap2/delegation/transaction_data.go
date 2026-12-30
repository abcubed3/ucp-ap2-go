package delegation

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"

	"ap2.abcubed3.dev/jcs"
	"ap2.abcubed3.dev/mandate"
	"ap2.abcubed3.dev/vdc"
)

// OpenID4VP `transaction_data` type identifiers and DoS guard limits.
const (
	TransactionDataTypePaymentCard = "payment_card"
	TransactionDataTypeDelegate    = "delegate"

	maxTransactionDataEntries      = 32
	maxTransactionDataEncodedBytes = 1 << 20 // 1 MiB per encoded entry
)

// ErrTransactionDataMismatch indicates `payment_card` confirmation UI fields
// diverge from the mandates in `delegate.delegate_payload`, or invalid `transaction_data` encoding.
var ErrTransactionDataMismatch = errors.New("delegation: transaction_data UI and mandate mismatch")

// AdditionalInfo holds structured line-item display details serialized into
// `PaymentCardTransactionData.AdditionalInfo`.
type AdditionalInfo struct {
	Title       string     `json:"title"`
	TableHeader []string   `json:"tableHeader"`
	TableRows   [][]string `json:"tableRows"`
	Footer      string     `json:"footer"`
}

// PaymentCardTransactionData renders wallet confirmation UI for card / DPC
// delegations alongside `delegate` authorization requests.
type PaymentCardTransactionData struct {
	Type                     string   `json:"type"`
	CredentialIDs            []string `json:"credential_ids"`
	TransactionDataHashesAlg []string `json:"transaction_data_hashes_alg"`
	MerchantName             string   `json:"merchant_name"`
	Amount                   string   `json:"amount"`
	AdditionalInfo           string   `json:"additional_info,omitzero"`
}

// DelegateTransactionData embeds AP2 `Open*Mandate` / `Closed*Mandate` payloads
// inside an OpenID4VP `transaction_data` entry so the wallet issues a `delegate_payload`.
type DelegateTransactionData struct {
	Type                     string            `json:"type"`
	Format                   string            `json:"format"`
	DelegatePayload          []json.RawMessage `json:"delegate_payload"`
	DelegateDisclosures      []string          `json:"delegate_disclosures,omitzero"`
	CredentialIDs            []string          `json:"credential_ids"`
	TransactionDataHashesAlg []string          `json:"transaction_data_hashes_alg"`
}

// currencyMinorUnitExponent returns the ISO 4217 minor-unit decimal exponent
// for currency (0 for zero-decimal currencies like JPY/KRW, 3 for three-decimal
// currencies like KWD/BHD/OMR, and 2 for all other ISO 4217 currencies).
func currencyMinorUnitExponent(currency string) int {
	switch strings.ToUpper(currency) {
	case "BIF", "CLP", "DJF", "GNF", "ISK", "JPY", "KMF", "KRW",
		"PYG", "RWF", "UGX", "UYI", "VND", "VUV", "XAF", "XOF", "XPF":
		return 0
	case "BHD", "IQD", "JOD", "KWD", "LYD", "OMR", "TND":
		return 3
	default:
		return 2
	}
}

func pow10Int64(exp int) int64 {
	scale := int64(1)
	for range exp {
		scale *= 10
	}
	return scale
}

func isASCIIDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// FormatDisplayAmount formats integer minor-unit [mandate.Amount] using the
// ISO 4217 minor-unit exponent for the currency (e.g., `"JPY 1500"`,
// `"USD 15.00"`, `"KWD 15.000"`) without floating-point arithmetic.
func FormatDisplayAmount(a mandate.Amount) string {
	exp := currencyMinorUnitExponent(a.Currency)
	var buf [48]byte
	b := buf[:0]
	for i := range len(a.Currency) {
		c := a.Currency[i]
		if c >= 'a' && c <= 'z' {
			c -= 'a' - 'A'
		}
		b = append(b, c)
	}
	b = append(b, ' ')

	v := a.Amount
	if exp == 0 {
		b = strconv.AppendInt(b, v, 10)
		return string(b)
	}
	scale := pow10Int64(exp)
	whole := v / scale
	frac := v % scale
	if v < 0 {
		b = append(b, '-')
		whole = -whole
		frac = -frac
	}
	b = strconv.AppendInt(b, whole, 10)
	b = append(b, '.')
	var fbuf [8]byte
	fb := strconv.AppendInt(fbuf[:0], frac, 10)
	for range exp - len(fb) {
		b = append(b, '0')
	}
	b = append(b, fb...)
	return string(b)
}

// ParseDisplayAmount parses an ISO 4217 display amount (such as `"JPY 1500"`,
// `"USD 15.00"`, `"USD 15"`, or `"KWD 15.000"`) deterministically into an
// integer minor-unit [mandate.Amount] without float rounding.
func ParseDisplayAmount(s string) (mandate.Amount, error) {
	trimmed := strings.TrimSpace(s)
	curRaw, rest, found := strings.Cut(trimmed, " ")
	if !found {
		return mandate.Amount{}, fmt.Errorf("%w: invalid display amount %q (want \"CUR 12.34\")", ErrTransactionDataMismatch, s)
	}
	rawNum := strings.TrimLeft(rest, " \t\r\n")
	if rawNum == "" || strings.ContainsAny(rawNum, " \t\r\n") {
		return mandate.Amount{}, fmt.Errorf("%w: invalid display amount %q (want \"CUR 12.34\")", ErrTransactionDataMismatch, s)
	}
	cur := strings.ToUpper(curRaw)
	if strings.HasPrefix(rawNum, "-") {
		return mandate.Amount{}, fmt.Errorf("%w: negative display amount %q", ErrTransactionDataMismatch, s)
	}
	intPart, fracPart, hasDot := strings.Cut(rawNum, ".")
	if !isASCIIDigits(intPart) {
		return mandate.Amount{}, fmt.Errorf("%w: invalid display number %q", ErrTransactionDataMismatch, rawNum)
	}
	whole, err := strconv.ParseInt(intPart, 10, 64)
	if err != nil {
		return mandate.Amount{}, fmt.Errorf("%w: invalid whole amount %q: %w", ErrTransactionDataMismatch, rawNum, err)
	}
	exp := currencyMinorUnitExponent(cur)
	var frac int64
	if hasDot {
		if exp == 0 {
			return mandate.Amount{}, fmt.Errorf("%w: currency %s does not allow fractional digits, got %q", ErrTransactionDataMismatch, cur, rawNum)
		}
		if len(fracPart) == 0 || len(fracPart) > exp || !isASCIIDigits(fracPart) {
			return mandate.Amount{}, fmt.Errorf("%w: display amount fractional precision for %s must be 1 to %d digits, got %q", ErrTransactionDataMismatch, cur, exp, rawNum)
		}
		padded := fracPart
		for len(padded) < exp {
			padded += "0"
		}
		f, err := strconv.ParseInt(padded, 10, 64)
		if err != nil || f < 0 {
			return mandate.Amount{}, fmt.Errorf("%w: invalid fractional amount %q", ErrTransactionDataMismatch, rawNum)
		}
		frac = f
	}
	scale := pow10Int64(exp)
	if whole > (math.MaxInt64-frac)/scale {
		return mandate.Amount{}, fmt.Errorf("%w: display amount overflows int64: %q", ErrTransactionDataMismatch, rawNum)
	}
	out := mandate.Amount{
		Currency: cur,
		Amount:   whole*scale + frac,
	}
	if err := out.Validate(); err != nil {
		return mandate.Amount{}, fmt.Errorf("%w: %w", ErrTransactionDataMismatch, err)
	}
	return out, nil
}

// BuildTransactionData validates card UI and delegate mandate consistency, checks
// `payment_card` vs `delegate_payload` terms against spoofing, and returns
// unpadded base64url-encoded `transaction_data` strings.
func BuildTransactionData(card *PaymentCardTransactionData, delegate *DelegateTransactionData) ([]string, error) {
	if card == nil && delegate == nil {
		return nil, fmt.Errorf("%w: at least one of payment_card or delegate transaction_data is required", ErrInvalidRequest)
	}

	var normalizedCard *PaymentCardTransactionData
	if card != nil {
		c := *card
		if c.Type == "" {
			c.Type = TransactionDataTypePaymentCard
		}
		if c.Type != TransactionDataTypePaymentCard {
			return nil, fmt.Errorf("%w: payment_card entry has type %q", ErrInvalidRequest, c.Type)
		}
		if len(c.TransactionDataHashesAlg) == 0 {
			c.TransactionDataHashesAlg = []string{vdc.HashAlgSHA256}
		}
		if err := validateHashAlgList(c.TransactionDataHashesAlg); err != nil {
			return nil, err
		}
		if len(c.CredentialIDs) == 0 {
			return nil, fmt.Errorf("%w: payment_card credential_ids is required", ErrInvalidRequest)
		}
		if strings.TrimSpace(c.MerchantName) == "" {
			return nil, fmt.Errorf("%w: payment_card merchant_name is required", ErrInvalidRequest)
		}
		if _, err := ParseDisplayAmount(c.Amount); err != nil {
			return nil, err
		}
		normalizedCard = &c
	}

	var normalizedDel *DelegateTransactionData
	if delegate != nil {
		d := *delegate
		if d.Type == "" {
			d.Type = TransactionDataTypeDelegate
		}
		if d.Type != TransactionDataTypeDelegate {
			return nil, fmt.Errorf("%w: delegate entry has type %q", ErrInvalidRequest, d.Type)
		}
		if d.Format == "" {
			d.Format = FormatDCSDJWT
		}
		if d.Format != FormatDCSDJWT {
			return nil, fmt.Errorf("%w: delegate format %q, want %q", ErrInvalidRequest, d.Format, FormatDCSDJWT)
		}
		if len(d.TransactionDataHashesAlg) == 0 {
			d.TransactionDataHashesAlg = []string{vdc.HashAlgSHA256}
		}
		if err := validateHashAlgList(d.TransactionDataHashesAlg); err != nil {
			return nil, err
		}
		if len(d.CredentialIDs) == 0 {
			return nil, fmt.Errorf("%w: delegate credential_ids is required", ErrInvalidRequest)
		}
		if len(d.DelegatePayload) == 0 {
			return nil, fmt.Errorf("%w: delegate_payload must not be empty", ErrInvalidRequest)
		}
		normalizedDel = &d
	}

	if normalizedCard != nil && normalizedDel != nil {
		if err := ValidateTransactionDataParity(normalizedCard, normalizedDel); err != nil {
			return nil, err
		}
	}

	out := make([]string, 0, 2)
	if normalizedCard != nil {
		raw, err := json.Marshal(normalizedCard)
		if err != nil {
			return nil, fmt.Errorf("%w: encoding payment_card: %w", ErrInvalidRequest, err)
		}
		out = append(out, base64.RawURLEncoding.EncodeToString(raw))
	}
	if normalizedDel != nil {
		raw, err := json.Marshal(normalizedDel)
		if err != nil {
			return nil, fmt.Errorf("%w: encoding delegate: %w", ErrInvalidRequest, err)
		}
		out = append(out, base64.RawURLEncoding.EncodeToString(raw))
	}
	return out, nil
}

// ValidateTransactionDataParity verifies that `payment_card` confirmation UI
// fields match the embedded AP2 v0.2 mandates inside `delegate.delegate_payload`
// and that credential IDs and hash algorithms overlap.
func ValidateTransactionDataParity(card *PaymentCardTransactionData, delegate *DelegateTransactionData) error {
	if card == nil || delegate == nil {
		return nil
	}
	cardAmt, err := ParseDisplayAmount(card.Amount)
	if err != nil {
		return err
	}

	// Verify overlapping credential IDs.
	credOverlap := false
	for _, cid := range card.CredentialIDs {
		if slices.Contains(delegate.CredentialIDs, cid) {
			credOverlap = true
			break
		}
	}
	if !credOverlap {
		return fmt.Errorf("%w: payment_card and delegate credential_ids do not overlap", ErrTransactionDataMismatch)
	}

	// Verify overlapping hash algorithms when both declare non-empty lists.
	if len(card.TransactionDataHashesAlg) > 0 && len(delegate.TransactionDataHashesAlg) > 0 {
		algOverlap := false
		for _, alg := range card.TransactionDataHashesAlg {
			if slices.Contains(delegate.TransactionDataHashesAlg, alg) {
				algOverlap = true
				break
			}
		}
		if !algOverlap {
			return fmt.Errorf("%w: payment_card and delegate transaction_data_hashes_alg do not overlap", ErrTransactionDataMismatch)
		}
	}

	// Verify AdditionalInfo row sum if TableRows provide numeric decimal prices in final column.
	if err := validateAdditionalInfo(card, cardAmt); err != nil {
		return err
	}

	return validateDelegatePayloadParity(card, cardAmt, delegate)
}

func validateAdditionalInfo(card *PaymentCardTransactionData, cardAmt mandate.Amount) error {
	if strings.TrimSpace(card.AdditionalInfo) == "" {
		return nil
	}
	rawInfo := []byte(card.AdditionalInfo)
	if err := jcs.Validate(rawInfo); err != nil {
		return fmt.Errorf("%w: invalid payment_card.additional_info JSON: %w", ErrTransactionDataMismatch, err)
	}
	var info AdditionalInfo
	if err := json.Unmarshal(rawInfo, &info); err != nil {
		return fmt.Errorf("%w: invalid payment_card.additional_info JSON: %w", ErrTransactionDataMismatch, err)
	}
	return checkAdditionalInfoSum(info, cardAmt)
}

func validateDelegatePayloadParity(card *PaymentCardTransactionData, cardAmt mandate.Amount, delegate *DelegateTransactionData) error {
	for i, raw := range delegate.DelegatePayload {
		var head struct {
			VCT string `json:"vct"`
		}
		if err := json.Unmarshal(raw, &head); err != nil {
			return fmt.Errorf("%w: invalid delegate_payload[%d]: %w", ErrTransactionDataMismatch, i, err)
		}
		switch head.VCT {
		case mandate.VCTPaymentMandate:
			var pm mandate.PaymentMandate
			if err := json.Unmarshal(raw, &pm); err != nil {
				return fmt.Errorf("%w: delegate_payload[%d] PaymentMandate: %w", ErrTransactionDataMismatch, i, err)
			}
			if pm.PaymentAmount.Currency != cardAmt.Currency || pm.PaymentAmount.Amount != cardAmt.Amount {
				return fmt.Errorf("%w: payment_card amount (%s %d) != PaymentMandate payment_amount (%s %d)",
					ErrTransactionDataMismatch, cardAmt.Currency, cardAmt.Amount, pm.PaymentAmount.Currency, pm.PaymentAmount.Amount)
			}
			if !strings.EqualFold(strings.TrimSpace(pm.Payee.Name), strings.TrimSpace(card.MerchantName)) {
				return fmt.Errorf("%w: payment_card merchant_name %q != PaymentMandate payee.name %q",
					ErrTransactionDataMismatch, card.MerchantName, pm.Payee.Name)
			}
		case mandate.VCTOpenPaymentMandate:
			var opm mandate.OpenPaymentMandate
			if err := json.Unmarshal(raw, &opm); err != nil {
				return fmt.Errorf("%w: delegate_payload[%d] OpenPaymentMandate: %w", ErrTransactionDataMismatch, i, err)
			}
			if err := checkOpenPaymentParity(&opm, card, cardAmt); err != nil {
				return err
			}
		case mandate.VCTOpenCheckoutMandate:
			var ocm mandate.OpenCheckoutMandate
			if err := json.Unmarshal(raw, &ocm); err != nil {
				return fmt.Errorf("%w: delegate_payload[%d] OpenCheckoutMandate: %w", ErrTransactionDataMismatch, i, err)
			}
			if err := checkOpenCheckoutParity(&ocm, card); err != nil {
				return err
			}
		}
	}
	return nil
}

func checkOpenPaymentParity(opm *mandate.OpenPaymentMandate, card *PaymentCardTransactionData, cardAmt mandate.Amount) error {
	if opm.Payee != nil && !strings.EqualFold(strings.TrimSpace(opm.Payee.Name), strings.TrimSpace(card.MerchantName)) {
		return fmt.Errorf("%w: payment_card merchant_name %q != OpenPaymentMandate payee %q",
			ErrTransactionDataMismatch, card.MerchantName, opm.Payee.Name)
	}
	if opm.PaymentAmount != nil && (opm.PaymentAmount.Currency != cardAmt.Currency || opm.PaymentAmount.Amount != cardAmt.Amount) {
		return fmt.Errorf("%w: payment_card amount (%s %d) != OpenPaymentMandate payment_amount (%s %d)",
			ErrTransactionDataMismatch, cardAmt.Currency, cardAmt.Amount, opm.PaymentAmount.Currency, opm.PaymentAmount.Amount)
	}
	for _, c := range opm.TypedConstraints {
		switch tc := c.(type) {
		case mandate.PaymentAmountRangeConstraint:
			if tc.Currency != cardAmt.Currency {
				return fmt.Errorf("%w: payment_card currency %q != constraint currency %q",
					ErrTransactionDataMismatch, cardAmt.Currency, tc.Currency)
			}
			if tc.Max > 0 && cardAmt.Amount > tc.Max {
				return fmt.Errorf("%w: payment_card amount %d exceeds OpenPayment max %d",
					ErrTransactionDataMismatch, cardAmt.Amount, tc.Max)
			}
			if tc.Min != nil && cardAmt.Amount < *tc.Min {
				return fmt.Errorf("%w: payment_card amount %d below OpenPayment min %d",
					ErrTransactionDataMismatch, cardAmt.Amount, *tc.Min)
			}
		case mandate.PaymentBudgetConstraint:
			if tc.Currency != cardAmt.Currency {
				return fmt.Errorf("%w: payment_card currency %q != budget currency %q",
					ErrTransactionDataMismatch, cardAmt.Currency, tc.Currency)
			}
			if tc.Max > 0 && cardAmt.Amount > tc.Max {
				return fmt.Errorf("%w: payment_card amount %d exceeds OpenPayment budget max %d",
					ErrTransactionDataMismatch, cardAmt.Amount, tc.Max)
			}
		case mandate.PaymentAllowedPayeesConstraint:
			if len(tc.Allowed) > 0 && !merchantNameAllowed(tc.Allowed, card.MerchantName) {
				return fmt.Errorf("%w: payment_card merchant_name %q not permitted by payment.allowed_payees",
					ErrTransactionDataMismatch, card.MerchantName)
			}
		}
	}
	return nil
}

func checkOpenCheckoutParity(ocm *mandate.OpenCheckoutMandate, card *PaymentCardTransactionData) error {
	for _, c := range ocm.TypedConstraints {
		if am, ok := c.(mandate.CheckoutAllowedMerchantsConstraint); ok && len(am.Allowed) > 0 {
			if !merchantNameAllowed(am.Allowed, card.MerchantName) {
				return fmt.Errorf("%w: payment_card merchant_name %q not permitted by checkout.allowed_merchants",
					ErrTransactionDataMismatch, card.MerchantName)
			}
		}
	}
	return nil
}

func merchantNameAllowed(allowed []mandate.Merchant, merchantName string) bool {
	want := strings.TrimSpace(merchantName)
	for _, m := range allowed {
		if strings.EqualFold(strings.TrimSpace(m.Name), want) {
			return true
		}
	}
	return false
}

func checkAdditionalInfoSum(info AdditionalInfo, cardAmt mandate.Amount) error {
	if len(info.TableRows) == 0 {
		return nil
	}
	var sum int64
	allParsed := true
	for _, row := range info.TableRows {
		if len(row) == 0 {
			allParsed = false
			break
		}
		last := strings.TrimSpace(row[len(row)-1])
		// Accept either "15.00" or "USD 15.00".
		cand := last
		if !strings.Contains(last, " ") {
			trimmed := last
			if cardAmt.Currency == "USD" {
				trimmed = strings.TrimPrefix(last, "$")
			}
			cand = cardAmt.Currency + " " + trimmed
		}
		parsed, err := ParseDisplayAmount(cand)
		if err != nil || parsed.Currency != cardAmt.Currency {
			allParsed = false
			break
		}
		if parsed.Amount > math.MaxInt64-sum {
			return fmt.Errorf("%w: additional_info tableRows total overflows int64", ErrTransactionDataMismatch)
		}
		sum += parsed.Amount
	}
	if allParsed && sum != cardAmt.Amount {
		return fmt.Errorf("%w: additional_info tableRows total %d != payment_card amount %d",
			ErrTransactionDataMismatch, sum, cardAmt.Amount)
	}
	return nil
}

// DecodedTransactionData holds parsed `payment_card` and `delegate` entries
// extracted from base64url `transaction_data` strings.
type DecodedTransactionData struct {
	Raw          []string
	PaymentCards []*PaymentCardTransactionData
	Delegates    []*DelegateTransactionData
}

// ParseTransactionData decodes unpadded base64url `transaction_data` entries and
// cross-checks UI vs mandate parity when both `payment_card` and `delegate` exist.
func ParseTransactionData(encoded []string) (*DecodedTransactionData, error) {
	if len(encoded) > maxTransactionDataEntries {
		return nil, fmt.Errorf("%w: transaction_data exceeds max entries (%d)", ErrTransactionDataMismatch, maxTransactionDataEntries)
	}
	res := &DecodedTransactionData{
		Raw: slices.Clone(encoded),
	}
	cardAmounts := make([]mandate.Amount, 0, len(encoded))
	for i, item := range encoded {
		rawJSON, err := decodeStrictBase64URL(item)
		if err != nil {
			return nil, fmt.Errorf("%w: transaction_data[%d] base64url: %w", ErrTransactionDataMismatch, i, err)
		}
		if err := jcs.Validate(rawJSON); err != nil {
			return nil, fmt.Errorf("%w: transaction_data[%d] JSON: %w", ErrTransactionDataMismatch, i, err)
		}
		entryType, err := extractTopLevelType(rawJSON)
		if err != nil {
			return nil, fmt.Errorf("%w: transaction_data[%d] type: %w", ErrTransactionDataMismatch, i, err)
		}
		switch entryType {
		case TransactionDataTypePaymentCard:
			var pc PaymentCardTransactionData
			if err := json.Unmarshal(rawJSON, &pc); err != nil {
				return nil, fmt.Errorf("%w: transaction_data[%d] payment_card: %w", ErrTransactionDataMismatch, i, err)
			}
			if len(pc.TransactionDataHashesAlg) > 0 {
				if err := validateHashAlgList(pc.TransactionDataHashesAlg); err != nil {
					return nil, fmt.Errorf("%w: %w", ErrTransactionDataMismatch, err)
				}
			}
			if len(pc.CredentialIDs) == 0 {
				return nil, fmt.Errorf("%w: payment_card credential_ids is required", ErrTransactionDataMismatch)
			}
			if strings.TrimSpace(pc.MerchantName) == "" {
				return nil, fmt.Errorf("%w: payment_card merchant_name is required", ErrTransactionDataMismatch)
			}
			cardAmt, err := ParseDisplayAmount(pc.Amount)
			if err != nil {
				return nil, err
			}
			if err := validateAdditionalInfo(&pc, cardAmt); err != nil {
				return nil, err
			}
			res.PaymentCards = append(res.PaymentCards, &pc)
			cardAmounts = append(cardAmounts, cardAmt)
		case TransactionDataTypeDelegate:
			var dl DelegateTransactionData
			if err := json.Unmarshal(rawJSON, &dl); err != nil {
				return nil, fmt.Errorf("%w: transaction_data[%d] delegate: %w", ErrTransactionDataMismatch, i, err)
			}
			if dl.Format != "" && dl.Format != FormatDCSDJWT {
				return nil, fmt.Errorf("%w: delegate format %q, want %q", ErrTransactionDataMismatch, dl.Format, FormatDCSDJWT)
			}
			if len(dl.TransactionDataHashesAlg) > 0 {
				if err := validateHashAlgList(dl.TransactionDataHashesAlg); err != nil {
					return nil, fmt.Errorf("%w: %w", ErrTransactionDataMismatch, err)
				}
			}
			if len(dl.CredentialIDs) == 0 {
				return nil, fmt.Errorf("%w: delegate credential_ids is required", ErrTransactionDataMismatch)
			}
			if len(dl.DelegatePayload) == 0 {
				return nil, fmt.Errorf("%w: delegate_payload must not be empty", ErrTransactionDataMismatch)
			}
			res.Delegates = append(res.Delegates, &dl)
		default:
			return nil, fmt.Errorf("%w: unsupported transaction_data type %q", ErrTransactionDataMismatch, entryType)
		}
	}
	for i, pc := range res.PaymentCards {
		for _, dl := range res.Delegates {
			credOverlap := false
			for _, cid := range pc.CredentialIDs {
				if slices.Contains(dl.CredentialIDs, cid) {
					credOverlap = true
					break
				}
			}
			if !credOverlap {
				return nil, fmt.Errorf("%w: payment_card and delegate credential_ids do not overlap", ErrTransactionDataMismatch)
			}
			if len(pc.TransactionDataHashesAlg) > 0 && len(dl.TransactionDataHashesAlg) > 0 {
				algOverlap := false
				for _, alg := range pc.TransactionDataHashesAlg {
					if slices.Contains(dl.TransactionDataHashesAlg, alg) {
						algOverlap = true
						break
					}
				}
				if !algOverlap {
					return nil, fmt.Errorf("%w: payment_card and delegate transaction_data_hashes_alg do not overlap", ErrTransactionDataMismatch)
				}
			}
			if err := validateDelegatePayloadParity(pc, cardAmounts[i], dl); err != nil {
				return nil, err
			}
		}
	}
	return res, nil
}

func decodeStrictBase64URL(s string) ([]byte, error) {
	if s == "" {
		return nil, errors.New("must be non-empty unpadded base64url")
	}
	if len(s) > maxTransactionDataEncodedBytes {
		return nil, fmt.Errorf("exceeds max encoded size (%d bytes)", maxTransactionDataEncodedBytes)
	}
	if strings.ContainsAny(s, "\r\n= \t+/") {
		return nil, errors.New("must be unpadded base64url without whitespace")
	}
	return base64.RawURLEncoding.Strict().DecodeString(s)
}

// ComputeTransactionDataHashes computes `transaction_data_hashes` entries
// over encoded base64url `transaction_data` strings using alg (default `sha-256`).
func ComputeTransactionDataHashes(encoded []string, alg string) ([]string, error) {
	if alg == "" {
		alg = vdc.HashAlgSHA256
	}
	hashes := make([]string, len(encoded))
	for i, td := range encoded {
		d, err := vdc.DigestTokenWithAlg(alg, td)
		if err != nil {
			return nil, err
		}
		hashes[i] = d
	}
	return hashes, nil
}

func validateHashAlgList(algs []string) error {
	for _, alg := range algs {
		switch alg {
		case vdc.HashAlgSHA256, vdc.HashAlgSHA384, vdc.HashAlgSHA512:
		default:
			return fmt.Errorf("%w: unsupported transaction_data_hashes_alg %q", ErrInvalidRequest, alg)
		}
	}
	return nil
}

// extractTopLevelType scans a JCS-validated JSON object to extract the string
// value of its top-level "type" field without running a full json.Unmarshal.
func extractTopLevelType(raw []byte) (string, error) {
	i := skipJSONWS(raw, 0)
	if i >= len(raw) {
		return "", fmt.Errorf("unexpected EOF")
	}
	if raw[i] == 'n' && bytes.HasPrefix(raw[i:], []byte("null")) {
		return "", nil
	}
	if raw[i] != '{' {
		return "", fmt.Errorf("expected JSON object")
	}
	i = skipJSONWS(raw, i+1)
	if i < len(raw) && raw[i] == '}' {
		return "", nil
	}
	for i < len(raw) {
		if raw[i] != '"' {
			return "", fmt.Errorf("expected object key")
		}
		keyStart := i + 1
		keyEnd, hasEsc, next := scanJSONString(raw, i)
		if next < 0 {
			return "", fmt.Errorf("unterminated key string")
		}
		var isType bool
		if !hasEsc {
			isType = keyEnd-keyStart == 4 && string(raw[keyStart:keyEnd]) == "type"
		} else {
			var k string
			if err := json.Unmarshal(raw[i:next], &k); err != nil {
				return "", err
			}
			isType = k == "type"
		}
		i = skipJSONWS(raw, next)
		if i >= len(raw) || raw[i] != ':' {
			return "", fmt.Errorf("expected ':'")
		}
		i = skipJSONWS(raw, i+1)
		if i >= len(raw) {
			return "", fmt.Errorf("unexpected EOF")
		}
		if isType {
			if raw[i] == 'n' && bytes.HasPrefix(raw[i:], []byte("null")) {
				return "", nil
			}
			if raw[i] != '"' {
				return "", fmt.Errorf("type must be a string")
			}
			valStart := i + 1
			valEnd, valEsc, valNext := scanJSONString(raw, i)
			if valNext < 0 {
				return "", fmt.Errorf("unterminated type string")
			}
			if !valEsc {
				return string(raw[valStart:valEnd]), nil
			}
			var s string
			if err := json.Unmarshal(raw[i:valNext], &s); err != nil {
				return "", err
			}
			return s, nil
		}
		nextVal := skipJSONValue(raw, i)
		if nextVal < 0 {
			return "", fmt.Errorf("malformed JSON value")
		}
		i = skipJSONWS(raw, nextVal)
		if i >= len(raw) {
			return "", fmt.Errorf("unterminated object")
		}
		if raw[i] == '}' {
			return "", nil
		}
		if raw[i] != ',' {
			return "", fmt.Errorf("expected ',' or '}'")
		}
		i = skipJSONWS(raw, i+1)
	}
	return "", fmt.Errorf("unterminated object")
}

func skipJSONWS(b []byte, i int) int {
	for i < len(b) {
		switch b[i] {
		case ' ', '\t', '\n', '\r':
			i++
		default:
			return i
		}
	}
	return i
}

func scanJSONString(b []byte, i int) (end int, hasEscape bool, next int) {
	i++ // skip opening '"'
	for i < len(b) {
		c := b[i]
		if c == '"' {
			return i, hasEscape, i + 1
		}
		if c == '\\' {
			hasEscape = true
			i += 2
			continue
		}
		i++
	}
	return 0, false, -1
}

func skipJSONValue(b []byte, i int) int {
	if i >= len(b) {
		return -1
	}
	switch b[i] {
	case '"':
		_, _, next := scanJSONString(b, i)
		return next
	case '{', '[':
		depth := 0
		for i < len(b) {
			switch b[i] {
			case '"':
				_, _, next := scanJSONString(b, i)
				if next < 0 {
					return -1
				}
				i = next
			case '{', '[':
				depth++
				i++
			case '}', ']':
				depth--
				i++
				if depth == 0 {
					return i
				}
			default:
				i++
			}
		}
		return -1
	default:
		for i < len(b) {
			switch b[i] {
			case ',', '}', ']', ' ', '\t', '\n', '\r':
				return i
			default:
				i++
			}
		}
		return i
	}
}
