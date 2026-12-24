package google

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"strings"
)

// Google Merchant Center supplemental feed TSV column headers for native commerce.
const (
	FeedColumnID             = "id"
	FeedColumnMerchantItemID = "merchant_item_id"
	FeedColumnNativeCommerce = "native_commerce(checkout_eligibility:cart_eligibility)"
)

// FeedEligibilityRow models a single product row in a Google Merchant Center
// native_commerce supplemental TSV feed.
type FeedEligibilityRow struct {
	// ID is the Google Merchant Center offer ID (required).
	ID string
	// MerchantItemID optionally maps the offer to the item.id expected by the
	// merchant's UCP checkout/cart APIs (takes precedence in UCP requests).
	MerchantItemID string
	// CheckoutEligibility controls Native Checkout ("Buy Now") eligibility (opt-in).
	CheckoutEligibility bool
	// CartEligibility controls Universal Cart transfer eligibility (opt-out).
	CartEligibility bool
}

// FormatNativeCommerceValue formats checkout and cart eligibility flags using
// Google Merchant Center's composite attribute syntax: "TRUE:TRUE",
// "TRUE:FALSE", "FALSE:TRUE", or "FALSE:FALSE".
func FormatNativeCommerceValue(checkout, cart bool) string {
	return formatFeedBool(checkout) + ":" + formatFeedBool(cart)
}

func formatFeedBool(v bool) string {
	if v {
		return "TRUE"
	}
	return "FALSE"
}

func parseNativeCommerceValue(raw string) (checkout, cart bool, ok bool) {
	left, right, hasColon := strings.Cut(strings.TrimSpace(raw), ":")
	if !hasColon {
		return false, false, false
	}
	c, ok1 := parseFeedBool(left)
	ca, ok2 := parseFeedBool(right)
	if !ok1 || !ok2 {
		return false, false, false
	}
	return c, ca, true
}

func parseFeedBool(raw string) (bool, bool) {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "TRUE":
		return true, true
	case "FALSE":
		return false, true
	default:
		return false, false
	}
}

// WriteNativeCommerceFeedTSV validates rows and writes a UTF-8 tab-separated
// Google Merchant Center supplemental feed for native_commerce eligibility.
//
// It rejects empty IDs, duplicate IDs, and tab/newline/control characters in
// any field to prevent TSV column or record injection. When any row sets
// MerchantItemID, the merchant_item_id column is included in the header.
func WriteNativeCommerceFeedTSV(w io.Writer, rows []FeedEligibilityRow) error {
	if w == nil {
		return errors.New("google: nil feed writer")
	}

	seenIDs := make(map[string]struct{}, len(rows))
	includeMerchantItemID := false
	for i, row := range rows {
		if err := validateFeedCell(fmt.Sprintf("rows[%d].id", i), row.ID, true); err != nil {
			return err
		}
		if _, dup := seenIDs[row.ID]; dup {
			return fmt.Errorf("google: duplicate feed id %q at row %d", row.ID, i)
		}
		seenIDs[row.ID] = struct{}{}

		if row.MerchantItemID != "" {
			if err := validateFeedCell(fmt.Sprintf("rows[%d].merchant_item_id", i), row.MerchantItemID, false); err != nil {
				return err
			}
			includeMerchantItemID = true
		}
	}

	bw := bufio.NewWriter(w)
	if includeMerchantItemID {
		if _, err := fmt.Fprintf(bw, "%s\t%s\t%s\n", FeedColumnID, FeedColumnMerchantItemID, FeedColumnNativeCommerce); err != nil {
			return fmt.Errorf("google: writing feed header: %w", err)
		}
	} else {
		if _, err := fmt.Fprintf(bw, "%s\t%s\n", FeedColumnID, FeedColumnNativeCommerce); err != nil {
			return fmt.Errorf("google: writing feed header: %w", err)
		}
	}

	for _, row := range rows {
		nc := FormatNativeCommerceValue(row.CheckoutEligibility, row.CartEligibility)
		var err error
		if includeMerchantItemID {
			_, err = fmt.Fprintf(bw, "%s\t%s\t%s\n", row.ID, row.MerchantItemID, nc)
		} else {
			_, err = fmt.Fprintf(bw, "%s\t%s\n", row.ID, nc)
		}
		if err != nil {
			return fmt.Errorf("google: writing feed row %q: %w", row.ID, err)
		}
	}
	return bw.Flush()
}

// ParseNativeCommerceFeedTSV parses and validates a Google Merchant Center
// native_commerce supplemental TSV feed. Structural header or I/O errors are
// returned as error; row-level issues (duplicate IDs, missing IDs, invalid
// native_commerce values, column count mismatches, or control characters) are
// reported as [ValidationIssue] entries alongside the parsed valid rows.
func ParseNativeCommerceFeedTSV(r io.Reader) ([]FeedEligibilityRow, []ValidationIssue, error) {
	if r == nil {
		return nil, nil, errors.New("google: nil feed reader")
	}

	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64*1024), 1<<20)

	if !scanner.Scan() {
		if err := scanner.Err(); err != nil {
			return nil, nil, fmt.Errorf("google: reading feed header: %w", err)
		}
		return nil, nil, errors.New("google: empty feed TSV")
	}

	headerLine := strings.TrimPrefix(scanner.Text(), "\uFEFF")
	headerLine = strings.TrimSuffix(headerLine, "\r")
	headers := strings.Split(headerLine, "\t")

	idCol := -1
	merchantItemIDCol := -1
	ncCol := -1
	for i, col := range headers {
		switch strings.TrimSpace(col) {
		case FeedColumnID:
			if idCol >= 0 {
				return nil, nil, fmt.Errorf("google: duplicate feed header column %q", FeedColumnID)
			}
			idCol = i
		case FeedColumnMerchantItemID:
			if merchantItemIDCol >= 0 {
				return nil, nil, fmt.Errorf("google: duplicate feed header column %q", FeedColumnMerchantItemID)
			}
			merchantItemIDCol = i
		case FeedColumnNativeCommerce:
			if ncCol >= 0 {
				return nil, nil, fmt.Errorf("google: duplicate feed header column %q", FeedColumnNativeCommerce)
			}
			ncCol = i
		}
	}
	if idCol < 0 {
		return nil, nil, fmt.Errorf("google: feed TSV missing required %q header column", FeedColumnID)
	}
	if ncCol < 0 {
		return nil, nil, fmt.Errorf("google: feed TSV missing required %q header column", FeedColumnNativeCommerce)
	}

	var (
		rows    []FeedEligibilityRow
		issues  []ValidationIssue
		seenIDs = make(map[string]int)
		lineNum = 1
	)
	for scanner.Scan() {
		lineNum++
		line := strings.TrimSuffix(scanner.Text(), "\r")
		if line == "" {
			continue
		}
		fields := strings.Split(line, "\t")
		rowRef := fmt.Sprintf("line %d", lineNum)
		if len(fields) != len(headers) {
			issues = append(issues, ValidationIssue{
				Field:   rowRef,
				Code:    "column_count",
				Message: fmt.Sprintf("expected %d columns, got %d", len(headers), len(fields)),
			})
			continue
		}

		id := fields[idCol]
		rowValid := true
		if err := validateFeedCell(rowRef+".id", id, true); err != nil {
			issues = append(issues, ValidationIssue{
				Field:   rowRef + ".id",
				Code:    "invalid_id",
				Message: err.Error(),
			})
			rowValid = false
		} else if prevLine, dup := seenIDs[id]; dup {
			issues = append(issues, ValidationIssue{
				Field:   rowRef + ".id",
				Code:    "duplicate_id",
				Message: fmt.Sprintf("duplicate id %q (first seen on line %d)", id, prevLine),
			})
			rowValid = false
		} else {
			seenIDs[id] = lineNum
		}

		var merchantItemID string
		if merchantItemIDCol >= 0 {
			merchantItemID = fields[merchantItemIDCol]
			if merchantItemID != "" {
				if err := validateFeedCell(rowRef+".merchant_item_id", merchantItemID, false); err != nil {
					issues = append(issues, ValidationIssue{
						Field:   rowRef + ".merchant_item_id",
						Code:    "invalid_merchant_item_id",
						Message: err.Error(),
					})
					rowValid = false
				}
			}
		}

		checkoutElig, cartElig, ok := parseNativeCommerceValue(fields[ncCol])
		if !ok {
			issues = append(issues, ValidationIssue{
				Field:   rowRef + ".native_commerce",
				Code:    "invalid_native_commerce",
				Message: fmt.Sprintf("invalid native_commerce value %q (expected TRUE|FALSE:TRUE|FALSE)", fields[ncCol]),
			})
			rowValid = false
		}

		if rowValid {
			rows = append(rows, FeedEligibilityRow{
				ID:                  id,
				MerchantItemID:      merchantItemID,
				CheckoutEligibility: checkoutElig,
				CartEligibility:     cartElig,
			})
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, issues, fmt.Errorf("google: reading feed TSV: %w", err)
	}

	return rows, issues, nil
}

func validateFeedCell(field, val string, required bool) error {
	if required && strings.TrimSpace(val) == "" {
		return fmt.Errorf("google: %s must not be empty", field)
	}
	if strings.TrimSpace(val) != val {
		return fmt.Errorf("google: %s must not have leading or trailing whitespace", field)
	}
	for i := range len(val) {
		c := val[i]
		if c < 0x20 || c == 0x7f {
			return fmt.Errorf("google: %s contains disallowed control character 0x%02x", field, c)
		}
	}
	return nil
}
