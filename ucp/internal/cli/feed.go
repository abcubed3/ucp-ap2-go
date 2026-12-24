package cli

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strconv"
	"strings"
	"text/tabwriter"

	"github.com/abcubed3/ucp-ap2-go/ucp/google"
)

type feedJSONRow struct {
	ID                  string `json:"id"`
	MerchantItemID      string `json:"merchant_item_id,omitempty"`
	CheckoutEligibility *bool  `json:"checkout_eligibility"`
	CartEligibility     *bool  `json:"cart_eligibility"`
}

type feedValidateOutput struct {
	Valid      bool                     `json:"valid"`
	ValidRows  int                      `json:"valid_rows"`
	IssueCount int                      `json:"issue_count"`
	Issues     []google.ValidationIssue `json:"issues"`
}

func runFeed(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printFeedUsage(stderr)
		return ExitUsage
	}
	sub := args[0]
	rest := args[1:]
	switch sub {
	case "-h", "--help", "help":
		printFeedUsage(stdout)
		return ExitOK
	case "generate":
		return runFeedGenerate(rest, stdin, stdout, stderr)
	case "validate":
		return runFeedValidate(rest, stdin, stdout, stderr)
	default:
		_, _ = fmt.Fprintf(stderr, "ucp feed: unknown subcommand %q\n\n", sub)
		printFeedUsage(stderr)
		return ExitUsage
	}
}

func printFeedUsage(w io.Writer) {
	_, _ = fmt.Fprint(w, `Usage:
  ucp feed <subcommand> [flags]

Generate and validate Google Merchant Center native_commerce supplemental TSV feeds.

Subcommands:
  generate  Generate a native_commerce(checkout_eligibility:cart_eligibility) TSV
  validate  Validate an existing native_commerce supplemental TSV

Run "ucp feed <subcommand> --help" for subcommand flags.
`)
}

func runFeedGenerate(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	usage := func(w io.Writer) {
		_, _ = fmt.Fprint(w, `Usage:
  ucp feed generate --in <csv|json|-> [--out <tsv|->] [--force]
  ucp feed generate --items <id:checkout:cart,...> [--out <tsv|->] [--force]

Generate Google's native_commerce(checkout_eligibility:cart_eligibility)
Merchant Center supplemental TSV feed.

Flags:
  --in <path|->    Input CSV or JSON file (or "-" for stdin)
  --items <spec>   Comma-separated items as id:checkout:cart (or id:merchant_item_id:checkout:cart),
                   e.g. "sku-1:true:true,sku-2:false:true"
  --out <path|->   Output TSV path or "-" for stdout (default "-")
  --force          Overwrite existing output file
`)
	}
	fs := newFlagSet("ucp feed generate")

	inPath := fs.String("in", "", "Input CSV or JSON file (or \"-\" for stdin)")
	itemsFlag := fs.String("items", "", "Comma-separated id:checkout:cart items")
	outPath := fs.String("out", "-", "Output TSV path or \"-\" for stdout")
	force := fs.Bool("force", false, "Overwrite existing output file")

	if code, done := parseFlags(fs, args, stdout, stderr, usage); done {
		return code
	}
	if fs.NArg() > 0 {
		_, _ = fmt.Fprintf(stderr, "ucp feed generate: unexpected arguments: %s\n", strings.Join(fs.Args(), " "))
		return ExitUsage
	}

	inArg := strings.TrimSpace(*inPath)
	itemsArg := strings.TrimSpace(*itemsFlag)
	if (inArg == "" && itemsArg == "") || (inArg != "" && itemsArg != "") {
		_, _ = fmt.Fprintln(stderr, "ucp feed generate: specify exactly one of --in or --items")
		return ExitUsage
	}

	var (
		rows []google.FeedEligibilityRow
		err  error
	)
	if itemsArg != "" {
		rows, err = parseFeedItemsSpec(itemsArg)
	} else {
		rows, err = loadFeedRowsFromInput(inArg, stdin)
	}
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "ucp feed generate: %v\n", err)
		return ExitError
	}

	var buf bytes.Buffer
	if err := google.WriteNativeCommerceFeedTSV(&buf, rows); err != nil {
		_, _ = fmt.Fprintf(stderr, "ucp feed generate: %v\n", err)
		return ExitError
	}

	target := strings.TrimSpace(*outPath)
	if target == "" || target == "-" {
		if _, err := stdout.Write(buf.Bytes()); err != nil {
			_, _ = fmt.Fprintf(stderr, "ucp feed generate: writing stdout: %v\n", err)
			return ExitError
		}
		return ExitOK
	}

	if err := writeFileChecked(target, buf.Bytes(), 0o644, *force); err != nil {
		_, _ = fmt.Fprintf(stderr, "ucp feed generate: %v\n", err)
		return ExitError
	}
	_, _ = fmt.Fprintf(stdout, "Wrote %d row(s) to %s\n", len(rows), target)
	return ExitOK
}

func runFeedValidate(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	usage := func(w io.Writer) {
		_, _ = fmt.Fprint(w, `Usage:
  ucp feed validate --in <tsv|-> [--json]

Validate an existing Google Merchant Center native_commerce supplemental TSV
feed. Exits 0 if valid with zero issues, or 1 on any error or row issue.

Flags:
  --in <path|->  Input TSV file path or "-" for stdin [required]
  --json         Emit structured JSON output
`)
	}
	fs := newFlagSet("ucp feed validate")

	inPath := fs.String("in", "", "Input TSV file path or \"-\" for stdin")
	jsonOut := fs.Bool("json", false, "Emit structured JSON output")

	if code, done := parseFlags(fs, args, stdout, stderr, usage); done {
		return code
	}
	if fs.NArg() > 0 {
		_, _ = fmt.Fprintf(stderr, "ucp feed validate: unexpected arguments: %s\n", strings.Join(fs.Args(), " "))
		return ExitUsage
	}
	if strings.TrimSpace(*inPath) == "" {
		_, _ = fmt.Fprintln(stderr, "ucp feed validate: --in is required")
		return ExitUsage
	}

	raw, err := readInputBytes(*inPath, stdin)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "ucp feed validate: %v\n", err)
		return ExitError
	}

	rows, issues, err := google.ParseNativeCommerceFeedTSV(bytes.NewReader(raw))
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "ucp feed validate: %v\n", err)
		return ExitError
	}
	if issues == nil {
		issues = []google.ValidationIssue{}
	}

	valid := len(issues) == 0
	if *jsonOut {
		if err := writeJSON(stdout, feedValidateOutput{
			Valid:      valid,
			ValidRows:  len(rows),
			IssueCount: len(issues),
			Issues:     issues,
		}); err != nil {
			_, _ = fmt.Fprintf(stderr, "ucp feed validate: writing output: %v\n", err)
			return ExitError
		}
	} else {
		if valid {
			_, _ = fmt.Fprintf(stdout, "Feed TSV is valid (%d row(s), 0 issues).\n", len(rows))
		} else {
			_, _ = fmt.Fprintf(stdout, "Feed TSV validation failed (%d valid row(s), %d issue(s)):\n\n", len(rows), len(issues))
			tw := tabwriter.NewWriter(stdout, 0, 2, 2, ' ', 0)
			_, _ = fmt.Fprintln(tw, "FIELD\tCODE\tMESSAGE")
			for _, iss := range issues {
				_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\n", iss.Field, iss.Code, iss.Message)
			}
			_ = tw.Flush()
		}
	}

	if !valid {
		return ExitError
	}
	return ExitOK
}

func parseFeedItemsSpec(spec string) ([]google.FeedEligibilityRow, error) {
	var rows []google.FeedEligibilityRow
	for rawEntry := range strings.SplitSeq(spec, ",") {
		entry := strings.TrimSpace(rawEntry)
		if entry == "" {
			continue
		}
		parts := strings.Split(entry, ":")
		switch len(parts) {
		case 3:
			checkout, err := parseStrictBool(parts[1])
			if err != nil {
				return nil, fmt.Errorf("invalid item %q: checkout_eligibility: %w", entry, err)
			}
			cart, err := parseStrictBool(parts[2])
			if err != nil {
				return nil, fmt.Errorf("invalid item %q: cart_eligibility: %w", entry, err)
			}
			rows = append(rows, google.FeedEligibilityRow{
				ID:                  strings.TrimSpace(parts[0]),
				CheckoutEligibility: checkout,
				CartEligibility:     cart,
			})
		case 4:
			checkout, err := parseStrictBool(parts[2])
			if err != nil {
				return nil, fmt.Errorf("invalid item %q: checkout_eligibility: %w", entry, err)
			}
			cart, err := parseStrictBool(parts[3])
			if err != nil {
				return nil, fmt.Errorf("invalid item %q: cart_eligibility: %w", entry, err)
			}
			rows = append(rows, google.FeedEligibilityRow{
				ID:                  strings.TrimSpace(parts[0]),
				MerchantItemID:      strings.TrimSpace(parts[1]),
				CheckoutEligibility: checkout,
				CartEligibility:     cart,
			})
		default:
			return nil, fmt.Errorf("invalid item %q (expected id:checkout:cart or id:merchant_item_id:checkout:cart)", entry)
		}
	}
	if len(rows) == 0 {
		return nil, errors.New("--items produced zero feed rows")
	}
	return rows, nil
}

func loadFeedRowsFromInput(path string, stdin io.Reader) ([]google.FeedEligibilityRow, error) {
	raw, err := readInputBytes(path, stdin)
	if err != nil {
		return nil, err
	}
	trimmed := bytes.TrimSpace(bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF}))
	if len(trimmed) == 0 {
		return nil, errors.New("input file is empty")
	}

	ext := strings.ToLower(filepath.Ext(path))
	if ext == ".json" || (ext != ".csv" && (trimmed[0] == '[' || trimmed[0] == '{')) {
		return parseFeedJSON(trimmed)
	}
	return parseFeedCSV(trimmed)
}

func parseFeedJSON(raw []byte) ([]google.FeedEligibilityRow, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var items []feedJSONRow
	if err := dec.Decode(&items); err != nil {
		return nil, fmt.Errorf("parsing JSON feed rows: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return nil, errors.New("parsing JSON feed rows: unexpected trailing content")
	}
	rows := make([]google.FeedEligibilityRow, 0, len(items))
	for i, it := range items {
		if it.CheckoutEligibility == nil {
			return nil, fmt.Errorf("JSON row %d: missing required boolean field \"checkout_eligibility\"", i+1)
		}
		if it.CartEligibility == nil {
			return nil, fmt.Errorf("JSON row %d: missing required boolean field \"cart_eligibility\"", i+1)
		}
		rows = append(rows, google.FeedEligibilityRow{
			ID:                  it.ID,
			MerchantItemID:      it.MerchantItemID,
			CheckoutEligibility: *it.CheckoutEligibility,
			CartEligibility:     *it.CartEligibility,
		})
	}
	return rows, nil
}

func parseFeedCSV(raw []byte) ([]google.FeedEligibilityRow, error) {
	r := csv.NewReader(bytes.NewReader(raw))
	r.FieldsPerRecord = -1
	header, err := r.Read()
	if err != nil {
		return nil, fmt.Errorf("reading CSV header: %w", err)
	}
	idCol, midCol, checkoutCol, cartCol, ncCol := -1, -1, -1, -1, -1
	for i, col := range header {
		name := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(col, "\uFEFF")))
		switch name {
		case "id":
			idCol = i
		case "merchant_item_id":
			midCol = i
		case "checkout_eligibility":
			checkoutCol = i
		case "cart_eligibility":
			cartCol = i
		case strings.ToLower(google.FeedColumnNativeCommerce), "native_commerce":
			ncCol = i
		}
	}
	if idCol < 0 {
		return nil, errors.New("CSV missing required \"id\" column")
	}
	if ncCol < 0 && (checkoutCol < 0 || cartCol < 0) {
		return nil, errors.New("CSV must include checkout_eligibility and cart_eligibility columns (or native_commerce)")
	}

	var rows []google.FeedEligibilityRow
	lineNum := 1
	for {
		rec, err := r.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("reading CSV line %d: %w", lineNum+1, err)
		}
		lineNum++
		if len(rec) != len(header) {
			return nil, fmt.Errorf("CSV line %d: expected %d columns, got %d", lineNum, len(header), len(rec))
		}
		row := google.FeedEligibilityRow{
			ID: strings.TrimSpace(rec[idCol]),
		}
		if midCol >= 0 {
			row.MerchantItemID = strings.TrimSpace(rec[midCol])
		}
		if ncCol >= 0 {
			left, right, ok := strings.Cut(strings.TrimSpace(rec[ncCol]), ":")
			if !ok {
				return nil, fmt.Errorf("CSV line %d: invalid native_commerce value %q", lineNum, rec[ncCol])
			}
			c, err := parseStrictBool(left)
			if err != nil {
				return nil, fmt.Errorf("CSV line %d: checkout_eligibility: %w", lineNum, err)
			}
			ca, err := parseStrictBool(right)
			if err != nil {
				return nil, fmt.Errorf("CSV line %d: cart_eligibility: %w", lineNum, err)
			}
			row.CheckoutEligibility = c
			row.CartEligibility = ca
		} else {
			c, err := parseStrictBool(rec[checkoutCol])
			if err != nil {
				return nil, fmt.Errorf("CSV line %d: checkout_eligibility: %w", lineNum, err)
			}
			ca, err := parseStrictBool(rec[cartCol])
			if err != nil {
				return nil, fmt.Errorf("CSV line %d: cart_eligibility: %w", lineNum, err)
			}
			row.CheckoutEligibility = c
			row.CartEligibility = ca
		}
		rows = append(rows, row)
	}
	return rows, nil
}

func parseStrictBool(raw string) (bool, error) {
	v, err := strconv.ParseBool(strings.ToLower(strings.TrimSpace(raw)))
	if err != nil {
		return false, fmt.Errorf("expected true or false, got %q", raw)
	}
	return v, nil
}
