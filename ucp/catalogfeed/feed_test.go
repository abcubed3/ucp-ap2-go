package catalogfeed_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ucp/catalogfeed"
	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func sampleCatalogItems() []*schema.CatalogItem {
	qty12 := int64(25)
	qty24 := int64(10)
	return []*schema.CatalogItem{
		{
			ID:          "sku_espresso",
			SKU:         "COF-ESP-001",
			Title:       "Single Origin Espresso",
			Description: "Whole-bean Ethiopian single origin roast.",
			Category:    "beverages",
			Price:       schema.Money{Amount: 1850, Currency: "USD"},
			InStock:     true,
			Availability: &schema.Availability{
				Available: true,
				Status:    "in_stock",
				Quantity:  &qty12,
			},
			Media: []schema.MediaAsset{
				{
					Type:     "image",
					URL:      "https://cdn.merchant.example/espresso-hero.jpg",
					AltText:  "Single Origin Espresso bag",
					MimeType: "image/jpeg",
					Width:    1200,
					Height:   900,
				},
			},
			Variants: []schema.ProductVariant{
				{
					ID:      "var_espresso_12oz",
					SKU:     "COF-ESP-001-12OZ",
					Title:   "12oz Whole Bean",
					Options: map[string]string{"size": "12oz", "grind": "whole_bean"},
					Price:   schema.Money{Amount: 1850, Currency: "USD"},
					Availability: schema.Availability{
						Available: true,
						Status:    "in_stock",
						Quantity:  &qty12,
					},
					LocationIDs: []string{"loc_nyc", "loc_sf"},
				},
				{
					ID:      "var_espresso_24oz",
					SKU:     "COF-ESP-001-24OZ",
					Title:   "24oz Whole Bean",
					Options: map[string]string{"size": "24oz", "grind": "whole_bean"},
					Price:   schema.Money{Amount: 3400, Currency: "USD"},
					Availability: schema.Availability{
						Available: true,
						Status:    "in_stock",
						Quantity:  &qty24,
					},
					LocationIDs: []string{"loc_sf"},
				},
			},
			LocationIDs: []string{"loc_nyc", "loc_sf"},
		},
		{
			ID:          "sku_matcha",
			SKU:         "TEA-MAT-002",
			Title:       "Ceremonial Matcha Tin",
			Description: "First-harvest Uji matcha powder (30g).",
			Category:    "beverages",
			Price:       schema.Money{Amount: 2400, Currency: "USD"},
			InStock:     true,
		},
	}
}

func TestWriteAndStreamJSONLRoundTrip(t *testing.T) {
	t.Parallel()

	items := sampleCatalogItems()
	for _, gzipped := range []bool{false, true} {
		name := "plain"
		if gzipped {
			name = "gzip"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			var buf bytes.Buffer
			if err := catalogfeed.WriteJSONL(&buf, gzipped, slices.Values(items)); err != nil {
				t.Fatalf("WriteJSONL(gzip=%v): %v", gzipped, err)
			}

			var got []*schema.CatalogItem
			for item, err := range catalogfeed.StreamJSONL(&buf, gzipped) {
				if err != nil {
					t.Fatalf("StreamJSONL(gzip=%v): %v", gzipped, err)
				}
				got = append(got, item)
			}
			if len(got) != len(items) {
				t.Fatalf("StreamJSONL count = %d, want %d", len(got), len(items))
			}
			if got[0].ID != "sku_espresso" || len(got[0].Variants) != 2 || len(got[0].Media) != 1 {
				t.Fatalf("unexpected decoded first item: %+v", got[0])
			}
			if got[0].Availability == nil || got[0].Availability.Quantity == nil || *got[0].Availability.Quantity != 25 {
				t.Fatalf("unexpected decoded availability: %+v", got[0].Availability)
			}
			if got[1].ID != "sku_matcha" || got[1].Price.Amount != 2400 {
				t.Fatalf("unexpected decoded second item: %+v", got[1])
			}
		})
	}
}

func TestStreamJSONLLargeItemExceedsScanner64KiB(t *testing.T) {
	t.Parallel()

	// Ensure lines > 64 KiB (bufio.Scanner default limit) succeed within the 1 MiB default.
	largeDesc := strings.Repeat("A", 96*1024)
	item := &schema.CatalogItem{
		ID:          "sku_large",
		Title:       "Large Description Product",
		Description: largeDesc,
		Price:       schema.Money{Amount: 9900, Currency: "USD"},
	}

	var buf bytes.Buffer
	if err := catalogfeed.WriteJSONL(&buf, true, slices.Values([]*schema.CatalogItem{item})); err != nil {
		t.Fatalf("WriteJSONL: %v", err)
	}

	var got []*schema.CatalogItem
	for rec, err := range catalogfeed.StreamJSONL(&buf, true) {
		if err != nil {
			t.Fatalf("StreamJSONL large item: %v", err)
		}
		got = append(got, rec)
	}
	if len(got) != 1 || len(got[0].Description) != len(largeDesc) {
		t.Fatalf("unexpected large item result: len=%d", len(got))
	}
}

func TestStreamJSONLOversizedLineRejected(t *testing.T) {
	t.Parallel()

	item := &schema.CatalogItem{
		ID:          "sku_too_big",
		Title:       "Oversized Record",
		Description: strings.Repeat("x", 2048),
		Price:       schema.Money{Amount: 500, Currency: "USD"},
	}
	var buf bytes.Buffer
	if err := catalogfeed.WriteJSONL(&buf, false, slices.Values([]*schema.CatalogItem{item})); err != nil {
		t.Fatalf("WriteJSONL: %v", err)
	}

	var gotErr error
	for _, err := range catalogfeed.StreamJSONLWithOptions(&buf, false, catalogfeed.WithMaxLineBytes(512)) {
		if err != nil {
			gotErr = err
			break
		}
	}
	if !errors.Is(gotErr, catalogfeed.ErrLineTooLong) {
		t.Fatalf("StreamJSONLWithOptions err = %v, want ErrLineTooLong", gotErr)
	}
}

func TestStreamJSONLEarlyBreakAndValidationErrors(t *testing.T) {
	t.Parallel()

	items := sampleCatalogItems()
	var buf bytes.Buffer
	if err := catalogfeed.WriteJSONL(&buf, false, slices.Values(items)); err != nil {
		t.Fatalf("WriteJSONL: %v", err)
	}
	count := 0
	for _, err := range catalogfeed.StreamJSONL(&buf, false) {
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		count++
		break
	}
	if count != 1 {
		t.Fatalf("early break count = %d, want 1", count)
	}

	// Invalid item missing required title fails validation.
	badReader := strings.NewReader(`{"id":"sku_bad","price":{"amount":100,"currency":"USD"}}` + "\n")
	var valErr error
	for _, err := range catalogfeed.StreamJSONL(badReader, false) {
		valErr = err
	}
	if valErr == nil {
		t.Fatal("expected validation error for item missing title")
	}
}

func TestExtractFeedConfigs(t *testing.T) {
	t.Parallel()

	updated := time.Date(2026, 8, 25, 10, 0, 0, 0, time.UTC)
	singleRaw, _ := json.Marshal(catalogfeed.FeedConfig{
		Format:      catalogfeed.FormatJSONL,
		URL:         "https://cdn.merchant.example/catalog.jsonl.gz",
		Compression: catalogfeed.CompressionGzip,
		UpdatedAt:   updated,
	})
	multiRaw, _ := json.Marshal(map[string]any{
		"feeds": []catalogfeed.FeedConfig{
			{
				Format:      catalogfeed.FormatParquet,
				URL:         "https://cdn.merchant.example/catalog.parquet",
				Compression: catalogfeed.CompressionNone,
			},
		},
	})
	arrayRaw, _ := json.Marshal([]catalogfeed.FeedConfig{
		{
			Format: catalogfeed.FormatJSONL,
			URL:    "https://cdn.merchant.example/delta.jsonl",
		},
	})

	prof := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version: schema.SpecVersion,
			Capabilities: map[string][]discovery.CapabilityEntry{
				schema.CapabilityCatalogFeedID: {
					{Version: schema.SpecVersion, Config: singleRaw},
					{Version: schema.SpecVersion, Config: multiRaw},
					{Version: schema.SpecVersion, Config: arrayRaw},
				},
			},
		},
	}

	configs, err := catalogfeed.ExtractFeedConfigs(prof)
	if err != nil {
		t.Fatalf("ExtractFeedConfigs: %v", err)
	}
	if len(configs) != 3 {
		t.Fatalf("ExtractFeedConfigs len = %d, want 3", len(configs))
	}
	if !configs[0].IsJSONL() || !configs[0].IsGzipped() {
		t.Fatalf("unexpected first config: %+v", configs[0])
	}
	if !configs[1].IsParquet() || configs[1].IsGzipped() {
		t.Fatalf("unexpected second config: %+v", configs[1])
	}
	if !configs[2].IsJSONL() || configs[2].IsGzipped() {
		t.Fatalf("unexpected third config: %+v", configs[2])
	}

	desc := catalogfeed.ParquetFeedDescriptor{
		Feed:          configs[1],
		SchemaVersion: schema.SpecVersion,
		RowCount:      1000,
		Columns:       []string{"id", "title", "price"},
	}
	if !desc.Feed.IsParquet() || desc.RowCount != 1000 {
		t.Fatalf("unexpected parquet descriptor: %+v", desc)
	}

	if _, err := catalogfeed.ExtractFeedConfigs(nil); !errors.Is(err, catalogfeed.ErrInvalidFeedConfig) {
		t.Fatalf("ExtractFeedConfigs(nil) err = %v, want ErrInvalidFeedConfig", err)
	}
}

func TestFeedFetcherChecksumSuccessAndMismatch(t *testing.T) {
	t.Parallel()

	items := sampleCatalogItems()
	var gzBuf bytes.Buffer
	if err := catalogfeed.WriteJSONL(&gzBuf, true, slices.Values(items)); err != nil {
		t.Fatalf("WriteJSONL: %v", err)
	}
	payload := gzBuf.Bytes()
	sum := sha256.Sum256(payload)
	goodHex := hex.EncodeToString(sum[:])
	badHex := strings.Repeat("0", 64)

	client := &http.Client{
		Transport: roundTripFunc(func(_ *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode:    http.StatusOK,
				Header:        http.Header{"Content-Type": []string{"application/gzip"}},
				ContentLength: int64(len(payload)),
				Body:          io.NopCloser(bytes.NewReader(payload)),
			}, nil
		}),
	}

	fetcher := catalogfeed.NewFeedFetcher(
		catalogfeed.WithHTTPClient(client),
		catalogfeed.WithAllowPrivateNetworks(true),
	)

	goodCfg := catalogfeed.FeedConfig{
		Format:         catalogfeed.FormatJSONL,
		URL:            "https://cdn.merchant.example/catalog.jsonl.gz",
		Compression:    catalogfeed.CompressionGzip,
		ChecksumSHA256: goodHex,
	}

	var got []*schema.CatalogItem
	for item, err := range fetcher.FetchJSONL(t.Context(), goodCfg) {
		if err != nil {
			t.Fatalf("FetchJSONL(good checksum): %v", err)
		}
		got = append(got, item)
	}
	if len(got) != 2 {
		t.Fatalf("FetchJSONL count = %d, want 2", len(got))
	}

	// Verify gzipped stream detects SHA-256 mismatch at EOF.
	badCfg := goodCfg
	badCfg.ChecksumSHA256 = badHex
	var mismatchErr error
	for _, err := range fetcher.FetchJSONL(t.Context(), badCfg) {
		if err != nil {
			mismatchErr = err
		}
	}
	if !errors.Is(mismatchErr, catalogfeed.ErrChecksumMismatch) {
		t.Fatalf("FetchJSONL(bad checksum) err = %v, want ErrChecksumMismatch", mismatchErr)
	}

	// Verify Parquet format rejected by FetchJSONL with ErrUnsupportedFormat.
	parquetCfg := catalogfeed.FeedConfig{
		Format: catalogfeed.FormatParquet,
		URL:    "https://cdn.merchant.example/catalog.parquet",
	}
	var fmtErr error
	for _, err := range fetcher.FetchJSONL(t.Context(), parquetCfg) {
		fmtErr = err
	}
	if !errors.Is(fmtErr, catalogfeed.ErrUnsupportedFormat) {
		t.Fatalf("FetchJSONL(parquet) err = %v, want ErrUnsupportedFormat", fmtErr)
	}
}

func TestFeedFetcherSecurityLimitsRedirectsAndSSRF(t *testing.T) {
	t.Parallel()

	t.Run("ssrf_blocks_loopback_ip", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		// Custom client whose transport has nil DialContext still gets SSRFDialControl!
		customClient := &http.Client{
			Transport: &http.Transport{
				TLSClientConfig: srv.Client().Transport.(*http.Transport).TLSClientConfig.Clone(),
			},
		}
		fetcher := catalogfeed.NewFeedFetcher(catalogfeed.WithHTTPClient(customClient))
		_, err := fetcher.FetchFeedStream(t.Context(), catalogfeed.FeedConfig{
			Format: catalogfeed.FormatJSONL,
			URL:    srv.URL + "/feed.jsonl",
		})
		if !errors.Is(err, discovery.ErrSSRFBlocked) {
			t.Fatalf("FetchFeedStream(loopback without opt-in) err = %v, want discovery.ErrSSRFBlocked", err)
		}
	})

	t.Run("redirects_blocked", func(t *testing.T) {
		t.Parallel()
		client := &http.Client{
			Transport: roundTripFunc(func(_ *http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode: http.StatusFound,
					Header:     http.Header{"Location": []string{"https://evil.example/feed.jsonl"}},
					Body:       http.NoBody,
				}, nil
			}),
		}
		fetcher := catalogfeed.NewFeedFetcher(
			catalogfeed.WithHTTPClient(client),
			catalogfeed.WithAllowPrivateNetworks(true),
		)
		_, err := fetcher.FetchFeedStream(t.Context(), catalogfeed.FeedConfig{
			Format: catalogfeed.FormatJSONL,
			URL:    "https://cdn.merchant.example/feed.jsonl",
		})
		if !errors.Is(err, discovery.ErrRedirectBlocked) {
			t.Fatalf("FetchFeedStream(redirect) err = %v, want discovery.ErrRedirectBlocked", err)
		}
	})

	t.Run("url_hygiene_rejects_http_and_userinfo", func(t *testing.T) {
		t.Parallel()
		fetcher := catalogfeed.NewFeedFetcher()
		if _, err := fetcher.FetchFeedStream(t.Context(), catalogfeed.FeedConfig{
			Format: catalogfeed.FormatJSONL,
			URL:    "http://cdn.merchant.example/feed.jsonl",
		}); !errors.Is(err, discovery.ErrInsecureScheme) {
			t.Fatalf("http URL err = %v, want ErrInsecureScheme", err)
		}
		if _, err := fetcher.FetchFeedStream(t.Context(), catalogfeed.FeedConfig{
			Format: catalogfeed.FormatJSONL,
			URL:    "https://user:pass@cdn.merchant.example/feed.jsonl",
		}); !errors.Is(err, discovery.ErrUserinfoDisallowed) {
			t.Fatalf("userinfo URL err = %v, want ErrUserinfoDisallowed", err)
		}
	})

	t.Run("max_feed_bytes_enforced_streaming", func(t *testing.T) {
		t.Parallel()
		bigPayload := bytes.Repeat([]byte("a"), 2048)
		client := &http.Client{
			Transport: roundTripFunc(func(_ *http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode:    http.StatusOK,
					ContentLength: -1, // unknown length / chunked
					Body:          io.NopCloser(bytes.NewReader(bigPayload)),
				}, nil
			}),
		}
		fetcher := catalogfeed.NewFeedFetcher(
			catalogfeed.WithHTTPClient(client),
			catalogfeed.WithAllowPrivateNetworks(true),
			catalogfeed.WithMaxFeedBytes(1024),
		)
		rc, err := fetcher.FetchFeedStream(t.Context(), catalogfeed.FeedConfig{
			Format: catalogfeed.FormatJSONL,
			URL:    "https://cdn.merchant.example/feed.jsonl",
		})
		if err != nil {
			t.Fatalf("FetchFeedStream: %v", err)
		}
		defer func() { _ = rc.Close() }()
		_, err = io.ReadAll(rc)
		if !errors.Is(err, catalogfeed.ErrFeedTooLarge) {
			t.Fatalf("ReadAll(oversized stream) err = %v, want ErrFeedTooLarge", err)
		}
	})
}
