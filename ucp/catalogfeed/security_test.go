package catalogfeed

import (
	"bytes"
	"compress/gzip"
	"errors"
	"testing"
)

func TestSecurityGzipDecompressionBombBlocked(t *testing.T) {
	var compressed bytes.Buffer
	gw := gzip.NewWriter(&compressed)
	_, _ = gw.Write(bytes.Repeat([]byte("\n"), 256<<10))
	_ = gw.Close()

	var gotErr error
	for _, err := range StreamJSONLWithOptions(&compressed, true, WithMaxDecompressedBytes(4096)) {
		if err != nil {
			gotErr = err
			break
		}
	}
	if !errors.Is(gotErr, ErrFeedTooLarge) {
		t.Fatalf("expected ErrFeedTooLarge for gzip bomb, got %v", gotErr)
	}
}

func TestSecurityIsGzippedWithQueryParams(t *testing.T) {
	cfg := FeedConfig{
		Format: FormatJSONL,
		URL:    "https://merchant.example/feed.jsonl.gz?sig=abc123",
	}
	if !cfg.IsGzipped() {
		t.Fatal("expected IsGzipped() = true for signed .gz URL")
	}
}
