// Package catalogfeed implements discovery, SSRF-hardened streaming retrieval,
// SHA-256 integrity verification, and gzipped JSON Lines (JSONL) encoding and
// decoding for UCP 2026-08-25 bulk catalog feeds (dev.ucp.shopping.catalog.feed).
package catalogfeed

import (
	"bufio"
	"bytes"
	"cmp"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"iter"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport"
)

const (
	// FormatJSONL identifies newline-delimited JSON catalog feeds.
	FormatJSONL = "dev.ucp.shopping.catalog.jsonl"
	// FormatParquet identifies Apache Parquet catalog feeds (metadata-only in ucp).
	FormatParquet = "dev.ucp.shopping.catalog.parquet"

	// CompressionNone indicates an uncompressed catalog feed.
	CompressionNone = "none"
	// CompressionGzip indicates a gzip-compressed catalog feed.
	CompressionGzip = "gzip"

	// DefaultMaxFeedBytes caps downloaded compressed feed streams at 100 MiB.
	DefaultMaxFeedBytes int64 = 100 << 20
	// DefaultMaxDecompressedBytes caps total decompressed bytes read from gzipped
	// JSONL feeds at 500 MiB to prevent decompression-bomb DoS.
	DefaultMaxDecompressedBytes int64 = 500 << 20
	// DefaultMaxLineBytes caps individual JSONL lines at 1 MiB.
	DefaultMaxLineBytes int = 1 << 20
	// DefaultRequestTimeout caps feed download requests when ctx has no deadline.
	DefaultRequestTimeout = 60 * time.Second
)

var (
	// ErrInvalidFeedConfig indicates a malformed or incomplete feed manifest entry.
	ErrInvalidFeedConfig = errors.New("catalogfeed: invalid feed config")
	// ErrUnsupportedFormat indicates an unrecognized or unsupported feed format.
	ErrUnsupportedFormat = errors.New("catalogfeed: unsupported feed format")
	// ErrFeedTooLarge indicates the feed stream exceeded the configured byte cap.
	ErrFeedTooLarge = errors.New("catalogfeed: feed exceeds maximum size")
	// ErrChecksumMismatch indicates the feed SHA-256 digest did not match checksum_sha256.
	ErrChecksumMismatch = errors.New("catalogfeed: SHA-256 checksum mismatch")
	// ErrLineTooLong indicates a JSONL record exceeded the configured max line length.
	ErrLineTooLong = errors.New("catalogfeed: JSONL line exceeds maximum size")
	// ErrUnexpectedStatus indicates a non-200 HTTP response when fetching a feed.
	ErrUnexpectedStatus = errors.New("catalogfeed: unexpected HTTP status")
)

// FeedConfig describes a bulk catalog feed published under the
// dev.ucp.shopping.catalog.feed capability config in /.well-known/ucp.
type FeedConfig struct {
	Format         string    `json:"format"`
	URL            string    `json:"url"`
	Compression    string    `json:"compression,omitzero"`
	UpdatedAt      time.Time `json:"updated_at,omitzero"`
	ChecksumSHA256 string    `json:"checksum_sha256,omitzero"`
}

// ParquetFeedDescriptor captures metadata for a dev.ucp.shopping.catalog.parquet
// feed without adding third-party Parquet dependencies to ucp/go.mod.
type ParquetFeedDescriptor struct {
	Feed          FeedConfig `json:"feed"`
	SchemaVersion string     `json:"schema_version,omitzero"`
	RowCount      int64      `json:"row_count,omitzero"`
	Columns       []string   `json:"columns,omitzero"`
}

// IsJSONL reports whether c declares a JSON Lines catalog feed.
func (c FeedConfig) IsJSONL() bool {
	return c.Format == FormatJSONL
}

// IsParquet reports whether c declares a Parquet catalog feed.
func (c FeedConfig) IsParquet() bool {
	return c.Format == FormatParquet
}

// IsGzipped reports whether c declares gzip compression (either explicitly via
// compression="gzip" or implicitly via a .gz URL suffix when compression is omitted).
func (c FeedConfig) IsGzipped() bool {
	comp := strings.ToLower(strings.TrimSpace(c.Compression))
	if comp == CompressionGzip {
		return true
	}
	if comp == CompressionNone {
		return false
	}
	rawURL := strings.TrimSpace(c.URL)
	if u, err := url.Parse(rawURL); err == nil && u.Path != "" {
		return strings.HasSuffix(strings.ToLower(u.Path), ".gz")
	}
	return strings.HasSuffix(strings.ToLower(rawURL), ".gz")
}

// Validate validates c using strict HTTPS URL rules.
func (c FeedConfig) Validate() error {
	return c.ValidateWithOptions(discovery.URLValidationOptions{})
}

// ValidateWithOptions validates c using opts for URL scheme enforcement.
func (c FeedConfig) ValidateWithOptions(opts discovery.URLValidationOptions) error {
	if strings.TrimSpace(c.Format) == "" {
		return fmt.Errorf("%w: format is required", ErrInvalidFeedConfig)
	}
	if strings.TrimSpace(c.URL) == "" {
		return fmt.Errorf("%w: url is required", ErrInvalidFeedConfig)
	}
	if _, err := discovery.ValidateURLWithOptions(c.URL, opts); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidFeedConfig, err)
	}
	if comp := strings.ToLower(strings.TrimSpace(c.Compression)); comp != "" && comp != CompressionNone && comp != CompressionGzip {
		return fmt.Errorf("%w: unsupported compression %q", ErrInvalidFeedConfig, c.Compression)
	}
	if sum := strings.TrimSpace(c.ChecksumSHA256); sum != "" {
		if _, err := parseSHA256Hex(sum); err != nil {
			return fmt.Errorf("%w: invalid checksum_sha256: %w", ErrInvalidFeedConfig, err)
		}
	}
	return nil
}

// ExtractFeedConfigs extracts all [FeedConfig] entries declared under
// dev.ucp.shopping.catalog.feed in profile's /.well-known/ucp capabilities.
// It supports single-object configs, {"feeds":[...]} wrappers, and JSON arrays.
func ExtractFeedConfigs(profile *discovery.Profile) ([]FeedConfig, error) {
	if profile == nil {
		return nil, fmt.Errorf("%w: nil profile", ErrInvalidFeedConfig)
	}
	entries := profile.UCP.Capabilities[schema.CapabilityCatalogFeedID]
	if len(entries) == 0 {
		return nil, nil
	}

	var out []FeedConfig
	for i, entry := range entries {
		raw := bytes.TrimSpace(entry.Config)
		if len(raw) == 0 || bytes.Equal(raw, []byte("null")) {
			continue
		}
		switch raw[0] {
		case '[':
			var list []FeedConfig
			if err := json.Unmarshal(raw, &list); err != nil {
				return nil, fmt.Errorf("%w: capability[%d] config array: %w", ErrInvalidFeedConfig, i, err)
			}
			out = append(out, list...)
		case '{':
			var wrapper struct {
				Feeds []FeedConfig `json:"feeds"`
			}
			if err := json.Unmarshal(raw, &wrapper); err == nil && wrapper.Feeds != nil {
				out = append(out, wrapper.Feeds...)
				continue
			}
			var single FeedConfig
			if err := json.Unmarshal(raw, &single); err != nil {
				return nil, fmt.Errorf("%w: capability[%d] config: %w", ErrInvalidFeedConfig, i, err)
			}
			out = append(out, single)
		default:
			return nil, fmt.Errorf("%w: capability[%d] config must be a JSON object or array", ErrInvalidFeedConfig, i)
		}
	}
	return out, nil
}

// FetcherOption configures a [FeedFetcher].
type FetcherOption func(*FeedFetcher)

// WithHTTPClient injects a custom *http.Client (redirect blocking and SSRF dial
// controls remain enforced unless [WithAllowPrivateNetworks] is enabled).
func WithHTTPClient(client *http.Client) FetcherOption {
	return func(f *FeedFetcher) { f.customClient = client }
}

// WithMaxFeedBytes caps downloaded feed stream sizes (default [DefaultMaxFeedBytes]).
func WithMaxFeedBytes(n int64) FetcherOption {
	return func(f *FeedFetcher) {
		if n > 0 {
			f.maxFeedBytes = n
		}
	}
}

// WithRequestTimeout sets the fallback request timeout when ctx has no deadline.
func WithRequestTimeout(d time.Duration) FetcherOption {
	return func(f *FeedFetcher) {
		if d > 0 {
			f.requestTimeout = d
		}
	}
}

// WithAllowPrivateNetworks permits loopback and private-network targets for testing.
func WithAllowPrivateNetworks(allow bool) FetcherOption {
	return func(f *FeedFetcher) { f.allowPrivate = allow }
}

// WithAllowInsecureLoopback permits plain HTTP loopback URLs on localhost,
// 127.0.0.1, and [::1] for local development while keeping private ranges blocked.
func WithAllowInsecureLoopback(allow bool) FetcherOption {
	return func(f *FeedFetcher) { f.allowInsecureLoopback = allow }
}

// FeedFetcher retrieves bulk catalog feeds with SSRF dial controls, redirect
// blocking, bounded byte limits, and streaming SHA-256 verification.
type FeedFetcher struct {
	customClient          *http.Client
	httpClient            *http.Client
	maxFeedBytes          int64
	requestTimeout        time.Duration
	allowPrivate          bool
	allowInsecureLoopback bool
}

// NewFeedFetcher constructs an SSRF-hardened [*FeedFetcher].
func NewFeedFetcher(opts ...FetcherOption) *FeedFetcher {
	f := &FeedFetcher{
		maxFeedBytes:   DefaultMaxFeedBytes,
		requestTimeout: DefaultRequestTimeout,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(f)
		}
	}
	f.httpClient = transport.BuildSafeHTTPClientWithOptions(f.customClient, f.allowPrivate, f.allowInsecureLoopback)
	return f
}

// FetchFeedStream opens a bounded, SSRF-hardened streaming [io.ReadCloser] for cfg.
// If cfg.ChecksumSHA256 is non-empty, the stream verifies the SHA-256 digest of
// all raw wire bytes upon reaching EOF and returns [ErrChecksumMismatch] if
// verification fails. Callers must close the returned reader.
func (f *FeedFetcher) FetchFeedStream(ctx context.Context, cfg FeedConfig) (io.ReadCloser, error) {
	if f == nil {
		return nil, errors.New("catalogfeed: nil feed fetcher")
	}
	urlOpts := discovery.URLValidationOptions{AllowInsecureLoopback: f.allowInsecureLoopback}
	if err := cfg.ValidateWithOptions(urlOpts); err != nil {
		return nil, err
	}
	u, err := discovery.ValidateURLWithOptions(cfg.URL, urlOpts)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidFeedConfig, err)
	}
	var expectedSum []byte
	if sum := strings.TrimSpace(cfg.ChecksumSHA256); sum != "" {
		expectedSum, err = parseSHA256Hex(sum)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrInvalidFeedConfig, err)
		}
	}

	reqCtx := ctx
	var cancel context.CancelFunc
	if _, hasDeadline := ctx.Deadline(); !hasDeadline && f.requestTimeout > 0 {
		reqCtx, cancel = context.WithTimeout(ctx, f.requestTimeout)
	}

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, u.String(), nil)
	if err != nil {
		if cancel != nil {
			cancel()
		}
		return nil, fmt.Errorf("catalogfeed: building request: %w", err)
	}
	req.Header.Set("Accept", "application/x-ndjson, application/octet-stream, */*")

	resp, err := f.httpClient.Do(req) // #nosec G107,G704 -- URL validated via discovery and dialer guarded by SSRFDialControl
	if err != nil {
		if cancel != nil {
			cancel()
		}
		return nil, err
	}

	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		_ = resp.Body.Close()
		if cancel != nil {
			cancel()
		}
		return nil, fmt.Errorf("%w: HTTP %d", discovery.ErrRedirectBlocked, resp.StatusCode)
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		if cancel != nil {
			cancel()
		}
		return nil, fmt.Errorf("%w: HTTP %d", ErrUnexpectedStatus, resp.StatusCode)
	}
	if resp.ContentLength > f.maxFeedBytes {
		_ = resp.Body.Close()
		if cancel != nil {
			cancel()
		}
		return nil, fmt.Errorf("%w: content length %d exceeds limit %d", ErrFeedTooLarge, resp.ContentLength, f.maxFeedBytes)
	}

	var hasher hash.Hash
	if len(expectedSum) > 0 {
		hasher = sha256.New()
	}
	return &verifiedFeedStream{
		body:        resp.Body,
		cancel:      cancel,
		maxBytes:    f.maxFeedBytes,
		hasher:      hasher,
		expectedSum: expectedSum,
	}, nil
}

// FetchJSONL retrieves a JSONL catalog feed described by cfg and streams
// validated [*schema.CatalogItem] records.
func (f *FeedFetcher) FetchJSONL(ctx context.Context, cfg FeedConfig, opts ...StreamOption) iter.Seq2[*schema.CatalogItem, error] {
	return func(yield func(*schema.CatalogItem, error) bool) {
		if cfg.Format != "" && !cfg.IsJSONL() {
			yield(nil, fmt.Errorf("%w: %q is not a JSONL feed", ErrUnsupportedFormat, cfg.Format))
			return
		}
		rc, err := f.FetchFeedStream(ctx, cfg)
		if err != nil {
			yield(nil, err)
			return
		}
		defer func() { _ = rc.Close() }()

		streamOpts := opts
		if f.maxFeedBytes > 0 {
			defaultDecomp := min(f.maxFeedBytes*10, DefaultMaxDecompressedBytes)
			if f.maxFeedBytes > DefaultMaxDecompressedBytes/10 {
				defaultDecomp = DefaultMaxDecompressedBytes
			}
			streamOpts = make([]StreamOption, 0, len(opts)+1)
			streamOpts = append(streamOpts, WithMaxDecompressedBytes(defaultDecomp))
			streamOpts = append(streamOpts, opts...)
		}
		for item, err := range StreamJSONLWithOptions(rc, cfg.IsGzipped(), streamOpts...) {
			if !yield(item, err) {
				return
			}
		}
	}
}

type verifiedFeedStream struct {
	body        io.ReadCloser
	cancel      context.CancelFunc
	maxBytes    int64
	bytesRead   int64
	hasher      hash.Hash
	expectedSum []byte
	verified    bool
	verifyErr   error
}

func (s *verifiedFeedStream) Read(p []byte) (int, error) {
	if s.verifyErr != nil {
		return 0, s.verifyErr
	}
	if len(p) == 0 {
		return 0, nil
	}
	remaining := s.maxBytes - s.bytesRead
	if remaining <= 0 {
		// Probe one byte to detect if the stream actually exceeds maxBytes.
		var probe [1]byte
		n, err := s.body.Read(probe[:])
		if n > 0 {
			s.verifyErr = fmt.Errorf("%w: exceeded %d bytes", ErrFeedTooLarge, s.maxBytes)
			return 0, s.verifyErr
		}
		if errors.Is(err, io.EOF) {
			if vErr := s.verifyAtEOF(); vErr != nil {
				return 0, vErr
			}
		}
		return 0, err
	}

	readBuf := p
	if int64(len(readBuf)) > remaining+1 {
		readBuf = p[:remaining+1]
	}
	n, err := s.body.Read(readBuf)
	if n > 0 {
		s.bytesRead += int64(n)
		if s.bytesRead > s.maxBytes {
			s.verifyErr = fmt.Errorf("%w: exceeded %d bytes", ErrFeedTooLarge, s.maxBytes)
			return 0, s.verifyErr
		}
		if s.hasher != nil {
			_, _ = s.hasher.Write(readBuf[:n])
		}
	}
	if errors.Is(err, io.EOF) {
		if vErr := s.verifyAtEOF(); vErr != nil {
			return 0, vErr
		}
	}
	return n, err
}

func (s *verifiedFeedStream) verifyAtEOF() error {
	if s.verified {
		return s.verifyErr
	}
	s.verified = true
	if s.hasher != nil && len(s.expectedSum) > 0 {
		got := s.hasher.Sum(nil)
		if subtle.ConstantTimeCompare(got, s.expectedSum) != 1 {
			s.verifyErr = fmt.Errorf("%w: got %s, want %s", ErrChecksumMismatch, hex.EncodeToString(got), hex.EncodeToString(s.expectedSum))
			return s.verifyErr
		}
	}
	return nil
}

func (s *verifiedFeedStream) Close() error {
	err := s.body.Close()
	if s.cancel != nil {
		s.cancel()
	}
	return err
}

// StreamOption configures [StreamJSONLWithOptions].
type StreamOption func(*streamConfig)

type streamConfig struct {
	maxLineBytes         int
	maxDecompressedBytes int64
}

// WithMaxLineBytes sets the maximum allowed length in bytes for a single JSONL
// line (default [DefaultMaxLineBytes], 1 MiB).
func WithMaxLineBytes(n int) StreamOption {
	return func(c *streamConfig) {
		if n > 0 {
			c.maxLineBytes = n
		}
	}
}

// WithMaxDecompressedBytes sets the maximum total decompressed bytes allowed
// from a gzipped JSONL stream (default [DefaultMaxDecompressedBytes], 500 MiB).
func WithMaxDecompressedBytes(n int64) StreamOption {
	return func(c *streamConfig) {
		if n > 0 {
			c.maxDecompressedBytes = n
		}
	}
}

type boundedReader struct {
	r     io.Reader
	limit int64
	read  int64
}

func (b *boundedReader) Read(p []byte) (int, error) {
	if b.read >= b.limit {
		var probe [1]byte
		n, err := b.r.Read(probe[:])
		if n > 0 {
			return 0, fmt.Errorf("%w: decompressed stream exceeded %d bytes", ErrFeedTooLarge, b.limit)
		}
		return 0, err
	}
	rem := b.limit - b.read
	if int64(len(p)) > rem+1 {
		p = p[:rem+1]
	}
	n, err := b.r.Read(p)
	b.read += int64(n)
	if b.read > b.limit {
		return 0, fmt.Errorf("%w: decompressed stream exceeded %d bytes", ErrFeedTooLarge, b.limit)
	}
	return n, err
}

// StreamJSONL streams validated [*schema.CatalogItem] records from a plain or
// gzip-compressed JSON Lines reader using [DefaultMaxLineBytes] (1 MiB) per line.
func StreamJSONL(r io.Reader, gzipped bool) iter.Seq2[*schema.CatalogItem, error] {
	return StreamJSONLWithOptions(r, gzipped)
}

// StreamJSONLWithOptions streams validated [*schema.CatalogItem] records from a
// plain or gzip-compressed JSON Lines reader with configurable line bounds.
func StreamJSONLWithOptions(r io.Reader, gzipped bool, opts ...StreamOption) iter.Seq2[*schema.CatalogItem, error] {
	cfg := streamConfig{
		maxLineBytes:         DefaultMaxLineBytes,
		maxDecompressedBytes: DefaultMaxDecompressedBytes,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	cfg.maxLineBytes = cmp.Or(cfg.maxLineBytes, DefaultMaxLineBytes)
	cfg.maxDecompressedBytes = cmp.Or(cfg.maxDecompressedBytes, DefaultMaxDecompressedBytes)

	return func(yield func(*schema.CatalogItem, error) bool) {
		if r == nil {
			yield(nil, errors.New("catalogfeed: nil reader"))
			return
		}
		src := r
		var gz *gzip.Reader
		if gzipped {
			var err error
			gz, err = gzip.NewReader(r)
			if err != nil {
				yield(nil, fmt.Errorf("catalogfeed: opening gzip stream: %w", err))
				return
			}
			defer func() { _ = gz.Close() }()
			src = &boundedReader{r: gz, limit: cfg.maxDecompressedBytes}
		}

		br := bufio.NewReaderSize(src, min(cfg.maxLineBytes, 64<<10))
		var scratch []byte
		lineNum := 0
		for {
			line, eof, err := readBoundedLine(br, cfg.maxLineBytes, &scratch)
			if err != nil {
				yield(nil, err)
				return
			}
			trimmed := bytes.TrimSpace(line)
			if len(trimmed) > 0 {
				lineNum++
				var item schema.CatalogItem
				if err := json.Unmarshal(trimmed, &item); err != nil {
					yield(nil, fmt.Errorf("catalogfeed: line %d: decoding catalog item: %w", lineNum, err))
					return
				}
				if err := item.Validate(); err != nil {
					yield(nil, fmt.Errorf("catalogfeed: line %d: invalid catalog item: %w", lineNum, err))
					return
				}
				if !yield(&item, nil) {
					return
				}
			}
			if eof {
				break
			}
		}

		if gz != nil {
			if err := gz.Close(); err != nil {
				yield(nil, fmt.Errorf("catalogfeed: closing gzip stream: %w", err))
				return
			}
			// Drain underlying stream to EOF so streaming SHA-256 / size guards always finalize.
			if _, err := io.Copy(io.Discard, r); err != nil {
				yield(nil, err)
				return
			}
		}
	}
}

func readBoundedLine(br *bufio.Reader, maxLineBytes int, scratch *[]byte) ([]byte, bool, error) {
	buf := (*scratch)[:0]
	for {
		frag, err := br.ReadSlice('\n')
		if len(frag) > 0 {
			content := frag
			if content[len(content)-1] == '\n' {
				content = content[:len(content)-1]
			}
			if len(buf)+len(content) > maxLineBytes {
				return nil, false, fmt.Errorf("%w: limit is %d bytes", ErrLineTooLong, maxLineBytes)
			}
			// Zero-copy fast path when the entire line fits in one bufio slice.
			if len(buf) == 0 && (err == nil || errors.Is(err, io.EOF)) {
				return content, errors.Is(err, io.EOF), nil
			}
			buf = append(buf, content...)
		}
		if err == nil {
			*scratch = buf
			return buf, false, nil
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if errors.Is(err, io.EOF) {
			*scratch = buf
			return buf, true, nil
		}
		return nil, false, err
	}
}

// WriteJSONL writes validated [*schema.CatalogItem] records as plain or
// gzip-compressed JSON Lines to w.
func WriteJSONL(w io.Writer, gzipped bool, items iter.Seq[*schema.CatalogItem]) error {
	if w == nil {
		return errors.New("catalogfeed: nil writer")
	}
	dst := w
	var gz *gzip.Writer
	if gzipped {
		gz = gzip.NewWriter(w)
		dst = gz
	}
	bw := bufio.NewWriter(dst)
	enc := json.NewEncoder(bw)

	idx := 0
	for item := range items {
		idx++
		if item == nil {
			return fmt.Errorf("catalogfeed: item %d: nil catalog item", idx)
		}
		if err := item.Validate(); err != nil {
			return fmt.Errorf("catalogfeed: item %d: %w", idx, err)
		}
		if err := enc.Encode(item); err != nil {
			return fmt.Errorf("catalogfeed: writing item %d: %w", idx, err)
		}
	}
	if err := bw.Flush(); err != nil {
		return fmt.Errorf("catalogfeed: flushing writer: %w", err)
	}
	if gz != nil {
		if err := gz.Close(); err != nil {
			return fmt.Errorf("catalogfeed: closing gzip writer: %w", err)
		}
	}
	return nil
}

func parseSHA256Hex(raw string) ([]byte, error) {
	trimmed := strings.TrimSpace(raw)
	if len(trimmed) != sha256.Size*2 {
		return nil, fmt.Errorf("expected %d hex characters, got %d", sha256.Size*2, len(trimmed))
	}
	decoded, err := hex.DecodeString(trimmed)
	if err != nil {
		return nil, err
	}
	return decoded, nil
}
