// Package profilehttp provides shared HTTP response, Cache-Control, strong
// SHA-256 ETag, and If-None-Match 304 helpers used by discovery and signing
// profile handlers.
package profilehttp

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// DefaultCacheMaxAge is the default Cache-Control max-age for served profiles.
const DefaultCacheMaxAge = 5 * time.Minute

// ComputeETag computes a strong quoted ETag from the first 16 bytes of the
// SHA-256 digest of body.
func ComputeETag(body []byte) string {
	sum := sha256.Sum256(body)
	return `"` + hex.EncodeToString(sum[:16]) + `"`
}

// FormatCacheControl formats maxAge into a Cache-Control header value.
// Zero defaults to [DefaultCacheMaxAge] ("public, max-age=300"), negative
// values emit "no-store", and sub-second positive durations clamp to 1 second.
func FormatCacheControl(maxAge time.Duration) string {
	if maxAge < 0 {
		return "no-store"
	}
	if maxAge == 0 {
		maxAge = DefaultCacheMaxAge
	}
	secs := int64(maxAge / time.Second)
	if secs <= 0 {
		secs = 1
	}
	return "public, max-age=" + strconv.FormatInt(secs, 10)
}

// CheckMethodGetOrHead verifies that r.Method is GET or HEAD. For any other
// method it writes 405 Method Not Allowed with Allow: GET, HEAD and returns false.
func CheckMethodGetOrHead(w http.ResponseWriter, r *http.Request) bool {
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		return true
	}
	w.Header().Set("Allow", "GET, HEAD")
	http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	return false
}

// WriteProfileResponse writes a JSON profile response with Content-Type,
// Cache-Control, ETag, and X-Content-Type-Options headers, returning 304 Not
// Modified when If-None-Match matches etag and omitting the body on HEAD.
func WriteProfileResponse(w http.ResponseWriter, r *http.Request, body []byte, etag, cacheControl string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", cacheControl)
	w.Header().Set("ETag", etag)
	w.Header().Set("X-Content-Type-Options", "nosniff")

	if MatchesIfNoneMatch(r.Header.Get("If-None-Match"), etag) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(body) // #nosec G705 -- validated JSON profile with application/json and nosniff headers
	}
}

// WriteJSONError writes a JSON error payload with application/json and nosniff
// headers, omitting the response body for HEAD requests.
func WriteJSONError(w http.ResponseWriter, r *http.Request, status int, body []byte) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	if r.Method != http.MethodHead {
		_, _ = w.Write(body) // #nosec G705 -- static JSON error payload with application/json and nosniff headers
	}
}

// MatchesIfNoneMatch reports whether headerVal contains a wildcard ("*") or an
// entity tag matching etag (supporting weak W/ prefixes and comma-separated lists).
func MatchesIfNoneMatch(headerVal, etag string) bool {
	if strings.TrimSpace(headerVal) == "" {
		return false
	}
	for part := range strings.SplitSeq(headerVal, ",") {
		tag := strings.TrimSpace(part)
		if tag == "*" || tag == etag || strings.TrimPrefix(tag, "W/") == etag {
			return true
		}
	}
	return false
}
