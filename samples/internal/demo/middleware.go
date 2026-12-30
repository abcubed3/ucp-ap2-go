package demo

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"
)

const maxJSONBodyBytes = 1 << 20 // 1 MiB

// DefaultAllowedOrigins lists marketing sites allowed to embed or query the
// sample backends in addition to localhost / 127.0.0.1.
var DefaultAllowedOrigins = []string{
	"https://ap2.abcubed3.dev",
	"https://ucp.abcubed3.dev",
}

// ResolveListenAddr honors PORT when flagAddr is empty or equals defaultAddr,
// making the sample servers Cloud Run ready while keeping friendly local defaults.
func ResolveListenAddr(flagAddr, defaultAddr string) string {
	addr := strings.TrimSpace(flagAddr)
	if envPort := strings.TrimSpace(os.Getenv("PORT")); envPort != "" && (addr == "" || addr == defaultAddr) {
		if strings.HasPrefix(envPort, ":") {
			return envPort
		}
		return ":" + envPort
	}
	if addr == "" {
		return defaultAddr
	}
	return addr
}

// ParseAllowedOrigins splits a comma-separated origin list and merges it with
// DefaultAllowedOrigins.
func ParseAllowedOrigins(raw string) []string {
	out := slices.Clone(DefaultAllowedOrigins)
	for part := range strings.SplitSeq(raw, ",") {
		o := strings.TrimSpace(part)
		if o != "" && !slices.Contains(out, o) {
			out = append(out, o)
		}
	}
	return out
}

// WithCORS wraps next with origin-allowlisted CORS headers supporting
// https://ap2.abcubed3.dev, https://ucp.abcubed3.dev, any custom origins, and
// localhost/127.0.0.1 loopback origins for local development.
func WithCORS(allowedOrigins []string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		if origin != "" && isOriginAllowed(origin, allowedOrigins) {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Add("Vary", "Origin")
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Accept, Cache-Control")
		}
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func isOriginAllowed(origin string, allowed []string) bool {
	if slices.Contains(allowed, "*") || slices.Contains(allowed, origin) {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return false
	}
	host := u.Hostname()
	return host == "localhost" || host == "127.0.0.1" || host == "::1"
}

// NewHTTPServer builds an *http.Server with safe header read timeouts.
func NewHTTPServer(addr string, handler http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
	}
}

// WriteJSON serializes v as JSON with the given HTTP status code.
func WriteJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

// ReadJSON decodes up to 1 MiB of JSON from r.Body into dst.
func ReadJSON(r *http.Request, dst any) error {
	if r.Body == nil {
		return errors.New("empty request body")
	}
	limited := http.MaxBytesReader(nil, r.Body, maxJSONBodyBytes)
	dec := json.NewDecoder(limited)
	if err := dec.Decode(dst); err != nil && !errors.Is(err, io.EOF) {
		return fmt.Errorf("invalid JSON body: %w", err)
	}
	return nil
}

// FormatUSD formats integer cents as a human-readable USD string (e.g. "$145.00").
func FormatUSD(cents int64) string {
	neg := cents < 0
	if neg {
		cents = -cents
	}
	s := fmt.Sprintf("$%d.%02d", cents/100, cents%100)
	if neg {
		return "-" + s
	}
	return s
}
