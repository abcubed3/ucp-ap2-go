package telemetry

import (
	"context"
	"log/slog"
	"regexp"
	"strings"
	"unicode/utf8"
)

const (
	maxAP2LogMessageBytes  = 512
	maxAP2SanitizeScanBytes = 8192
)

var (
	ap2AuthHeaderPattern = regexp.MustCompile(`(?i)\b(Bearer|Basic)\s+[A-Za-z0-9\-._~+/]+=*`)
	ap2EmailPattern      = regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}`)
	ap2URLUserinfoRegexp = regexp.MustCompile(`(https?)://[^/\s@]+@`)
	ap2JWTPattern        = regexp.MustCompile(`eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_~.-]*`)
	ap2DigitSeqPattern   = regexp.MustCompile(`\b\d(?:[ -]?\d){12,18}\b`)
)

func hasPossibleSensitiveToken(s string) bool {
	digits := 0
	for i := range len(s) {
		c := s[i]
		switch c {
		case '@', ' ', '\t', '\r', '\n':
			return true
		case ':':
			if i+2 < len(s) && s[i+1] == '/' && s[i+2] == '/' {
				return true
			}
		case '0', '1', '2', '3', '4', '5', '6', '7', '8', '9':
			digits++
			if digits >= 13 {
				return true
			}
		}
	}
	return strings.Contains(s, "eyJ")
}

func isLuhnValid(s string) bool {
	var sum int
	var count int
	double := false
	for i := len(s) - 1; i >= 0; i-- {
		c := s[i]
		if c == ' ' || c == '-' {
			continue
		}
		if c < '0' || c > '9' {
			return false
		}
		d := int(c - '0')
		if double {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
		double = !double
		count++
	}
	return count >= 13 && count <= 19 && sum%10 == 0
}

func isPotentialTokenOrPANByte(b byte) bool {
	return (b >= '0' && b <= '9') ||
		(b >= 'a' && b <= 'z') ||
		(b >= 'A' && b <= 'Z') ||
		b == '-' || b == '_' || b == '.' || b == '@' ||
		b == '/' || b == '+' || b == '=' || b == ':' || b == ' '
}

func truncateRedactedLogMessage(s string, maxBytes int) (string, bool) {
	if len(s) <= maxBytes {
		return s, false
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	if lastOpen := strings.LastIndexByte(s[:cut], '['); lastOpen >= 0 && strings.IndexByte(s[lastOpen:cut], ']') < 0 {
		frag := s[lastOpen:cut]
		if isTruncatedRedactionMarker(frag) || strings.HasPrefix(frag, "[REDACTED") {
			cut = lastOpen
		}
	}
	return s[:cut], true
}

func isTruncatedRedactionMarker(frag string) bool {
	for _, marker := range [...]string{"[REDACTED]", "[REDACTED_JWT]", "[REDACTED_PAN]"} {
		if len(frag) <= len(marker) && marker[:len(frag)] == frag {
			return true
		}
	}
	return false
}

func sanitizeAP2LogMessage(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	if len(s) <= maxAP2LogMessageBytes && !hasPossibleSensitiveToken(s) {
		return s
	}
	truncated := false
	if len(s) > maxAP2SanitizeScanBytes {
		cut := maxAP2SanitizeScanBytes
		minCut := maxAP2SanitizeScanBytes - 64
		for cut > minCut && isPotentialTokenOrPANByte(s[cut-1]) {
			cut--
		}
		for cut > 0 && !utf8.RuneStart(s[cut]) {
			cut--
		}
		s = s[:cut]
		truncated = true
	}
	if hasPossibleSensitiveToken(s) {
		if strings.ContainsAny(s, "\r\n") {
			s = strings.ReplaceAll(s, "\r", " ")
			s = strings.ReplaceAll(s, "\n", " ")
		}
		if strings.Contains(s, " ") || strings.Contains(s, "\t") {
			s = ap2AuthHeaderPattern.ReplaceAllString(s, "$1 [REDACTED]")
		}
		if strings.Contains(s, "://") && strings.Contains(s, "@") {
			s = ap2URLUserinfoRegexp.ReplaceAllString(s, "$1://[REDACTED]@")
		}
		if strings.Contains(s, "@") {
			s = ap2EmailPattern.ReplaceAllString(s, "[REDACTED]")
		}
		if strings.Contains(s, "eyJ") {
			s = ap2JWTPattern.ReplaceAllString(s, "[REDACTED_JWT]")
		}
		s = ap2DigitSeqPattern.ReplaceAllStringFunc(s, func(m string) string {
			if isLuhnValid(m) {
				return "[REDACTED_PAN]"
			}
			return m
		})
	}
	var cutMore bool
	s, cutMore = truncateRedactedLogMessage(s, maxAP2LogMessageBytes)
	if truncated || cutMore {
		return s + "..."
	}
	return s
}

// SlogOption configures a [*SlogObserver].
type SlogOption func(*SlogObserver)

// WithSlogDebug enables verbose lifecycle metadata logging on a [*SlogObserver].
func WithSlogDebug(enabled bool) SlogOption {
	return func(o *SlogObserver) {
		o.debug = enabled
	}
}

// SlogObserver implements [Observer] and [RoleObserver] using Go standard
// library [log/slog]. Successful verifications and role operations log at Info,
// and failures log at Error.
type SlogObserver struct {
	logger *slog.Logger
	debug  bool
}

var (
	_ Observer     = (*SlogObserver)(nil)
	_ RoleObserver = (*SlogObserver)(nil)
)

// NewSlogObserver constructs a [*SlogObserver] backed by logger. If logger is
// nil, [slog.Default] is used.
func NewSlogObserver(logger *slog.Logger, opts ...SlogOption) *SlogObserver {
	if logger == nil {
		logger = slog.Default()
	}
	o := &SlogObserver{logger: logger}
	for _, opt := range opts {
		if opt != nil {
			opt(o)
		}
	}
	return o
}

func (o *SlogObserver) effectiveLogger() *slog.Logger {
	if o == nil || o.logger == nil {
		return nil
	}
	return o.logger
}

func (o *SlogObserver) verbose(ctx context.Context, l *slog.Logger) bool {
	return o.debug || l.Enabled(ctx, slog.LevelDebug)
}

// OnVerify implements [Observer].
func (o *SlogObserver) OnVerify(ctx context.Context, ev VerifyEvent) {
	l := o.effectiveLogger()
	if l == nil {
		return
	}
	level := slog.LevelInfo
	if ev.Err != nil || ev.Outcome == OutcomeFailure {
		level = slog.LevelError
	}
	if !l.Enabled(ctx, level) {
		return
	}
	var attrBuf [10]slog.Attr
	attrs := attrBuf[:0]
	attrs = append(attrs,
		slog.String("mode", sanitizeAP2LogMessage(ev.Mode)),
		slog.String("outcome", sanitizeAP2LogMessage(ev.Outcome)),
		slog.Int("chain_depth", ev.ChainDepth),
		slog.Duration("duration", ev.Duration),
	)
	if ev.VCT != "" {
		attrs = append(attrs, slog.String("vct", sanitizeAP2LogMessage(ev.VCT)))
	}
	if ev.ErrCode != "" {
		attrs = append(attrs, slog.String("err_code", sanitizeAP2LogMessage(ev.ErrCode)))
	}
	if ev.Err != nil {
		attrs = append(attrs, slog.String("error", sanitizeAP2LogMessage(ev.Err.Error())))
	}
	if o.verbose(ctx, l) {
		if ev.HashMode != "" {
			attrs = append(attrs, slog.String("hash_mode", sanitizeAP2LogMessage(ev.HashMode)))
		}
		if ev.SDAlg != "" {
			attrs = append(attrs, slog.String("sd_alg", sanitizeAP2LogMessage(ev.SDAlg)))
		}
		if ev.ReceiptStatus != "" {
			attrs = append(attrs, slog.String("receipt_status", sanitizeAP2LogMessage(ev.ReceiptStatus)))
		}
	}
	l.LogAttrs(ctx, level, "ap2.verify", attrs...)
}

// StartRoleOp implements [RoleObserver].
func (o *SlogObserver) StartRoleOp(ctx context.Context, role, op string) (context.Context, func(RoleEvent)) {
	return ctx, func(ev RoleEvent) {
		if ev.Role == "" {
			ev.Role = role
		}
		if ev.Operation == "" {
			ev.Operation = op
		}
		o.onRoleOp(ctx, ev)
	}
}

func (o *SlogObserver) onRoleOp(ctx context.Context, ev RoleEvent) {
	l := o.effectiveLogger()
	if l == nil {
		return
	}
	level := slog.LevelInfo
	if ev.Err != nil || ev.Outcome == OutcomeFailure {
		level = slog.LevelError
	}
	if !l.Enabled(ctx, level) {
		return
	}
	var attrBuf [11]slog.Attr
	attrs := attrBuf[:0]
	attrs = append(attrs,
		slog.String("role", sanitizeAP2LogMessage(ev.Role)),
		slog.String("operation", sanitizeAP2LogMessage(ev.Operation)),
		slog.String("outcome", sanitizeAP2LogMessage(ev.Outcome)),
		slog.Int("chain_depth", ev.ChainDepth),
		slog.Duration("duration", ev.Duration),
	)
	if ev.VCT != "" {
		attrs = append(attrs, slog.String("vct", sanitizeAP2LogMessage(ev.VCT)))
	}
	if ev.ErrCode != "" {
		attrs = append(attrs, slog.String("err_code", sanitizeAP2LogMessage(ev.ErrCode)))
	}
	if ev.Err != nil {
		attrs = append(attrs, slog.String("error", sanitizeAP2LogMessage(ev.Err.Error())))
	}
	if o.verbose(ctx, l) {
		if ev.HashMode != "" {
			attrs = append(attrs, slog.String("hash_mode", sanitizeAP2LogMessage(ev.HashMode)))
		}
		if ev.SDAlg != "" {
			attrs = append(attrs, slog.String("sd_alg", sanitizeAP2LogMessage(ev.SDAlg)))
		}
		if ev.ReceiptStatus != "" {
			attrs = append(attrs, slog.String("receipt_status", sanitizeAP2LogMessage(ev.ReceiptStatus)))
		}
	}
	l.LogAttrs(ctx, level, "ap2.role_op", attrs...)
}
