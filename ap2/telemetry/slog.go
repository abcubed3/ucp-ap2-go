package telemetry

import (
	"context"
	"log/slog"
	"regexp"
	"strings"
)

var (
	ap2AuthHeaderPattern = regexp.MustCompile(`(?i)\b(Bearer|Basic)\s+[A-Za-z0-9\-._~+/]+=*`)
	ap2EmailPattern      = regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}`)
	ap2URLUserinfoRegexp = regexp.MustCompile(`https?://[^/\s@]+@`)
)

func sanitizeAP2LogMessage(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	s = ap2AuthHeaderPattern.ReplaceAllString(s, "$1 [REDACTED]")
	s = ap2URLUserinfoRegexp.ReplaceAllString(s, "https://[REDACTED]@")
	s = ap2EmailPattern.ReplaceAllString(s, "[REDACTED]")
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
	attrs := make([]slog.Attr, 0, 10)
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
	attrs := make([]slog.Attr, 0, 11)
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
