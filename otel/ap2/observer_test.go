package ap2otel_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ap2.abcubed3.dev/mandate"
	ap2otel "ap2.abcubed3.dev/otel"
	"ap2.abcubed3.dev/receipt"
	ap2telemetry "ap2.abcubed3.dev/telemetry"
	"ap2.abcubed3.dev/vdc"
	"ap2.abcubed3.dev/verify"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/metric"
	metricnoop "go.opentelemetry.io/otel/metric/noop"
	"go.opentelemetry.io/otel/trace"
	tracenoop "go.opentelemetry.io/otel/trace/noop"
)

// --- API-only trace & metric spies (zero otel/sdk imports) ---

type recordedSpan struct {
	Name         string
	SpanContext  trace.SpanContext
	ParentSpanID trace.SpanID
	StartTime    time.Time
	EndTime      time.Time
	Ended        bool
	Attributes   map[attribute.Key]attribute.Value
	StatusCode   codes.Code
	StatusDesc   string
	Errors       []error
}

type spyTracerProvider struct {
	tracenoop.TracerProvider
	mu    sync.Mutex
	seq   atomic.Uint64
	spans []*recordedSpan
}

func (p *spyTracerProvider) Tracer(string, ...trace.TracerOption) trace.Tracer {
	return &spyTracer{tp: p}
}

func (p *spyTracerProvider) recorded() []*recordedSpan {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]*recordedSpan, len(p.spans))
	copy(out, p.spans)
	return out
}

type spyTracer struct {
	tracenoop.Tracer
	tp *spyTracerProvider
}

func (t *spyTracer) Start(ctx context.Context, name string, opts ...trace.SpanStartOption) (context.Context, trace.Span) {
	cfg := trace.NewSpanStartConfig(opts...)
	parentSC := trace.SpanContextFromContext(ctx)

	n := t.tp.seq.Add(1)
	var traceID trace.TraceID
	if !cfg.NewRoot() && parentSC.IsValid() {
		traceID = parentSC.TraceID()
	} else {
		traceID[0] = 0x0a
		traceID[15] = byte(n)
	}
	var spanID trace.SpanID
	spanID[0] = 0x0b
	spanID[7] = byte(n)

	sc := trace.NewSpanContext(trace.SpanContextConfig{
		TraceID:    traceID,
		SpanID:     spanID,
		TraceFlags: trace.FlagsSampled,
	})

	attrs := make(map[attribute.Key]attribute.Value, len(cfg.Attributes()))
	for _, kv := range cfg.Attributes() {
		attrs[kv.Key] = kv.Value
	}

	rec := &recordedSpan{
		Name:         name,
		SpanContext:  sc,
		ParentSpanID: parentSC.SpanID(),
		StartTime:    cfg.Timestamp(),
		Attributes:   attrs,
	}
	t.tp.mu.Lock()
	t.tp.spans = append(t.tp.spans, rec)
	t.tp.mu.Unlock()

	sp := &spySpan{tp: t.tp, rec: rec}
	return trace.ContextWithSpan(ctx, sp), sp
}

type spySpan struct {
	tracenoop.Span
	tp  *spyTracerProvider
	rec *recordedSpan
}

func (s *spySpan) SpanContext() trace.SpanContext { return s.rec.SpanContext }
func (s *spySpan) IsRecording() bool              { return !s.rec.Ended }
func (s *spySpan) TracerProvider() trace.TracerProvider {
	return s.tp
}

func (s *spySpan) SetAttributes(kv ...attribute.KeyValue) {
	s.tp.mu.Lock()
	defer s.tp.mu.Unlock()
	for _, a := range kv {
		s.rec.Attributes[a.Key] = a.Value
	}
}

func (s *spySpan) SetStatus(code codes.Code, desc string) {
	s.tp.mu.Lock()
	defer s.tp.mu.Unlock()
	s.rec.StatusCode = code
	s.rec.StatusDesc = desc
}

func (s *spySpan) RecordError(err error, _ ...trace.EventOption) {
	if err == nil {
		return
	}
	s.tp.mu.Lock()
	defer s.tp.mu.Unlock()
	s.rec.Errors = append(s.rec.Errors, err)
}

func (s *spySpan) End(opts ...trace.SpanEndOption) {
	cfg := trace.NewSpanEndConfig(opts...)
	s.tp.mu.Lock()
	defer s.tp.mu.Unlock()
	s.rec.EndTime = cfg.Timestamp()
	s.rec.Ended = true
}

type recordedInt64Point struct {
	Value int64
	Attrs attribute.Set
}

type recordedFloat64Point struct {
	Value float64
	Attrs attribute.Set
}

type spyMeterProvider struct {
	metricnoop.MeterProvider
	mu         sync.Mutex
	counters   map[string]*spyInt64Counter
	histograms map[string]*spyFloat64Histogram
}

func newSpyMeterProvider() *spyMeterProvider {
	return &spyMeterProvider{
		counters:   make(map[string]*spyInt64Counter),
		histograms: make(map[string]*spyFloat64Histogram),
	}
}

func (p *spyMeterProvider) Meter(string, ...metric.MeterOption) metric.Meter {
	return &spyMeter{mp: p}
}

type spyMeter struct {
	metricnoop.Meter
	mp *spyMeterProvider
}

func (m *spyMeter) Int64Counter(name string, opts ...metric.Int64CounterOption) (metric.Int64Counter, error) {
	cfg := metric.NewInt64CounterConfig(opts...)
	m.mp.mu.Lock()
	defer m.mp.mu.Unlock()
	c := &spyInt64Counter{name: name, unit: cfg.Unit(), mp: m.mp}
	m.mp.counters[name] = c
	return c, nil
}

func (m *spyMeter) Float64Histogram(name string, opts ...metric.Float64HistogramOption) (metric.Float64Histogram, error) {
	cfg := metric.NewFloat64HistogramConfig(opts...)
	m.mp.mu.Lock()
	defer m.mp.mu.Unlock()
	h := &spyFloat64Histogram{name: name, unit: cfg.Unit(), mp: m.mp}
	m.mp.histograms[name] = h
	return h, nil
}

type spyInt64Counter struct {
	metricnoop.Int64Counter
	name   string
	unit   string
	mp     *spyMeterProvider
	points []recordedInt64Point
}

func (c *spyInt64Counter) Add(_ context.Context, incr int64, opts ...metric.AddOption) {
	cfg := metric.NewAddConfig(opts)
	c.mp.mu.Lock()
	defer c.mp.mu.Unlock()
	c.points = append(c.points, recordedInt64Point{Value: incr, Attrs: cfg.Attributes()})
}

type spyFloat64Histogram struct {
	metricnoop.Float64Histogram
	name   string
	unit   string
	mp     *spyMeterProvider
	points []recordedFloat64Point
}

func (h *spyFloat64Histogram) Record(_ context.Context, val float64, opts ...metric.RecordOption) {
	cfg := metric.NewRecordConfig(opts)
	h.mp.mu.Lock()
	defer h.mp.mu.Unlock()
	h.points = append(h.points, recordedFloat64Point{Value: val, Attrs: cfg.Attributes()})
}

// --- Tests ---

func TestObserverStartVerifyActiveSpanParentingAndClock(t *testing.T) {
	t.Parallel()

	tp := &spyTracerProvider{}
	mp := newSpyMeterProvider()

	t0 := time.Unix(1750000100, 0).UTC()
	tick := 0
	obs := ap2otel.NewObserver(
		ap2otel.WithTracerProvider(tp),
		ap2otel.WithMeterProvider(mp),
		ap2otel.WithInstrumentationName("custom.ap2otel"),
		ap2otel.WithInstrumentationVersion("0.1.0"),
		ap2otel.WithClock(func() time.Time {
			ts := t0.Add(time.Duration(tick) * 35 * time.Millisecond)
			tick++
			return ts
		}),
	)

	// Start an outer parent span to verify active parent-child propagation.
	parentCtx, parentSpan := tp.Tracer("parent").Start(t.Context(), "http.server", trace.WithTimestamp(t0))

	verifyCtx, endVerify := ap2telemetry.StartVerify(parentCtx, obs, ap2telemetry.ModeAutonomous)

	// Active span in verifyCtx must be the newly started ap2.verify.chain span.
	activeSC := trace.SpanContextFromContext(verifyCtx)
	if !activeSC.IsValid() {
		t.Fatal("expected valid active SpanContext inside verifyCtx")
	}
	if activeSC.TraceID() != parentSpan.SpanContext().TraceID() {
		t.Fatalf("verify traceID = %s, want parent traceID %s", activeSC.TraceID(), parentSpan.SpanContext().TraceID())
	}
	if activeSC.SpanID() == parentSpan.SpanContext().SpanID() {
		t.Fatal("verify spanID should differ from parent spanID")
	}

	// Simulate a nested child span started inside verifyCtx.
	_, childSpan := tp.Tracer("child").Start(verifyCtx, "kms.verify", trace.WithTimestamp(t0.Add(10*time.Millisecond)))
	childSpan.End(trace.WithTimestamp(t0.Add(20 * time.Millisecond)))

	endVerify(ap2telemetry.VerifyEvent{
		Mode:    ap2telemetry.ModeAutonomous,
		Outcome: ap2telemetry.OutcomeSuccess,
	})
	// Calling endVerify twice must be a safe no-op.
	endVerify(ap2telemetry.VerifyEvent{Outcome: ap2telemetry.OutcomeFailure})

	parentSpan.End(trace.WithTimestamp(t0.Add(50 * time.Millisecond)))

	spans := tp.recorded()
	if len(spans) != 3 {
		t.Fatalf("recorded spans = %d, want 3", len(spans))
	}
	vSpan := spans[1]
	cSpan := spans[2]
	if vSpan.Name != ap2otel.SpanVerifyChain {
		t.Fatalf("verify span name = %q, want %q", vSpan.Name, ap2otel.SpanVerifyChain)
	}
	if vSpan.ParentSpanID != parentSpan.SpanContext().SpanID() {
		t.Fatalf("verify parentSpanID = %s, want %s", vSpan.ParentSpanID, parentSpan.SpanContext().SpanID())
	}
	if cSpan.ParentSpanID != vSpan.SpanContext.SpanID() {
		t.Fatalf("child parentSpanID = %s, want verify spanID %s", cSpan.ParentSpanID, vSpan.SpanContext.SpanID())
	}
	if !vSpan.StartTime.Equal(t0) || !vSpan.EndTime.Equal(t0.Add(35*time.Millisecond)) {
		t.Fatalf("verify span timestamps = [%v, %v], want [%v, %v]", vSpan.StartTime, vSpan.EndTime, t0, t0.Add(35*time.Millisecond))
	}
	if vSpan.StatusCode != codes.Ok {
		t.Fatalf("verify span status = %v, want Ok", vSpan.StatusCode)
	}

	totalCounter := mp.counters[ap2otel.MetricVerifyTotal]
	if totalCounter == nil || totalCounter.unit != "{verification}" {
		t.Fatalf("unexpected verify total counter: %+v", totalCounter)
	}
	if len(totalCounter.points) != 1 || totalCounter.points[0].Value != 1 {
		t.Fatalf("unexpected verify total points: %+v", totalCounter.points)
	}
	durHist := mp.histograms[ap2otel.MetricVerifyDuration]
	if durHist == nil || durHist.unit != "s" {
		t.Fatalf("unexpected verify duration histogram: %+v", durHist)
	}
	if len(durHist.points) != 1 || durHist.points[0].Value != 0.035 {
		t.Fatalf("unexpected verify duration points: %+v", durHist.points)
	}
	for _, set := range []attribute.Set{totalCounter.points[0].Attrs, durHist.points[0].Attrs} {
		if v, ok := set.Value("ap2.mode"); !ok || v.AsString() != ap2telemetry.ModeAutonomous {
			t.Fatalf("missing ap2.mode=autonomous: %v", set)
		}
		if v, ok := set.Value("ap2.outcome"); !ok || v.AsString() != ap2telemetry.OutcomeSuccess {
			t.Fatalf("missing ap2.outcome=success: %v", set)
		}
		if v, ok := set.Value("ap2.error_code"); !ok || v.AsString() != "" {
			t.Fatalf("missing empty ap2.error_code: %v", set)
		}
	}
}

func TestObserverBoundedErrorCodeAndVerifyDirectContext(t *testing.T) {
	t.Parallel()

	tp := &spyTracerProvider{}
	mp := newSpyMeterProvider()
	fixedNow := time.Unix(1750000200, 0).UTC()

	obs := ap2otel.NewObserver(
		ap2otel.WithTracerProvider(tp),
		ap2otel.WithMeterProvider(mp),
		ap2otel.WithClock(func() time.Time { return fixedNow }),
	)

	// 1. Untrusted / unbounded ErrCode must be bucketed to "other".
	_, endUnbounded := ap2telemetry.StartVerify(nil, obs, ap2telemetry.ModeDirect) //nolint:staticcheck // testing nil context fallback
	endUnbounded(ap2telemetry.VerifyEvent{
		Outcome:  ap2telemetry.OutcomeFailure,
		ErrCode:  "untrusted_user_secret_12345",
		Err:      errors.New("bad token"),
		Duration: 12 * time.Millisecond,
	})

	// 2. Empty ErrCode with typed verify error derives canonical bounded code.
	obs.OnVerify(t.Context(), ap2telemetry.VerifyEvent{
		Mode:     ap2telemetry.ModeAutonomous,
		Err:      verify.ErrBudgetExceeded,
		Duration: 8 * time.Millisecond,
	})

	// 3. Real verify.VerifyDirectContext integration under a parent span.
	userPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(): %v", err)
	}
	userJWK, err := vdc.JWKFromPublicKey(&userPriv.PublicKey)
	if err != nil {
		t.Fatalf("JWKFromPublicKey(): %v", err)
	}
	now := time.Unix(1750000000, 0)
	payload := []byte(`{"currency":"USD","id":"chk_1","totals":[{"amount":1500,"type":"total"}]}`)
	merchPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(merch): %v", err)
	}
	chkJWT, chkHash, err := vdc.SignCheckoutJWT(merchPriv, payload, vdc.CheckoutJWTConfig{KeyID: "merch-1"})
	if err != nil {
		t.Fatalf("SignCheckoutJWT(): %v", err)
	}
	cc, err := mandate.NewCheckoutMandateBuilder().
		CheckoutJWT(chkJWT).
		CheckoutHash(chkHash).
		IssuedAt(now.Unix()).
		ExpiresAt(now.Add(15 * time.Minute).Unix()).
		Build()
	if err != nil {
		t.Fatalf("Build(cc): %v", err)
	}
	ccToken, err := vdc.IssueDirectCheckoutMandate(userPriv, cc, vdc.MandateIssueOptions{
		KeyBinding: &vdc.KeyBindingOptions{
			HolderSigner: userPriv,
			Audience:     "merchant.example.com",
			Nonce:        "n_otel_1",
			IssuedAt:     now.Unix(),
		},
	})
	if err != nil {
		t.Fatalf("IssueDirectCheckoutMandate(): %v", err)
	}
	cp, err := mandate.NewPaymentMandateBuilder().
		TransactionID(chkHash).
		Payee(mandate.Merchant{ID: "merchant.example.com", Name: "Merchant"}).
		PaymentAmount(mandate.Amount{Amount: 1500, Currency: "USD"}).
		PaymentInstrument(mandate.PaymentInstrument{ID: "card_1", Type: "card"}).
		IssuedAt(now.Unix()).
		ExpiresAt(now.Add(15 * time.Minute).Unix()).
		Build()
	if err != nil {
		t.Fatalf("Build(cp): %v", err)
	}
	cpToken, err := vdc.IssueDirectPaymentMandate(userPriv, cp, vdc.MandateIssueOptions{
		KeyBinding: &vdc.KeyBindingOptions{
			HolderSigner: userPriv,
			Audience:     "merchant.example.com",
			Nonce:        "n_otel_1",
			IssuedAt:     now.Unix(),
		},
	})
	if err != nil {
		t.Fatalf("IssueDirectPaymentMandate(): %v", err)
	}
	_ = userJWK

	outerCtx, outerSpan := tp.Tracer("gateway").Start(t.Context(), "checkout.complete")
	if _, err := verify.VerifyDirectContext(outerCtx, verify.DirectV2Input{
		CheckoutMandateToken: ccToken,
		PaymentMandateToken:  cpToken,
	}, verify.ChainVerifyOptions{
		RootKey:           &userPriv.PublicKey,
		MerchantPublicKey: &merchPriv.PublicKey,
		CheckoutPayload:   payload,
		ExpectedAudience:  "merchant.example.com",
		ExpectedNonce:     "n_otel_1",
		Clock:             func() time.Time { return now.Add(time.Minute) },
		Observer:          obs,
	}); err != nil {
		t.Fatalf("VerifyDirectContext(): %v", err)
	}
	outerSpan.End()

	spans := tp.recorded()
	if len(spans) != 4 {
		t.Fatalf("recorded spans = %d, want 4", len(spans))
	}
	if spans[0].Attributes["ap2.error_code"].AsString() != "other" {
		t.Fatalf("unbounded error code = %q, want %q", spans[0].Attributes["ap2.error_code"].AsString(), "other")
	}
	if spans[0].StatusCode != codes.Error || len(spans[0].Errors) != 1 {
		t.Fatalf("expected error status and recorded error on span 0: %+v", spans[0])
	}
	if spans[1].Attributes["ap2.error_code"].AsString() != "budget_exceeded" {
		t.Fatalf("derived error code = %q, want %q", spans[1].Attributes["ap2.error_code"].AsString(), "budget_exceeded")
	}
	if !spans[1].StartTime.Equal(fixedNow.Add(-8*time.Millisecond)) || !spans[1].EndTime.Equal(fixedNow) {
		t.Fatalf("OnVerify timestamps = [%v, %v], want [%v, %v]", spans[1].StartTime, spans[1].EndTime, fixedNow.Add(-8*time.Millisecond), fixedNow)
	}
	if spans[3].ParentSpanID != outerSpan.SpanContext().SpanID() {
		t.Fatalf("VerifyDirectContext span parent = %s, want %s", spans[3].ParentSpanID, outerSpan.SpanContext().SpanID())
	}

	points := mp.counters[ap2otel.MetricVerifyTotal].points
	if len(points) != 3 {
		t.Fatalf("metric points = %d, want 3", len(points))
	}
	if v, _ := points[0].Attrs.Value("ap2.error_code"); v.AsString() != "other" {
		t.Fatalf("metric point 0 error_code = %q, want other", v.AsString())
	}
	if v, _ := points[1].Attrs.Value("ap2.error_code"); v.AsString() != "budget_exceeded" {
		t.Fatalf("metric point 1 error_code = %q, want budget_exceeded", v.AsString())
	}
	if v, _ := points[2].Attrs.Value("ap2.outcome"); v.AsString() != ap2telemetry.OutcomeSuccess {
		t.Fatalf("metric point 2 outcome = %q, want success", v.AsString())
	}
}

func ExampleNewObserver() {
	fixed := time.Unix(1750000000, 0).UTC()
	obs := ap2otel.NewObserver(
		ap2otel.WithTracerProvider(tracenoop.NewTracerProvider()),
		ap2otel.WithMeterProvider(metricnoop.NewMeterProvider()),
		ap2otel.WithClock(func() time.Time { return fixed }),
	)

	ctx, endVerify := ap2telemetry.StartVerify(context.Background(), obs, ap2telemetry.ModeDirect)
	endVerify(ap2telemetry.VerifyEvent{
		Mode:     ap2telemetry.ModeDirect,
		Outcome:  ap2telemetry.OutcomeSuccess,
		Duration: 10 * time.Millisecond,
	})

	fmt.Println(ctx != nil)
	// Output:
	// true
}

func TestAP2ObserverV02RoleSpansAndBoundedAttributes(t *testing.T) {
	t.Parallel()

	tp := &spyTracerProvider{}
	mp := newSpyMeterProvider()
	fixedNow := time.Unix(1750000100, 0).UTC()

	obs := ap2otel.NewObserver(
		ap2otel.WithTracerProvider(tp),
		ap2otel.WithMeterProvider(mp),
		ap2otel.WithClock(func() time.Time { return fixedNow }),
	)

	// 1. Adversarial open-set values collapse cleanly to bounded allowlist enums ("other").
	parentCtx, parentSpan := tp.Tracer("test").Start(t.Context(), "parent.op")
	roleCtx, endRole := ap2telemetry.StartRoleOp(parentCtx, obs, "unbounded_custom_role_abc", "custom_op_123")
	if trace.SpanContextFromContext(roleCtx).TraceID() != parentSpan.SpanContext().TraceID() {
		t.Fatal("StartRoleOp broke active trace propagation")
	}
	endRole(ap2telemetry.RoleEvent{
		Role:          "unbounded_custom_role_abc",
		Operation:     "custom_op_123",
		VCT:           "custom.vct.99",
		ChainDepth:    99,
		HashMode:      "weird_hash_mode",
		SDAlg:         "md5",
		ReceiptStatus: "Pending",
		Outcome:       "custom_outcome",
		ErrCode:       "raw_merchant_err_12345",
		Err:           errors.New("sensitive failure"),
		Duration:      12 * time.Millisecond,
	})

	// 2. Normative AP2 v0.2 role operation + bounded error enum.
	_, endDispute := ap2telemetry.StartRoleOp(parentCtx, obs, ap2telemetry.RoleDispute, "verify_dispute")
	endDispute(ap2telemetry.RoleEvent{
		Role:          ap2telemetry.RoleDispute,
		Operation:     "verify_dispute",
		VCT:           "mandate.payment.open.1",
		ChainDepth:    2,
		HashMode:      ap2telemetry.HashModeSDHash,
		SDAlg:         vdc.HashAlgSHA256,
		ReceiptStatus: "Success",
		Outcome:       ap2telemetry.OutcomeSuccess,
		ErrCode:       "",
		Duration:      5 * time.Millisecond,
	})

	// 3. Direct StartVerify with v0.2 fields.
	_, endVerify := ap2telemetry.StartVerify(parentCtx, obs, ap2telemetry.ModeAutonomous)
	endVerify(ap2telemetry.VerifyEvent{
		Mode:          ap2telemetry.ModeAutonomous,
		VCT:           mandate.VCTOpenPaymentMandate,
		ChainDepth:    3,
		HashMode:      ap2telemetry.HashModeIssuerJWTHash,
		SDAlg:         vdc.HashAlgSHA384,
		ReceiptStatus: "Error",
		Outcome:       ap2telemetry.OutcomeFailure,
		ErrCode:       "unresolved_constraint",
	})
	parentSpan.End()

	spans := tp.recorded()
	if len(spans) != 4 {
		t.Fatalf("recorded spans = %d, want 4", len(spans))
	}

	s0 := spans[1]
	if s0.Name != ap2otel.SpanRoleOperation {
		t.Fatalf("span[1].Name = %q, want %q", s0.Name, ap2otel.SpanRoleOperation)
	}
	if s0.Attributes["ap2.role"].AsString() != "other" ||
		s0.Attributes["ap2.operation"].AsString() != "other" ||
		s0.Attributes["ap2.vct"].AsString() != "other" ||
		s0.Attributes["ap2.hash_mode"].AsString() != "other" ||
		s0.Attributes["ap2.sd_alg"].AsString() != "other" ||
		s0.Attributes["ap2.receipt.status"].AsString() != "other" ||
		s0.Attributes["ap2.outcome"].AsString() != "other" ||
		s0.Attributes["ap2.error_code"].AsString() != "other" ||
		s0.Attributes["ap2.chain_depth"].AsInt64() != 10 {
		t.Fatalf("adversarial open-set attributes not bounded cleanly: %+v", s0.Attributes)
	}

	s1 := spans[2]
	if s1.Attributes["ap2.role"].AsString() != ap2telemetry.RoleDispute ||
		s1.Attributes["ap2.operation"].AsString() != "verify_dispute" ||
		s1.Attributes["ap2.vct"].AsString() != "mandate.payment.open.1" ||
		s1.Attributes["ap2.hash_mode"].AsString() != ap2telemetry.HashModeSDHash ||
		s1.Attributes["ap2.sd_alg"].AsString() != "sha-256" ||
		s1.Attributes["ap2.receipt.status"].AsString() != "Success" ||
		s1.Attributes["ap2.chain_depth"].AsInt64() != 2 {
		t.Fatalf("dispute role span attributes unexpected: %+v", s1.Attributes)
	}

	s2 := spans[3]
	if s2.Attributes["ap2.vct"].AsString() != mandate.VCTOpenPaymentMandate ||
		s2.Attributes["ap2.chain_depth"].AsInt64() != 3 ||
		s2.Attributes["ap2.hash_mode"].AsString() != ap2telemetry.HashModeIssuerJWTHash ||
		s2.Attributes["ap2.sd_alg"].AsString() != "sha-384" ||
		s2.Attributes["ap2.receipt.status"].AsString() != "Error" ||
		s2.Attributes["ap2.error_code"].AsString() != "unresolved_constraint" {
		t.Fatalf("verify span attributes unexpected: %+v", s2.Attributes)
	}

	roleCounter := mp.counters[ap2otel.MetricRoleOperations]
	if roleCounter == nil || len(roleCounter.points) != 2 {
		t.Fatalf("role counter points = %v, want 2", roleCounter)
	}
	if v, _ := roleCounter.points[0].Attrs.Value("ap2.role"); v.AsString() != "other" {
		t.Fatalf("role metric point[0] ap2.role = %q, want other", v.AsString())
	}
	if v, _ := roleCounter.points[1].Attrs.Value("ap2.role"); v.AsString() != ap2telemetry.RoleDispute {
		t.Fatalf("role metric point[1] ap2.role = %q, want %q", v.AsString(), ap2telemetry.RoleDispute)
	}
}

func TestAP2ObserverProcessorDeclineRoleSpanAndMetrics(t *testing.T) {
	t.Parallel()

	tp := &spyTracerProvider{}
	mp := newSpyMeterProvider()
	fixedNow := time.Unix(1750000300, 0).UTC()

	obs := ap2otel.NewObserver(
		ap2otel.WithTracerProvider(tp),
		ap2otel.WithMeterProvider(mp),
		ap2otel.WithClock(func() time.Time { return fixedNow }),
	)

	_, endRole := ap2telemetry.StartRoleOp(t.Context(), obs, ap2telemetry.RoleProcessor, "verify_and_settle_payment")
	endRole(ap2telemetry.RoleEvent{
		Role:          ap2telemetry.RoleProcessor,
		Operation:     "verify_and_settle_payment",
		VCT:           mandate.VCTPaymentMandate,
		ChainDepth:    1,
		HashMode:      ap2telemetry.HashModeSDHash,
		SDAlg:         vdc.HashAlgSHA256,
		ReceiptStatus: receipt.StatusError,
		Outcome:       ap2telemetry.OutcomeFailure,
		ErrCode:       receipt.ErrCodeInvalidCredential,
		Duration:      9 * time.Millisecond,
	})

	spans := tp.recorded()
	if len(spans) != 1 {
		t.Fatalf("recorded spans = %d, want 1", len(spans))
	}
	sp := spans[0]
	if sp.Name != ap2otel.SpanRoleOperation {
		t.Fatalf("span name = %q, want %q", sp.Name, ap2otel.SpanRoleOperation)
	}
	if sp.StatusCode != codes.Error {
		t.Fatalf("span status = %v, want %v", sp.StatusCode, codes.Error)
	}
	if got := sp.Attributes["ap2.outcome"].AsString(); got != ap2telemetry.OutcomeFailure {
		t.Fatalf("span ap2.outcome = %q, want %q", got, ap2telemetry.OutcomeFailure)
	}
	if got := sp.Attributes["ap2.receipt.status"].AsString(); got != receipt.StatusError {
		t.Fatalf("span ap2.receipt.status = %q, want %q", got, receipt.StatusError)
	}
	if got := sp.Attributes["ap2.error_code"].AsString(); got != receipt.ErrCodeInvalidCredential {
		t.Fatalf("span ap2.error_code = %q, want %q", got, receipt.ErrCodeInvalidCredential)
	}

	roleCounter := mp.counters[ap2otel.MetricRoleOperations]
	if roleCounter == nil || len(roleCounter.points) != 1 {
		t.Fatalf("role counter = %+v, want 1 point", roleCounter)
	}
	if v, ok := roleCounter.points[0].Attrs.Value("ap2.outcome"); !ok || v.AsString() != ap2telemetry.OutcomeFailure {
		t.Fatalf("counter ap2.outcome = %v (ok=%v), want %q", v, ok, ap2telemetry.OutcomeFailure)
	}
	if v, ok := roleCounter.points[0].Attrs.Value("ap2.receipt.status"); !ok || v.AsString() != receipt.StatusError {
		t.Fatalf("counter ap2.receipt.status = %v (ok=%v), want %q", v, ok, receipt.StatusError)
	}

	roleHist := mp.histograms[ap2otel.MetricRoleDuration]
	if roleHist == nil || len(roleHist.points) != 1 {
		t.Fatalf("role histogram = %+v, want 1 point", roleHist)
	}
	if v, ok := roleHist.points[0].Attrs.Value("ap2.outcome"); !ok || v.AsString() != ap2telemetry.OutcomeFailure {
		t.Fatalf("histogram ap2.outcome = %v (ok=%v), want %q", v, ok, ap2telemetry.OutcomeFailure)
	}
}
