package ap2bridge

import (
	"bytes"
	"cmp"
	"container/heap"
	"context"
	"crypto"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ap2/mandate"
	"github.com/abcubed3/ucp-ap2-go/ap2/receipt"
	"github.com/abcubed3/ucp-ap2-go/ap2/vdc"
	"github.com/abcubed3/ucp-ap2-go/ap2/verify"
	"github.com/abcubed3/ucp-ap2-go/ucp/negotiate"
	"github.com/abcubed3/ucp-ap2-go/ucp/payment"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	ucptelemetry "github.com/abcubed3/ucp-ap2-go/ucp/telemetry"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport"
)

var (
	// ErrAP2NotNegotiated indicates dev.ucp.common.payment.ap2_mandate is not active in CurrentSession.
	ErrAP2NotNegotiated = errors.New("ap2bridge: ap2_mandate extension is not active in negotiated session")
	// ErrReplayDetected indicates a mandate JTI or token digest was already redeemed.
	ErrReplayDetected = errors.New("ap2bridge: mandate replay detected")
	// ErrCumulativeBudgetExceeded indicates cumulative autonomous spending exceeds OpenPaymentMandate MaxAmount.
	ErrCumulativeBudgetExceeded = errors.New("ap2bridge: cumulative open mandate budget exceeded")
	// ErrCapacityExceeded indicates a RedemptionGuard table is full of unexpired
	// replay-protection or budget entries and refuses to evict active records.
	ErrCapacityExceeded = errors.New("ap2bridge: redemption guard capacity exceeded")
	// ErrLeaseExpired indicates a RedemptionLease expired or was already released before Commit.
	ErrLeaseExpired = errors.New("ap2bridge: redemption lease expired or released")
	// ErrMissingReceipt indicates a required CheckoutReceipt or PaymentReceipt is missing.
	ErrMissingReceipt = errors.New("ap2bridge: missing AP2 receipt")
	// ErrReceiptOrderMismatch indicates a receipt does not match the attached checkout or order.
	ErrReceiptOrderMismatch = errors.New("ap2bridge: receipt does not match checkout/order")
)

// RedemptionHook is an optional callback invoked by [VerifyCompletion] after
// cryptographic verification succeeds, allowing stateful callers to reject
// replayed JTIs or cumulative spending past an Open Mandate's MaxAmount.
type RedemptionHook func(ctx context.Context, summary *verify.VerifiedSummary) error

// RedemptionLease represents an exclusive two-phase redemption reservation
// acquired from [RedemptionStore.Reserve].
type RedemptionLease interface {
	Commit(ctx context.Context) error
	Release(ctx context.Context) error
}

// RedemptionStore coordinates atomic two-phase anti-replay and cumulative
// Open Mandate budget reservations across concurrent checkout completions.
type RedemptionStore interface {
	Reserve(ctx context.Context, tenantID string, summary *verify.VerifiedSummary, leaseTTL time.Duration) (RedemptionLease, error)
}

// CompletionInput configures [VerifyCompletion] for a UCP CompleteCheckout turn.
type CompletionInput struct {
	// PreviousSession and CurrentSession enforce UCP AP2 session locking via
	// negotiate.EnforceSessionLock. Once dev.ucp.common.payment.ap2_mandate is
	// locked in PreviousSession, CurrentSession cannot drop or downgrade it.
	// CurrentSession is required by default unless AllowUnnegotiatedSession is true.
	PreviousSession          *negotiate.NegotiatedSession
	CurrentSession           *negotiate.NegotiatedSession
	AllowUnnegotiatedSession bool

	// Checkout is the UCP checkout being completed. When CheckoutPayload is empty,
	// Checkout.WireJSON() (or json.Marshal(Checkout)) is canonicalized without "ap2".
	Checkout               *schema.Checkout
	CompleteRequest        *schema.CompleteCheckoutRequest
	CompleteRequestPayload []byte
	CheckoutPayload        []byte

	// ExpectedCheckoutDigest, ExpectedTotal, ExpectedCommitmentTotal,
	// PaymentTerms, and ExpectedSKUs enable fast-path completion verification
	// from bounded cached session state without re-fetching full checkout JSON
	// payloads.
	//
	// When PaymentTerms specifies a deposit or installment schedule,
	// ExpectedTotal binds the immediate authorized charge amount (due_now)
	// signed by ClosedPaymentMandate.Amount, while ExpectedCommitmentTotal
	// binds the full checkout total commitment so neither amount can drift
	// after signing or bypass Open Payment Mandate budgets.
	ExpectedCheckoutDigest  string
	ExpectedTotal           *mandate.Money
	ExpectedCommitmentTotal *mandate.Money
	PaymentTerms            *schema.PaymentTerms
	ExpectedSKUs            []string

	// AP2 optionally provides the parsed AP2CheckoutBlock directly. When nil,
	// VerifyCompletion extracts "ap2" from CompleteRequestPayload,
	// CompleteRequest.Extensions, CompleteRequest.PaymentData.Extensions,
	// Checkout, or CheckoutPayload.
	AP2 *AP2CheckoutBlock

	UserPublicKey      *vdc.JWK
	AgentPublicKey     *vdc.JWK
	ExpectedMerchantID string
	ExpectedAudience   string
	ExpectedNonce      string

	VerifyOptions    verify.VerifyOptions
	RecordRedemption RedemptionHook
	Telemetry        ucptelemetry.Hook
}

// VerifyCompletion enforces the UCP AP2 session security lock, verifies the
// Direct or Autonomous AP2 mandate chain against the checkout payload (or
// ExpectedCheckoutDigest + ExpectedTotal fast-path), emits [AP2BridgeEvent]
// telemetry via [ucptelemetry.StartAP2Bridge], and invokes any configured
// [RedemptionHook] only if cryptographic verification succeeds.
func VerifyCompletion(ctx context.Context, in CompletionInput) (summary *verify.VerifiedSummary, err error) {
	if ctx == nil {
		ctx = in.VerifyOptions.Context
	}
	if ctx == nil {
		ctx = context.Background()
	}

	clk := in.VerifyOptions.Clock
	if clk == nil {
		clk = time.Now
	}
	start := clk()
	spanCtx, endSpan := ucptelemetry.StartAP2Bridge(ctx, in.Telemetry, "verify_completion", "")
	mode := ""
	defer func() {
		ev := ucptelemetry.AP2BridgeEvent{
			Operation: "verify_completion",
			Mode:      mode,
			Outcome:   "success",
			Duration:  clk().Sub(start),
			Err:       err,
		}
		if err != nil {
			ev.Outcome = "failure"
			ev.ReasonCode = ap2BridgeReasonCode(err)
		}
		endSpan(ev)
	}()

	if err = negotiate.EnforceSessionLock(in.PreviousSession, in.CurrentSession); err != nil {
		return nil, err
	}
	if in.CurrentSession == nil {
		if !in.AllowUnnegotiatedSession {
			return nil, fmt.Errorf("%w: missing negotiated session", ErrAP2NotNegotiated)
		}
	} else if !in.CurrentSession.AP2Locked && !in.CurrentSession.HasCapability(ExtensionID) {
		return nil, fmt.Errorf("%w: %s", ErrAP2NotNegotiated, ExtensionID)
	}

	block, err := resolveCompletionAP2Block(in)
	if err != nil {
		return nil, err
	}
	if block.OpenCheckoutMandate != "" || block.OpenPaymentMandate != "" {
		mode = "autonomous"
	} else {
		mode = "direct"
	}

	canonPayload, err := resolveCompletionPayload(in)
	if err != nil {
		return nil, err
	}

	effectiveExpectedTotal, effectiveCommitment, effectiveTerms, err := resolveCompletionFinancials(in)
	if err != nil {
		return nil, err
	}

	vOpts := in.VerifyOptions
	vOpts.Context = spanCtx

	if mode == "autonomous" {
		summary, err = verify.VerifyAutonomousContext(spanCtx, verify.AutonomousInput{
			OpenCheckoutVDC:        block.OpenCheckoutMandate,
			OpenPaymentVDC:         block.OpenPaymentMandate,
			ClosedCheckoutVDC:      block.CheckoutMandate,
			ClosedPaymentVDC:       block.PaymentMandate,
			CheckoutPayload:        canonPayload,
			ExpectedCheckoutDigest: in.ExpectedCheckoutDigest,
			ExpectedTotal:          effectiveExpectedTotal,
			ExpectedSKUs:           in.ExpectedSKUs,
			UserPublicKey:          in.UserPublicKey,
			AgentPublicKey:         in.AgentPublicKey,
			ExpectedMerchantID:     in.ExpectedMerchantID,
			ExpectedAudience:       in.ExpectedAudience,
			ExpectedNonce:          in.ExpectedNonce,
		}, vOpts)
	} else {
		summary, err = verify.VerifyDirectContext(spanCtx, verify.DirectInput{
			ClosedCheckoutVDC:      block.CheckoutMandate,
			ClosedPaymentVDC:       block.PaymentMandate,
			CheckoutPayload:        canonPayload,
			ExpectedCheckoutDigest: in.ExpectedCheckoutDigest,
			ExpectedTotal:          effectiveExpectedTotal,
			UserPublicKey:          in.UserPublicKey,
			ExpectedMerchantID:     in.ExpectedMerchantID,
			ExpectedAudience:       in.ExpectedAudience,
			ExpectedNonce:          in.ExpectedNonce,
		}, vOpts)
	}
	if err != nil {
		return nil, err
	}

	if mode == "autonomous" && !summary.OpenPaymentMaxAmount.IsZero() && effectiveCommitment != nil {
		if effectiveCommitment.Currency != summary.OpenPaymentMaxAmount.Currency ||
			effectiveCommitment.AmountMinor > summary.OpenPaymentMaxAmount.AmountMinor {
			return nil, fmt.Errorf(
				"%w: full checkout commitment %d %s exceeds open payment max_amount %d %s",
				verify.ErrBudgetExceeded,
				effectiveCommitment.AmountMinor, effectiveCommitment.Currency,
				summary.OpenPaymentMaxAmount.AmountMinor, summary.OpenPaymentMaxAmount.Currency,
			)
		}
	}

	if err = verifyCompletionInstruments(in, summary, effectiveTerms); err != nil {
		return nil, err
	}

	if in.RecordRedemption != nil {
		if err = in.RecordRedemption(spanCtx, summary); err != nil {
			return nil, err
		}
	}
	return summary, nil
}

func resolveCompletionAP2Block(in CompletionInput) (*AP2CheckoutBlock, error) {
	if in.AP2 != nil {
		return in.AP2, nil
	}

	var candidates []*AP2CheckoutBlock
	if len(bytes.TrimSpace(in.CompleteRequestPayload)) > 0 {
		rawCandidates, err := extractRequestAP2BlocksFromJSON(in.CompleteRequestPayload)
		if err != nil {
			return nil, err
		}
		candidates = append(candidates, rawCandidates...)
	}
	if in.CompleteRequest != nil {
		if b, ok, err := decodeAP2FromExt(in.CompleteRequest.Extensions); err != nil {
			return nil, err
		} else if ok {
			candidates = append(candidates, b)
		}
		if in.CompleteRequest.PaymentData != nil {
			if b, ok, err := decodeAP2FromExt(in.CompleteRequest.PaymentData.Extensions); err != nil {
				return nil, err
			} else if ok {
				candidates = append(candidates, b)
			}
		}
		for i := range in.CompleteRequest.Instruments {
			if b, ok, err := decodeAP2FromExt(in.CompleteRequest.Instruments[i].Extensions); err != nil {
				return nil, err
			} else if ok {
				candidates = append(candidates, b)
			}
		}
		if in.CompleteRequest.Payment != nil {
			for i := range in.CompleteRequest.Payment.Instruments {
				if b, ok, err := decodeAP2FromExt(in.CompleteRequest.Payment.Instruments[i].Extensions); err != nil {
					return nil, err
				} else if ok {
					candidates = append(candidates, b)
				}
			}
		}
	}
	if in.Checkout != nil {
		if b, ok, err := ExtractAP2Block(in.Checkout); err != nil {
			return nil, err
		} else if ok {
			candidates = append(candidates, b)
		}
	}
	if len(bytes.TrimSpace(in.CheckoutPayload)) > 0 {
		if b, ok, err := ExtractAP2BlockFromJSON(in.CheckoutPayload); err != nil {
			return nil, err
		} else if ok {
			candidates = append(candidates, b)
		}
	}

	if len(candidates) == 0 {
		return nil, ErrMissingAP2Block
	}
	return mergeAP2Blocks(candidates), nil
}

func extractRequestAP2BlocksFromJSON(raw []byte) ([]*AP2CheckoutBlock, error) {
	top, err := schema.ParseTopLevelEnvelope(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidCheckoutJSON, err)
	}
	var out []*AP2CheckoutBlock
	if b, ok, err := ExtractAP2BlockFromJSON(raw); err != nil {
		return nil, err
	} else if ok {
		out = append(out, b)
	}
	if rawPD, ok := top["payment_data"]; ok && isObjectJSON(rawPD) {
		if b, ok, err := ExtractAP2BlockFromJSON(rawPD); err != nil {
			return nil, err
		} else if ok {
			out = append(out, b)
		}
	}
	if rawInsts, ok := top["instruments"]; ok && isNonNullJSON(rawInsts) {
		instBlocks, err := extractAP2BlocksFromInstrumentArray(rawInsts)
		if err != nil {
			return nil, err
		}
		out = append(out, instBlocks...)
	}
	if rawPay, ok := top["payment"]; ok && isObjectJSON(rawPay) {
		if payTop, err := schema.ParseTopLevelEnvelope(rawPay); err == nil {
			if rawInsts, has := payTop["instruments"]; has && isNonNullJSON(rawInsts) {
				instBlocks, err := extractAP2BlocksFromInstrumentArray(rawInsts)
				if err != nil {
					return nil, err
				}
				out = append(out, instBlocks...)
			}
		}
	}
	return out, nil
}

func extractAP2BlocksFromInstrumentArray(raw json.RawMessage) ([]*AP2CheckoutBlock, error) {
	var arr []json.RawMessage
	if err := json.Unmarshal(raw, &arr); err != nil {
		return nil, nil
	}
	var out []*AP2CheckoutBlock
	for _, elem := range arr {
		if !isObjectJSON(elem) {
			continue
		}
		if b, ok, err := ExtractAP2BlockFromJSON(elem); err != nil {
			return nil, err
		} else if ok {
			out = append(out, b)
		}
	}
	return out, nil
}

func mergeAP2Blocks(candidates []*AP2CheckoutBlock) *AP2CheckoutBlock {
	merged := *candidates[0]
	for _, c := range candidates[1:] {
		merged.MerchantAuthorization = cmp.Or(merged.MerchantAuthorization, c.MerchantAuthorization)
		merged.CheckoutMandate = cmp.Or(merged.CheckoutMandate, c.CheckoutMandate)
		merged.PaymentMandate = cmp.Or(merged.PaymentMandate, c.PaymentMandate)
		merged.OpenCheckoutMandate = cmp.Or(merged.OpenCheckoutMandate, c.OpenCheckoutMandate)
		merged.OpenPaymentMandate = cmp.Or(merged.OpenPaymentMandate, c.OpenPaymentMandate)
		merged.CheckoutReceipt = cmp.Or(merged.CheckoutReceipt, c.CheckoutReceipt)
		merged.PaymentReceipt = cmp.Or(merged.PaymentReceipt, c.PaymentReceipt)
	}
	return &merged
}

func resolveCompletionPayload(in CompletionInput) ([]byte, error) {
	if len(in.CheckoutPayload) > 0 {
		return CanonicalCheckoutWithoutAP2(in.CheckoutPayload)
	}
	if in.Checkout != nil {
		raw := in.Checkout.WireJSON()
		if len(raw) == 0 {
			var err error
			raw, err = json.Marshal(in.Checkout)
			if err != nil {
				return nil, fmt.Errorf("marshaling checkout: %w", err)
			}
		}
		return CanonicalCheckoutWithoutAP2(raw)
	}
	if (in.ExpectedCheckoutDigest != "" && in.ExpectedTotal != nil) || in.VerifyOptions.AllowMissingCheckoutPayload {
		return nil, nil
	}
	return nil, fmt.Errorf("%w: checkout, checkout payload, or expected checkout digest/total is required", verify.ErrMissingCheckoutBinding)
}

func decodeAP2FromExt(ext map[string]json.RawMessage) (*AP2CheckoutBlock, bool, error) {
	var block AP2CheckoutBlock
	ok, err := schema.DecodeExtension(ext, AP2BlockKey, &block)
	if err != nil || !ok {
		return nil, ok, err
	}
	return &block, true, nil
}

// DefaultMaxRedemptions is the default bounded entry capacity per tracking
// table in [RedemptionGuard].
const DefaultMaxRedemptions = 16384

// DefaultRedemptionTTL is the fallback retention window applied to redemption
// records when a VerifiedSummary carries no mandate expiration timestamp.
const DefaultRedemptionTTL = 24 * time.Hour

const (
	defaultRedemptionLeaseTTL = 30 * time.Second
	redemptionClockSkewMargin = 5 * time.Minute
)

type redemptionKey struct {
	tenantID string
	id       string
}

type pendingSpend struct {
	amount    int64
	expiresAt time.Time
}

type openBudgetLedger struct {
	currency     string
	committed    int64
	committedExp time.Time
	pending      map[uint64]pendingSpend
}

func (l openBudgetLedger) maxExpiry() time.Time {
	var latest time.Time
	if l.committed > 0 {
		latest = l.committedExp
	}
	for _, p := range l.pending {
		if latest.IsZero() || p.expiresAt.After(latest) {
			latest = p.expiresAt
		}
	}
	return latest
}

type ttlEntry[V any] struct {
	key       redemptionKey
	val       V
	expiresAt time.Time
	leaseID   uint64
	heapIndex int
}

type ttlHeap[V any] []*ttlEntry[V]

func (h ttlHeap[V]) Len() int { return len(h) }

func (h ttlHeap[V]) Less(i, j int) bool {
	if h[i].expiresAt.IsZero() {
		return false
	}
	if h[j].expiresAt.IsZero() {
		return true
	}
	return h[i].expiresAt.Before(h[j].expiresAt)
}

func (h ttlHeap[V]) Swap(i, j int) {
	h[i], h[j] = h[j], h[i]
	h[i].heapIndex = i
	h[j].heapIndex = j
}

func (h *ttlHeap[V]) Push(x any) {
	ent := x.(*ttlEntry[V])
	ent.heapIndex = len(*h)
	*h = append(*h, ent)
}

func (h *ttlHeap[V]) Pop() any {
	old := *h
	n := len(old)
	ent := old[n-1]
	old[n-1] = nil
	ent.heapIndex = -1
	*h = old[:n-1]
	return ent
}

type ttlTable[V any] struct {
	items map[redemptionKey]*ttlEntry[V]
	heap  ttlHeap[V]
}

func (t *ttlTable[V]) get(key redemptionKey, now time.Time) (V, time.Time, bool) {
	if t.items == nil {
		var zero V
		return zero, time.Time{}, false
	}
	ent, ok := t.items[key]
	if !ok {
		var zero V
		return zero, time.Time{}, false
	}
	if !ent.expiresAt.IsZero() && !now.Before(ent.expiresAt) {
		t.removeEntry(ent)
		var zero V
		return zero, time.Time{}, false
	}
	return ent.val, ent.expiresAt, true
}

func (t *ttlTable[V]) has(key redemptionKey, now time.Time) bool {
	_, _, ok := t.get(key, now)
	return ok
}

func (t *ttlTable[V]) purgeExpired(now time.Time) {
	for len(t.heap) > 0 {
		top := t.heap[0]
		if top.expiresAt.IsZero() || now.Before(top.expiresAt) {
			break
		}
		t.removeEntry(top)
	}
}

func (t *ttlTable[V]) canPut(key redemptionKey, limit int, now time.Time) bool {
	if t.items == nil {
		return limit > 0
	}
	if _, _, exists := t.get(key, now); exists {
		return true
	}
	if len(t.items) < limit {
		return true
	}
	t.purgeExpired(now)
	return len(t.items) < limit
}

func (t *ttlTable[V]) put(key redemptionKey, val V, expiresAt time.Time, leaseID uint64) {
	if t.items == nil {
		t.items = make(map[redemptionKey]*ttlEntry[V])
	}
	if ent, ok := t.items[key]; ok {
		ent.val = val
		ent.expiresAt = expiresAt
		ent.leaseID = leaseID
		if ent.heapIndex >= 0 {
			heap.Fix(&t.heap, ent.heapIndex)
		}
		return
	}
	ent := &ttlEntry[V]{
		key:       key,
		val:       val,
		expiresAt: expiresAt,
		leaseID:   leaseID,
		heapIndex: -1,
	}
	t.items[key] = ent
	heap.Push(&t.heap, ent)
}

func (t *ttlTable[V]) del(key redemptionKey) {
	if t.items == nil {
		return
	}
	if ent, ok := t.items[key]; ok {
		t.removeEntry(ent)
	}
}

func (t *ttlTable[V]) delIfLease(key redemptionKey, leaseID uint64) {
	if t.items == nil {
		return
	}
	if ent, ok := t.items[key]; ok && ent.leaseID == leaseID {
		t.removeEntry(ent)
	}
}

func (t *ttlTable[V]) removeEntry(ent *ttlEntry[V]) {
	delete(t.items, ent.key)
	if ent.heapIndex >= 0 {
		heap.Remove(&t.heap, ent.heapIndex)
	}
}

type leaseExpiryHeap []*RedemptionReservation

func (h leaseExpiryHeap) Len() int { return len(h) }

func (h leaseExpiryHeap) Less(i, j int) bool {
	if h[i].leaseExp.IsZero() {
		return false
	}
	if h[j].leaseExp.IsZero() {
		return true
	}
	return h[i].leaseExp.Before(h[j].leaseExp)
}

func (h leaseExpiryHeap) Swap(i, j int) {
	h[i], h[j] = h[j], h[i]
	h[i].heapIndex = i
	h[j].heapIndex = j
}

func (h *leaseExpiryHeap) Push(x any) {
	r := x.(*RedemptionReservation)
	r.heapIndex = len(*h)
	*h = append(*h, r)
}

func (h *leaseExpiryHeap) Pop() any {
	old := *h
	n := len(old)
	r := old[n-1]
	old[n-1] = nil
	r.heapIndex = -1
	*h = old[:n-1]
	return r
}

type mandatePairTable struct {
	checkout ttlTable[struct{}]
	payment  ttlTable[struct{}]
}

// RedemptionOption configures a [RedemptionGuard].
type RedemptionOption func(*RedemptionGuard)

// WithMaxRedemptions bounds the maximum number of active (unexpired) entries
// retained per table in a [RedemptionGuard]. When a table reaches this limit
// with unexpired records, new redemptions fail closed with [ErrCapacityExceeded]
// rather than evicting active replay-protection or budget entries.
// Non-positive values fall back to [DefaultMaxRedemptions].
func WithMaxRedemptions(n int) RedemptionOption {
	return func(g *RedemptionGuard) {
		if n > 0 {
			g.maxEntries = n
		}
	}
}

// WithClock overrides the clock used by [RedemptionGuard] to expire stale records.
func WithClock(clock func() time.Time) RedemptionOption {
	return func(g *RedemptionGuard) {
		if clock != nil {
			g.clock = clock
		}
	}
}

// WithDefaultTTL overrides the fallback retention TTL used when a verified
// mandate summary does not carry an expiration timestamp.
func WithDefaultTTL(d time.Duration) RedemptionOption {
	return func(g *RedemptionGuard) {
		if d > 0 {
			g.defaultTTL = d
		}
	}
}

// RedemptionGuard is a thread-safe, TTL-bounded, fail-closed in-memory
// [RedemptionStore] enforcing closed-mandate JTI/digest replay protection and
// cumulative Open Payment Mandate spend accounting across concurrent redemptions.
// Active records are tracked in O(1)-peek / O(log N)-evict expiry min-heaps;
// unexpired records are never evicted before their mandate or lease expiry, and
// full tables fail closed with [ErrCapacityExceeded]. Its zero value is ready
// for immediate use.
type RedemptionGuard struct {
	mu          sync.Mutex
	maxEntries  int
	clock       func() time.Time
	defaultTTL  time.Duration
	nextLeaseID uint64
	seenJTIs    mandatePairTable
	seenDigests mandatePairTable
	openSpent   ttlTable[openBudgetLedger]
	leaseHeap   leaseExpiryHeap
}

var (
	_ RedemptionStore = (*RedemptionGuard)(nil)
	_ RedemptionLease = (*RedemptionReservation)(nil)
)

// NewRedemptionGuard returns an initialized [RedemptionGuard] configured with opts.
func NewRedemptionGuard(opts ...RedemptionOption) *RedemptionGuard {
	g := &RedemptionGuard{
		maxEntries: DefaultMaxRedemptions,
		clock:      time.Now,
		defaultTTL: DefaultRedemptionTTL,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(g)
		}
	}
	return g
}

// NewRedemptionGuardWithLimit returns a [RedemptionGuard] bounded to maxEntries
// (or [DefaultMaxRedemptions] when maxEntries <= 0).
func NewRedemptionGuardWithLimit(maxEntries int) *RedemptionGuard {
	return NewRedemptionGuard(WithMaxRedemptions(maxEntries))
}

func (g *RedemptionGuard) limit() int {
	if g.maxEntries > 0 {
		return g.maxEntries
	}
	return DefaultMaxRedemptions
}

func (g *RedemptionGuard) now() time.Time {
	if g.clock != nil {
		return g.clock().UTC()
	}
	return time.Now().UTC()
}

func (g *RedemptionGuard) ttl() time.Duration {
	if g.defaultTTL > 0 {
		return g.defaultTTL
	}
	return DefaultRedemptionTTL
}

func entryExpiry(exp time.Time, now time.Time, defaultTTL time.Duration) time.Time {
	if !exp.IsZero() {
		withMargin := exp.UTC().Add(redemptionClockSkewMargin)
		if withMargin.After(now) {
			return withMargin
		}
	}
	return now.Add(defaultTTL)
}

func maxTime(a, b time.Time) time.Time {
	if a.IsZero() {
		return b
	}
	if b.IsZero() || a.After(b) {
		return a
	}
	return b
}

// RedemptionReservation represents an in-flight two-phase reservation acquired
// from [RedemptionGuard.Reserve] and implements [RedemptionLease]. Call
// [RedemptionReservation.Commit] once downstream settlement/completion succeeds,
// or [RedemptionReservation.Release] (typically via defer) to roll back the
// JTI, digest, and budget spend on failure.
type RedemptionReservation struct {
	guard     *RedemptionGuard
	leaseID   uint64
	tenantID  string
	committed bool
	released  bool
	expired   bool
	ccJTI     string
	cpJTI     string
	chkHash   string
	payHash   string
	openKey   string
	trackOpen bool
	delta     int64
	leaseExp  time.Time
	ccRawExp  time.Time
	cpRawExp  time.Time
	opRawExp  time.Time
	heapIndex int
}

// Commit finalizes the reservation, promoting replay and spend locks to their
// mandate retention expiry so subsequent calls to [Release] are no-ops.
func (r *RedemptionReservation) Commit(ctx context.Context) error {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	if r == nil || r.guard == nil {
		return nil
	}

	g := r.guard
	g.mu.Lock()
	defer g.mu.Unlock()

	if r.committed {
		return nil
	}
	if r.released {
		return fmt.Errorf("%w: reservation already released", ErrLeaseExpired)
	}
	now := g.now()
	if r.expired || (!r.leaseExp.IsZero() && !now.Before(r.leaseExp)) {
		g.cleanupUncommittedLocked(r, now, true)
		return fmt.Errorf("%w: redemption lease expired before commit", ErrLeaseExpired)
	}

	r.committed = true
	if r.heapIndex >= 0 {
		heap.Remove(&g.leaseHeap, r.heapIndex)
	}

	defaultTTL := g.ttl()
	ccExp := entryExpiry(r.ccRawExp, now, defaultTTL)
	cpExp := entryExpiry(r.cpRawExp, now, defaultTTL)
	opExp := entryExpiry(r.opRawExp, now, defaultTTL)

	if r.ccJTI != "" {
		g.seenJTIs.checkout.put(redemptionKey{tenantID: r.tenantID, id: r.ccJTI}, struct{}{}, ccExp, 0)
	}
	if r.cpJTI != "" {
		g.seenJTIs.payment.put(redemptionKey{tenantID: r.tenantID, id: r.cpJTI}, struct{}{}, cpExp, 0)
	}
	if r.chkHash != "" {
		g.seenDigests.checkout.put(redemptionKey{tenantID: r.tenantID, id: r.chkHash}, struct{}{}, ccExp, 0)
	}
	if r.payHash != "" {
		g.seenDigests.payment.put(redemptionKey{tenantID: r.tenantID, id: r.payHash}, struct{}{}, cpExp, 0)
	}
	if r.trackOpen && r.openKey != "" {
		oKey := redemptionKey{tenantID: r.tenantID, id: r.openKey}
		cur, _, _ := g.openSpent.get(oKey, now)
		if cur.pending != nil {
			delete(cur.pending, r.leaseID)
		}
		cur.committed += r.delta
		cur.committedExp = maxTime(cur.committedExp, opExp)
		g.openSpent.put(oKey, cur, cur.maxExpiry(), 0)
	}
	return nil
}

// Release rolls back an uncommitted reservation, freeing its JTI/digest entries
// and returning its reserved spend to the Open Mandate budget. It is safe to
// call multiple times or after [Commit] (in which case it is a no-op).
func (r *RedemptionReservation) Release(ctx context.Context) error {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	if r == nil || r.guard == nil {
		return nil
	}

	g := r.guard
	g.mu.Lock()
	defer g.mu.Unlock()

	if r.committed || r.released {
		return nil
	}
	r.released = true
	g.cleanupUncommittedLocked(r, g.now(), false)
	return nil
}

func (g *RedemptionGuard) cleanupUncommittedLocked(r *RedemptionReservation, now time.Time, expired bool) {
	if expired {
		r.expired = true
	}
	if r.heapIndex >= 0 {
		heap.Remove(&g.leaseHeap, r.heapIndex)
	}
	if r.ccJTI != "" {
		g.seenJTIs.checkout.delIfLease(redemptionKey{tenantID: r.tenantID, id: r.ccJTI}, r.leaseID)
	}
	if r.cpJTI != "" {
		g.seenJTIs.payment.delIfLease(redemptionKey{tenantID: r.tenantID, id: r.cpJTI}, r.leaseID)
	}
	if r.chkHash != "" {
		g.seenDigests.checkout.delIfLease(redemptionKey{tenantID: r.tenantID, id: r.chkHash}, r.leaseID)
	}
	if r.payHash != "" {
		g.seenDigests.payment.delIfLease(redemptionKey{tenantID: r.tenantID, id: r.payHash}, r.leaseID)
	}
	if r.trackOpen && r.openKey != "" {
		oKey := redemptionKey{tenantID: r.tenantID, id: r.openKey}
		if cur, _, ok := g.openSpent.get(oKey, now); ok {
			if cur.pending != nil {
				delete(cur.pending, r.leaseID)
			}
			if cur.committed <= 0 && len(cur.pending) == 0 {
				g.openSpent.del(oKey)
			} else {
				g.openSpent.put(oKey, cur, cur.maxExpiry(), 0)
			}
		}
	}
}

func (g *RedemptionGuard) purgeExpiredLocked(now time.Time) {
	for len(g.leaseHeap) > 0 {
		top := g.leaseHeap[0]
		if top.leaseExp.IsZero() || now.Before(top.leaseExp) {
			break
		}
		g.cleanupUncommittedLocked(top, now, true)
	}
	g.seenJTIs.checkout.purgeExpired(now)
	g.seenJTIs.payment.purgeExpired(now)
	g.seenDigests.checkout.purgeExpired(now)
	g.seenDigests.payment.purgeExpired(now)
	g.openSpent.purgeExpired(now)
}

// Reserve atomically checks for closed-mandate replay, cumulative Open Mandate
// budget exhaustion, and active table capacity within tenantID, reserving the
// redemption until either [RedemptionLease.Commit], [RedemptionLease.Release],
// or leaseTTL expiration.
func (g *RedemptionGuard) Reserve(ctx context.Context, tenantID string, summary *verify.VerifiedSummary, leaseTTL time.Duration) (RedemptionLease, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	if summary == nil {
		return nil, fmt.Errorf("%w: nil verified summary", ErrReplayDetected)
	}

	g.mu.Lock()
	defer g.mu.Unlock()

	now := g.now()
	limit := g.limit()
	defaultTTL := g.ttl()
	g.purgeExpiredLocked(now)

	ccKey := redemptionKey{tenantID: tenantID, id: summary.ClosedCheckoutJTI}
	cpKey := redemptionKey{tenantID: tenantID, id: summary.ClosedPaymentJTI}
	chkHashKey := redemptionKey{tenantID: tenantID, id: summary.CheckoutMandateHash}
	payHashKey := redemptionKey{tenantID: tenantID, id: summary.PaymentMandateHash}

	if summary.ClosedCheckoutJTI != "" && g.seenJTIs.checkout.has(ccKey, now) {
		return nil, fmt.Errorf("%w: duplicate closed checkout jti %q", ErrReplayDetected, summary.ClosedCheckoutJTI)
	}
	if summary.ClosedPaymentJTI != "" && g.seenJTIs.payment.has(cpKey, now) {
		return nil, fmt.Errorf("%w: duplicate closed payment jti %q", ErrReplayDetected, summary.ClosedPaymentJTI)
	}
	if summary.CheckoutMandateHash != "" && g.seenDigests.checkout.has(chkHashKey, now) {
		return nil, fmt.Errorf("%w: duplicate checkout mandate digest", ErrReplayDetected)
	}
	if summary.PaymentMandateHash != "" && g.seenDigests.payment.has(payHashKey, now) {
		return nil, fmt.Errorf("%w: duplicate payment mandate digest", ErrReplayDetected)
	}

	openKey := cmp.Or(summary.OpenPaymentIssuerHash, summary.OpenPaymentJTI, summary.OpenPaymentMandateID)
	oKey := redemptionKey{tenantID: tenantID, id: openKey}

	var curLedger openBudgetLedger
	var trackOpen bool
	if openKey != "" && summary.OpenPaymentMaxAmount.AmountMinor > 0 {
		trackOpen = true
		curLedger, _, _ = g.openSpent.get(oKey, now)
		if curLedger.committedExp.IsZero() || !now.Before(curLedger.committedExp) {
			if curLedger.committed > 0 && !curLedger.committedExp.IsZero() {
				curLedger.committed = 0
				curLedger.committedExp = time.Time{}
			}
		}
		var pendingTotal int64
		for id, p := range curLedger.pending {
			if !p.expiresAt.IsZero() && !now.Before(p.expiresAt) {
				delete(curLedger.pending, id)
				continue
			}
			pendingTotal += p.amount
		}
		activeSpent := curLedger.committed + pendingTotal
		if activeSpent == 0 && len(curLedger.pending) == 0 {
			curLedger.currency = ""
		}

		if curLedger.currency != "" && curLedger.currency != summary.Amount.Currency {
			return nil, fmt.Errorf("%w: currency mismatch %q vs %q", ErrCumulativeBudgetExceeded, summary.Amount.Currency, curLedger.currency)
		}
		if summary.OpenPaymentMaxAmount.Currency != "" && summary.Amount.Currency != summary.OpenPaymentMaxAmount.Currency {
			return nil, fmt.Errorf("%w: payment currency %q != max_amount currency %q", ErrCumulativeBudgetExceeded, summary.Amount.Currency, summary.OpenPaymentMaxAmount.Currency)
		}
		if summary.Amount.AmountMinor < 0 || activeSpent > math.MaxInt64-summary.Amount.AmountMinor {
			return nil, fmt.Errorf("%w: invalid cumulative amount", ErrCumulativeBudgetExceeded)
		}
		total := activeSpent + summary.Amount.AmountMinor
		if total > summary.OpenPaymentMaxAmount.AmountMinor {
			return nil, fmt.Errorf(
				"%w: cumulative spend %d %s exceeds open mandate cap %d %s",
				ErrCumulativeBudgetExceeded,
				total, summary.Amount.Currency,
				summary.OpenPaymentMaxAmount.AmountMinor, summary.OpenPaymentMaxAmount.Currency,
			)
		}
	}

	// Verify capacity across all tables before mutating any state (fail closed,
	// never evicting unexpired replay-protection or budget entries).
	if summary.ClosedCheckoutJTI != "" && !g.seenJTIs.checkout.canPut(ccKey, limit, now) {
		return nil, fmt.Errorf("%w: closed checkout jti table full (%d active)", ErrCapacityExceeded, limit)
	}
	if summary.ClosedPaymentJTI != "" && !g.seenJTIs.payment.canPut(cpKey, limit, now) {
		return nil, fmt.Errorf("%w: closed payment jti table full (%d active)", ErrCapacityExceeded, limit)
	}
	if summary.CheckoutMandateHash != "" && !g.seenDigests.checkout.canPut(chkHashKey, limit, now) {
		return nil, fmt.Errorf("%w: checkout digest table full (%d active)", ErrCapacityExceeded, limit)
	}
	if summary.PaymentMandateHash != "" && !g.seenDigests.payment.canPut(payHashKey, limit, now) {
		return nil, fmt.Errorf("%w: payment digest table full (%d active)", ErrCapacityExceeded, limit)
	}
	if trackOpen && !g.openSpent.canPut(oKey, limit, now) {
		return nil, fmt.Errorf("%w: open mandate budget table full (%d active)", ErrCapacityExceeded, limit)
	}

	g.nextLeaseID++
	leaseID := g.nextLeaseID

	var leaseExp time.Time
	if leaseTTL > 0 {
		leaseExp = now.Add(leaseTTL)
	} else {
		leaseExp = now.Add(defaultTTL)
	}

	if summary.ClosedCheckoutJTI != "" {
		g.seenJTIs.checkout.put(ccKey, struct{}{}, leaseExp, leaseID)
	}
	if summary.ClosedPaymentJTI != "" {
		g.seenJTIs.payment.put(cpKey, struct{}{}, leaseExp, leaseID)
	}
	if summary.CheckoutMandateHash != "" {
		g.seenDigests.checkout.put(chkHashKey, struct{}{}, leaseExp, leaseID)
	}
	if summary.PaymentMandateHash != "" {
		g.seenDigests.payment.put(payHashKey, struct{}{}, leaseExp, leaseID)
	}
	if trackOpen {
		if curLedger.pending == nil {
			curLedger.pending = make(map[uint64]pendingSpend, 1)
		}
		curLedger.currency = cmp.Or(curLedger.currency, summary.Amount.Currency)
		curLedger.pending[leaseID] = pendingSpend{
			amount:    summary.Amount.AmountMinor,
			expiresAt: leaseExp,
		}
		g.openSpent.put(oKey, curLedger, curLedger.maxExpiry(), 0)
	}

	res := &RedemptionReservation{
		guard:     g,
		leaseID:   leaseID,
		tenantID:  tenantID,
		ccJTI:     summary.ClosedCheckoutJTI,
		cpJTI:     summary.ClosedPaymentJTI,
		chkHash:   summary.CheckoutMandateHash,
		payHash:   summary.PaymentMandateHash,
		openKey:   openKey,
		trackOpen: trackOpen,
		delta:     summary.Amount.AmountMinor,
		leaseExp:  leaseExp,
		ccRawExp:  summary.ClosedCheckoutExpiresAt,
		cpRawExp:  summary.ClosedPaymentExpiresAt,
		opRawExp:  summary.OpenPaymentExpiresAt,
		heapIndex: -1,
	}
	heap.Push(&g.leaseHeap, res)
	return res, nil
}

// RecordRedemption implements [RedemptionHook], atomically checking for closed
// mandate replay and cumulative budget exhaustion before committing the spend.
func (g *RedemptionGuard) RecordRedemption(ctx context.Context, summary *verify.VerifiedSummary) error {
	res, err := g.Reserve(ctx, "", summary, g.ttl())
	if err != nil {
		return err
	}
	return res.Commit(ctx)
}

// AttachReceipts binds signed AP2 CheckoutReceipt and PaymentReceipt JWS tokens
// into the "ap2" extension block of checkout and/or order (preserving existing
// AP2 fields such as merchant_authorization and mandate tokens).
func AttachReceipts(checkout *schema.Checkout, order *schema.Order, checkoutReceiptJWS, paymentReceiptJWS string) error {
	if checkout == nil && order == nil {
		return fmt.Errorf("%w: checkout or order is required", ErrMissingReceipt)
	}
	if checkoutReceiptJWS == "" && paymentReceiptJWS == "" {
		return fmt.Errorf("%w: at least one signed receipt JWS is required", ErrMissingReceipt)
	}

	if checkout != nil {
		if err := attachReceiptsToCheckout(checkout, checkoutReceiptJWS, paymentReceiptJWS); err != nil {
			return err
		}
		if checkout.Order != nil && checkout.Order != order {
			if err := attachReceiptsToOrder(checkout.Order, checkoutReceiptJWS, paymentReceiptJWS); err != nil {
				return err
			}
		}
	}
	if order != nil {
		if err := attachReceiptsToOrder(order, checkoutReceiptJWS, paymentReceiptJWS); err != nil {
			return err
		}
	}
	return nil
}

// AttachReceiptsRaw splices signed AP2 CheckoutReceipt and PaymentReceipt JWS
// tokens into the top-level "ap2" extension object of rawCheckout and, when
// top-level "order" is a JSON object, into nested "order.ap2" as well, while
// preserving existing AP2 fields and untouched JSON bytes.
func AttachReceiptsRaw(rawCheckout []byte, checkoutReceiptJWS, paymentReceiptJWS string) ([]byte, error) {
	if len(bytes.TrimSpace(rawCheckout)) == 0 {
		return nil, fmt.Errorf("%w: empty checkout JSON", ErrInvalidCheckoutJSON)
	}
	if checkoutReceiptJWS == "" && paymentReceiptJWS == "" {
		return nil, fmt.Errorf("%w: at least one signed receipt JWS is required", ErrMissingReceipt)
	}

	top, err := schema.ParseTopLevelEnvelope(rawCheckout)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidCheckoutJSON, err)
	}

	topBlockBytes, err := mergeReceiptsIntoRawAP2(rawCheckout, checkoutReceiptJWS, paymentReceiptJWS)
	if err != nil {
		return nil, err
	}
	updates := map[string]json.RawMessage{
		AP2BlockKey: topBlockBytes,
	}

	if rawOrder, hasOrder := top["order"]; hasOrder && isObjectJSON(rawOrder) {
		orderBlockBytes, err := mergeReceiptsIntoRawAP2(rawOrder, checkoutReceiptJWS, paymentReceiptJWS)
		if err != nil {
			return nil, err
		}
		updatedOrder, err := schema.SpliceTopLevelFields(rawOrder, map[string]json.RawMessage{
			AP2BlockKey: orderBlockBytes,
		})
		if err != nil {
			return nil, fmt.Errorf("splicing order ap2 receipts: %w", err)
		}
		updates["order"] = updatedOrder
	}

	updated, err := schema.SpliceTopLevelFields(rawCheckout, updates)
	if err != nil {
		return nil, fmt.Errorf("splicing checkout ap2 receipts: %w", err)
	}
	return updated, nil
}

func mergeReceiptsIntoRawAP2(rawObj []byte, checkoutReceiptJWS, paymentReceiptJWS string) (json.RawMessage, error) {
	var block AP2CheckoutBlock
	if existing, ok, err := ExtractAP2BlockFromJSON(rawObj); err != nil {
		return nil, err
	} else if ok {
		block = *existing
	}
	if checkoutReceiptJWS != "" {
		block.CheckoutReceipt = checkoutReceiptJWS
	}
	if paymentReceiptJWS != "" {
		block.PaymentReceipt = paymentReceiptJWS
	}
	blockBytes, err := json.Marshal(block)
	if err != nil {
		return nil, fmt.Errorf("encoding ap2 block: %w", err)
	}
	return blockBytes, nil
}

func attachReceiptsToCheckout(checkout *schema.Checkout, checkoutReceiptJWS, paymentReceiptJWS string) error {
	var block AP2CheckoutBlock
	if existing, ok, err := ExtractAP2Block(checkout); err != nil {
		return err
	} else if ok {
		block = *existing
	}
	if checkoutReceiptJWS != "" {
		block.CheckoutReceipt = checkoutReceiptJWS
	}
	if paymentReceiptJWS != "" {
		block.PaymentReceipt = paymentReceiptJWS
	}
	if err := schema.EncodeExtension(&checkout.Extensions, AP2BlockKey, block); err != nil {
		return err
	}
	if raw := checkout.WireJSON(); len(raw) > 0 {
		updated, err := updateRawJSONAP2(raw, block)
		if err != nil {
			return err
		}
		checkout.SetWireJSON(updated)
	}
	return nil
}

func attachReceiptsToOrder(order *schema.Order, checkoutReceiptJWS, paymentReceiptJWS string) error {
	var block AP2CheckoutBlock
	if existing, ok, err := decodeAP2FromExt(order.Extensions); err != nil {
		return err
	} else if ok {
		block = *existing
	}
	if checkoutReceiptJWS != "" {
		block.CheckoutReceipt = checkoutReceiptJWS
	}
	if paymentReceiptJWS != "" {
		block.PaymentReceipt = paymentReceiptJWS
	}
	return schema.EncodeExtension(&order.Extensions, AP2BlockKey, block)
}

func updateRawJSONAP2(raw []byte, block AP2CheckoutBlock) ([]byte, error) {
	blockBytes, err := json.Marshal(block)
	if err != nil {
		return nil, fmt.Errorf("encoding ap2 block: %w", err)
	}
	updated, err := schema.SpliceTopLevelFields(raw, map[string]json.RawMessage{
		AP2BlockKey: blockBytes,
	})
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidCheckoutJSON, err)
	}
	return updated, nil
}

// VerifyReceiptsInput configures [VerifyReceipts] and [VerifyReceiptsRaw].
type VerifyReceiptsInput struct {
	Checkout *schema.Checkout
	Order    *schema.Order
	AP2      *AP2CheckoutBlock

	MerchantPublicKey  crypto.PublicKey
	ProcessorPublicKey crypto.PublicKey

	// ExpectedCheckoutMandateHash and ExpectedPaymentMandateHash validate the
	// mandate bindings inside CheckoutReceipt and PaymentReceipt. When empty,
	// VerifyReceipts derives them from AP2.CheckoutMandate and AP2.PaymentMandate
	// if available.
	ExpectedCheckoutMandateHash string
	ExpectedPaymentMandateHash  string
}

// VerifiedReceipts holds the validated CheckoutReceipt, PaymentReceipt, and the
// SHA-256 base64url digest of the CheckoutReceipt JWS linking them.
type VerifiedReceipts struct {
	Checkout            *receipt.CheckoutReceipt
	Payment             *receipt.PaymentReceipt
	CheckoutReceiptHash string
}

// VerifyReceipts extracts and cryptographically verifies the signed AP2
// CheckoutReceipt and PaymentReceipt attached to a completed checkout or order.
func VerifyReceipts(in VerifyReceiptsInput) (*VerifiedReceipts, error) {
	block, err := resolveReceiptsBlock(in)
	if err != nil {
		return nil, err
	}
	if block.CheckoutReceipt == "" {
		return nil, fmt.Errorf("%w: checkout_receipt is empty", ErrMissingReceipt)
	}
	if block.PaymentReceipt == "" {
		return nil, fmt.Errorf("%w: payment_receipt is empty", ErrMissingReceipt)
	}

	expectedChkHash := in.ExpectedCheckoutMandateHash
	if expectedChkHash == "" && block.CheckoutMandate != "" {
		expectedChkHash = vdc.DigestToken(block.CheckoutMandate)
	}
	expectedPayHash := in.ExpectedPaymentMandateHash
	if expectedPayHash == "" && block.PaymentMandate != "" {
		expectedPayHash = vdc.DigestToken(block.PaymentMandate)
	}

	chkRec, err := receipt.VerifyCheckoutReceipt(in.MerchantPublicKey, block.CheckoutReceipt, expectedChkHash)
	if err != nil {
		return nil, err
	}
	chkReceiptHash := receipt.DigestReceipt(block.CheckoutReceipt)

	payRec, err := receipt.VerifyPaymentReceipt(in.ProcessorPublicKey, block.PaymentReceipt, expectedPayHash, chkReceiptHash)
	if err != nil {
		return nil, err
	}

	if err := validateReceiptConsistency(in, chkRec, payRec); err != nil {
		return nil, err
	}

	return &VerifiedReceipts{
		Checkout:            chkRec,
		Payment:             payRec,
		CheckoutReceiptHash: chkReceiptHash,
	}, nil
}

// VerifyReceiptsRaw extracts and verifies the signed AP2 CheckoutReceipt and
// PaymentReceipt attached to rawCheckout (and any nested "order" JSON object),
// enforcing cross-field consistency without requiring callers to decode the full
// checkout struct beforehand.
func VerifyReceiptsRaw(ctx context.Context, rawCheckout []byte, in VerifyReceiptsInput) (*VerifiedReceipts, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	if len(bytes.TrimSpace(rawCheckout)) == 0 {
		return nil, fmt.Errorf("%w: empty checkout JSON", ErrInvalidCheckoutJSON)
	}

	top, err := schema.ParseTopLevelEnvelope(rawCheckout)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidCheckoutJSON, err)
	}

	var chk schema.Checkout
	if err := json.Unmarshal(rawCheckout, &chk); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidCheckoutJSON, err)
	}

	if in.Checkout == nil {
		in.Checkout = &chk
	}
	if in.AP2 == nil {
		var blocks []*AP2CheckoutBlock
		if b, ok, err := ExtractAP2BlockFromJSON(rawCheckout); err != nil {
			return nil, err
		} else if ok {
			blocks = append(blocks, b)
		}
		if rawOrder, ok := top["order"]; ok && isObjectJSON(rawOrder) {
			if b, ok, err := ExtractAP2BlockFromJSON(rawOrder); err != nil {
				return nil, err
			} else if ok {
				blocks = append(blocks, b)
			}
		}
		if len(blocks) > 0 {
			merged, err := mergeReceiptBlocks(blocks)
			if err != nil {
				return nil, err
			}
			in.AP2 = merged
		}
	}

	return VerifyReceipts(in)
}

func resolveReceiptsBlock(in VerifyReceiptsInput) (*AP2CheckoutBlock, error) {
	if in.AP2 != nil {
		return in.AP2, nil
	}

	var blocks []*AP2CheckoutBlock
	if in.Checkout != nil {
		if b, ok, err := ExtractAP2Block(in.Checkout); err != nil {
			return nil, err
		} else if ok {
			blocks = append(blocks, b)
		}
		if in.Checkout.Order != nil {
			if b, ok, err := decodeAP2FromExt(in.Checkout.Order.Extensions); err != nil {
				return nil, err
			} else if ok {
				blocks = append(blocks, b)
			}
		}
	}
	if in.Order != nil {
		if b, ok, err := decodeAP2FromExt(in.Order.Extensions); err != nil {
			return nil, err
		} else if ok {
			blocks = append(blocks, b)
		}
	}

	if len(blocks) == 0 {
		return nil, ErrMissingAP2Block
	}
	return mergeReceiptBlocks(blocks)
}

func mergeReceiptBlocks(blocks []*AP2CheckoutBlock) (*AP2CheckoutBlock, error) {
	merged := *blocks[0]
	for _, b := range blocks[1:] {
		if merged.CheckoutReceipt != "" && b.CheckoutReceipt != "" && merged.CheckoutReceipt != b.CheckoutReceipt {
			return nil, fmt.Errorf("%w: checkout and order carry different checkout_receipt tokens", ErrReceiptOrderMismatch)
		}
		if merged.PaymentReceipt != "" && b.PaymentReceipt != "" && merged.PaymentReceipt != b.PaymentReceipt {
			return nil, fmt.Errorf("%w: checkout and order carry different payment_receipt tokens", ErrReceiptOrderMismatch)
		}
		merged.CheckoutReceipt = cmp.Or(merged.CheckoutReceipt, b.CheckoutReceipt)
		merged.PaymentReceipt = cmp.Or(merged.PaymentReceipt, b.PaymentReceipt)
		merged.CheckoutMandate = cmp.Or(merged.CheckoutMandate, b.CheckoutMandate)
		merged.PaymentMandate = cmp.Or(merged.PaymentMandate, b.PaymentMandate)
	}
	return &merged, nil
}

func validateReceiptConsistency(in VerifyReceiptsInput, chkRec *receipt.CheckoutReceipt, payRec *receipt.PaymentReceipt) error {
	if chkRec.Total.Currency != payRec.Amount.Currency {
		return fmt.Errorf("%w: checkout receipt currency %q != payment receipt currency %q", ErrReceiptOrderMismatch, chkRec.Total.Currency, payRec.Amount.Currency)
	}
	if chkRec.Total.AmountMinor != payRec.Amount.AmountMinor {
		return fmt.Errorf("%w: checkout receipt amount %d != payment receipt amount %d", ErrReceiptOrderMismatch, chkRec.Total.AmountMinor, payRec.Amount.AmountMinor)
	}

	ord := in.Order
	if ord == nil && in.Checkout != nil {
		ord = in.Checkout.Order
	}
	if ord != nil && ord.ID != "" && chkRec.OrderID != ord.ID {
		return fmt.Errorf("%w: checkout receipt order_id %q != order id %q", ErrReceiptOrderMismatch, chkRec.OrderID, ord.ID)
	}
	if in.Checkout != nil && in.Checkout.OrderID != "" && chkRec.OrderID != in.Checkout.OrderID {
		return fmt.Errorf("%w: checkout receipt order_id %q != checkout.order_id %q", ErrReceiptOrderMismatch, chkRec.OrderID, in.Checkout.OrderID)
	}

	if ord != nil {
		if ord.Currency != "" && chkRec.Total.Currency != ord.Currency {
			return fmt.Errorf("%w: checkout receipt currency %q != order currency %q", ErrReceiptOrderMismatch, chkRec.Total.Currency, ord.Currency)
		}
		if err := validateReceiptAmountAgainstTotals("order", chkRec.Total.AmountMinor, ord.Totals, paymentTermsFromBlock(ord.Payment), ord.Currency); err != nil {
			return err
		}
	}

	if in.Checkout != nil {
		if in.Checkout.Currency != "" && chkRec.Total.Currency != in.Checkout.Currency {
			return fmt.Errorf("%w: checkout receipt currency %q != checkout currency %q", ErrReceiptOrderMismatch, chkRec.Total.Currency, in.Checkout.Currency)
		}
		if ord == nil {
			if err := validateReceiptAmountAgainstTotals("checkout", chkRec.Total.AmountMinor, in.Checkout.Totals, paymentTermsFromBlock(in.Checkout.Payment), in.Checkout.Currency); err != nil {
				return err
			}
		}
	}

	return nil
}

func validateReceiptAmountAgainstTotals(label string, receiptAmt int64, totals []schema.Total, terms *schema.PaymentTerms, currency string) error {
	totalAmt, ok := findTotalEntry(totals)
	if !ok {
		return nil
	}
	if receiptAmt == totalAmt {
		return nil
	}
	if terms != nil {
		if res, err := payment.ResolvePaymentTerms(totals, terms, currency); err == nil && receiptAmt == res.AuthorizedAmount {
			return nil
		}
	}
	return fmt.Errorf("%w: checkout receipt amount %d != %s total %d", ErrReceiptOrderMismatch, receiptAmt, label, totalAmt)
}

func paymentTermsFromBlock(pb *schema.PaymentBlock) *schema.PaymentTerms {
	if pb == nil {
		return nil
	}
	return pb.Terms
}

func findTotalEntry(totals []schema.Total) (int64, bool) {
	for _, t := range totals {
		if t.Type == "total" {
			return t.Amount, true
		}
	}
	return 0, false
}

// MapVerificationError maps AP2 bridge, verification, and session-lock errors
// into [*transport.StatusError] values with the appropriate HTTP status code
// while preserving sentinel unwrapping via errors.Is.
func MapVerificationError(err error) error {
	if err == nil {
		return nil
	}
	var stErr *transport.StatusError
	if errors.As(err, &stErr) && stErr.StatusCode > 0 {
		return err
	}

	code := ap2BridgeReasonCode(err)
	switch {
	case errors.Is(err, ErrCapacityExceeded):
		return transport.NewStatusError(http.StatusServiceUnavailable, code, err.Error(), err)
	case errors.Is(err, ErrReplayDetected),
		errors.Is(err, ErrLeaseExpired),
		errors.Is(err, negotiate.ErrAP2SessionLockViolation),
		errors.Is(err, negotiate.ErrAP2SessionStateUnknown):
		return transport.NewStatusError(http.StatusConflict, code, err.Error(), err)
	case errors.Is(err, ErrCumulativeBudgetExceeded),
		errors.Is(err, payment.ErrInvalidSplitAllocation):
		return transport.NewStatusError(http.StatusUnprocessableEntity, code, err.Error(), err)
	case errors.Is(err, ErrAP2NotNegotiated),
		errors.Is(err, ErrMissingAP2Block),
		errors.Is(err, ErrMissingMerchantAuthorization),
		errors.Is(err, ErrInvalidCheckoutJSON),
		errors.Is(err, ErrDuplicateJSONKey),
		errors.Is(err, ErrMissingReceipt),
		errors.Is(err, ErrReceiptOrderMismatch),
		errors.Is(err, payment.ErrRawPANDetected),
		errors.Is(err, payment.ErrInvalidCredential),
		errors.Is(err, payment.ErrInvalidAuthAction):
		return transport.NewStatusError(http.StatusBadRequest, code, err.Error(), err)
	case errors.Is(err, ErrKeyNotFound):
		return transport.NewStatusError(http.StatusUnauthorized, code, err.Error(), err)
	default:
		status := transport.HTTPStatusForError(err)
		return transport.NewStatusError(status, code, err.Error(), err)
	}
}

func ap2BridgeReasonCode(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, ErrReplayDetected):
		return "replay_detected"
	case errors.Is(err, ErrCumulativeBudgetExceeded):
		return "cumulative_budget_exceeded"
	case errors.Is(err, ErrCapacityExceeded):
		return "capacity_exceeded"
	case errors.Is(err, ErrLeaseExpired):
		return "lease_expired"
	case errors.Is(err, negotiate.ErrAP2SessionLockViolation):
		return "session_lock_violation"
	case errors.Is(err, negotiate.ErrAP2SessionStateUnknown):
		return "session_state_unknown"
	case errors.Is(err, ErrAP2NotNegotiated):
		return "ap2_not_negotiated"
	case errors.Is(err, ErrMissingAP2Block):
		return "missing_mandate"
	case errors.Is(err, ErrInvalidCheckoutJSON),
		errors.Is(err, ErrDuplicateJSONKey),
		errors.Is(err, ErrMissingMerchantAuthorization),
		errors.Is(err, ErrMissingReceipt),
		errors.Is(err, ErrReceiptOrderMismatch),
		errors.Is(err, mandate.ErrInvalidMandate):
		return "invalid_mandate"
	case errors.Is(err, payment.ErrInvalidSplitAllocation):
		return "payment_binding_mismatch"
	case errors.Is(err, payment.ErrRawPANDetected),
		errors.Is(err, payment.ErrInvalidCredential),
		errors.Is(err, payment.ErrInvalidAuthAction):
		return "invalid_payment"
	default:
		return verify.ErrorCode(err)
	}
}

// CheckoutMiddlewareConfig configures [WrapCheckoutService] and [WrapEnvelopeHandler].
type CheckoutMiddlewareConfig struct {
	MerchantSigner        crypto.Signer
	MerchantKeyID         string
	ExpectedMerchantID    string
	ExpectedAudience      string
	TenantID              string
	ResolveTrustAnchors   func(ctx context.Context, meta transport.RequestMeta) (userKey, agentKey *vdc.JWK, err error)
	IssueReceipts         func(ctx context.Context, rawCompletedCheckout []byte, summary *verify.VerifiedSummary) (checkoutReceiptJWS, paymentReceiptJWS string, err error)
	RedemptionStore       RedemptionStore
	CheckoutSessionStore  transport.CheckoutSessionStore
	CheckoutStateResolver transport.CheckoutStateResolver
	LeaseTTL              time.Duration
	VerifyOptions         verify.VerifyOptions
	Telemetry             ucptelemetry.Hook
}

type middlewareState struct {
	cfg          CheckoutMiddlewareConfig
	cachedSigner *vdc.CachedPublicKeySigner
}

func newMiddlewareState(cfg CheckoutMiddlewareConfig) (*middlewareState, error) {
	var cached *vdc.CachedPublicKeySigner
	if cfg.MerchantSigner != nil {
		var err error
		cached, err = vdc.NewCachedPublicKeySigner(cfg.MerchantSigner)
		if err != nil {
			return nil, err
		}
	}
	if cfg.RedemptionStore == nil {
		cfg.RedemptionStore = NewRedemptionGuard()
	}
	if cfg.CheckoutSessionStore == nil {
		cfg.CheckoutSessionStore = transport.NewMemoryCheckoutSessionStore(0, 0, cfg.VerifyOptions.Clock)
	}
	if cfg.LeaseTTL <= 0 {
		cfg.LeaseTTL = defaultRedemptionLeaseTTL
	}
	cfg.Telemetry = ucptelemetry.Safe(cfg.Telemetry)
	return &middlewareState{
		cfg:          cfg,
		cachedSigner: cached,
	}, nil
}

func (m *middlewareState) tenantID() string {
	return cmp.Or(m.cfg.TenantID, m.cfg.ExpectedMerchantID)
}

func (m *middlewareState) lookupSession(ctx context.Context, checkoutID string) (transport.CheckoutSessionRecord, bool, error) {
	if checkoutID == "" {
		return transport.CheckoutSessionRecord{}, false, nil
	}
	candidates := m.sessionKeys(checkoutID)
	if m.cfg.CheckoutSessionStore != nil {
		for _, key := range candidates {
			rec, found, err := m.cfg.CheckoutSessionStore.Get(ctx, key)
			if err != nil {
				return transport.CheckoutSessionRecord{}, false, err
			}
			if found {
				return rec, true, nil
			}
		}
	}
	if call, ok := transport.CallFromContext(ctx); ok && call.CheckoutSession != nil {
		if call.ResourceID == "" || call.ResourceID == checkoutID {
			return *call.CheckoutSession, true, nil
		}
	}
	if m.cfg.CheckoutStateResolver != nil {
		for _, key := range candidates {
			rec, found, err := m.cfg.CheckoutStateResolver(ctx, key)
			if err != nil {
				return transport.CheckoutSessionRecord{}, false, err
			}
			if found {
				if m.cfg.CheckoutSessionStore != nil {
					if err := m.cfg.CheckoutSessionStore.UpsertAndLock(ctx, key, rec); err != nil {
						return transport.CheckoutSessionRecord{}, false, err
					}
				}
				return rec, true, nil
			}
		}
	}
	return transport.CheckoutSessionRecord{}, false, nil
}

func previousSessionFromRecord(rec transport.CheckoutSessionRecord, found bool) *negotiate.NegotiatedSession {
	if !found {
		return nil
	}
	prev := rec.Session
	if rec.AP2Locked {
		if prev == nil {
			return &negotiate.NegotiatedSession{AP2Locked: true}
		}
		if !prev.AP2Locked {
			cp := *prev
			cp.AP2Locked = true
			return &cp
		}
	}
	return prev
}

type sessionSaveMeta struct {
	digest           string
	totalAmount      int64
	authorizedAmount int64
	paymentTerms     *schema.PaymentTerms
	hasTotalAmount   bool
	hasPaymentTerms  bool
	lineItemSKUs     []string
	hasLineItemSKUs  bool
}

func (m *middlewareState) saveSession(ctx context.Context, checkoutID string, raw []byte, status string, currency string, expiresAtStr string, session *negotiate.NegotiatedSession, meta sessionSaveMeta) error {
	if checkoutID == "" || m.cfg.CheckoutSessionStore == nil {
		return nil
	}
	if status == "completed" || status == "canceled" {
		return nil
	}
	digest := meta.digest
	if digest == "" {
		var err error
		digest, err = CheckoutDigest(raw)
		if err != nil {
			return err
		}
	}
	totalAmount := meta.totalAmount
	authorizedAmount := meta.authorizedAmount
	paymentTerms := meta.paymentTerms
	lineItemSKUs := meta.lineItemSKUs
	if !meta.hasTotalAmount || !meta.hasPaymentTerms || !meta.hasLineItemSKUs || currency == "" || expiresAtStr == "" {
		if top, err := schema.ParseTopLevelEnvelope(raw); err == nil {
			if currency == "" {
				currency = decodeJSONString(top["currency"])
			}
			if !meta.hasTotalAmount || !meta.hasPaymentTerms {
				rawTotal, rawAuth, rawTerms, tErr := extractCheckoutAmountsFromRaw(top["totals"], top["payment"], currency)
				if tErr != nil {
					return fmt.Errorf("%w: %w", ErrInvalidCheckoutJSON, tErr)
				}
				if !meta.hasTotalAmount {
					totalAmount = rawTotal
					authorizedAmount = rawAuth
				}
				if !meta.hasPaymentTerms {
					paymentTerms = rawTerms
					if rawAuth > 0 {
						authorizedAmount = rawAuth
					}
				}
			}
			if !meta.hasLineItemSKUs {
				lineItemSKUs = extractLineItemSKUsFromRaw(top["line_items"])
			}
			if expiresAtStr == "" {
				expiresAtStr = decodeJSONString(top["expires_at"])
			}
		}
	}
	if authorizedAmount == 0 {
		authorizedAmount = totalAmount
	}
	paymentMode := ""
	if paymentTerms != nil {
		paymentMode = paymentTerms.Mode
	}
	expiresAt := m.now().Add(transport.DefaultSessionTTL)
	if expiresAtStr != "" {
		if parsedExp, pErr := time.Parse(time.RFC3339Nano, expiresAtStr); pErr == nil {
			expiresAt = parsedExp
		}
	}
	key := transport.SessionKey{
		MerchantID: m.tenantID(),
		CheckoutID: checkoutID,
	}
	return m.cfg.CheckoutSessionStore.UpsertAndLock(ctx, key, transport.CheckoutSessionRecord{
		Session:          session,
		AP2Locked:        true,
		CheckoutHash:     digest,
		TotalAmount:      totalAmount,
		AuthorizedAmount: authorizedAmount,
		PaymentMode:      paymentMode,
		PaymentTerms:     paymentTerms,
		Currency:         currency,
		LineItemSKUs:     lineItemSKUs,
		ExpiresAt:        expiresAt,
	})
}

const defaultPostSettlementTimeout = 5 * time.Second

func detachedCommitContext(ctx context.Context) (context.Context, context.CancelFunc) {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithTimeout(context.WithoutCancel(ctx), defaultPostSettlementTimeout)
}

func (m *middlewareState) deleteSession(ctx context.Context, checkoutID string) {
	if checkoutID == "" || m.cfg.CheckoutSessionStore == nil {
		return
	}
	for _, key := range m.sessionKeys(checkoutID) {
		_ = m.cfg.CheckoutSessionStore.Delete(ctx, key)
	}
}

func (m *middlewareState) sessionKeys(checkoutID string) []transport.SessionKey {
	var keys []transport.SessionKey
	seen := make(map[string]struct{}, 3)
	add := func(mid string) {
		if _, ok := seen[mid]; ok {
			return
		}
		seen[mid] = struct{}{}
		keys = append(keys, transport.SessionKey{MerchantID: mid, CheckoutID: checkoutID})
	}
	if m.cfg.TenantID != "" {
		add(m.cfg.TenantID)
	}
	if m.cfg.ExpectedMerchantID != "" {
		add(m.cfg.ExpectedMerchantID)
	}
	if m.cfg.TenantID == "" {
		add("")
	}
	return keys
}

func (m *middlewareState) now() time.Time {
	if m.cfg.VerifyOptions.Clock != nil {
		return m.cfg.VerifyOptions.Clock()
	}
	return time.Now()
}

func (m *middlewareState) reserveRedemption(ctx context.Context, summary *verify.VerifiedSummary) (RedemptionLease, error) {
	lease, err := m.cfg.RedemptionStore.Reserve(ctx, m.tenantID(), summary, m.cfg.LeaseTTL)
	if err != nil {
		ucptelemetry.RecordAP2Bridge(ctx, m.cfg.Telemetry, ucptelemetry.AP2BridgeEvent{
			Operation:  "reserve_redemption",
			Mode:       summaryMode(summary),
			Outcome:    "failure",
			ReasonCode: ap2BridgeReasonCode(err),
			Err:        err,
		})
		return nil, MapVerificationError(err)
	}
	return lease, nil
}

func summaryMode(s *verify.VerifiedSummary) string {
	if s == nil {
		return ""
	}
	return s.Mode
}

func isAP2Session(session *negotiate.NegotiatedSession) bool {
	return session != nil && (session.AP2Locked || session.HasCapability(ExtensionID))
}

// WrapCheckoutService wraps svc with AP2 detached authorization signing,
// fast-path completion verification, two-phase [RedemptionStore] reservation,
// and signed receipt attachment. Non-AP2 sessions pass through untouched while
// unsolicited "ap2" blocks are rejected with [ErrAP2NotNegotiated].
func WrapCheckoutService(svc transport.CheckoutService, cfg CheckoutMiddlewareConfig) (transport.CheckoutService, error) {
	if svc == nil {
		return nil, fmt.Errorf("%w: nil checkout service", transport.ErrInvalidRequest)
	}
	state, err := newMiddlewareState(cfg)
	if err != nil {
		return nil, err
	}
	return &wrappedCheckoutService{
		svc:   svc,
		state: state,
	}, nil
}

type wrappedCheckoutService struct {
	svc   transport.CheckoutService
	state *middlewareState
}

func (w *wrappedCheckoutService) CreateCheckout(ctx context.Context, req *schema.CreateCheckoutRequest) (*schema.Checkout, error) {
	session := sessionFromCtx(ctx)
	if !isAP2Session(session) {
		if req != nil && hasAP2InExtensions(req.Extensions) {
			return nil, MapVerificationError(fmt.Errorf("%w: unsolicited ap2 block in CreateCheckout", ErrAP2NotNegotiated))
		}
		return w.svc.CreateCheckout(ctx, req)
	}

	chk, err := w.svc.CreateCheckout(ctx, req)
	if err != nil {
		return nil, err
	}
	if err := w.signAndSaveCheckout(ctx, chk, session); err != nil {
		return nil, err
	}
	return chk, nil
}

func (w *wrappedCheckoutService) GetCheckout(ctx context.Context, id string) (*schema.Checkout, error) {
	session := sessionFromCtx(ctx)
	chk, err := w.svc.GetCheckout(ctx, id)
	if err != nil {
		return nil, err
	}
	if !isAP2Session(session) {
		return chk, nil
	}
	if err := w.signAndSaveCheckout(ctx, chk, session); err != nil {
		return nil, err
	}
	return chk, nil
}

func (w *wrappedCheckoutService) UpdateCheckout(ctx context.Context, id string, req *schema.UpdateCheckoutRequest) (*schema.Checkout, error) {
	session := sessionFromCtx(ctx)
	if !isAP2Session(session) {
		if req != nil && hasAP2InExtensions(req.Extensions) {
			return nil, MapVerificationError(fmt.Errorf("%w: unsolicited ap2 block in UpdateCheckout", ErrAP2NotNegotiated))
		}
		return w.svc.UpdateCheckout(ctx, id, req)
	}

	chk, err := w.svc.UpdateCheckout(ctx, id, req)
	if err != nil {
		return nil, err
	}
	if err := w.signAndSaveCheckout(ctx, chk, session); err != nil {
		return nil, err
	}
	return chk, nil
}

func (w *wrappedCheckoutService) CompleteCheckout(ctx context.Context, id string, req *schema.CompleteCheckoutRequest) (*schema.Checkout, error) {
	session := sessionFromCtx(ctx)
	if !isAP2Session(session) {
		if completeRequestHasAP2(req) {
			return nil, MapVerificationError(fmt.Errorf("%w: unsolicited ap2 block in CompleteCheckout", ErrAP2NotNegotiated))
		}
		return w.svc.CompleteCheckout(ctx, id, req)
	}

	rec, found, err := w.state.lookupSession(ctx, id)
	if err != nil {
		return nil, MapVerificationError(err)
	}

	expectedTotal, expectedCommitment := expectedMoneyFromSessionRecord(rec, found)

	meta := requestMetaFromCtx(ctx, transport.OpCompleteCheckout, id)
	var userKey, agentKey *vdc.JWK
	if w.state.cfg.ResolveTrustAnchors != nil {
		userKey, agentKey, err = w.state.cfg.ResolveTrustAnchors(ctx, meta)
		if err != nil {
			return nil, MapVerificationError(err)
		}
	}

	summary, err := VerifyCompletion(ctx, CompletionInput{
		PreviousSession:         previousSessionFromRecord(rec, found),
		CurrentSession:          session,
		CompleteRequest:         req,
		ExpectedCheckoutDigest:  rec.CheckoutHash,
		ExpectedTotal:           expectedTotal,
		ExpectedCommitmentTotal: expectedCommitment,
		PaymentTerms:            rec.PaymentTerms,
		ExpectedSKUs:            rec.LineItemSKUs,
		UserPublicKey:           userKey,
		AgentPublicKey:          agentKey,
		ExpectedMerchantID:      w.state.cfg.ExpectedMerchantID,
		ExpectedAudience:        w.state.cfg.ExpectedAudience,
		VerifyOptions:           w.state.cfg.VerifyOptions,
		Telemetry:               w.state.cfg.Telemetry,
	})
	if err != nil {
		return nil, MapVerificationError(err)
	}

	lease, err := w.state.reserveRedemption(ctx, summary)
	if err != nil {
		return nil, err
	}

	chk, err := w.svc.CompleteCheckout(ctx, id, req)
	if err != nil {
		_ = lease.Release(context.WithoutCancel(ctx))
		return nil, err
	}
	if chk == nil {
		_ = lease.Release(context.WithoutCancel(ctx))
		return nil, fmt.Errorf("%w: nil checkout returned by service", transport.ErrInvalidRequest)
	}
	if chk.Status == "requires_escalation" || chk.Status == "incomplete" {
		_ = lease.Release(context.WithoutCancel(ctx))
		return chk, nil
	}

	commitCtx, cancelCommit := detachedCommitContext(ctx)
	defer cancelCommit()
	if err := lease.Commit(commitCtx); err != nil {
		return nil, MapVerificationError(err)
	}
	w.state.deleteSession(commitCtx, id)

	if chk.UCP == nil && session != nil {
		chk.UCP = session.ToUCPMeta(chk.ID)
	}
	if w.state.cfg.IssueReceipts != nil {
		rawCompleted, err := json.Marshal(chk)
		if err != nil {
			return nil, fmt.Errorf("marshaling completed checkout: %w", err)
		}
		chkRcpt, payRcpt, err := w.state.cfg.IssueReceipts(ctx, rawCompleted, summary)
		if err != nil {
			return nil, MapVerificationError(err)
		}
		if chkRcpt != "" || payRcpt != "" {
			if err := AttachReceipts(chk, chk.Order, chkRcpt, payRcpt); err != nil {
				return nil, MapVerificationError(err)
			}
			freshRaw, err := json.Marshal(chk)
			if err != nil {
				return nil, fmt.Errorf("marshaling completed checkout with receipts: %w", err)
			}
			chk.SetWireJSON(freshRaw)
		}
	}
	return chk, nil
}

func (w *wrappedCheckoutService) CancelCheckout(ctx context.Context, id string) (*schema.Checkout, error) {
	chk, err := w.svc.CancelCheckout(ctx, id)
	if err != nil {
		return nil, err
	}
	w.state.deleteSession(ctx, id)
	return chk, nil
}

func (w *wrappedCheckoutService) signAndSaveCheckout(ctx context.Context, chk *schema.Checkout, session *negotiate.NegotiatedSession) error {
	if chk == nil {
		return fmt.Errorf("%w: nil checkout returned by service", transport.ErrInvalidRequest)
	}
	if chk.UCP == nil && session != nil {
		chk.UCP = session.ToUCPMeta(chk.ID)
	}
	meta, err := checkoutSaveMeta(chk)
	if err != nil {
		return err
	}
	if w.state.cachedSigner != nil {
		_, digest, err := signCheckoutWithDigest(w.state.cachedSigner, chk, WithKeyID(w.state.cfg.MerchantKeyID))
		if err != nil {
			return MapVerificationError(err)
		}
		meta.digest = digest
	}
	raw := chk.WireJSON()
	if len(raw) == 0 {
		var err error
		raw, err = json.Marshal(chk)
		if err != nil {
			return fmt.Errorf("marshaling checkout: %w", err)
		}
		chk.SetWireJSON(raw)
	}
	return w.state.saveSession(ctx, chk.ID, raw, chk.Status, chk.Currency, chk.ExpiresAt, session, meta)
}

// checkoutSaveMeta derives the session-record financial and SKU metadata from
// the canonical typed checkout.
func checkoutSaveMeta(chk *schema.Checkout) (sessionSaveMeta, error) {
	terms := paymentTermsFromBlock(chk.Payment)
	resolvedTerms, err := payment.ResolvePaymentTerms(chk.Totals, terms, chk.Currency)
	if err != nil {
		return sessionSaveMeta{}, MapVerificationError(fmt.Errorf("%w: %w", ErrInvalidCheckoutJSON, err))
	}
	return sessionSaveMeta{
		totalAmount:      resolvedTerms.FullTotal,
		authorizedAmount: resolvedTerms.AuthorizedAmount,
		paymentTerms:     terms,
		hasTotalAmount:   true,
		hasPaymentTerms:  true,
		lineItemSKUs:     extractLineItemSKUsFromSchema(chk.LineItems),
		hasLineItemSKUs:  true,
	}, nil
}

var _ transport.CheckoutWireFinalizer = (*wrappedCheckoutService)(nil)

// FinalizeCheckoutWire implements [transport.CheckoutWireFinalizer]. When the
// typed transport adapter down-converts an AP2 checkout to a non-canonical wire
// version (e.g. via transport.WithLegacyCodecs), the detached
// ap2.merchant_authorization signed inside the service call covers the
// canonical encoding rather than the bytes actually served. This hook re-signs
// JCS(raw without "ap2") over the exact versioned wire JSON and replaces the
// stored session CheckoutHash with that digest so completion verification
// binds to what the agent saw.
func (w *wrappedCheckoutService) FinalizeCheckoutWire(ctx context.Context, op, specVersion string, chk *schema.Checkout, raw []byte, session *negotiate.NegotiatedSession) ([]byte, error) {
	if specVersion == "" || specVersion == schema.SpecVersion || chk == nil || len(raw) == 0 {
		return raw, nil
	}
	switch op {
	case transport.OpCreateCheckout, transport.OpGetCheckout, transport.OpUpdateCheckout:
	default:
		// Complete/cancel responses are not re-signed by signAndSaveCheckout.
		return raw, nil
	}
	if session == nil {
		session = sessionFromCtx(ctx)
	}
	if !isAP2Session(session) {
		return raw, nil
	}
	meta, err := checkoutSaveMeta(chk)
	if err != nil {
		return nil, err
	}
	out := raw
	if w.state.cachedSigner != nil {
		signed, sig, digest, err := signCheckoutRawWithDigest(w.state.cachedSigner, raw, nil, false, WithKeyID(w.state.cfg.MerchantKeyID))
		if err != nil {
			return nil, MapVerificationError(err)
		}
		var block AP2CheckoutBlock
		if existing, ok, err := ExtractAP2Block(chk); err == nil && ok {
			block = *existing
		}
		block.MerchantAuthorization = sig
		if err := schema.EncodeExtension(&chk.Extensions, AP2BlockKey, block); err != nil {
			return nil, err
		}
		out = signed
		meta.digest = digest
	}
	if err := w.state.saveSession(ctx, chk.ID, out, chk.Status, chk.Currency, chk.ExpiresAt, session, meta); err != nil {
		return nil, err
	}
	return out, nil
}

// WrapEnvelopeHandler wraps a raw [transport.EnvelopeHandler] (such as a proxy
// upstream forwarder) with AP2 detached authorization signing, fast-path
// completion verification, two-phase [RedemptionStore] reservation, and
// raw-JSON receipt splicing. Non-checkout operations and non-AP2 sessions pass
// through untouched, while unsolicited "ap2" blocks are rejected with
// [ErrAP2NotNegotiated].
func WrapEnvelopeHandler(h transport.EnvelopeHandler, cfg CheckoutMiddlewareConfig) (transport.EnvelopeHandler, error) {
	if h == nil {
		return nil, fmt.Errorf("%w: nil envelope handler", transport.ErrInvalidRequest)
	}
	state, err := newMiddlewareState(cfg)
	if err != nil {
		return nil, err
	}
	return &wrappedEnvelopeHandler{
		next:  h,
		state: state,
	}, nil
}

type wrappedEnvelopeHandler struct {
	next  transport.EnvelopeHandler
	state *middlewareState
}

func (w *wrappedEnvelopeHandler) HandleEnvelope(ctx context.Context, env *transport.OperationEnvelope) (*transport.RawCallResult, error) {
	if env == nil {
		return nil, fmt.Errorf("%w: nil operation envelope", transport.ErrInvalidRequest)
	}
	op := cmp.Or(env.Operation, env.Meta.Operation)
	if !isCheckoutOp(op) {
		return w.next.HandleEnvelope(ctx, env)
	}

	session := env.Session
	if session == nil {
		session = sessionFromCtx(ctx)
	}

	if !isAP2Session(session) {
		if rawHasAP2(env.RawRequest) {
			return nil, MapVerificationError(fmt.Errorf("%w: unsolicited ap2 block on %s", ErrAP2NotNegotiated, op))
		}
		return w.next.HandleEnvelope(ctx, env)
	}

	switch op {
	case transport.OpCreateCheckout, transport.OpGetCheckout, transport.OpUpdateCheckout:
		res, err := w.next.HandleEnvelope(ctx, env)
		if err != nil {
			return nil, err
		}
		if res == nil || res.StatusCode >= http.StatusBadRequest || res.Recoverable != nil || len(bytes.TrimSpace(res.RawBody)) == 0 {
			return res, nil
		}
		if err := w.spliceUCPAndSignRaw(ctx, cmp.Or(env.ResourceID, env.Meta.ResourceID), res, session); err != nil {
			return nil, err
		}
		return res, nil

	case transport.OpCompleteCheckout:
		return w.handleCompleteEnvelope(ctx, env, session)

	case transport.OpCancelCheckout:
		res, err := w.next.HandleEnvelope(ctx, env)
		if err != nil {
			return nil, err
		}
		if res != nil && res.StatusCode < http.StatusBadRequest {
			w.state.deleteSession(ctx, cmp.Or(env.ResourceID, env.Meta.ResourceID))
		}
		return res, nil

	default:
		return w.next.HandleEnvelope(ctx, env)
	}
}

func (w *wrappedEnvelopeHandler) spliceUCPAndSignRaw(ctx context.Context, resourceID string, res *transport.RawCallResult, session *negotiate.NegotiatedSession) error {
	top, err := schema.ParseTopLevelEnvelope(res.RawBody)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidCheckoutJSON, err)
	}
	checkoutID := cmp.Or(decodeJSONString(top["id"]), resourceID)
	status := decodeJSONString(top["status"])
	currency := decodeJSONString(top["currency"])
	expiresAt := decodeJSONString(top["expires_at"])
	rawTotal, rawAuth, rawTerms, termsErr := extractCheckoutAmountsFromRaw(top["totals"], top["payment"], currency)
	if termsErr != nil {
		return MapVerificationError(fmt.Errorf("%w: %w", ErrInvalidCheckoutJSON, termsErr))
	}
	meta := sessionSaveMeta{
		totalAmount:      rawTotal,
		authorizedAmount: rawAuth,
		paymentTerms:     rawTerms,
		hasTotalAmount:   true,
		hasPaymentTerms:  true,
		lineItemSKUs:     extractLineItemSKUsFromRaw(top["line_items"]),
		hasLineItemSKUs:  true,
	}

	rawBody := res.RawBody
	if session != nil && !hasNonNullKey(top, "ucp") {
		ucpBytes, err := json.Marshal(session.ToUCPMeta(checkoutID))
		if err != nil {
			return fmt.Errorf("marshaling ucp metadata: %w", err)
		}
		rawBody, err = schema.SpliceTopLevelFields(rawBody, map[string]json.RawMessage{
			"ucp": ucpBytes,
		})
		if err != nil {
			return fmt.Errorf("splicing ucp metadata: %w", err)
		}
		clearInvalidatedHeaders(res.Headers)
	}

	if w.state.cachedSigner != nil {
		signed, _, digest, err := signCheckoutRawWithDigest(w.state.cachedSigner, rawBody, top[AP2BlockKey], true, WithKeyID(w.state.cfg.MerchantKeyID))
		if err != nil {
			return MapVerificationError(err)
		}
		rawBody = signed
		meta.digest = digest
		clearInvalidatedHeaders(res.Headers)
	}

	res.RawBody = rawBody
	return w.state.saveSession(ctx, checkoutID, rawBody, status, currency, expiresAt, session, meta)
}

func (w *wrappedEnvelopeHandler) handleCompleteEnvelope(ctx context.Context, env *transport.OperationEnvelope, session *negotiate.NegotiatedSession) (*transport.RawCallResult, error) {
	checkoutID := cmp.Or(env.ResourceID, env.Meta.ResourceID)
	rec, found, err := w.state.lookupSession(ctx, checkoutID)
	if err != nil {
		return nil, MapVerificationError(err)
	}

	expectedTotal, expectedCommitment := expectedMoneyFromSessionRecord(rec, found)

	var userKey, agentKey *vdc.JWK
	if w.state.cfg.ResolveTrustAnchors != nil {
		userKey, agentKey, err = w.state.cfg.ResolveTrustAnchors(ctx, env.Meta)
		if err != nil {
			return nil, MapVerificationError(err)
		}
	}

	summary, err := VerifyCompletion(ctx, CompletionInput{
		PreviousSession:         previousSessionFromRecord(rec, found),
		CurrentSession:          session,
		CompleteRequestPayload:  env.RawRequest,
		ExpectedCheckoutDigest:  rec.CheckoutHash,
		ExpectedTotal:           expectedTotal,
		ExpectedCommitmentTotal: expectedCommitment,
		PaymentTerms:            rec.PaymentTerms,
		ExpectedSKUs:            rec.LineItemSKUs,
		UserPublicKey:           userKey,
		AgentPublicKey:          agentKey,
		ExpectedMerchantID:      w.state.cfg.ExpectedMerchantID,
		ExpectedAudience:        w.state.cfg.ExpectedAudience,
		VerifyOptions:           w.state.cfg.VerifyOptions,
		Telemetry:               w.state.cfg.Telemetry,
	})
	if err != nil {
		return nil, MapVerificationError(err)
	}

	lease, err := w.state.reserveRedemption(ctx, summary)
	if err != nil {
		return nil, err
	}

	res, err := w.next.HandleEnvelope(ctx, env)
	if err != nil {
		_ = lease.Release(context.WithoutCancel(ctx))
		return nil, err
	}
	if res == nil {
		_ = lease.Release(context.WithoutCancel(ctx))
		return nil, fmt.Errorf("%w: nil envelope result", transport.ErrInvalidRequest)
	}
	if res.StatusCode >= http.StatusBadRequest || res.Recoverable != nil || rawStatusRequiresAction(res.RawBody) {
		_ = lease.Release(context.WithoutCancel(ctx))
		return res, nil
	}

	commitCtx, cancelCommit := detachedCommitContext(ctx)
	defer cancelCommit()
	if err := lease.Commit(commitCtx); err != nil {
		return nil, MapVerificationError(err)
	}
	w.state.deleteSession(commitCtx, checkoutID)

	if len(bytes.TrimSpace(res.RawBody)) > 0 {
		if top, err := schema.ParseTopLevelEnvelope(res.RawBody); err == nil {
			resolvedID := cmp.Or(decodeJSONString(top["id"]), checkoutID)
			if session != nil && !hasNonNullKey(top, "ucp") {
				if ucpBytes, mErr := json.Marshal(session.ToUCPMeta(resolvedID)); mErr == nil {
					if spliced, sErr := schema.SpliceTopLevelFields(res.RawBody, map[string]json.RawMessage{"ucp": ucpBytes}); sErr == nil {
						res.RawBody = spliced
						clearInvalidatedHeaders(res.Headers)
					}
				}
			}
		}

		if w.state.cfg.IssueReceipts != nil {
			chkRcpt, payRcpt, err := w.state.cfg.IssueReceipts(ctx, res.RawBody, summary)
			if err != nil {
				return nil, MapVerificationError(err)
			}
			if chkRcpt != "" || payRcpt != "" {
				updated, err := AttachReceiptsRaw(res.RawBody, chkRcpt, payRcpt)
				if err != nil {
					return nil, MapVerificationError(err)
				}
				res.RawBody = updated
				clearInvalidatedHeaders(res.Headers)
			}
		}
	}
	return res, nil
}

func sessionFromCtx(ctx context.Context) *negotiate.NegotiatedSession {
	call, ok := transport.CallFromContext(ctx)
	if !ok {
		return nil
	}
	return call.Session
}

func requestMetaFromCtx(ctx context.Context, op, resourceID string) transport.RequestMeta {
	meta := transport.RequestMeta{
		Operation:  op,
		ResourceID: resourceID,
	}
	if call, ok := transport.CallFromContext(ctx); ok {
		meta.Transport = call.Transport
		meta.AgentProfileURL = call.AgentProfileURL
		meta.IdempotencyKey = call.IdempotencyKey
	}
	return meta
}

func isCheckoutOp(op string) bool {
	switch op {
	case transport.OpCreateCheckout,
		transport.OpGetCheckout,
		transport.OpUpdateCheckout,
		transport.OpCompleteCheckout,
		transport.OpCancelCheckout:
		return true
	default:
		return false
	}
}

func hasAP2InExtensions(ext map[string]json.RawMessage) bool {
	raw, ok := ext[AP2BlockKey]
	return ok && isNonNullJSON(raw)
}

func completeRequestHasAP2(req *schema.CompleteCheckoutRequest) bool {
	if req == nil {
		return false
	}
	if hasAP2InExtensions(req.Extensions) {
		return true
	}
	if req.PaymentData != nil && hasAP2InExtensions(req.PaymentData.Extensions) {
		return true
	}
	for i := range req.Instruments {
		if hasAP2InExtensions(req.Instruments[i].Extensions) {
			return true
		}
	}
	if req.Payment != nil {
		for i := range req.Payment.Instruments {
			if hasAP2InExtensions(req.Payment.Instruments[i].Extensions) {
				return true
			}
		}
	}
	return false
}

func rawHasAP2(raw []byte) bool {
	if len(bytes.TrimSpace(raw)) == 0 {
		return false
	}
	top, err := schema.ParseTopLevelEnvelope(raw)
	if err != nil {
		return false
	}
	if hasNonNullKey(top, AP2BlockKey) {
		return true
	}
	if rawPD, ok := top["payment_data"]; ok && isObjectJSON(rawPD) {
		if pdTop, err := schema.ParseTopLevelEnvelope(rawPD); err == nil && hasNonNullKey(pdTop, AP2BlockKey) {
			return true
		}
	}
	if rawInsts, ok := top["instruments"]; ok && rawArrayHasAP2(rawInsts) {
		return true
	}
	if rawPay, ok := top["payment"]; ok && isObjectJSON(rawPay) {
		if payTop, err := schema.ParseTopLevelEnvelope(rawPay); err == nil {
			if rawInsts, has := payTop["instruments"]; has && rawArrayHasAP2(rawInsts) {
				return true
			}
		}
	}
	return false
}

func rawArrayHasAP2(raw json.RawMessage) bool {
	if !isNonNullJSON(raw) {
		return false
	}
	var arr []json.RawMessage
	if err := json.Unmarshal(raw, &arr); err != nil {
		return false
	}
	for _, elem := range arr {
		if isObjectJSON(elem) {
			if objTop, err := schema.ParseTopLevelEnvelope(elem); err == nil && hasNonNullKey(objTop, AP2BlockKey) {
				return true
			}
		}
	}
	return false
}

func rawStatusRequiresAction(raw []byte) bool {
	if len(bytes.TrimSpace(raw)) == 0 {
		return false
	}
	top, err := schema.ParseTopLevelEnvelope(raw)
	if err != nil {
		return false
	}
	st := decodeJSONString(top["status"])
	return st == "requires_escalation" || st == "incomplete"
}

func expectedMoneyFromSessionRecord(rec transport.CheckoutSessionRecord, found bool) (expectedTotal, expectedCommitment *mandate.Money) {
	if !found || rec.Currency == "" {
		return nil, nil
	}
	authAmt := rec.AuthorizedAmount
	if authAmt == 0 {
		authAmt = rec.TotalAmount
	}
	expectedTotal = &mandate.Money{
		AmountMinor: authAmt,
		Currency:    rec.Currency,
	}
	if rec.TotalAmount > 0 {
		expectedCommitment = &mandate.Money{
			AmountMinor: rec.TotalAmount,
			Currency:    rec.Currency,
		}
	}
	return expectedTotal, expectedCommitment
}

func extractCheckoutAmountsFromRaw(rawTotals, rawPayment json.RawMessage, currency string) (totalAmount int64, authorizedAmount int64, terms *schema.PaymentTerms, err error) {
	var totals []schema.Total
	if isNonNullJSON(rawTotals) {
		if uErr := json.Unmarshal(rawTotals, &totals); uErr != nil {
			return 0, 0, nil, nil
		}
	}
	if isNonNullJSON(rawPayment) {
		var pb schema.PaymentBlock
		if uErr := json.Unmarshal(rawPayment, &pb); uErr == nil && pb.Terms != nil {
			terms = pb.Terms
		}
	}
	res, err := payment.ResolvePaymentTerms(totals, terms, currency)
	if err != nil {
		return 0, 0, nil, err
	}
	return res.FullTotal, res.AuthorizedAmount, terms, nil
}

func resolveCompletionFinancials(in CompletionInput) (expectedTotal *mandate.Money, commitmentTotal *mandate.Money, effectiveTerms *schema.PaymentTerms, err error) {
	var totals []schema.Total
	var currency string
	var chkTerms *schema.PaymentTerms

	if in.Checkout != nil {
		totals = in.Checkout.Totals
		currency = in.Checkout.Currency
		chkTerms = paymentTermsFromBlock(in.Checkout.Payment)
	} else if len(bytes.TrimSpace(in.CheckoutPayload)) > 0 {
		if top, pErr := schema.ParseTopLevelEnvelope(in.CheckoutPayload); pErr == nil {
			currency = decodeJSONString(top["currency"])
			if rawTotals, ok := top["totals"]; ok && isNonNullJSON(rawTotals) {
				_ = json.Unmarshal(rawTotals, &totals)
			}
			if rawPay, ok := top["payment"]; ok && isNonNullJSON(rawPay) {
				var pb schema.PaymentBlock
				if uErr := json.Unmarshal(rawPay, &pb); uErr == nil {
					chkTerms = pb.Terms
				}
			}
		}
	}

	if chkTerms != nil && in.PaymentTerms != nil && !paymentTermsEqual(chkTerms, in.PaymentTerms) {
		return nil, nil, nil, fmt.Errorf("%w: checkout payment.terms does not match session payment terms", verify.ErrCheckoutDigestMismatch)
	}
	effectiveTerms = chkTerms
	if effectiveTerms == nil {
		effectiveTerms = in.PaymentTerms
	}

	fullTotal, hasTotal := findTotalEntry(totals)
	if hasTotal && currency != "" {
		derivedCommitment := &mandate.Money{AmountMinor: fullTotal, Currency: currency}
		if in.ExpectedCommitmentTotal != nil && *in.ExpectedCommitmentTotal != *derivedCommitment {
			return nil, nil, nil, fmt.Errorf(
				"%w: checkout total commitment %d %s != expected %d %s",
				verify.ErrCheckoutDigestMismatch,
				derivedCommitment.AmountMinor, derivedCommitment.Currency,
				in.ExpectedCommitmentTotal.AmountMinor, in.ExpectedCommitmentTotal.Currency,
			)
		}
		if effectiveTerms != nil {
			res, rErr := payment.ResolvePaymentTerms(totals, effectiveTerms, currency)
			if rErr != nil {
				return nil, nil, nil, fmt.Errorf("%w: %w", verify.ErrPaymentBindingMismatch, rErr)
			}
			derivedAuthorized := &mandate.Money{AmountMinor: res.AuthorizedAmount, Currency: currency}
			if in.ExpectedTotal != nil && *in.ExpectedTotal != *derivedAuthorized {
				return nil, nil, nil, fmt.Errorf(
					"%w: expected authorized amount %d %s != payment terms due_now %d %s",
					verify.ErrPaymentBindingMismatch,
					in.ExpectedTotal.AmountMinor, in.ExpectedTotal.Currency,
					derivedAuthorized.AmountMinor, derivedAuthorized.Currency,
				)
			}
			return derivedAuthorized, derivedCommitment, effectiveTerms, nil
		}
		return in.ExpectedTotal, derivedCommitment, nil, nil
	}

	// Fast-path verification (no checkout payload/totals): validate PaymentTerms
	// against ExpectedCommitmentTotal and ExpectedTotal when provided.
	if effectiveTerms != nil && in.ExpectedCommitmentTotal != nil {
		synthTotals := []schema.Total{{Type: "total", Amount: in.ExpectedCommitmentTotal.AmountMinor}}
		res, rErr := payment.ResolvePaymentTerms(synthTotals, effectiveTerms, in.ExpectedCommitmentTotal.Currency)
		if rErr != nil {
			return nil, nil, nil, fmt.Errorf("%w: %w", verify.ErrPaymentBindingMismatch, rErr)
		}
		derivedAuthorized := &mandate.Money{AmountMinor: res.AuthorizedAmount, Currency: in.ExpectedCommitmentTotal.Currency}
		if in.ExpectedTotal != nil && *in.ExpectedTotal != *derivedAuthorized {
			return nil, nil, nil, fmt.Errorf(
				"%w: expected authorized amount %d %s != payment terms due_now %d %s",
				verify.ErrPaymentBindingMismatch,
				in.ExpectedTotal.AmountMinor, in.ExpectedTotal.Currency,
				derivedAuthorized.AmountMinor, derivedAuthorized.Currency,
			)
		}
		return derivedAuthorized, in.ExpectedCommitmentTotal, effectiveTerms, nil
	}

	commitmentTotal = in.ExpectedCommitmentTotal
	if commitmentTotal == nil {
		commitmentTotal = in.ExpectedTotal
	}
	return in.ExpectedTotal, commitmentTotal, effectiveTerms, nil
}

func paymentTermsEqual(a, b *schema.PaymentTerms) bool {
	if a == b {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	if a.Mode != b.Mode || a.DeferredUntil != b.DeferredUntil || a.ScheduleID != b.ScheduleID {
		return false
	}
	if !moneyPtrEqual(a.Deposit, b.Deposit) || !moneyPtrEqual(a.DueNow, b.DueNow) {
		return false
	}
	if len(a.Installments) != len(b.Installments) {
		return false
	}
	for i := range a.Installments {
		if a.Installments[i] != b.Installments[i] {
			return false
		}
	}
	return true
}

func moneyPtrEqual(a, b *schema.Money) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	return *a == *b
}

func verifyCompletionInstruments(in CompletionInput, summary *verify.VerifiedSummary, terms *schema.PaymentTerms) error {
	var instruments []schema.PaymentInstrument
	if in.CompleteRequest != nil {
		instruments = payment.ExtractCompletionInstruments(in.CompleteRequest)
	}
	if len(instruments) == 0 && len(bytes.TrimSpace(in.CompleteRequestPayload)) > 0 {
		var req schema.CompleteCheckoutRequest
		if err := json.Unmarshal(in.CompleteRequestPayload, &req); err == nil {
			instruments = payment.ExtractCompletionInstruments(&req)
		}
	}
	if len(instruments) == 0 {
		return nil
	}
	if err := payment.ValidateSplitInstruments(instruments, summary.Amount.AmountMinor, summary.Amount.Currency, terms); err != nil {
		if errors.Is(err, payment.ErrRawPANDetected) {
			return err
		}
		return fmt.Errorf("%w: %w", verify.ErrPaymentBindingMismatch, err)
	}
	return nil
}

func isObjectJSON(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	return len(trimmed) > 0 && trimmed[0] == '{'
}

func isNonNullJSON(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	return len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("null"))
}

func hasNonNullKey(top map[string]json.RawMessage, key string) bool {
	v, ok := top[key]
	return ok && isNonNullJSON(v)
}

func decodeJSONString(raw json.RawMessage) string {
	if !isNonNullJSON(raw) {
		return ""
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return ""
	}
	return s
}

func extractLineItemSKUsFromSchema(items []schema.LineItem) []string {
	if len(items) == 0 {
		return nil
	}
	skus := make([]string, 0, len(items))
	for _, item := range items {
		sku, ok := extractSingleLineItemSKUFromSchema(item)
		if !ok {
			return nil
		}
		skus = append(skus, sku)
	}
	return skus
}

func extractSingleLineItemSKUFromSchema(item schema.LineItem) (string, bool) {
	sku := strings.TrimSpace(item.Item.ID)
	if sku == "" {
		if rawSKU, ok := item.Item.Extensions["sku"]; ok && isNonNullJSON(rawSKU) {
			var s string
			if err := json.Unmarshal(rawSKU, &s); err != nil || strings.TrimSpace(s) == "" {
				return "", false
			}
			sku = s
		}
	}
	if sku == "" {
		return "", false
	}
	if len(item.Extensions) == 0 {
		return sku, true
	}
	checkCandidate := func(raw json.RawMessage) bool {
		if !isNonNullJSON(raw) {
			return true
		}
		var s string
		if err := json.Unmarshal(raw, &s); err != nil || strings.TrimSpace(s) == "" {
			return false
		}
		return s == sku
	}
	if raw, ok := item.Extensions["sku"]; ok && !checkCandidate(raw) {
		return "", false
	}
	if raw, ok := item.Extensions["item_id"]; ok && !checkCandidate(raw) {
		return "", false
	}
	return sku, true
}

func extractLineItemSKUsFromRaw(rawLineItems json.RawMessage) []string {
	if !isNonNullJSON(rawLineItems) {
		return nil
	}
	var items []json.RawMessage
	if err := json.Unmarshal(rawLineItems, &items); err != nil || len(items) == 0 {
		return nil
	}
	skus := make([]string, 0, len(items))
	for _, rawItem := range items {
		sku, ok := extractSingleLineItemSKU(rawItem)
		if !ok {
			return nil
		}
		skus = append(skus, sku)
	}
	return skus
}

func extractSingleLineItemSKU(rawItem json.RawMessage) (string, bool) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(rawItem, &fields); err != nil || fields == nil {
		return "", false
	}
	var candidates []string
	addCandidate := func(raw json.RawMessage) bool {
		if !isNonNullJSON(raw) {
			return true
		}
		var s string
		if err := json.Unmarshal(raw, &s); err != nil || strings.TrimSpace(s) == "" {
			return false
		}
		candidates = append(candidates, s)
		return true
	}
	if raw, ok := fields["item"]; ok && isNonNullJSON(raw) {
		var itemObj map[string]json.RawMessage
		if err := json.Unmarshal(raw, &itemObj); err != nil || itemObj == nil {
			return "", false
		}
		if rawID, hasID := itemObj["id"]; hasID && isNonNullJSON(rawID) {
			if !addCandidate(rawID) {
				return "", false
			}
		} else if rawSKU, hasSKU := itemObj["sku"]; hasSKU && isNonNullJSON(rawSKU) {
			if !addCandidate(rawSKU) {
				return "", false
			}
		}
	}
	if raw, ok := fields["sku"]; ok && !addCandidate(raw) {
		return "", false
	}
	if raw, ok := fields["item_id"]; ok && !addCandidate(raw) {
		return "", false
	}
	if len(candidates) == 0 {
		return "", false
	}
	sku := candidates[0]
	for _, other := range candidates[1:] {
		if other != sku {
			return "", false
		}
	}
	return sku, true
}

func clearInvalidatedHeaders(h http.Header) {
	if h == nil {
		return
	}
	h.Del("Content-Length")
	h.Del("Content-Digest")
	h.Del("ETag")
}
