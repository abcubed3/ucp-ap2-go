package ap2bridge

import (
	"cmp"
	"context"
	"crypto"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"sync"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ap2/receipt"
	"github.com/abcubed3/ucp-ap2-go/ap2/vdc"
	"github.com/abcubed3/ucp-ap2-go/ap2/verify"
	"github.com/abcubed3/ucp-ap2-go/ucp/negotiate"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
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
	// ErrMissingReceipt indicates a required CheckoutReceipt or PaymentReceipt is missing.
	ErrMissingReceipt = errors.New("ap2bridge: missing AP2 receipt")
	// ErrReceiptOrderMismatch indicates a receipt does not match the attached checkout or order.
	ErrReceiptOrderMismatch = errors.New("ap2bridge: receipt does not match checkout/order")
)

// RedemptionHook is an optional callback invoked by [VerifyCompletion] after
// cryptographic verification succeeds, allowing stateful callers to reject
// replayed JTIs or cumulative spending past an Open Mandate's MaxAmount.
type RedemptionHook func(ctx context.Context, summary *verify.VerifiedSummary) error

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
	// Checkout.RawJSON (or json.Marshal(Checkout)) is canonicalized without "ap2".
	Checkout        *schema.Checkout
	CompleteRequest *schema.CompleteCheckoutRequest
	CheckoutPayload []byte

	// AP2 optionally provides the parsed AP2CheckoutBlock directly. When nil,
	// VerifyCompletion extracts "ap2" from CompleteRequest.Extensions,
	// CompleteRequest.PaymentData.Extensions, or Checkout.
	AP2 *AP2CheckoutBlock

	UserPublicKey      *vdc.JWK
	AgentPublicKey     *vdc.JWK
	ExpectedMerchantID string
	ExpectedAudience   string
	ExpectedNonce      string

	VerifyOptions    verify.VerifyOptions
	RecordRedemption RedemptionHook
}

// VerifyCompletion enforces the UCP AP2 session security lock, verifies the
// Direct or Autonomous AP2 mandate chain against the checkout payload
// (canonicalized without top-level "ap2"), and invokes any configured
// [RedemptionHook] only if cryptographic verification succeeds.
func VerifyCompletion(ctx context.Context, in CompletionInput) (*verify.VerifiedSummary, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	if err := negotiate.EnforceSessionLock(in.PreviousSession, in.CurrentSession); err != nil {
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

	canonPayload, err := resolveCompletionPayload(in)
	if err != nil {
		return nil, err
	}

	vOpts := in.VerifyOptions
	if vOpts.Context == nil {
		vOpts.Context = ctx
	}

	var summary *verify.VerifiedSummary
	if block.OpenCheckoutMandate != "" || block.OpenPaymentMandate != "" {
		summary, err = verify.VerifyAutonomous(verify.AutonomousInput{
			OpenCheckoutVDC:    block.OpenCheckoutMandate,
			OpenPaymentVDC:     block.OpenPaymentMandate,
			ClosedCheckoutVDC:  block.CheckoutMandate,
			ClosedPaymentVDC:   block.PaymentMandate,
			CheckoutPayload:    canonPayload,
			UserPublicKey:      in.UserPublicKey,
			AgentPublicKey:     in.AgentPublicKey,
			ExpectedMerchantID: in.ExpectedMerchantID,
			ExpectedAudience:   in.ExpectedAudience,
			ExpectedNonce:      in.ExpectedNonce,
		}, vOpts)
	} else {
		summary, err = verify.VerifyDirect(verify.DirectInput{
			ClosedCheckoutVDC:  block.CheckoutMandate,
			ClosedPaymentVDC:   block.PaymentMandate,
			CheckoutPayload:    canonPayload,
			UserPublicKey:      in.UserPublicKey,
			ExpectedMerchantID: in.ExpectedMerchantID,
			ExpectedAudience:   in.ExpectedAudience,
			ExpectedNonce:      in.ExpectedNonce,
		}, vOpts)
	}
	if err != nil {
		return nil, err
	}

	if in.RecordRedemption != nil {
		if err := in.RecordRedemption(ctx, summary); err != nil {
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
	}
	if in.Checkout != nil {
		if b, ok, err := ExtractAP2Block(in.Checkout); err != nil {
			return nil, err
		} else if ok {
			candidates = append(candidates, b)
		}
	}

	if len(candidates) == 0 {
		return nil, ErrMissingAP2Block
	}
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
	return &merged, nil
}

func resolveCompletionPayload(in CompletionInput) ([]byte, error) {
	if len(in.CheckoutPayload) > 0 {
		return CanonicalCheckoutWithoutAP2(in.CheckoutPayload)
	}
	if in.Checkout == nil {
		if in.VerifyOptions.AllowMissingCheckoutPayload {
			return nil, nil
		}
		return nil, fmt.Errorf("%w: checkout or checkout payload is required", ErrInvalidCheckoutJSON)
	}
	raw := in.Checkout.RawJSON
	if len(raw) == 0 {
		var err error
		raw, err = json.Marshal(in.Checkout)
		if err != nil {
			return nil, fmt.Errorf("marshaling checkout: %w", err)
		}
	}
	return CanonicalCheckoutWithoutAP2(raw)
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

const redemptionClockSkewMargin = 5 * time.Minute

type openBudgetLedger struct {
	currency string
	spent    int64
}

type ttlEntry[V any] struct {
	val       V
	expiresAt time.Time
}

type ttlTable[V any] struct {
	items map[string]ttlEntry[V]
}

func (t *ttlTable[V]) get(key string, now time.Time) (V, time.Time, bool) {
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
		delete(t.items, key)
		var zero V
		return zero, time.Time{}, false
	}
	return ent.val, ent.expiresAt, true
}

func (t *ttlTable[V]) has(key string, now time.Time) bool {
	_, _, ok := t.get(key, now)
	return ok
}

func (t *ttlTable[V]) purgeExpired(now time.Time) {
	for k, ent := range t.items {
		if !ent.expiresAt.IsZero() && !now.Before(ent.expiresAt) {
			delete(t.items, k)
		}
	}
}

func (t *ttlTable[V]) canPut(key string, limit int, now time.Time) bool {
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

func (t *ttlTable[V]) put(key string, val V, expiresAt time.Time) {
	if t.items == nil {
		t.items = make(map[string]ttlEntry[V])
	}
	t.items[key] = ttlEntry[V]{val: val, expiresAt: expiresAt}
}

func (t *ttlTable[V]) del(key string) {
	if t.items != nil {
		delete(t.items, key)
	}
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
// reference [RedemptionHook] enforcing closed-mandate JTI/digest replay
// protection and cumulative Open Payment Mandate spend accounting across
// concurrent redemptions. Unexpired records are never evicted before their
// mandate expiry; if a table fills with active records, [ErrCapacityExceeded]
// is returned. Its zero value is ready for immediate use.
type RedemptionGuard struct {
	mu          sync.Mutex
	maxEntries  int
	clock       func() time.Time
	defaultTTL  time.Duration
	seenJTIs    mandatePairTable
	seenDigests mandatePairTable
	openSpent   ttlTable[openBudgetLedger]
}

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

// RedemptionReservation represents an in-flight two-phase reservation acquired
// from [RedemptionGuard.Reserve]. Call [RedemptionReservation.Commit] once
// downstream settlement/completion succeeds, or [RedemptionReservation.Release]
// (typically via defer) to roll back the JTI, digest, and budget spend on failure.
type RedemptionReservation struct {
	guard     *RedemptionGuard
	mu        sync.Mutex
	done      bool
	ccJTI     string
	cpJTI     string
	chkHash   string
	payHash   string
	openKey   string
	trackOpen bool
	delta     int64
}

// Commit finalizes the reservation so subsequent calls to [Release] are no-ops.
func (r *RedemptionReservation) Commit() {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.done = true
	r.mu.Unlock()
}

// Release rolls back an uncommitted reservation, freeing its JTI/digest entries
// and returning its reserved spend to the Open Mandate budget. It is safe to
// call multiple times or after [Commit] (in which case it is a no-op).
func (r *RedemptionReservation) Release() {
	if r == nil {
		return
	}
	r.mu.Lock()
	if r.done || r.guard == nil {
		r.mu.Unlock()
		return
	}
	r.done = true
	g := r.guard
	r.mu.Unlock()

	g.mu.Lock()
	defer g.mu.Unlock()
	if r.ccJTI != "" {
		g.seenJTIs.checkout.del(r.ccJTI)
	}
	if r.cpJTI != "" {
		g.seenJTIs.payment.del(r.cpJTI)
	}
	if r.chkHash != "" {
		g.seenDigests.checkout.del(r.chkHash)
	}
	if r.payHash != "" {
		g.seenDigests.payment.del(r.payHash)
	}
	if r.trackOpen && r.openKey != "" {
		now := g.now()
		if cur, exp, ok := g.openSpent.get(r.openKey, now); ok {
			cur.spent -= r.delta
			if cur.spent <= 0 {
				g.openSpent.del(r.openKey)
			} else {
				g.openSpent.put(r.openKey, cur, exp)
			}
		}
	}
}

// Reserve atomically checks for closed-mandate replay, cumulative Open Mandate
// budget exhaustion, and active table capacity, reserving the redemption until
// either [RedemptionReservation.Commit] or [RedemptionReservation.Release] is called.
func (g *RedemptionGuard) Reserve(_ context.Context, summary *verify.VerifiedSummary) (*RedemptionReservation, error) {
	if summary == nil {
		return nil, fmt.Errorf("%w: nil verified summary", ErrReplayDetected)
	}

	g.mu.Lock()
	defer g.mu.Unlock()

	now := g.now()
	limit := g.limit()
	defaultTTL := g.ttl()

	if summary.ClosedCheckoutJTI != "" && g.seenJTIs.checkout.has(summary.ClosedCheckoutJTI, now) {
		return nil, fmt.Errorf("%w: duplicate closed checkout jti %q", ErrReplayDetected, summary.ClosedCheckoutJTI)
	}
	if summary.ClosedPaymentJTI != "" && g.seenJTIs.payment.has(summary.ClosedPaymentJTI, now) {
		return nil, fmt.Errorf("%w: duplicate closed payment jti %q", ErrReplayDetected, summary.ClosedPaymentJTI)
	}
	if summary.CheckoutMandateHash != "" && g.seenDigests.checkout.has(summary.CheckoutMandateHash, now) {
		return nil, fmt.Errorf("%w: duplicate checkout mandate digest", ErrReplayDetected)
	}
	if summary.PaymentMandateHash != "" && g.seenDigests.payment.has(summary.PaymentMandateHash, now) {
		return nil, fmt.Errorf("%w: duplicate payment mandate digest", ErrReplayDetected)
	}

	openKey := cmp.Or(summary.OpenPaymentMandateHash, summary.OpenPaymentJTI, summary.OpenPaymentMandateID)
	var nextLedger openBudgetLedger
	var trackOpen bool
	if openKey != "" && summary.OpenPaymentMaxAmount.AmountMinor > 0 {
		trackOpen = true
		cur, _, _ := g.openSpent.get(openKey, now)
		if cur.currency != "" && cur.currency != summary.Amount.Currency {
			return nil, fmt.Errorf("%w: currency mismatch %q vs %q", ErrCumulativeBudgetExceeded, summary.Amount.Currency, cur.currency)
		}
		if summary.OpenPaymentMaxAmount.Currency != "" && summary.Amount.Currency != summary.OpenPaymentMaxAmount.Currency {
			return nil, fmt.Errorf("%w: payment currency %q != max_amount currency %q", ErrCumulativeBudgetExceeded, summary.Amount.Currency, summary.OpenPaymentMaxAmount.Currency)
		}
		if summary.Amount.AmountMinor < 0 || cur.spent > math.MaxInt64-summary.Amount.AmountMinor {
			return nil, fmt.Errorf("%w: invalid cumulative amount", ErrCumulativeBudgetExceeded)
		}
		total := cur.spent + summary.Amount.AmountMinor
		if total > summary.OpenPaymentMaxAmount.AmountMinor {
			return nil, fmt.Errorf(
				"%w: cumulative spend %d %s exceeds open mandate cap %d %s",
				ErrCumulativeBudgetExceeded,
				total, summary.Amount.Currency,
				summary.OpenPaymentMaxAmount.AmountMinor, summary.OpenPaymentMaxAmount.Currency,
			)
		}
		nextLedger = openBudgetLedger{
			currency: cmp.Or(cur.currency, summary.Amount.Currency),
			spent:    total,
		}
	}

	// Verify capacity across all tables before mutating any state (fail closed,
	// never evicting unexpired replay-protection or budget entries).
	if summary.ClosedCheckoutJTI != "" && !g.seenJTIs.checkout.canPut(summary.ClosedCheckoutJTI, limit, now) {
		return nil, fmt.Errorf("%w: closed checkout jti table full (%d active)", ErrCapacityExceeded, limit)
	}
	if summary.ClosedPaymentJTI != "" && !g.seenJTIs.payment.canPut(summary.ClosedPaymentJTI, limit, now) {
		return nil, fmt.Errorf("%w: closed payment jti table full (%d active)", ErrCapacityExceeded, limit)
	}
	if summary.CheckoutMandateHash != "" && !g.seenDigests.checkout.canPut(summary.CheckoutMandateHash, limit, now) {
		return nil, fmt.Errorf("%w: checkout digest table full (%d active)", ErrCapacityExceeded, limit)
	}
	if summary.PaymentMandateHash != "" && !g.seenDigests.payment.canPut(summary.PaymentMandateHash, limit, now) {
		return nil, fmt.Errorf("%w: payment digest table full (%d active)", ErrCapacityExceeded, limit)
	}
	if trackOpen && !g.openSpent.canPut(openKey, limit, now) {
		return nil, fmt.Errorf("%w: open mandate budget table full (%d active)", ErrCapacityExceeded, limit)
	}

	// Reserve entries atomically only after all checks pass.
	ccExp := entryExpiry(summary.ClosedCheckoutExpiresAt, now, defaultTTL)
	cpExp := entryExpiry(summary.ClosedPaymentExpiresAt, now, defaultTTL)
	opExp := entryExpiry(summary.OpenPaymentExpiresAt, now, defaultTTL)

	if summary.ClosedCheckoutJTI != "" {
		g.seenJTIs.checkout.put(summary.ClosedCheckoutJTI, struct{}{}, ccExp)
	}
	if summary.ClosedPaymentJTI != "" {
		g.seenJTIs.payment.put(summary.ClosedPaymentJTI, struct{}{}, cpExp)
	}
	if summary.CheckoutMandateHash != "" {
		g.seenDigests.checkout.put(summary.CheckoutMandateHash, struct{}{}, ccExp)
	}
	if summary.PaymentMandateHash != "" {
		g.seenDigests.payment.put(summary.PaymentMandateHash, struct{}{}, cpExp)
	}
	if trackOpen {
		g.openSpent.put(openKey, nextLedger, opExp)
	}

	return &RedemptionReservation{
		guard:     g,
		ccJTI:     summary.ClosedCheckoutJTI,
		cpJTI:     summary.ClosedPaymentJTI,
		chkHash:   summary.CheckoutMandateHash,
		payHash:   summary.PaymentMandateHash,
		openKey:   openKey,
		trackOpen: trackOpen,
		delta:     summary.Amount.AmountMinor,
	}, nil
}

// RecordRedemption implements [RedemptionHook], atomically checking for closed
// mandate replay and cumulative budget exhaustion before committing the spend.
func (g *RedemptionGuard) RecordRedemption(ctx context.Context, summary *verify.VerifiedSummary) error {
	res, err := g.Reserve(ctx, summary)
	if err != nil {
		return err
	}
	res.Commit()
	return nil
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
	if len(checkout.RawJSON) > 0 {
		updated, err := updateRawJSONAP2(checkout.RawJSON, block)
		if err != nil {
			return err
		}
		checkout.RawJSON = updated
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
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidCheckoutJSON, err)
	}
	if obj == nil {
		return nil, fmt.Errorf("%w: expected JSON object", ErrInvalidCheckoutJSON)
	}
	blockBytes, err := json.Marshal(block)
	if err != nil {
		return nil, fmt.Errorf("encoding ap2 block: %w", err)
	}
	obj[AP2BlockKey] = blockBytes
	return json.Marshal(obj)
}

// VerifyReceiptsInput configures [VerifyReceipts].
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
		if ordTotalAmount, ok := findTotalEntry(ord.Totals); ok && chkRec.Total.AmountMinor != ordTotalAmount {
			return fmt.Errorf("%w: checkout receipt amount %d != order total %d", ErrReceiptOrderMismatch, chkRec.Total.AmountMinor, ordTotalAmount)
		}
	}

	if in.Checkout != nil {
		if in.Checkout.Currency != "" && chkRec.Total.Currency != in.Checkout.Currency {
			return fmt.Errorf("%w: checkout receipt currency %q != checkout currency %q", ErrReceiptOrderMismatch, chkRec.Total.Currency, in.Checkout.Currency)
		}
		if ord == nil {
			if chkTotalAmount, ok := findTotalEntry(in.Checkout.Totals); ok && chkRec.Total.AmountMinor != chkTotalAmount {
				return fmt.Errorf("%w: checkout receipt amount %d != checkout total %d", ErrReceiptOrderMismatch, chkRec.Total.AmountMinor, chkTotalAmount)
			}
		}
	}

	return nil
}

func findTotalEntry(totals []schema.Total) (int64, bool) {
	for _, t := range totals {
		if t.Type == "total" {
			return t.Amount, true
		}
	}
	return 0, false
}
