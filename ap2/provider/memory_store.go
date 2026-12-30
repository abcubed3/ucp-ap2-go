package provider

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"sync"
	"time"

	"ap2.abcubed3.dev/mandate"
	"ap2.abcubed3.dev/verify"
)

const defaultMaxTokenEntries = 100_000

// TokenStatus tracks the lifecycle of an issued Credential Provider payment token.
type TokenStatus string

const (
	// TokenStatusReserved indicates budget is reserved while payment awaits MPP settlement.
	TokenStatusReserved TokenStatus = "reserved"
	// TokenStatusCommitted indicates a verified Success PaymentReceipt finalized settlement.
	TokenStatusCommitted TokenStatus = "committed"
	// TokenStatusRevoked indicates the token was revoked or rolled back via an Error receipt.
	TokenStatusRevoked TokenStatus = "revoked"
)

var (
	// ErrTokenNotFound indicates the payment token or closed reference does not exist in store.
	ErrTokenNotFound = errors.New("provider: payment token not found")
	// ErrTokenAlreadySettled indicates Commit or Release was attempted on an already finalized token.
	ErrTokenAlreadySettled = errors.New("provider: payment token already finalized")
	// ErrDuplicateReference indicates a ClosedPaymentReference has already been redeemed.
	ErrDuplicateReference = errors.New("provider: duplicate closed payment reference")
	// ErrInvalidConfig indicates missing required provider configuration or store parameters.
	ErrInvalidConfig = errors.New("provider: invalid configuration")
)

// TokenRecord represents a single issued scoped payment credential in [PaymentTokenStore].
type TokenRecord struct {
	TokenID                string
	ClosedPaymentReference string
	TransactionID          string
	BudgetKey              string
	Payee                  mandate.Merchant
	Amount                 mandate.Amount
	PaymentMandateChain    string
	Status                 TokenStatus
	RevokeReason           string
	IssuedAt               time.Time
	ExpiresAt              time.Time
}

// BudgetReserveRequest describes a budget-checked token reservation request.
type BudgetReserveRequest struct {
	Record              TokenRecord
	BudgetCurrency      string
	BudgetMax           int64
	RecurrenceFrequency string
	RecurrenceLocation  *time.Location
}

// PaymentTokenStore defines the atomic reservation, lookup, and receipt settlement
// SPI for multi-replica Credential Providers.
//
// Implementations must respect context cancellation when ctx is non-nil and
// return (or wrap with %w) the sentinel errors in this package and
// [ap2.abcubed3.dev/verify] so [CredentialProvider] maps failures to the
// normative AP2 Action Authorization receipt error codes.
//
// Multi-tenant deployments should isolate token records and budget ledgers by
// tenant (either via per-tenant store instances or by scoping keys using a
// tenant identifier carried in ctx).
type PaymentTokenStore interface {
	// Reserve atomically checks duplicate references, bounded capacity, budget
	// headroom (across reserved + committed spend when req.BudgetMax > 0),
	// currency equality, and recurrence waiting-window / single-in-flight rules
	// (when req.RecurrenceFrequency is non-empty and not "on_demand") before
	// inserting a [TokenStatusReserved] record keyed by both TokenID and
	// ClosedPaymentReference.
	//
	// Preconditions and contracts:
	//   - req.Record.ClosedPaymentReference and req.Record.TransactionID must be
	//     non-empty (otherwise return [ErrInvalidConfig]).
	//   - req.Record.Amount must pass Amount.Validate().
	//   - When req.Record.TokenID is empty, generate a unique, unpredictable ID
	//     (for example, CSPRNG hex).
	//   - Return [ErrDuplicateReference] if ClosedPaymentReference already exists.
	//   - Return [ErrInvalidConfig] on duplicate TokenID or when bounded capacity
	//     is reached.
	//   - Return [verify.ErrBudgetExceeded] on budget headroom overflow or
	//     currency mismatch.
	//   - Return [verify.ErrRecurrenceExceeded] when a recurrence reservation is
	//     already in flight or now precedes the next allowed recurrence boundary.
	//   - Return [verify.ErrUnresolvedConstraint] for unsupported recurrence
	//     frequencies.
	Reserve(ctx context.Context, req BudgetReserveRequest, now time.Time) (TokenRecord, error)

	// Commit transitions a [TokenStatusReserved] record identified by
	// closedPaymentReference to [TokenStatusCommitted], moving reserved spend and
	// use counts to committed totals and stamping the ledger's lastUsed timestamp
	// with the store clock. Returns [ErrTokenNotFound] if missing or
	// [ErrTokenAlreadySettled] if already committed or revoked.
	Commit(ctx context.Context, closedPaymentReference string) (TokenRecord, error)

	// Release transitions a [TokenStatusReserved] record identified by
	// closedPaymentReference to [TokenStatusRevoked], records reason, and
	// decrements reserved spend and use counts so budget headroom is restored.
	// Returns [ErrTokenNotFound] if missing or [ErrTokenAlreadySettled] if
	// already committed or revoked.
	Release(ctx context.Context, closedPaymentReference, reason string) (TokenRecord, error)

	// LookupByTokenID resolves a stored token record by TokenID, returning
	// (zero, false, nil) when not found.
	LookupByTokenID(ctx context.Context, tokenID string) (TokenRecord, bool, error)

	// HasReference reports whether closedPaymentReference exists in the store.
	// It plugs into receipt.VerifyOptions.HasReferenceInStore.
	//
	// Remote backends that need context cancellation, deadlines, or distinct
	// error reporting should also implement [ContextReferenceStore].
	HasReference(closedPaymentReference string) bool

	// CommittedAndReservedSpend returns total (reserved + committed) spend,
	// total (reserved + committed) use count, and the latest timestamp across
	// committed lastUsed and active reservation timestamps for budgetKey.
	// Unknown budget keys must return (0, 0, nil, nil).
	CommittedAndReservedSpend(ctx context.Context, budgetKey string) (pastSpend int64, totalUses int64, lastUsed *time.Time, err error)
}

// RecurrencePaymentTokenStore is an optional extension interface that a
// [PaymentTokenStore] may implement to atomically enforce `max_occurrences`
// alongside budget reservation in a single store roundtrip.
//
// Implementations must check committed + reserved uses against *maxOccurrences
// inside the same atomic lock or transaction as budget reservation and fail
// with [verify.ErrRecurrenceExceeded] without creating a token record or
// incrementing reserved uses when the limit has been reached.
// When a store does not implement this interface, [CredentialProvider] falls
// back to calling Reserve followed by a post-reserve CommittedAndReservedSpend
// check and compensating Release on concurrent breach.
type RecurrencePaymentTokenStore interface {
	ReserveWithRecurrence(ctx context.Context, req BudgetReserveRequest, maxOccurrences *int64, now time.Time) (TokenRecord, error)
}

// CommitAtPaymentTokenStore is an optional extension interface that a
// [PaymentTokenStore] may implement so [CredentialProvider.RecordPaymentReceipt]
// can stamp the ledger's lastUsed timestamp deterministically from the
// provider's configured Clock.
//
// When a store does not implement this interface, [CredentialProvider] falls
// back to [PaymentTokenStore.Commit].
type CommitAtPaymentTokenStore interface {
	CommitAt(ctx context.Context, closedPaymentReference string, now time.Time) (TokenRecord, error)
}

// ContextReferenceStore is an optional extension interface that a
// [PaymentTokenStore] may implement to perform context- and error-aware
// reference existence checks during [CredentialProvider.RecordPaymentReceipt].
//
// [CredentialProvider] verifies the receipt JWS signature and payload BEFORE
// calling HasReferenceContext so forged receipts cannot trigger backend
// lookups. If HasReferenceContext returns a non-nil error, it is propagated
// directly (distinct from missing-reference errors). If it returns (false, nil),
// [CredentialProvider] returns receipt.ErrUnknownReference.
type ContextReferenceStore interface {
	HasReferenceContext(ctx context.Context, closedPaymentReference string) (bool, error)
}

var (
	_ PaymentTokenStore           = (*MemoryPaymentTokenStore)(nil)
	_ RecurrencePaymentTokenStore = (*MemoryPaymentTokenStore)(nil)
	_ CommitAtPaymentTokenStore   = (*MemoryPaymentTokenStore)(nil)
	_ ContextReferenceStore       = (*MemoryPaymentTokenStore)(nil)
)

type budgetLedger struct {
	currency         string
	reserved         int64
	committed        int64
	reservedUses     int64
	uses             int64
	lastUsed         *time.Time
	activeReservedAt map[string]time.Time
}

type memoryPaymentTokenStoreConfig struct {
	maxEntries int
	clock      func() time.Time
}

// MemoryPaymentTokenStoreOption configures [NewMemoryPaymentTokenStoreWithOptions].
type MemoryPaymentTokenStoreOption func(*memoryPaymentTokenStoreConfig)

// WithMaxTokenEntries sets the maximum number of token records retained by
// [MemoryPaymentTokenStore]. Values <= 0 fall back to the default (100,000).
func WithMaxTokenEntries(n int) MemoryPaymentTokenStoreOption {
	return func(c *memoryPaymentTokenStoreConfig) {
		if n > 0 {
			c.maxEntries = n
		}
	}
}

// WithClock sets the clock used to stamp Commit timestamps when callers omit an
// explicit timestamp. A nil clock falls back to time.Now().UTC().
func WithClock(clock func() time.Time) MemoryPaymentTokenStoreOption {
	return func(c *memoryPaymentTokenStoreConfig) {
		if clock != nil {
			c.clock = clock
		}
	}
}

// MemoryPaymentTokenStore is a concurrency-safe in-memory implementation of
// [PaymentTokenStore], [RecurrencePaymentTokenStore],
// [CommitAtPaymentTokenStore], and [ContextReferenceStore].
type MemoryPaymentTokenStore struct {
	mu         sync.RWMutex
	maxEntries int
	clock      func() time.Time
	byRef      map[string]*TokenRecord
	byToken    map[string]string
	budgets    map[string]*budgetLedger
}

// NewMemoryPaymentTokenStore creates an empty [MemoryPaymentTokenStore] using
// default capacity bounds and the UTC system clock.
func NewMemoryPaymentTokenStore() *MemoryPaymentTokenStore {
	return NewMemoryPaymentTokenStoreWithOptions()
}

// NewMemoryPaymentTokenStoreWithClock creates an empty [MemoryPaymentTokenStore]
// that stamps Commit timestamps using clock (defaulting to time.Now().UTC()).
func NewMemoryPaymentTokenStoreWithClock(clock func() time.Time) *MemoryPaymentTokenStore {
	return NewMemoryPaymentTokenStoreWithOptions(WithClock(clock))
}

// NewMemoryPaymentTokenStoreWithOptions creates an empty
// [MemoryPaymentTokenStore] configured with opts.
func NewMemoryPaymentTokenStoreWithOptions(opts ...MemoryPaymentTokenStoreOption) *MemoryPaymentTokenStore {
	cfg := memoryPaymentTokenStoreConfig{
		maxEntries: defaultMaxTokenEntries,
		clock:      func() time.Time { return time.Now().UTC() },
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	return &MemoryPaymentTokenStore{
		maxEntries: cfg.maxEntries,
		clock:      cfg.clock,
		byRef:      make(map[string]*TokenRecord),
		byToken:    make(map[string]string),
		budgets:    make(map[string]*budgetLedger),
	}
}

func (s *MemoryPaymentTokenStore) now() time.Time {
	if s.clock == nil {
		return time.Now().UTC()
	}
	return s.clock().UTC()
}

func (s *MemoryPaymentTokenStore) entryLimit() int {
	if s.maxEntries <= 0 {
		return defaultMaxTokenEntries
	}
	return s.maxEntries
}

// Reserve atomically verifies budget headroom (when BudgetMax > 0) and records a
// reserved token entry keyed by both TokenID and ClosedPaymentReference.
func (s *MemoryPaymentTokenStore) Reserve(ctx context.Context, req BudgetReserveRequest, now time.Time) (TokenRecord, error) {
	return s.ReserveWithRecurrence(ctx, req, nil, now)
}

// ReserveWithRecurrence implements [RecurrencePaymentTokenStore], atomically
// verifying budget headroom (when BudgetMax > 0) and recurrence limits (when
// maxOccurrences != nil) under the same lock before mutating token or ledger state.
func (s *MemoryPaymentTokenStore) ReserveWithRecurrence(ctx context.Context, req BudgetReserveRequest, maxOccurrences *int64, now time.Time) (TokenRecord, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return TokenRecord{}, err
		}
	}
	rec := req.Record
	if rec.ClosedPaymentReference == "" {
		return TokenRecord{}, fmt.Errorf("%w: ClosedPaymentReference is required", ErrInvalidConfig)
	}
	if rec.TransactionID == "" {
		return TokenRecord{}, fmt.Errorf("%w: TransactionID is required", ErrInvalidConfig)
	}
	if err := rec.Amount.Validate(); err != nil {
		return TokenRecord{}, err
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if _, dup := s.byRef[rec.ClosedPaymentReference]; dup {
		return TokenRecord{}, ErrDuplicateReference
	}
	if len(s.byRef) >= s.entryLimit() {
		return TokenRecord{}, fmt.Errorf("%w: token store capacity reached", ErrInvalidConfig)
	}
	if rec.TokenID == "" {
		gen, err := randomID("tok_")
		if err != nil {
			return TokenRecord{}, err
		}
		rec.TokenID = gen
	}
	if _, dupTok := s.byToken[rec.TokenID]; dupTok {
		return TokenRecord{}, fmt.Errorf("%w: duplicate token id %q", ErrInvalidConfig, rec.TokenID)
	}

	if rec.BudgetKey != "" && req.BudgetMax > 0 {
		if req.BudgetCurrency != "" && rec.Amount.Currency != req.BudgetCurrency {
			return TokenRecord{}, fmt.Errorf("%w: budget currency %q != %q", verify.ErrBudgetExceeded, rec.Amount.Currency, req.BudgetCurrency)
		}
		ledger := s.budgets[rec.BudgetKey]
		var used int64
		if ledger != nil {
			if req.BudgetCurrency == "" && ledger.currency != "" && rec.Amount.Currency != "" && rec.Amount.Currency != ledger.currency {
				return TokenRecord{}, fmt.Errorf("%w: budget currency %q != %q", verify.ErrBudgetExceeded, rec.Amount.Currency, ledger.currency)
			}
			var ok bool
			used, ok = addInt64Checked(ledger.reserved, ledger.committed)
			if !ok {
				return TokenRecord{}, fmt.Errorf("%w: ledger total overflow", verify.ErrBudgetExceeded)
			}
		}
		if used > req.BudgetMax || rec.Amount.Amount > req.BudgetMax-used {
			return TokenRecord{}, fmt.Errorf("%w: amount %d + active/committed %d exceeds budget max %d", verify.ErrBudgetExceeded, rec.Amount.Amount, used, req.BudgetMax)
		}
	}

	if maxOccurrences != nil {
		var activeUses int64
		if rec.BudgetKey != "" {
			if ledger := s.budgets[rec.BudgetKey]; ledger != nil {
				var ok bool
				activeUses, ok = addInt64Checked(ledger.uses, ledger.reservedUses)
				if !ok {
					return TokenRecord{}, fmt.Errorf("%w: ledger uses overflow", verify.ErrRecurrenceExceeded)
				}
			}
		}
		if activeUses >= *maxOccurrences {
			return TokenRecord{}, fmt.Errorf("%w: active/committed uses %d reached max_occurrences %d", verify.ErrRecurrenceExceeded, activeUses, *maxOccurrences)
		}
	}

	if rec.BudgetKey != "" && req.RecurrenceFrequency != "" && req.RecurrenceFrequency != mandate.FrequencyOnDemand {
		if _, err := nextAllowedRecurrenceTime(now, req.RecurrenceFrequency, req.RecurrenceLocation); err != nil {
			return TokenRecord{}, err
		}
		if ledger := s.budgets[rec.BudgetKey]; ledger != nil {
			if len(ledger.activeReservedAt) > 0 || ledger.reservedUses > 0 {
				return TokenRecord{}, fmt.Errorf("%w: concurrent reservation in flight for recurrence frequency %s", verify.ErrRecurrenceExceeded, req.RecurrenceFrequency)
			}
			if latest := latestUsedTimestamp(ledger); latest != nil && !latest.IsZero() {
				nextAllowed, err := nextAllowedRecurrenceTime(*latest, req.RecurrenceFrequency, req.RecurrenceLocation)
				if err != nil {
					return TokenRecord{}, err
				}
				loc := req.RecurrenceLocation
				if loc == nil {
					loc = time.UTC
				}
				if now.In(loc).Before(nextAllowed) {
					return TokenRecord{}, fmt.Errorf("%w: recurrence frequency %s requires waiting until %s", verify.ErrRecurrenceExceeded, req.RecurrenceFrequency, nextAllowed.Format(time.RFC3339))
				}
			}
		}
	}
	if rec.BudgetKey != "" {
		ledger := s.budgets[rec.BudgetKey]
		if ledger != nil {
			if _, ok := addInt64Checked(ledger.reserved, rec.Amount.Amount); !ok {
				return TokenRecord{}, fmt.Errorf("%w: reserved spend overflow", verify.ErrBudgetExceeded)
			}
			if _, ok := addInt64Checked(ledger.reserved, ledger.committed); !ok {
				return TokenRecord{}, fmt.Errorf("%w: ledger total overflow", verify.ErrBudgetExceeded)
			}
			newReserved, _ := addInt64Checked(ledger.reserved, rec.Amount.Amount)
			if _, ok := addInt64Checked(newReserved, ledger.committed); !ok {
				return TokenRecord{}, fmt.Errorf("%w: ledger total overflow", verify.ErrBudgetExceeded)
			}
		}
	}

	rec.Status = TokenStatusReserved
	if rec.IssuedAt.IsZero() {
		rec.IssuedAt = now
	}
	cp := rec
	s.byRef[rec.ClosedPaymentReference] = &cp
	s.byToken[rec.TokenID] = rec.ClosedPaymentReference

	if rec.BudgetKey != "" {
		ledger := s.budgets[rec.BudgetKey]
		if ledger == nil {
			ledger = &budgetLedger{
				currency:         rec.Amount.Currency,
				activeReservedAt: make(map[string]time.Time, 1),
			}
			s.budgets[rec.BudgetKey] = ledger
		} else if ledger.currency == "" && rec.Amount.Currency != "" {
			ledger.currency = rec.Amount.Currency
		}
		if ledger.activeReservedAt == nil {
			ledger.activeReservedAt = make(map[string]time.Time, 1)
		}
		ledger.reserved += rec.Amount.Amount
		if ledger.reservedUses < math.MaxInt64 {
			ledger.reservedUses++
		}
		ledger.activeReservedAt[rec.ClosedPaymentReference] = now.UTC()
	}

	return cp, nil
}

// Commit finalizes a reserved token on a verified Success PaymentReceipt.
func (s *MemoryPaymentTokenStore) Commit(ctx context.Context, closedPaymentReference string) (TokenRecord, error) {
	return s.CommitAt(ctx, closedPaymentReference, s.now())
}

// CommitAt finalizes a reserved token on a verified Success PaymentReceipt,
// stamping the ledger's lastUsed timestamp with now (or the store clock when zero).
func (s *MemoryPaymentTokenStore) CommitAt(ctx context.Context, closedPaymentReference string, now time.Time) (TokenRecord, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return TokenRecord{}, err
		}
	}
	if now.IsZero() {
		now = s.now()
	}
	ts := now.UTC()

	s.mu.Lock()
	defer s.mu.Unlock()

	rec, ok := s.byRef[closedPaymentReference]
	if !ok {
		return TokenRecord{}, ErrTokenNotFound
	}
	if rec.Status != TokenStatusReserved {
		return TokenRecord{}, ErrTokenAlreadySettled
	}
	rec.Status = TokenStatusCommitted
	if rec.BudgetKey != "" {
		if ledger := s.budgets[rec.BudgetKey]; ledger != nil {
			if ledger.reserved >= rec.Amount.Amount {
				ledger.reserved -= rec.Amount.Amount
			} else {
				ledger.reserved = 0
			}
			if next, ok := addInt64Checked(ledger.committed, rec.Amount.Amount); ok {
				ledger.committed = next
			} else {
				ledger.committed = math.MaxInt64
			}
			if ledger.reservedUses > 0 {
				ledger.reservedUses--
			}
			if ledger.uses < math.MaxInt64 {
				ledger.uses++
			}
			delete(ledger.activeReservedAt, closedPaymentReference)
			ledger.lastUsed = &ts
		}
	}
	return *rec, nil
}

// Release releases reserved budget and revokes the token when a verified Error
// receipt or explicit revocation arrives.
func (s *MemoryPaymentTokenStore) Release(ctx context.Context, closedPaymentReference, reason string) (TokenRecord, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return TokenRecord{}, err
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	rec, ok := s.byRef[closedPaymentReference]
	if !ok {
		return TokenRecord{}, ErrTokenNotFound
	}
	if rec.Status != TokenStatusReserved {
		return TokenRecord{}, ErrTokenAlreadySettled
	}
	rec.Status = TokenStatusRevoked
	rec.RevokeReason = reason
	if rec.BudgetKey != "" {
		if ledger := s.budgets[rec.BudgetKey]; ledger != nil {
			if ledger.reserved >= rec.Amount.Amount {
				ledger.reserved -= rec.Amount.Amount
			} else {
				ledger.reserved = 0
			}
			if ledger.reservedUses > 0 {
				ledger.reservedUses--
			}
			delete(ledger.activeReservedAt, closedPaymentReference)
		}
	}
	return *rec, nil
}

// LookupByTokenID resolves a stored token record by TokenID.
func (s *MemoryPaymentTokenStore) LookupByTokenID(ctx context.Context, tokenID string) (TokenRecord, bool, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return TokenRecord{}, false, err
		}
	}
	s.mu.RLock()
	ref, ok := s.byToken[tokenID]
	if !ok {
		s.mu.RUnlock()
		return TokenRecord{}, false, nil
	}
	rec, ok := s.byRef[ref]
	if !ok {
		s.mu.RUnlock()
		return TokenRecord{}, false, nil
	}
	cp := *rec
	s.mu.RUnlock()
	return cp, true, nil
}

// HasReference implements `receipt.VerifyOptions.HasReferenceInStore`.
func (s *MemoryPaymentTokenStore) HasReference(closedPaymentReference string) bool {
	s.mu.RLock()
	_, ok := s.byRef[closedPaymentReference]
	s.mu.RUnlock()
	return ok
}

// HasReferenceContext implements [ContextReferenceStore], checking ctx
// cancellation before looking up closedPaymentReference under the read lock.
func (s *MemoryPaymentTokenStore) HasReferenceContext(ctx context.Context, closedPaymentReference string) (bool, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return false, err
		}
	}
	return s.HasReference(closedPaymentReference), nil
}

// CommittedAndReservedSpend returns cumulative reserved+committed spend and use count.
func (s *MemoryPaymentTokenStore) CommittedAndReservedSpend(ctx context.Context, budgetKey string) (int64, int64, *time.Time, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return 0, 0, nil, err
		}
	}
	s.mu.RLock()
	ledger := s.budgets[budgetKey]
	if ledger == nil {
		s.mu.RUnlock()
		return 0, 0, nil, nil
	}
	last := latestUsedTimestamp(ledger)
	totalSpend, ok := addInt64Checked(ledger.reserved, ledger.committed)
	if !ok {
		totalSpend = math.MaxInt64
	}
	totalUses, ok := addInt64Checked(ledger.uses, ledger.reservedUses)
	if !ok {
		totalUses = math.MaxInt64
	}
	s.mu.RUnlock()
	return totalSpend, totalUses, last, nil
}

func latestUsedTimestamp(ledger *budgetLedger) *time.Time {
	if ledger == nil {
		return nil
	}
	var latest time.Time
	var has bool
	if ledger.lastUsed != nil && !ledger.lastUsed.IsZero() {
		latest = *ledger.lastUsed
		has = true
	}
	for _, ts := range ledger.activeReservedAt {
		if !ts.IsZero() && (!has || ts.After(latest)) {
			latest = ts
			has = true
		}
	}
	if !has {
		return nil
	}
	cp := latest
	return &cp
}

func nextAllowedRecurrenceTime(lastUsed time.Time, frequency string, loc *time.Location) (time.Time, error) {
	if loc == nil {
		loc = time.UTC
	}
	lastLoc := lastUsed.In(loc)
	switch frequency {
	case mandate.FrequencyDaily:
		return lastLoc.AddDate(0, 0, 1), nil
	case mandate.FrequencyWeekly:
		return lastLoc.AddDate(0, 0, 7), nil
	case mandate.FrequencyBiweekly:
		return lastLoc.AddDate(0, 0, 14), nil
	case mandate.FrequencyMonthly:
		return lastLoc.AddDate(0, 1, 0), nil
	case mandate.FrequencyQuarterly:
		return lastLoc.AddDate(0, 3, 0), nil
	case mandate.FrequencyAnnually:
		return lastLoc.AddDate(1, 0, 0), nil
	default:
		return time.Time{}, fmt.Errorf("%w: unsupported recurrence frequency %q", verify.ErrUnresolvedConstraint, frequency)
	}
}

func addInt64Checked(a, b int64) (int64, bool) {
	if b > 0 && a > math.MaxInt64-b {
		return 0, false
	}
	if b < 0 && a < math.MinInt64-b {
		return 0, false
	}
	return a + b, true
}

func randomID(prefix string) (string, error) {
	var raw [12]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	buf := make([]byte, len(prefix)+24)
	copy(buf, prefix)
	hex.Encode(buf[len(prefix):], raw[:])
	return string(buf), nil
}
