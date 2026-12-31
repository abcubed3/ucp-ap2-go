package agent

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"math"
	"sync"
	"time"

	"ap2.abcubed3.dev/mandate"
)

const (
	defaultMaxMandateEntries    = 100_000
	defaultMaxUsedPeriods       = 10_000
	defaultTerminalRetentionTTL = 24 * time.Hour
)

type storeRecord struct {
	data        StoredMandate
	usedPeriods map[string]struct{}
	terminalAt  time.Time
	prev        *storeRecord
	next        *storeRecord
	inActive    bool
}

type memoryMandateStoreConfig struct {
	maxEntries           int
	maxUsedPeriods       int
	clock                func() time.Time
	terminalRetentionTTL time.Duration
	sweepInterval        time.Duration
}

// MemoryMandateStoreOption configures [NewMemoryMandateStoreWithOptions].
type MemoryMandateStoreOption func(*memoryMandateStoreConfig)

// WithMaxMandateEntries sets the maximum number of registered mandate handles
// retained by [MemoryMandateStore]. Values <= 0 fall back to the default (100,000).
func WithMaxMandateEntries(n int) MemoryMandateStoreOption {
	return func(c *memoryMandateStoreConfig) {
		if n > 0 {
			c.maxEntries = n
		}
	}
}

// WithMaxUsedPeriods sets the maximum number of committed recurrence period keys
// retained per mandate handle. Values <= 0 fall back to the default (10,000).
func WithMaxUsedPeriods(n int) MemoryMandateStoreOption {
	return func(c *memoryMandateStoreConfig) {
		if n > 0 {
			c.maxUsedPeriods = n
		}
	}
}

// WithClock sets the clock used when callers omit timestamps (zero CreatedAt or
// zero now). A nil clock falls back to time.Now().UTC().
func WithClock(clock func() time.Time) MemoryMandateStoreOption {
	return func(c *memoryMandateStoreConfig) {
		if clock != nil {
			c.clock = clock
		}
	}
}

// WithTerminalRetentionTTL sets how long terminal ([StatusExpired],
// [StatusRevoked], and [StatusExhausted]) handles are retained before eviction
// by [MemoryMandateStore.ReclaimExpired] or capacity-pressured fallback sweeps.
// Negative durations are ignored; the default is 24 hours.
func WithTerminalRetentionTTL(d time.Duration) MemoryMandateStoreOption {
	return func(c *memoryMandateStoreConfig) {
		if d >= 0 {
			c.terminalRetentionTTL = d
		}
	}
}

// WithSweepInterval starts an opt-in background sweeper goroutine that invokes
// [MemoryMandateStore.ReclaimExpired] every d. Callers that enable background
// sweeping must call [MemoryMandateStore.Close] when done to stop the
// goroutine. Non-positive durations are ignored (disabled by default).
func WithSweepInterval(d time.Duration) MemoryMandateStoreOption {
	return func(c *memoryMandateStoreConfig) {
		if d > 0 {
			c.sweepInterval = d
		}
	}
}

// MemoryMandateStore is a concurrency-safe, mutex-synchronized in-memory
// implementation of [MandateStore], [SignLeaseUsageStore], and
// [ReclaimableMandateStore] enforcing atomic leases, TTL expiry, and
// recurrence-window deduplication.
type MemoryMandateStore struct {
	mu                   sync.RWMutex
	maxEntries           int
	maxUsedPeriods       int
	clock                func() time.Time
	terminalRetentionTTL time.Duration
	records              map[MandateHandleID]*storeRecord
	activeHead           *storeRecord
	activeTail           *storeRecord
	activeCount          int

	sweeperMu     sync.Mutex
	sweeperCancel context.CancelFunc
	sweeperDone   chan struct{}
	closed        bool
}

// NewMemoryMandateStore creates an empty [MemoryMandateStore] using default
// capacity bounds and the UTC system clock.
func NewMemoryMandateStore() *MemoryMandateStore {
	return NewMemoryMandateStoreWithOptions()
}

// NewMemoryMandateStoreWithOptions creates an empty [MemoryMandateStore]
// configured with opts.
func NewMemoryMandateStoreWithOptions(opts ...MemoryMandateStoreOption) *MemoryMandateStore {
	cfg := memoryMandateStoreConfig{
		maxEntries:           defaultMaxMandateEntries,
		maxUsedPeriods:       defaultMaxUsedPeriods,
		clock:                func() time.Time { return time.Now().UTC() },
		terminalRetentionTTL: defaultTerminalRetentionTTL,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	s := &MemoryMandateStore{
		maxEntries:           cfg.maxEntries,
		maxUsedPeriods:       cfg.maxUsedPeriods,
		clock:                cfg.clock,
		terminalRetentionTTL: cfg.terminalRetentionTTL,
		records:              make(map[MandateHandleID]*storeRecord),
	}
	if cfg.sweepInterval > 0 {
		s.StartSweeper(context.Background(), cfg.sweepInterval)
	}
	return s
}

func (s *MemoryMandateStore) now() time.Time {
	if s.clock == nil {
		return time.Now().UTC()
	}
	return s.clock().UTC()
}

func (s *MemoryMandateStore) entryLimit() int {
	if s.maxEntries <= 0 {
		return defaultMaxMandateEntries
	}
	return s.maxEntries
}

func (s *MemoryMandateStore) periodLimit() int {
	if s.maxUsedPeriods <= 0 {
		return defaultMaxUsedPeriods
	}
	return s.maxUsedPeriods
}

// Register stores an entry under an existing or newly generated CSPRNG [MandateHandleID].
func (s *MemoryMandateStore) Register(ctx context.Context, entry StoredMandate) (MandateHandleID, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return "", err
		}
	}
	if entry.RawToken == "" {
		return "", fmt.Errorf("%w: RawToken is required", ErrInvalidHandle)
	}
	if entry.Kind != KindOpenCheckout && entry.Kind != KindOpenPayment {
		return "", fmt.Errorf("%w: unsupported mandate kind %q", ErrInvalidHandle, entry.Kind)
	}
	if entry.ExpiresAt.IsZero() {
		return "", fmt.Errorf("%w: ExpiresAt is required", ErrInvalidHandle)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	id := entry.ID
	if id == "" {
		gen, err := randomHexID("mnd_")
		if err != nil {
			return "", err
		}
		id = MandateHandleID(gen)
	}
	if _, exists := s.records[id]; exists {
		return "", fmt.Errorf("%w: duplicate handle id %q", ErrInvalidHandle, id)
	}
	if len(s.records) >= s.entryLimit() {
		s.reclaimExpiredLocked(s.now())
	}
	if len(s.records) >= s.entryLimit() {
		return "", fmt.Errorf("%w: store capacity reached", ErrInvalidHandle)
	}

	cp := cloneStoredMandate(entry)
	cp.ID = id
	if cp.Status == "" {
		cp.Status = StatusActive
	}
	if cp.CreatedAt.IsZero() {
		cp.CreatedAt = s.now()
	}

	rec := &storeRecord{
		data:        cp,
		usedPeriods: make(map[string]struct{}),
	}
	if isTerminalStatus(rec.data.Status) {
		if rec.data.Status == StatusExpired && !rec.data.ExpiresAt.IsZero() {
			rec.terminalAt = rec.data.ExpiresAt
		} else {
			rec.terminalAt = rec.data.CreatedAt
		}
	}
	s.records[id] = rec
	if isActiveStatus(rec.data.Status) {
		s.linkActive(rec)
	}
	return id, nil
}

// Get returns a defensive copy of the stored handle.
func (s *MemoryMandateStore) Get(ctx context.Context, id MandateHandleID) (*StoredMandate, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	s.mu.RLock()
	rec, ok := s.records[id]
	if !ok {
		s.mu.RUnlock()
		return nil, ErrHandleNotFound
	}
	cp := cloneStoredMandate(rec.data)
	s.mu.RUnlock()
	return &cp, nil
}

// ListActive returns non-sensitive [HandleSummary] metadata for active, non-expired handles.
func (s *MemoryMandateStore) ListActive(ctx context.Context, now time.Time) ([]HandleSummary, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	if now.IsZero() {
		now = s.now()
	}
	// Fast path: scan active list under RLock; upgrade to write lock only if an active record is due to expire.
	s.mu.RLock()
	needsExpire := false
	for rec := s.activeHead; rec != nil; rec = rec.next {
		if rec.data.Status == StatusActive && !rec.data.ExpiresAt.IsZero() && !rec.data.ExpiresAt.After(now) {
			needsExpire = true
			break
		}
	}
	if !needsExpire {
		out := make([]HandleSummary, 0, s.activeCount)
		for rec := s.activeHead; rec != nil; rec = rec.next {
			if isActiveStatus(rec.data.Status) {
				out = append(out, summarizeRecord(rec))
			}
		}
		s.mu.RUnlock()
		return out, nil
	}
	s.mu.RUnlock()

	s.mu.Lock()
	defer s.mu.Unlock()

	out := make([]HandleSummary, 0, s.activeCount)
	for rec := s.activeHead; rec != nil; {
		next := rec.next
		s.expireRecordIfDue(rec, now)
		if isActiveStatus(rec.data.Status) {
			out = append(out, summarizeRecord(rec))
		}
		rec = next
	}
	return out, nil
}

// Revoke transitions a handle to [StatusRevoked] so future signing attempts fail closed.
func (s *MemoryMandateStore) Revoke(ctx context.Context, id MandateHandleID) error {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	rec, ok := s.records[id]
	if !ok {
		return ErrHandleNotFound
	}
	rec.data.Status = StatusRevoked
	if rec.terminalAt.IsZero() {
		rec.terminalAt = s.now()
	}
	s.unlinkActive(rec)
	return nil
}

var (
	_ MandateStore            = (*MemoryMandateStore)(nil)
	_ SignLeaseUsageStore     = (*MemoryMandateStore)(nil)
	_ ReclaimableMandateStore = (*MemoryMandateStore)(nil)
)

// AcquireSignLease atomically reserves an exclusive signing lease on id, failing
// with [ErrDoubleSpendInFlight] whenever another un-rejected presentation is active.
func (s *MemoryMandateStore) AcquireSignLease(ctx context.Context, id MandateHandleID, now time.Time, amount mandate.Amount, periodKey string) (string, error) {
	leaseID, _, err := s.AcquireSignLeaseWithUsage(ctx, id, now, amount, periodKey)
	return leaseID, err
}

// AcquireSignLeaseWithUsage implements [SignLeaseUsageStore], atomically
// reserving an exclusive signing lease on id and returning a defensive copy of
// the handle's authoritative [UsageStats] under the same lock.
func (s *MemoryMandateStore) AcquireSignLeaseWithUsage(ctx context.Context, id MandateHandleID, now time.Time, amount mandate.Amount, periodKey string) (string, UsageStats, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return "", UsageStats{}, err
		}
	}
	if now.IsZero() {
		now = s.now()
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	rec, ok := s.records[id]
	if !ok {
		return "", UsageStats{}, ErrHandleNotFound
	}
	s.expireRecordIfDue(rec, now)
	switch rec.data.Status {
	case StatusRevoked:
		return "", UsageStats{}, ErrHandleRevoked
	case StatusExpired:
		return "", UsageStats{}, ErrHandleExpired
	case StatusExhausted:
		return "", UsageStats{}, ErrHandleExhausted
	case StatusInFlight:
		return "", UsageStats{}, ErrDoubleSpendInFlight
	case StatusActive:
	default:
		return "", UsageStats{}, fmt.Errorf("%w: unexpected status %q", ErrInvalidHandle, rec.data.Status)
	}
	if rec.data.ActiveLease != nil {
		return "", UsageStats{}, ErrDoubleSpendInFlight
	}
	if amount.Amount < 0 {
		return "", UsageStats{}, fmt.Errorf("%w: amount must be non-negative", ErrInvalidHandle)
	}
	if rec.data.Usage.Currency != "" && amount.Currency != "" && amount.Amount > 0 && amount.Currency != rec.data.Usage.Currency {
		return "", UsageStats{}, fmt.Errorf("%w: currency %q does not match handle currency %q", ErrInvalidHandle, amount.Currency, rec.data.Usage.Currency)
	}
	if periodKey != "" {
		if _, used := rec.usedPeriods[periodKey]; used {
			return "", UsageStats{}, fmt.Errorf("%w: period %q already executed", ErrDoubleSpendBlocked, periodKey)
		}
		if len(rec.usedPeriods) >= s.periodLimit() {
			return "", UsageStats{}, fmt.Errorf("%w: recurrence period history capacity reached", ErrInvalidHandle)
		}
	}

	leaseID, err := randomHexID("lease_")
	if err != nil {
		return "", UsageStats{}, err
	}
	rec.data.Status = StatusInFlight
	rec.data.ActiveLease = &SignLease{
		LeaseID:    leaseID,
		Amount:     amount,
		PeriodKey:  periodKey,
		AcquiredAt: now,
	}
	return leaseID, cloneUsageStats(rec.data.Usage), nil
}

// AttachLeaseReference binds the canonical `ClosedMandateJWT` digest to leaseID.
func (s *MemoryMandateStore) AttachLeaseReference(ctx context.Context, id MandateHandleID, leaseID, closedReference string) error {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	if closedReference == "" {
		return fmt.Errorf("%w: closedReference is required", ErrInvalidHandle)
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	rec, ok := s.records[id]
	if !ok {
		return ErrHandleNotFound
	}
	if rec.data.ActiveLease == nil || subtle.ConstantTimeCompare([]byte(rec.data.ActiveLease.LeaseID), []byte(leaseID)) != 1 {
		return ErrLeaseMismatch
	}
	if rec.data.ActiveLease.ClosedReference != "" && subtle.ConstantTimeCompare([]byte(rec.data.ActiveLease.ClosedReference), []byte(closedReference)) != 1 {
		return ErrLeaseMismatch
	}
	rec.data.ActiveLease.ClosedReference = closedReference
	return nil
}

// ReleaseLeaseOnSignError rolls back an unattached lease if local delegation/signing
// failed before returning a Closed presentation to the caller.
func (s *MemoryMandateStore) ReleaseLeaseOnSignError(ctx context.Context, id MandateHandleID, leaseID string) error {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	rec, ok := s.records[id]
	if !ok {
		return ErrHandleNotFound
	}
	if rec.data.ActiveLease == nil || subtle.ConstantTimeCompare([]byte(rec.data.ActiveLease.LeaseID), []byte(leaseID)) != 1 {
		return ErrLeaseMismatch
	}
	if rec.data.ActiveLease.ClosedReference != "" {
		return ErrLeaseMismatch
	}
	rec.data.ActiveLease = nil
	if rec.data.Status == StatusInFlight {
		rec.data.Status = StatusActive
	}
	return nil
}

// RecordReceipt verifies that closedReference matches the handle's active in-flight
// lease and transitions state: unlocked to [StatusActive] on Rejection (`!isSuccess`),
// or updated usage / [StatusExhausted] on `"Success"`.
func (s *MemoryMandateStore) RecordReceipt(ctx context.Context, id MandateHandleID, isSuccess bool, closedReference string, now time.Time) error {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	if now.IsZero() {
		now = s.now()
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	rec, ok := s.records[id]
	if !ok {
		return ErrHandleNotFound
	}
	lease := rec.data.ActiveLease
	if lease == nil || lease.ClosedReference == "" {
		return ErrLeaseMismatch
	}
	if subtle.ConstantTimeCompare([]byte(lease.ClosedReference), []byte(closedReference)) != 1 {
		return ErrLeaseMismatch
	}

	rec.data.ActiveLease = nil
	if !isSuccess {
		if rec.data.Status == StatusInFlight {
			rec.data.Status = StatusActive
			s.expireRecordIfDue(rec, now)
		}
		return nil
	}

	if rec.data.Usage.TotalUses < math.MaxInt64 {
		rec.data.Usage.TotalUses++
	}
	if lease.Amount.Amount > 0 {
		if rec.data.Usage.Currency == "" {
			rec.data.Usage.Currency = lease.Amount.Currency
		}
		if rec.data.Usage.PastSpend > math.MaxInt64-lease.Amount.Amount {
			rec.data.Usage.PastSpend = math.MaxInt64
		} else {
			rec.data.Usage.PastSpend += lease.Amount.Amount
		}
	}
	ts := now
	rec.data.Usage.LastUsedAt = &ts
	if lease.PeriodKey != "" {
		rec.usedPeriods[lease.PeriodKey] = struct{}{}
	}
	if rec.data.OneShot {
		rec.data.Status = StatusExhausted
		rec.terminalAt = now
		s.unlinkActive(rec)
	} else {
		rec.data.Status = StatusActive
		s.expireRecordIfDue(rec, now)
		if isActiveStatus(rec.data.Status) {
			s.linkActive(rec)
		}
	}
	return nil
}

// ConfirmNotExecuted explicitly unlocks an orphaned in-flight handle after an
// out-of-band check proves no settlement occurred (or on Human-Present override).
func (s *MemoryMandateStore) ConfirmNotExecuted(ctx context.Context, id MandateHandleID, reason string) error {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	if reason == "" {
		return fmt.Errorf("%w: non-execution confirmation reason is required", ErrInvalidHandle)
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	rec, ok := s.records[id]
	if !ok {
		return ErrHandleNotFound
	}
	if rec.data.ActiveLease == nil && rec.data.Status != StatusInFlight {
		return nil
	}
	rec.data.ActiveLease = nil
	if rec.data.Status == StatusInFlight {
		rec.data.Status = StatusActive
	}
	return nil
}

// ReclaimExpired implements [ReclaimableMandateStore], transitioning due
// [StatusActive] handles to [StatusExpired] and deleting terminal handles
// ([StatusExpired], [StatusRevoked], [StatusExhausted]) whose retention TTL
// has elapsed from records, while preserving active and [StatusInFlight]
// handles.
func (s *MemoryMandateStore) ReclaimExpired(ctx context.Context, now time.Time) (int, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
	}
	if now.IsZero() {
		now = s.now()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.reclaimExpiredLocked(now), nil
}

// StartSweeper starts a background goroutine that invokes [ReclaimExpired]
// every interval until ctx is canceled or [Close] is called. Calling
// StartSweeper with interval <= 0 or after Close is a no-op. Calling
// StartSweeper while a sweeper is already running replaces the previous sweeper.
func (s *MemoryMandateStore) StartSweeper(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	for {
		s.sweeperMu.Lock()
		if s.closed {
			s.sweeperMu.Unlock()
			return
		}
		if s.sweeperCancel == nil {
			sweepCtx, cancel := context.WithCancel(ctx)
			done := make(chan struct{})
			s.sweeperCancel = cancel
			s.sweeperDone = done
			s.sweeperMu.Unlock()

			go func() {
				defer close(done)
				defer cancel()
				ticker := time.NewTicker(interval)
				defer ticker.Stop()
				for {
					select {
					case <-sweepCtx.Done():
						return
					case <-ticker.C:
						_, _ = s.ReclaimExpired(sweepCtx, s.now())
					}
				}
			}()
			return
		}
		prevCancel := s.sweeperCancel
		prevDone := s.sweeperDone
		s.sweeperCancel = nil
		s.sweeperDone = nil
		s.sweeperMu.Unlock()

		prevCancel()
		<-prevDone
	}
}

// Close stops any active background sweeper goroutine and waits for it to exit.
// Close is safe to call multiple times and on stores without an active sweeper.
func (s *MemoryMandateStore) Close() error {
	s.sweeperMu.Lock()
	s.closed = true
	cancel := s.sweeperCancel
	done := s.sweeperDone
	s.sweeperCancel = nil
	s.sweeperDone = nil
	s.sweeperMu.Unlock()

	if cancel != nil {
		cancel()
		<-done
	}
	return nil
}

func isActiveStatus(status HandleStatus) bool {
	return status == StatusActive || status == StatusInFlight
}

func isTerminalStatus(status HandleStatus) bool {
	return status == StatusExpired || status == StatusRevoked || status == StatusExhausted
}

func (s *MemoryMandateStore) reclaimExpiredLocked(now time.Time) int {
	reclaimed := 0
	for id, rec := range s.records {
		affected := false
		if rec.data.Status == StatusActive && !rec.data.ExpiresAt.IsZero() && !rec.data.ExpiresAt.After(now) {
			s.expireRecordIfDue(rec, now)
			affected = true
		}
		if isTerminalStatus(rec.data.Status) {
			termAt := rec.terminalAt
			if termAt.IsZero() {
				if rec.data.Status == StatusExpired && !rec.data.ExpiresAt.IsZero() {
					termAt = rec.data.ExpiresAt
				} else {
					termAt = rec.data.CreatedAt
				}
				rec.terminalAt = termAt
			}
			if !termAt.IsZero() && !termAt.Add(s.terminalRetentionTTL).After(now) {
				s.unlinkActive(rec)
				delete(s.records, id)
				affected = true
			}
		}
		if affected {
			reclaimed++
		}
	}
	return reclaimed
}

func (s *MemoryMandateStore) linkActive(rec *storeRecord) {
	if rec.inActive {
		return
	}
	rec.prev = s.activeTail
	rec.next = nil
	if s.activeTail != nil {
		s.activeTail.next = rec
	} else {
		s.activeHead = rec
	}
	s.activeTail = rec
	rec.inActive = true
	s.activeCount++
}

func (s *MemoryMandateStore) unlinkActive(rec *storeRecord) {
	if !rec.inActive {
		return
	}
	if rec.prev != nil {
		rec.prev.next = rec.next
	} else {
		s.activeHead = rec.next
	}
	if rec.next != nil {
		rec.next.prev = rec.prev
	} else {
		s.activeTail = rec.prev
	}
	rec.prev = nil
	rec.next = nil
	rec.inActive = false
	s.activeCount--
}

func (s *MemoryMandateStore) expireRecordIfDue(rec *storeRecord, now time.Time) {
	if rec.data.Status == StatusActive && !rec.data.ExpiresAt.IsZero() && !rec.data.ExpiresAt.After(now) {
		rec.data.Status = StatusExpired
		if rec.terminalAt.IsZero() {
			rec.terminalAt = rec.data.ExpiresAt
		}
		s.unlinkActive(rec)
	}
}

func summarizeRecord(rec *storeRecord) HandleSummary {
	return HandleSummary{
		ID:        rec.data.ID,
		Kind:      rec.data.Kind,
		Status:    rec.data.Status,
		OneShot:   rec.data.OneShot,
		ExpiresAt: rec.data.ExpiresAt,
		Usage:     cloneUsageStats(rec.data.Usage),
		InFlight:  rec.data.ActiveLease != nil,
	}
}

func cloneStoredMandate(m StoredMandate) StoredMandate {
	cp := m
	cp.Usage = cloneUsageStats(m.Usage)
	if m.ActiveLease != nil {
		l := *m.ActiveLease
		cp.ActiveLease = &l
	}
	if m.OpenCheckout != nil {
		oc := *m.OpenCheckout
		cp.OpenCheckout = &oc
	}
	if m.OpenPayment != nil {
		op := *m.OpenPayment
		cp.OpenPayment = &op
	}
	return cp
}

func cloneUsageStats(u UsageStats) UsageStats {
	cp := u
	if u.LastUsedAt != nil {
		t := *u.LastUsedAt
		cp.LastUsedAt = &t
	}
	return cp
}

func randomHexID(prefix string) (string, error) {
	var raw [12]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	buf := make([]byte, len(prefix)+24)
	copy(buf, prefix)
	hex.Encode(buf[len(prefix):], raw[:])
	return string(buf), nil
}
