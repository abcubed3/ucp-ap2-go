package transport

import (
	"bytes"
	"container/heap"
	"container/list"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"sync"
	"time"

	"ap2.abcubed3.dev/jcs"
	"ucp.abcubed3.dev/negotiate"
	"ucp.abcubed3.dev/schema"
)

const (
	// DefaultSessionTTL is the fallback checkout session retention period
	// when a checkout response omits expires_at.
	DefaultSessionTTL = 30 * time.Minute

	defaultIdempotencyLeaseTTL  = 30 * time.Second
	defaultIdempotencyRecordTTL = 24 * time.Hour
)

// ErrIdempotencyMismatch indicates an Idempotency-Key was reused with a
// semantically different request payload.
var ErrIdempotencyMismatch = fmt.Errorf("%w: idempotency payload hash mismatch", ErrConflict)

// SessionKey namespaces checkout session lock and digest records by merchant
// and checkout session ID.
type SessionKey struct {
	MerchantID string
	CheckoutID string
}

// CheckoutSessionRecord stores bounded session state for AP2 downgrade
// protection and pre-completion digest verification.
//
// TotalAmount records the full checkout order commitment (totals[type="total"]).
// When PaymentTerms specifies a deposit or installment schedule,
// AuthorizedAmount records the immediate due-now charge authorized at completion
// (0 means AuthorizedAmount equals TotalAmount).
type CheckoutSessionRecord struct {
	Session            *negotiate.NegotiatedSession
	AP2Locked          bool
	Status             string
	CompleteInProgress bool
	CheckoutHash       string
	TotalAmount        int64
	AuthorizedAmount   int64
	PaymentMode        string
	PaymentTerms       *schema.PaymentTerms
	Currency           string
	LineItemSKUs       []string
	ExpiresAt          time.Time
}

// CheckoutSessionStore persists active checkout session records across
// requests and replicas.
type CheckoutSessionStore interface {
	Get(ctx context.Context, key SessionKey) (CheckoutSessionRecord, bool, error)
	UpsertAndLock(ctx context.Context, key SessionKey, rec CheckoutSessionRecord) error
	Delete(ctx context.Context, key SessionKey) error
}

// IdempotencyKey namespaces mutating operation idempotency records by merchant,
// calling agent scope, operation, resource ID, and client Idempotency-Key.
type IdempotencyKey struct {
	MerchantID string
	AgentScope string
	Operation  string
	ResourceID string
	Key        string
}

// IdempotencyLease represents an exclusive in-flight execution lease returned
// by [IdempotencyStore.Acquire].
type IdempotencyLease struct {
	Key       IdempotencyKey
	Token     string
	ExpiresAt time.Time
}

// CachedResponse stores a completed idempotent operation response for replay.
type CachedResponse struct {
	StatusCode  int
	Body        json.RawMessage
	Headers     map[string]string
	Recoverable *schema.RecoverableError
}

// IdempotencyStore coordinates atomic in-flight leasing and replay caching for
// mutating UCP operations.
type IdempotencyStore interface {
	Acquire(ctx context.Context, key IdempotencyKey, requestJCSHash [32]byte, leaseTTL time.Duration) (*IdempotencyLease, *CachedResponse, error)
	Complete(ctx context.Context, lease *IdempotencyLease, resp CachedResponse, ttl time.Duration) error
	Abort(ctx context.Context, lease *IdempotencyLease) error
}

// HashCanonicalRequest computes the SHA-256 digest of raw per RFC 8785 JCS,
// returning sha256.Sum256(nil) when raw is empty.
func HashCanonicalRequest(raw []byte) ([32]byte, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return sha256.Sum256(nil), nil
	}
	canon, err := jcs.Canonicalize(raw)
	if err != nil {
		return [32]byte{}, fmt.Errorf("%w: canonicalizing request JSON: %w", ErrInvalidRequest, err)
	}
	return sha256.Sum256(canon), nil
}

type sessionEntry struct {
	key       SessionKey
	rec       CheckoutSessionRecord
	lruElem   *list.Element
	heapIndex int
}

type sessionExpiryHeap []*sessionEntry

func (h sessionExpiryHeap) Len() int { return len(h) }

func (h sessionExpiryHeap) Less(i, j int) bool {
	if h[i].rec.ExpiresAt.IsZero() {
		return false
	}
	if h[j].rec.ExpiresAt.IsZero() {
		return true
	}
	return h[i].rec.ExpiresAt.Before(h[j].rec.ExpiresAt)
}

func (h sessionExpiryHeap) Swap(i, j int) {
	h[i], h[j] = h[j], h[i]
	h[i].heapIndex = i
	h[j].heapIndex = j
}

func (h *sessionExpiryHeap) Push(x any) {
	ent := x.(*sessionEntry)
	ent.heapIndex = len(*h)
	*h = append(*h, ent)
}

func (h *sessionExpiryHeap) Pop() any {
	old := *h
	n := len(old)
	ent := old[n-1]
	old[n-1] = nil
	ent.heapIndex = -1
	*h = old[:n-1]
	return ent
}

type memoryCheckoutSessionStore struct {
	mu          sync.Mutex
	maxEntries  int
	defaultTTL  time.Duration
	clock       func() time.Time
	entries     map[SessionKey]*sessionEntry
	unlockedLRU *list.List
	lockedLRU   *list.List
	expiryHeap  sessionExpiryHeap
}

// NewMemoryCheckoutSessionStore constructs a bounded, concurrency-safe in-memory
// [CheckoutSessionStore] with priority LRU eviction (evicting unlocked entries
// before AP2-locked entries) and TTL expiration.
func NewMemoryCheckoutSessionStore(maxEntries int, defaultTTL time.Duration, clock func() time.Time) CheckoutSessionStore {
	if maxEntries <= 0 {
		maxEntries = defaultMaxSessions
	}
	if defaultTTL <= 0 {
		defaultTTL = DefaultSessionTTL
	}
	if clock == nil {
		clock = time.Now
	}
	return &memoryCheckoutSessionStore{
		maxEntries:  maxEntries,
		defaultTTL:  defaultTTL,
		clock:       clock,
		entries:     make(map[SessionKey]*sessionEntry),
		unlockedLRU: list.New(),
		lockedLRU:   list.New(),
	}
}

func (s *memoryCheckoutSessionStore) Get(ctx context.Context, key SessionKey) (CheckoutSessionRecord, bool, error) {
	if err := ctx.Err(); err != nil {
		return CheckoutSessionRecord{}, false, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.clock()
	ent, ok := s.entries[key]
	if !ok {
		return CheckoutSessionRecord{}, false, nil
	}
	if isExpired(ent.rec.ExpiresAt, now) {
		s.removeLocked(ent)
		return CheckoutSessionRecord{}, false, nil
	}
	s.touchLocked(ent)
	return cloneSessionRecord(ent.rec), true, nil
}

func (s *memoryCheckoutSessionStore) UpsertAndLock(ctx context.Context, key SessionKey, rec CheckoutSessionRecord) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if key.CheckoutID == "" {
		return fmt.Errorf("%w: checkout id is required", ErrInvalidRequest)
	}

	cp := cloneSessionRecord(rec)

	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.clock()
	if cp.ExpiresAt.IsZero() {
		cp.ExpiresAt = now.Add(s.defaultTTL)
	}

	if ent, ok := s.entries[key]; ok {
		if isExpired(ent.rec.ExpiresAt, now) {
			s.removeLocked(ent)
		} else {
			if ent.rec.AP2Locked && !cp.AP2Locked {
				return fmt.Errorf("%w: capability %s cannot be dropped once locked", negotiate.ErrAP2SessionLockViolation, schema.AP2MandateExtensionID)
			}
			wasLocked := ent.rec.AP2Locked
			ent.rec = cp
			if wasLocked != ent.rec.AP2Locked {
				if wasLocked {
					s.lockedLRU.Remove(ent.lruElem)
					ent.lruElem = s.unlockedLRU.PushFront(ent)
				} else {
					s.unlockedLRU.Remove(ent.lruElem)
					ent.lruElem = s.lockedLRU.PushFront(ent)
				}
			} else {
				s.touchLocked(ent)
			}
			if ent.heapIndex >= 0 {
				heap.Fix(&s.expiryHeap, ent.heapIndex)
			}
			return nil
		}
	}

	s.evictExpiredLocked(now)
	if len(s.entries) >= s.maxEntries {
		if !s.evictOldestUnlockedLocked() {
			return fmt.Errorf("%w: AP2-locked session table reached limit %d", ErrCapacityExceeded, s.maxEntries)
		}
	}

	ent := &sessionEntry{
		key:       key,
		rec:       cp,
		heapIndex: -1,
	}
	if cp.AP2Locked {
		ent.lruElem = s.lockedLRU.PushFront(ent)
	} else {
		ent.lruElem = s.unlockedLRU.PushFront(ent)
	}
	s.entries[key] = ent
	heap.Push(&s.expiryHeap, ent)
	return nil
}

func (s *memoryCheckoutSessionStore) Delete(ctx context.Context, key SessionKey) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	if ent, ok := s.entries[key]; ok {
		s.removeLocked(ent)
	}
	return nil
}

func (s *memoryCheckoutSessionStore) touchLocked(ent *sessionEntry) {
	if ent.rec.AP2Locked {
		s.lockedLRU.MoveToFront(ent.lruElem)
	} else {
		s.unlockedLRU.MoveToFront(ent.lruElem)
	}
}

func (s *memoryCheckoutSessionStore) removeLocked(ent *sessionEntry) {
	delete(s.entries, ent.key)
	if ent.lruElem != nil {
		if ent.rec.AP2Locked {
			s.lockedLRU.Remove(ent.lruElem)
		} else {
			s.unlockedLRU.Remove(ent.lruElem)
		}
		ent.lruElem = nil
	}
	if ent.heapIndex >= 0 {
		heap.Remove(&s.expiryHeap, ent.heapIndex)
	}
}

func (s *memoryCheckoutSessionStore) evictExpiredLocked(now time.Time) {
	for len(s.expiryHeap) > 0 {
		top := s.expiryHeap[0]
		if !isExpired(top.rec.ExpiresAt, now) {
			break
		}
		s.removeLocked(top)
	}
}

func (s *memoryCheckoutSessionStore) evictOldestUnlockedLocked() bool {
	back := s.unlockedLRU.Back()
	if back == nil {
		return false
	}
	ent, ok := back.Value.(*sessionEntry)
	if !ok {
		s.unlockedLRU.Remove(back)
		return true
	}
	s.removeLocked(ent)
	return true
}

func isExpired(expiresAt, now time.Time) bool {
	return !expiresAt.IsZero() && !now.Before(expiresAt)
}

func cloneSessionRecord(rec CheckoutSessionRecord) CheckoutSessionRecord {
	cp := rec
	cp.LineItemSKUs = slices.Clone(rec.LineItemSKUs)
	if rec.PaymentTerms != nil {
		pt := *rec.PaymentTerms
		if rec.PaymentTerms.Deposit != nil {
			d := *rec.PaymentTerms.Deposit
			pt.Deposit = &d
		}
		if rec.PaymentTerms.DueNow != nil {
			dn := *rec.PaymentTerms.DueNow
			pt.DueNow = &dn
		}
		pt.Installments = slices.Clone(rec.PaymentTerms.Installments)
		pt.Extensions = schema.CloneExtensions(rec.PaymentTerms.Extensions)
		cp.PaymentTerms = &pt
	}
	if rec.Session != nil {
		s := *rec.Session
		s.Capabilities = negotiate.CloneCapabilityMap(rec.Session.Capabilities)
		s.CapabilityMap = maps.Clone(rec.Session.CapabilityMap)
		s.PaymentHandlers = negotiate.ClonePaymentHandlerMap(rec.Session.PaymentHandlers)
		s.ActiveCapabilities = slices.Clone(rec.Session.ActiveCapabilities)
		s.ActiveExtensions = slices.Clone(rec.Session.ActiveExtensions)
		cp.Session = &s
	}
	return cp
}

type idempotencyRecord struct {
	key            IdempotencyKey
	requestHash    [32]byte
	token          string
	completed      bool
	leaseExpiresAt time.Time
	expiresAt      time.Time
	resp           CachedResponse
	lruElem        *list.Element
	heapIndex      int
}

func (r *idempotencyRecord) activeExpiry() time.Time {
	if r.completed {
		return r.expiresAt
	}
	return r.leaseExpiresAt
}

type idempotencyExpiryHeap []*idempotencyRecord

func (h idempotencyExpiryHeap) Len() int { return len(h) }

func (h idempotencyExpiryHeap) Less(i, j int) bool {
	ti := h[i].activeExpiry()
	tj := h[j].activeExpiry()
	if ti.IsZero() {
		return false
	}
	if tj.IsZero() {
		return true
	}
	return ti.Before(tj)
}

func (h idempotencyExpiryHeap) Swap(i, j int) {
	h[i], h[j] = h[j], h[i]
	h[i].heapIndex = i
	h[j].heapIndex = j
}

func (h *idempotencyExpiryHeap) Push(x any) {
	rec := x.(*idempotencyRecord)
	rec.heapIndex = len(*h)
	*h = append(*h, rec)
}

func (h *idempotencyExpiryHeap) Pop() any {
	old := *h
	n := len(old)
	rec := old[n-1]
	old[n-1] = nil
	rec.heapIndex = -1
	*h = old[:n-1]
	return rec
}

type memoryIdempotencyStore struct {
	mu           sync.Mutex
	maxEntries   int
	clock        func() time.Time
	entries      map[IdempotencyKey]*idempotencyRecord
	completedLRU *list.List
	inFlightLRU  *list.List
	expiryHeap   idempotencyExpiryHeap
}

// NewMemoryIdempotencyStore constructs a bounded, concurrency-safe in-memory
// [IdempotencyStore] with lease expiration and LRU eviction.
func NewMemoryIdempotencyStore(maxEntries int, clock func() time.Time) IdempotencyStore {
	if maxEntries <= 0 {
		maxEntries = defaultMaxIdempotencyEntries
	}
	if clock == nil {
		clock = time.Now
	}
	return &memoryIdempotencyStore{
		maxEntries:   maxEntries,
		clock:        clock,
		entries:      make(map[IdempotencyKey]*idempotencyRecord),
		completedLRU: list.New(),
		inFlightLRU:  list.New(),
	}
}

func (s *memoryIdempotencyStore) Acquire(ctx context.Context, key IdempotencyKey, requestJCSHash [32]byte, leaseTTL time.Duration) (*IdempotencyLease, *CachedResponse, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	if leaseTTL <= 0 {
		leaseTTL = defaultIdempotencyLeaseTTL
	}
	if requestJCSHash == ([32]byte{}) {
		requestJCSHash = sha256.Sum256(nil)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.clock()
	if rec, ok := s.entries[key]; ok {
		if rec.completed {
			if isExpired(rec.expiresAt, now) {
				s.removeLocked(rec)
			} else {
				if rec.requestHash != requestJCSHash {
					return nil, nil, fmt.Errorf("%w: idempotency key %q reused with different payload", ErrIdempotencyMismatch, key.Key)
				}
				if rec.lruElem != nil {
					s.completedLRU.MoveToFront(rec.lruElem)
				}
				cp := cloneCachedResponse(rec.resp)
				return nil, &cp, nil
			}
		} else {
			if rec.requestHash != requestJCSHash {
				return nil, nil, fmt.Errorf("%w: idempotency key %q reused with different payload", ErrIdempotencyMismatch, key.Key)
			}
			if !isExpired(rec.leaseExpiresAt, now) {
				return nil, nil, fmt.Errorf("%w: idempotency key %q is currently in flight", ErrConflict, key.Key)
			}
			// Expired in-flight lease: generate token only on actual takeover.
			token, err := randomLeaseToken()
			if err != nil {
				return nil, nil, err
			}
			rec.token = token
			rec.leaseExpiresAt = now.Add(leaseTTL)
			if rec.lruElem != nil {
				s.inFlightLRU.MoveToFront(rec.lruElem)
			}
			if rec.heapIndex >= 0 {
				heap.Fix(&s.expiryHeap, rec.heapIndex)
			}
			return &IdempotencyLease{
				Key:       key,
				Token:     token,
				ExpiresAt: rec.leaseExpiresAt,
			}, nil, nil
		}
	}

	if len(s.entries) >= s.maxEntries {
		s.evictExpiredLocked(now)
	}
	if len(s.entries) >= s.maxEntries {
		if !s.evictOldestCompletedLocked() {
			return nil, nil, fmt.Errorf("%w: idempotency store reached limit %d", ErrCapacityExceeded, s.maxEntries)
		}
	}

	token, err := randomLeaseToken()
	if err != nil {
		return nil, nil, err
	}
	leaseExp := now.Add(leaseTTL)
	rec := &idempotencyRecord{
		key:            key,
		requestHash:    requestJCSHash,
		token:          token,
		leaseExpiresAt: leaseExp,
		heapIndex:      -1,
	}
	rec.lruElem = s.inFlightLRU.PushFront(rec)
	s.entries[key] = rec
	heap.Push(&s.expiryHeap, rec)
	return &IdempotencyLease{
		Key:       key,
		Token:     token,
		ExpiresAt: leaseExp,
	}, nil, nil
}

func (s *memoryIdempotencyStore) Complete(ctx context.Context, lease *IdempotencyLease, resp CachedResponse, ttl time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if lease == nil {
		return nil
	}
	if ttl <= 0 {
		ttl = defaultIdempotencyRecordTTL
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	rec, ok := s.entries[lease.Key]
	if !ok || rec.completed || rec.token != lease.Token {
		return fmt.Errorf("%w: stale or unknown idempotency lease", ErrConflict)
	}
	if rec.lruElem != nil {
		s.inFlightLRU.Remove(rec.lruElem)
	}
	rec.completed = true
	rec.resp = cloneCachedResponse(resp)
	rec.expiresAt = s.clock().Add(ttl)
	rec.lruElem = s.completedLRU.PushFront(rec)
	if rec.heapIndex >= 0 {
		heap.Fix(&s.expiryHeap, rec.heapIndex)
	}
	return nil
}

func (s *memoryIdempotencyStore) Abort(ctx context.Context, lease *IdempotencyLease) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if lease == nil {
		return nil
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	rec, ok := s.entries[lease.Key]
	if ok && !rec.completed && rec.token == lease.Token {
		s.removeLocked(rec)
	}
	return nil
}

func (s *memoryIdempotencyStore) removeLocked(rec *idempotencyRecord) {
	delete(s.entries, rec.key)
	if rec.lruElem != nil {
		if rec.completed {
			s.completedLRU.Remove(rec.lruElem)
		} else {
			s.inFlightLRU.Remove(rec.lruElem)
		}
		rec.lruElem = nil
	}
	if rec.heapIndex >= 0 {
		heap.Remove(&s.expiryHeap, rec.heapIndex)
	}
}

func (s *memoryIdempotencyStore) evictExpiredLocked(now time.Time) {
	for len(s.expiryHeap) > 0 {
		top := s.expiryHeap[0]
		if !isExpired(top.activeExpiry(), now) {
			break
		}
		s.removeLocked(top)
	}
}

func (s *memoryIdempotencyStore) evictOldestCompletedLocked() bool {
	back := s.completedLRU.Back()
	if back == nil {
		return false
	}
	rec, ok := back.Value.(*idempotencyRecord)
	if !ok {
		s.completedLRU.Remove(back)
		return true
	}
	s.removeLocked(rec)
	return true
}

func cloneCachedResponse(resp CachedResponse) CachedResponse {
	cp := CachedResponse{
		StatusCode: resp.StatusCode,
		Body:       slices.Clone(resp.Body),
		Headers:    maps.Clone(resp.Headers),
	}
	if resp.Recoverable != nil {
		recCopy := *resp.Recoverable
		recCopy.Extensions = schema.CloneExtensions(resp.Recoverable.Extensions)
		cp.Recoverable = &recCopy
	}
	return cp
}

func randomLeaseToken() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("transport: generating lease token: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}
