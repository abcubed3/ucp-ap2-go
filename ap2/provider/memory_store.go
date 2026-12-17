package provider

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ap2/mandate"
	"github.com/abcubed3/ucp-ap2-go/ap2/verify"
)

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
	Record         TokenRecord
	BudgetCurrency string
	BudgetMax      int64
}

// PaymentTokenStore defines the atomic reservation, lookup, and receipt settlement
// SPI for multi-replica Credential Providers.
type PaymentTokenStore interface {
	Reserve(ctx context.Context, req BudgetReserveRequest, now time.Time) (TokenRecord, error)
	Commit(ctx context.Context, closedPaymentReference string) (TokenRecord, error)
	Release(ctx context.Context, closedPaymentReference, reason string) (TokenRecord, error)
	LookupByTokenID(ctx context.Context, tokenID string) (TokenRecord, bool, error)
	HasReference(closedPaymentReference string) bool
	CommittedAndReservedSpend(ctx context.Context, budgetKey string) (pastSpend int64, totalUses int64, lastUsed *time.Time, err error)
}

type budgetLedger struct {
	reserved  int64
	committed int64
	uses      int64
	lastUsed  *time.Time
}

// MemoryPaymentTokenStore is a concurrency-safe in-memory implementation of [PaymentTokenStore].
type MemoryPaymentTokenStore struct {
	mu      sync.Mutex
	byRef   map[string]*TokenRecord
	byToken map[string]string
	budgets map[string]*budgetLedger
}

// NewMemoryPaymentTokenStore creates an empty [MemoryPaymentTokenStore].
func NewMemoryPaymentTokenStore() *MemoryPaymentTokenStore {
	return &MemoryPaymentTokenStore{
		byRef:   make(map[string]*TokenRecord),
		byToken: make(map[string]string),
		budgets: make(map[string]*budgetLedger),
	}
}

// Reserve atomically verifies budget headroom (when BudgetMax > 0) and records a
// reserved token entry keyed by both TokenID and ClosedPaymentReference.
func (s *MemoryPaymentTokenStore) Reserve(ctx context.Context, req BudgetReserveRequest, now time.Time) (TokenRecord, error) {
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
			used = ledger.reserved + ledger.committed
		}
		if rec.Amount.Amount > req.BudgetMax-used {
			return TokenRecord{}, fmt.Errorf("%w: amount %d + active/committed %d exceeds budget max %d", verify.ErrBudgetExceeded, rec.Amount.Amount, used, req.BudgetMax)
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
			ledger = &budgetLedger{}
			s.budgets[rec.BudgetKey] = ledger
		}
		ledger.reserved += rec.Amount.Amount
	}

	return cp, nil
}

// Commit finalizes a reserved token on a verified Success PaymentReceipt.
func (s *MemoryPaymentTokenStore) Commit(ctx context.Context, closedPaymentReference string) (TokenRecord, error) {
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
	rec.Status = TokenStatusCommitted
	if rec.BudgetKey != "" {
		if ledger := s.budgets[rec.BudgetKey]; ledger != nil {
			ledger.reserved -= rec.Amount.Amount
			ledger.committed += rec.Amount.Amount
			ledger.uses++
			ts := time.Now().UTC()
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
			ledger.reserved -= rec.Amount.Amount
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
	s.mu.Lock()
	defer s.mu.Unlock()

	ref, ok := s.byToken[tokenID]
	if !ok {
		return TokenRecord{}, false, nil
	}
	rec, ok := s.byRef[ref]
	if !ok {
		return TokenRecord{}, false, nil
	}
	return *rec, true, nil
}

// HasReference implements `receipt.VerifyOptions.HasReferenceInStore`.
func (s *MemoryPaymentTokenStore) HasReference(closedPaymentReference string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.byRef[closedPaymentReference]
	return ok
}

// CommittedAndReservedSpend returns cumulative reserved+committed spend and use count.
func (s *MemoryPaymentTokenStore) CommittedAndReservedSpend(ctx context.Context, budgetKey string) (int64, int64, *time.Time, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return 0, 0, nil, err
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	ledger := s.budgets[budgetKey]
	if ledger == nil {
		return 0, 0, nil, nil
	}
	var last *time.Time
	if ledger.lastUsed != nil {
		t := *ledger.lastUsed
		last = &t
	}
	return ledger.reserved + ledger.committed, ledger.uses, last, nil
}

func randomID(prefix string) (string, error) {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return prefix + hex.EncodeToString(b[:]), nil
}
