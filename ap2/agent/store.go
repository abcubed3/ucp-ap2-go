package agent

import (
	"context"
	"errors"
	"time"

	"ap2.abcubed3.dev/mandate"
)

// MandateHandleID is an opaque, LLM-safe handle referencing a stored mandate
// without exposing raw cryptographic tokens or keys to prompt/tool contexts.
type MandateHandleID string

// MandateKind identifies whether a registered mandate handle holds a Checkout or Payment mandate.
type MandateKind string

const (
	// KindOpenCheckout holds an autonomous OpenCheckoutMandate chain/token.
	KindOpenCheckout MandateKind = "open_checkout"
	// KindOpenPayment holds an autonomous OpenPaymentMandate chain/token.
	KindOpenPayment MandateKind = "open_payment"
)

// HandleStatus tracks the lifecycle state of a registered mandate handle.
type HandleStatus string

const (
	// StatusActive indicates the handle is unlocked and eligible for constrained signing.
	StatusActive HandleStatus = "active"
	// StatusInFlight indicates an active signed Closed presentation is awaiting a Success or Rejection receipt.
	StatusInFlight HandleStatus = "in_flight"
	// StatusExhausted indicates a one-shot handle completed execution with a Success receipt.
	StatusExhausted HandleStatus = "exhausted"
	// StatusRevoked indicates the handle was explicitly revoked by user/system action.
	StatusRevoked HandleStatus = "revoked"
	// StatusExpired indicates the handle passed its capped expiration timestamp.
	StatusExpired HandleStatus = "expired"
)

var (
	// ErrHandleNotFound indicates the requested MandateHandleID does not exist in MandateStore.
	ErrHandleNotFound = errors.New("agent: mandate handle not found")
	// ErrHandleRevoked indicates the handle has been revoked.
	ErrHandleRevoked = errors.New("agent: mandate handle revoked")
	// ErrHandleExpired indicates the handle has passed its expiration time.
	ErrHandleExpired = errors.New("agent: mandate handle expired")
	// ErrHandleExhausted indicates a one-shot mandate handle was already settled cleanly.
	ErrHandleExhausted = errors.New("agent: mandate handle exhausted")
	// ErrDoubleSpendInFlight indicates a previous Closed presentation is still awaiting a Success or Rejection receipt.
	ErrDoubleSpendInFlight = errors.New("agent: double-spend blocked while in-flight presentation lacks verified Rejection Receipt")
	// ErrDoubleSpendBlocked indicates a signing attempt violates single-use, in-flight, or recurrence-window locks.
	ErrDoubleSpendBlocked = ErrDoubleSpendInFlight
	// ErrLeaseMismatch indicates a receipt reference or lease ID does not match the active in-flight lease.
	ErrLeaseMismatch = errors.New("agent: receipt reference does not match active in-flight lease")
	// ErrInvalidHandle indicates a malformed handle registration or invalid state transition.
	ErrInvalidHandle = errors.New("agent: invalid mandate handle")
)

// UsageStats tracks verified cumulative spend and usage counts for a handle.
type UsageStats struct {
	PastSpend  int64
	TotalUses  int64
	LastUsedAt *time.Time
	Currency   string
}

// SignLease records an exclusive in-flight presentation lock tied to the canonical
// ClosedMandateJWT digest (`ClosedReference`).
type SignLease struct {
	LeaseID         string
	ClosedReference string
	Amount          mandate.Amount
	PeriodKey       string
	AcquiredAt      time.Time
}

// StoredMandate holds registered mandate material and lifecycle state inside a [MandateStore].
type StoredMandate struct {
	ID           MandateHandleID
	Kind         MandateKind
	RawToken     string
	OpenCheckout *mandate.OpenCheckoutMandate
	OpenPayment  *mandate.OpenPaymentMandate
	Status       HandleStatus
	ExpiresAt    time.Time
	OneShot      bool
	ActiveLease  *SignLease
	Usage        UsageStats
	CreatedAt    time.Time
}

// HandleSummary exposes non-sensitive handle metadata safe for LLM/planner inspection
// (excluding raw SD-JWT tokens and private key material).
type HandleSummary struct {
	ID        MandateHandleID `json:"id"`
	Kind      MandateKind     `json:"kind"`
	Status    HandleStatus    `json:"status"`
	OneShot   bool            `json:"one_shot"`
	ExpiresAt time.Time       `json:"expires_at"`
	Usage     UsageStats      `json:"usage"`
	InFlight  bool            `json:"in_flight"`
}

// MandateStore defines the atomic persistence SPI for multi-replica Shopping Agents.
type MandateStore interface {
	Register(ctx context.Context, entry StoredMandate) (MandateHandleID, error)
	Get(ctx context.Context, id MandateHandleID) (*StoredMandate, error)
	ListActive(ctx context.Context, now time.Time) ([]HandleSummary, error)
	Revoke(ctx context.Context, id MandateHandleID) error
	AcquireSignLease(ctx context.Context, id MandateHandleID, now time.Time, amount mandate.Amount, periodKey string) (leaseID string, err error)
	AttachLeaseReference(ctx context.Context, id MandateHandleID, leaseID, closedReference string) error
	ReleaseLeaseOnSignError(ctx context.Context, id MandateHandleID, leaseID string) error
	RecordReceipt(ctx context.Context, id MandateHandleID, isSuccess bool, closedReference string, now time.Time) error
	ConfirmNotExecuted(ctx context.Context, id MandateHandleID, reason string) error
}

// SignLeaseUsageStore is an optional extension interface that a [MandateStore]
// may implement to atomically return the authoritative post-lock [UsageStats]
// alongside the acquired lease ID in a single store roundtrip.
//
// Implementations must read the returned [UsageStats] inside the same atomic
// lock or transaction that transitions the handle to [StatusInFlight].
// When a store does not implement this interface, [MandateSigner] falls back
// to calling AcquireSignLease followed by Get.
type SignLeaseUsageStore interface {
	AcquireSignLeaseWithUsage(ctx context.Context, id MandateHandleID, now time.Time, amount mandate.Amount, periodKey string) (leaseID string, usage UsageStats, err error)
}
