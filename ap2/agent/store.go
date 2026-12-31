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
//
// Implementations must respect context cancellation when ctx is non-nil and
// return (or wrap with %w) the sentinel errors in this package so
// [MandateSigner] and callers can distinguish invalid inputs, expired/revoked
// handles, double-spend locks, and lease mismatches.
//
// Multi-tenant deployments should isolate handles by tenant (either via
// per-tenant store instances or by scoping handle lookups using a tenant key
// carried in ctx).
type MandateStore interface {
	// Register persists a new mandate handle and returns its handle ID.
	//
	// Preconditions:
	//   - entry.RawToken must be non-empty.
	//   - entry.Kind must be [KindOpenCheckout] or [KindOpenPayment].
	//   - entry.ExpiresAt must be non-zero.
	//
	// When entry.ID is empty, implementations must generate a unique,
	// unpredictable [MandateHandleID] (for example, CSPRNG hex). Empty
	// entry.Status defaults to [StatusActive], and zero entry.CreatedAt defaults
	// to the store clock's current UTC time. Implementations must return
	// [ErrInvalidHandle] on invalid inputs, duplicate IDs, or when bounded
	// capacity is reached.
	Register(ctx context.Context, entry StoredMandate) (MandateHandleID, error)

	// Get returns a defensive copy of the stored mandate identified by id, or
	// [ErrHandleNotFound] if id does not exist. Mutating the returned struct or
	// its pointer fields must not mutate stored state.
	Get(ctx context.Context, id MandateHandleID) (*StoredMandate, error)

	// ListActive returns non-sensitive [HandleSummary] metadata (excluding raw
	// mandate tokens) for all handles whose status is [StatusActive] or
	// [StatusInFlight]. Handles in [StatusActive] whose ExpiresAt <= now must
	// be transitioned to [StatusExpired] and excluded. In-flight handles remain
	// included until settled or explicitly released via [MandateStore.ConfirmNotExecuted].
	ListActive(ctx context.Context, now time.Time) ([]HandleSummary, error)

	// Revoke transitions the handle identified by id to [StatusRevoked] so
	// future signing attempts fail closed with [ErrHandleRevoked]. Returns
	// [ErrHandleNotFound] if id does not exist.
	Revoke(ctx context.Context, id MandateHandleID) error

	// AcquireSignLease atomically checks handle eligibility and acquires an
	// exclusive in-flight lease on id, transitioning [StatusActive] -> [StatusInFlight].
	//
	// Implementations must enforce, in order:
	//   - Return [ErrHandleNotFound] if id does not exist.
	//   - Transition [StatusActive] -> [StatusExpired] when ExpiresAt <= now.
	//   - Return [ErrHandleRevoked], [ErrHandleExpired], [ErrHandleExhausted],
	//     or [ErrDoubleSpendInFlight] for non-active handles or an existing ActiveLease.
	//   - Return [ErrInvalidHandle] for negative amounts, currency mismatches
	//     against Usage.Currency (when both are non-empty and amount.Amount > 0),
	//     or when bounded period-history capacity is reached.
	//   - Return [ErrDoubleSpendBlocked] if periodKey is non-empty and was already
	//     committed by a prior successful receipt.
	AcquireSignLease(ctx context.Context, id MandateHandleID, now time.Time, amount mandate.Amount, periodKey string) (leaseID string, err error)

	// AttachLeaseReference binds closedReference (the canonical ClosedMandateJWT
	// digest) to the active leaseID on id. Returns [ErrHandleNotFound] if id is
	// missing, [ErrInvalidHandle] if closedReference is empty, or
	// [ErrLeaseMismatch] if there is no active lease, leaseID does not match, or
	// a different ClosedReference was already attached.
	AttachLeaseReference(ctx context.Context, id MandateHandleID, leaseID, closedReference string) error

	// ReleaseLeaseOnSignError rolls back an unattached in-flight lease when local
	// signing or post-lock constraint evaluation fails before a Closed presentation
	// is returned to the caller. Returns [ErrHandleNotFound] if id is missing, or
	// [ErrLeaseMismatch] if leaseID does not match the active lease OR if a
	// ClosedReference has already been attached (once attached, a lease may only
	// be cleared via [MandateStore.RecordReceipt] or [MandateStore.ConfirmNotExecuted]).
	ReleaseLeaseOnSignError(ctx context.Context, id MandateHandleID, leaseID string) error

	// RecordReceipt verifies that closedReference matches the handle's active
	// lease (constant-time comparison recommended) and clears ActiveLease.
	// Returns [ErrHandleNotFound] if id is missing, or [ErrLeaseMismatch] if
	// there is no active lease, no ClosedReference is attached, or the reference
	// does not match.
	//
	// State transitions:
	//   - isSuccess == false (Rejection Receipt): unlock [StatusInFlight] -> [StatusActive]
	//     (and transition to [StatusExpired] if ExpiresAt <= now) without mutating
	//     Usage or recording PeriodKey.
	//   - isSuccess == true (Success Receipt): increment Usage.TotalUses, add
	//     lease.Amount to Usage.PastSpend (initializing Usage.Currency if empty),
	//     set Usage.LastUsedAt = now, record lease.PeriodKey for future dedup,
	//     and transition OneShot handles to [StatusExhausted] or recurring handles
	//     to [StatusActive] (or [StatusExpired] if ExpiresAt <= now).
	RecordReceipt(ctx context.Context, id MandateHandleID, isSuccess bool, closedReference string, now time.Time) error

	// ConfirmNotExecuted explicitly unlocks an orphaned in-flight handle after an
	// out-of-band check proves no settlement occurred (or on Human-Present override).
	// Returns [ErrInvalidHandle] if reason is empty, or [ErrHandleNotFound] if id
	// is missing. Calling it on a handle with no active lease is a no-op returning nil.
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

// ReclaimableMandateStore is an optional extension interface that a
// [MandateStore] may implement so callers, schedulers, and contract tests can
// deterministically expire due active handles and evict terminal handles past
// their retention TTL.
type ReclaimableMandateStore interface {
	// ReclaimExpired transitions due [StatusActive] handles to [StatusExpired]
	// and deletes terminal ([StatusExpired], [StatusRevoked], [StatusExhausted])
	// handles whose retention TTL has elapsed, while preserving active and
	// [StatusInFlight] handles. It returns the number of handles transitioned
	// or evicted.
	ReclaimExpired(ctx context.Context, now time.Time) (int, error)
}
