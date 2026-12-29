package verify

import (
	"bytes"
	"crypto/subtle"
	"fmt"
	"math"
	"time"

	"ap2.abcubed3.dev/jcs"
	"ap2.abcubed3.dev/mandate"
)

// MandateUsageContext tracks cumulative spend, prior uses, and timestamps for
// evaluating `payment.budget` and `payment.agent_recurrence` constraints.
type MandateUsageContext struct {
	PastSpend  int64
	TotalUses  int64
	LastUsedAt *time.Time
	Now        time.Time
	Location   *time.Location
	ClockSkew  time.Duration
}

// CheckPresetPaymentClaims verifies that any non-nil pre-set field on
// OpenPaymentMandate (`Payee`, `PaymentAmount`, `PaymentInstrument`, `PISP`,
// `ExecutionDate`) appears unaltered on the terminal [mandate.PaymentMandate].
func CheckPresetPaymentClaims(open *mandate.OpenPaymentMandate, closed *mandate.PaymentMandate) error {
	if open == nil || closed == nil {
		return fmt.Errorf("%w: nil mandate", ErrInvalidMandate)
	}
	if open.Payee != nil && !MerchantMatches(*open.Payee, closed.Payee) {
		return fmt.Errorf("%w: payee differs from pre-set OpenPaymentMandate.Payee", ErrPresetClaimMismatch)
	}
	if open.PaymentAmount != nil {
		if open.PaymentAmount.Amount != closed.PaymentAmount.Amount || open.PaymentAmount.Currency != closed.PaymentAmount.Currency {
			return fmt.Errorf("%w: payment_amount differs from pre-set OpenPaymentMandate.PaymentAmount", ErrPresetClaimMismatch)
		}
	}
	if open.PaymentInstrument != nil {
		if open.PaymentInstrument.ID != closed.PaymentInstrument.ID || open.PaymentInstrument.Type != closed.PaymentInstrument.Type {
			return fmt.Errorf("%w: payment_instrument differs from pre-set OpenPaymentMandate.PaymentInstrument", ErrPresetClaimMismatch)
		}
		for k, wantRaw := range open.PaymentInstrument.Extensions {
			gotRaw, ok := closed.PaymentInstrument.Extensions[k]
			if !ok {
				return fmt.Errorf("%w: payment_instrument extension %q missing from closed PaymentMandate", ErrPresetClaimMismatch, k)
			}
			wantCanon, err := jcs.Canonicalize(wantRaw)
			if err != nil {
				return fmt.Errorf("%w: pre-set payment_instrument extension %q invalid JSON: %w", ErrPresetClaimMismatch, k, err)
			}
			gotCanon, err := jcs.Canonicalize(gotRaw)
			if err != nil {
				return fmt.Errorf("%w: closed payment_instrument extension %q invalid JSON: %w", ErrPresetClaimMismatch, k, err)
			}
			if !bytes.Equal(wantCanon, gotCanon) {
				return fmt.Errorf("%w: payment_instrument extension %q differs from pre-set value", ErrPresetClaimMismatch, k)
			}
		}
	}
	if open.PISP != nil {
		if closed.PISP == nil || *open.PISP != *closed.PISP {
			return fmt.Errorf("%w: pisp differs from pre-set OpenPaymentMandate.PISP", ErrPresetClaimMismatch)
		}
	}
	if open.ExecutionDate != "" && open.ExecutionDate != closed.ExecutionDate {
		return fmt.Errorf("%w: execution_date %q differs from pre-set %q", ErrPresetClaimMismatch, closed.ExecutionDate, open.ExecutionDate)
	}
	return nil
}

func evaluatePaymentAmountRange(c mandate.Constraint, closed *mandate.PaymentMandate, _ string, _ *MandateUsageContext) error {
	ar, ok := c.(mandate.PaymentAmountRangeConstraint)
	if !ok {
		return fmt.Errorf("%w: unexpected constraint type %T", ErrUnresolvedConstraint, c)
	}
	amt := closed.PaymentAmount
	if ar.Currency == "" || amt.Currency != ar.Currency {
		return fmt.Errorf("%w: amount_range currency mismatch: got %q, want %q", ErrUnresolvedConstraint, amt.Currency, ar.Currency)
	}
	if ar.Min != nil && amt.Amount < *ar.Min {
		return fmt.Errorf("%w: amount %d below min %d", ErrUnresolvedConstraint, amt.Amount, *ar.Min)
	}
	if amt.Amount > ar.Max {
		return fmt.Errorf("%w: amount %d exceeds max %d", ErrUnresolvedConstraint, amt.Amount, ar.Max)
	}
	return nil
}

func evaluatePaymentAllowedPayees(c mandate.Constraint, closed *mandate.PaymentMandate, _ string, _ *MandateUsageContext) error {
	ap, ok := c.(mandate.PaymentAllowedPayeesConstraint)
	if !ok {
		return fmt.Errorf("%w: unexpected constraint type %T", ErrUnresolvedConstraint, c)
	}
	if len(ap.Allowed) == 0 {
		return fmt.Errorf("%w: payment.allowed_payees has no revealed allowed payees", ErrUnresolvedConstraint)
	}
	for _, allowed := range ap.Allowed {
		if MerchantMatches(closed.Payee, allowed) {
			return nil
		}
	}
	return fmt.Errorf("%w: payee %q not in allowed_payees", ErrUnresolvedConstraint, closed.Payee.Name)
}

func evaluatePaymentAllowedInstruments(c mandate.Constraint, closed *mandate.PaymentMandate, _ string, _ *MandateUsageContext) error {
	ai, ok := c.(mandate.PaymentAllowedInstrumentsConstraint)
	if !ok {
		return fmt.Errorf("%w: unexpected constraint type %T", ErrUnresolvedConstraint, c)
	}
	if len(ai.Allowed) == 0 {
		return fmt.Errorf("%w: payment.allowed_payment_instruments has no revealed allowed instruments", ErrUnresolvedConstraint)
	}
	if closed.PaymentInstrument.ID == "" || closed.PaymentInstrument.Type == "" {
		return fmt.Errorf("%w: payment instrument id and type are required", ErrUnresolvedConstraint)
	}
	for _, allowed := range ai.Allowed {
		if allowed.ID == closed.PaymentInstrument.ID && allowed.Type == closed.PaymentInstrument.Type {
			return nil
		}
	}
	return fmt.Errorf("%w: instrument (%q, %q) not in allowed_payment_instruments", ErrUnresolvedConstraint, closed.PaymentInstrument.ID, closed.PaymentInstrument.Type)
}

func evaluatePaymentAllowedPISPs(c mandate.Constraint, closed *mandate.PaymentMandate, _ string, _ *MandateUsageContext) error {
	ap, ok := c.(mandate.PaymentAllowedPISPsConstraint)
	if !ok {
		return fmt.Errorf("%w: unexpected constraint type %T", ErrUnresolvedConstraint, c)
	}
	if len(ap.Allowed) == 0 {
		return fmt.Errorf("%w: payment.allowed_pisps has no allowed PISPs", ErrUnresolvedConstraint)
	}
	if closed.PISP == nil {
		return fmt.Errorf("%w: missing pisp on PaymentMandate", ErrUnresolvedConstraint)
	}
	for _, allowed := range ap.Allowed {
		if allowed.DomainName == closed.PISP.DomainName &&
			allowed.LegalName == closed.PISP.LegalName &&
			allowed.BrandName == closed.PISP.BrandName {
			return nil
		}
	}
	return fmt.Errorf("%w: pisp %q not in allowed_pisps", ErrUnresolvedConstraint, closed.PISP.DomainName)
}

func evaluatePaymentReference(c mandate.Constraint, _ *mandate.PaymentMandate, openCheckoutSDHash string, _ *MandateUsageContext) error {
	pr, ok := c.(mandate.PaymentReferenceConstraint)
	if !ok {
		return fmt.Errorf("%w: unexpected constraint type %T", ErrUnresolvedConstraint, c)
	}
	if openCheckoutSDHash == "" {
		return fmt.Errorf("%w: missing open_checkout_sd_hash for payment.reference", ErrUnresolvedConstraint)
	}
	if subtle.ConstantTimeCompare([]byte(pr.ConditionalTransactionID), []byte(openCheckoutSDHash)) != 1 {
		return fmt.Errorf("%w: payment.reference conditional_transaction_id mismatch", ErrUnresolvedConstraint)
	}
	return nil
}

func evaluatePaymentBudget(c mandate.Constraint, closed *mandate.PaymentMandate, _ string, usage *MandateUsageContext) error {
	b, ok := c.(mandate.PaymentBudgetConstraint)
	if !ok {
		return fmt.Errorf("%w: unexpected constraint type %T", ErrUnresolvedConstraint, c)
	}
	if closed.PaymentAmount.Currency != b.Currency {
		return fmt.Errorf("%w: budget currency mismatch: got %q, want %q", ErrUnresolvedConstraint, closed.PaymentAmount.Currency, b.Currency)
	}
	if usage == nil {
		return fmt.Errorf("%w: MandateUsageContext required to evaluate payment.budget", ErrUnresolvedConstraint)
	}
	if usage.PastSpend < 0 || closed.PaymentAmount.Amount < 0 {
		return fmt.Errorf("%w: negative spend amount", ErrUnresolvedConstraint)
	}
	if usage.PastSpend > math.MaxInt64-closed.PaymentAmount.Amount {
		return fmt.Errorf("%w: cumulative budget spend overflow", ErrUnresolvedConstraint)
	}
	totalSpend := usage.PastSpend + closed.PaymentAmount.Amount
	if totalSpend > b.Max {
		return fmt.Errorf("%w: cumulative spend %d exceeds budget max %d", ErrUnresolvedConstraint, totalSpend, b.Max)
	}
	return nil
}

func evaluatePaymentExecutionDate(c mandate.Constraint, closed *mandate.PaymentMandate, _ string, usage *MandateUsageContext) error {
	ed, ok := c.(mandate.PaymentExecutionDateConstraint)
	if !ok {
		return fmt.Errorf("%w: unexpected constraint type %T", ErrUnresolvedConstraint, c)
	}
	now := time.Now().UTC()
	var skew time.Duration
	if usage != nil {
		if !usage.Now.IsZero() {
			now = usage.Now.UTC()
		}
		if usage.ClockSkew > 0 {
			skew = usage.ClockSkew
		}
	}

	var nb, na time.Time
	var hasNB, hasNA bool
	if ed.NotBefore != "" {
		var err error
		nb, err = parseISO8601VerifyTime(ed.NotBefore)
		if err != nil {
			return fmt.Errorf("%w: invalid execution_date.not_before: %w", ErrUnresolvedConstraint, err)
		}
		hasNB = true
	}
	if ed.NotAfter != "" {
		var err error
		na, err = parseISO8601VerifyTime(ed.NotAfter)
		if err != nil {
			return fmt.Errorf("%w: invalid execution_date.not_after: %w", ErrUnresolvedConstraint, err)
		}
		hasNA = true
	}

	if hasNB && now.Add(skew).Before(nb) {
		return fmt.Errorf("%w: verification time %s precedes not_before %s", ErrUnresolvedConstraint, now.Format(time.RFC3339), nb.Format(time.RFC3339))
	}
	if hasNA && now.After(na.Add(skew)) {
		return fmt.Errorf("%w: verification time %s exceeds not_after %s", ErrUnresolvedConstraint, now.Format(time.RFC3339), na.Format(time.RFC3339))
	}

	if closed.ExecutionDate != "" {
		execTime, err := parseISO8601VerifyTime(closed.ExecutionDate)
		if err != nil {
			return fmt.Errorf("%w: invalid PaymentMandate.execution_date: %w", ErrUnresolvedConstraint, err)
		}
		if hasNB && execTime.Before(nb) {
			return fmt.Errorf("%w: execution_date %s precedes not_before %s", ErrUnresolvedConstraint, execTime.Format(time.RFC3339), nb.Format(time.RFC3339))
		}
		if hasNA && execTime.After(na) {
			return fmt.Errorf("%w: execution_date %s exceeds not_after %s", ErrUnresolvedConstraint, execTime.Format(time.RFC3339), na.Format(time.RFC3339))
		}
	}
	return nil
}

func evaluatePaymentAgentRecurrence(c mandate.Constraint, _ *mandate.PaymentMandate, _ string, usage *MandateUsageContext) error {
	ar, ok := c.(mandate.PaymentAgentRecurrenceConstraint)
	if !ok {
		return fmt.Errorf("%w: unexpected constraint type %T", ErrUnresolvedConstraint, c)
	}
	if err := ar.Validate(); err != nil {
		return fmt.Errorf("%w: %w", ErrUnresolvedConstraint, err)
	}
	if usage == nil {
		return fmt.Errorf("%w: MandateUsageContext required to evaluate payment.agent_recurrence", ErrUnresolvedConstraint)
	}
	if usage.TotalUses < 0 {
		return fmt.Errorf("%w: negative total uses %d", ErrUnresolvedConstraint, usage.TotalUses)
	}
	if ar.MaxOccurrences != nil && usage.TotalUses >= *ar.MaxOccurrences {
		return fmt.Errorf("%w: total uses %d reached max_occurrences %d", ErrRecurrenceExceeded, usage.TotalUses, *ar.MaxOccurrences)
	}

	if usage.LastUsedAt == nil || usage.LastUsedAt.IsZero() || ar.Frequency == mandate.FrequencyOnDemand {
		return nil
	}

	loc := usage.Location
	if loc == nil {
		loc = time.UTC
	}
	now := usage.Now
	if now.IsZero() {
		now = time.Now()
	}
	nowLoc := now.In(loc)
	lastLoc := usage.LastUsedAt.In(loc)

	var nextAllowed time.Time
	switch ar.Frequency {
	case mandate.FrequencyDaily:
		nextAllowed = lastLoc.AddDate(0, 0, 1)
	case mandate.FrequencyWeekly:
		nextAllowed = lastLoc.AddDate(0, 0, 7)
	case mandate.FrequencyBiweekly:
		nextAllowed = lastLoc.AddDate(0, 0, 14)
	case mandate.FrequencyMonthly:
		nextAllowed = lastLoc.AddDate(0, 1, 0)
	case mandate.FrequencyQuarterly:
		nextAllowed = lastLoc.AddDate(0, 3, 0)
	case mandate.FrequencyAnnually:
		nextAllowed = lastLoc.AddDate(1, 0, 0)
	default:
		return fmt.Errorf("%w: unsupported recurrence frequency %q", ErrUnresolvedConstraint, ar.Frequency)
	}

	if nowLoc.Before(nextAllowed) {
		return fmt.Errorf("%w: recurrence frequency %s requires waiting until %s", ErrRecurrenceExceeded, ar.Frequency, nextAllowed.Format(time.RFC3339))
	}
	return nil
}

func parseISO8601VerifyTime(s string) (time.Time, error) {
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), nil
		}
	}
	return time.Time{}, fmt.Errorf("invalid ISO-8601 timestamp %q", s)
}
