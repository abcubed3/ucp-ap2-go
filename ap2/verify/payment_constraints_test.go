package verify_test

import (
	"errors"
	"math"
	"testing"
	"time"

	"ap2.abcubed3.dev/mandate"
	"ap2.abcubed3.dev/verify"
)

func TestAll8PaymentConstraintsAndPresetClaims(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	reg := verify.DefaultConstraintRegistry()
	minAmt := int64(500)
	maxOcc := int64(3)

	baseOpen := func() *mandate.OpenPaymentMandate {
		return &mandate.OpenPaymentMandate{
			VCT: mandate.VCTOpenPaymentMandate,
			CNF: map[string]any{"jwk": map[string]any{"kty": "EC"}},
			TypedConstraints: mandate.ConstraintList{
				mandate.PaymentAmountRangeConstraint{Currency: "USD", Min: &minAmt, Max: 10000},
				mandate.PaymentAllowedPayeesConstraint{Allowed: []mandate.Merchant{{ID: "m_1", Name: "Acme", Website: "https://acme.example"}}},
				mandate.PaymentAllowedInstrumentsConstraint{Allowed: []mandate.PaymentInstrument{{ID: "pi_1", Type: "card"}}},
				mandate.PaymentAllowedPISPsConstraint{Allowed: []mandate.PISP{{LegalName: "Acme Pay Ltd", BrandName: "AcmePay", DomainName: "pay.acme.example"}}},
				mandate.PaymentReferenceConstraint{ConditionalTransactionID: "oc_sd_hash_1"},
				mandate.PaymentAgentRecurrenceConstraint{Frequency: mandate.FrequencyMonthly, MaxOccurrences: &maxOcc},
				mandate.PaymentBudgetConstraint{Currency: "USD", Max: 25000},
				mandate.PaymentExecutionDateConstraint{NotBefore: "2026-06-01T00:00:00Z", NotAfter: "2026-07-01T00:00:00Z"},
			},
		}
	}

	baseClosed := func() *mandate.PaymentMandate {
		return &mandate.PaymentMandate{
			VCT:               mandate.VCTPaymentMandate,
			TransactionID:     "chk_hash_1",
			Payee:             mandate.Merchant{ID: "m_1", Name: "Acme", Website: "https://acme.example"},
			PISP:              &mandate.PISP{LegalName: "Acme Pay Ltd", BrandName: "AcmePay", DomainName: "pay.acme.example"},
			PaymentAmount:     mandate.Amount{Amount: 5000, Currency: "USD"},
			PaymentInstrument: mandate.PaymentInstrument{ID: "pi_1", Type: "card"},
			ExecutionDate:     "2026-06-15T12:00:00Z",
		}
	}

	lastUsed := time.Date(2026, 5, 10, 12, 0, 0, 0, time.UTC)
	usage := &verify.MandateUsageContext{
		PastSpend:  10000,
		TotalUses:  1,
		LastUsedAt: &lastUsed,
		Now:        now,
	}

	if err := reg.EvaluatePayment(baseOpen(), baseClosed(), "oc_sd_hash_1", usage); err != nil {
		t.Fatalf("all 8 constraints should pass: %v", err)
	}

	t.Run("AgentRecurrenceRequiresAmountRangeAndBudget", func(t *testing.T) {
		t.Parallel()
		noBudget := &mandate.OpenPaymentMandate{
			VCT: mandate.VCTOpenPaymentMandate,
			CNF: map[string]any{"jwk": map[string]any{}},
			TypedConstraints: mandate.ConstraintList{
				mandate.PaymentReferenceConstraint{ConditionalTransactionID: "oc_sd_hash_1"},
				mandate.PaymentAmountRangeConstraint{Currency: "USD", Max: 10000},
				mandate.PaymentAgentRecurrenceConstraint{Frequency: mandate.FrequencyOnDemand},
			},
		}
		if err := reg.EvaluatePayment(noBudget, baseClosed(), "oc_sd_hash_1", usage); !errors.Is(err, verify.ErrUnresolvedConstraint) {
			t.Fatalf("expected ErrUnresolvedConstraint when budget missing, got %v", err)
		}

		noAmount := &mandate.OpenPaymentMandate{
			VCT: mandate.VCTOpenPaymentMandate,
			CNF: map[string]any{"jwk": map[string]any{}},
			TypedConstraints: mandate.ConstraintList{
				mandate.PaymentReferenceConstraint{ConditionalTransactionID: "oc_sd_hash_1"},
				mandate.PaymentBudgetConstraint{Currency: "USD", Max: 25000},
				mandate.PaymentAgentRecurrenceConstraint{Frequency: mandate.FrequencyOnDemand},
			},
		}
		if err := reg.EvaluatePayment(noAmount, baseClosed(), "oc_sd_hash_1", usage); !errors.Is(err, verify.ErrUnresolvedConstraint) {
			t.Fatalf("expected ErrUnresolvedConstraint when amount_range missing, got %v", err)
		}
	})

	t.Run("RecurrenceAll7FrequenciesAndPeriods", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			freq       string
			tooSoonAt  time.Time
			allowedAt  time.Time
			baseLastAt time.Time
		}{
			{mandate.FrequencyDaily, time.Date(2026, 6, 15, 23, 0, 0, 0, time.UTC), time.Date(2026, 6, 16, 12, 0, 0, 0, time.UTC), time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)},
			{mandate.FrequencyWeekly, time.Date(2026, 6, 21, 12, 0, 0, 0, time.UTC), time.Date(2026, 6, 22, 12, 0, 0, 0, time.UTC), time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)},
			{mandate.FrequencyBiweekly, time.Date(2026, 6, 28, 12, 0, 0, 0, time.UTC), time.Date(2026, 6, 29, 12, 0, 0, 0, time.UTC), time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)},
			{mandate.FrequencyMonthly, time.Date(2026, 7, 14, 12, 0, 0, 0, time.UTC), time.Date(2026, 7, 15, 12, 0, 0, 0, time.UTC), time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)},
			{mandate.FrequencyQuarterly, time.Date(2026, 9, 14, 12, 0, 0, 0, time.UTC), time.Date(2026, 9, 15, 12, 0, 0, 0, time.UTC), time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)},
			{mandate.FrequencyAnnually, time.Date(2027, 6, 14, 12, 0, 0, 0, time.UTC), time.Date(2027, 6, 15, 12, 0, 0, 0, time.UTC), time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)},
		}
		for _, tc := range cases {
			op := baseOpen()
			op.TypedConstraints[5] = mandate.PaymentAgentRecurrenceConstraint{Frequency: tc.freq, MaxOccurrences: &maxOcc}
			op.TypedConstraints[7] = mandate.PaymentExecutionDateConstraint{
				NotBefore: "2026-06-01T00:00:00Z",
				NotAfter:  "2027-07-01T00:00:00Z",
			}
			last := tc.baseLastAt
			if err := reg.EvaluatePayment(op, baseClosed(), "oc_sd_hash_1", &verify.MandateUsageContext{
				LastUsedAt: &last,
				Now:        tc.tooSoonAt,
			}); !errors.Is(err, verify.ErrRecurrenceExceeded) {
				t.Fatalf("%s tooSoon: got %v, want ErrRecurrenceExceeded", tc.freq, err)
			}
			if err := reg.EvaluatePayment(op, baseClosed(), "oc_sd_hash_1", &verify.MandateUsageContext{
				LastUsedAt: &last,
				Now:        tc.allowedAt,
			}); err != nil {
				t.Fatalf("%s allowedAt: %v", tc.freq, err)
			}
		}

		// ON_DEMAND permits immediate repeat if under MaxOccurrences.
		opOnDemand := baseOpen()
		opOnDemand.TypedConstraints[5] = mandate.PaymentAgentRecurrenceConstraint{Frequency: mandate.FrequencyOnDemand, MaxOccurrences: &maxOcc}
		if err := reg.EvaluatePayment(opOnDemand, baseClosed(), "oc_sd_hash_1", &verify.MandateUsageContext{
			LastUsedAt: &now,
			Now:        now,
			TotalUses:  2,
		}); err != nil {
			t.Fatalf("ON_DEMAND under MaxOccurrences failed: %v", err)
		}
		if err := reg.EvaluatePayment(opOnDemand, baseClosed(), "oc_sd_hash_1", &verify.MandateUsageContext{
			LastUsedAt: &now,
			Now:        now,
			TotalUses:  3,
		}); !errors.Is(err, verify.ErrRecurrenceExceeded) {
			t.Fatalf("ON_DEMAND at MaxOccurrences: got %v, want ErrRecurrenceExceeded", err)
		}
	})

	t.Run("BudgetInt64OverflowGuard", func(t *testing.T) {
		t.Parallel()
		op := baseOpen()
		overflowUsage := &verify.MandateUsageContext{
			PastSpend:  math.MaxInt64 - 10,
			LastUsedAt: &lastUsed,
			Now:        now,
		}
		if err := reg.EvaluatePayment(op, baseClosed(), "oc_sd_hash_1", overflowUsage); !errors.Is(err, verify.ErrUnresolvedConstraint) {
			t.Fatalf("expected ErrUnresolvedConstraint on int64 overflow, got %v", err)
		}
	})

	t.Run("PresetClaimsImmutability", func(t *testing.T) {
		t.Parallel()
		presetAmt := mandate.Amount{Amount: 5000, Currency: "USD"}
		presetPayee := mandate.Merchant{ID: "m_1", Name: "Acme"}
		presetInst := mandate.PaymentInstrument{ID: "pi_1", Type: "card"}
		presetPISP := mandate.PISP{LegalName: "Acme Pay Ltd", BrandName: "AcmePay", DomainName: "pay.acme.example"}

		op := baseOpen()
		op.Payee = &presetPayee
		op.PaymentAmount = &presetAmt
		op.PaymentInstrument = &presetInst
		op.PISP = &presetPISP
		op.ExecutionDate = "2026-06-15T12:00:00Z"

		if err := reg.EvaluatePayment(op, baseClosed(), "oc_sd_hash_1", usage); err != nil {
			t.Fatalf("matching preset claims failed: %v", err)
		}

		tamperPayee := baseClosed()
		tamperPayee.Payee.ID = "m_other"
		if err := reg.EvaluatePayment(op, tamperPayee, "oc_sd_hash_1", usage); !errors.Is(err, verify.ErrPresetClaimMismatch) || !errors.Is(err, verify.ErrUnresolvedConstraint) {
			t.Fatalf("expected ErrPresetClaimMismatch for payee, got %v", err)
		}

		tamperAmt := baseClosed()
		tamperAmt.PaymentAmount.Amount = 4999
		if err := reg.EvaluatePayment(op, tamperAmt, "oc_sd_hash_1", usage); !errors.Is(err, verify.ErrPresetClaimMismatch) {
			t.Fatalf("expected ErrPresetClaimMismatch for amount, got %v", err)
		}

		tamperInst := baseClosed()
		tamperInst.PaymentInstrument.ID = "pi_2"
		if err := reg.EvaluatePayment(op, tamperInst, "oc_sd_hash_1", usage); !errors.Is(err, verify.ErrPresetClaimMismatch) {
			t.Fatalf("expected ErrPresetClaimMismatch for instrument, got %v", err)
		}

		tamperPISP := baseClosed()
		tamperPISP.PISP = nil
		if err := reg.EvaluatePayment(op, tamperPISP, "oc_sd_hash_1", usage); !errors.Is(err, verify.ErrPresetClaimMismatch) {
			t.Fatalf("expected ErrPresetClaimMismatch for missing PISP, got %v", err)
		}

		tamperExec := baseClosed()
		tamperExec.ExecutionDate = "2026-06-16T12:00:00Z"
		if err := reg.EvaluatePayment(op, tamperExec, "oc_sd_hash_1", usage); !errors.Is(err, verify.ErrPresetClaimMismatch) {
			t.Fatalf("expected ErrPresetClaimMismatch for execution_date, got %v", err)
		}
	})

	t.Run("AllowedPaymentInstrumentsRequiresMatchingType", func(t *testing.T) {
		t.Parallel()
		op := baseOpen()
		closedWrongType := baseClosed()
		closedWrongType.PaymentInstrument = mandate.PaymentInstrument{ID: "pi_1", Type: "x402"}
		if err := reg.EvaluatePayment(op, closedWrongType, "oc_sd_hash_1", usage); !errors.Is(err, verify.ErrUnresolvedConstraint) {
			t.Fatalf("expected ErrUnresolvedConstraint when instrument type differs, got %v", err)
		}
	})

	t.Run("ExecutionDateEnforcesActualVerificationTime", func(t *testing.T) {
		t.Parallel()
		op := baseOpen()
		closed := baseClosed()
		closed.ExecutionDate = "2026-06-15T12:00:00Z" // inside [2026-06-01, 2026-07-01]

		// Actual verification time before not_before must fail even when closed.ExecutionDate is inside the window.
		earlyNow := time.Date(2026, 5, 31, 23, 59, 0, 0, time.UTC)
		if err := reg.EvaluatePayment(op, closed, "oc_sd_hash_1", &verify.MandateUsageContext{
			PastSpend: 0,
			TotalUses: 0,
			Now:       earlyNow,
		}); !errors.Is(err, verify.ErrUnresolvedConstraint) {
			t.Fatalf("expected ErrUnresolvedConstraint when now precedes not_before, got %v", err)
		}

		// Actual verification time after not_after must fail even when closed.ExecutionDate is inside the window.
		lateNow := time.Date(2026, 7, 1, 0, 1, 0, 0, time.UTC)
		if err := reg.EvaluatePayment(op, closed, "oc_sd_hash_1", &verify.MandateUsageContext{
			PastSpend: 0,
			TotalUses: 0,
			Now:       lateNow,
		}); !errors.Is(err, verify.ErrUnresolvedConstraint) {
			t.Fatalf("expected ErrUnresolvedConstraint when now exceeds not_after, got %v", err)
		}

		// closed.ExecutionDate outside window must also fail even when now is inside the window.
		closedEarly := baseClosed()
		closedEarly.ExecutionDate = "2026-05-31T23:59:59Z"
		if err := reg.EvaluatePayment(op, closedEarly, "oc_sd_hash_1", usage); !errors.Is(err, verify.ErrUnresolvedConstraint) {
			t.Fatalf("expected ErrUnresolvedConstraint when closed.ExecutionDate precedes not_before, got %v", err)
		}
		closedLate := baseClosed()
		closedLate.ExecutionDate = "2026-07-01T00:00:01Z"
		if err := reg.EvaluatePayment(op, closedLate, "oc_sd_hash_1", usage); !errors.Is(err, verify.ErrUnresolvedConstraint) {
			t.Fatalf("expected ErrUnresolvedConstraint when closed.ExecutionDate exceeds not_after, got %v", err)
		}

		// ClockSkew tolerance at not_before and not_after boundaries.
		withinEarlySkew := time.Date(2026, 5, 31, 23, 59, 55, 0, time.UTC)
		if err := reg.EvaluatePayment(op, closed, "oc_sd_hash_1", &verify.MandateUsageContext{
			Now:       withinEarlySkew,
			ClockSkew: 10 * time.Second,
		}); err != nil {
			t.Fatalf("expected pass within not_before clock skew, got %v", err)
		}
		withinLateSkew := time.Date(2026, 7, 1, 0, 0, 5, 0, time.UTC)
		if err := reg.EvaluatePayment(op, closed, "oc_sd_hash_1", &verify.MandateUsageContext{
			Now:       withinLateSkew,
			ClockSkew: 10 * time.Second,
		}); err != nil {
			t.Fatalf("expected pass within not_after clock skew, got %v", err)
		}
		beyondLateSkew := time.Date(2026, 7, 1, 0, 0, 11, 0, time.UTC)
		if err := reg.EvaluatePayment(op, closed, "oc_sd_hash_1", &verify.MandateUsageContext{
			Now:       beyondLateSkew,
			ClockSkew: 10 * time.Second,
		}); !errors.Is(err, verify.ErrUnresolvedConstraint) {
			t.Fatalf("expected ErrUnresolvedConstraint beyond not_after clock skew, got %v", err)
		}
	})
}
