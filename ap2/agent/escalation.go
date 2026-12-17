package agent

import (
	"fmt"

	"github.com/abcubed3/ucp-ap2-go/ap2/mandate"
)

// EscalationAction provides pre-populated Direct-mode mandate parameters so a
// Shopping Agent can escalate to a Human-Present Trusted Surface whenever
// autonomous constraints fail or an `unresolved_constraint` Rejection Receipt arrives.
type EscalationAction struct {
	HandleID               MandateHandleID
	ErrorCode              string
	Reason                 string
	SuggestedDirectCheckout *mandate.CheckoutMandate
	SuggestedDirectPayment  *mandate.PaymentMandate
}

// EscalationRequiredError is returned when autonomous constraint validation
// fails prior to signing, preventing both unauthorized `agent_sk` signatures
// and spurious in-flight locks. Unwrap preserves the underlying verification error.
type EscalationRequiredError struct {
	Reason string
	Code   string
	Action *EscalationAction
	Err    error
}

// Error formats the escalation code, reason, and wrapped error.
func (e *EscalationRequiredError) Error() string {
	if e == nil {
		return "<nil>"
	}
	return fmt.Sprintf("agent: escalation required (%s): %s: %v", e.Code, e.Reason, e.Err)
}

// Unwrap returns the underlying typed verification or constraint error.
func (e *EscalationRequiredError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}
