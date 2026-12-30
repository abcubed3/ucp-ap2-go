package ap2check_test

import (
	"fmt"
	"testing"
	"time"

	"ap2.abcubed3.dev/agent"
	"ap2.abcubed3.dev/ap2check"
)

func ExampleRunMandateStoreSuite() {
	var factory ap2check.MandateStoreFactory = func(_ *testing.T, maxEntries int, clock func() time.Time) agent.MandateStore {
		return agent.NewMemoryMandateStoreWithOptions(
			agent.WithMaxMandateEntries(maxEntries),
			agent.WithClock(clock),
		)
	}
	fmt.Println(factory != nil)
	// Output:
	// true
}
