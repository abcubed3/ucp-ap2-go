package telemetry_test

import (
	"context"
	"fmt"
	"time"

	"ap2.abcubed3.dev/telemetry"
)

type recordingObserver struct {
	last telemetry.VerifyEvent
}

func (o *recordingObserver) OnVerify(_ context.Context, ev telemetry.VerifyEvent) {
	o.last = ev
}

func ExampleStartVerify() {
	obs := &recordingObserver{}
	_, finish := telemetry.StartVerify(context.Background(), obs, telemetry.ModeDirect)
	finish(telemetry.VerifyEvent{
		Mode:     telemetry.ModeDirect,
		Outcome:  telemetry.OutcomeSuccess,
		Duration: 2 * time.Millisecond,
	})

	fmt.Printf("mode=%s outcome=%s\n", obs.last.Mode, obs.last.Outcome)
	// Output:
	// mode=direct outcome=success
}
