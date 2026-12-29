package telemetry_test

import (
	"context"
	"fmt"

	"ucp.abcubed3.dev/telemetry"
)

type recordingHook struct {
	telemetry.NopHook
	last telemetry.DiscoveryEvent
}

func (h *recordingHook) OnDiscovery(_ context.Context, ev telemetry.DiscoveryEvent) {
	h.last = ev
}

func ExampleStartDiscovery() {
	hook := &recordingHook{}
	_, finish := telemetry.StartDiscovery(context.Background(), hook, "https://merchant.example")
	finish(telemetry.DiscoveryEvent{
		BaseURL:      "https://merchant.example",
		CacheHit:     true,
		CacheOutcome: telemetry.CacheOutcomeHit,
		StatusCode:   200,
	})

	fmt.Printf("url=%s outcome=%s status=%d\n", hook.last.BaseURL, hook.last.CacheOutcome, hook.last.StatusCode)
	// Output:
	// url=https://merchant.example outcome=hit status=200
}
