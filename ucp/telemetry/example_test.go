package telemetry_test

import (
	"context"
	"fmt"
	"log/slog"
	"os"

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

func ExampleNewSlogHook() {
	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{
		ReplaceAttr: func(_ []string, a slog.Attr) slog.Attr {
			if a.Key == slog.TimeKey {
				return slog.Attr{}
			}
			return a
		},
	}))
	hook := telemetry.NewSlogHook(logger)
	hook.OnDiscovery(context.Background(), telemetry.DiscoveryEvent{
		BaseURL:      "https://merchant.example",
		CacheOutcome: telemetry.CacheOutcomeHit,
		StatusCode:   200,
	})
	// Output:
	// level=INFO msg=ucp.discovery base_url=https://merchant.example status_code=200 duration=0s cache_outcome=hit
}

func ExampleNewMultiHook() {
	first := &recordingHook{}
	second := &recordingHook{}
	hook := telemetry.NewMultiHook(first, second)

	hook.OnDiscovery(context.Background(), telemetry.DiscoveryEvent{
		BaseURL:      "https://merchant.example",
		CacheOutcome: telemetry.CacheOutcomeHit,
		StatusCode:   200,
	})

	fmt.Printf("first=%d second=%d\n", first.last.StatusCode, second.last.StatusCode)
	// Output:
	// first=200 second=200
}
