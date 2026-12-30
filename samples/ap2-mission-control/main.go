//go:build !js

// Command ap2-mission-control launches an interactive 4-role AP2 v0.2 + UCP
// studio powered by Google ADK for Go, featuring live SSE protocol X-Ray,
// selective-disclosure privacy diffs, chaos fault toggles, and a one-click
// 5-step verify.VerifyDispute auditor.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/abcubed3/ucp-ap2-go/samples/internal/demo"
)

const defaultAddr = "127.0.0.1:8091"

func main() {
	if err := run(context.Background()); err != nil {
		fmt.Fprintf(os.Stderr, "ap2-mission-control: %v\n", err)
		os.Exit(1)
	}
}

func run(ctx context.Context) error {
	addrFlag := flag.String("addr", defaultAddr, "HTTP listen address (honors PORT env var)")
	mockLLM := flag.Bool("mock-llm", false, "Force deterministic offline mock LLM even if GEMINI_API_KEY is set")
	modelName := flag.String("model", demo.DefaultGeminiModel, "Gemini model name when API key is configured")
	allowOrigins := flag.String("allow-origin", "", "Additional comma-separated CORS origins for marketing site embedding")
	flag.Parse()

	ctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()

	bus := demo.NewEventBus(256)
	studio, err := NewStudio(bus)
	if err != nil {
		return err
	}
	defer func() { _ = studio.Close() }()

	ag, err := newMissionAgent(ctx, studio, *modelName, *mockLLM)
	if err != nil {
		return err
	}

	origins := demo.ParseAllowedOrigins(*allowOrigins)
	handler, err := newAppServer(studio, ag, origins)
	if err != nil {
		return err
	}

	addr := demo.ResolveListenAddr(*addrFlag, defaultAddr)
	srv := demo.NewHTTPServer(addr, handler)

	errCh := make(chan error, 1)
	go func() {
		fmt.Printf("AP2 Mission Control listening on http://%s (llm=%s, merchant=%s)\n", displayAddr(addr), ag.mode, studio.merchantBaseURL)
		errCh <- srv.ListenAndServe()
	}()

	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return srv.Shutdown(shutdownCtx)
	case err := <-errCh:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			return err
		}
		return nil
	}
}

func displayAddr(addr string) string {
	if len(addr) > 0 && addr[0] == ':' {
		return "127.0.0.1" + addr
	}
	return addr
}
