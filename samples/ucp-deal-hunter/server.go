package main

import (
	"context"
	"embed"
	"io/fs"
	"net/http"
	"strings"

	"github.com/abcubed3/ucp-ap2-go/samples/internal/demo"
	adkagent "google.golang.org/adk/v2/agent"
	"google.golang.org/genai"
)

//go:embed web/*
var webFS embed.FS

type appServer struct {
	hunter *DealHunter
	agent  *hunterAgent
	mux    *http.ServeMux
}

func newAppServer(hunter *DealHunter, ag *hunterAgent, allowedOrigins []string) (http.Handler, error) {
	s := &appServer{
		hunter: hunter,
		agent:  ag,
		mux:    http.NewServeMux(),
	}

	s.mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		demo.WriteJSON(w, http.StatusOK, map[string]string{"status": "ok", "sample": "ucp-deal-hunter", "llm_mode": ag.mode})
	})
	s.mux.HandleFunc("GET /api/state", s.handleState)
	s.mux.HandleFunc("GET /api/events", func(w http.ResponseWriter, r *http.Request) {
		s.hunter.bus.ServeSSE(w, r)
	})
	s.mux.HandleFunc("POST /api/chat", s.handleChat)
	s.mux.HandleFunc("POST /api/budget", s.handleBudget)
	s.mux.HandleFunc("POST /api/discover", s.handleDiscover)
	s.mux.HandleFunc("POST /api/reset", s.handleReset)

	sub, err := fs.Sub(webFS, "web")
	if err != nil {
		return nil, err
	}
	s.mux.Handle("/", http.FileServer(http.FS(sub)))
	return demo.WithCORS(allowedOrigins, s.mux), nil
}

func (s *appServer) handleState(w http.ResponseWriter, _ *http.Request) {
	demo.WriteJSON(w, http.StatusOK, s.hunter.Snapshot())
}

type chatRequest struct {
	SessionID string `json:"session_id"`
	Message   string `json:"message"`
}

type toolTraceEntry struct {
	Name   string `json:"name"`
	Status string `json:"status"`
}

type chatResponse struct {
	Reply     string           `json:"reply"`
	ToolTrace []toolTraceEntry `json:"tool_trace,omitempty"`
	State     HunterState      `json:"state"`
}

func (s *appServer) handleChat(w http.ResponseWriter, r *http.Request) {
	var req chatRequest
	if err := demo.ReadJSON(r, &req); err != nil {
		demo.WriteJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	msgText := strings.TrimSpace(req.Message)
	if msgText == "" {
		demo.WriteJSON(w, http.StatusBadRequest, map[string]string{"error": "message is required"})
		return
	}
	sessionID := strings.TrimSpace(req.SessionID)
	if sessionID == "" {
		sessionID = "dh-default"
	}

	reply, trace, err := s.runAgentTurn(r.Context(), sessionID, msgText)
	if err != nil {
		demo.WriteJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	demo.WriteJSON(w, http.StatusOK, chatResponse{
		Reply:     reply,
		ToolTrace: trace,
		State:     s.hunter.Snapshot(),
	})
}

func (s *appServer) runAgentTurn(ctx context.Context, sessionID, message string) (string, []toolTraceEntry, error) {
	content := &genai.Content{
		Role:  "user",
		Parts: []*genai.Part{{Text: message}},
	}
	var (
		replyParts []string
		trace      []toolTraceEntry
	)
	for ev, err := range s.agent.runner.Run(ctx, "demo-user", sessionID, content, adkagent.RunConfig{}) {
		if err != nil {
			return "", trace, err
		}
		if ev == nil || ev.Content == nil {
			continue
		}
		for _, p := range ev.Content.Parts {
			if p == nil {
				continue
			}
			if p.FunctionCall != nil {
				trace = append(trace, toolTraceEntry{Name: p.FunctionCall.Name, Status: "called"})
			}
			if p.FunctionResponse != nil {
				trace = append(trace, toolTraceEntry{Name: p.FunctionResponse.Name, Status: "done"})
			}
			if ev.Content.Role == "model" && strings.TrimSpace(p.Text) != "" {
				replyParts = append(replyParts, strings.TrimSpace(p.Text))
			}
		}
	}
	return strings.Join(replyParts, "\n\n"), trace, nil
}

type budgetRequest struct {
	LimitCents   int64 `json:"limit_cents"`
	ApplyPromo   *bool `json:"apply_promo"`
	ApplyLoyalty *bool `json:"apply_loyalty"`
}

func (s *appServer) handleBudget(w http.ResponseWriter, r *http.Request) {
	var req budgetRequest
	if err := demo.ReadJSON(r, &req); err != nil {
		demo.WriteJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	s.hunter.UpdateBudget(req.LimitCents, req.ApplyPromo, req.ApplyLoyalty)
	demo.WriteJSON(w, http.StatusOK, s.hunter.Snapshot())
}

func (s *appServer) handleDiscover(w http.ResponseWriter, r *http.Request) {
	if _, err := s.hunter.DiscoverAll(r.Context()); err != nil {
		demo.WriteJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	demo.WriteJSON(w, http.StatusOK, s.hunter.Snapshot())
}

func (s *appServer) handleReset(w http.ResponseWriter, _ *http.Request) {
	s.hunter.Reset()
	demo.WriteJSON(w, http.StatusOK, s.hunter.Snapshot())
}
