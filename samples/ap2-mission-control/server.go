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
	studio *Studio
	agent  *missionAgent
	mux    *http.ServeMux
}

func newAppServer(studio *Studio, ag *missionAgent, allowedOrigins []string) (http.Handler, error) {
	s := &appServer{
		studio: studio,
		agent:  ag,
		mux:    http.NewServeMux(),
	}

	s.mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		demo.WriteJSON(w, http.StatusOK, map[string]string{"status": "ok", "sample": "ap2-mission-control", "llm_mode": ag.mode})
	})
	s.mux.HandleFunc("GET /api/state", s.handleState)
	s.mux.HandleFunc("GET /api/events", func(w http.ResponseWriter, r *http.Request) {
		s.studio.bus.ServeSSE(w, r)
	})
	s.mux.HandleFunc("POST /api/chat", s.handleChat)
	s.mux.HandleFunc("POST /api/wallet", s.handleWallet)
	s.mux.HandleFunc("POST /api/chaos", s.handleChaos)
	s.mux.HandleFunc("POST /api/otp", s.handleOTP)
	s.mux.HandleFunc("POST /api/replay", s.handleReplay)
	s.mux.HandleFunc("POST /api/dispute", s.handleDispute)
	s.mux.HandleFunc("POST /api/reset", s.handleReset)

	sub, err := fs.Sub(webFS, "web")
	if err != nil {
		return nil, err
	}
	s.mux.Handle("/", http.FileServer(http.FS(sub)))
	return demo.WithCORS(allowedOrigins, s.mux), nil
}

func (s *appServer) handleState(w http.ResponseWriter, _ *http.Request) {
	demo.WriteJSON(w, http.StatusOK, s.studio.Snapshot())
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
	State     StudioState      `json:"state"`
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
		sessionID = "default-session"
	}

	reply, trace, err := s.runAgentTurn(r.Context(), sessionID, msgText)
	if err != nil {
		demo.WriteJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	demo.WriteJSON(w, http.StatusOK, chatResponse{
		Reply:     reply,
		ToolTrace: trace,
		State:     s.studio.Snapshot(),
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

type walletRequest struct {
	Mode        string `json:"mode"`
	BudgetCents int64  `json:"budget_cents"`
	Delegate    bool   `json:"delegate"`
}

func (s *appServer) handleWallet(w http.ResponseWriter, r *http.Request) {
	var req walletRequest
	if err := demo.ReadJSON(r, &req); err != nil {
		demo.WriteJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	s.studio.UpdateWallet(req.Mode, req.BudgetCents)
	if req.Delegate {
		if _, err := s.studio.EnsureDelegation(r.Context()); err != nil {
			demo.WriteJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
	}
	demo.WriteJSON(w, http.StatusOK, s.studio.Snapshot())
}

func (s *appServer) handleChaos(w http.ResponseWriter, r *http.Request) {
	var cfg ChaosConfig
	if err := demo.ReadJSON(r, &cfg); err != nil {
		demo.WriteJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	s.studio.UpdateChaos(cfg)
	demo.WriteJSON(w, http.StatusOK, s.studio.Snapshot())
}

type otpRequest struct {
	Code string `json:"code"`
}

func (s *appServer) handleOTP(w http.ResponseWriter, r *http.Request) {
	var req otpRequest
	if err := demo.ReadJSON(r, &req); err != nil {
		demo.WriteJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	res, err := s.studio.SubmitOTP(r.Context(), req.Code)
	if err != nil {
		demo.WriteJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	demo.WriteJSON(w, http.StatusOK, map[string]any{
		"result": res,
		"state":  s.studio.Snapshot(),
	})
}

func (s *appServer) handleReplay(w http.ResponseWriter, r *http.Request) {
	res, err := s.studio.ReplayLastMandate(r.Context())
	if err != nil {
		demo.WriteJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	demo.WriteJSON(w, http.StatusOK, map[string]any{
		"result": res,
		"state":  s.studio.Snapshot(),
	})
}

func (s *appServer) handleDispute(w http.ResponseWriter, r *http.Request) {
	rep, err := s.studio.RunDisputeAudit(r.Context())
	if err != nil {
		demo.WriteJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	demo.WriteJSON(w, http.StatusOK, map[string]any{
		"report": rep,
		"state":  s.studio.Snapshot(),
	})
}

func (s *appServer) handleReset(w http.ResponseWriter, _ *http.Request) {
	if err := s.studio.Reset(); err != nil {
		demo.WriteJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	demo.WriteJSON(w, http.StatusOK, s.studio.Snapshot())
}
