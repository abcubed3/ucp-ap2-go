//go:build !js

package demo

import (
	"context"
	"fmt"
	"os"
	"strings"

	"google.golang.org/adk/v2/model"
	"google.golang.org/adk/v2/model/gemini"
	"google.golang.org/genai"
)

// DefaultGeminiModel is the default Gemini model name when an API key is set.
const DefaultGeminiModel = "gemini-3.8-flash"

// NewGeminiOrMockModel returns a live Gemini ADK model when forceMock is false
// and GEMINI_API_KEY or GOOGLE_API_KEY is present; otherwise it returns mock.
// The returned mode string is either "gemini" or "mock".
func NewGeminiOrMockModel(ctx context.Context, modelName string, forceMock bool, mock model.LLM) (model.LLM, string, error) {
	if strings.TrimSpace(modelName) == "" {
		modelName = DefaultGeminiModel
	}
	apiKey := strings.TrimSpace(os.Getenv("GEMINI_API_KEY"))
	if apiKey == "" {
		apiKey = strings.TrimSpace(os.Getenv("GOOGLE_API_KEY"))
	}
	if forceMock || apiKey == "" {
		return mock, "mock", nil
	}
	m, err := gemini.NewModel(ctx, modelName, &genai.ClientConfig{
		APIKey: apiKey,
	})
	if err != nil {
		return nil, "", fmt.Errorf("demo: create gemini model %q: %w", modelName, err)
	}
	return m, "gemini", nil
}

// ToolCallRecord captures a single function tool response returned since the
// latest user prompt in an ADK LLM request.
type ToolCallRecord struct {
	Name     string
	Response map[string]any
}

// TurnInfo summarizes the latest user message and all tool responses executed
// during the current turn so deterministic mock LLMs can drive multi-step ADK
// tool loops reliably.
type TurnInfo struct {
	UserText  string
	ToolCalls []ToolCallRecord
}

// HasTool reports whether a tool with name has already returned in this turn.
func (t TurnInfo) HasTool(name string) bool {
	for _, tc := range t.ToolCalls {
		if tc.Name == name {
			return true
		}
	}
	return false
}

// LastTool returns the most recent response for name in this turn, if any.
func (t TurnInfo) LastTool(name string) (map[string]any, bool) {
	for i := len(t.ToolCalls) - 1; i >= 0; i-- {
		if t.ToolCalls[i].Name == name {
			return t.ToolCalls[i].Response, true
		}
	}
	return nil, false
}

// ExtractTurnInfo walks req.Contents to locate the last user message that
// contains plain text (ignoring synthetic function-response user turns) and
// collects every FunctionResponse produced after it.
func ExtractTurnInfo(req *model.LLMRequest) TurnInfo {
	var info TurnInfo
	if req == nil {
		return info
	}

	lastUserIdx := -1
	for i := len(req.Contents) - 1; i >= 0; i-- {
		c := req.Contents[i]
		if c == nil || c.Role != "user" {
			continue
		}
		var texts []string
		for _, p := range c.Parts {
			if p != nil && strings.TrimSpace(p.Text) != "" {
				texts = append(texts, strings.TrimSpace(p.Text))
			}
		}
		if len(texts) > 0 {
			info.UserText = strings.Join(texts, " ")
			lastUserIdx = i
			break
		}
	}

	for i := lastUserIdx + 1; i < len(req.Contents); i++ {
		c := req.Contents[i]
		if c == nil {
			continue
		}
		for _, p := range c.Parts {
			if p == nil || p.FunctionResponse == nil {
				continue
			}
			info.ToolCalls = append(info.ToolCalls, ToolCallRecord{
				Name:     p.FunctionResponse.Name,
				Response: p.FunctionResponse.Response,
			})
		}
	}
	return info
}

// FunctionCallResponse builds a single-turn LLMResponse invoking a named ADK tool.
func FunctionCallResponse(name string, args map[string]any) *model.LLMResponse {
	if args == nil {
		args = map[string]any{}
	}
	return &model.LLMResponse{
		Content: &genai.Content{
			Role: "model",
			Parts: []*genai.Part{
				{
					FunctionCall: &genai.FunctionCall{
						Name: name,
						Args: args,
					},
				},
			},
		},
		TurnComplete: true,
		FinishReason: genai.FinishReasonStop,
	}
}

// TextResponse builds a terminal plain-text/markdown LLMResponse.
func TextResponse(text string) *model.LLMResponse {
	return &model.LLMResponse{
		Content: &genai.Content{
			Role: "model",
			Parts: []*genai.Part{
				{Text: text},
			},
		},
		TurnComplete: true,
		FinishReason: genai.FinishReasonStop,
	}
}
