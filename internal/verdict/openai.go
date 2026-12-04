package verdict

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"

	"vulnradar/internal/domain"
)

// finishContentFilter is the finish reason providers return when they decline to answer.
const finishContentFilter = "content_filter"

// OpenAIJudge asks any AI that speaks the OpenAI chat completions API
// (OpenAI, Gemini, Groq, Mistral, DeepSeek, OpenRouter, Ollama, LM Studio, …).
type OpenAIJudge struct {
	baseURL  string
	apiKey   string
	model    string
	http     *http.Client
	fallback Judge
}

// NewOpenAIJudge creates a judge for an OpenAI-compatible endpoint such as https://api.openai.com/v1.
func NewOpenAIJudge(baseURL, apiKey, model string, httpClient *http.Client) *OpenAIJudge {
	return &OpenAIJudge{
		baseURL:  strings.TrimRight(baseURL, "/"),
		apiKey:   apiKey,
		model:    model,
		http:     httpClient,
		fallback: HeuristicJudge{},
	}
}

type chatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type chatResponse struct {
	Choices []struct {
		Message      chatMessage `json:"message"`
		FinishReason string      `json:"finish_reason"`
	} `json:"choices"`
}

// Assess implements Judge.
func (j *OpenAIJudge) Assess(ctx context.Context, in Input) (domain.Assessment, error) {
	if len(in.Evidence) == 0 {
		return j.fallback.Assess(ctx, in) // nothing imports it: no need to pay for an AI call
	}
	body, err := json.Marshal(map[string]any{
		"model": j.model,
		"messages": []chatMessage{
			{Role: "system", Content: systemPrompt},
			{Role: "user", Content: buildPrompt(in)},
		},
	})
	if err != nil {
		return domain.Assessment{}, fmt.Errorf("encode ai request: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, j.baseURL+"/chat/completions", bytes.NewReader(body))
	if err != nil {
		return domain.Assessment{}, fmt.Errorf("build ai request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if j.apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+j.apiKey)
	}
	resp, err := j.http.Do(req)
	if err != nil {
		return domain.Assessment{}, fmt.Errorf("ai verdict for %s: %w", in.Advisory.ID, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return domain.Assessment{}, fmt.Errorf("ai verdict for %s: %s returned %d: %s", in.Advisory.ID, j.baseURL, resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	var out chatResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return domain.Assessment{}, fmt.Errorf("ai verdict for %s: decode response: %w", in.Advisory.ID, err)
	}
	if len(out.Choices) == 0 {
		return domain.Assessment{}, fmt.Errorf("ai verdict for %s: response has no choices", in.Advisory.ID)
	}
	choice := out.Choices[0]
	if choice.FinishReason == finishContentFilter {
		return declined(ctx, j.fallback, in)
	}
	a, err := ParseAssessment(choice.Message.Content)
	if err != nil {
		return domain.Assessment{}, fmt.Errorf("ai verdict for %s: %w", in.Advisory.ID, err)
	}
	if a.FixVersion == "" {
		a.FixVersion = in.FixedVersion
	}
	return a, nil
}
