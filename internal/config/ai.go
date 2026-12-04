package config

import (
	"fmt"
	"slices"
	"strings"
)

// AI providers. Every provider except Anthropic is reached through the
// OpenAI-compatible chat completions API, which most AI vendors and local runtimes offer.
const (
	AIProviderAnthropic = "anthropic"
	AIProviderCustom    = "custom" // any OpenAI-compatible endpoint, AI_BASE_URL required
)

// AIProviderBaseURLs are the OpenAI-compatible endpoints of well-known providers.
var AIProviderBaseURLs = map[string]string{
	"openai":     "https://api.openai.com/v1",
	"gemini":     "https://generativelanguage.googleapis.com/v1beta/openai",
	"groq":       "https://api.groq.com/openai/v1",
	"mistral":    "https://api.mistral.ai/v1",
	"deepseek":   "https://api.deepseek.com/v1",
	"openrouter": "https://openrouter.ai/api/v1",
	"together":   "https://api.together.xyz/v1",
	"ollama":     "http://localhost:11434/v1",
	"lmstudio":   "http://localhost:1234/v1",
}

// aiProvidersWithoutKey run locally or behind a private gateway and may need no API key.
var aiProvidersWithoutKey = []string{"ollama", "lmstudio", AIProviderCustom}

// AIConfig selects the AI that reviews code. Provider is empty when AI review is off.
type AIConfig struct {
	Provider string
	APIKey   string
	Model    string
	BaseURL  string // OpenAI-compatible endpoint; empty for Anthropic
}

// Enabled reports whether AI review is on.
func (a AIConfig) Enabled() bool { return a.Provider != "" }

// AIProviderNames lists every accepted AI_PROVIDER value, sorted.
func AIProviderNames() []string {
	names := []string{AIProviderAnthropic, AIProviderCustom}
	for name := range AIProviderBaseURLs {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

// resolveAI reads the AI settings. ANTHROPIC_API_KEY alone still works (older setups).
func resolveAI(getenv func(string) string) (AIConfig, error) {
	a := AIConfig{
		Provider: strings.ToLower(strings.TrimSpace(getenv(EnvAIProvider))),
		APIKey:   getenv(EnvAIAPIKey),
		Model:    getenv(EnvAIModel),
		BaseURL:  strings.TrimRight(getenv(EnvAIBaseURL), "/"),
	}
	if a.Model == "" {
		a.Model = getenv(EnvLLMModel)
	}
	if a.Provider == "" {
		if key := getenv(EnvAnthropicAPIKey); key != "" {
			a.Provider, a.APIKey = AIProviderAnthropic, key
		} else if a.APIKey != "" || a.BaseURL != "" || a.Model != "" {
			return AIConfig{}, fmt.Errorf("%s is required when other AI settings are set (one of: %s)", EnvAIProvider, strings.Join(AIProviderNames(), ", "))
		} else {
			return AIConfig{}, nil // AI review off
		}
	}

	if a.Provider == AIProviderAnthropic {
		if a.APIKey == "" {
			a.APIKey = getenv(EnvAnthropicAPIKey)
		}
		if a.APIKey == "" {
			return AIConfig{}, fmt.Errorf("%s (or %s) is required for provider anthropic", EnvAIAPIKey, EnvAnthropicAPIKey)
		}
		if a.Model == "" {
			a.Model = DefaultLLMModel
		}
		a.BaseURL = ""
		return a, nil
	}

	preset, known := AIProviderBaseURLs[a.Provider]
	if !known && a.Provider != AIProviderCustom {
		return AIConfig{}, fmt.Errorf("unknown %s %q (use one of: %s)", EnvAIProvider, a.Provider, strings.Join(AIProviderNames(), ", "))
	}
	if a.BaseURL == "" {
		a.BaseURL = preset
	}
	if a.BaseURL == "" {
		return AIConfig{}, fmt.Errorf("%s is required for provider custom", EnvAIBaseURL)
	}
	if a.Model == "" {
		return AIConfig{}, fmt.Errorf("%s is required for provider %s (the model name your provider uses)", EnvAIModel, a.Provider)
	}
	if a.APIKey == "" && !slices.Contains(aiProvidersWithoutKey, a.Provider) {
		return AIConfig{}, fmt.Errorf("%s is required for provider %s", EnvAIAPIKey, a.Provider)
	}
	return a, nil
}
