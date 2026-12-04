package config

import (
	"strings"
	"testing"
)

func TestResolveAI(t *testing.T) {
	cases := []struct {
		name    string
		env     map[string]string
		want    AIConfig
		wantErr string
	}{
		{name: "off", env: nil, want: AIConfig{}},
		{name: "legacy anthropic key", env: map[string]string{EnvAnthropicAPIKey: "k"},
			want: AIConfig{Provider: AIProviderAnthropic, APIKey: "k", Model: DefaultLLMModel}},
		{name: "openai preset", env: map[string]string{EnvAIProvider: "OpenAI", EnvAIAPIKey: "k", EnvAIModel: "m"},
			want: AIConfig{Provider: "openai", APIKey: "k", Model: "m", BaseURL: "https://api.openai.com/v1"}},
		{name: "ollama needs no key", env: map[string]string{EnvAIProvider: "ollama", EnvAIModel: "llama3"},
			want: AIConfig{Provider: "ollama", Model: "llama3", BaseURL: "http://localhost:11434/v1"}},
		{name: "custom endpoint", env: map[string]string{EnvAIProvider: "custom", EnvAIBaseURL: "https://ai.corp/v1/", EnvAIModel: "m"},
			want: AIConfig{Provider: "custom", Model: "m", BaseURL: "https://ai.corp/v1"}},
		{name: "model required", env: map[string]string{EnvAIProvider: "groq", EnvAIAPIKey: "k"}, wantErr: EnvAIModel},
		{name: "key required", env: map[string]string{EnvAIProvider: "openai", EnvAIModel: "m"}, wantErr: EnvAIAPIKey},
		{name: "custom needs url", env: map[string]string{EnvAIProvider: "custom", EnvAIModel: "m"}, wantErr: EnvAIBaseURL},
		{name: "unknown provider", env: map[string]string{EnvAIProvider: "nope"}, wantErr: "unknown"},
		{name: "key without provider", env: map[string]string{EnvAIAPIKey: "k"}, wantErr: EnvAIProvider},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := resolveAI(func(k string) string { return c.env[k] })
			if c.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), c.wantErr) {
					t.Fatalf("want error mentioning %q, got %v", c.wantErr, err)
				}
				return
			}
			if err != nil || got != c.want {
				t.Fatalf("got %+v %v, want %+v", got, err, c.want)
			}
		})
	}
}
