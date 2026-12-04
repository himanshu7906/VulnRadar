package verdict

import (
	"testing"

	"vulnradar/internal/config"
)

func TestDefaultModelIsHaiku(t *testing.T) {
	if config.DefaultLLMModel != "claude-haiku-5-5" {
		t.Fatalf("default model = %q, want claude-haiku-5-5", config.DefaultLLMModel)
	}
}

func TestSupportsServerFallback(t *testing.T) {
	cases := map[string]bool{
		"claude-haiku-5-5":  false, // Haiku 5.5 has no server-side refusal fallback
		"claude-opus-5-5":   true,
		"claude-sonnet-5-5": true,
		"claude-fable-5-2":  true,
		"some-other-model":  false,
	}
	for model, want := range cases {
		if got := supportsServerFallback(model); got != want {
			t.Errorf("supportsServerFallback(%q) = %v, want %v", model, got, want)
		}
	}
}
