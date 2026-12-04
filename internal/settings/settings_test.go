package settings

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"vulnradar/internal/config"
	"vulnradar/internal/store"
)

func TestSettingsEnvWinsOverSaved(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(filepath.Join(t.TempDir(), "s.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	env := map[string]string{config.EnvAIProvider: "ollama"}
	s := New(db, func(k string) string { return env[k] })

	if err := s.Save(ctx, map[string]string{config.EnvSMTPHost: " smtp.example.com ", config.EnvAIModel: "llama"}); err != nil {
		t.Fatal(err)
	}
	get, err := s.Getter(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if get(config.EnvSMTPHost) != "smtp.example.com" || get(config.EnvAIModel) != "llama" || get(config.EnvAIProvider) != "ollama" {
		t.Fatalf("unexpected values: %q %q %q", get(config.EnvSMTPHost), get(config.EnvAIModel), get(config.EnvAIProvider))
	}

	err = s.Save(ctx, map[string]string{config.EnvAIProvider: "openai"})
	if err == nil || !strings.Contains(err.Error(), config.EnvAIProvider) {
		t.Fatalf("saving a value pinned in .env should fail, got %v", err)
	}

	if err := s.Save(ctx, map[string]string{config.EnvSMTPHost: ""}); err != nil {
		t.Fatal(err)
	}
	if get, _ := s.Getter(ctx); get(config.EnvSMTPHost) != "" {
		t.Fatal("empty value should clear the setting")
	}
}
