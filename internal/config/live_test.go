package config

import (
	"os"
	"path/filepath"
	"testing"
)

func getter(m map[string]string) Getenv { return func(k string) string { return m[k] } }

func TestLoadLiveEmptyNeedsSetup(t *testing.T) {
	l, err := LoadLive(getter(nil))
	if err != nil {
		t.Fatal(err)
	}
	if l.SetupDone() || l.GitHubReady() || l.PasswordSet() || l.AI.Enabled() || l.Email.Enabled() {
		t.Fatalf("empty settings should need setup: %+v", l)
	}
	if l.DashboardUser != DefaultDashboardUser {
		t.Errorf("default user = %q", l.DashboardUser)
	}
}

func TestLoadLiveKeyFromFileOrText(t *testing.T) {
	path := filepath.Join(t.TempDir(), "key.pem")
	if err := os.WriteFile(path, []byte("FROM-FILE"), 0o600); err != nil {
		t.Fatal(err)
	}
	l, err := LoadLive(getter(map[string]string{EnvGitHubAppID: "42", EnvGitHubPrivateKey: path, EnvDashboardPasswordHash: "h"}))
	if err != nil || string(l.GitHubPrivateKeyPEM) != "FROM-FILE" || !l.SetupDone() {
		t.Fatalf("key from file: %+v %v", l, err)
	}
	l, err = LoadLive(getter(map[string]string{EnvGitHubAppID: "42", EnvGitHubPrivateKeyPEM: "FROM-TEXT", EnvGitHubPrivateKey: path}))
	if err != nil || string(l.GitHubPrivateKeyPEM) != "FROM-TEXT" {
		t.Fatalf("pem text should win: %q %v", l.GitHubPrivateKeyPEM, err)
	}
}

func TestLoadLiveRejectsBadValues(t *testing.T) {
	if _, err := LoadLive(getter(map[string]string{EnvGitHubAppID: "abc"})); err == nil {
		t.Error("non-numeric app id should fail")
	}
	if _, err := LoadLive(getter(map[string]string{EnvGitHubPrivateKey: "/missing.pem"})); err == nil {
		t.Error("missing key file should fail")
	}
}

func TestLoadBootstrapDefaults(t *testing.T) {
	b, err := LoadBootstrap(getter(map[string]string{EnvPublicURL: "https://radar.example.com/"}))
	if err != nil || b.PollInterval != DefaultPollInterval || b.PublicURL != "https://radar.example.com" || b.Workers != DefaultWorkers {
		t.Fatalf("bootstrap: %+v %v", b, err)
	}
	if _, err := LoadBootstrap(getter(map[string]string{EnvPollInterval: "soon"})); err == nil {
		t.Error("bad interval should fail")
	}
}
