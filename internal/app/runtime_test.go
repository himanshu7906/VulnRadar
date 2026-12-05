package app

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"vulnradar/internal/config"
	"vulnradar/internal/poll"
	"vulnradar/internal/settings"
	"vulnradar/internal/store"
)

func newRuntime(t *testing.T, env map[string]string) *Runtime {
	t.Helper()
	db, err := store.Open(filepath.Join(t.TempDir(), "r.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	r := &Runtime{
		Settings: settings.New(db, func(k string) string { return env[k] }),
		Cache:    db,
		HTTP:     http.DefaultClient,
		Log:      slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	if err := r.Reload(context.Background()); err != nil {
		t.Fatal(err)
	}
	return r
}

func TestFreshRuntimeNeedsSetup(t *testing.T) {
	r := newRuntime(t, nil)
	live := r.Live()
	if live.GitHubReady || live.PasswordSet() || r.GitHub() != nil {
		t.Fatalf("fresh runtime should need setup: %+v", live)
	}
	if _, err := r.GetFile(context.Background(), 1, "o/r", "x", ""); err == nil {
		t.Fatal("github calls must fail before setup")
	}
}

func TestSetPassword(t *testing.T) {
	ctx := context.Background()
	r := newRuntime(t, nil)
	if err := r.SetPassword(ctx, "short"); err == nil {
		t.Fatal("short password should be rejected")
	}
	if err := r.SetPassword(ctx, "a-long-password"); err != nil {
		t.Fatal(err)
	}
	hash := r.Live().DashboardPassHash
	if bcrypt.CompareHashAndPassword([]byte(hash), []byte("a-long-password")) != nil {
		t.Fatal("password should be stored as a bcrypt hash")
	}
}

func TestSaveSettingsValidatesFirst(t *testing.T) {
	ctx := context.Background()
	r := newRuntime(t, map[string]string{config.EnvAIProvider: ""})
	if err := r.SaveSettings(ctx, map[string]string{config.EnvAIProvider: "groq"}); err == nil {
		t.Fatal("groq without a model and key must be rejected")
	}
	if get, _ := r.Settings.Getter(ctx); get(config.EnvAIProvider) != "" {
		t.Fatal("rejected settings must not be stored")
	}
	if err := r.SaveSettings(ctx, map[string]string{config.EnvAIProvider: "ollama", config.EnvAIModel: "llama3"}); err != nil {
		t.Fatal(err)
	}
	if got := r.Live().AIName; got != "ollama · llama3" {
		t.Fatalf("AI should switch without restart, got %q", got)
	}
	off := map[string]string{config.EnvAIProvider: "", config.EnvAIModel: "", config.EnvAIAPIKey: "", config.EnvAIBaseURL: ""}
	if err := r.SaveSettings(ctx, off); err != nil || r.Live().AIName != "" {
		t.Fatalf("turning AI off: %v %q", err, r.Live().AIName)
	}
}

func TestCompleteGitHubApp(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	pemText := string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		w.WriteHeader(http.StatusCreated)
		fmt.Fprintf(w, `{"id":77,"slug":"radar","html_url":"https://github.com/apps/radar","pem":%q,"webhook_secret":null}`, pemText)
	}))
	defer srv.Close()

	r := newRuntime(t, nil)
	r.GitHubAPI = srv.URL
	if err := r.CompleteGitHubApp(context.Background(), "code1"); err != nil {
		t.Fatal(err)
	}
	live := r.Live()
	if !live.GitHubReady || live.InstallURL != "https://github.com/apps/radar" || len(live.WebhookSecret) == 0 || r.GitHub() == nil {
		t.Fatalf("app not connected: %+v", live)
	}
}

type flakyPoller struct{ fails, calls int }

func (f *flakyPoller) Poll(context.Context) (poll.Result, error) {
	f.calls++
	if f.calls <= f.fails {
		return poll.Result{}, errors.New("TLS handshake timeout")
	}
	return poll.Result{Added: 1}, nil
}

func TestSyncReposRetriesTransientErrors(t *testing.T) {
	r := newRuntime(t, nil)
	r.RepoSyncDelay = time.Millisecond
	p := &flakyPoller{fails: 2}
	r.Poller = p
	if err := r.SyncRepos(context.Background()); err != nil || p.calls != 3 {
		t.Fatalf("err=%v calls=%d", err, p.calls)
	}

	p = &flakyPoller{fails: 99}
	r.Poller = p
	if err := r.SyncRepos(context.Background()); err == nil || p.calls != config.RepoSyncAttempts {
		t.Fatalf("should give up after %d tries: err=%v calls=%d", config.RepoSyncAttempts, err, p.calls)
	}
}
