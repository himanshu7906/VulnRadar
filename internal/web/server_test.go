package web

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"vulnradar/internal/domain"
	"vulnradar/internal/store"
)

var secret = []byte("whsec")

// fakeBackend stands in for app.Runtime: tests change live to simulate settings.
type fakeBackend struct {
	live      Live
	saved     map[string]string
	saveErr   error
	password  string
	codes     []string
	synced    int
	installed string // InstallURL after CompleteGitHubApp
}

func (f *fakeBackend) Live() Live { return f.live }

func (f *fakeBackend) SetPassword(_ context.Context, pw string) error {
	f.password = pw
	f.live.DashboardPass = pw
	return nil
}

func (f *fakeBackend) SaveSettings(_ context.Context, values map[string]string) error {
	if f.saveErr != nil {
		return f.saveErr
	}
	f.saved = values
	return nil
}

func (f *fakeBackend) CompleteGitHubApp(_ context.Context, code string) error {
	f.codes = append(f.codes, code)
	f.live.GitHubReady = true
	f.live.InstallURL = f.installed
	return nil
}

func (f *fakeBackend) SyncRepos(context.Context) error {
	f.synced++
	return nil
}

// readyLive is a fully set up instance: password "pw", GitHub connected.
func readyLive() Live {
	return Live{
		WebhookSecret: secret, DashboardUser: "admin", DashboardPass: "pw", GitHubReady: true,
		Form: SettingsForm{Pinned: map[string]bool{}},
	}
}

func newServer(t *testing.T) (http.Handler, *store.Store) {
	t.Helper()
	h, _, s := newServerWith(t)
	return h, s
}

// newServerWith returns the handler, the server (to tweak fields) and its store.
// The handler reads live settings on each request, so later changes apply.
func newServerWith(t *testing.T) (http.Handler, *Server, *store.Store) {
	t.Helper()
	s, err := store.Open(filepath.Join(t.TempDir(), "w.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	srv := &Server{
		Store:        s,
		Backend:      &fakeBackend{live: readyLive()},
		IsLockfile:   func(p string) bool { return p == "package-lock.json" },
		Log:          slog.New(slog.NewTextHandler(io.Discard, nil)),
		PollInterval: 5 * time.Minute,
		SetupToken:   "tok123",
	}
	h, err := srv.Handler()
	if err != nil {
		t.Fatalf("handler: %v", err)
	}
	return h, srv, s
}

func backend(srv *Server) *fakeBackend { return srv.Backend.(*fakeBackend) }

func post(t *testing.T, h http.Handler, event, body string, signed bool) int {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/webhook", bytes.NewBufferString(body))
	req.Header.Set("X-GitHub-Event", event)
	if signed {
		m := hmac.New(sha256.New, secret)
		m.Write([]byte(body))
		req.Header.Set("X-Hub-Signature-256", "sha256="+hex.EncodeToString(m.Sum(nil)))
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Code
}

func TestWebhookInstallationQueuesScans(t *testing.T) {
	h, s := newServer(t)
	body := `{"action":"created","installation":{"id":5},"repositories":[{"id":11,"full_name":"acme/a"},{"id":12,"full_name":"acme/b"}]}`
	if code := post(t, h, "installation", body, true); code != http.StatusAccepted {
		t.Fatalf("status %d", code)
	}
	repos, _ := s.ListRepos(context.Background())
	if len(repos) != 2 {
		t.Fatalf("want 2 repos, got %d", len(repos))
	}
	seen := map[int64]bool{}
	for range 2 {
		j, err := s.Claim(context.Background())
		if err != nil || j == nil || j.Kind != domain.JobKindScan {
			t.Fatalf("expected scan job, got %+v %v", j, err)
		}
		seen[j.RepoID] = true
	}
	if !seen[11] || !seen[12] {
		t.Fatalf("each repo needs its own scan job: %v", seen)
	}
}

func TestWebhookRejectsBadSignature(t *testing.T) {
	h, _ := newServer(t)
	if code := post(t, h, "ping", `{}`, false); code != http.StatusUnauthorized {
		t.Fatalf("unsigned webhook accepted: %d", code)
	}
}

func TestWebhookPushWithoutLockfileChangeIsIgnored(t *testing.T) {
	h, s := newServer(t)
	body := `{"ref":"refs/heads/main","after":"abc","repository":{"id":11,"full_name":"acme/a","default_branch":"main"},
	          "installation":{"id":5},"commits":[{"modified":["src/a.ts"]}]}`
	if code := post(t, h, "push", body, true); code != http.StatusAccepted {
		t.Fatalf("status %d", code)
	}
	if j, _ := s.Claim(context.Background()); j != nil {
		t.Fatalf("no job expected, got %+v", j)
	}
}

func TestDashboardRequiresAuth(t *testing.T) {
	h, _ := newServer(t)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("dashboard without auth: %d", rec.Code)
	}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.SetBasicAuth("admin", "pw")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !bytes.Contains(rec.Body.Bytes(), []byte("VulnRadar")) {
		t.Fatalf("dashboard with auth: %d", rec.Code)
	}
}

func TestWebhookPullRequestQueuesCheckWhenOn(t *testing.T) {
	h, srv, s := newServerWith(t)
	if err := s.UpsertRepo(context.Background(), domain.Repo{ID: 11, InstallationID: 5, FullName: "acme/a"}); err != nil {
		t.Fatal(err)
	}
	body := `{"action":"synchronize","number":4,"pull_request":{"head":{"sha":"c9"}},"repository":{"id":11}}`
	if code := post(t, h, "pull_request", body, true); code != http.StatusAccepted {
		t.Fatalf("status %d", code)
	}
	if j, _ := s.Claim(context.Background()); j != nil {
		t.Fatalf("PR checks are off, got %+v", j)
	}
	backend(srv).live.Form.GitHubWrite.PRChecks = true
	if code := post(t, h, "pull_request", body, true); code != http.StatusAccepted {
		t.Fatalf("status %d", code)
	}
	j, err := s.Claim(context.Background())
	if err != nil || j == nil || j.Kind != domain.JobKindPRCheck || j.AdvisoryID != "4:c9" {
		t.Fatalf("expected pr check job, got %+v %v", j, err)
	}
}
