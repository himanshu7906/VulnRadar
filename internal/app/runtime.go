// Package app holds the live parts of VulnRadar (GitHub client, AI, email) and
// rebuilds them whenever settings change, so the setup wizard needs no restart.
package app

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"

	"vulnradar/internal/config"
	"vulnradar/internal/domain"
	"vulnradar/internal/githubapp"
	"vulnradar/internal/httpx"
	"vulnradar/internal/notify"
	"vulnradar/internal/poll"
	"vulnradar/internal/settings"
	"vulnradar/internal/verdict"
	"vulnradar/internal/web"
)

// ErrGitHubNotConnected is returned by GitHub operations before the wizard has run.
var ErrGitHubNotConnected = errors.New("no GitHub App connected yet: finish setup in the dashboard")

// RepoPoller lists the repositories selected on GitHub and records changes.
type RepoPoller interface {
	Poll(ctx context.Context) (poll.Result, error)
}

// Runtime owns the current settings and the components built from them.
type Runtime struct {
	Settings  *settings.Settings
	Cache     verdict.Cache
	Bootstrap config.Bootstrap
	HTTP      *http.Client
	Log       *slog.Logger
	Poller    RepoPoller // set after construction; used by SyncRepos
	// RepoSyncDelay is the first pause between SyncRepos retries (default config.RepoSyncRetryDelay).
	RepoSyncDelay time.Duration
	// GitHubAPI is the REST base URL (overridable in tests).
	GitHubAPI string

	mu       sync.RWMutex
	live     config.Live
	gh       *githubapp.Client
	judge    verdict.Judge
	notifier notify.Notifier
	emailer  web.Emailer
	aiName   string
}

// Reload reads the settings and rebuilds the GitHub client, AI judge and notifiers.
// On error the previous components stay in use.
func (r *Runtime) Reload(ctx context.Context) error {
	get, err := r.Settings.Getter(ctx)
	if err != nil {
		return err
	}
	live, err := config.LoadLive(get)
	if err != nil {
		return err
	}
	var gh *githubapp.Client
	if live.GitHubReady() {
		if gh, err = githubapp.NewClient(live.GitHubAppID, live.GitHubPrivateKeyPEM, r.HTTP); err != nil {
			return err
		}
		if r.GitHubAPI != "" {
			gh.SetBaseURL(r.GitHubAPI)
		}
		if live.GitHubAppURL == "" {
			if u, uerr := gh.AppURL(ctx); uerr == nil {
				live.GitHubAppURL = u
			} else {
				r.Log.Warn("could not read github app page url", "err", uerr)
			}
		}
	}
	judge, aiName := newJudge(live.AI)
	if live.AI.Enabled() {
		judge = verdict.NewCachedJudge(judge, r.Cache, aiName) // reuse answers: re-analyses cost nothing
	}
	notifiers := notify.Multi{notify.Log{Logger: r.Log, DashboardURL: r.dashboardURL()}}
	var emailer web.Emailer
	if live.Email.Enabled() {
		email := notify.Email{
			Host: live.Email.Host, Port: live.Email.Port, Username: live.Email.Username, Password: live.Email.Password,
			From: live.Email.From, To: live.Email.To, DashboardURL: r.dashboardURL(),
		}
		notifiers = append(notifiers, email)
		emailer = email
	}
	if live.SlackWebhookURL != "" {
		notifiers = append(notifiers, notify.Slack{WebhookURL: live.SlackWebhookURL, DashboardURL: r.dashboardURL(), HTTP: r.HTTP})
	}

	r.mu.Lock()
	r.live, r.gh, r.judge, r.notifier, r.emailer, r.aiName = live, gh, judge, notifiers, emailer, aiName
	r.mu.Unlock()
	r.Log.Info("settings loaded", "github", live.GitHubReady(), "ai", aiName, "email", live.Email.Enabled())
	return nil
}

func (r *Runtime) dashboardURL() string {
	if r.Bootstrap.PublicURL != "" {
		return r.Bootstrap.PublicURL
	}
	return config.DefaultPublicURL
}

// newJudge picks Claude through its SDK, any other provider through the
// OpenAI-compatible API, or the import-based rule when AI review is off.
func newJudge(ai config.AIConfig) (verdict.Judge, string) {
	switch {
	case !ai.Enabled():
		return verdict.HeuristicJudge{}, ""
	case ai.Provider == config.AIProviderAnthropic:
		return verdict.NewClaudeJudge(ai.APIKey, ai.Model), "anthropic · " + ai.Model
	default:
		client := httpx.NewClient(config.AIRequestTimeout)
		return verdict.NewOpenAIJudge(ai.BaseURL, ai.APIKey, ai.Model, client), ai.Provider + " · " + ai.Model
	}
}

// GitHub returns the current client, or nil (as an interface) when not connected.
func (r *Runtime) GitHub() poll.GitHub {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.gh == nil {
		return nil
	}
	return r.gh
}

func (r *Runtime) github() (*githubapp.Client, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.gh == nil {
		return nil, ErrGitHubNotConnected
	}
	return r.gh, nil
}

// ---- engine dependencies (they always use the latest settings) ----

// Tree implements engine.RepoReader.
func (r *Runtime) Tree(ctx context.Context, installationID int64, fullName, ref string) ([]domain.FileEntry, error) {
	gh, err := r.github()
	if err != nil {
		return nil, err
	}
	return gh.Tree(ctx, installationID, fullName, ref)
}

// GetFile implements engine.RepoReader.
func (r *Runtime) GetFile(ctx context.Context, installationID int64, fullName, path, ref string) ([]byte, error) {
	gh, err := r.github()
	if err != nil {
		return nil, err
	}
	return gh.GetFile(ctx, installationID, fullName, path, ref)
}

// SourceFiles implements engine.RepoReader.
func (r *Runtime) SourceFiles(ctx context.Context, installationID int64, fullName, ref string, keep func(string) bool) (map[string][]byte, error) {
	gh, err := r.github()
	if err != nil {
		return nil, err
	}
	return gh.SourceFiles(ctx, installationID, fullName, ref, keep)
}

// Assess implements verdict.Judge.
func (r *Runtime) Assess(ctx context.Context, in verdict.Input) (domain.Assessment, error) {
	r.mu.RLock()
	j := r.judge
	r.mu.RUnlock()
	if j == nil {
		j = verdict.HeuristicJudge{}
	}
	return j.Assess(ctx, in)
}

// Notify implements engine.Notifier.
func (r *Runtime) Notify(ctx context.Context, findings []domain.Finding) error {
	r.mu.RLock()
	n := r.notifier
	r.mu.RUnlock()
	if n == nil {
		return nil
	}
	return n.Notify(ctx, findings)
}

// ---- web.Backend ----

// Live implements web.Backend.
func (r *Runtime) Live() web.Live {
	r.mu.RLock()
	defer r.mu.RUnlock()
	l := r.live
	s := r.Settings
	return web.Live{
		WebhookSecret:     []byte(l.GitHubWebhookSecret),
		DashboardUser:     l.DashboardUser,
		DashboardPass:     l.DashboardPassword,
		DashboardPassHash: l.DashboardPasswordHash,
		GitHubReady:       l.GitHubReady(),
		InstallURL:        l.GitHubAppURL,
		Emailer:           r.emailer,
		EmailTo:           l.Email.To,
		EmailFrom:         l.Email.From,
		SMTPHost:          l.Email.Host,
		AIName:            r.aiName,
		Form: web.SettingsForm{
			AIProvider: l.AI.Provider, AIModel: l.AI.Model, AIBaseURL: l.AI.BaseURL, AIKeySet: l.AI.APIKey != "",
			SMTPHost: l.Email.Host, SMTPPort: l.Email.Port, SMTPUsername: l.Email.Username,
			SMTPPasswordSet: l.Email.Password != "", EmailFrom: l.Email.From, EmailTo: l.Email.To,
			GitHubWrite: l.GitHubWrite, Pinned: pinned(s),
		},
	}
}

func pinned(s *settings.Settings) map[string]bool {
	out := map[string]bool{}
	for _, key := range web.EditableSettings {
		out[key] = s.FromEnv(key)
	}
	return out
}

// SaveSettings implements web.Backend. The new values are checked together with the
// existing ones first, so an invalid combination is never stored.
func (r *Runtime) SaveSettings(ctx context.Context, values map[string]string) error {
	current, err := r.Settings.Getter(ctx)
	if err != nil {
		return err
	}
	proposed := func(key string) string {
		if v, ok := values[key]; ok && !r.Settings.FromEnv(key) {
			return v
		}
		return current(key)
	}
	if _, err := config.LoadLive(proposed); err != nil {
		return err
	}
	if err := r.Settings.Save(ctx, values); err != nil {
		return err
	}
	return r.Reload(ctx)
}

// SetPassword implements web.Backend.
func (r *Runtime) SetPassword(ctx context.Context, password string) error {
	if len(password) < config.MinPasswordLength {
		return fmt.Errorf("use at least %d characters", config.MinPasswordLength)
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return fmt.Errorf("hash password: %w", err)
	}
	return r.SaveSettings(ctx, map[string]string{config.EnvDashboardPasswordHash: string(hash)})
}

// CompleteGitHubApp implements web.Backend: it exchanges GitHub's one-time code for
// the new App's credentials and saves them.
func (r *Runtime) CompleteGitHubApp(ctx context.Context, code string) error {
	api := r.GitHubAPI
	if api == "" {
		api = config.GitHubAPIBaseURL
	}
	creds, err := githubapp.ConvertManifest(ctx, r.HTTP, api, code)
	if err != nil {
		return err
	}
	secret := creds.WebhookSecret
	if secret == "" { // no webhook (polling mode): still set one so the endpoint rejects everything
		if secret, err = randomHex(32); err != nil {
			return err
		}
	}
	if err := r.SaveSettings(ctx, map[string]string{
		config.EnvGitHubAppID:         strconv.FormatInt(creds.ID, 10),
		config.EnvGitHubPrivateKeyPEM: creds.PEM,
		config.EnvGitHubWebhookToken:  secret,
		config.EnvGitHubAppURL:        creds.HTMLURL,
	}); err != nil {
		return err
	}
	r.Log.Info("github app connected", "app", creds.Slug)
	return nil
}

// SyncRepos implements web.Backend: it picks up repos selected on GitHub right away.
// It retries a few times because this runs right after the GitHub install, where a
// slow network would otherwise leave the user looking at an empty dashboard.
func (r *Runtime) SyncRepos(ctx context.Context) error {
	if r.Poller == nil {
		return nil
	}
	delay := r.RepoSyncDelay
	if delay <= 0 {
		delay = config.RepoSyncRetryDelay
	}
	var err error
	for attempt := 1; attempt <= config.RepoSyncAttempts; attempt++ {
		if _, err = r.Poller.Poll(ctx); err == nil {
			return nil
		}
		if attempt == config.RepoSyncAttempts {
			break
		}
		r.Log.Warn("list github repos failed, retrying", "attempt", attempt, "err", err)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(delay):
		}
		delay *= 2
	}
	return fmt.Errorf("list github repos after %d tries: %w", config.RepoSyncAttempts, err)
}

func randomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("generate secret: %w", err)
	}
	return hex.EncodeToString(b), nil
}
