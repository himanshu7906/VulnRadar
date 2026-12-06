// Package web serves the GitHub webhook endpoint and the dashboard.
package web

import (
	"context"
	"crypto/subtle"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"

	"vulnradar/internal/config"
	"vulnradar/internal/domain"
	"vulnradar/internal/githubapp"
	"vulnradar/internal/store"
)

//go:embed templates/*.html
var templateFS embed.FS

// pages are rendered inside templates/layout.html.
var pages = []string{"repos.html", "repo.html", "settings.html", "setup.html", "github_redirect.html"}

// Store is the persistence the web layer needs.
type Store interface {
	UpsertRepo(ctx context.Context, r domain.Repo) error
	DeactivateRepo(ctx context.Context, id int64) error
	GetRepo(ctx context.Context, id int64) (domain.Repo, error)
	ListRepos(ctx context.Context) ([]domain.Repo, error)
	SetAutoMode(ctx context.Context, id int64, on bool) error
	ResetHead(ctx context.Context, id int64) error
	Enqueue(ctx context.Context, repoID int64, kind domain.JobKind, advisoryID string) error
	BusyRepos(ctx context.Context) (map[int64]bool, error)
	FindingsForRepo(ctx context.Context, repoID int64) ([]domain.Finding, error)
	AdvisoryCount(ctx context.Context) (int, error)
	GetKV(ctx context.Context, key string) (string, error)
	SetKV(ctx context.Context, key, value string) error
	Ping(ctx context.Context) error
}

// Emailer sends a test email; nil when email alerts are not configured.
type Emailer interface {
	SendTest(ctx context.Context) error
}

// Live is the current state of the changeable settings.
type Live struct {
	WebhookSecret     []byte
	DashboardUser     string
	DashboardPass     string // plain text from .env
	DashboardPassHash string // bcrypt from the setup wizard
	GitHubReady       bool
	InstallURL        string // GitHub App page; /installations/new lets the user pick repositories
	Emailer           Emailer
	EmailTo           []string
	EmailFrom         string
	SMTPHost          string
	AIName            string // "provider · model", empty when AI review is off
	Form              SettingsForm
}

// PasswordSet reports whether the dashboard has a password.
func (l Live) PasswordSet() bool { return l.DashboardPass != "" || l.DashboardPassHash != "" }

// Backend changes settings at runtime. Implemented by app.Runtime.
type Backend interface {
	Live() Live
	SetPassword(ctx context.Context, password string) error
	SaveSettings(ctx context.Context, values map[string]string) error
	CompleteGitHubApp(ctx context.Context, code string) error
	SyncRepos(ctx context.Context) error
}

// Server holds HTTP handlers.
type Server struct {
	Store        Store
	Backend      Backend
	IsLockfile   func(string) bool
	Log          *slog.Logger
	SyncInterval time.Duration
	PollInterval time.Duration
	PublicURL    string // empty: GitHub cannot reach this server, so polling is used
	SetupToken   string // printed at first start; unlocks the wizard before a password exists

	tmpl map[string]*template.Template
}

// Handler builds the HTTP mux.
func (s *Server) Handler() (http.Handler, error) {
	s.tmpl = map[string]*template.Template{}
	for _, page := range pages {
		t, err := template.New(page).Funcs(templateFuncs).ParseFS(templateFS, "templates/layout.html", "templates/"+page)
		if err != nil {
			return nil, fmt.Errorf("parse template %s: %w", page, err)
		}
		s.tmpl[page] = t
	}

	ui := http.NewServeMux()
	ui.HandleFunc("GET "+config.RouteDashboard+"{$}", s.handleRepos)
	ui.HandleFunc("GET "+config.RouteRepo, s.handleRepo)
	ui.HandleFunc("POST "+config.RouteRepoAnalyze, s.handleAnalyze)
	ui.HandleFunc("POST "+config.RouteRepoAuto, s.handleAuto)
	ui.HandleFunc("POST "+config.RouteAnalyzeAll, s.handleAnalyzeAll)
	ui.HandleFunc("GET "+config.RouteSettings, s.handleSettings)
	ui.HandleFunc("POST "+config.RouteTestEmail, s.handleTestEmail)
	ui.HandleFunc("POST "+config.RouteSettingsAI, s.handleSaveAI)
	ui.HandleFunc("POST "+config.RouteSettingsEmail, s.handleSaveEmail)
	ui.HandleFunc("POST "+config.RouteSettingsGitHub, s.handleSaveGitHub)
	ui.HandleFunc("GET "+config.RouteGitHubInstalled, s.handleGitHubInstalled)

	setup := http.NewServeMux()
	setup.HandleFunc("GET "+config.RouteSetup, s.handleSetup)
	setup.HandleFunc("POST "+config.RouteSetupPassword, s.handleSetupPassword)
	setup.HandleFunc("POST "+config.RouteSetupGitHub, s.handleSetupGitHub)
	setup.HandleFunc("GET "+config.RouteSetupGitHubDone, s.handleSetupGitHubDone)

	// Forms are rejected when posted from another site (CSRF protection).
	csrf := http.NewCrossOriginProtection()
	mux := http.NewServeMux()
	mux.HandleFunc("POST "+config.RouteWebhook, s.handleWebhook)
	mux.HandleFunc("GET "+config.RouteHealth, s.handleHealth)
	mux.Handle(config.RouteSetup, s.setupGate(csrf.Handler(setup)))
	mux.Handle(config.RouteSetup+"/", s.setupGate(csrf.Handler(setup)))
	mux.Handle(config.RouteDashboard, s.basicAuth(s.requireSetup(csrf.Handler(ui))))
	return mux, nil
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	if err := s.Store.Ping(r.Context()); err != nil {
		s.Log.Error("health check", "err", err)
		http.Error(w, "database unavailable", http.StatusServiceUnavailable)
		return
	}
	_, _ = io.WriteString(w, "ok")
}

// signedIn checks the dashboard user and password (plain text from .env or bcrypt hash).
func signedIn(r *http.Request, live Live) bool {
	user, pass, ok := r.BasicAuth()
	if !ok || !live.PasswordSet() {
		return false
	}
	userOK := subtle.ConstantTimeCompare([]byte(user), []byte(live.DashboardUser)) == 1
	var passOK bool
	if live.DashboardPass != "" { // .env wins, so a forgotten wizard password can be reset
		passOK = subtle.ConstantTimeCompare([]byte(pass), []byte(live.DashboardPass)) == 1
	} else {
		passOK = bcrypt.CompareHashAndPassword([]byte(live.DashboardPassHash), []byte(pass)) == nil
	}
	return userOK && passOK
}

func askForLogin(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", `Basic realm="`+config.AppName+`"`)
	http.Error(w, "Sign in with your VulnRadar user and password.", http.StatusUnauthorized)
}

// basicAuth protects the dashboard. Before a password exists, it sends the user to the wizard.
func (s *Server) basicAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		live := s.Backend.Live()
		if !live.PasswordSet() {
			http.Redirect(w, r, config.RouteSetup, http.StatusSeeOther)
			return
		}
		if !signedIn(r, live) {
			askForLogin(w)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// requireSetup sends signed-in users to the wizard until a GitHub App is connected.
func (s *Server) requireSetup(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.Backend.Live().GitHubReady && r.URL.Path == config.RouteDashboard {
			http.Redirect(w, r, config.RouteSetup, http.StatusSeeOther)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// ---- pages ----

// pageData is shared by every page.
type pageData struct {
	Title      string
	Nav        string
	Flash      string
	FlashError string
	Refresh    bool // reload every few seconds while an analysis runs
	DBLoading  bool // no advisories downloaded yet, so "no problems" would be a false all-clear
	InstallURL string
	Body       any
}

func (s *Server) render(w http.ResponseWriter, page string, data pageData) {
	if data.InstallURL == "" {
		data.InstallURL = s.Backend.Live().InstallURL
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := s.tmpl[page].ExecuteTemplate(w, "layout", data); err != nil {
		s.Log.Error("render page", "page", page, "err", err)
	}
}

func (s *Server) serverError(w http.ResponseWriter, what string, err error) {
	s.Log.Error(what, "err", err)
	http.Error(w, "Something went wrong: "+what+". Check the server log.", http.StatusInternalServerError)
}

func (s *Server) handleRepos(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	repos, err := s.Store.ListRepos(ctx)
	if err != nil {
		s.serverError(w, "load repositories", err)
		return
	}
	busy, err := s.Store.BusyRepos(ctx)
	if err != nil {
		s.serverError(w, "load analysis status", err)
		return
	}
	var cards []repoCard
	var all []domain.Finding
	anyBusy := false
	for _, repo := range repos {
		findings, err := s.Store.FindingsForRepo(ctx, repo.ID)
		if err != nil {
			s.serverError(w, "load findings", err)
			return
		}
		cards = append(cards, newRepoCard(repo, findings, busy[repo.ID]))
		affected, _ := splitByVerdict(findings)
		all = append(all, affected...)
		anyBusy = anyBusy || busy[repo.ID]
	}
	loading, err := s.advisoriesMissing(ctx)
	if err != nil {
		s.serverError(w, "count advisories", err)
		return
	}
	s.render(w, "repos.html", pageData{
		Title: "Repositories", Nav: "repos", Flash: flashMessages[r.URL.Query().Get("msg")],
		Refresh: anyBusy || (loading && len(repos) > 0), DBLoading: loading,
		Body: struct {
			Repos    []repoCard
			Affected int
			Counts   []severityCount
		}{cards, len(all), severityCounts(all)},
	})
}

// advisoriesMissing reports whether the vulnerability database is still empty
// (first download not finished or failed), so no scan result can be trusted yet.
func (s *Server) advisoriesMissing(ctx context.Context) (bool, error) {
	n, err := s.Store.AdvisoryCount(ctx)
	return n == 0, err
}

// repoFromPath loads the active repo named by {id}, writing a 404 when it does not exist.
func (s *Server) repoFromPath(w http.ResponseWriter, r *http.Request) (domain.Repo, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.NotFound(w, r)
		return domain.Repo{}, false
	}
	repo, err := s.Store.GetRepo(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) || (err == nil && !repo.Active) {
		http.NotFound(w, r)
		return domain.Repo{}, false
	}
	if err != nil {
		s.serverError(w, "load repository", err)
		return domain.Repo{}, false
	}
	return repo, true
}

func (s *Server) handleRepo(w http.ResponseWriter, r *http.Request) {
	repo, ok := s.repoFromPath(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	findings, err := s.Store.FindingsForRepo(ctx, repo.ID)
	if err != nil {
		s.serverError(w, "load findings", err)
		return
	}
	busy, err := s.Store.BusyRepos(ctx)
	if err != nil {
		s.serverError(w, "load analysis status", err)
		return
	}
	loading, err := s.advisoriesMissing(ctx)
	if err != nil {
		s.serverError(w, "count advisories", err)
		return
	}
	affected, unused := splitByVerdict(findings)
	showUnused := r.URL.Query().Get("show") == "unused"
	shown := affected
	if showUnused {
		shown = unused
	}
	s.render(w, "repo.html", pageData{
		Title: repo.FullName, Nav: "repos", Flash: flashMessages[r.URL.Query().Get("msg")],
		Refresh: busy[repo.ID] || loading, DBLoading: loading,
		Body: struct {
			Card       repoCard
			ShowUnused bool
			Groups     []packageGroup
		}{newRepoCard(repo, findings, busy[repo.ID]), showUnused, groupByPackage(shown)},
	})
}

// redirectBack returns to the page the form was on (local paths only), with a flash message.
func redirectBack(w http.ResponseWriter, r *http.Request, fallback, msg string) {
	next := r.FormValue("next")
	if !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") || strings.Contains(next, "\\") {
		next = fallback
	}
	if i := strings.IndexByte(next, '?'); i >= 0 {
		next = next[:i]
	}
	http.Redirect(w, r, next+"?msg="+msg, http.StatusSeeOther)
}

func (s *Server) queueAnalysis(ctx context.Context, repoID int64) error {
	if err := s.Store.ResetHead(ctx, repoID); err != nil {
		return err
	}
	return s.Store.Enqueue(ctx, repoID, domain.JobKindScan, "")
}

func (s *Server) handleAnalyze(w http.ResponseWriter, r *http.Request) {
	repo, ok := s.repoFromPath(w, r)
	if !ok {
		return
	}
	if err := s.queueAnalysis(r.Context(), repo.ID); err != nil {
		s.serverError(w, "start analysis", err)
		return
	}
	s.Log.Info("analysis requested", "repo", repo.FullName)
	redirectBack(w, r, fmt.Sprintf("/repos/%d", repo.ID), "analyzing")
}

func (s *Server) handleAnalyzeAll(w http.ResponseWriter, r *http.Request) {
	repos, err := s.Store.ListRepos(r.Context())
	if err != nil {
		s.serverError(w, "load repositories", err)
		return
	}
	for _, repo := range repos {
		if err := s.queueAnalysis(r.Context(), repo.ID); err != nil {
			s.serverError(w, "start analysis", err)
			return
		}
	}
	redirectBack(w, r, config.RouteDashboard, "analyze-all")
}

func (s *Server) handleAuto(w http.ResponseWriter, r *http.Request) {
	repo, ok := s.repoFromPath(w, r)
	if !ok {
		return
	}
	on := r.FormValue("on") == "1"
	if err := s.Store.SetAutoMode(r.Context(), repo.ID, on); err != nil {
		s.serverError(w, "change auto mode", err)
		return
	}
	msg := "auto-off"
	if on {
		// Catch up on advisories published while auto mode was off.
		if err := s.Store.Enqueue(r.Context(), repo.ID, domain.JobKindScan, ""); err != nil {
			s.serverError(w, "start analysis", err)
			return
		}
		msg = "auto-on"
	}
	s.Log.Info("auto mode changed", "repo", repo.FullName, "on", on)
	redirectBack(w, r, fmt.Sprintf("/repos/%d", repo.ID), msg)
}

type settingsView struct {
	EmailOn      bool
	EmailTo      []string
	EmailFrom    string
	SMTPHost     string
	SyncInterval time.Duration
	PollInterval time.Duration
	Webhooks     bool
	LastCheck    *time.Time
	Advisories   int
	AIName       string
	Form         SettingsForm
	Providers    []string
}

func (s *Server) settingsData(ctx context.Context) (settingsView, error) {
	live := s.Backend.Live()
	v := settingsView{
		EmailOn: live.Emailer != nil, EmailTo: live.EmailTo, EmailFrom: live.EmailFrom, SMTPHost: live.SMTPHost,
		SyncInterval: s.SyncInterval, PollInterval: s.PollInterval, Webhooks: s.PublicURL != "",
		AIName: live.AIName, Form: live.Form, Providers: config.AIProviderNames(),
	}
	var err error
	if v.Advisories, err = s.Store.AdvisoryCount(ctx); err != nil {
		return v, err
	}
	last, err := s.Store.GetKV(ctx, config.KVKeyLastAdvisoryCheck)
	if err != nil {
		return v, err
	}
	if t, perr := time.Parse(time.RFC3339, last); perr == nil {
		v.LastCheck = &t
	}
	return v, nil
}

func (s *Server) handleSettings(w http.ResponseWriter, r *http.Request) {
	s.renderSettings(w, r, "", "")
}

func (s *Server) renderSettings(w http.ResponseWriter, r *http.Request, flash, flashErr string) {
	v, err := s.settingsData(r.Context())
	if err != nil {
		s.serverError(w, "load settings", err)
		return
	}
	s.render(w, "settings.html", pageData{Title: "Settings", Nav: "settings", Flash: flash, FlashError: flashErr, Body: v})
}

func (s *Server) handleTestEmail(w http.ResponseWriter, r *http.Request) {
	live := s.Backend.Live()
	if live.Emailer == nil {
		s.renderSettings(w, r, "", "Email is not set up yet. Fill in the email settings below and save.")
		return
	}
	if err := live.Emailer.SendTest(r.Context()); err != nil {
		s.Log.Warn("test email failed", "err", err)
		s.renderSettings(w, r, "", "Test email failed: "+err.Error())
		return
	}
	s.renderSettings(w, r, "Test email sent to "+strings.Join(live.EmailTo, ", ")+". Check your inbox (and spam folder).", "")
}

// ---- webhooks ----

func (s *Server) handleWebhook(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, config.MaxWebhookBodyBytes))
	if err != nil {
		http.Error(w, "body too large", http.StatusRequestEntityTooLarge)
		return
	}
	live := s.Backend.Live()
	if !live.GitHubReady {
		http.Error(w, "GitHub is not connected yet", http.StatusServiceUnavailable)
		return
	}
	if err := githubapp.VerifySignature(live.WebhookSecret, body, r.Header.Get(config.HeaderGitHubSignature)); err != nil {
		s.Log.Warn("rejected webhook", "err", err, "remote", r.RemoteAddr)
		http.Error(w, "invalid signature", http.StatusUnauthorized)
		return
	}
	event := r.Header.Get(config.HeaderGitHubEvent)
	if err := s.dispatch(r.Context(), event, body); err != nil {
		var syntaxErr *json.SyntaxError
		if errors.As(err, &syntaxErr) {
			http.Error(w, "malformed payload", http.StatusBadRequest)
			return
		}
		s.Log.Error("handle webhook", "event", event, "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusAccepted)
}

func (s *Server) dispatch(ctx context.Context, event string, body []byte) error {
	switch event {
	case config.EventPing:
		return nil
	case config.EventInstallation:
		var e githubapp.InstallationEvent
		if err := json.Unmarshal(body, &e); err != nil {
			return fmt.Errorf("decode installation event: %w", err)
		}
		switch e.Action {
		case config.ActionCreated:
			return s.addRepos(ctx, e.Installation.ID, e.Repositories)
		case config.ActionDeleted:
			return s.removeRepos(ctx, e.Repositories)
		}
	case config.EventInstallationRepos:
		var e githubapp.InstallationReposEvent
		if err := json.Unmarshal(body, &e); err != nil {
			return fmt.Errorf("decode installation_repositories event: %w", err)
		}
		if err := s.addRepos(ctx, e.Installation.ID, e.RepositoriesAdded); err != nil {
			return err
		}
		return s.removeRepos(ctx, e.RepositoriesRemoved)
	case config.EventPullRequest:
		return s.pullRequest(ctx, body)
	case config.EventPush:
		var e githubapp.PushEvent
		if err := json.Unmarshal(body, &e); err != nil {
			return fmt.Errorf("decode push event: %w", err)
		}
		if !e.IsDefaultBranch() || !e.LockfileChanged(s.IsLockfile) {
			return nil // nothing that changes the dependency inventory
		}
		repo := domain.Repo{ID: e.Repository.ID, InstallationID: e.Installation.ID, FullName: e.Repository.FullName, HeadSHA: e.After}
		if err := s.Store.UpsertRepo(ctx, repo); err != nil {
			return err
		}
		stored, err := s.Store.GetRepo(ctx, repo.ID)
		if err != nil {
			return err
		}
		if !stored.AutoMode {
			return nil // manual mode: the user analyzes when they choose
		}
		s.Log.Info("lockfile changed, rescanning", "repo", repo.FullName, "sha", e.After)
		return s.Store.Enqueue(ctx, repo.ID, domain.JobKindScan, "")
	}
	return nil
}

// pullRequest queues a check of a pull request's new commit (when PR checks are on).
func (s *Server) pullRequest(ctx context.Context, body []byte) error {
	var e githubapp.PullRequestEvent
	if err := json.Unmarshal(body, &e); err != nil {
		return fmt.Errorf("decode pull_request event: %w", err)
	}
	if !s.Backend.Live().Form.GitHubWrite.PRChecks || !e.NeedsCheck() {
		return nil
	}
	if repo, err := s.Store.GetRepo(ctx, e.Repository.ID); err != nil || !repo.Active {
		return nil // not a watched repository (yet): the next poll adds it
	}
	ref := domain.PullRef{Number: e.Number, HeadSHA: e.PullRequest.Head.SHA}
	if err := s.Store.SetKV(ctx, config.KVKeyPRCheckedPrefix+strconv.FormatInt(e.Repository.ID, 10)+":"+strconv.Itoa(e.Number), ref.HeadSHA); err != nil {
		return err
	}
	return s.Store.Enqueue(ctx, e.Repository.ID, domain.JobKindPRCheck, ref.String())
}

func (s *Server) addRepos(ctx context.Context, installationID int64, repos []githubapp.RepoRef) error {
	for _, r := range repos {
		if err := s.Store.UpsertRepo(ctx, domain.Repo{ID: r.ID, InstallationID: installationID, FullName: r.FullName}); err != nil {
			return err
		}
		if err := s.Store.Enqueue(ctx, r.ID, domain.JobKindScan, ""); err != nil {
			return err
		}
		s.Log.Info("repo connected", "repo", r.FullName)
	}
	return nil
}

func (s *Server) removeRepos(ctx context.Context, repos []githubapp.RepoRef) error {
	for _, r := range repos {
		if err := s.Store.DeactivateRepo(ctx, r.ID); err != nil {
			return err
		}
		s.Log.Info("repo disconnected", "repo", r.FullName)
	}
	return nil
}
