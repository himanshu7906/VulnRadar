package web

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"net/http"
	"regexp"
	"strconv"

	"vulnradar/internal/config"
	"vulnradar/internal/githubapp"
)

// SettingsForm pre-fills the Settings page. Secrets are never sent back, only whether they are set.
type SettingsForm struct {
	AIProvider, AIModel, AIBaseURL string
	AIKeySet                       bool
	SMTPHost                       string
	SMTPPort                       int
	SMTPUsername                   string
	SMTPPasswordSet                bool
	EmailFrom                      string
	EmailTo                        []string
	GitHubWrite                    config.GitHubWrite
	Pinned                         map[string]bool // set in .env: shown read-only
}

// EditableSettings are the settings the Settings page can change.
var EditableSettings = []string{
	config.EnvAIProvider, config.EnvAIAPIKey, config.EnvAIModel, config.EnvAIBaseURL,
	config.EnvSMTPHost, config.EnvSMTPPort, config.EnvSMTPUsername, config.EnvSMTPPassword,
	config.EnvAlertEmailFrom, config.EnvAlertEmailTo,
	config.EnvGitHubIssues, config.EnvGitHubPRChecks, config.EnvGitHubFixPRs,
}

var (
	appNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._-]{0,33}$`)
	orgPattern     = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$`)
)

// setupGate lets the wizard run before a password exists, but only with the one-time
// token printed at startup. Afterwards it requires the normal sign-in.
func (s *Server) setupGate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		live := s.Backend.Live()
		if signedIn(r, live) {
			next.ServeHTTP(w, r)
			return
		}
		if live.PasswordSet() {
			askForLogin(w)
			return
		}
		if tok := r.URL.Query().Get("token"); tok != "" && s.validSetupToken(tok) {
			http.SetCookie(w, &http.Cookie{
				Name: config.SetupCookie, Value: tok, Path: "/", HttpOnly: true,
				SameSite: http.SameSiteLaxMode, Secure: r.TLS != nil,
			})
			http.Redirect(w, r, config.RouteSetup, http.StatusSeeOther) // drop the token from the address bar
			return
		}
		if c, err := r.Cookie(config.SetupCookie); err == nil && s.validSetupToken(c.Value) {
			next.ServeHTTP(w, r)
			return
		}
		http.Error(w, "To set up VulnRadar, open the setup link shown in the VulnRadar window (it contains a one-time code).", http.StatusForbidden)
	})
}

func (s *Server) validSetupToken(tok string) bool {
	return s.SetupToken != "" && subtle.ConstantTimeCompare([]byte(tok), []byte(s.SetupToken)) == 1
}

type setupView struct {
	Step           string // "password" or "github"
	User           string
	DefaultAppName string
	Webhooks       bool
	PollInterval   string
	MinPassword    int
}

func (s *Server) handleSetup(w http.ResponseWriter, r *http.Request) {
	s.renderSetup(w, r, "")
}

func (s *Server) renderSetup(w http.ResponseWriter, r *http.Request, errMsg string) {
	live := s.Backend.Live()
	v := setupView{
		User: live.DashboardUser, Webhooks: s.PublicURL != "", PollInterval: humanDuration(s.PollInterval),
		MinPassword: config.MinPasswordLength, DefaultAppName: "vulnradar-" + randomHex(3),
	}
	switch {
	case !live.PasswordSet():
		v.Step = "password"
	case !live.GitHubReady:
		v.Step = "github"
	default:
		http.Redirect(w, r, config.RouteDashboard, http.StatusSeeOther)
		return
	}
	s.render(w, "setup.html", pageData{Title: "Set up", Nav: "setup", FlashError: errMsg, Body: v})
}

func (s *Server) handleSetupPassword(w http.ResponseWriter, r *http.Request) {
	if s.Backend.Live().PasswordSet() {
		http.Redirect(w, r, config.RouteSetup, http.StatusSeeOther)
		return
	}
	pw := r.FormValue("password")
	if pw != r.FormValue("confirm") {
		s.renderSetup(w, r, "The two passwords are different. Type the same password twice.")
		return
	}
	if err := s.Backend.SetPassword(r.Context(), pw); err != nil {
		s.renderSetup(w, r, "Could not save the password: "+err.Error())
		return
	}
	s.Log.Info("dashboard password set")
	http.Redirect(w, r, config.RouteSetup, http.StatusSeeOther) // the browser now asks to sign in
}

// baseURL is the address the user's browser uses for this server.
func (s *Server) baseURL(r *http.Request) string {
	if s.PublicURL != "" {
		return s.PublicURL
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	return scheme + "://" + r.Host
}

// handleSetupGitHub sends the browser to GitHub with a ready-made App definition.
// GitHub shows one "Create GitHub App" button and sends the user back with a code.
func (s *Server) handleSetupGitHub(w http.ResponseWriter, r *http.Request) {
	if s.Backend.Live().GitHubReady {
		http.Redirect(w, r, config.RouteDashboard, http.StatusSeeOther)
		return
	}
	name := r.FormValue("name")
	org := r.FormValue("org")
	if !appNamePattern.MatchString(name) {
		s.renderSetup(w, r, "Use 1 to 34 letters, numbers, spaces, dots, dashes or underscores for the app name.")
		return
	}
	if org != "" && !orgPattern.MatchString(org) {
		s.renderSetup(w, r, "That organization name doesn't look right. Use the name from its GitHub address, e.g. github.com/my-company.")
		return
	}
	base := s.baseURL(r)
	opts := githubapp.ManifestOptions{
		Name: name, HomeURL: base + config.RouteDashboard,
		CallbackURL: base + config.RouteSetupGitHubDone, SetupURL: base + config.RouteGitHubInstalled,
		Write: r.FormValue("write") != "",
	}
	if s.PublicURL != "" {
		opts.WebhookURL = s.PublicURL + config.RouteWebhook
	}
	manifest, err := githubapp.Manifest(opts)
	if err != nil {
		s.serverError(w, "prepare github app", err)
		return
	}
	state := randomHex(16)
	http.SetCookie(w, &http.Cookie{
		Name: config.GitHubStateCookie, Value: state, Path: config.RouteSetup, HttpOnly: true,
		SameSite: http.SameSiteLaxMode, Secure: r.TLS != nil, MaxAge: 3600,
	})
	action := config.GitHubWebURL + "/settings/apps/new?state=" + state
	if org != "" {
		action = config.GitHubWebURL + "/organizations/" + org + "/settings/apps/new?state=" + state
	}
	s.render(w, "github_redirect.html", pageData{Title: "Connecting to GitHub", Nav: "setup", Body: struct {
		Action   string
		Manifest string
	}{action, string(manifest)}})
}

// handleSetupGitHubDone receives the user back from GitHub and saves the new App.
func (s *Server) handleSetupGitHubDone(w http.ResponseWriter, r *http.Request) {
	c, err := r.Cookie(config.GitHubStateCookie)
	state := r.URL.Query().Get("state")
	if err != nil || state == "" || subtle.ConstantTimeCompare([]byte(c.Value), []byte(state)) != 1 {
		s.renderSetup(w, r, "This GitHub link has expired or was not started here. Click Create GitHub App again.")
		return
	}
	http.SetCookie(w, &http.Cookie{Name: config.GitHubStateCookie, Value: "", Path: config.RouteSetup, MaxAge: -1})
	if err := s.Backend.CompleteGitHubApp(r.Context(), r.URL.Query().Get("code")); err != nil {
		s.Log.Error("finish github app", "err", err)
		s.renderSetup(w, r, "GitHub created the app, but VulnRadar could not finish connecting it: "+err.Error())
		return
	}
	next := config.RouteDashboard
	if u := s.Backend.Live().InstallURL; u != "" {
		next = u + "/installations/new" // pick the repositories to watch
	}
	http.Redirect(w, r, next, http.StatusSeeOther)
}

// handleGitHubInstalled is where GitHub sends the user after they pick repositories.
func (s *Server) handleGitHubInstalled(w http.ResponseWriter, r *http.Request) {
	if err := s.Backend.SyncRepos(r.Context()); err != nil {
		s.Log.Warn("sync repos after install", "err", err)
	}
	http.Redirect(w, r, config.RouteDashboard+"?msg=repos-synced", http.StatusSeeOther)
}

// formValues collects the posted settings, leaving out keys pinned in .env and
// secrets left blank (blank means "keep the saved one").
func formValues(r *http.Request, pinned map[string]bool, fields map[string]string, secrets map[string]bool) map[string]string {
	out := map[string]string{}
	for key, field := range fields {
		if pinned[key] {
			continue
		}
		v := r.FormValue(field)
		if secrets[key] && v == "" {
			continue
		}
		out[key] = v
	}
	return out
}

func (s *Server) handleSaveAI(w http.ResponseWriter, r *http.Request) {
	live := s.Backend.Live()
	var values map[string]string
	if r.FormValue("provider") == "off" {
		values = map[string]string{}
		for _, k := range []string{config.EnvAIProvider, config.EnvAIAPIKey, config.EnvAIModel, config.EnvAIBaseURL} {
			if !live.Form.Pinned[k] {
				values[k] = ""
			}
		}
	} else {
		values = formValues(r, live.Form.Pinned, map[string]string{
			config.EnvAIProvider: "provider", config.EnvAIAPIKey: "api_key",
			config.EnvAIModel: "model", config.EnvAIBaseURL: "base_url",
		}, map[string]bool{config.EnvAIAPIKey: true})
	}
	if err := s.Backend.SaveSettings(r.Context(), values); err != nil {
		s.renderSettings(w, r, "", "AI settings not saved: "+err.Error())
		return
	}
	s.renderSettings(w, r, "AI settings saved. They are used from the next analysis.", "")
}

func (s *Server) handleSaveEmail(w http.ResponseWriter, r *http.Request) {
	live := s.Backend.Live()
	var values map[string]string
	if r.FormValue("action") == "off" {
		values = map[string]string{}
		if !live.Form.Pinned[config.EnvSMTPHost] {
			values[config.EnvSMTPHost] = ""
		}
	} else {
		if port := r.FormValue("port"); port != "" {
			if _, err := strconv.Atoi(port); err != nil {
				s.renderSettings(w, r, "", "The mail server port must be a number, like 587.")
				return
			}
		}
		values = formValues(r, live.Form.Pinned, map[string]string{
			config.EnvSMTPHost: "host", config.EnvSMTPPort: "port", config.EnvSMTPUsername: "username",
			config.EnvSMTPPassword: "password", config.EnvAlertEmailFrom: "from", config.EnvAlertEmailTo: "to",
		}, map[string]bool{config.EnvSMTPPassword: true})
	}
	if err := s.Backend.SaveSettings(r.Context(), values); err != nil {
		s.renderSettings(w, r, "", "Email settings not saved: "+err.Error())
		return
	}
	s.renderSettings(w, r, "Email settings saved. Click Send test email to check them.", "")
}

// handleSaveGitHub turns the GitHub write features on or off.
func (s *Server) handleSaveGitHub(w http.ResponseWriter, r *http.Request) {
	live := s.Backend.Live()
	values := map[string]string{}
	for key, field := range map[string]string{
		config.EnvGitHubIssues: "issues", config.EnvGitHubPRChecks: "pr_checks", config.EnvGitHubFixPRs: "fix_prs",
	} {
		if live.Form.Pinned[key] {
			continue
		}
		values[key] = ""
		if r.FormValue(field) != "" {
			values[key] = config.SettingOn
		}
	}
	if err := s.Backend.SaveSettings(r.Context(), values); err != nil {
		s.renderSettings(w, r, "", "GitHub settings not saved: "+err.Error())
		return
	}
	s.renderSettings(w, r, "GitHub settings saved. They apply from the next check.", "")
}

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b) // crypto/rand never fails on supported platforms
	return hex.EncodeToString(b)
}
