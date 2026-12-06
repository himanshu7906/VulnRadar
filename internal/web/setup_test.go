package web

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"
)

// freshServer is a first start: no password, no GitHub App.
func freshServer(t *testing.T) (http.Handler, *fakeBackend) {
	t.Helper()
	h, srv, _ := newServerWith(t)
	b := backend(srv)
	b.live = Live{DashboardUser: "admin", Form: SettingsForm{Pinned: map[string]bool{}}}
	b.installed = "https://github.com/apps/radar"
	return h, b
}

type client struct {
	t       *testing.T
	h       http.Handler
	cookies map[string]*http.Cookie
	user    string
	pass    string
}

func (c *client) do(method, path string, form url.Values) *httptest.ResponseRecorder {
	c.t.Helper()
	var body *strings.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	} else {
		body = strings.NewReader("")
	}
	req := httptest.NewRequest(method, path, body)
	req.Host = "localhost:8080"
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	for _, ck := range c.cookies {
		req.AddCookie(ck)
	}
	if c.user != "" {
		req.SetBasicAuth(c.user, c.pass)
	}
	rec := httptest.NewRecorder()
	c.h.ServeHTTP(rec, req)
	for _, ck := range rec.Result().Cookies() {
		c.cookies[ck.Name] = ck
	}
	return rec
}

func newClient(t *testing.T, h http.Handler) *client {
	return &client{t: t, h: h, cookies: map[string]*http.Cookie{}}
}

func TestSetupNeedsTokenBeforePassword(t *testing.T) {
	h, _ := freshServer(t)
	c := newClient(t, h)
	if rec := c.do("GET", "/", nil); rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/setup" {
		t.Fatalf("dashboard should send a fresh install to setup: %d %s", rec.Code, rec.Header().Get("Location"))
	}
	if rec := c.do("GET", "/setup", nil); rec.Code != http.StatusForbidden {
		t.Fatalf("setup without the one-time code: %d", rec.Code)
	}
	if rec := c.do("GET", "/setup?token=wrong", nil); rec.Code != http.StatusForbidden {
		t.Fatalf("wrong code: %d", rec.Code)
	}
	if rec := c.do("GET", "/setup?token=tok123", nil); rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/setup" {
		t.Fatalf("valid code should set a cookie and clean the URL: %d", rec.Code)
	}
	if rec := c.do("GET", "/setup", nil); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "choose a password") {
		t.Fatalf("password step not shown: %d", rec.Code)
	}
}

func TestSetupFullFlow(t *testing.T) {
	h, b := freshServer(t)
	c := newClient(t, h)
	c.do("GET", "/setup?token=tok123", nil)

	// Step 1: password.
	rec := c.do("POST", "/setup/password", url.Values{"password": {"long-enough-pw"}, "confirm": {"different-pw!!"}})
	if !strings.Contains(rec.Body.String(), "different") || b.password != "" {
		t.Fatal("mismatched passwords must be rejected")
	}
	c.do("POST", "/setup/password", url.Values{"password": {"long-enough-pw"}, "confirm": {"long-enough-pw"}})
	if b.password != "long-enough-pw" {
		t.Fatal("password not saved")
	}
	// The one-time code no longer works: sign-in is required now.
	if rec := c.do("GET", "/setup", nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("setup after password needs sign-in: %d", rec.Code)
	}
	c.user, c.pass = "admin", "long-enough-pw"

	// Step 2: GitHub App via manifest.
	if rec := c.do("GET", "/setup", nil); !strings.Contains(rec.Body.String(), "Create GitHub App") {
		t.Fatal("github step not shown")
	}
	rec = c.do("POST", "/setup/github", url.Values{"name": {"my radar"}})
	body := rec.Body.String()
	state := c.cookies["vulnradar_gh_state"].Value
	for _, want := range []string{
		`action="https://github.com/settings/apps/new?state=` + state,
		"http://localhost:8080/setup/github/callback", "http://localhost:8080/github/installed", `&#34;contents&#34;:&#34;read&#34;`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("github redirect page missing %q", want)
		}
	}
	if strings.Contains(body, "hook_attributes") {
		t.Error("no webhook without a public URL")
	}

	// GitHub sends the user back: a wrong state is refused, the right one completes setup.
	if rec := c.do("GET", "/setup/github/callback?code=abc&state=forged", nil); !strings.Contains(rec.Body.String(), "expired") || len(b.codes) != 0 {
		t.Fatal("forged state must be refused")
	}
	rec = c.do("GET", "/setup/github/callback?code=abc&state="+state, nil)
	if len(b.codes) != 1 || b.codes[0] != "abc" || rec.Header().Get("Location") != "https://github.com/apps/radar/installations/new" {
		t.Fatalf("callback: codes=%v location=%s", b.codes, rec.Header().Get("Location"))
	}

	// Step 3: GitHub returns after the user picks repositories.
	rec = c.do("GET", "/github/installed?installation_id=5&setup_action=install", nil)
	if b.synced != 1 || !strings.HasPrefix(rec.Header().Get("Location"), "/?msg=repos-synced") {
		t.Fatalf("install return: synced=%d %s", b.synced, rec.Header().Get("Location"))
	}
	if rec := c.do("GET", "/setup", nil); rec.Header().Get("Location") != "/" {
		t.Fatal("finished setup should go to the dashboard")
	}
}

func TestSetupGitHubForOrgAndBadInput(t *testing.T) {
	h, b := freshServer(t)
	b.live.DashboardPass = "pw"
	c := newClient(t, h)
	c.user, c.pass = "admin", "pw"
	if body := c.do("POST", "/setup/github", url.Values{"name": {"radar"}, "org": {"acme-inc"}}).Body.String(); !strings.Contains(body, "https://github.com/organizations/acme-inc/settings/apps/new") {
		t.Error("org apps must be created under the organization")
	}
	if body := c.do("POST", "/setup/github", url.Values{"name": {"radar"}, "org": {"../evil"}}).Body.String(); !strings.Contains(body, "organization name") {
		t.Error("bad org name must be rejected")
	}
	if body := c.do("POST", "/setup/github", url.Values{"name": {"<script>"}}).Body.String(); !strings.Contains(body, "app name") {
		t.Error("bad app name must be rejected")
	}
}

func TestHashedPasswordSignIn(t *testing.T) {
	h, srv, _ := newServerWith(t)
	hash, _ := bcrypt.GenerateFromPassword([]byte("s3cret-pass"), bcrypt.MinCost)
	b := backend(srv)
	b.live.DashboardPass, b.live.DashboardPassHash = "", string(hash)
	c := newClient(t, h)
	c.user, c.pass = "admin", "wrong"
	if rec := c.do("GET", "/settings", nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong password: %d", rec.Code)
	}
	c.pass = "s3cret-pass"
	if rec := c.do("GET", "/settings", nil); rec.Code != http.StatusOK {
		t.Fatalf("right password: %d", rec.Code)
	}
	// A password set in .env resets a forgotten wizard password.
	b.live.DashboardPass = "reset-from-env"
	if rec := c.do("GET", "/settings", nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("old wizard password should stop working: %d", rec.Code)
	}
	c.pass = "reset-from-env"
	if rec := c.do("GET", "/settings", nil); rec.Code != http.StatusOK {
		t.Fatalf(".env password should win: %d", rec.Code)
	}
}

func TestSaveAISettings(t *testing.T) {
	h, srv, _ := newServerWith(t)
	b := backend(srv)
	c := newClient(t, h)
	c.user, c.pass = "admin", "pw"

	c.do("POST", "/settings/ai", url.Values{"provider": {"openai"}, "model": {"m"}, "api_key": {"sk-1"}, "base_url": {""}})
	if b.saved["AI_PROVIDER"] != "openai" || b.saved["AI_API_KEY"] != "sk-1" || b.saved["AI_MODEL"] != "m" {
		t.Fatalf("saved %v", b.saved)
	}
	// Blank key keeps the saved one; keys pinned in .env are never sent.
	b.live.Form.Pinned = map[string]bool{"AI_MODEL": true}
	c.do("POST", "/settings/ai", url.Values{"provider": {"openai"}, "model": {"x"}, "api_key": {""}})
	if _, ok := b.saved["AI_API_KEY"]; ok {
		t.Error("blank key must keep the saved key")
	}
	if _, ok := b.saved["AI_MODEL"]; ok {
		t.Error("pinned setting must not be sent")
	}
	c.do("POST", "/settings/ai", url.Values{"provider": {"off"}})
	if v, ok := b.saved["AI_PROVIDER"]; !ok || v != "" {
		t.Errorf("off should clear the provider: %v", b.saved)
	}
	b.saveErr = errors.New("AI_MODEL is required for provider groq")
	if body := c.do("POST", "/settings/ai", url.Values{"provider": {"groq"}}).Body.String(); !strings.Contains(body, "AI_MODEL is required") {
		t.Error("validation error should be shown")
	}
}

func TestSaveEmailSettings(t *testing.T) {
	h, srv, _ := newServerWith(t)
	b := backend(srv)
	c := newClient(t, h)
	c.user, c.pass = "admin", "pw"
	c.do("POST", "/settings/email", url.Values{"host": {"smtp.gmail.com"}, "port": {"587"}, "username": {"me@x.com"}, "password": {"app-pw"}, "to": {"me@x.com"}})
	if b.saved["SMTP_HOST"] != "smtp.gmail.com" || b.saved["SMTP_PASSWORD"] != "app-pw" || b.saved["ALERT_EMAIL_TO"] != "me@x.com" {
		t.Fatalf("saved %v", b.saved)
	}
	b.saved = nil
	if body := c.do("POST", "/settings/email", url.Values{"host": {"h"}, "port": {"abc"}}).Body.String(); !strings.Contains(body, "must be a number") || b.saved != nil {
		t.Error("bad port must be rejected before saving")
	}
}

func TestWebhookBeforeGitHubConnected(t *testing.T) {
	h, b := freshServer(t)
	_ = b
	if code := post(t, h, "ping", `{}`, true); code != http.StatusServiceUnavailable {
		t.Fatalf("webhook before setup: %d", code)
	}
}

func TestSaveGitHubWriteSettings(t *testing.T) {
	h, srv, _ := newServerWith(t)
	b := backend(srv)
	c := newClient(t, h)
	c.user, c.pass = "admin", "pw"
	c.do("POST", "/settings/github", url.Values{"issues": {"on"}, "fix_prs": {"on"}})
	if b.saved["GITHUB_OPEN_ISSUES"] != "true" || b.saved["GITHUB_FIX_PRS"] != "true" || b.saved["GITHUB_PR_CHECKS"] != "" {
		t.Fatalf("saved %v", b.saved)
	}
	if _, ok := b.saved["GITHUB_PR_CHECKS"]; !ok {
		t.Fatal("an unticked box must turn the feature off")
	}
}
