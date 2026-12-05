package web

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"vulnradar/internal/domain"
	"vulnradar/internal/store"
)

type fakeEmailer struct {
	sent int
	err  error
}

func (f *fakeEmailer) SendTest(context.Context) error {
	f.sent++
	return f.err
}

func seed(t *testing.T, s *store.Store) {
	t.Helper()
	ctx := context.Background()
	if err := s.UpsertRepo(ctx, domain.Repo{ID: 11, InstallationID: 5, FullName: "acme/shop"}); err != nil {
		t.Fatal(err)
	}
	for _, f := range []domain.Finding{
		{RepoID: 11, AdvisoryID: "GHSA-crit", Package: "lodash", Version: "4.17.15", Severity: "CRITICAL",
			Summary: "Prototype pollution", Verdict: domain.VerdictAffected, FixVersion: "4.17.21",
			Evidence: []domain.Evidence{{Path: "src/util.js", Line: 4}}},
		{RepoID: 11, AdvisoryID: "GHSA-low", Package: "lodash", Version: "4.17.15", Severity: "LOW",
			Summary: "Minor <b>bug</b>", Verdict: domain.VerdictAffected, FixVersion: "4.17.19"},
		{RepoID: 11, AdvisoryID: "GHSA-qs", Package: "qs", Version: "6.5.0", Severity: "HIGH",
			Summary: "DoS", Verdict: domain.VerdictNotReachable},
	} {
		if _, err := s.UpsertFinding(ctx, f); err != nil {
			t.Fatal(err)
		}
	}
}

func get(t *testing.T, h http.Handler, path string) (int, string) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	req.SetBasicAuth("admin", "pw")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Code, rec.Body.String()
}

func form(t *testing.T, h http.Handler, path string, values url.Values, crossSite bool) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(values.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth("admin", "pw")
	if crossSite {
		req.Header.Set("Sec-Fetch-Site", "cross-site")
	} else {
		req.Header.Set("Sec-Fetch-Site", "same-origin")
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestRepoListShowsCountsAndActions(t *testing.T) {
	h, s := newServer(t)
	seed(t, s)
	code, body := get(t, h, "/")
	if code != http.StatusOK {
		t.Fatalf("status %d", code)
	}
	for _, want := range []string{"acme/shop", "/repos/11", "Analyze now", "Auto mode", "1 Critical"} {
		if !strings.Contains(body, want) {
			t.Errorf("repo list missing %q", want)
		}
	}
}

func TestNoAllClearBeforeAdvisoriesDownloaded(t *testing.T) {
	h, s := newServer(t)
	ctx := context.Background()
	if err := s.UpsertRepo(ctx, domain.Repo{ID: 12, InstallationID: 5, FullName: "acme/empty"}); err != nil {
		t.Fatal(err)
	}
	if err := s.MarkScanned(ctx, 12); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/", "/repos/12"} {
		_, body := get(t, h, path)
		if strings.Contains(body, "No known problems") {
			t.Errorf("%s claims the code is safe before any advisory was downloaded", path)
		}
		if !strings.Contains(body, "downloading the vulnerability database") {
			t.Errorf("%s should say the vulnerability database is still downloading", path)
		}
	}

	if err := s.UpsertAdvisories(ctx, []domain.AdvisoryRecord{{ID: "GHSA-1", Raw: []byte(`{"id":"GHSA-1"}`)}}); err != nil {
		t.Fatal(err)
	}
	if _, body := get(t, h, "/"); !strings.Contains(body, "No known problems") || strings.Contains(body, "downloading the vulnerability database") {
		t.Error("once advisories exist, a clean repo should show the all-clear")
	}
}

func TestRepoReportGroupsByPackage(t *testing.T) {
	h, s := newServer(t)
	seed(t, s)
	code, body := get(t, h, "/repos/11")
	if code != http.StatusOK {
		t.Fatalf("status %d", code)
	}
	for _, want := range []string{"lodash@4.17.15", "4.17.21", "src/util.js:4", "GHSA-crit", "Minor &lt;b&gt;bug&lt;/b&gt;", "Not used by your code"} {
		if !strings.Contains(body, want) {
			t.Errorf("report missing %q", want)
		}
	}
	if strings.Contains(body, "GHSA-qs") {
		t.Error("unused findings belong to the other tab")
	}
	if _, body := get(t, h, "/repos/11?show=unused"); !strings.Contains(body, "GHSA-qs") {
		t.Error("unused tab should list qs")
	}
	if code, _ := get(t, h, "/repos/999"); code != http.StatusNotFound {
		t.Errorf("unknown repo: %d", code)
	}
}

func TestAnalyzeQueuesScan(t *testing.T) {
	h, s := newServer(t)
	seed(t, s)
	rec := form(t, h, "/repos/11/analyze", nil, false)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("analyze: %d %s", rec.Code, rec.Body)
	}
	job, err := s.Claim(context.Background())
	if err != nil || job == nil || job.RepoID != 11 || job.Kind != domain.JobKindScan {
		t.Fatalf("expected scan job, got %+v %v", job, err)
	}
	if _, body := get(t, h, "/"); !strings.Contains(body, "Analyzing") {
		t.Error("repo should show as analyzing")
	}
}

func TestAutoModeToggle(t *testing.T) {
	h, s := newServer(t)
	seed(t, s)
	ctx := context.Background()
	if rec := form(t, h, "/repos/11/auto", url.Values{"on": {"0"}}, false); rec.Code != http.StatusSeeOther {
		t.Fatalf("toggle: %d", rec.Code)
	}
	if r, _ := s.GetRepo(ctx, 11); r.AutoMode {
		t.Fatal("auto mode should be off")
	}
	form(t, h, "/repos/11/auto", url.Values{"on": {"1"}}, false)
	if r, _ := s.GetRepo(ctx, 11); !r.AutoMode {
		t.Fatal("auto mode should be on")
	}
	// Turning auto mode on catches up with anything missed while it was off.
	if job, _ := s.Claim(ctx); job == nil || job.Kind != domain.JobKindScan {
		t.Fatalf("turning auto on should queue a scan, got %+v", job)
	}
}

func TestCrossSiteFormIsRejected(t *testing.T) {
	h, s := newServer(t)
	seed(t, s)
	if rec := form(t, h, "/repos/11/auto", url.Values{"on": {"0"}}, true); rec.Code != http.StatusForbidden {
		t.Fatalf("cross-site post: %d", rec.Code)
	}
	if r, _ := s.GetRepo(context.Background(), 11); !r.AutoMode {
		t.Fatal("cross-site request must not change settings")
	}
}

func TestSettingsTestEmail(t *testing.T) {
	h, srv, _ := newServerWith(t)
	em := &fakeEmailer{}
	backend(srv).live.Emailer = em
	backend(srv).live.EmailTo = []string{"me@acme.dev"}
	if _, body := get(t, h, "/settings"); !strings.Contains(body, "me@acme.dev") {
		t.Error("settings should show the recipient")
	}
	rec := form(t, h, "/settings/test-email", nil, false)
	if em.sent != 1 || !strings.Contains(rec.Body.String(), "Test email sent") {
		t.Fatalf("test email not sent: %d %s", em.sent, rec.Body)
	}
	em.err = errors.New("535 bad password")
	rec = form(t, h, "/settings/test-email", nil, false)
	if !strings.Contains(rec.Body.String(), "535 bad password") {
		t.Fatal("email error should be shown")
	}
}

func TestSettingsWithoutEmailShowsForm(t *testing.T) {
	h, _ := newServer(t)
	if _, body := get(t, h, "/settings"); !strings.Contains(body, `action="/settings/email"`) || !strings.Contains(body, "ollama") {
		t.Error("settings should offer the email and AI forms")
	}
}
