package engine

import (
	"context"
	"strings"
	"testing"

	"vulnradar/internal/config"
	"vulnradar/internal/domain"
	"vulnradar/internal/fix"
	"vulnradar/internal/githubapp"
)

type fakeWriter struct {
	issues []string // titles
	closed []int
	checks []githubapp.CheckRun
}

func (f *fakeWriter) CreateIssue(_ context.Context, _ int64, _, title, _ string) (githubapp.Issue, error) {
	f.issues = append(f.issues, title)
	return githubapp.Issue{Number: len(f.issues)}, nil
}

func (f *fakeWriter) CloseIssue(_ context.Context, _ int64, _ string, number int, _ string) error {
	f.closed = append(f.closed, number)
	return nil
}

func (f *fakeWriter) CreateCheckRun(_ context.Context, _ int64, _ string, run githubapp.CheckRun) error {
	f.checks = append(f.checks, run)
	return nil
}

type fakeFixer struct{ reqs []fix.Request }

func (f *fakeFixer) Open(_ context.Context, req fix.Request) (string, error) {
	f.reqs = append(f.reqs, req)
	return "https://github.com/acme/api/pull/7", nil
}

func withGitHub(e *Engine, want config.GitHubWrite) (*fakeWriter, *fakeFixer) {
	w, fx := &fakeWriter{}, &fakeFixer{}
	e.GitHub, e.Fixer = w, fx
	e.Features = func() config.GitHubWrite { return want }
	return w, fx
}

func TestIssuesAndFixesAreOpenedOnceAndIssuesClosedWhenFixed(t *testing.T) {
	ctx := context.Background()
	e, s, repo, _ := setup(t)
	w, fx := withGitHub(e, config.GitHubWrite{Issues: true, FixPRs: true})

	scan := func() {
		t.Helper()
		if err := e.Handle(ctx, domain.Job{RepoID: 1, Kind: domain.JobKindScan}); err != nil {
			t.Fatalf("scan: %v", err)
		}
	}
	scan()
	if len(w.issues) != 1 || !strings.Contains(w.issues[0], "lodash 4.17.15") {
		t.Fatalf("one issue for the reachable lodash problem expected, got %v", w.issues)
	}
	if len(fx.reqs) != 1 || fx.reqs[0].Package != "lodash" || fx.reqs[0].To != "4.17.21" || fx.reqs[0].Lockfile != "package-lock.json" {
		t.Fatalf("fix request: %+v", fx.reqs)
	}
	scan() // nothing new: no second issue or pull request
	if len(w.issues) != 1 || len(fx.reqs) != 1 {
		t.Fatalf("repeated: issues %v fixes %d", w.issues, len(fx.reqs))
	}
	findings, _ := s.FindingsForRepo(ctx, 1)
	for _, f := range findings {
		if f.Package == "lodash" && (f.IssueNumber != 1 || f.FixPRURL == "") {
			t.Fatalf("issue and pull request not saved: %+v", f)
		}
	}

	// lodash upgraded: its finding goes away and the issue is closed.
	repo.files["package-lock.json"] = []byte(`{"packages":{
		"": {"dependencies": {"lodash": "^4"}},
		"node_modules/lodash": {"version": "4.17.21"},
		"node_modules/qs": {"version": "6.5.0"}}}`)
	scan()
	if len(w.closed) != 1 || w.closed[0] != 1 {
		t.Fatalf("issue should be closed, closed=%v", w.closed)
	}
}

func TestNoGitHubWritesWhenTurnedOff(t *testing.T) {
	e, _, _, _ := setup(t)
	w, fx := withGitHub(e, config.GitHubWrite{})
	if err := e.Handle(context.Background(), domain.Job{RepoID: 1, Kind: domain.JobKindScan}); err != nil {
		t.Fatal(err)
	}
	if len(w.issues) != 0 || len(fx.reqs) != 0 {
		t.Fatalf("wrote to GitHub while off: %v %v", w.issues, fx.reqs)
	}
}

func TestPullRequestCheckFlagsOnlyAddedVulnerabilities(t *testing.T) {
	ctx := context.Background()
	e, _, repo, _ := setup(t)
	w, _ := withGitHub(e, config.GitHubWrite{PRChecks: true})
	job := domain.Job{RepoID: 1, Kind: domain.JobKindPRCheck, AdvisoryID: domain.PullRef{Number: 5, HeadSHA: "head1"}.String()}

	// Before the first scan the check cannot compare anything.
	if err := e.Handle(ctx, job); err != nil {
		t.Fatal(err)
	}
	if len(w.checks) != 1 || w.checks[0].Conclusion != "neutral" || w.checks[0].HeadSHA != "head1" {
		t.Fatalf("first check: %+v", w.checks)
	}
	if err := e.Handle(ctx, domain.Job{RepoID: 1, Kind: domain.JobKindScan}); err != nil {
		t.Fatal(err)
	}

	// Same lockfile as the default branch: nothing added.
	if err := e.Handle(ctx, job); err != nil {
		t.Fatal(err)
	}
	if got := w.checks[1]; got.Conclusion != "success" || got.Title != "No dependency changes" {
		t.Fatalf("unchanged check: %+v", got)
	}

	// The pull request downgrades qs to another vulnerable version: flagged.
	repo.files["package-lock.json"] = []byte(`{"packages":{
		"node_modules/lodash": {"version": "4.17.15"},
		"node_modules/qs": {"version": "6.4.0"}}}`)
	if err := e.Handle(ctx, job); err != nil {
		t.Fatal(err)
	}
	got := w.checks[2]
	if got.Conclusion != "failure" || !strings.Contains(got.Summary, "GHSA-qs") || strings.Contains(got.Summary, "GHSA-lodash") {
		t.Fatalf("added vulnerability check: %+v", got)
	}
}
