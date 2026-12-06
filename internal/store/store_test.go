package store

import (
	"context"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"vulnradar/internal/domain"
)

var testTime = time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)

func newStore(t *testing.T) *Store {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func addRepo(t *testing.T, s *Store, id int64) {
	t.Helper()
	r := domain.Repo{ID: id, InstallationID: 9, FullName: fmt.Sprintf("o/r%d", id), Active: true}
	if err := s.UpsertRepo(context.Background(), r); err != nil {
		t.Fatalf("upsert repo: %v", err)
	}
}

func TestQueueOneRunningJobPerRepo(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	addRepo(t, s, 1)
	addRepo(t, s, 2)
	mustEnqueue := func(repo int64, kind domain.JobKind, adv string) {
		if err := s.Enqueue(ctx, repo, kind, adv); err != nil {
			t.Fatalf("enqueue: %v", err)
		}
	}
	mustEnqueue(1, domain.JobKindScan, "")
	mustEnqueue(1, domain.JobKindScan, "") // duplicate queued job is ignored
	mustEnqueue(1, domain.JobKindImpact, "GHSA-1")
	mustEnqueue(2, domain.JobKindScan, "")

	j1, err := s.Claim(ctx)
	if err != nil || j1 == nil || j1.RepoID != 1 || j1.Kind != domain.JobKindScan {
		t.Fatalf("claim 1: %+v %v", j1, err)
	}
	j2, err := s.Claim(ctx)
	if err != nil || j2 == nil || j2.RepoID != 2 {
		t.Fatalf("repo 1 is busy, expected repo 2 job, got %+v %v", j2, err)
	}
	j3, err := s.Claim(ctx)
	if err != nil || j3 != nil {
		t.Fatalf("both repos busy, expected nil, got %+v %v", j3, err)
	}
	if err := s.Complete(ctx, j1.ID); err != nil {
		t.Fatalf("complete: %v", err)
	}
	j4, err := s.Claim(ctx)
	if err != nil || j4 == nil || j4.Kind != domain.JobKindImpact || j4.AdvisoryID != "GHSA-1" {
		t.Fatalf("expected impact job for repo 1, got %+v %v", j4, err)
	}
}

func TestQueueFailRetriesThenGivesUp(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	addRepo(t, s, 1)
	if err := s.Enqueue(ctx, 1, domain.JobKindScan, ""); err != nil {
		t.Fatalf("enqueue: %v", err)
	}
	j, _ := s.Claim(ctx)
	if err := s.Fail(ctx, *j, "boom", 0, 2); err != nil {
		t.Fatalf("fail: %v", err)
	}
	j, _ = s.Claim(ctx)
	if j == nil || j.Attempts != 2 {
		t.Fatalf("expected retry with attempts=2, got %+v", j)
	}
	if err := s.Fail(ctx, *j, "boom again", 0, 2); err != nil {
		t.Fatalf("fail: %v", err)
	}
	j, _ = s.Claim(ctx)
	if j != nil {
		t.Fatalf("job exceeded max attempts and must not be retried: %+v", j)
	}
}

func TestResetRunning(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	addRepo(t, s, 1)
	_ = s.Enqueue(ctx, 1, domain.JobKindScan, "")
	if j, _ := s.Claim(ctx); j == nil {
		t.Fatal("expected a job")
	}
	if err := s.ResetRunning(ctx); err != nil {
		t.Fatalf("reset: %v", err)
	}
	if j, _ := s.Claim(ctx); j == nil {
		t.Fatal("interrupted job should be claimable after reset")
	}
}

func TestDependenciesAndReverseLookup(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	addRepo(t, s, 1)
	addRepo(t, s, 2)
	_ = s.ReplaceDependencies(ctx, 1, []domain.Dependency{{Ecosystem: "npm", Name: "lodash", Version: "4.17.15"}})
	_ = s.ReplaceDependencies(ctx, 2, []domain.Dependency{{Ecosystem: "npm", Name: "express", Version: "4.0.0"}})

	deps, err := s.DependenciesForRepo(ctx, 1)
	if err != nil || len(deps) != 1 || deps[0].Name != "lodash" {
		t.Fatalf("deps: %+v %v", deps, err)
	}
	repos, err := s.ReposUsingPackages(ctx, "npm", []string{"lodash"})
	if err != nil || len(repos) != 1 || repos[0] != 1 {
		t.Fatalf("reverse lookup: %v %v", repos, err)
	}
	if err := s.DeactivateRepo(ctx, 1); err != nil {
		t.Fatalf("deactivate: %v", err)
	}
	repos, _ = s.ReposUsingPackages(ctx, "npm", []string{"lodash"})
	if len(repos) != 0 {
		t.Fatalf("inactive repo must not be returned: %v", repos)
	}
}

func TestUpsertFindingNotifyOnce(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	addRepo(t, s, 1)
	f := domain.Finding{RepoID: 1, AdvisoryID: "GHSA-1", Package: "lodash", Version: "4.17.15", Verdict: domain.VerdictAffected}
	notify, err := s.UpsertFinding(ctx, f)
	if err != nil || !notify {
		t.Fatalf("first affected finding should notify: %v %v", notify, err)
	}
	if err := s.MarkNotified(ctx, f); err != nil {
		t.Fatalf("mark notified: %v", err)
	}
	notify, _ = s.UpsertFinding(ctx, f)
	if notify {
		t.Fatal("already-notified finding must not notify again")
	}
	f.AdvisoryID = "GHSA-2"
	f.Verdict = domain.VerdictNotReachable
	notify, _ = s.UpsertFinding(ctx, f)
	if notify {
		t.Fatal("not_reachable finding must not notify")
	}
	list, err := s.ListFindings(ctx, 10)
	if err != nil || len(list) != 2 || list[0].RepoFullName != "o/r1" {
		t.Fatalf("list findings: %+v %v", list, err)
	}
}

func TestAdvisoriesAndKV(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	err := s.UpsertAdvisory(ctx, "GHSA-1", testTime, []byte(`{"id":"GHSA-1"}`), []PackageRef{{Ecosystem: "npm", Name: "lodash"}})
	if err != nil {
		t.Fatalf("upsert advisory: %v", err)
	}
	raws, err := s.AdvisoriesForPackages(ctx, "npm", []string{"lodash", "express"})
	if err != nil || len(raws) != 1 {
		t.Fatalf("lookup: %d %v", len(raws), err)
	}
	raw, err := s.GetAdvisory(ctx, "GHSA-1")
	if err != nil || len(raw) == 0 {
		t.Fatalf("get advisory: %v", err)
	}
	pkgs, err := s.AdvisoryPackages(ctx, "GHSA-1")
	if err != nil || len(pkgs) != 1 {
		t.Fatalf("advisory packages: %+v %v", pkgs, err)
	}
	if v, _ := s.GetKV(ctx, "missing"); v != "" {
		t.Fatal("missing kv should be empty")
	}
	_ = s.SetKV(ctx, "k", "v")
	if v, _ := s.GetKV(ctx, "k"); v != "v" {
		t.Fatalf("kv roundtrip got %q", v)
	}
}

func TestFindingGitHubStateAndPrune(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	if err := s.UpsertRepo(ctx, domain.Repo{ID: 1, InstallationID: 1, FullName: "o/r"}); err != nil {
		t.Fatal(err)
	}
	f := domain.Finding{RepoID: 1, AdvisoryID: "GHSA-1", Ecosystem: "PyPI", Package: "django", Version: "4.2.7",
		Direct: true, Lockfile: "svc/requirements.txt", Verdict: domain.VerdictAffected}
	if _, err := s.UpsertFinding(ctx, f); err != nil {
		t.Fatal(err)
	}
	if err := s.SetFindingIssue(ctx, f, 12); err != nil {
		t.Fatal(err)
	}
	if err := s.SetFindingFixPR(ctx, f, "https://github.com/o/r/pull/3"); err != nil {
		t.Fatal(err)
	}
	got, err := s.FindingsForRepo(ctx, 1)
	if err != nil || len(got) != 1 {
		t.Fatalf("%v %v", got, err)
	}
	g := got[0]
	if g.Ecosystem != "PyPI" || !g.Direct || g.Lockfile != "svc/requirements.txt" || g.IssueNumber != 12 || g.FixPRURL == "" {
		t.Fatalf("finding fields not stored: %+v", g)
	}
	// Still in use: kept. Upgraded: removed and returned.
	if gone, err := s.PruneFindings(ctx, 1, []domain.Dependency{{Name: "django", Version: "4.2.7"}}); err != nil || len(gone) != 0 {
		t.Fatalf("kept finding pruned: %v %v", gone, err)
	}
	gone, err := s.PruneFindings(ctx, 1, []domain.Dependency{{Name: "django", Version: "4.2.8"}})
	if err != nil || len(gone) != 1 || gone[0].IssueNumber != 12 {
		t.Fatalf("upgraded finding not pruned: %v %v", gone, err)
	}
	if left, _ := s.FindingsForRepo(ctx, 1); len(left) != 0 {
		t.Fatalf("left: %v", left)
	}
}
