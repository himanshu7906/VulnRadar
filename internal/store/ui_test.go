package store

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"

	_ "modernc.org/sqlite"

	"vulnradar/internal/domain"
)

func TestAutoModeDefaultsOnAndToggles(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	addRepo(t, s, 1)
	r, err := s.GetRepo(ctx, 1)
	if err != nil || !r.AutoMode {
		t.Fatalf("new repo should have auto mode on: %+v %v", r, err)
	}
	if err := s.SetAutoMode(ctx, 1, false); err != nil {
		t.Fatal(err)
	}
	repos, err := s.ListRepos(ctx)
	if err != nil || len(repos) != 1 || repos[0].AutoMode {
		t.Fatalf("auto mode should be off in list: %+v %v", repos, err)
	}
	// Re-registering the repo (webhook / startup) must keep the user's choice.
	addRepo(t, s, 1)
	if r, _ := s.GetRepo(ctx, 1); r.AutoMode {
		t.Fatal("upsert must not reset auto mode")
	}
}

func TestOpenMigratesOldDatabase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old.db")
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE repos (id INTEGER PRIMARY KEY, installation_id INTEGER NOT NULL,
		full_name TEXT NOT NULL UNIQUE, head_sha TEXT NOT NULL DEFAULT '', last_scan_at TEXT, active INTEGER NOT NULL DEFAULT 1);
		INSERT INTO repos (id, installation_id, full_name) VALUES (1, 9, 'o/old');`); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()
	s, err := Open(path)
	if err != nil {
		t.Fatalf("open old db: %v", err)
	}
	defer s.Close()
	if r, err := s.GetRepo(context.Background(), 1); err != nil || !r.AutoMode {
		t.Fatalf("old repo should get auto mode on: %+v %v", r, err)
	}
}

func TestFindingsForRepoAndBusyRepos(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	addRepo(t, s, 1)
	addRepo(t, s, 2)
	for _, f := range []domain.Finding{
		{RepoID: 1, AdvisoryID: "A", Package: "p", Version: "1", Verdict: domain.VerdictAffected},
		{RepoID: 2, AdvisoryID: "B", Package: "q", Version: "1", Verdict: domain.VerdictAffected},
	} {
		if _, err := s.UpsertFinding(ctx, f); err != nil {
			t.Fatal(err)
		}
	}
	got, err := s.FindingsForRepo(ctx, 1)
	if err != nil || len(got) != 1 || got[0].AdvisoryID != "A" {
		t.Fatalf("findings for repo 1: %+v %v", got, err)
	}

	if err := s.Enqueue(ctx, 2, domain.JobKindScan, ""); err != nil {
		t.Fatal(err)
	}
	busy, err := s.BusyRepos(ctx)
	if err != nil || !busy[2] || busy[1] {
		t.Fatalf("busy repos: %v %v", busy, err)
	}
	n, err := s.AdvisoryCount(ctx)
	if err != nil || n != 0 {
		t.Fatalf("advisory count: %d %v", n, err)
	}
}

func TestResetHead(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	if err := s.UpsertRepo(ctx, domain.Repo{ID: 1, InstallationID: 9, FullName: "o/r", HeadSHA: "abc"}); err != nil {
		t.Fatal(err)
	}
	if err := s.ResetHead(ctx, 1); err != nil {
		t.Fatal(err)
	}
	if r, _ := s.GetRepo(ctx, 1); r.HeadSHA != "" {
		t.Fatalf("head sha not reset: %q", r.HeadSHA)
	}
}

func TestAIVerdictCache(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	if _, ok, err := s.GetAIVerdict(ctx, "k"); ok || err != nil {
		t.Fatalf("empty cache: %v %v", ok, err)
	}
	want := domain.Assessment{Verdict: domain.VerdictAffected, Reason: "uses merge()", FixVersion: "1.2.3"}
	if err := s.PutAIVerdict(ctx, "k", want); err != nil {
		t.Fatal(err)
	}
	if err := s.PutAIVerdict(ctx, "k", want); err != nil {
		t.Fatalf("storing twice must not fail: %v", err)
	}
	got, ok, err := s.GetAIVerdict(ctx, "k")
	if err != nil || !ok || got != want {
		t.Fatalf("got %+v %v %v", got, ok, err)
	}
}
