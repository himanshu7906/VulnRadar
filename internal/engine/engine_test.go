package engine

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"path/filepath"
	"testing"
	"time"

	"vulnradar/internal/domain"
	"vulnradar/internal/lockfile"
	"vulnradar/internal/store"
	"vulnradar/internal/verdict"
)

var errMissing = errors.New("missing")

type fakeRepo struct {
	files   map[string][]byte
	sources map[string][]byte
	srcHits int
}

func (f *fakeRepo) Tree(context.Context, int64, string, string) ([]domain.FileEntry, error) {
	var out []domain.FileEntry
	for p := range f.files {
		out = append(out, domain.FileEntry{Path: p, SHA: "sha-" + p})
	}
	return out, nil
}

func (f *fakeRepo) GetFile(_ context.Context, _ int64, _, path, _ string) ([]byte, error) {
	if b, ok := f.files[path]; ok {
		return b, nil
	}
	return nil, errMissing
}

func (f *fakeRepo) SourceFiles(_ context.Context, _ int64, _, _ string, keep func(string) bool) (map[string][]byte, error) {
	f.srcHits++
	out := map[string][]byte{}
	for p, b := range f.sources {
		if keep(p) {
			out[p] = b
		}
	}
	return out, nil
}

type captureNotifier struct {
	got   []domain.Finding
	calls int
}

func (c *captureNotifier) Notify(_ context.Context, fs []domain.Finding) error {
	c.calls++
	c.got = append(c.got, fs...)
	return nil
}

const lodashAdvisory = `{"id":"GHSA-lodash","modified":"2026-11-01T00:00:00Z","summary":"Prototype pollution",
 "affected":[{"package":{"ecosystem":"npm","name":"lodash"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"4.17.21"}]}]}]}`

const qsAdvisory = `{"id":"GHSA-qs","modified":"2026-11-01T00:00:00Z","summary":"DoS in qs",
 "affected":[{"package":{"ecosystem":"npm","name":"qs"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"6.10.3"}]}]}]}`

func setup(t *testing.T) (*Engine, *store.Store, *fakeRepo, *captureNotifier) {
	t.Helper()
	ctx := context.Background()
	s, err := store.Open(filepath.Join(t.TempDir(), "e.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	if err := s.UpsertRepo(ctx, domain.Repo{ID: 1, InstallationID: 7, FullName: "acme/api", Active: true}); err != nil {
		t.Fatalf("upsert repo: %v", err)
	}
	for id, raw := range map[string]string{"GHSA-lodash": lodashAdvisory, "GHSA-qs": qsAdvisory} {
		name := map[string]string{"GHSA-lodash": "lodash", "GHSA-qs": "qs"}[id]
		if err := s.UpsertAdvisory(ctx, id, time.Now(), []byte(raw), []store.PackageRef{{Ecosystem: "npm", Name: name}}); err != nil {
			t.Fatalf("upsert advisory: %v", err)
		}
	}
	repo := &fakeRepo{
		files: map[string][]byte{"package-lock.json": []byte(`{"packages":{
			"": {"dependencies": {"lodash": "^4"}},
			"node_modules/lodash": {"version": "4.17.15"},
			"node_modules/qs": {"version": "6.5.0"}}}`)},
		sources: map[string][]byte{
			"src/util.js":            []byte("const { merge } = require('lodash');\nmerge(a, b);\n"),
			"node_modules/qs/lib.js": []byte("require('qs')"),
		},
	}
	n := &captureNotifier{}
	e := &Engine{
		Store:     s,
		Repos:     repo,
		NotFound:  func(err error) bool { return errors.Is(err, errMissing) },
		Lockfiles: lockfile.DefaultRegistry(),
		Judge:     verdict.HeuristicJudge{},
		Notifier:  n,
		Log:       slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	return e, s, repo, n
}

func TestScanFindsReachableAndUnreachable(t *testing.T) {
	ctx := context.Background()
	e, s, repo, n := setup(t)

	if err := e.Handle(ctx, domain.Job{RepoID: 1, Kind: domain.JobKindScan}); err != nil {
		t.Fatalf("scan: %v", err)
	}
	if repo.srcHits != 1 {
		t.Fatalf("sources should be downloaded once per job, got %d", repo.srcHits)
	}
	if len(n.got) != 1 || n.got[0].AdvisoryID != "GHSA-lodash" || n.got[0].Evidence[0].Path != "src/util.js" {
		t.Fatalf("expected one lodash alert with evidence, got %+v", n.got)
	}
	findings, err := s.ListFindings(ctx, 10)
	if err != nil || len(findings) != 2 {
		t.Fatalf("expected 2 findings, got %d %v", len(findings), err)
	}
	for _, f := range findings {
		if f.AdvisoryID == "GHSA-qs" && f.Verdict != domain.VerdictNotReachable {
			t.Fatalf("qs is only imported in node_modules, want not_reachable, got %s", f.Verdict)
		}
	}

	// A second scan must not alert again.
	if err := e.Handle(ctx, domain.Job{RepoID: 1, Kind: domain.JobKindScan}); err != nil {
		t.Fatalf("rescan: %v", err)
	}
	if len(n.got) != 1 {
		t.Fatalf("duplicate alert sent: %d", len(n.got))
	}
}

func TestEnqueueImpactTargetsOnlyAffectedRepos(t *testing.T) {
	ctx := context.Background()
	e, s, _, _ := setup(t)
	if err := e.Handle(ctx, domain.Job{RepoID: 1, Kind: domain.JobKindScan}); err != nil {
		t.Fatalf("scan: %v", err)
	}
	if err := e.EnqueueImpact(ctx, []string{"GHSA-qs"}); err != nil {
		t.Fatalf("enqueue impact: %v", err)
	}
	job, err := s.Claim(ctx)
	if err != nil || job == nil || job.Kind != domain.JobKindImpact || job.AdvisoryID != "GHSA-qs" {
		t.Fatalf("expected impact job, got %+v %v", job, err)
	}
	if err := e.Handle(ctx, *job); err != nil {
		t.Fatalf("impact job: %v", err)
	}
}

func TestHandleSkipsInactiveRepo(t *testing.T) {
	ctx := context.Background()
	e, s, repo, _ := setup(t)
	if err := s.DeactivateRepo(ctx, 1); err != nil {
		t.Fatalf("deactivate: %v", err)
	}
	if err := e.Handle(ctx, domain.Job{RepoID: 1, Kind: domain.JobKindScan}); err != nil {
		t.Fatalf("handle: %v", err)
	}
	if repo.srcHits != 0 {
		t.Fatal("inactive repo must not be scanned")
	}
}

func TestAlertsAreBatchedPerJob(t *testing.T) {
	ctx := context.Background()
	e, _, repo, n := setup(t)
	repo.sources["src/qs.js"] = []byte("const qs = require('qs');\n")
	if err := e.Handle(ctx, domain.Job{RepoID: 1, Kind: domain.JobKindScan}); err != nil {
		t.Fatalf("scan: %v", err)
	}
	if n.calls != 1 || len(n.got) != 2 {
		t.Fatalf("want one alert with 2 findings, got %d calls / %d findings", n.calls, len(n.got))
	}
}

func TestAutoModeOffSkipsAlertsAndImpactJobs(t *testing.T) {
	ctx := context.Background()
	e, s, repo, n := setup(t)
	if err := s.SetAutoMode(ctx, 1, false); err != nil {
		t.Fatal(err)
	}
	// A manual analysis still runs and records findings, but sends no alert.
	if err := e.Handle(ctx, domain.Job{RepoID: 1, Kind: domain.JobKindScan}); err != nil {
		t.Fatalf("scan: %v", err)
	}
	if len(n.got) != 0 {
		t.Fatalf("no alert expected with auto mode off, got %d", len(n.got))
	}
	if fs, _ := s.FindingsForRepo(ctx, 1); len(fs) != 2 {
		t.Fatalf("findings should still be saved, got %d", len(fs))
	}
	hits := repo.srcHits
	if err := e.Handle(ctx, domain.Job{RepoID: 1, Kind: domain.JobKindImpact, AdvisoryID: "GHSA-lodash"}); err != nil {
		t.Fatalf("impact: %v", err)
	}
	if repo.srcHits != hits {
		t.Fatal("impact job must be skipped when auto mode is off")
	}
	// Turning auto mode back on alerts about problems not yet reported.
	if err := s.SetAutoMode(ctx, 1, true); err != nil {
		t.Fatal(err)
	}
	if err := e.Handle(ctx, domain.Job{RepoID: 1, Kind: domain.JobKindScan}); err != nil {
		t.Fatalf("scan: %v", err)
	}
	if len(n.got) != 1 {
		t.Fatalf("want the unreported lodash alert, got %d", len(n.got))
	}
}

func TestScanReadsLockfilesInSubfolders(t *testing.T) {
	ctx := context.Background()
	e, s, repo, _ := setup(t)
	repo.files["apps/web/package-lock.json"] = repo.files["package-lock.json"]
	delete(repo.files, "package-lock.json")
	if err := e.Handle(ctx, domain.Job{RepoID: 1, Kind: domain.JobKindScan}); err != nil {
		t.Fatalf("scan: %v", err)
	}
	deps, err := s.DependenciesForRepo(ctx, 1)
	if err != nil || len(deps) != 2 {
		t.Fatalf("deps %+v %v", deps, err)
	}
	if deps[0].Lockfile != "apps/web/package-lock.json" {
		t.Fatalf("lockfile path should keep its folder, got %q", deps[0].Lockfile)
	}
}
