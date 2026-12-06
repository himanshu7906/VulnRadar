package poll

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"

	"vulnradar/internal/domain"
	"vulnradar/internal/githubapp"
	"vulnradar/internal/lockfile"
	"vulnradar/internal/store"
)

type fakeGitHub struct {
	pulls map[string][]githubapp.OpenPull
	repos []githubapp.InstalledRepo
	files map[string]string // "repo/path" -> sha
	fail  map[string]bool   // repo full names whose file checks fail
}

func (f *fakeGitHub) InstalledRepos(context.Context) ([]githubapp.InstalledRepo, error) {
	return f.repos, nil
}

func (f *fakeGitHub) Tree(_ context.Context, _ int64, fullName, _ string) ([]domain.FileEntry, error) {
	if f.fail[fullName] {
		return nil, errors.New("github down")
	}
	var out []domain.FileEntry
	for key, sha := range f.files {
		if path, ok := strings.CutPrefix(key, fullName+"/"); ok {
			out = append(out, domain.FileEntry{Path: path, SHA: sha})
		}
	}
	return out, nil
}

func (f *fakeGitHub) OpenPulls(_ context.Context, _ int64, fullName string) ([]githubapp.OpenPull, error) {
	return f.pulls[fullName], nil
}

func repo(id int64, name string) githubapp.InstalledRepo {
	return githubapp.InstalledRepo{InstallationID: 1, Repo: githubapp.RepoRef{ID: id, FullName: name}}
}

func setup(t *testing.T) (*Poller, *store.Store, *fakeGitHub) {
	t.Helper()
	db, err := store.Open(filepath.Join(t.TempDir(), "p.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	gh := &fakeGitHub{files: map[string]string{}, fail: map[string]bool{}}
	p := &Poller{
		GitHub:          func() GitHub { return gh },
		Store:           db,
		SelectLockfiles: lockfile.DefaultRegistry().Select,
		Log:             slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	return p, db, gh
}

// drain claims and completes every queued job, returning how many scans there were.
func drain(t *testing.T, db *store.Store) int {
	t.Helper()
	n := 0
	for {
		job, err := db.Claim(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if job == nil {
			return n
		}
		if job.Kind == domain.JobKindScan {
			n++
		}
		if err := db.Complete(context.Background(), job.ID); err != nil {
			t.Fatal(err)
		}
	}
}

func TestPollAddsChangesAndRemovesRepos(t *testing.T) {
	ctx := context.Background()
	p, db, gh := setup(t)
	gh.repos = []githubapp.InstalledRepo{repo(1, "o/a"), repo(2, "o/b")}
	gh.files["o/a/package-lock.json"] = "v1"

	res, err := p.Poll(ctx)
	if err != nil || res.Added != 2 || drain(t, db) != 2 {
		t.Fatalf("first poll should add and scan both repos: %+v %v", res, err)
	}

	// Nothing changed: no work.
	if res, err := p.Poll(ctx); err != nil || res != (Result{}) || drain(t, db) != 0 {
		t.Fatalf("idle poll did work: %+v %v", res, err)
	}

	// A lockfile added in a sub-folder (monorepo) counts as a change too.
	gh.files["o/a/apps/web/yarn.lock"] = "y1"
	if res, err := p.Poll(ctx); err != nil || res.Changed != 1 || drain(t, db) != 1 {
		t.Fatalf("new sub-folder lockfile should rescan once: %+v %v", res, err)
	}
	// Other files do not.
	gh.files["o/a/src/index.js"] = "s1"
	if res, err := p.Poll(ctx); err != nil || res.Changed != 0 || drain(t, db) != 0 {
		t.Fatalf("non-lockfile change rescanned: %+v %v", res, err)
	}

	// Lockfile edited in o/a: rescan only o/a.
	gh.files["o/a/package-lock.json"] = "v2"
	if res, err := p.Poll(ctx); err != nil || res.Changed != 1 || drain(t, db) != 1 {
		t.Fatalf("changed lockfile should rescan once: %+v %v", res, err)
	}

	// o/b deselected on GitHub: stop monitoring it.
	gh.repos = gh.repos[:1]
	if res, err := p.Poll(ctx); err != nil || res.Removed != 1 {
		t.Fatalf("deselected repo should be removed: %+v %v", res, err)
	}
	if repos, _ := db.ListRepos(ctx); len(repos) != 1 || repos[0].FullName != "o/a" {
		t.Fatalf("remaining repos: %+v", repos)
	}
}

func TestPollRespectsManualMode(t *testing.T) {
	ctx := context.Background()
	p, db, gh := setup(t)
	gh.repos = []githubapp.InstalledRepo{repo(1, "o/a")}
	gh.files["o/a/package-lock.json"] = "v1"
	_, _ = p.Poll(ctx)
	drain(t, db)
	if err := db.SetAutoMode(ctx, 1, false); err != nil {
		t.Fatal(err)
	}
	gh.files["o/a/package-lock.json"] = "v2"
	if res, err := p.Poll(ctx); err != nil || res.Changed != 0 || drain(t, db) != 0 {
		t.Fatalf("manual mode must not rescan on change: %+v %v", res, err)
	}
}

func TestPollKeepsGoingWhenOneRepoFails(t *testing.T) {
	ctx := context.Background()
	p, _, gh := setup(t)
	gh.repos = []githubapp.InstalledRepo{repo(1, "o/broken"), repo(2, "o/ok")}
	gh.fail["o/broken"] = true
	res, err := p.Poll(ctx)
	if err == nil || res.Added != 2 {
		t.Fatalf("want an error for o/broken but both repos added: %+v %v", res, err)
	}
}

func TestPollWithoutGitHubDoesNothing(t *testing.T) {
	p, _, _ := setup(t)
	p.GitHub = func() GitHub { return nil }
	if res, err := p.Poll(context.Background()); err != nil || res != (Result{}) {
		t.Fatalf("got %+v %v", res, err)
	}
}

func TestPollQueuesEachNewPullRequestCommitOnce(t *testing.T) {
	ctx := context.Background()
	p, db, gh := setup(t)
	gh.repos = []githubapp.InstalledRepo{repo(1, "o/a")}
	gh.pulls = map[string][]githubapp.OpenPull{"o/a": {{Number: 4, HeadSHA: "c1"}}}
	checks := func() int {
		t.Helper()
		n := 0
		for {
			job, err := db.Claim(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if job == nil {
				return n
			}
			if job.Kind == domain.JobKindPRCheck {
				if job.AdvisoryID != "4:"+gh.pulls["o/a"][0].HeadSHA {
					t.Fatalf("job target %q", job.AdvisoryID)
				}
				n++
			}
			_ = db.Complete(ctx, job.ID)
		}
	}
	_, _ = p.Poll(ctx)
	if n := checks(); n != 0 {
		t.Fatalf("PR checks off but %d queued", n)
	}
	p.PRChecks = func() bool { return true }
	if _, err := p.Poll(ctx); err != nil || checks() != 1 {
		t.Fatalf("new pull request should be checked once (%v)", err)
	}
	if _, err := p.Poll(ctx); err != nil || checks() != 0 {
		t.Fatal("unchanged pull request checked again")
	}
	gh.pulls["o/a"][0].HeadSHA = "c2"
	if _, err := p.Poll(ctx); err != nil || checks() != 1 {
		t.Fatal("new commit should be checked")
	}
}
