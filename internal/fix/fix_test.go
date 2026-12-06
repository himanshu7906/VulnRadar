package fix

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"vulnradar/internal/domain"
	"vulnradar/internal/githubapp"
)

type fakeGitHub struct {
	files    map[string]string // path -> content on the default branch
	commits  map[string]string // path -> committed content
	branches map[string]bool
	pulls    []githubapp.PullRequest
	existing string // FindPull answer
}

func newFake(files map[string]string) *fakeGitHub {
	return &fakeGitHub{files: files, commits: map[string]string{}, branches: map[string]bool{}}
}

func (f *fakeGitHub) DefaultBranch(context.Context, int64, string) (string, string, error) {
	return "main", "abc123", nil
}

func (f *fakeGitHub) CreateBranch(_ context.Context, _ int64, _, branch, _ string) error {
	if f.branches[branch] {
		return githubapp.ErrAlreadyExists
	}
	f.branches[branch] = true
	return nil
}

func (f *fakeGitHub) FileWithSHA(_ context.Context, _ int64, _, p, _ string) ([]byte, string, error) {
	if c, ok := f.files[p]; ok {
		return []byte(c), "blob-" + p, nil
	}
	return nil, "", githubapp.ErrNotFound
}

func (f *fakeGitHub) PutFile(_ context.Context, _ int64, _, p, _, _ string, content []byte, sha string) error {
	if sha != "blob-"+p {
		return fmt.Errorf("wrong blob sha %q", sha)
	}
	f.commits[p] = string(content)
	return nil
}

func (f *fakeGitHub) CreatePull(_ context.Context, _ int64, _ string, pr githubapp.PullRequest) (string, error) {
	f.pulls = append(f.pulls, pr)
	return "https://github.com/o/r/pull/1", nil
}

func (f *fakeGitHub) FindPull(context.Context, int64, string, string) (string, error) {
	return f.existing, nil
}

func request(eco, lockfile, pkg, from, to string) Request {
	return Request{Repo: domain.Repo{InstallationID: 1, FullName: "o/r"}, Ecosystem: eco, Lockfile: lockfile,
		Package: pkg, From: from, To: to, Advisories: []string{"GHSA-1"}}
}

func TestRequirementsFix(t *testing.T) {
	gh := newFake(map[string]string{"svc/requirements.txt": "Django==4.2.7 \\\n    --hash=sha256:x\nrequests==2.31.0\n"})
	url, err := (&Fixer{GitHub: gh}).Open(context.Background(), request("PyPI", "svc/requirements.txt", "django", "4.2.7", "4.2.8"))
	if err != nil || url == "" {
		t.Fatalf("open: %q %v", url, err)
	}
	if got := gh.commits["svc/requirements.txt"]; !strings.HasPrefix(got, "Django==4.2.8 \\\n") || !strings.Contains(got, "requests==2.31.0") {
		t.Fatalf("requirements: %q", got)
	}
	pr := gh.pulls[0]
	if pr.Draft || pr.Base != "main" || pr.Head != "vulnradar/fix-django-4.2.8" || !strings.Contains(pr.Body, "GHSA-1") {
		t.Fatalf("pull request: %+v", pr)
	}
}

func TestGoFixAddsChecksums(t *testing.T) {
	sumdb := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/github.com/!burnt!sushi/toml@v1.3.2" {
			http.NotFound(w, r)
			return
		}
		fmt.Fprint(w, "123\ngithub.com/BurntSushi/toml v1.3.2 h1:aaa=\ngithub.com/BurntSushi/toml v1.3.2/go.mod h1:bbb=\n\ngo.sum database tree\n")
	}))
	defer sumdb.Close()
	gh := newFake(map[string]string{
		"go.mod": "module x\n\nrequire (\n\tgithub.com/BurntSushi/toml v1.2.0\n)\n",
		"go.sum": "github.com/BurntSushi/toml v1.2.0 h1:old=",
	})
	f := &Fixer{GitHub: gh, HTTP: sumdb.Client(), SumDBURL: sumdb.URL + "/"}
	if _, err := f.Open(context.Background(), request("Go", "go.mod", "github.com/BurntSushi/toml", "v1.2.0", "v1.3.2")); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(gh.commits["go.mod"], "github.com/BurntSushi/toml v1.3.2\n") {
		t.Fatalf("go.mod: %q", gh.commits["go.mod"])
	}
	want := "github.com/BurntSushi/toml v1.2.0 h1:old=\ngithub.com/BurntSushi/toml v1.3.2 h1:aaa=\ngithub.com/BurntSushi/toml v1.3.2/go.mod h1:bbb=\n"
	if gh.commits["go.sum"] != want {
		t.Fatalf("go.sum: %q", gh.commits["go.sum"])
	}
}

func TestNPMFixIsDraftAndKeepsCaret(t *testing.T) {
	gh := newFake(map[string]string{"apps/web/package.json": `{"dependencies": {"lodash": "^4.17.15", "lodash-es": "^4.17.15"}}`})
	if _, err := (&Fixer{GitHub: gh}).Open(context.Background(), request("npm", "apps/web/package-lock.json", "lodash", "4.17.15", "4.17.21")); err != nil {
		t.Fatal(err)
	}
	if got := gh.commits["apps/web/package.json"]; got != `{"dependencies": {"lodash": "^4.17.21", "lodash-es": "^4.17.15"}}` {
		t.Fatalf("package.json: %s", got)
	}
	if !gh.pulls[0].Draft || !strings.Contains(gh.pulls[0].Body, "lockfile") {
		t.Fatalf("npm fix should be a draft that explains the lockfile step: %+v", gh.pulls[0])
	}
}

func TestUnsupportedAndRepeatedFixes(t *testing.T) {
	gh := newFake(map[string]string{"package.json": `{"dependencies": {"lodash": "latest"}}`})
	f := &Fixer{GitHub: gh}
	if _, err := f.Open(context.Background(), request("PyPI", "poetry.lock", "django", "1", "2")); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("poetry.lock: %v", err)
	}
	if len(gh.branches) != 0 {
		t.Fatal("an unsupported fix must not touch GitHub")
	}
	if _, err := f.Open(context.Background(), request("npm", "package-lock.json", "lodash", "4.17.15", "4.17.21")); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("a tag range should not be rewritten: %v", err)
	}
	// A fix opened earlier is returned instead of opening another.
	gh.branches["vulnradar/fix-lodash-4.17.21"] = true
	gh.existing = "https://github.com/o/r/pull/9"
	if url, err := f.Open(context.Background(), request("npm", "package-lock.json", "lodash", "4.17.15", "4.17.21")); err != nil || url != gh.existing {
		t.Fatalf("existing fix: %q %v", url, err)
	}
}
