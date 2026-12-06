// Package fix opens pull requests that upgrade a vulnerable direct dependency.
//
// What can be upgraded safely without running a package manager:
//   - Python requirements files: the pinned version is replaced ("django==4.2.7" ->
//     "django==4.2.8"). The pull request is ready to merge.
//   - Go modules: the version in go.mod is replaced and the new module's checksums
//     are added to go.sum from the Go checksum database.
//   - npm, Yarn and pnpm projects: the version range in package.json is raised. The
//     lockfile must be refreshed with the package manager, so the pull request is
//     opened as a draft that says so.
//
// Other files (poetry.lock, uv.lock, Pipfile.lock) return ErrUnsupported.
package fix

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path"
	"regexp"
	"strings"

	"vulnradar/internal/config"
	"vulnradar/internal/domain"
	"vulnradar/internal/githubapp"
)

// Errors returned by Open.
var (
	// ErrUnsupported means this dependency cannot be upgraded automatically.
	ErrUnsupported = errors.New("fix: this dependency cannot be upgraded automatically")
	// ErrNothingToChange means the files already use the fixed version.
	ErrNothingToChange = errors.New("fix: nothing to change")
)

// GitHub is what opening a pull request needs. Implemented by githubapp.Client.
type GitHub interface {
	DefaultBranch(ctx context.Context, installationID int64, fullName string) (string, string, error)
	CreateBranch(ctx context.Context, installationID int64, fullName, branch, sha string) error
	FileWithSHA(ctx context.Context, installationID int64, fullName, filePath, ref string) ([]byte, string, error)
	PutFile(ctx context.Context, installationID int64, fullName, filePath, branch, message string, content []byte, sha string) error
	CreatePull(ctx context.Context, installationID int64, fullName string, pr githubapp.PullRequest) (string, error)
	FindPull(ctx context.Context, installationID int64, fullName, branch string) (string, error)
}

// Request is one package upgrade.
type Request struct {
	Repo       domain.Repo
	Ecosystem  string
	Lockfile   string // where the vulnerable version was found
	Package    string
	From, To   string
	Advisories []string
}

// Fixer opens fix pull requests.
type Fixer struct {
	GitHub   GitHub
	HTTP     *http.Client // for the Go checksum database
	SumDBURL string       // default config.GoSumDBURL
}

// edit changes one file. optional edits are skipped when the file does not exist.
type edit struct {
	path     string
	optional bool
	change   func(ctx context.Context, old []byte) ([]byte, error)
}

type plan struct {
	edits []edit
	draft bool
	note  string
}

// Open creates a branch, commits the upgrade and opens a pull request. It returns
// the pull request's address. If VulnRadar opened one for the same upgrade before,
// that one is returned.
func (f *Fixer) Open(ctx context.Context, req Request) (string, error) {
	p, err := f.planFor(req)
	if err != nil {
		return "", err
	}
	repo := req.Repo
	branch := config.FixBranchPrefix + slug(req.Package) + "-" + slug(req.To)
	base, sha, err := f.GitHub.DefaultBranch(ctx, repo.InstallationID, repo.FullName)
	if err != nil {
		return "", err
	}
	if err := f.GitHub.CreateBranch(ctx, repo.InstallationID, repo.FullName, branch, sha); err != nil {
		if !errors.Is(err, githubapp.ErrAlreadyExists) {
			return "", err
		}
		if url, ferr := f.GitHub.FindPull(ctx, repo.InstallationID, repo.FullName, branch); ferr != nil || url != "" {
			return url, ferr
		}
		// The branch is left over from an attempt that stopped early: finish it.
	}
	title := fmt.Sprintf("Upgrade %s from %s to %s", req.Package, req.From, req.To)
	changed := 0
	for _, e := range p.edits {
		old, blob, err := f.GitHub.FileWithSHA(ctx, repo.InstallationID, repo.FullName, e.path, branch)
		if err != nil {
			if e.optional && errors.Is(err, githubapp.ErrNotFound) {
				continue
			}
			return "", fmt.Errorf("read %s: %w", e.path, err)
		}
		updated, err := e.change(ctx, old)
		if err != nil {
			return "", fmt.Errorf("update %s: %w", e.path, err)
		}
		if bytes.Equal(old, updated) {
			continue
		}
		if err := f.GitHub.PutFile(ctx, repo.InstallationID, repo.FullName, e.path, branch, title, updated, blob); err != nil {
			return "", err
		}
		changed++
	}
	if changed == 0 {
		return "", ErrNothingToChange
	}
	return f.GitHub.CreatePull(ctx, repo.InstallationID, repo.FullName, githubapp.PullRequest{
		Title: title, Head: branch, Base: base, Draft: p.draft, Body: pullBody(req, p.note),
	})
}

func pullBody(req Request, note string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Upgrades **%s** from %s to %s, the first version without these vulnerabilities:\n\n", req.Package, req.From, req.To)
	for _, id := range req.Advisories {
		fmt.Fprintf(&b, "- [%s](%s%s)\n", id, config.OSVVulnPageURL, id)
	}
	fmt.Fprintf(&b, "\nFound in `%s`.\n", req.Lockfile)
	if note != "" {
		fmt.Fprintf(&b, "\n> [!NOTE]\n> %s\n", note)
	}
	b.WriteString("\n_Opened by VulnRadar._\n")
	return b.String()
}

// planFor decides which files change, before any call to GitHub.
func (f *Fixer) planFor(req Request) (plan, error) {
	dir := path.Dir(req.Lockfile)
	base := path.Base(req.Lockfile)
	switch req.Ecosystem {
	case config.EcosystemPyPI:
		for _, pattern := range config.RequirementsFiles {
			if ok, _ := path.Match(pattern, base); ok {
				return plan{edits: []edit{{path: req.Lockfile, change: replaceText(func(b []byte) ([]byte, bool) {
					return bumpRequirement(b, req.Package, req.From, req.To)
				})}}}, nil
			}
		}
	case config.EcosystemGo:
		if base == "go.mod" {
			return plan{
				edits: []edit{
					{path: req.Lockfile, change: replaceText(func(b []byte) ([]byte, bool) {
						return bumpGoMod(b, req.Package, req.From, req.To)
					})},
					{path: path.Join(dir, "go.sum"), optional: true, change: func(ctx context.Context, b []byte) ([]byte, error) {
						return f.addGoSum(ctx, b, req.Package, req.To)
					}},
				},
				note: "If the build reports a missing go.sum entry, run `go mod tidy` on this branch and push.",
			}, nil
		}
	case config.EcosystemNPM:
		return plan{
			edits: []edit{{path: path.Join(dir, "package.json"), change: replaceText(func(b []byte) ([]byte, bool) {
				return bumpPackageJSON(b, req.Package, req.To)
			})}},
			draft: true,
			note: "Only package.json was changed. Run your package manager (`npm install`, `yarn` or `pnpm install`) " +
				"on this branch, commit the updated lockfile, then mark this pull request ready.",
		}, nil
	}
	return plan{}, ErrUnsupported
}

// replaceText adapts a text edit that reports whether it found its target.
func replaceText(fn func([]byte) ([]byte, bool)) func(context.Context, []byte) ([]byte, error) {
	return func(_ context.Context, b []byte) ([]byte, error) {
		out, ok := fn(b)
		if !ok {
			return nil, ErrUnsupported
		}
		return out, nil
	}
}

// bumpRequirement rewrites "name==from" (any spelling of the name, extras kept).
func bumpRequirement(b []byte, pkg, from, to string) ([]byte, bool) {
	parts := strings.Split(pkg, "-")
	for i := range parts {
		parts[i] = regexp.QuoteMeta(parts[i])
	}
	name := strings.Join(parts, `[-_.]+`)
	re := regexp.MustCompile(`(?im)^(\s*` + name + `\s*(?:\[[^\]]*\])?\s*===?\s*)` + regexp.QuoteMeta(from) + `(\s|;|#|\\|$)`)
	if !re.Match(b) {
		return b, false
	}
	return re.ReplaceAll(b, []byte("${1}"+to+"${2}")), true
}

// bumpGoMod rewrites "module from" in require or replace lines.
func bumpGoMod(b []byte, module, from, to string) ([]byte, bool) {
	re := regexp.MustCompile(`(?m)((?:^|\s)"?` + regexp.QuoteMeta(module) + `"?\s+)` + regexp.QuoteMeta(from) + `(\s|$)`)
	if !re.Match(b) {
		return b, false
	}
	return re.ReplaceAll(b, []byte("${1}"+to+"${2}")), true
}

// bumpPackageJSON raises "pkg": "^1.2.3" to "pkg": "^<to>", keeping ^ or ~.
// Ranges that are not a plain version (tags, URLs, "*") are left alone.
func bumpPackageJSON(b []byte, pkg, to string) ([]byte, bool) {
	re := regexp.MustCompile(`("` + regexp.QuoteMeta(pkg) + `"\s*:\s*")([\^~]|>=\s*)?\d[^"]*(")`)
	if !re.Match(b) {
		return b, false
	}
	return re.ReplaceAll(b, []byte("${1}${2}"+to+"${3}")), true
}

// addGoSum appends the new version's go.sum lines from the Go checksum database.
func (f *Fixer) addGoSum(ctx context.Context, sum []byte, module, version string) ([]byte, error) {
	base := f.SumDBURL
	if base == "" {
		base = config.GoSumDBURL
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+escapeModule(module)+"@"+escapeModule(version), nil)
	if err != nil {
		return nil, fmt.Errorf("build checksum request: %w", err)
	}
	resp, err := f.HTTP.Do(req)
	if err != nil {
		return nil, fmt.Errorf("look up %s@%s checksums: %w", module, version, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("look up %s@%s checksums: status %d", module, version, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("read checksums: %w", err)
	}
	out := sum
	if len(out) > 0 && out[len(out)-1] != '\n' {
		out = append(out, '\n')
	}
	prefix := module + " " + version
	for _, line := range strings.Split(string(body), "\n") {
		if (strings.HasPrefix(line, prefix+" ") || strings.HasPrefix(line, prefix+"/go.mod ")) && !bytes.Contains(sum, []byte(line)) {
			out = append(out, line+"\n"...)
		}
	}
	return out, nil
}

// escapeModule applies the module proxy's case encoding ("Azure" -> "!azure").
func escapeModule(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r >= 'A' && r <= 'Z' {
			b.WriteByte('!')
			r += 'a' - 'A'
		}
		b.WriteRune(r)
	}
	return b.String()
}

var slugUnsafe = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

// slug makes a package name or version safe in a branch name.
func slug(s string) string {
	return strings.Trim(slugUnsafe.ReplaceAllString(s, "-"), "-.")
}
