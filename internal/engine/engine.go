// Package engine runs per-repo jobs: read lockfiles, match advisories, check reachability,
// get a verdict and alert.
package engine

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	"vulnradar/internal/config"
	"vulnradar/internal/domain"
	"vulnradar/internal/lockfile"
	"vulnradar/internal/matcher"
	"vulnradar/internal/osv"
	"vulnradar/internal/reach"
	"vulnradar/internal/verdict"
)

// ErrUnknownJobKind is returned for unsupported jobs.
var ErrUnknownJobKind = errors.New("unknown job kind")

// RepoReader reads repository content. Implemented by githubapp.Client.
type RepoReader interface {
	Tree(ctx context.Context, installationID int64, fullName, ref string) ([]domain.FileEntry, error)
	GetFile(ctx context.Context, installationID int64, fullName, path, ref string) ([]byte, error)
	SourceFiles(ctx context.Context, installationID int64, fullName, ref string, keep func(string) bool) (map[string][]byte, error)
}

// IsNotFound reports whether a RepoReader error means "file does not exist".
type IsNotFound func(error) bool

// Store is the persistence the engine needs.
type Store interface {
	GetRepo(ctx context.Context, id int64) (domain.Repo, error)
	ListRepos(ctx context.Context) ([]domain.Repo, error)
	MarkScanned(ctx context.Context, id int64) error
	ReplaceDependencies(ctx context.Context, repoID int64, deps []domain.Dependency) error
	DependenciesForRepo(ctx context.Context, repoID int64) ([]domain.Dependency, error)
	AdvisoriesForPackages(ctx context.Context, ecosystem string, names []string) ([][]byte, error)
	GetAdvisory(ctx context.Context, id string) ([]byte, error)
	AdvisoryPackages(ctx context.Context, id string) ([]domain.PackageRef, error)
	ReposUsingPackages(ctx context.Context, ecosystem string, names []string) ([]int64, error)
	UpsertFinding(ctx context.Context, f domain.Finding) (bool, error)
	MarkNotified(ctx context.Context, f domain.Finding) error
	FindingsForRepo(ctx context.Context, repoID int64) ([]domain.Finding, error)
	PruneFindings(ctx context.Context, repoID int64, deps []domain.Dependency) ([]domain.Finding, error)
	SetFindingIssue(ctx context.Context, f domain.Finding, number int) error
	SetFindingFixPR(ctx context.Context, f domain.Finding, url string) error
	Enqueue(ctx context.Context, repoID int64, kind domain.JobKind, advisoryID string) error
}

// Notifier sends one alert covering all new problems found by one job in one repo.
type Notifier interface {
	Notify(ctx context.Context, findings []domain.Finding) error
}

// Engine wires the components together. All dependencies are injected.
type Engine struct {
	Store     Store
	Repos     RepoReader
	NotFound  IsNotFound
	Lockfiles *lockfile.Registry
	Judge     verdict.Judge
	Notifier  Notifier
	Log       *slog.Logger

	// Optional: writing results back to GitHub. Nil GitHub turns it off.
	GitHub   GitHubWriter
	Fixer    FixOpener
	Features func() config.GitHubWrite
}

// Handle runs one job.
func (e *Engine) Handle(ctx context.Context, job domain.Job) error {
	repo, err := e.Store.GetRepo(ctx, job.RepoID)
	if err != nil {
		return err
	}
	if !repo.Active {
		return nil // access was revoked after the job was queued
	}
	switch job.Kind {
	case domain.JobKindScan:
		return e.scan(ctx, repo)
	case domain.JobKindImpact:
		if !repo.AutoMode {
			return nil // auto mode off: only manual analyses run; turning it on triggers a full scan
		}
		return e.impact(ctx, repo, job.AdvisoryID)
	case domain.JobKindPRCheck:
		return e.checkPull(ctx, repo, job.AdvisoryID)
	default:
		return fmt.Errorf("%w: %q", ErrUnknownJobKind, job.Kind)
	}
}

// scan refreshes the repo's dependency inventory from its lockfiles (in any folder)
// and assesses every advisory.
func (e *Engine) scan(ctx context.Context, repo domain.Repo) error {
	deps, err := e.readDependencies(ctx, repo, repo.HeadSHA)
	if err != nil {
		return err
	}
	if err := e.Store.ReplaceDependencies(ctx, repo.ID, deps); err != nil {
		return err
	}
	gone, err := e.Store.PruneFindings(ctx, repo.ID, deps)
	if err != nil {
		return err
	}
	advisories, err := e.advisoriesFor(ctx, deps)
	if err != nil {
		return err
	}
	if err := e.assess(ctx, repo, deps, advisories); err != nil {
		return err
	}
	e.writeBack(ctx, repo, gone)
	e.Log.Info("repo scanned", "repo", repo.FullName, "dependencies", len(deps), "advisories_checked", len(advisories))
	return e.Store.MarkScanned(ctx, repo.ID)
}

// readDependencies lists the repo's files once, then downloads and parses every lockfile.
func (e *Engine) readDependencies(ctx context.Context, repo domain.Repo, ref string) ([]domain.Dependency, error) {
	files, err := e.Repos.Tree(ctx, repo.InstallationID, repo.FullName, ref)
	if err != nil {
		return nil, fmt.Errorf("list files of %s: %w", repo.FullName, err)
	}
	paths := make([]string, len(files))
	for i, f := range files {
		paths[i] = f.Path
	}
	var deps []domain.Dependency
	for _, path := range e.Lockfiles.Select(paths) {
		data, err := e.Repos.GetFile(ctx, repo.InstallationID, repo.FullName, path, ref)
		if err != nil {
			if e.NotFound(err) {
				continue
			}
			return nil, fmt.Errorf("fetch %s from %s: %w", path, repo.FullName, err)
		}
		parsed, err := e.Lockfiles.Find(path).Parse(path, data)
		if err != nil {
			return nil, fmt.Errorf("repo %s: %w", repo.FullName, err)
		}
		deps = append(deps, parsed...)
	}
	return deps, nil
}

// impact assesses one newly published or updated advisory against the repo.
func (e *Engine) impact(ctx context.Context, repo domain.Repo, advisoryID string) error {
	raw, err := e.Store.GetAdvisory(ctx, advisoryID)
	if err != nil {
		return err
	}
	adv, err := osv.Parse(raw)
	if err != nil {
		return fmt.Errorf("advisory %s: %w", advisoryID, err)
	}
	deps, err := e.Store.DependenciesForRepo(ctx, repo.ID)
	if err != nil {
		return err
	}
	if err := e.assess(ctx, repo, deps, []domain.Advisory{adv}); err != nil {
		return err
	}
	e.writeBack(ctx, repo, nil)
	return nil
}

func (e *Engine) advisoriesFor(ctx context.Context, deps []domain.Dependency) ([]domain.Advisory, error) {
	namesByEco := map[string][]string{}
	seen := map[domain.PackageRef]bool{}
	for _, d := range deps {
		ref := domain.PackageRef{Ecosystem: d.Ecosystem, Name: d.Name}
		if !seen[ref] {
			seen[ref] = true
			namesByEco[d.Ecosystem] = append(namesByEco[d.Ecosystem], d.Name)
		}
	}
	var out []domain.Advisory
	for eco, names := range namesByEco {
		raws, err := e.Store.AdvisoriesForPackages(ctx, eco, names)
		if err != nil {
			return nil, err
		}
		for _, raw := range raws {
			adv, err := osv.Parse(raw)
			if err != nil {
				e.Log.Warn("skip unparsable advisory", "err", err)
				continue
			}
			out = append(out, adv)
		}
	}
	return out, nil
}

// assess matches versions, then checks reachability and gets a verdict for each match.
// Source files are downloaded at most once per job, and only if something matched.
func (e *Engine) assess(ctx context.Context, repo domain.Repo, deps []domain.Dependency, advisories []domain.Advisory) error {
	matches, warnings := matcher.Match(deps, advisories)
	for _, w := range warnings {
		e.Log.Debug("version not evaluable", "repo", repo.FullName, "warning", w)
	}
	if len(matches) == 0 {
		return nil
	}
	files, err := e.Repos.SourceFiles(ctx, repo.InstallationID, repo.FullName, repo.HeadSHA, reach.IsSourceFile)
	if err != nil {
		return fmt.Errorf("download sources of %s: %w", repo.FullName, err)
	}
	var unreported []domain.Finding
	for _, m := range matches {
		f, notify, err := e.assessMatch(ctx, repo, m, files)
		if err != nil {
			return err
		}
		if notify {
			unreported = append(unreported, f)
		}
	}
	return e.alert(ctx, repo, unreported)
}

// alert sends one alert for all new problems of this job, then marks them reported.
// With auto mode off they stay unreported, so turning it on later reports them.
// If sending fails the job is retried and the same findings are sent again.
func (e *Engine) alert(ctx context.Context, repo domain.Repo, findings []domain.Finding) error {
	if len(findings) == 0 || !repo.AutoMode {
		return nil
	}
	if err := e.Notifier.Notify(ctx, findings); err != nil {
		return fmt.Errorf("send alert for %s: %w", repo.FullName, err)
	}
	for _, f := range findings {
		if err := e.Store.MarkNotified(ctx, f); err != nil {
			return err
		}
	}
	return nil
}

// assessMatch stores a verdict for one match and reports whether it is a new, unreported problem.
func (e *Engine) assessMatch(ctx context.Context, repo domain.Repo, m domain.Match, files map[string][]byte) (domain.Finding, bool, error) {
	evidence := reach.Scan(files, m.Dependency.Ecosystem, m.Dependency.Name)
	a, err := e.Judge.Assess(ctx, verdict.Input{
		RepoFullName: repo.FullName,
		Advisory:     m.Advisory,
		Dependency:   m.Dependency,
		FixedVersion: m.FixedVersion,
		Evidence:     evidence,
	})
	if err != nil {
		return domain.Finding{}, false, err
	}
	f := domain.Finding{
		RepoID:       repo.ID,
		RepoFullName: repo.FullName,
		AdvisoryID:   m.Advisory.ID,
		Summary:      m.Advisory.Summary,
		Severity:     m.Advisory.Severity,
		Ecosystem:    m.Dependency.Ecosystem,
		Package:      m.Dependency.Name,
		Version:      m.Dependency.Version,
		Direct:       m.Dependency.Direct,
		Lockfile:     m.Dependency.Lockfile,
		Verdict:      a.Verdict,
		Reason:       a.Reason,
		FixVersion:   a.FixVersion,
		Evidence:     evidence,
		Sources:      osv.Sources(m.Advisory),
		CommitSHA:    repo.HeadSHA,
	}
	unreported, err := e.Store.UpsertFinding(ctx, f)
	if err != nil {
		return domain.Finding{}, false, err
	}
	return f, unreported, nil
}

// EnqueueRescanAll queues a scan for every active repo (used after a full advisory import).
func (e *Engine) EnqueueRescanAll(ctx context.Context) error {
	repos, err := e.Store.ListRepos(ctx)
	if err != nil {
		return err
	}
	for _, r := range repos {
		if err := e.Store.Enqueue(ctx, r.ID, domain.JobKindScan, ""); err != nil {
			return err
		}
	}
	return nil
}

// EnqueueImpact queues one impact job per (changed advisory, affected repo).
func (e *Engine) EnqueueImpact(ctx context.Context, advisoryIDs []string) error {
	queued := 0
	for _, id := range advisoryIDs {
		pkgs, err := e.Store.AdvisoryPackages(ctx, id)
		if err != nil {
			return err
		}
		repoIDs := map[int64]bool{}
		for _, p := range pkgs {
			ids, err := e.Store.ReposUsingPackages(ctx, p.Ecosystem, []string{p.Name})
			if err != nil {
				return err
			}
			for _, r := range ids {
				repoIDs[r] = true
			}
		}
		for r := range repoIDs {
			if err := e.Store.Enqueue(ctx, r, domain.JobKindImpact, id); err != nil {
				return err
			}
			queued++
		}
	}
	if queued > 0 {
		e.Log.Info("impact jobs queued", "advisories", len(advisoryIDs), "jobs", queued)
	}
	return nil
}
