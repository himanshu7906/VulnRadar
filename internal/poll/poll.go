// Package poll keeps repos up to date without webhooks, so VulnRadar works on any
// laptop or server, even one GitHub cannot reach.
package poll

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"

	"vulnradar/internal/domain"
	"vulnradar/internal/githubapp"
)

// kvLockfilePrefix stores each repo's last seen lockfile fingerprint.
const kvLockfilePrefix = "lockfile_sig:"

// missingFile marks a lockfile that does not exist in the fingerprint.
const missingFile = "-"

// GitHub is what polling needs from the GitHub App client.
type GitHub interface {
	InstalledRepos(ctx context.Context) ([]githubapp.InstalledRepo, error)
	FileSHA(ctx context.Context, installationID int64, fullName, path string) (string, error)
}

// Store is the persistence polling needs.
type Store interface {
	ListRepos(ctx context.Context) ([]domain.Repo, error)
	UpsertRepo(ctx context.Context, r domain.Repo) error
	DeactivateRepo(ctx context.Context, id int64) error
	ResetHead(ctx context.Context, id int64) error
	Enqueue(ctx context.Context, repoID int64, kind domain.JobKind, advisoryID string) error
	GetKV(ctx context.Context, key string) (string, error)
	SetKV(ctx context.Context, key, value string) error
}

// Poller syncs the selected repos and detects lockfile changes.
type Poller struct {
	GitHub        func() GitHub // returns nil while no GitHub App is connected
	Store         Store
	LockfilePaths []string
	NotFound      func(error) bool
	Log           *slog.Logger
}

// Result summarizes one poll.
type Result struct {
	Added, Removed, Changed int
}

// Poll runs once. A failure on one repo is logged and does not stop the others.
func (p *Poller) Poll(ctx context.Context) (Result, error) {
	var res Result
	gh := p.GitHub()
	if gh == nil {
		return res, nil // not connected yet: the setup wizard handles it
	}
	installed, err := gh.InstalledRepos(ctx)
	if err != nil {
		return res, fmt.Errorf("list selected repos: %w", err)
	}
	known, err := p.Store.ListRepos(ctx)
	if err != nil {
		return res, err
	}
	knownByID := map[int64]domain.Repo{}
	for _, r := range known {
		knownByID[r.ID] = r
	}

	var errs []error
	selected := map[int64]bool{}
	for _, in := range installed {
		selected[in.Repo.ID] = true
		repo, wasKnown := knownByID[in.Repo.ID]
		if err := p.Store.UpsertRepo(ctx, domain.Repo{ID: in.Repo.ID, InstallationID: in.InstallationID, FullName: in.Repo.FullName}); err != nil {
			return res, err
		}
		if !wasKnown {
			if err := p.Store.Enqueue(ctx, in.Repo.ID, domain.JobKindScan, ""); err != nil {
				return res, err
			}
			res.Added++
			p.Log.Info("repo connected", "repo", in.Repo.FullName)
			repo = domain.Repo{ID: in.Repo.ID, InstallationID: in.InstallationID, FullName: in.Repo.FullName}
		}
		changed, err := p.checkLockfiles(ctx, gh, repo, wasKnown)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if changed {
			res.Changed++
		}
	}
	for _, r := range known {
		if selected[r.ID] {
			continue
		}
		if err := p.Store.DeactivateRepo(ctx, r.ID); err != nil {
			return res, err
		}
		res.Removed++
		p.Log.Info("repo disconnected", "repo", r.FullName)
	}
	return res, errors.Join(errs...)
}

// checkLockfiles compares the lockfiles' fingerprint with the last one seen and queues
// a rescan when it changed (auto mode only). The first fingerprint is just recorded.
func (p *Poller) checkLockfiles(ctx context.Context, gh GitHub, repo domain.Repo, wasKnown bool) (bool, error) {
	parts := make([]string, 0, len(p.LockfilePaths))
	for _, path := range p.LockfilePaths {
		sha, err := gh.FileSHA(ctx, repo.InstallationID, repo.FullName, path)
		switch {
		case err == nil:
			parts = append(parts, sha)
		case p.NotFound(err):
			parts = append(parts, missingFile)
		default:
			return false, fmt.Errorf("check %s in %s: %w", path, repo.FullName, err)
		}
	}
	sig := strings.Join(parts, ",")
	key := kvLockfilePrefix + strconv.FormatInt(repo.ID, 10)
	prev, err := p.Store.GetKV(ctx, key)
	if err != nil {
		return false, err
	}
	if prev == sig {
		return false, nil
	}
	if err := p.Store.SetKV(ctx, key, sig); err != nil {
		return false, err
	}
	if prev == "" || !wasKnown || !repo.AutoMode {
		return false, nil // first look, a brand-new repo (already queued), or manual mode
	}
	if err := p.Store.ResetHead(ctx, repo.ID); err != nil {
		return false, err
	}
	if err := p.Store.Enqueue(ctx, repo.ID, domain.JobKindScan, ""); err != nil {
		return false, err
	}
	p.Log.Info("lockfile changed, rescanning", "repo", repo.FullName)
	return true, nil
}
