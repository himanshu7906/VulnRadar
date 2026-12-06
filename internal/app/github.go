package app

import (
	"context"

	"vulnradar/internal/config"
	"vulnradar/internal/githubapp"
)

// The methods below write to GitHub with the current App client, so they keep
// working after the setup wizard connects or replaces the App.

// GitHubWrite returns what the user allowed VulnRadar to write to GitHub.
func (r *Runtime) GitHubWrite() config.GitHubWrite {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.live.GitHubWrite
}

// CreateIssue implements engine.GitHubWriter.
func (r *Runtime) CreateIssue(ctx context.Context, installationID int64, fullName, title, body string) (githubapp.Issue, error) {
	gh, err := r.github()
	if err != nil {
		return githubapp.Issue{}, err
	}
	return gh.CreateIssue(ctx, installationID, fullName, title, body)
}

// CloseIssue implements engine.GitHubWriter.
func (r *Runtime) CloseIssue(ctx context.Context, installationID int64, fullName string, number int, comment string) error {
	gh, err := r.github()
	if err != nil {
		return err
	}
	return gh.CloseIssue(ctx, installationID, fullName, number, comment)
}

// CreateCheckRun implements engine.GitHubWriter.
func (r *Runtime) CreateCheckRun(ctx context.Context, installationID int64, fullName string, run githubapp.CheckRun) error {
	gh, err := r.github()
	if err != nil {
		return err
	}
	return gh.CreateCheckRun(ctx, installationID, fullName, run)
}

// DefaultBranch implements fix.GitHub.
func (r *Runtime) DefaultBranch(ctx context.Context, installationID int64, fullName string) (string, string, error) {
	gh, err := r.github()
	if err != nil {
		return "", "", err
	}
	return gh.DefaultBranch(ctx, installationID, fullName)
}

// CreateBranch implements fix.GitHub.
func (r *Runtime) CreateBranch(ctx context.Context, installationID int64, fullName, branch, sha string) error {
	gh, err := r.github()
	if err != nil {
		return err
	}
	return gh.CreateBranch(ctx, installationID, fullName, branch, sha)
}

// FileWithSHA implements fix.GitHub.
func (r *Runtime) FileWithSHA(ctx context.Context, installationID int64, fullName, filePath, ref string) ([]byte, string, error) {
	gh, err := r.github()
	if err != nil {
		return nil, "", err
	}
	return gh.FileWithSHA(ctx, installationID, fullName, filePath, ref)
}

// PutFile implements fix.GitHub.
func (r *Runtime) PutFile(ctx context.Context, installationID int64, fullName, filePath, branch, message string, content []byte, sha string) error {
	gh, err := r.github()
	if err != nil {
		return err
	}
	return gh.PutFile(ctx, installationID, fullName, filePath, branch, message, content, sha)
}

// CreatePull implements fix.GitHub.
func (r *Runtime) CreatePull(ctx context.Context, installationID int64, fullName string, pr githubapp.PullRequest) (string, error) {
	gh, err := r.github()
	if err != nil {
		return "", err
	}
	return gh.CreatePull(ctx, installationID, fullName, pr)
}

// FindPull implements fix.GitHub.
func (r *Runtime) FindPull(ctx context.Context, installationID int64, fullName, branch string) (string, error) {
	gh, err := r.github()
	if err != nil {
		return "", err
	}
	return gh.FindPull(ctx, installationID, fullName, branch)
}
