// Package githubapp handles GitHub App webhooks and authenticated repo access.
package githubapp

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"

	"vulnradar/internal/config"
)

// Webhook signature errors.
var (
	ErrNoSecret         = errors.New("webhook secret not configured")
	ErrMissingSignature = errors.New("missing webhook signature")
	ErrBadSignature     = errors.New("webhook signature mismatch")
)

// VerifySignature checks GitHub's X-Hub-Signature-256 header in constant time.
func VerifySignature(secret, body []byte, header string) error {
	if len(secret) == 0 {
		return ErrNoSecret
	}
	if !strings.HasPrefix(header, config.GitHubSignaturePrefix) {
		return ErrMissingSignature
	}
	got, err := hex.DecodeString(strings.TrimPrefix(header, config.GitHubSignaturePrefix))
	if err != nil {
		return ErrBadSignature
	}
	mac := hmac.New(sha256.New, secret)
	mac.Write(body)
	if !hmac.Equal(got, mac.Sum(nil)) {
		return ErrBadSignature
	}
	return nil
}

// RepoRef is the repository shape used in installation payloads.
type RepoRef struct {
	ID       int64  `json:"id"`
	FullName string `json:"full_name"`
}

// InstallationRef carries the installation id.
type InstallationRef struct {
	ID int64 `json:"id"`
}

// InstallationEvent is the "installation" webhook payload.
type InstallationEvent struct {
	Action       string          `json:"action"`
	Installation InstallationRef `json:"installation"`
	Repositories []RepoRef       `json:"repositories"`
}

// InstallationReposEvent is the "installation_repositories" webhook payload.
type InstallationReposEvent struct {
	Action              string          `json:"action"`
	Installation        InstallationRef `json:"installation"`
	RepositoriesAdded   []RepoRef       `json:"repositories_added"`
	RepositoriesRemoved []RepoRef       `json:"repositories_removed"`
}

// PushCommit lists files touched by one commit.
type PushCommit struct {
	Added    []string `json:"added"`
	Modified []string `json:"modified"`
	Removed  []string `json:"removed"`
}

// PushEvent is the "push" webhook payload.
type PushEvent struct {
	Ref        string `json:"ref"`
	After      string `json:"after"`
	Repository struct {
		ID            int64  `json:"id"`
		FullName      string `json:"full_name"`
		DefaultBranch string `json:"default_branch"`
	} `json:"repository"`
	Installation InstallationRef `json:"installation"`
	Commits      []PushCommit    `json:"commits"`
}

// PullRequestEvent is the "pull_request" webhook payload.
type PullRequestEvent struct {
	Action      string `json:"action"`
	Number      int    `json:"number"`
	PullRequest struct {
		Head struct {
			SHA string `json:"sha"`
		} `json:"head"`
	} `json:"pull_request"`
	Repository struct {
		ID int64 `json:"id"`
	} `json:"repository"`
}

// NeedsCheck reports whether the event brings a commit that has not been checked.
func (e PullRequestEvent) NeedsCheck() bool {
	switch e.Action {
	case config.ActionOpened, config.ActionSynchronize, config.ActionReopened:
		return e.Number > 0 && e.PullRequest.Head.SHA != ""
	}
	return false
}

// IsDefaultBranch reports whether the push targets the repo's default branch.
func (p PushEvent) IsDefaultBranch() bool {
	return p.Repository.DefaultBranch != "" && p.Ref == config.GitHubBranchRefPrefix+p.Repository.DefaultBranch
}

// LockfileChanged reports whether any commit touched a lockfile.
func (p PushEvent) LockfileChanged(isLockfile func(string) bool) bool {
	for _, c := range p.Commits {
		for _, group := range [][]string{c.Added, c.Modified, c.Removed} {
			for _, f := range group {
				if isLockfile(f) {
					return true
				}
			}
		}
	}
	return false
}
