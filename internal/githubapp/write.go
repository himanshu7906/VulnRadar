package githubapp

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"vulnradar/internal/config"
)

// Errors from writing to GitHub.
var (
	// ErrNoPermission means the GitHub App lacks a permission (for example Issues:
	// write). The owner adds it on the App's settings page and accepts it.
	ErrNoPermission = errors.New("github: the app does not have permission for this; add it in the GitHub App settings")
	// ErrAlreadyExists is returned when a branch or similar object exists already.
	ErrAlreadyExists = errors.New("github: already exists")
)

// do sends a JSON request as the installation and decodes the JSON answer into out
// (when out is not nil). Any 2xx status counts as success.
func (c *Client) do(ctx context.Context, installationID int64, method, path string, body, out any) error {
	token, err := c.installationToken(ctx, installationID)
	if err != nil {
		return err
	}
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return fmt.Errorf("encode %s %s: %w", method, path, err)
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, reader)
	if err != nil {
		return fmt.Errorf("build request %s %s: %w", method, path, err)
	}
	c.setHeaders(req, "token "+token, config.GitHubAcceptJSON)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("%s %s: %w", method, path, err)
	}
	defer resp.Body.Close()
	op := method + " " + path
	switch {
	case resp.StatusCode == http.StatusForbidden:
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("%s: %w (%s)", op, ErrNoPermission, strings.TrimSpace(string(msg)))
	case resp.StatusCode == http.StatusUnprocessableEntity:
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		if strings.Contains(strings.ToLower(string(msg)), "already exists") {
			return fmt.Errorf("%s: %w", op, ErrAlreadyExists)
		}
		return fmt.Errorf("%s: github returned 422: %s", op, strings.TrimSpace(string(msg)))
	case resp.StatusCode < 200 || resp.StatusCode > 299:
		return statusError(op, resp)
	}
	if out == nil {
		return nil
	}
	if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
		return fmt.Errorf("decode %s: %w", op, err)
	}
	return nil
}

// ---- issues ----

// Issue is a created GitHub issue.
type Issue struct {
	Number  int    `json:"number"`
	HTMLURL string `json:"html_url"`
}

// CreateIssue opens an issue with the VulnRadar label.
func (c *Client) CreateIssue(ctx context.Context, installationID int64, fullName, title, body string) (Issue, error) {
	var out Issue
	err := c.do(ctx, installationID, http.MethodPost, "/repos/"+fullName+"/issues",
		map[string]any{"title": title, "body": body, "labels": []string{config.IssueLabel}}, &out)
	return out, err
}

// CloseIssue comments on an issue and closes it as completed.
func (c *Client) CloseIssue(ctx context.Context, installationID int64, fullName string, number int, comment string) error {
	path := fmt.Sprintf("/repos/%s/issues/%d", fullName, number)
	if comment != "" {
		if err := c.do(ctx, installationID, http.MethodPost, path+"/comments", map[string]string{"body": comment}, nil); err != nil {
			return err
		}
	}
	return c.do(ctx, installationID, http.MethodPatch, path, map[string]string{"state": "closed", "state_reason": "completed"}, nil)
}

// ---- pull requests and checks ----

// OpenPull is an open pull request.
type OpenPull struct {
	Number  int
	HeadSHA string
}

// OpenPulls lists open pull requests (newest first, at most one page).
func (c *Client) OpenPulls(ctx context.Context, installationID int64, fullName string) ([]OpenPull, error) {
	var body []struct {
		Number int `json:"number"`
		Head   struct {
			SHA string `json:"sha"`
		} `json:"head"`
	}
	path := fmt.Sprintf("/repos/%s/pulls?state=open&per_page=%d", fullName, config.GitHubPageSize)
	if err := c.do(ctx, installationID, http.MethodGet, path, nil, &body); err != nil {
		return nil, err
	}
	out := make([]OpenPull, len(body))
	for i, p := range body {
		out[i] = OpenPull{Number: p.Number, HeadSHA: p.Head.SHA}
	}
	return out, nil
}

// CheckRun is a finished check shown on a commit.
type CheckRun struct {
	HeadSHA    string
	Conclusion string // "success", "failure" or "neutral"
	Title      string
	Summary    string // Markdown
}

// CreateCheckRun publishes a completed check on a commit.
func (c *Client) CreateCheckRun(ctx context.Context, installationID int64, fullName string, run CheckRun) error {
	return c.do(ctx, installationID, http.MethodPost, "/repos/"+fullName+"/check-runs", map[string]any{
		"name":       config.CheckRunName,
		"head_sha":   run.HeadSHA,
		"status":     "completed",
		"conclusion": run.Conclusion,
		"output":     map[string]string{"title": run.Title, "summary": run.Summary},
	}, nil)
}

// ---- branches, files and fix pull requests ----

// DefaultBranch returns the repo's default branch and the commit it points to.
func (c *Client) DefaultBranch(ctx context.Context, installationID int64, fullName string) (string, string, error) {
	var repo struct {
		DefaultBranch string `json:"default_branch"`
	}
	if err := c.do(ctx, installationID, http.MethodGet, "/repos/"+fullName, nil, &repo); err != nil {
		return "", "", err
	}
	var ref struct {
		Object struct {
			SHA string `json:"sha"`
		} `json:"object"`
	}
	path := fmt.Sprintf("/repos/%s/git/ref/heads/%s", fullName, url.PathEscape(repo.DefaultBranch))
	if err := c.do(ctx, installationID, http.MethodGet, path, nil, &ref); err != nil {
		return "", "", err
	}
	return repo.DefaultBranch, ref.Object.SHA, nil
}

// CreateBranch creates a branch at a commit. It returns ErrAlreadyExists when the branch exists.
func (c *Client) CreateBranch(ctx context.Context, installationID int64, fullName, branch, sha string) error {
	return c.do(ctx, installationID, http.MethodPost, "/repos/"+fullName+"/git/refs",
		map[string]string{"ref": config.GitHubBranchRefPrefix + branch, "sha": sha}, nil)
}

// FileWithSHA downloads a file and its blob SHA (needed to update it).
func (c *Client) FileWithSHA(ctx context.Context, installationID int64, fullName, filePath, ref string) ([]byte, string, error) {
	var body struct {
		SHA      string `json:"sha"`
		Content  string `json:"content"`
		Encoding string `json:"encoding"`
	}
	path := fmt.Sprintf("/repos/%s/contents/%s?ref=%s", fullName, filePath, url.QueryEscape(refOrDefault(ref)))
	if err := c.do(ctx, installationID, http.MethodGet, path, nil, &body); err != nil {
		return nil, "", err
	}
	if body.Encoding != "base64" {
		return nil, "", fmt.Errorf("%s: unexpected encoding %q (file too large?)", filePath, body.Encoding)
	}
	data, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(body.Content, "\n", ""))
	if err != nil {
		return nil, "", fmt.Errorf("decode %s: %w", filePath, err)
	}
	return data, body.SHA, nil
}

// PutFile commits new content for a file on a branch. sha is the current blob SHA.
func (c *Client) PutFile(ctx context.Context, installationID int64, fullName, filePath, branch, message string, content []byte, sha string) error {
	return c.do(ctx, installationID, http.MethodPut, fmt.Sprintf("/repos/%s/contents/%s", fullName, filePath), map[string]string{
		"message": message,
		"content": base64.StdEncoding.EncodeToString(content),
		"sha":     sha,
		"branch":  branch,
	}, nil)
}

// PullRequest describes a pull request to open.
type PullRequest struct {
	Title, Body, Head, Base string
	Draft                   bool
}

// CreatePull opens a pull request and returns its web address.
func (c *Client) CreatePull(ctx context.Context, installationID int64, fullName string, pr PullRequest) (string, error) {
	var out struct {
		HTMLURL string `json:"html_url"`
	}
	err := c.do(ctx, installationID, http.MethodPost, "/repos/"+fullName+"/pulls", map[string]any{
		"title": pr.Title, "body": pr.Body, "head": pr.Head, "base": pr.Base, "draft": pr.Draft,
	}, &out)
	return out.HTMLURL, err
}

// FindPull returns the web address of a pull request (any state) from branch, or "".
func (c *Client) FindPull(ctx context.Context, installationID int64, fullName, branch string) (string, error) {
	owner, _, _ := strings.Cut(fullName, "/")
	var out []struct {
		HTMLURL string `json:"html_url"`
	}
	path := fmt.Sprintf("/repos/%s/pulls?state=all&head=%s", fullName, url.QueryEscape(owner+":"+branch))
	if err := c.do(ctx, installationID, http.MethodGet, path, nil, &out); err != nil {
		return "", err
	}
	if len(out) == 0 {
		return "", nil
	}
	return out[0].HTMLURL, nil
}
