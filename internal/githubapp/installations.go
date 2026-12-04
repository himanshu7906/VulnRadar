package githubapp

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"vulnradar/internal/config"
)

// InstalledRepo is a repository the App can currently access.
type InstalledRepo struct {
	InstallationID int64
	Repo           RepoRef
}

// InstalledRepos lists every repo selected in every installation of the App.
// It lets the service catch up on installs that happened while it was offline.
func (c *Client) InstalledRepos(ctx context.Context) ([]InstalledRepo, error) {
	installs, err := c.installations(ctx)
	if err != nil {
		return nil, err
	}
	var out []InstalledRepo
	for _, id := range installs {
		repos, err := c.installationRepos(ctx, id)
		if err != nil {
			return nil, err
		}
		for _, r := range repos {
			out = append(out, InstalledRepo{InstallationID: id, Repo: r})
		}
	}
	return out, nil
}

func (c *Client) installations(ctx context.Context) ([]int64, error) {
	var ids []int64
	for page := 1; ; page++ {
		jwt, err := c.appJWT(time.Now())
		if err != nil {
			return nil, err
		}
		endpoint := fmt.Sprintf("%s/app/installations?per_page=%d&page=%d", c.baseURL, config.GitHubPageSize, page)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
		if err != nil {
			return nil, fmt.Errorf("build installations request: %w", err)
		}
		c.setHeaders(req, "Bearer "+jwt, config.GitHubAcceptJSON)
		resp, err := c.http.Do(req)
		if err != nil {
			return nil, fmt.Errorf("list installations: %w", err)
		}
		var batch []InstallationRef
		err = decodeOK(resp, "list installations", &batch)
		if err != nil {
			return nil, err
		}
		for _, i := range batch {
			ids = append(ids, i.ID)
		}
		if len(batch) < config.GitHubPageSize {
			return ids, nil
		}
	}
}

func (c *Client) installationRepos(ctx context.Context, installationID int64) ([]RepoRef, error) {
	var repos []RepoRef
	for page := 1; ; page++ {
		resp, err := c.get(ctx, installationID, fmt.Sprintf("/installation/repositories?per_page=%d&page=%d", config.GitHubPageSize, page), config.GitHubAcceptJSON)
		if err != nil {
			return nil, err
		}
		var body struct {
			TotalCount   int       `json:"total_count"`
			Repositories []RepoRef `json:"repositories"`
		}
		if err := decodeOK(resp, "list installation repositories", &body); err != nil {
			return nil, err
		}
		repos = append(repos, body.Repositories...)
		if len(body.Repositories) == 0 || len(repos) >= body.TotalCount {
			return repos, nil
		}
	}
}

// decodeOK checks for 200 and decodes the JSON body, always closing it.
func decodeOK(resp *http.Response, op string, v any) error {
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return statusError(op, resp)
	}
	if err := json.NewDecoder(resp.Body).Decode(v); err != nil {
		return fmt.Errorf("decode %s: %w", op, err)
	}
	return nil
}

// AppURL returns the App's public GitHub page (e.g. https://github.com/apps/my-app),
// whose /installations/new path lets the user pick repositories.
func (c *Client) AppURL(ctx context.Context) (string, error) {
	jwt, err := c.appJWT(time.Now())
	if err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/app", nil)
	if err != nil {
		return "", fmt.Errorf("build app request: %w", err)
	}
	c.setHeaders(req, "Bearer "+jwt, config.GitHubAcceptJSON)
	resp, err := c.http.Do(req)
	if err != nil {
		return "", fmt.Errorf("get app: %w", err)
	}
	var body struct {
		HTMLURL string `json:"html_url"`
	}
	if err := decodeOK(resp, "get app", &body); err != nil {
		return "", err
	}
	return body.HTMLURL, nil
}
