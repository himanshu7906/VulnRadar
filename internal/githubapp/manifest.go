package githubapp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"

	"vulnradar/internal/config"
)

// ManifestOptions describes the GitHub App the setup wizard creates.
type ManifestOptions struct {
	Name        string
	HomeURL     string // the dashboard
	CallbackURL string // GitHub sends the user back here with a one-time code
	SetupURL    string // GitHub sends the user here after they pick repositories
	WebhookURL  string // optional: only when the server is reachable from the internet
}

// Manifest builds the JSON for GitHub's "create an App from a manifest" flow.
// The App only gets read access to code, which is all VulnRadar needs.
func Manifest(o ManifestOptions) ([]byte, error) {
	m := map[string]any{
		"name":            o.Name,
		"url":             o.HomeURL,
		"redirect_url":    o.CallbackURL,
		"setup_url":       o.SetupURL,
		"setup_on_update": true,
		"public":          false,
		"default_permissions": map[string]string{
			"contents": "read",
			"metadata": "read",
		},
	}
	if o.WebhookURL != "" {
		m["hook_attributes"] = map[string]any{"url": o.WebhookURL, "active": true}
		m["default_events"] = []string{"push"}
	}
	b, err := json.Marshal(m)
	if err != nil {
		return nil, fmt.Errorf("encode app manifest: %w", err)
	}
	return b, nil
}

// AppCredentials are returned by GitHub once, right after the App is created.
type AppCredentials struct {
	ID            int64  `json:"id"`
	Slug          string `json:"slug"`
	HTMLURL       string `json:"html_url"`
	PEM           string `json:"pem"`
	WebhookSecret string `json:"webhook_secret"`
}

var manifestCodePattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,100}$`)

// ErrInvalidManifestCode is returned for a code that GitHub could not have issued.
var ErrInvalidManifestCode = errors.New("github: invalid app manifest code")

// ConvertManifest exchanges the one-time code for the new App's credentials.
func ConvertManifest(ctx context.Context, httpClient *http.Client, apiBaseURL, code string) (AppCredentials, error) {
	if !manifestCodePattern.MatchString(code) {
		return AppCredentials{}, ErrInvalidManifestCode
	}
	endpoint := fmt.Sprintf("%s/app-manifests/%s/conversions", apiBaseURL, url.PathEscape(code))
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, nil)
	if err != nil {
		return AppCredentials{}, fmt.Errorf("build manifest conversion: %w", err)
	}
	req.Header.Set("Accept", config.GitHubAcceptJSON)
	req.Header.Set(config.HeaderGitHubAPIVersion, config.GitHubAPIVersion)
	req.Header.Set("User-Agent", config.AppName)
	resp, err := httpClient.Do(req)
	if err != nil {
		return AppCredentials{}, fmt.Errorf("convert app manifest: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		return AppCredentials{}, statusError("convert app manifest", resp)
	}
	var creds AppCredentials
	if err := json.NewDecoder(resp.Body).Decode(&creds); err != nil {
		return AppCredentials{}, fmt.Errorf("decode app credentials: %w", err)
	}
	if creds.ID == 0 || creds.PEM == "" {
		return AppCredentials{}, errors.New("github: app credentials are incomplete")
	}
	return creds, nil
}

// FileSHA returns the git blob SHA of a file on the default branch, which changes
// whenever the file's content changes. It costs one small API call (no download).
func (c *Client) FileSHA(ctx context.Context, installationID int64, fullName, filePath string) (string, error) {
	path := fmt.Sprintf("/repos/%s/contents/%s?ref=%s", fullName, filePath, config.GitHubDefaultRef)
	resp, err := c.get(ctx, installationID, path, config.GitHubAcceptJSON)
	if err != nil {
		return "", err
	}
	var body struct {
		SHA string `json:"sha"`
	}
	if err := decodeOK(resp, "file metadata "+filePath, &body); err != nil {
		return "", err
	}
	return body.SHA, nil
}
