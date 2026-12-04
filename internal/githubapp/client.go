package githubapp

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"vulnradar/internal/config"
)

// ErrNotFound is returned when a file or repo does not exist (or is not accessible).
var ErrNotFound = errors.New("github: not found")

// Client calls the GitHub REST API as a GitHub App installation.
// It needs only read access: Contents (read) and Metadata (read).
type Client struct {
	appID   string
	key     *rsa.PrivateKey
	http    *http.Client
	baseURL string

	mu     sync.Mutex
	tokens map[int64]cachedToken
}

type cachedToken struct {
	value   string
	expires time.Time
}

// NewClient returns a client for the App with the given private key (PEM).
func NewClient(appID string, pemBytes []byte, httpClient *http.Client) (*Client, error) {
	key, err := parseRSAKey(pemBytes)
	if err != nil {
		return nil, err
	}
	return &Client{appID: appID, key: key, http: httpClient, baseURL: config.GitHubAPIBaseURL, tokens: map[int64]cachedToken{}}, nil
}

func parseRSAKey(pemBytes []byte) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, errors.New("github app private key: no PEM block found")
	}
	if k, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return k, nil
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("github app private key: %w", err)
	}
	k, ok := parsed.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("github app private key is not RSA")
	}
	return k, nil
}

// appJWT builds the short-lived RS256 JWT that authenticates as the App itself.
func (c *Client) appJWT(now time.Time) (string, error) {
	enc := base64.RawURLEncoding
	header := enc.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`))
	claims, err := json.Marshal(map[string]any{
		"iat": now.Add(-config.GitHubJWTClockSkew).Unix(),
		"exp": now.Add(config.GitHubJWTLifetime).Unix(),
		"iss": c.appID,
	})
	if err != nil {
		return "", fmt.Errorf("encode jwt claims: %w", err)
	}
	signingInput := header + "." + enc.EncodeToString(claims)
	digest := sha256.Sum256([]byte(signingInput))
	sig, err := rsa.SignPKCS1v15(rand.Reader, c.key, crypto.SHA256, digest[:])
	if err != nil {
		return "", fmt.Errorf("sign jwt: %w", err)
	}
	return signingInput + "." + enc.EncodeToString(sig), nil
}

// installationToken returns a cached 1-hour installation token, refreshing before expiry.
func (c *Client) installationToken(ctx context.Context, installationID int64) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if t, ok := c.tokens[installationID]; ok && time.Until(t.expires) > config.GitHubTokenRefreshMargin {
		return t.value, nil
	}
	jwt, err := c.appJWT(time.Now())
	if err != nil {
		return "", err
	}
	endpoint := fmt.Sprintf("%s/app/installations/%d/access_tokens", c.baseURL, installationID)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, nil)
	if err != nil {
		return "", fmt.Errorf("build token request: %w", err)
	}
	c.setHeaders(req, "Bearer "+jwt, config.GitHubAcceptJSON)
	resp, err := c.http.Do(req)
	if err != nil {
		return "", fmt.Errorf("request installation token: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		return "", statusError("installation token", resp)
	}
	var body struct {
		Token     string    `json:"token"`
		ExpiresAt time.Time `json:"expires_at"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		return "", fmt.Errorf("decode installation token: %w", err)
	}
	c.tokens[installationID] = cachedToken{value: body.Token, expires: body.ExpiresAt}
	return body.Token, nil
}

func (c *Client) setHeaders(req *http.Request, auth, accept string) {
	req.Header.Set("Authorization", auth)
	req.Header.Set("Accept", accept)
	req.Header.Set(config.HeaderGitHubAPIVersion, config.GitHubAPIVersion)
	req.Header.Set("User-Agent", config.AppName)
}

func statusError(op string, resp *http.Response) error {
	if resp.StatusCode == http.StatusNotFound {
		return fmt.Errorf("%s: %w", op, ErrNotFound)
	}
	msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
	return fmt.Errorf("%s: github returned %d: %s", op, resp.StatusCode, strings.TrimSpace(string(msg)))
}

func (c *Client) get(ctx context.Context, installationID int64, path, accept string) (*http.Response, error) {
	token, err := c.installationToken(ctx, installationID)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+path, nil)
	if err != nil {
		return nil, fmt.Errorf("build request %s: %w", path, err)
	}
	c.setHeaders(req, "token "+token, accept)
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("GET %s: %w", path, err)
	}
	if resp.StatusCode != http.StatusOK {
		defer resp.Body.Close()
		return nil, statusError("GET "+path, resp)
	}
	return resp, nil
}

func refOrDefault(ref string) string {
	if ref == "" {
		return config.GitHubDefaultRef
	}
	return ref
}

// GetFile downloads one file's raw content (a few KB for a lockfile — no clone needed).
func (c *Client) GetFile(ctx context.Context, installationID int64, fullName, filePath, ref string) ([]byte, error) {
	path := fmt.Sprintf("/repos/%s/contents/%s?ref=%s", fullName, filePath, url.QueryEscape(refOrDefault(ref)))
	resp, err := c.get(ctx, installationID, path, config.GitHubAcceptRaw)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, config.MaxTarballBytes))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", filePath, err)
	}
	return data, nil
}

// SourceFiles streams the repo tarball once and keeps only files accepted by keep,
// within size limits. It is only called when an advisory matches the repo.
func (c *Client) SourceFiles(ctx context.Context, installationID int64, fullName, ref string, keep func(string) bool) (map[string][]byte, error) {
	resp, err := c.get(ctx, installationID, fmt.Sprintf("/repos/%s/tarball/%s", fullName, refOrDefault(ref)), config.GitHubAcceptJSON)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	gz, err := gzip.NewReader(io.LimitReader(resp.Body, config.MaxTarballBytes))
	if err != nil {
		return nil, fmt.Errorf("open tarball of %s: %w", fullName, err)
	}
	defer gz.Close()

	files := map[string][]byte{}
	tr := tar.NewReader(gz)
	for len(files) < config.MaxSourceFiles {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("read tarball of %s: %w", fullName, err)
		}
		if hdr.Typeflag != tar.TypeReg || hdr.Size > config.MaxSourceFileBytes {
			continue
		}
		// Strip GitHub's "owner-repo-sha/" top-level directory.
		_, rel, ok := strings.Cut(hdr.Name, "/")
		if !ok || !keep(rel) {
			continue
		}
		content, err := io.ReadAll(tr)
		if err != nil {
			return nil, fmt.Errorf("read %s from tarball: %w", rel, err)
		}
		files[rel] = content
	}
	return files, nil
}

// String implements fmt.Stringer without leaking secrets.
func (c *Client) String() string { return "githubapp.Client(app " + c.appID + ")" }

// AppIDInt validates that the App id is numeric.
func AppIDInt(appID string) (int64, error) {
	id, err := strconv.ParseInt(appID, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("invalid github app id %q: %w", appID, err)
	}
	return id, nil
}

// SetBaseURL points the client at another API root (GitHub Enterprise or tests).
func (c *Client) SetBaseURL(u string) { c.baseURL = strings.TrimRight(u, "/") }
