package githubapp

import (
	"context"
	"fmt"
	"net/url"

	"vulnradar/internal/config"
	"vulnradar/internal/domain"
)

// treeBlob is GitHub's name for a file in a git tree.
const treeBlob = "blob"

// Tree lists every file of the repo at ref, with its blob SHA, in one API call.
// The blob SHA changes whenever the file's content changes, so it doubles as a
// cheap fingerprint. Very large repos may be cut short by GitHub (truncated).
func (c *Client) Tree(ctx context.Context, installationID int64, fullName, ref string) ([]domain.FileEntry, error) {
	path := fmt.Sprintf("/repos/%s/git/trees/%s?recursive=1", fullName, url.PathEscape(refOrDefault(ref)))
	resp, err := c.get(ctx, installationID, path, config.GitHubAcceptJSON)
	if err != nil {
		return nil, err
	}
	var body struct {
		Truncated bool `json:"truncated"`
		Tree      []struct {
			Path string `json:"path"`
			Type string `json:"type"`
			SHA  string `json:"sha"`
		} `json:"tree"`
	}
	if err := decodeOK(resp, "file list of "+fullName, &body); err != nil {
		return nil, err
	}
	out := make([]domain.FileEntry, 0, len(body.Tree))
	for _, e := range body.Tree {
		if e.Type == treeBlob {
			out = append(out, domain.FileEntry{Path: e.Path, SHA: e.SHA})
		}
	}
	return out, nil
}
