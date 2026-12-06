package githubapp

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// testClient returns a client whose API is mux; installation 7 always gets a token.
func testClient(t *testing.T, mux *http.ServeMux) *Client {
	t.Helper()
	mux.HandleFunc("POST /app/installations/7/access_tokens", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{"token": "tok", "expires_at": time.Now().Add(time.Hour)})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return &Client{appID: "1", key: key, http: srv.Client(), baseURL: srv.URL, tokens: map[int64]cachedToken{}}
}

func TestTreeListsFilesOnly(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /repos/o/r/git/trees/HEAD", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("recursive") != "1" {
			t.Error("tree must be listed recursively")
		}
		fmt.Fprint(w, `{"truncated":false,"tree":[
			{"path":"apps","type":"tree","sha":"t1"},
			{"path":"apps/web/yarn.lock","type":"blob","sha":"b1"},
			{"path":"package-lock.json","type":"blob","sha":"b2"}]}`)
	})
	c := testClient(t, mux)
	files, err := c.Tree(t.Context(), 7, "o/r", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 2 || files[0].Path != "apps/web/yarn.lock" || files[0].SHA != "b1" {
		t.Fatalf("files: %+v", files)
	}
	if _, err := c.Tree(t.Context(), 7, "o/missing", ""); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing repo should be ErrNotFound, got %v", err)
	}
}

func TestWriteCallsAndErrors(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /repos/o/r/issues", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Title  string   `json:"title"`
			Labels []string `json:"labels"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body.Title != "t" || len(body.Labels) != 1 || body.Labels[0] != "vulnradar" {
			t.Errorf("issue body: %+v", body)
		}
		w.WriteHeader(http.StatusCreated)
		fmt.Fprint(w, `{"number":12,"html_url":"https://github.com/o/r/issues/12"}`)
	})
	mux.HandleFunc("POST /repos/o/locked/issues", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		fmt.Fprint(w, `{"message":"Resource not accessible by integration"}`)
	})
	mux.HandleFunc("POST /repos/o/r/git/refs", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnprocessableEntity)
		fmt.Fprint(w, `{"message":"Reference already exists"}`)
	})
	mux.HandleFunc("GET /repos/o/r/contents/go.mod", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"sha":"b1","encoding":"base64","content":"bW9kdWxl\nIHg="}`)
	})
	c := testClient(t, mux)
	ctx := t.Context()
	if issue, err := c.CreateIssue(ctx, 7, "o/r", "t", "b"); err != nil || issue.Number != 12 {
		t.Fatalf("issue %+v %v", issue, err)
	}
	if _, err := c.CreateIssue(ctx, 7, "o/locked", "t", "b"); !errors.Is(err, ErrNoPermission) {
		t.Fatalf("403 should be ErrNoPermission, got %v", err)
	}
	if err := c.CreateBranch(ctx, 7, "o/r", "vulnradar/fix-x", "abc"); !errors.Is(err, ErrAlreadyExists) {
		t.Fatalf("existing branch: %v", err)
	}
	if data, sha, err := c.FileWithSHA(ctx, 7, "o/r", "go.mod", ""); err != nil || string(data) != "module x" || sha != "b1" {
		t.Fatalf("file %q %q %v", data, sha, err)
	}
}
