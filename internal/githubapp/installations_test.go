package githubapp

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestInstalledRepos(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /app/installations", func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
			t.Errorf("installations listed without app JWT")
		}
		fmt.Fprint(w, `[{"id":7}]`)
	})
	mux.HandleFunc("POST /app/installations/7/access_tokens", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusCreated)
		json.NewEncoder(w).Encode(map[string]any{"token": "tok", "expires_at": time.Now().Add(time.Hour)})
	})
	mux.HandleFunc("GET /installation/repositories", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "token tok" {
			t.Errorf("repos listed without installation token")
		}
		if r.URL.Query().Get("page") == "2" {
			fmt.Fprint(w, `{"total_count":2,"repositories":[{"id":2,"full_name":"o/b"}]}`)
			return
		}
		fmt.Fprint(w, `{"total_count":2,"repositories":[{"id":1,"full_name":"o/a"}]}`)
	})
	mux.HandleFunc("GET /app", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"html_url":"https://github.com/apps/radar"}`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	c := &Client{appID: "1", key: key, http: srv.Client(), baseURL: srv.URL, tokens: map[int64]cachedToken{}}

	got, err := c.InstalledRepos(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	want := []InstalledRepo{{InstallationID: 7, Repo: RepoRef{ID: 1, FullName: "o/a"}}, {InstallationID: 7, Repo: RepoRef{ID: 2, FullName: "o/b"}}}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("got %v, want %v", got, want)
	}

	if u, err := c.AppURL(t.Context()); err != nil || u != "https://github.com/apps/radar" {
		t.Fatalf("app url: %q %v", u, err)
	}
}
