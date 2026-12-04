package githubapp

import (
	"context"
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

func TestManifestWebhookOnlyWhenPublic(t *testing.T) {
	raw, err := Manifest(ManifestOptions{Name: "radar", HomeURL: "http://localhost:8080", CallbackURL: "http://localhost:8080/cb", SetupURL: "http://localhost:8080/done"})
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	if _, ok := m["hook_attributes"]; ok {
		t.Error("no webhook expected without a public URL")
	}
	perms := m["default_permissions"].(map[string]any)
	if perms["contents"] != "read" || perms["metadata"] != "read" || len(perms) != 2 {
		t.Errorf("app must only read code: %v", perms)
	}

	raw, _ = Manifest(ManifestOptions{Name: "radar", WebhookURL: "https://radar.example.com/webhook"})
	_ = json.Unmarshal(raw, &m)
	if hook, ok := m["hook_attributes"].(map[string]any); !ok || hook["url"] != "https://radar.example.com/webhook" {
		t.Errorf("webhook missing: %v", m["hook_attributes"])
	}
}

func TestConvertManifest(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/app-manifests/abc123/conversions" {
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
		}
		w.WriteHeader(http.StatusCreated)
		fmt.Fprint(w, `{"id":99,"slug":"radar","html_url":"https://github.com/apps/radar","pem":"KEY","webhook_secret":"s"}`)
	}))
	defer srv.Close()
	creds, err := ConvertManifest(context.Background(), srv.Client(), srv.URL, "abc123")
	if err != nil || creds.ID != 99 || creds.PEM != "KEY" || creds.HTMLURL != "https://github.com/apps/radar" {
		t.Fatalf("got %+v %v", creds, err)
	}
	if _, err := ConvertManifest(context.Background(), srv.Client(), srv.URL, "../evil"); !errors.Is(err, ErrInvalidManifestCode) {
		t.Fatalf("bad code should be rejected before any request, got %v", err)
	}
}

func TestFileSHA(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /app/installations/7/access_tokens", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{"token": "tok", "expires_at": time.Now().Add(time.Hour)})
	})
	mux.HandleFunc("GET /repos/o/r/contents/package-lock.json", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"sha":"blob1"}`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	c := &Client{appID: "1", key: key, http: srv.Client(), baseURL: srv.URL, tokens: map[int64]cachedToken{}}
	if sha, err := c.FileSHA(t.Context(), 7, "o/r", "package-lock.json"); err != nil || sha != "blob1" {
		t.Fatalf("sha %q %v", sha, err)
	}
	if _, err := c.FileSHA(t.Context(), 7, "o/r", "npm-shrinkwrap.json"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing file should be ErrNotFound, got %v", err)
	}
}
