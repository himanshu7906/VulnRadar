package githubapp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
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

func TestManifestAsksForWriteOnlyWhenAllowed(t *testing.T) {
	raw, err := Manifest(ManifestOptions{Name: "radar", Write: true, WebhookURL: "https://radar.example.com/webhook"})
	if err != nil {
		t.Fatal(err)
	}
	var m struct {
		Perms  map[string]string `json:"default_permissions"`
		Events []string          `json:"default_events"`
	}
	_ = json.Unmarshal(raw, &m)
	for _, p := range []string{"contents", "issues", "checks", "pull_requests"} {
		if m.Perms[p] != "write" {
			t.Errorf("%s: %q", p, m.Perms[p])
		}
	}
	if len(m.Events) != 2 || m.Events[1] != "pull_request" {
		t.Errorf("events: %v", m.Events)
	}
}
