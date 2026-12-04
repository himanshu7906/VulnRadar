package verdict

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"vulnradar/internal/domain"
)

func sampleInput() Input {
	return Input{
		RepoFullName: "acme/api",
		Advisory:     domain.Advisory{ID: "GHSA-1", Summary: "Prototype pollution in merge"},
		Dependency:   domain.Dependency{Ecosystem: "npm", Name: "lodash", Version: "4.17.15"},
		FixedVersion: "4.17.21",
		Evidence:     []domain.Evidence{{Path: "src/util.js", Line: 1, Snippet: "merge(a, b)"}},
	}
}

// chatServer answers /chat/completions with the given content and finish reason.
func chatServer(t *testing.T, content, finish string, status int, seen *map[string]any) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" || r.Method != http.MethodPost {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		}
		if got := r.Header.Get("Authorization"); got != "Bearer sk-test" {
			t.Errorf("authorization header = %q", got)
		}
		if seen != nil {
			_ = json.NewDecoder(r.Body).Decode(seen)
		}
		if status != http.StatusOK {
			w.WriteHeader(status)
			_, _ = w.Write([]byte(`{"error":{"message":"rate limited"}}`))
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{{"message": map[string]string{"role": "assistant", "content": content}, "finish_reason": finish}},
		})
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestOpenAIJudgeParsesVerdict(t *testing.T) {
	var body map[string]any
	srv := chatServer(t, "```json\n{\"verdict\":\"not_reachable\",\"reason\":\"merge is never called (src/util.js:1)\",\"fix_version\":\"\"}\n```", "stop", http.StatusOK, &body)
	j := NewOpenAIJudge(srv.URL+"/v1", "sk-test", "some-model", srv.Client())
	a, err := j.Assess(context.Background(), sampleInput())
	if err != nil {
		t.Fatal(err)
	}
	if a.Verdict != domain.VerdictNotReachable || a.FixVersion != "4.17.21" {
		t.Fatalf("assessment = %+v", a)
	}
	if body["model"] != "some-model" {
		t.Errorf("model = %v", body["model"])
	}
	msgs, _ := body["messages"].([]any)
	if len(msgs) != 2 || !strings.Contains(msgs[1].(map[string]any)["content"].(string), "src/util.js") {
		t.Errorf("prompt should carry the code evidence: %v", msgs)
	}
}

func TestOpenAIJudgeContentFilterFallsBack(t *testing.T) {
	srv := chatServer(t, "", "content_filter", http.StatusOK, nil)
	a, err := NewOpenAIJudge(srv.URL+"/v1", "sk-test", "m", srv.Client()).Assess(context.Background(), sampleInput())
	if err != nil || a.Verdict != domain.VerdictAffected || !strings.HasPrefix(a.Reason, "The AI declined") {
		t.Fatalf("want heuristic fallback, got %+v %v", a, err)
	}
}

func TestOpenAIJudgeHTTPErrorIsReturned(t *testing.T) {
	srv := chatServer(t, "", "", http.StatusTooManyRequests, nil)
	_, err := NewOpenAIJudge(srv.URL+"/v1", "sk-test", "m", srv.Client()).Assess(context.Background(), sampleInput())
	if err == nil || !strings.Contains(err.Error(), "429") || strings.Contains(err.Error(), "sk-test") {
		t.Fatalf("want a 429 error without the key, got %v", err)
	}
}

func TestOpenAIJudgeSkipsCallWithoutEvidence(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("no AI call expected when nothing imports the package")
	}))
	defer srv.Close()
	in := sampleInput()
	in.Evidence = nil
	a, err := NewOpenAIJudge(srv.URL, "", "m", srv.Client()).Assess(context.Background(), in)
	if err != nil || a.Verdict != domain.VerdictNotReachable {
		t.Fatalf("got %+v %v", a, err)
	}
}
