package osv

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"vulnradar/internal/domain"
	"vulnradar/internal/httpx"
)

type memStore struct {
	advisories map[string][]byte
	kv         map[string]string
}

func (m *memStore) UpsertAdvisories(_ context.Context, recs []domain.AdvisoryRecord) error {
	for _, r := range recs {
		m.advisories[r.ID] = r.Raw
	}
	return nil
}
func (m *memStore) GetKV(_ context.Context, k string) (string, error) { return m.kv[k], nil }
func (m *memStore) SetKV(_ context.Context, k, v string) error        { m.kv[k] = v; return nil }

func osvRecord(id, modified string) string {
	return `{"id":"` + id + `","modified":"` + modified + `","affected":[{"package":{"ecosystem":"npm","name":"x"}}]}`
}

func TestSyncFullThenDelta(t *testing.T) {
	var zipBuf bytes.Buffer
	zw := zip.NewWriter(&zipBuf)
	for id, mod := range map[string]string{"GHSA-a": "2026-11-01T00:00:00Z", "GHSA-b": "2026-11-02T00:00:00Z"} {
		w, _ := zw.Create(id + ".json")
		_, _ = w.Write([]byte(osvRecord(id, mod)))
	}
	_ = zw.Close()

	mux := http.NewServeMux()
	mux.HandleFunc("/npm/all.zip", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(zipBuf.Bytes()) })
	mux.HandleFunc("/npm/modified_id.csv", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "2026-11-05T00:00:00Z,GHSA-c\n2026-11-02T00:00:00Z,GHSA-b\n")
	})
	mux.HandleFunc("/npm/GHSA-c.json", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, osvRecord("GHSA-c", "2026-11-05T00:00:00Z"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	store := &memStore{advisories: map[string][]byte{}, kv: map[string]string{}}
	s := &Syncer{Store: store, HTTP: srv.Client(), BaseURL: srv.URL, Ecosystems: []string{"npm"},
		Log: slog.New(slog.NewTextHandler(io.Discard, nil))}

	res, err := s.Sync(context.Background())
	if err != nil || !res.FullImport || len(res.Changed) != 0 || len(store.advisories) != 2 {
		t.Fatalf("full import: %+v %v (stored %d)", res, err, len(store.advisories))
	}
	if store.kv["osv_cursor:npm"] != "2026-11-02T00:00:00Z" {
		t.Fatalf("cursor = %q", store.kv["osv_cursor:npm"])
	}

	res, err = s.Sync(context.Background())
	if err != nil || res.FullImport || len(res.Changed) != 1 || res.Changed[0] != "GHSA-c" {
		t.Fatalf("delta sync: %+v %v", res, err)
	}
	if store.kv["osv_cursor:npm"] != "2026-11-05T00:00:00Z" {
		t.Fatalf("cursor not advanced: %q", store.kv["osv_cursor:npm"])
	}
}

func TestFullImportAbortsStalledDownload(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("PK"))
		w.(http.Flusher).Flush()
		<-r.Context().Done() // then the connection hangs, like a stuck download
	}))
	defer srv.Close()
	store := &memStore{advisories: map[string][]byte{}, kv: map[string]string{}}
	s := &Syncer{Store: store, HTTP: srv.Client(), BaseURL: srv.URL, Ecosystems: []string{"npm"},
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)), StallTimeout: 100 * time.Millisecond}

	done := make(chan error, 1)
	go func() { _, err := s.Sync(context.Background()); done <- err }()
	select {
	case err := <-done:
		if !errors.Is(err, httpx.ErrStalled) {
			t.Fatalf("want a stall error, got %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a stalled download must be aborted")
	}
	if store.kv["osv_cursor:npm"] != "" {
		t.Error("a failed import must not record a cursor")
	}
}
