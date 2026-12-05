package osv

import (
	"archive/zip"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"time"

	"vulnradar/internal/config"
	"vulnradar/internal/domain"
	"vulnradar/internal/httpx"
)

// AdvisoryStore is the persistence the syncer needs.
type AdvisoryStore interface {
	UpsertAdvisories(ctx context.Context, recs []domain.AdvisoryRecord) error
	GetKV(ctx context.Context, key string) (string, error)
	SetKV(ctx context.Context, key, value string) error
}

// Syncer mirrors OSV advisories into the local store.
// First run downloads the full ecosystem archive; later runs fetch only changed records.
type Syncer struct {
	Store      AdvisoryStore
	HTTP       *http.Client
	BaseURL    string
	Ecosystems []string
	Log        *slog.Logger
	// StallTimeout aborts a download that sends no data this long (default config.DownloadStallTimeout).
	StallTimeout time.Duration
}

// SyncResult reports what one sync pass changed.
type SyncResult struct {
	Changed    []string // advisory ids changed since the previous pass
	FullImport bool     // true when an ecosystem was imported from scratch
}

// Sync runs one sync pass. A full import reports no Changed ids; callers should
// rescan every repo instead, since scans match against all stored advisories.
func (s *Syncer) Sync(ctx context.Context) (SyncResult, error) {
	var res SyncResult
	for _, eco := range s.Ecosystems {
		ids, full, err := s.syncEcosystem(ctx, eco)
		if err != nil {
			return res, fmt.Errorf("sync %s: %w", eco, err)
		}
		res.Changed = append(res.Changed, ids...)
		res.FullImport = res.FullImport || full
	}
	return res, nil
}

func (s *Syncer) syncEcosystem(ctx context.Context, eco string) ([]string, bool, error) {
	cursorKey := config.KVKeyOSVCursorPrefix + eco
	cursor, err := s.Store.GetKV(ctx, cursorKey)
	if err != nil {
		return nil, false, err
	}
	if cursor == "" {
		newest, err := s.fullImport(ctx, eco)
		if err != nil {
			return nil, false, err
		}
		return nil, true, s.Store.SetKV(ctx, cursorKey, newest.Format(time.RFC3339))
	}
	since, err := time.Parse(time.RFC3339, cursor)
	if err != nil {
		return nil, false, fmt.Errorf("bad cursor %q: %w", cursor, err)
	}
	index, err := s.fetch(ctx, fmt.Sprintf("%s/%s/%s", s.BaseURL, eco, config.OSVModifiedIndexName), config.MaxTarballBytes)
	if err != nil {
		return nil, false, err
	}
	ids, newest, err := ParseModifiedIndex(index, since)
	if err != nil {
		return nil, false, err
	}
	var changed []string
	var batch []domain.AdvisoryRecord
	for _, id := range ids {
		raw, err := s.fetch(ctx, fmt.Sprintf("%s/%s/%s.json", s.BaseURL, eco, id), config.MaxAdvisoryBytes)
		if err != nil {
			s.Log.Warn("skip advisory", "id", id, "err", err)
			continue
		}
		rec, err := Compact(raw)
		if err != nil {
			s.Log.Warn("skip advisory", "id", id, "err", err)
			continue
		}
		batch = append(batch, rec)
		changed = append(changed, rec.ID)
	}
	if err := s.Store.UpsertAdvisories(ctx, batch); err != nil {
		return nil, false, err
	}
	s.Log.Info("osv delta sync", "ecosystem", eco, "changed", len(changed))
	return changed, false, s.Store.SetKV(ctx, cursorKey, newest.Format(time.RFC3339))
}

func (s *Syncer) fetch(ctx context.Context, url string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, fmt.Errorf("build request %s: %w", url, err)
	}
	resp, err := s.HTTP.Do(req)
	if err != nil {
		return nil, fmt.Errorf("GET %s: %w", url, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s: status %d", url, resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", url, err)
	}
	return data, nil
}

// fullImport downloads all.zip to a temp file (zip needs random access) and imports every record.
func (s *Syncer) fullImport(ctx context.Context, eco string) (time.Time, error) {
	url := fmt.Sprintf("%s/%s/%s", s.BaseURL, eco, config.OSVAllZipName)
	dlCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	req, err := http.NewRequestWithContext(dlCtx, http.MethodGet, url, nil)
	if err != nil {
		return time.Time{}, fmt.Errorf("build request %s: %w", url, err)
	}
	resp, err := s.HTTP.Do(req)
	if err != nil {
		return time.Time{}, fmt.Errorf("GET %s: %w", url, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return time.Time{}, fmt.Errorf("GET %s: status %d", url, resp.StatusCode)
	}
	tmp, err := os.CreateTemp("", config.AppName+"-osv-*.zip")
	if err != nil {
		return time.Time{}, fmt.Errorf("create temp file: %w", err)
	}
	defer func() {
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
	}()
	stall := s.StallTimeout
	if stall <= 0 {
		stall = config.DownloadStallTimeout
	}
	body := httpx.NewStallReader(resp.Body, stall, cancel)
	defer body.Close()
	body.OnProgress(config.DownloadProgressBytes, func(total int64) {
		s.Log.Info("downloading advisories", "ecosystem", eco, "mb", total>>20)
	})
	s.Log.Info("downloading advisories", "ecosystem", eco, "url", url)
	size, err := io.Copy(tmp, body)
	if err != nil {
		return time.Time{}, fmt.Errorf("download %s: %w", url, err)
	}
	zr, err := zip.NewReader(tmp, size)
	if err != nil {
		return time.Time{}, fmt.Errorf("open %s: %w", url, err)
	}

	var newest time.Time
	imported := 0
	batch := make([]domain.AdvisoryRecord, 0, config.AdvisoryImportBatchSize)
	flush := func() error {
		if err := s.Store.UpsertAdvisories(ctx, batch); err != nil {
			return err
		}
		imported += len(batch)
		batch = batch[:0]
		return nil
	}
	for _, f := range zr.File {
		if err := ctx.Err(); err != nil {
			return newest, err
		}
		raw, err := readZipFile(f)
		if err != nil {
			s.Log.Warn("skip archive entry", "name", f.Name, "err", err)
			continue
		}
		rec, err := Compact(raw)
		if err != nil {
			s.Log.Warn("skip archive entry", "name", f.Name, "err", err)
			continue
		}
		if rec.Modified.After(newest) {
			newest = rec.Modified
		}
		batch = append(batch, rec)
		if len(batch) == config.AdvisoryImportBatchSize {
			if err := flush(); err != nil {
				return newest, err
			}
		}
	}
	if err := flush(); err != nil {
		return newest, err
	}
	s.Log.Info("osv full import", "ecosystem", eco, "advisories", imported)
	return newest, nil
}

func readZipFile(f *zip.File) ([]byte, error) {
	rc, err := f.Open()
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", f.Name, err)
	}
	defer rc.Close()
	data, err := io.ReadAll(io.LimitReader(rc, config.MaxAdvisoryBytes))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", f.Name, err)
	}
	return data, nil
}
