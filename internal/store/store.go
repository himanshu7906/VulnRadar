// Package store persists repos, dependencies, advisories, findings and jobs in SQLite.
package store

import (
	"context"
	"database/sql"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	_ "modernc.org/sqlite" // pure-Go SQLite driver, no cgo

	"vulnradar/internal/config"
	"vulnradar/internal/domain"
)

//go:embed schema.sql
var schema string

// ErrNotFound is returned when a row does not exist.
var ErrNotFound = errors.New("not found")

// PackageRef identifies a package within an ecosystem.
type PackageRef = domain.PackageRef

// Store wraps the SQLite database.
type Store struct {
	db *sql.DB
}

// Open opens (and migrates) the database at path.
func Open(path string) (*Store, error) {
	db, err := sql.Open(config.SQLiteDriver, "file:"+path+config.SQLiteDSNSuffix)
	if err != nil {
		return nil, fmt.Errorf("open sqlite %s: %w", path, err)
	}
	// A single connection serializes writes, which makes job claiming atomic
	// and avoids SQLITE_BUSY under concurrent workers.
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(schema); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("migrate schema: %w", err)
	}
	for _, c := range []struct{ table, column, definition string }{
		{"repos", "auto_mode", "INTEGER NOT NULL DEFAULT 1"},
		{"findings", "ecosystem", "TEXT NOT NULL DEFAULT ''"},
		{"findings", "direct", "INTEGER NOT NULL DEFAULT 0"},
		{"findings", "lockfile", "TEXT NOT NULL DEFAULT ''"},
		{"findings", "issue_number", "INTEGER NOT NULL DEFAULT 0"},
		{"findings", "fix_pr_url", "TEXT NOT NULL DEFAULT ''"},
	} {
		if err := addColumnIfMissing(db, c.table, c.column, c.definition); err != nil {
			_ = db.Close()
			return nil, err
		}
	}
	return &Store{db: db}, nil
}

// addColumnIfMissing upgrades databases created by older versions.
func addColumnIfMissing(db *sql.DB, table, column, definition string) error {
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM pragma_table_info(?) WHERE name = ?`, table, column).Scan(&n); err != nil {
		return fmt.Errorf("inspect %s.%s: %w", table, column, err)
	}
	if n > 0 {
		return nil
	}
	if _, err := db.Exec(fmt.Sprintf("ALTER TABLE %s ADD COLUMN %s %s", table, column, definition)); err != nil {
		return fmt.Errorf("add column %s.%s: %w", table, column, err)
	}
	return nil
}

// Close closes the database.
func (s *Store) Close() error { return s.db.Close() }

// Ping checks database health.
func (s *Store) Ping(ctx context.Context) error { return s.db.PingContext(ctx) }

func now() string { return formatTime(time.Now()) }

func formatTime(t time.Time) string { return t.UTC().Format(config.TimestampLayout) }

func parseTime(s string) time.Time {
	t, err := time.Parse(config.TimestampLayout, s)
	if err != nil {
		return time.Time{}
	}
	return t
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// placeholders returns "?,?,?" and the args slice for an IN clause.
func placeholders(prefix []any, values []string) (string, []any) {
	args := append([]any{}, prefix...)
	for _, v := range values {
		args = append(args, v)
	}
	return strings.TrimSuffix(strings.Repeat("?,", len(values)), ","), args
}

// ---- repos ----

// UpsertRepo inserts or updates a repo and marks it active.
func (s *Store) UpsertRepo(ctx context.Context, r domain.Repo) error {
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO repos (id, installation_id, full_name, head_sha, active)
		VALUES (?, ?, ?, ?, 1)
		ON CONFLICT(id) DO UPDATE SET
			installation_id = excluded.installation_id,
			full_name       = excluded.full_name,
			head_sha        = CASE WHEN excluded.head_sha = '' THEN repos.head_sha ELSE excluded.head_sha END,
			active          = 1`,
		r.ID, r.InstallationID, r.FullName, r.HeadSHA)
	if err != nil {
		return fmt.Errorf("upsert repo %s: %w", r.FullName, err)
	}
	return nil
}

// DeactivateRepo stops monitoring a repo and drops its dependency inventory.
func (s *Store) DeactivateRepo(ctx context.Context, id int64) error {
	if _, err := s.db.ExecContext(ctx, `UPDATE repos SET active = 0 WHERE id = ?`, id); err != nil {
		return fmt.Errorf("deactivate repo %d: %w", id, err)
	}
	if _, err := s.db.ExecContext(ctx, `DELETE FROM dependencies WHERE repo_id = ?`, id); err != nil {
		return fmt.Errorf("clear dependencies of repo %d: %w", id, err)
	}
	return nil
}

// GetRepo loads one repo.
func (s *Store) GetRepo(ctx context.Context, id int64) (domain.Repo, error) {
	var r domain.Repo
	var lastScan sql.NullString
	var active, auto int
	err := s.db.QueryRowContext(ctx,
		`SELECT id, installation_id, full_name, head_sha, last_scan_at, active, auto_mode FROM repos WHERE id = ?`, id).
		Scan(&r.ID, &r.InstallationID, &r.FullName, &r.HeadSHA, &lastScan, &active, &auto)
	if errors.Is(err, sql.ErrNoRows) {
		return r, fmt.Errorf("repo %d: %w", id, ErrNotFound)
	}
	if err != nil {
		return r, fmt.Errorf("get repo %d: %w", id, err)
	}
	r.Active = active == 1
	r.AutoMode = auto == 1
	if lastScan.Valid {
		t := parseTime(lastScan.String)
		r.LastScanAt = &t
	}
	return r, nil
}

// ListRepos returns all active repos.
func (s *Store) ListRepos(ctx context.Context) ([]domain.Repo, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, installation_id, full_name, head_sha, last_scan_at, auto_mode FROM repos WHERE active = 1 ORDER BY full_name`)
	if err != nil {
		return nil, fmt.Errorf("list repos: %w", err)
	}
	defer rows.Close()
	var out []domain.Repo
	for rows.Next() {
		var r domain.Repo
		var lastScan sql.NullString
		var auto int
		if err := rows.Scan(&r.ID, &r.InstallationID, &r.FullName, &r.HeadSHA, &lastScan, &auto); err != nil {
			return nil, fmt.Errorf("scan repo: %w", err)
		}
		r.Active = true
		r.AutoMode = auto == 1
		if lastScan.Valid {
			t := parseTime(lastScan.String)
			r.LastScanAt = &t
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// SetAutoMode turns automatic monitoring and email alerts on or off for a repo.
func (s *Store) SetAutoMode(ctx context.Context, id int64, on bool) error {
	if _, err := s.db.ExecContext(ctx, `UPDATE repos SET auto_mode = ? WHERE id = ?`, boolInt(on), id); err != nil {
		return fmt.Errorf("set auto mode of repo %d: %w", id, err)
	}
	return nil
}

// ResetHead makes the next scan read the default branch's latest commit.
func (s *Store) ResetHead(ctx context.Context, id int64) error {
	if _, err := s.db.ExecContext(ctx, `UPDATE repos SET head_sha = '' WHERE id = ?`, id); err != nil {
		return fmt.Errorf("reset head of repo %d: %w", id, err)
	}
	return nil
}

// MarkScanned records a completed scan.
func (s *Store) MarkScanned(ctx context.Context, id int64) error {
	if _, err := s.db.ExecContext(ctx, `UPDATE repos SET last_scan_at = ? WHERE id = ?`, now(), id); err != nil {
		return fmt.Errorf("mark repo %d scanned: %w", id, err)
	}
	return nil
}

// ---- dependencies ----

// ReplaceDependencies atomically swaps a repo's dependency inventory.
func (s *Store) ReplaceDependencies(ctx context.Context, repoID int64, deps []domain.Dependency) (err error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin: %w", err)
	}
	defer func() {
		if err != nil {
			_ = tx.Rollback()
		}
	}()
	if _, err = tx.ExecContext(ctx, `DELETE FROM dependencies WHERE repo_id = ?`, repoID); err != nil {
		return fmt.Errorf("clear dependencies: %w", err)
	}
	stmt, err := tx.PrepareContext(ctx, `
		INSERT OR IGNORE INTO dependencies (repo_id, ecosystem, name, version, direct, lockfile)
		VALUES (?, ?, ?, ?, ?, ?)`)
	if err != nil {
		return fmt.Errorf("prepare insert: %w", err)
	}
	defer stmt.Close()
	for _, d := range deps {
		if _, err = stmt.ExecContext(ctx, repoID, d.Ecosystem, d.Name, d.Version, boolInt(d.Direct), d.Lockfile); err != nil {
			return fmt.Errorf("insert dependency %s@%s: %w", d.Name, d.Version, err)
		}
	}
	if err = tx.Commit(); err != nil {
		return fmt.Errorf("commit dependencies: %w", err)
	}
	return nil
}

// DependenciesForRepo returns a repo's dependency inventory.
func (s *Store) DependenciesForRepo(ctx context.Context, repoID int64) ([]domain.Dependency, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT ecosystem, name, version, direct, lockfile FROM dependencies WHERE repo_id = ?`, repoID)
	if err != nil {
		return nil, fmt.Errorf("list dependencies: %w", err)
	}
	defer rows.Close()
	var out []domain.Dependency
	for rows.Next() {
		var d domain.Dependency
		var direct int
		if err := rows.Scan(&d.Ecosystem, &d.Name, &d.Version, &direct, &d.Lockfile); err != nil {
			return nil, fmt.Errorf("scan dependency: %w", err)
		}
		d.Direct = direct == 1
		out = append(out, d)
	}
	return out, rows.Err()
}

// ReposUsingPackages returns active repo ids that depend on any of the named packages.
func (s *Store) ReposUsingPackages(ctx context.Context, ecosystem string, names []string) ([]int64, error) {
	if len(names) == 0 {
		return nil, nil
	}
	in, args := placeholders([]any{ecosystem}, names)
	rows, err := s.db.QueryContext(ctx, `
		SELECT DISTINCT d.repo_id FROM dependencies d JOIN repos r ON r.id = d.repo_id
		WHERE r.active = 1 AND d.ecosystem = ? AND d.name IN (`+in+`)`, args...)
	if err != nil {
		return nil, fmt.Errorf("repos using packages: %w", err)
	}
	defer rows.Close()
	var out []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("scan repo id: %w", err)
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// ---- advisories ----

// UpsertAdvisory stores one advisory. See UpsertAdvisories.
func (s *Store) UpsertAdvisory(ctx context.Context, id string, modified time.Time, raw []byte, pkgs []PackageRef) error {
	return s.UpsertAdvisories(ctx, []domain.AdvisoryRecord{{ID: id, Modified: modified, Raw: raw, Packages: pkgs}})
}

// UpsertAdvisories stores advisories and their package index in one transaction.
func (s *Store) UpsertAdvisories(ctx context.Context, recs []domain.AdvisoryRecord) (err error) {
	if len(recs) == 0 {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin: %w", err)
	}
	defer func() {
		if err != nil {
			_ = tx.Rollback()
		}
	}()
	upsert, err := tx.PrepareContext(ctx, `
		INSERT INTO advisories (id, modified, raw) VALUES (?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET modified = excluded.modified, raw = excluded.raw`)
	if err != nil {
		return fmt.Errorf("prepare advisory upsert: %w", err)
	}
	defer upsert.Close()
	clear, err := tx.PrepareContext(ctx, `DELETE FROM advisory_packages WHERE advisory_id = ?`)
	if err != nil {
		return fmt.Errorf("prepare advisory package clear: %w", err)
	}
	defer clear.Close()
	index, err := tx.PrepareContext(ctx, `INSERT OR IGNORE INTO advisory_packages (advisory_id, ecosystem, name) VALUES (?, ?, ?)`)
	if err != nil {
		return fmt.Errorf("prepare advisory package index: %w", err)
	}
	defer index.Close()
	for _, r := range recs {
		if _, err = upsert.ExecContext(ctx, r.ID, formatTime(r.Modified), r.Raw); err != nil {
			return fmt.Errorf("upsert advisory %s: %w", r.ID, err)
		}
		if _, err = clear.ExecContext(ctx, r.ID); err != nil {
			return fmt.Errorf("clear advisory packages %s: %w", r.ID, err)
		}
		for _, p := range r.Packages {
			if _, err = index.ExecContext(ctx, r.ID, p.Ecosystem, p.Name); err != nil {
				return fmt.Errorf("index advisory package %s: %w", p.Name, err)
			}
		}
	}
	if err = tx.Commit(); err != nil {
		return fmt.Errorf("commit advisories: %w", err)
	}
	return nil
}

// GetAdvisory returns the raw OSV JSON for an advisory.
func (s *Store) GetAdvisory(ctx context.Context, id string) ([]byte, error) {
	var raw []byte
	err := s.db.QueryRowContext(ctx, `SELECT raw FROM advisories WHERE id = ?`, id).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("advisory %s: %w", id, ErrNotFound)
	}
	if err != nil {
		return nil, fmt.Errorf("get advisory %s: %w", id, err)
	}
	return raw, nil
}

// AdvisoryPackages lists the packages an advisory affects.
func (s *Store) AdvisoryPackages(ctx context.Context, id string) ([]PackageRef, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT ecosystem, name FROM advisory_packages WHERE advisory_id = ?`, id)
	if err != nil {
		return nil, fmt.Errorf("advisory packages %s: %w", id, err)
	}
	defer rows.Close()
	var out []PackageRef
	for rows.Next() {
		var p PackageRef
		if err := rows.Scan(&p.Ecosystem, &p.Name); err != nil {
			return nil, fmt.Errorf("scan advisory package: %w", err)
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// AdvisoriesForPackages returns raw OSV records affecting any of the named packages.
func (s *Store) AdvisoriesForPackages(ctx context.Context, ecosystem string, names []string) ([][]byte, error) {
	if len(names) == 0 {
		return nil, nil
	}
	in, args := placeholders([]any{ecosystem}, names)
	rows, err := s.db.QueryContext(ctx, `
		SELECT a.raw FROM advisories a
		WHERE a.id IN (SELECT advisory_id FROM advisory_packages WHERE ecosystem = ? AND name IN (`+in+`))`, args...)
	if err != nil {
		return nil, fmt.Errorf("advisories for packages: %w", err)
	}
	defer rows.Close()
	var out [][]byte
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			return nil, fmt.Errorf("scan advisory: %w", err)
		}
		out = append(out, raw)
	}
	return out, rows.Err()
}

// ---- findings ----

// UpsertFinding stores an assessment and reports whether an alert should be sent
// (verdict is affected and no alert was sent before for this finding).
func (s *Store) UpsertFinding(ctx context.Context, f domain.Finding) (bool, error) {
	evidence, err := json.Marshal(f.Evidence)
	if err != nil {
		return false, fmt.Errorf("encode evidence: %w", err)
	}
	sources, err := json.Marshal(f.Sources)
	if err != nil {
		return false, fmt.Errorf("encode sources: %w", err)
	}
	_, err = s.db.ExecContext(ctx, `
		INSERT INTO findings (repo_id, advisory_id, package, version, summary, severity, verdict, reason,
		                      fix_version, evidence, sources, commit_sha, notified, updated_at,
		                      ecosystem, direct, lockfile)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?)
		ON CONFLICT(repo_id, advisory_id, package, version) DO UPDATE SET
			summary = excluded.summary, severity = excluded.severity, verdict = excluded.verdict,
			reason = excluded.reason, fix_version = excluded.fix_version, evidence = excluded.evidence,
			sources = excluded.sources, commit_sha = excluded.commit_sha, updated_at = excluded.updated_at,
			ecosystem = excluded.ecosystem, direct = excluded.direct, lockfile = excluded.lockfile`,
		f.RepoID, f.AdvisoryID, f.Package, f.Version, f.Summary, f.Severity, string(f.Verdict), f.Reason,
		f.FixVersion, string(evidence), string(sources), f.CommitSHA, now(), f.Ecosystem, boolInt(f.Direct), f.Lockfile)
	if err != nil {
		return false, fmt.Errorf("upsert finding %s in repo %d: %w", f.AdvisoryID, f.RepoID, err)
	}
	var notified int
	err = s.db.QueryRowContext(ctx, `
		SELECT notified FROM findings WHERE repo_id = ? AND advisory_id = ? AND package = ? AND version = ?`,
		f.RepoID, f.AdvisoryID, f.Package, f.Version).Scan(&notified)
	if err != nil {
		return false, fmt.Errorf("read finding notify state: %w", err)
	}
	return f.Verdict == domain.VerdictAffected && notified == 0, nil
}

// MarkNotified records that an alert was sent for a finding.
func (s *Store) MarkNotified(ctx context.Context, f domain.Finding) error {
	_, err := s.db.ExecContext(ctx, `
		UPDATE findings SET notified = 1 WHERE repo_id = ? AND advisory_id = ? AND package = ? AND version = ?`,
		f.RepoID, f.AdvisoryID, f.Package, f.Version)
	if err != nil {
		return fmt.Errorf("mark finding notified: %w", err)
	}
	return nil
}

// SetFindingIssue records the GitHub issue opened for a finding (0 clears it).
func (s *Store) SetFindingIssue(ctx context.Context, f domain.Finding, number int) error {
	_, err := s.db.ExecContext(ctx, `
		UPDATE findings SET issue_number = ? WHERE repo_id = ? AND advisory_id = ? AND package = ? AND version = ?`,
		number, f.RepoID, f.AdvisoryID, f.Package, f.Version)
	if err != nil {
		return fmt.Errorf("save issue of finding %s: %w", f.AdvisoryID, err)
	}
	return nil
}

// SetFindingFixPR records the pull request that upgrades a finding's package.
func (s *Store) SetFindingFixPR(ctx context.Context, f domain.Finding, url string) error {
	_, err := s.db.ExecContext(ctx, `
		UPDATE findings SET fix_pr_url = ? WHERE repo_id = ? AND advisory_id = ? AND package = ? AND version = ?`,
		url, f.RepoID, f.AdvisoryID, f.Package, f.Version)
	if err != nil {
		return fmt.Errorf("save fix pull request of finding %s: %w", f.AdvisoryID, err)
	}
	return nil
}

// PruneFindings deletes the repo's findings for package versions it no longer
// uses (they were upgraded or removed) and returns them, so their GitHub issues
// can be closed.
func (s *Store) PruneFindings(ctx context.Context, repoID int64, deps []domain.Dependency) ([]domain.Finding, error) {
	current, err := s.FindingsForRepo(ctx, repoID)
	if err != nil {
		return nil, err
	}
	inUse := make(map[string]bool, len(deps))
	for _, d := range deps {
		inUse[d.Name+"@"+d.Version] = true
	}
	var gone []domain.Finding
	for _, f := range current {
		if inUse[f.Package+"@"+f.Version] {
			continue
		}
		if _, err := s.db.ExecContext(ctx, `
			DELETE FROM findings WHERE repo_id = ? AND advisory_id = ? AND package = ? AND version = ?`,
			f.RepoID, f.AdvisoryID, f.Package, f.Version); err != nil {
			return nil, fmt.Errorf("delete fixed finding %s: %w", f.AdvisoryID, err)
		}
		gone = append(gone, f)
	}
	return gone, nil
}

// ListFindings returns the newest findings, affected first.
func (s *Store) ListFindings(ctx context.Context, limit int) ([]domain.Finding, error) {
	return s.queryFindings(ctx, "", nil, limit)
}

// FindingsForRepo returns every finding of one repo, affected first.
func (s *Store) FindingsForRepo(ctx context.Context, repoID int64) ([]domain.Finding, error) {
	return s.queryFindings(ctx, "AND f.repo_id = ?", []any{repoID}, -1)
}

// queryFindings runs the shared findings query with an optional extra filter (limit -1 = no limit).
func (s *Store) queryFindings(ctx context.Context, filter string, filterArgs []any, limit int) ([]domain.Finding, error) {
	query := `
		SELECT f.repo_id, r.full_name, f.advisory_id, f.summary, f.severity, f.package, f.version, f.verdict,
		       f.reason, f.fix_version, f.evidence, f.sources, f.commit_sha, f.notified, f.updated_at,
		       f.ecosystem, f.direct, f.lockfile, f.issue_number, f.fix_pr_url
		FROM findings f JOIN repos r ON r.id = f.repo_id
		WHERE r.active = 1 ` + filter + `
		ORDER BY CASE f.verdict WHEN ? THEN 0 ELSE 1 END, f.updated_at DESC
		LIMIT ?`
	args := append(append([]any{}, filterArgs...), string(domain.VerdictAffected), limit)
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("list findings: %w", err)
	}
	defer rows.Close()
	var out []domain.Finding
	for rows.Next() {
		var f domain.Finding
		var verdict, evidence, sources, updated string
		var notified, direct int
		if err := rows.Scan(&f.RepoID, &f.RepoFullName, &f.AdvisoryID, &f.Summary, &f.Severity, &f.Package,
			&f.Version, &verdict, &f.Reason, &f.FixVersion, &evidence, &sources, &f.CommitSHA, &notified, &updated,
			&f.Ecosystem, &direct, &f.Lockfile, &f.IssueNumber, &f.FixPRURL); err != nil {
			return nil, fmt.Errorf("scan finding: %w", err)
		}
		f.Direct = direct == 1
		f.Verdict = domain.Verdict(verdict)
		f.Notified = notified == 1
		f.UpdatedAt = parseTime(updated)
		if err := json.Unmarshal([]byte(evidence), &f.Evidence); err != nil {
			return nil, fmt.Errorf("decode evidence of %s: %w", f.AdvisoryID, err)
		}
		if err := json.Unmarshal([]byte(sources), &f.Sources); err != nil {
			return nil, fmt.Errorf("decode sources of %s: %w", f.AdvisoryID, err)
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

// AdvisoryCount returns how many advisories are stored.
func (s *Store) AdvisoryCount(ctx context.Context) (int, error) {
	var n int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM advisories`).Scan(&n); err != nil {
		return 0, fmt.Errorf("count advisories: %w", err)
	}
	return n, nil
}

// ---- key/value ----

// GetKV returns a stored value, or "" if missing.
func (s *Store) GetKV(ctx context.Context, key string) (string, error) {
	var v string
	err := s.db.QueryRowContext(ctx, `SELECT value FROM kv WHERE key = ?`, key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("get kv %s: %w", key, err)
	}
	return v, nil
}

// SetKV stores a value.
func (s *Store) SetKV(ctx context.Context, key, value string) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO kv (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`, key, value)
	if err != nil {
		return fmt.Errorf("set kv %s: %w", key, err)
	}
	return nil
}

// ---- AI answer cache ----

// GetAIVerdict returns a saved AI answer for key, if any.
func (s *Store) GetAIVerdict(ctx context.Context, key string) (domain.Assessment, bool, error) {
	var raw string
	err := s.db.QueryRowContext(ctx, `SELECT assessment FROM ai_verdicts WHERE key = ?`, key).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return domain.Assessment{}, false, nil
	}
	if err != nil {
		return domain.Assessment{}, false, fmt.Errorf("get ai verdict: %w", err)
	}
	var a domain.Assessment
	if err := json.Unmarshal([]byte(raw), &a); err != nil {
		return domain.Assessment{}, false, fmt.Errorf("decode ai verdict: %w", err)
	}
	return a, true, nil
}

// PutAIVerdict saves an AI answer.
func (s *Store) PutAIVerdict(ctx context.Context, key string, a domain.Assessment) error {
	raw, err := json.Marshal(a)
	if err != nil {
		return fmt.Errorf("encode ai verdict: %w", err)
	}
	_, err = s.db.ExecContext(ctx, `
		INSERT INTO ai_verdicts (key, assessment, created_at) VALUES (?, ?, ?)
		ON CONFLICT(key) DO UPDATE SET assessment = excluded.assessment, created_at = excluded.created_at`,
		key, string(raw), now())
	if err != nil {
		return fmt.Errorf("save ai verdict: %w", err)
	}
	return nil
}

// KVWithPrefix returns every key/value whose key starts with prefix.
func (s *Store) KVWithPrefix(ctx context.Context, prefix string) (map[string]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT key, value FROM kv WHERE substr(key, 1, ?) = ?`, len(prefix), prefix)
	if err != nil {
		return nil, fmt.Errorf("list kv %s*: %w", prefix, err)
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return nil, fmt.Errorf("scan kv: %w", err)
		}
		out[k] = v
	}
	return out, rows.Err()
}
