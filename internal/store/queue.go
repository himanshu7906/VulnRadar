package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"vulnradar/internal/domain"
)

// Enqueue adds a job unless an identical one is already queued.
func (s *Store) Enqueue(ctx context.Context, repoID int64, kind domain.JobKind, advisoryID string) error {
	ts := now()
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO jobs (repo_id, kind, advisory_id, status, run_after, created_at)
		SELECT ?, ?, ?, ?, ?, ?
		WHERE NOT EXISTS (
			SELECT 1 FROM jobs WHERE repo_id = ? AND kind = ? AND advisory_id = ? AND status = ?)`,
		repoID, string(kind), advisoryID, string(domain.JobStatusQueued), ts, ts,
		repoID, string(kind), advisoryID, string(domain.JobStatusQueued))
	if err != nil {
		return fmt.Errorf("enqueue %s job for repo %d: %w", kind, repoID, err)
	}
	return nil
}

// Claim atomically takes the oldest runnable job whose repo has no running job.
// It returns nil when nothing is runnable. This gives per-repo ordering with
// cross-repo parallelism.
func (s *Store) Claim(ctx context.Context) (*domain.Job, error) {
	var j domain.Job
	var kind string
	err := s.db.QueryRowContext(ctx, `
		UPDATE jobs SET status = ?, attempts = attempts + 1
		WHERE id = (
			SELECT q.id FROM jobs q
			WHERE q.status = ? AND q.run_after <= ?
			  AND NOT EXISTS (SELECT 1 FROM jobs r WHERE r.repo_id = q.repo_id AND r.status = ?)
			ORDER BY q.id LIMIT 1)
		RETURNING id, repo_id, kind, advisory_id, attempts`,
		string(domain.JobStatusRunning), string(domain.JobStatusQueued), now(), string(domain.JobStatusRunning)).
		Scan(&j.ID, &j.RepoID, &kind, &j.AdvisoryID, &j.Attempts)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("claim job: %w", err)
	}
	j.Kind = domain.JobKind(kind)
	return &j, nil
}

// Complete marks a job done.
func (s *Store) Complete(ctx context.Context, id int64) error {
	if _, err := s.db.ExecContext(ctx, `UPDATE jobs SET status = ? WHERE id = ?`, string(domain.JobStatusDone), id); err != nil {
		return fmt.Errorf("complete job %d: %w", id, err)
	}
	return nil
}

// Fail records an error; the job is retried after backoff*attempts until maxAttempts is reached.
func (s *Store) Fail(ctx context.Context, j domain.Job, reason string, backoff time.Duration, maxAttempts int) error {
	status := domain.JobStatusQueued
	if j.Attempts >= maxAttempts {
		status = domain.JobStatusFailed
	}
	runAfter := formatTime(time.Now().Add(backoff * time.Duration(j.Attempts)))
	_, err := s.db.ExecContext(ctx, `UPDATE jobs SET status = ?, last_error = ?, run_after = ? WHERE id = ?`,
		string(status), reason, runAfter, j.ID)
	if err != nil {
		return fmt.Errorf("fail job %d: %w", j.ID, err)
	}
	return nil
}

// ResetRunning re-queues jobs left running by a crash or restart.
func (s *Store) ResetRunning(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `UPDATE jobs SET status = ? WHERE status = ?`,
		string(domain.JobStatusQueued), string(domain.JobStatusRunning))
	if err != nil {
		return fmt.Errorf("reset running jobs: %w", err)
	}
	return nil
}

// BusyRepos returns the repos that have a queued or running job (an analysis in progress).
func (s *Store) BusyRepos(ctx context.Context) (map[int64]bool, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT DISTINCT repo_id FROM jobs WHERE status IN (?, ?)`,
		string(domain.JobStatusQueued), string(domain.JobStatusRunning))
	if err != nil {
		return nil, fmt.Errorf("list busy repos: %w", err)
	}
	defer rows.Close()
	busy := map[int64]bool{}
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("scan busy repo: %w", err)
		}
		busy[id] = true
	}
	return busy, rows.Err()
}
