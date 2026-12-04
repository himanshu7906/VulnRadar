package engine

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"vulnradar/internal/domain"
)

// Queue is the job queue the worker pool consumes.
type Queue interface {
	Claim(ctx context.Context) (*domain.Job, error)
	Complete(ctx context.Context, id int64) error
	Fail(ctx context.Context, j domain.Job, reason string, backoff time.Duration, maxAttempts int) error
}

// Handler processes one job.
type Handler func(ctx context.Context, job domain.Job) error

// PoolConfig tunes the worker pool.
type PoolConfig struct {
	Workers      int
	PollInterval time.Duration
	JobTimeout   time.Duration
	RetryBackoff time.Duration
	MaxAttempts  int
}

// RunWorkers starts N goroutines that process jobs until ctx is cancelled.
// The queue guarantees at most one running job per repo, so repos never block each other
// and one repo's jobs never race.
func RunWorkers(ctx context.Context, q Queue, handle Handler, cfg PoolConfig, log *slog.Logger) {
	var wg sync.WaitGroup
	for i := range cfg.Workers {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			runWorker(ctx, worker, q, handle, cfg, log)
		}(i)
	}
	wg.Wait()
}

func runWorker(ctx context.Context, worker int, q Queue, handle Handler, cfg PoolConfig, log *slog.Logger) {
	ticker := time.NewTicker(cfg.PollInterval)
	defer ticker.Stop()
	for {
		job, err := q.Claim(ctx)
		if err != nil {
			log.Error("claim job", "worker", worker, "err", err)
		}
		if job == nil {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				continue
			}
		}
		runJob(ctx, worker, *job, q, handle, cfg, log)
	}
}

func runJob(ctx context.Context, worker int, job domain.Job, q Queue, handle Handler, cfg PoolConfig, log *slog.Logger) {
	jobCtx, cancel := context.WithTimeout(ctx, cfg.JobTimeout)
	defer cancel()
	start := time.Now()
	err := handle(jobCtx, job)
	// Use a fresh context so the result is recorded even during shutdown.
	recordCtx, recordCancel := context.WithTimeout(context.WithoutCancel(ctx), cfg.PollInterval*5)
	defer recordCancel()
	if err != nil {
		log.Error("job failed", "worker", worker, "job", job.ID, "repo", job.RepoID, "kind", job.Kind, "attempt", job.Attempts, "err", err)
		if ferr := q.Fail(recordCtx, job, err.Error(), cfg.RetryBackoff, cfg.MaxAttempts); ferr != nil {
			log.Error("record job failure", "job", job.ID, "err", ferr)
		}
		return
	}
	if cerr := q.Complete(recordCtx, job.ID); cerr != nil {
		log.Error("record job completion", "job", job.ID, "err", cerr)
		return
	}
	log.Debug("job done", "worker", worker, "job", job.ID, "kind", job.Kind, "took", time.Since(start))
}
