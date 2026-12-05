// Package schedule runs periodic background work, retrying failures sooner
// than the regular interval so a flaky network does not leave data stale.
package schedule

import (
	"context"
	"time"
)

// Delay returns how long to wait after `failures` consecutive failures:
// the regular interval when the last run succeeded, otherwise minRetry doubling
// each time, never more than the interval.
func Delay(failures int, minRetry, interval time.Duration) time.Duration {
	if failures <= 0 || minRetry >= interval {
		return interval
	}
	d := minRetry
	for i := 1; i < failures; i++ {
		d *= 2
		if d >= interval {
			return interval
		}
	}
	return d
}

// Run calls fn now and then repeatedly until ctx ends, waiting the interval
// after a success and a growing retry delay after a failure.
func Run(ctx context.Context, interval, minRetry time.Duration, fn func() error) {
	failures := 0
	for {
		if err := fn(); err != nil {
			failures++
		} else {
			failures = 0
		}
		t := time.NewTimer(Delay(failures, minRetry, interval))
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
	}
}
