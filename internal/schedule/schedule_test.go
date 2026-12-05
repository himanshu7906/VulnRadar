package schedule

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestDelay(t *testing.T) {
	min, max := time.Minute, 15*time.Minute
	for _, c := range []struct {
		failures int
		want     time.Duration
	}{{0, max}, {1, time.Minute}, {2, 2 * time.Minute}, {3, 4 * time.Minute}, {4, 8 * time.Minute}, {5, max}, {60, max}} {
		if got := Delay(c.failures, min, max); got != c.want {
			t.Errorf("failures=%d: got %v want %v", c.failures, got, c.want)
		}
	}
}

func TestRunRetriesSoonAfterFailure(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var calls []time.Time
	start := time.Now()
	go Run(ctx, time.Hour, 20*time.Millisecond, func() error {
		calls = append(calls, time.Now())
		if len(calls) < 3 {
			return errors.New("network down")
		}
		cancel()
		return nil
	})
	<-ctx.Done()
	time.Sleep(10 * time.Millisecond)
	if len(calls) != 3 {
		t.Fatalf("want 3 calls (2 failures retried quickly), got %d", len(calls))
	}
	if time.Since(start) > 2*time.Second {
		t.Fatal("failures must be retried long before the regular interval")
	}
}
