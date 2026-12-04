package verdict

import (
	"context"
	"errors"
	"testing"
	"time"

	"vulnradar/internal/domain"
)

type countingJudge struct {
	calls int
	err   error
}

func (c *countingJudge) Assess(_ context.Context, in Input) (domain.Assessment, error) {
	c.calls++
	if c.err != nil {
		return domain.Assessment{}, c.err
	}
	return domain.Assessment{Verdict: domain.VerdictNotReachable, Reason: "merge() not called", FixVersion: in.FixedVersion}, nil
}

type memCache map[string]domain.Assessment

func (m memCache) GetAIVerdict(_ context.Context, key string) (domain.Assessment, bool, error) {
	a, ok := m[key]
	return a, ok, nil
}

func (m memCache) PutAIVerdict(_ context.Context, key string, a domain.Assessment) error {
	m[key] = a
	return nil
}

func TestCachedJudgeReusesAnswers(t *testing.T) {
	ctx := context.Background()
	inner := &countingJudge{}
	j := NewCachedJudge(inner, memCache{}, "openai · m")

	in := sampleInput()
	in.Advisory.Modified = time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	first, err := j.Assess(ctx, in)
	if err != nil {
		t.Fatal(err)
	}
	second, err := j.Assess(ctx, in)
	if err != nil || inner.calls != 1 || second != first {
		t.Fatalf("same question should reuse the answer: calls=%d %+v %v", inner.calls, second, err)
	}

	changes := []func(*Input){
		func(i *Input) {
			i.Evidence = []domain.Evidence{{Path: "src/util.js", Line: 1, Snippet: "merge(a, evil)"}}
		}, // code changed
		func(i *Input) { i.Advisory.Modified = i.Advisory.Modified.Add(time.Hour) }, // advisory updated
		func(i *Input) { i.Dependency.Version = "4.17.16" },                         // package upgraded
	}
	for n, change := range changes {
		changed := in
		change(&changed)
		if _, err := j.Assess(ctx, changed); err != nil {
			t.Fatal(err)
		}
		if inner.calls != n+2 {
			t.Fatalf("change %d should ask the AI again, calls=%d", n, inner.calls)
		}
	}

	// A different AI model gets its own answers.
	other := NewCachedJudge(inner, j.cache, "gemini · x")
	if _, err := other.Assess(ctx, in); err != nil || inner.calls != len(changes)+2 {
		t.Fatalf("other model should ask again, calls=%d %v", inner.calls, err)
	}
}

func TestCachedJudgeDoesNotCacheErrors(t *testing.T) {
	ctx := context.Background()
	inner := &countingJudge{err: errors.New("429 rate limited")}
	j := NewCachedJudge(inner, memCache{}, "m")
	if _, err := j.Assess(ctx, sampleInput()); err == nil {
		t.Fatal("want error")
	}
	inner.err = nil
	if _, err := j.Assess(ctx, sampleInput()); err != nil || inner.calls != 2 {
		t.Fatalf("after an error the AI must be asked again, calls=%d %v", inner.calls, err)
	}
}

func TestCachedJudgeSkipsCacheWithoutEvidence(t *testing.T) {
	cache := memCache{}
	in := sampleInput()
	in.Evidence = nil
	if _, err := NewCachedJudge(&countingJudge{}, cache, "m").Assess(context.Background(), in); err != nil {
		t.Fatal(err)
	}
	if len(cache) != 0 {
		t.Fatal("answers that need no AI should not be stored")
	}
}
