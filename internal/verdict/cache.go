package verdict

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"

	"vulnradar/internal/domain"
)

// promptVersion is part of every cache key: bump it when systemPrompt or buildPrompt
// changes so old answers are not reused for a different question.
const promptVersion = 1

// Cache stores AI answers. Implemented by store.Store.
type Cache interface {
	GetAIVerdict(ctx context.Context, key string) (domain.Assessment, bool, error)
	PutAIVerdict(ctx context.Context, key string, a domain.Assessment) error
}

// CachedJudge saves each AI answer and reuses it while nothing the AI saw has changed:
// same model, same advisory version, same package version and same code.
// Re-analyses then cost no AI calls; a code change, advisory update or upgrade asks again.
type CachedJudge struct {
	inner Judge
	cache Cache
	model string // e.g. "openai · gpt-x": answers are kept per model
}

// NewCachedJudge wraps inner with a cache.
func NewCachedJudge(inner Judge, cache Cache, model string) *CachedJudge {
	return &CachedJudge{inner: inner, cache: cache, model: model}
}

// Assess implements Judge.
func (j *CachedJudge) Assess(ctx context.Context, in Input) (domain.Assessment, error) {
	if len(in.Evidence) == 0 {
		return j.inner.Assess(ctx, in) // answered without AI, nothing to save
	}
	key, err := j.key(in)
	if err != nil {
		return j.inner.Assess(ctx, in) // cannot build a key: still answer, just uncached
	}
	if a, ok, err := j.cache.GetAIVerdict(ctx, key); err != nil {
		return domain.Assessment{}, err
	} else if ok {
		return a, nil
	}
	a, err := j.inner.Assess(ctx, in)
	if err != nil {
		return domain.Assessment{}, err // errors (rate limits, outages) are retried, never saved
	}
	if err := j.cache.PutAIVerdict(ctx, key, a); err != nil {
		return domain.Assessment{}, err
	}
	return a, nil
}

// key hashes everything that can change the AI's answer.
func (j *CachedJudge) key(in Input) (string, error) {
	raw, err := json.Marshal(struct {
		Prompt     int
		Model      string
		Repo       string
		AdvisoryID string
		Modified   time.Time
		Ecosystem  string
		Package    string
		Version    string
		Direct     bool
		Fixed      string
		Evidence   []domain.Evidence
	}{
		promptVersion, j.model, in.RepoFullName, in.Advisory.ID, in.Advisory.Modified,
		in.Dependency.Ecosystem, in.Dependency.Name, in.Dependency.Version, in.Dependency.Direct,
		in.FixedVersion, in.Evidence,
	})
	if err != nil {
		return "", fmt.Errorf("build ai cache key: %w", err)
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}
