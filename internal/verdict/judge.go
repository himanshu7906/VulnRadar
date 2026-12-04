// Package verdict decides whether a matched advisory actually affects the code.
package verdict

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"vulnradar/internal/domain"
)

// ErrNoJSON is returned when a model response contains no JSON object.
var ErrNoJSON = errors.New("no json object in response")

// Input is everything a Judge needs to decide.
type Input struct {
	RepoFullName string
	Advisory     domain.Advisory
	Dependency   domain.Dependency
	FixedVersion string
	Evidence     []domain.Evidence // files importing the package; empty means not imported
}

// Judge produces an Assessment for a match.
type Judge interface {
	Assess(ctx context.Context, in Input) (domain.Assessment, error)
}

// HeuristicJudge needs no LLM: imported => affected, not imported => not reachable.
type HeuristicJudge struct{}

// Assess implements Judge.
func (HeuristicJudge) Assess(_ context.Context, in Input) (domain.Assessment, error) {
	if len(in.Evidence) == 0 {
		return domain.Assessment{
			Verdict:    domain.VerdictNotReachable,
			Reason:     "The vulnerable version is installed, but no application source file imports this package (likely a transitive dependency).",
			FixVersion: in.FixedVersion,
		}, nil
	}
	return domain.Assessment{
		Verdict:    domain.VerdictAffected,
		Reason:     fmt.Sprintf("The package is imported in %d place(s). Whether the vulnerable function is actually used was not checked (AI review is off).", len(in.Evidence)),
		FixVersion: in.FixedVersion,
	}, nil
}

// declined is used when the AI refuses to answer: the conservative import-based verdict
// is returned (instead of failing and retrying the job), with a note in the reason.
func declined(ctx context.Context, fallback Judge, in Input) (domain.Assessment, error) {
	a, err := fallback.Assess(ctx, in)
	a.Reason = "The AI declined to assess this advisory, so the import-based rule was used. " + a.Reason
	return a, err
}

// ParseAssessment extracts and validates the JSON verdict from model text.
func ParseAssessment(text string) (domain.Assessment, error) {
	start := strings.Index(text, "{")
	end := strings.LastIndex(text, "}")
	if start < 0 || end <= start {
		return domain.Assessment{}, ErrNoJSON
	}
	var a domain.Assessment
	if err := json.Unmarshal([]byte(text[start:end+1]), &a); err != nil {
		return domain.Assessment{}, fmt.Errorf("decode verdict json: %w", err)
	}
	if !a.Verdict.Valid() {
		return domain.Assessment{}, fmt.Errorf("unknown verdict %q", a.Verdict)
	}
	return a, nil
}
