package verdict

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/anthropics/anthropic-sdk-go/v2"
	"github.com/anthropics/anthropic-sdk-go/v2/option"

	"vulnradar/internal/config"
	"vulnradar/internal/domain"
)

const systemPrompt = `You are a security engineer triaging a dependency vulnerability for one repository.
You get the advisory and every code location that imports the vulnerable package.
Decide whether the repository's code actually exercises the vulnerable functionality.

Answer with one JSON object and nothing else:
{"verdict": "affected" | "not_reachable" | "not_affected", "reason": "<2-4 sentences citing file:line>", "fix_version": "<version or empty>"}

- affected: the code uses the vulnerable function/feature, or you cannot rule it out.
- not_reachable: the package is imported but the vulnerable function/feature is clearly not used.
- not_affected: the advisory does not apply to this usage at all.
Be conservative: when unsure, answer affected and say what to check.`

// ClaudeJudge asks Claude for a verdict. Matches with no imports skip the LLM entirely.
type ClaudeJudge struct {
	client   anthropic.Client
	model    string
	fallback Judge
}

// NewClaudeJudge creates a Claude-backed judge.
func NewClaudeJudge(apiKey, model string) *ClaudeJudge {
	return &ClaudeJudge{
		client:   anthropic.NewClient(option.WithAPIKey(apiKey)),
		model:    model,
		fallback: HeuristicJudge{},
	}
}

// Assess implements Judge.
func (j *ClaudeJudge) Assess(ctx context.Context, in Input) (domain.Assessment, error) {
	if len(in.Evidence) == 0 {
		return j.fallback.Assess(ctx, in) // nothing imports it: no need to pay for an LLM call
	}
	params := anthropic.BetaMessageNewParams{
		Model:     j.model,
		MaxTokens: config.LLMMaxTokens,
		System:    []anthropic.BetaTextBlockParam{{Text: systemPrompt}},
		Messages: []anthropic.BetaMessageParam{
			anthropic.NewBetaUserMessage(anthropic.NewBetaTextBlock(buildPrompt(in))),
		},
	}
	if supportsServerFallback(j.model) {
		// If the model declines, a fallback model answers within the same call.
		params.Betas = []anthropic.AnthropicBeta{config.LLMFallbackBeta}
		params.Fallbacks = anthropic.BetaFallbacksParamOfDefault()
	}
	resp, err := j.client.Beta.Messages.New(ctx, params)
	if err != nil {
		var apiErr *anthropic.Error
		if errors.As(err, &apiErr) {
			return domain.Assessment{}, fmt.Errorf("claude verdict for %s: api status %d: %w", in.Advisory.ID, apiErr.StatusCode, err)
		}
		return domain.Assessment{}, fmt.Errorf("claude verdict for %s: %w", in.Advisory.ID, err)
	}
	if resp.StopReason == anthropic.BetaStopReasonRefusal {
		// Models without a server-side fallback (e.g. Haiku 5.5) can decline; use the
		// conservative import-based verdict rather than failing the job.
		return declined(ctx, j.fallback, in)
	}
	var text strings.Builder
	for _, block := range resp.Content {
		if t, ok := block.AsAny().(anthropic.BetaTextBlock); ok {
			text.WriteString(t.Text)
		}
	}
	a, err := ParseAssessment(text.String())
	if err != nil {
		return domain.Assessment{}, fmt.Errorf("claude verdict for %s: %w", in.Advisory.ID, err)
	}
	if a.FixVersion == "" {
		a.FixVersion = in.FixedVersion
	}
	return a, nil
}

func supportsServerFallback(model string) bool {
	return slices.Contains(config.ModelsWithServerFallback, model)
}

func buildPrompt(in Input) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Repository: %s\n", in.RepoFullName)
	fmt.Fprintf(&b, "Package: %s@%s (%s, direct dependency: %t)\n", in.Dependency.Name, in.Dependency.Version, in.Dependency.Ecosystem, in.Dependency.Direct)
	fmt.Fprintf(&b, "Advisory: %s (aliases: %s, severity: %s)\n", in.Advisory.ID, strings.Join(in.Advisory.Aliases, ", "), in.Advisory.Severity)
	fmt.Fprintf(&b, "First fixed version: %s\n\n", in.FixedVersion)
	fmt.Fprintf(&b, "<advisory_summary>\n%s\n</advisory_summary>\n<advisory_details>\n%s\n</advisory_details>\n\n", in.Advisory.Summary, in.Advisory.Details)
	b.WriteString("Code locations importing the package:\n")
	for _, e := range in.Evidence {
		fmt.Fprintf(&b, "<code path=%q line=\"%d\">\n%s\n</code>\n", e.Path, e.Line, e.Snippet)
	}
	return b.String()
}
