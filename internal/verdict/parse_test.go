package verdict

import (
	"context"
	"testing"

	"vulnradar/internal/domain"
)

func TestParseAssessment(t *testing.T) {
	text := "Here is my analysis.\n```json\n{\"verdict\": \"affected\", \"reason\": \"calls merge with user input\", \"fix_version\": \"4.17.21\"}\n```"
	a, err := ParseAssessment(text)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if a.Verdict != domain.VerdictAffected || a.FixVersion != "4.17.21" || a.Reason == "" {
		t.Fatalf("unexpected assessment: %+v", a)
	}
}

func TestParseAssessmentRejectsUnknownVerdict(t *testing.T) {
	if _, err := ParseAssessment(`{"verdict": "maybe", "reason": "x"}`); err == nil {
		t.Fatal("expected error for unknown verdict")
	}
	if _, err := ParseAssessment("no json here"); err == nil {
		t.Fatal("expected error for missing json")
	}
}

func TestHeuristicJudge(t *testing.T) {
	j := HeuristicJudge{}
	in := Input{FixedVersion: "2.0.0"}
	a, err := j.Assess(context.Background(), in)
	if err != nil || a.Verdict != domain.VerdictNotReachable {
		t.Fatalf("no evidence should be not_reachable, got %+v %v", a, err)
	}
	in.Evidence = []domain.Evidence{{Path: "a.js", Line: 1}}
	a, err = j.Assess(context.Background(), in)
	if err != nil || a.Verdict != domain.VerdictAffected || a.FixVersion != "2.0.0" {
		t.Fatalf("evidence should be affected, got %+v %v", a, err)
	}
}
