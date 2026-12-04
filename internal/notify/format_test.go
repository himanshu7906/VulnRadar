package notify

import (
	"strings"
	"testing"

	"vulnradar/internal/domain"
)

func TestFormatText(t *testing.T) {
	f := domain.Finding{
		RepoFullName: "acme/payments-api", AdvisoryID: "GHSA-1", Summary: "Signature bypass",
		Severity: "CRITICAL", Package: "jsonwebtoken", Version: "8.5.1", Verdict: domain.VerdictAffected,
		Reason: "verify() called without algorithms", FixVersion: "9.0.0",
		Evidence: []domain.Evidence{{Path: "src/auth/verify.ts", Line: 27}},
		Sources:  []string{"https://osv.dev/vulnerability/GHSA-1"},
	}
	text := FormatText(f, "https://radar.example.com")
	for _, want := range []string{"acme/payments-api", "jsonwebtoken@8.5.1", "src/auth/verify.ts:27", "9.0.0", "https://osv.dev/vulnerability/GHSA-1", "CRITICAL"} {
		if !strings.Contains(text, want) {
			t.Errorf("alert text missing %q:\n%s", want, text)
		}
	}
}
