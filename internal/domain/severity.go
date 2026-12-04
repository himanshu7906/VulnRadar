package domain

import (
	"fmt"
	"strings"
)

// Severity levels, normalized from OSV / GitHub advisory values.
const (
	SeverityCritical = "Critical"
	SeverityHigh     = "High"
	SeverityMedium   = "Medium"
	SeverityLow      = "Low"
	SeverityUnknown  = "Unknown"
)

// SeverityLevels lists severities from worst to least severe.
var SeverityLevels = []string{SeverityCritical, SeverityHigh, SeverityMedium, SeverityLow, SeverityUnknown}

// NormalizeSeverity maps raw values ("CRITICAL", "MODERATE", "medium", "") to a SeverityLevels entry.
func NormalizeSeverity(raw string) string {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "CRITICAL":
		return SeverityCritical
	case "HIGH":
		return SeverityHigh
	case "MODERATE", "MEDIUM":
		return SeverityMedium
	case "LOW":
		return SeverityLow
	}
	return SeverityUnknown
}

// SeverityRank orders severities: higher is worse (Critical 4 … Unknown 0).
func SeverityRank(raw string) int {
	switch NormalizeSeverity(raw) {
	case SeverityCritical:
		return 4
	case SeverityHigh:
		return 3
	case SeverityMedium:
		return 2
	case SeverityLow:
		return 1
	}
	return 0
}

// CodeURL links to the exact line on GitHub, at the analyzed commit when known.
func (f Finding) CodeURL(e Evidence) string {
	ref := f.CommitSHA
	if ref == "" {
		ref = "HEAD"
	}
	return fmt.Sprintf("https://github.com/%s/blob/%s/%s#L%d", f.RepoFullName, ref, e.Path, e.Line)
}
