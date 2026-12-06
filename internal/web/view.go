package web

import (
	"fmt"
	"html/template"
	"slices"
	"strings"
	"time"

	"golang.org/x/mod/semver"

	"vulnradar/internal/config"
	"vulnradar/internal/domain"
	"vulnradar/internal/notify"
)

// severityCount is one "2 Critical" chip.
type severityCount struct {
	Level string
	N     int
}

// repoCard is one row on the repositories page.
type repoCard struct {
	Repo     domain.Repo
	Busy     bool
	Affected int
	Unused   int
	Counts   []severityCount
}

// packageGroup gathers every advisory of one installed package.
type packageGroup struct {
	Name     string
	Version  string
	Fix      string // lowest version that fixes every listed advisory
	Worst    string
	Findings []domain.Finding
	Places   []domain.Evidence
	First    domain.Finding // used to build code links
}

// flashMessages maps ?msg= codes (set after a form post) to text shown on the page.
var flashMessages = map[string]string{
	"analyzing":    "Analysis started. Results appear here in a few seconds.",
	"analyze-all":  "Analysis started for all repositories.",
	"auto-on":      "Auto mode is on: new vulnerabilities are checked against this repository and emailed to you.",
	"auto-off":     "Auto mode is off: this repository is only analyzed when you click Analyze now.",
	"repos-synced": "Your repository selection is updated. New repositories are being analyzed.",
}

func severityCounts(findings []domain.Finding) []severityCount {
	n := map[string]int{}
	for _, f := range findings {
		n[domain.NormalizeSeverity(f.Severity)]++
	}
	var out []severityCount
	for _, level := range domain.SeverityLevels {
		if n[level] > 0 {
			out = append(out, severityCount{level, n[level]})
		}
	}
	return out
}

func splitByVerdict(findings []domain.Finding) (affected, unused []domain.Finding) {
	for _, f := range findings {
		switch f.Verdict {
		case domain.VerdictAffected:
			affected = append(affected, f)
		case domain.VerdictNotReachable:
			unused = append(unused, f)
		}
	}
	return affected, unused
}

func newRepoCard(r domain.Repo, findings []domain.Finding, busy bool) repoCard {
	affected, unused := splitByVerdict(findings)
	return repoCard{Repo: r, Busy: busy, Affected: len(affected), Unused: len(unused), Counts: severityCounts(affected)}
}

// groupByPackage builds package groups, worst severity first.
func groupByPackage(findings []domain.Finding) []packageGroup {
	index := map[string]int{}
	var groups []packageGroup
	for _, f := range notify.SortBySeverity(findings) {
		key := f.Package + "@" + f.Version
		i, ok := index[key]
		if !ok {
			i = len(groups)
			index[key] = i
			groups = append(groups, packageGroup{
				Name: f.Package, Version: f.Version, Worst: domain.NormalizeSeverity(f.Severity),
				Places: f.Evidence, First: f,
			})
		}
		g := &groups[i]
		g.Findings = append(g.Findings, f)
		g.Fix = higherVersion(g.Fix, f.FixVersion)
	}
	slices.SortStableFunc(groups, func(a, b packageGroup) int {
		if d := domain.SeverityRank(b.Worst) - domain.SeverityRank(a.Worst); d != 0 {
			return d
		}
		return len(b.Findings) - len(a.Findings)
	})
	return groups
}

// higherVersion returns the greater of two versions (semver when possible).
func higherVersion(a, b string) string {
	if a == "" {
		return b
	}
	if b == "" {
		return a
	}
	va, vb := "v"+strings.TrimPrefix(a, "v"), "v"+strings.TrimPrefix(b, "v")
	if semver.IsValid(va) && semver.IsValid(vb) {
		if semver.Compare(vb, va) > 0 {
			return b
		}
		return a
	}
	if b > a {
		return b
	}
	return a
}

// ago renders "just now", "5 min ago", "3 h ago", "2 days ago".
func ago(t *time.Time) string {
	if t == nil || t.IsZero() {
		return ""
	}
	d := time.Since(*t)
	switch {
	case d < time.Minute:
		return "just now"
	case d < time.Hour:
		return fmt.Sprintf("%d min ago", int(d.Minutes()))
	case d < 24*time.Hour:
		return fmt.Sprintf("%d h ago", int(d.Hours()))
	default:
		return fmt.Sprintf("%d days ago", int(d.Hours()/24))
	}
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

var templateFuncs = template.FuncMap{
	"severity":   domain.NormalizeSeverity,
	"sevClass":   func(raw string) string { return "sev-" + strings.ToLower(domain.NormalizeSeverity(raw)) },
	"ago":        ago,
	"plural":     plural,
	"codeURL":    func(f domain.Finding, e domain.Evidence) string { return f.CodeURL(e) },
	"short":      func(sha string) string { return sha[:min(7, len(sha))] },
	"dict":       dict,
	"human":      humanDuration,
	"installCmd": installCommand,
}

// installCommand shows how to upgrade a package with its ecosystem's tool.
func installCommand(f domain.Finding, version string) string {
	switch f.Ecosystem {
	case config.EcosystemPyPI:
		return "pip install \"" + f.Package + ">=" + version + "\""
	case config.EcosystemGo:
		return "go get " + f.Package + "@" + version
	default:
		return "npm install " + f.Package + "@" + version
	}
}

// humanDuration renders 15m as "15 minutes" and 2h as "2 hours".
func humanDuration(d time.Duration) string {
	switch {
	case d >= time.Hour && d%time.Hour == 0:
		return plural(int(d/time.Hour), "hour", "hours")
	case d >= time.Minute && d%time.Minute == 0:
		return plural(int(d/time.Minute), "minute", "minutes")
	}
	return d.String()
}

// dict builds a map from key/value pairs so templates can pass several values to a sub-template.
func dict(pairs ...any) (map[string]any, error) {
	if len(pairs)%2 != 0 {
		return nil, fmt.Errorf("dict needs key/value pairs, got %d values", len(pairs))
	}
	m := make(map[string]any, len(pairs)/2)
	for i := 0; i < len(pairs); i += 2 {
		key, ok := pairs[i].(string)
		if !ok {
			return nil, fmt.Errorf("dict key %v is not a string", pairs[i])
		}
		m[key] = pairs[i+1]
	}
	return m, nil
}
