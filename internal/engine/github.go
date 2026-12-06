package engine

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"vulnradar/internal/config"
	"vulnradar/internal/domain"
	"vulnradar/internal/fix"
	"vulnradar/internal/githubapp"
	"vulnradar/internal/matcher"
	"vulnradar/internal/osv"
)

// GitHubWriter writes results back to GitHub. Implemented by app.Runtime.
type GitHubWriter interface {
	CreateIssue(ctx context.Context, installationID int64, fullName, title, body string) (githubapp.Issue, error)
	CloseIssue(ctx context.Context, installationID int64, fullName string, number int, comment string) error
	CreateCheckRun(ctx context.Context, installationID int64, fullName string, run githubapp.CheckRun) error
}

// FixOpener opens a pull request that upgrades a package. Implemented by fix.Fixer.
type FixOpener interface {
	Open(ctx context.Context, req fix.Request) (string, error)
}

func (e *Engine) features() config.GitHubWrite {
	if e.GitHub == nil || e.Features == nil {
		return config.GitHubWrite{}
	}
	return e.Features()
}

// writeBack opens issues and fix pull requests for real problems and closes the
// issues of problems that are gone. Failures are logged, not returned: email and
// Slack alerts must not stop because GitHub refused a write.
func (e *Engine) writeBack(ctx context.Context, repo domain.Repo, gone []domain.Finding) {
	if e.GitHub == nil {
		return
	}
	for _, f := range gone {
		if f.IssueNumber == 0 {
			continue
		}
		comment := fmt.Sprintf("%s %s is no longer used in this repository, so this is fixed. Closed by VulnRadar.", f.Package, f.Version)
		if err := e.GitHub.CloseIssue(ctx, repo.InstallationID, repo.FullName, f.IssueNumber, comment); err != nil {
			e.warnGitHub("close issue", repo, err)
		}
	}
	want := e.features()
	if !repo.AutoMode || (!want.Issues && !want.FixPRs) {
		return
	}
	findings, err := e.Store.FindingsForRepo(ctx, repo.ID)
	if err != nil {
		e.Log.Warn("read findings for github", "repo", repo.FullName, "err", err)
		return
	}
	if want.Issues {
		e.openIssues(ctx, repo, findings)
	}
	if want.FixPRs && e.Fixer != nil {
		e.openFixes(ctx, repo, findings)
	}
}

func (e *Engine) openIssues(ctx context.Context, repo domain.Repo, findings []domain.Finding) {
	for _, f := range findings {
		if f.Verdict != domain.VerdictAffected || f.IssueNumber != 0 {
			continue
		}
		issue, err := e.GitHub.CreateIssue(ctx, repo.InstallationID, repo.FullName, issueTitle(f), issueBody(f))
		if err != nil {
			e.warnGitHub("open issue", repo, err)
			return // the same error would repeat for every finding
		}
		if err := e.Store.SetFindingIssue(ctx, f, issue.Number); err != nil {
			e.Log.Warn("save issue number", "repo", repo.FullName, "err", err)
		}
	}
}

// fixGroup is one upgrade: a package version in one file, and every advisory it fixes.
type fixGroup struct {
	req      fix.Request
	findings []domain.Finding
}

// openFixes opens one pull request per vulnerable direct dependency, upgrading to
// the highest version any of its advisories needs.
func (e *Engine) openFixes(ctx context.Context, repo domain.Repo, findings []domain.Finding) {
	groups := map[string]*fixGroup{}
	var order []string
	for _, f := range findings {
		if f.Verdict != domain.VerdictAffected || !f.Direct || f.FixVersion == "" || f.FixPRURL != "" || f.Ecosystem == "" {
			continue
		}
		key := f.Ecosystem + "|" + f.Lockfile + "|" + f.Package + "@" + f.Version
		g, ok := groups[key]
		if !ok {
			g = &fixGroup{req: fix.Request{Repo: repo, Ecosystem: f.Ecosystem, Lockfile: f.Lockfile, Package: f.Package, From: f.Version}}
			groups[key] = g
			order = append(order, key)
		}
		if c, err := osv.Compare(f.Ecosystem, f.FixVersion, g.req.To); g.req.To == "" || (err == nil && c > 0) {
			g.req.To = f.FixVersion
		}
		g.req.Advisories = append(g.req.Advisories, f.AdvisoryID)
		g.findings = append(g.findings, f)
	}
	for _, key := range order {
		g := groups[key]
		url, err := e.Fixer.Open(ctx, g.req)
		switch {
		case errors.Is(err, fix.ErrUnsupported), errors.Is(err, fix.ErrNothingToChange):
			e.Log.Debug("no fix pull request", "repo", repo.FullName, "package", g.req.Package, "reason", err)
			continue
		case err != nil:
			e.warnGitHub("open fix pull request", repo, err)
			return
		}
		e.Log.Info("fix pull request opened", "repo", repo.FullName, "package", g.req.Package, "to", g.req.To, "url", url)
		for _, f := range g.findings {
			if err := e.Store.SetFindingFixPR(ctx, f, url); err != nil {
				e.Log.Warn("save fix pull request", "repo", repo.FullName, "err", err)
			}
		}
	}
}

func (e *Engine) warnGitHub(what string, repo domain.Repo, err error) {
	hint := ""
	if errors.Is(err, githubapp.ErrNoPermission) {
		hint = "give the GitHub App the permission on its settings page (see Settings in the dashboard)"
	}
	e.Log.Warn("github: could not "+what, "repo", repo.FullName, "err", err, "hint", hint)
}

func issueTitle(f domain.Finding) string {
	sev := f.Severity
	if sev == "" {
		sev = "Security"
	}
	return fmt.Sprintf("%s: %s %s is vulnerable (%s)", sev, f.Package, f.Version, f.AdvisoryID)
}

func issueBody(f domain.Finding) string {
	var b strings.Builder
	fmt.Fprintf(&b, "**%s**\n\n", f.Summary)
	fmt.Fprintf(&b, "| | |\n|---|---|\n| Package | `%s` %s (%s) |\n| Found in | `%s` |\n", f.Package, f.Version, f.Ecosystem, f.Lockfile)
	if f.FixVersion != "" {
		fmt.Fprintf(&b, "| Fixed in | %s |\n", f.FixVersion)
	}
	fmt.Fprintf(&b, "\n### Why it matters here\n%s\n", f.Reason)
	if len(f.Evidence) > 0 {
		b.WriteString("\n### Where the code uses it\n")
		for _, ev := range f.Evidence {
			fmt.Fprintf(&b, "- [%s:%d](https://github.com/%s/blob/%s/%s#L%d)\n", ev.Path, ev.Line, f.RepoFullName, shaOr(f.CommitSHA), ev.Path, ev.Line)
		}
	}
	if len(f.Sources) > 0 {
		b.WriteString("\n### Sources\n")
		for _, s := range f.Sources {
			fmt.Fprintf(&b, "- %s\n", s)
		}
	}
	b.WriteString("\n_Opened by VulnRadar. It closes this issue when the version is no longer used._\n")
	return b.String()
}

func shaOr(sha string) string {
	if sha == "" {
		return config.GitHubDefaultRef
	}
	return sha
}

// ---- pull request checks ----

// checkPull reports, as a check on the pull request's commit, which vulnerable
// package versions the pull request adds compared with the default branch.
func (e *Engine) checkPull(ctx context.Context, repo domain.Repo, target string) error {
	if !e.features().PRChecks {
		return nil
	}
	ref, err := domain.ParsePullRef(target)
	if err != nil {
		return err
	}
	run := githubapp.CheckRun{HeadSHA: ref.HeadSHA}
	if repo.LastScanAt == nil {
		run.Conclusion, run.Title = "neutral", "Waiting for the first scan"
		run.Summary = "VulnRadar has not scanned the default branch yet, so it cannot tell what this pull request adds."
		return e.publishCheck(ctx, repo, run)
	}
	head, err := e.readDependencies(ctx, repo, ref.HeadSHA)
	if err != nil {
		return err
	}
	base, err := e.Store.DependenciesForRepo(ctx, repo.ID)
	if err != nil {
		return err
	}
	added := addedDependencies(head, base)
	var matches []domain.Match
	if len(added) > 0 {
		advisories, err := e.advisoriesFor(ctx, added)
		if err != nil {
			return err
		}
		matches, _ = matcher.Match(added, advisories)
	}
	run.Conclusion, run.Title, run.Summary = checkResult(len(added), matches)
	return e.publishCheck(ctx, repo, run)
}

func (e *Engine) publishCheck(ctx context.Context, repo domain.Repo, run githubapp.CheckRun) error {
	err := e.GitHub.CreateCheckRun(ctx, repo.InstallationID, repo.FullName, run)
	if errors.Is(err, githubapp.ErrNoPermission) {
		e.warnGitHub("add pull request check", repo, err)
		return nil // retrying cannot help until the permission is granted
	}
	return err
}

// addedDependencies returns head dependencies whose exact version is not on the base branch.
func addedDependencies(head, base []domain.Dependency) []domain.Dependency {
	seen := make(map[string]bool, len(base))
	for _, d := range base {
		seen[d.Ecosystem+"|"+d.Name+"@"+d.Version] = true
	}
	var out []domain.Dependency
	for _, d := range head {
		if !seen[d.Ecosystem+"|"+d.Name+"@"+d.Version] {
			out = append(out, d)
		}
	}
	return out
}

func checkResult(added int, matches []domain.Match) (conclusion, title, summary string) {
	if len(matches) == 0 {
		if added == 0 {
			return "success", "No dependency changes", "This pull request does not add or change any package version."
		}
		return "success", "No known vulnerabilities", fmt.Sprintf("Checked %d new or changed package versions: none has a known vulnerability.", added)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "This pull request adds %d vulnerable package version(s):\n\n| Package | Version | Advisory | Severity | Fixed in |\n|---|---|---|---|---|\n", len(matches))
	for i, m := range matches {
		if i == config.MaxPRCheckFindings {
			fmt.Fprintf(&b, "\n…and %d more.\n", len(matches)-i)
			break
		}
		fixed := m.FixedVersion
		if fixed == "" {
			fixed = "no fix yet"
		}
		fmt.Fprintf(&b, "| `%s` | %s | [%s](%s%s) | %s | %s |\n", m.Dependency.Name, m.Dependency.Version,
			m.Advisory.ID, config.OSVVulnPageURL, m.Advisory.ID, m.Advisory.Severity, fixed)
	}
	return "failure", fmt.Sprintf("Adds %d vulnerable package version(s)", len(matches)), b.String()
}
