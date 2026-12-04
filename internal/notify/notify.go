// Package notify sends alerts about new problems found in a repo.
package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"

	"vulnradar/internal/domain"
)

// Notifier delivers one alert covering several findings of one repo.
type Notifier interface {
	Notify(ctx context.Context, findings []domain.Finding) error
}

// FormatText renders the human-readable alert for one finding, shared by every channel.
func FormatText(f domain.Finding, dashboardURL string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "🔴 %s — %s is affected by %s\n", strings.ToUpper(domain.NormalizeSeverity(f.Severity)), f.RepoFullName, f.AdvisoryID)
	if f.Summary != "" {
		fmt.Fprintf(&b, "%s\n", f.Summary)
	}
	fmt.Fprintf(&b, "Package: %s@%s\n", f.Package, f.Version)
	if len(f.Evidence) > 0 {
		b.WriteString("Where:\n")
		for _, e := range f.Evidence {
			fmt.Fprintf(&b, "  • %s:%d\n", e.Path, e.Line)
		}
	}
	fmt.Fprintf(&b, "Why: %s\n", f.Reason)
	if f.FixVersion != "" {
		fmt.Fprintf(&b, "Fix: upgrade to %s\n", f.FixVersion)
	}
	if len(f.Sources) > 0 {
		b.WriteString("Sources:\n")
		for _, s := range f.Sources {
			fmt.Fprintf(&b, "  • %s\n", s)
		}
	}
	if dashboardURL != "" {
		fmt.Fprintf(&b, "Dashboard: %s\n", dashboardURL)
	}
	return b.String()
}

// SortBySeverity orders findings worst first, then by package name.
func SortBySeverity(findings []domain.Finding) []domain.Finding {
	out := slices.Clone(findings)
	slices.SortStableFunc(out, func(a, b domain.Finding) int {
		if d := domain.SeverityRank(b.Severity) - domain.SeverityRank(a.Severity); d != 0 {
			return d
		}
		return strings.Compare(a.Package, b.Package)
	})
	return out
}

// Log writes alerts to the structured log (always on, useful in development).
type Log struct {
	Logger       *slog.Logger
	DashboardURL string
}

// Notify implements Notifier.
func (l Log) Notify(_ context.Context, findings []domain.Finding) error {
	for _, f := range SortBySeverity(findings) {
		l.Logger.Warn("vulnerability alert", "repo", f.RepoFullName, "advisory", f.AdvisoryID, "alert", FormatText(f, l.DashboardURL))
	}
	return nil
}

// Slack posts alerts to an incoming webhook.
type Slack struct {
	WebhookURL   string
	DashboardURL string
	HTTP         *http.Client
}

// Notify implements Notifier.
func (s Slack) Notify(ctx context.Context, findings []domain.Finding) error {
	var b strings.Builder
	for _, f := range SortBySeverity(findings) {
		b.WriteString(FormatText(f, ""))
		b.WriteString("\n")
	}
	if s.DashboardURL != "" {
		fmt.Fprintf(&b, "Dashboard: %s\n", s.DashboardURL)
	}
	body, err := json.Marshal(map[string]string{"text": b.String()})
	if err != nil {
		return fmt.Errorf("encode slack payload: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.WebhookURL, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("build slack request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.HTTP.Do(req)
	if err != nil {
		return fmt.Errorf("post slack alert: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= http.StatusMultipleChoices {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 256))
		return fmt.Errorf("slack returned %d: %s", resp.StatusCode, msg)
	}
	return nil
}

// Multi fans an alert out to several notifiers and joins their errors.
type Multi []Notifier

// Notify implements Notifier.
func (m Multi) Notify(ctx context.Context, findings []domain.Finding) error {
	var errs []error
	for _, n := range m {
		if err := n.Notify(ctx, findings); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
