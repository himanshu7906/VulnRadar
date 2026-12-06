package config

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

// Getenv looks up a setting by its environment variable name.
// At runtime it checks the environment first, then settings saved by the setup wizard.
type Getenv func(key string) string

// Bootstrap is what the process needs before it can open the database.
// It comes only from environment variables.
type Bootstrap struct {
	Addr         string
	DBPath       string
	PublicURL    string // optional: public address of this server (enables GitHub webhooks)
	Workers      int
	SyncInterval time.Duration // how often new advisories are downloaded
	PollInterval time.Duration // how often GitHub repos are checked for lockfile changes
}

// Live holds settings the user can change while the app runs, from .env or the setup wizard.
type Live struct {
	GitHubAppID         string
	GitHubPrivateKeyPEM []byte
	GitHubWebhookSecret string
	GitHubAppURL        string // e.g. https://github.com/apps/my-radar (saved by the wizard)

	DashboardUser         string
	DashboardPassword     string // plain text, from .env
	DashboardPasswordHash string // bcrypt, saved by the wizard

	AI              AIConfig    // optional: without it the import-based rule is used
	Email           EmailConfig // optional
	SlackWebhookURL string      // optional

	GitHubWrite GitHubWrite // optional: off unless the user turns it on
}

// GitHubWrite lists what VulnRadar may write to GitHub. Each needs the matching
// GitHub App permission (Issues, Checks, Contents + Pull requests: read and write).
type GitHubWrite struct {
	Issues   bool // open an issue for each real problem, close it when fixed
	PRChecks bool // add a check to pull requests that add a vulnerable package
	FixPRs   bool // open a pull request that upgrades a vulnerable direct dependency
}

// GitHubReady reports whether a GitHub App is connected.
func (l Live) GitHubReady() bool { return l.GitHubAppID != "" && len(l.GitHubPrivateKeyPEM) > 0 }

// PasswordSet reports whether the dashboard is protected by a password.
func (l Live) PasswordSet() bool { return l.DashboardPassword != "" || l.DashboardPasswordHash != "" }

// SetupDone reports whether the first-run wizard has nothing left to do.
func (l Live) SetupDone() bool { return l.GitHubReady() && l.PasswordSet() }

// EmailConfig holds SMTP settings for email alerts. Alerts are emailed only when Enabled.
type EmailConfig struct {
	Host     string
	Port     int
	Username string
	Password string
	From     string
	To       []string
}

// Enabled reports whether enough is set to send email.
func (e EmailConfig) Enabled() bool { return e.Host != "" && len(e.To) > 0 && e.From != "" }

// LoadBootstrap reads the startup settings from the environment.
func LoadBootstrap(getenv Getenv) (Bootstrap, error) {
	b := Bootstrap{
		Addr:      or(getenv(EnvAddr), DefaultAddr),
		DBPath:    or(getenv(EnvDBPath), DefaultDBPath),
		PublicURL: strings.TrimRight(getenv(EnvPublicURL), "/"),
	}
	var errs []error
	var err error
	if b.Workers, err = intValue(getenv, EnvWorkers, DefaultWorkers); err != nil {
		errs = append(errs, err)
	}
	if b.SyncInterval, err = durationValue(getenv, EnvSyncInterval, DefaultSyncInterval); err != nil {
		errs = append(errs, err)
	}
	if b.PollInterval, err = durationValue(getenv, EnvPollInterval, DefaultPollInterval); err != nil {
		errs = append(errs, err)
	}
	if b.Workers < 1 {
		errs = append(errs, fmt.Errorf("%s must be >= 1", EnvWorkers))
	}
	return b, errors.Join(errs...)
}

// LoadLive reads the changeable settings. Nothing is required: missing GitHub or
// password settings mean the setup wizard is shown.
func LoadLive(getenv Getenv) (Live, error) {
	l := Live{
		GitHubAppID:           getenv(EnvGitHubAppID),
		GitHubWebhookSecret:   getenv(EnvGitHubWebhookToken),
		GitHubAppURL:          strings.TrimRight(getenv(EnvGitHubAppURL), "/"),
		DashboardUser:         or(getenv(EnvDashboardUser), DefaultDashboardUser),
		DashboardPassword:     getenv(EnvDashboardPassword),
		DashboardPasswordHash: getenv(EnvDashboardPasswordHash),
		SlackWebhookURL:       getenv(EnvSlackWebhookURL),
		GitHubWrite: GitHubWrite{
			Issues:   isOn(getenv(EnvGitHubIssues)),
			PRChecks: isOn(getenv(EnvGitHubPRChecks)),
			FixPRs:   isOn(getenv(EnvGitHubFixPRs)),
		},
		Email: EmailConfig{
			Host:     getenv(EnvSMTPHost),
			Username: getenv(EnvSMTPUsername),
			Password: getenv(EnvSMTPPassword),
			From:     or(getenv(EnvAlertEmailFrom), getenv(EnvSMTPUsername)),
			To:       splitList(getenv(EnvAlertEmailTo)),
		},
	}
	var errs []error
	var err error
	if pem := getenv(EnvGitHubPrivateKeyPEM); pem != "" {
		l.GitHubPrivateKeyPEM = []byte(pem)
	} else if path := getenv(EnvGitHubPrivateKey); path != "" {
		if l.GitHubPrivateKeyPEM, err = os.ReadFile(path); err != nil {
			errs = append(errs, fmt.Errorf("read %s: %w", EnvGitHubPrivateKey, err))
		}
	}
	if l.GitHubAppID != "" {
		if _, perr := strconv.ParseInt(l.GitHubAppID, 10, 64); perr != nil {
			errs = append(errs, fmt.Errorf("%s must be a number, got %q", EnvGitHubAppID, l.GitHubAppID))
		}
	}
	if l.AI, err = resolveAI(getenv); err != nil {
		errs = append(errs, err)
	}
	if l.Email.Port, err = intValue(getenv, EnvSMTPPort, DefaultSMTPPort); err != nil {
		errs = append(errs, err)
	}
	if l.Email.Host != "" && len(l.Email.To) == 0 {
		errs = append(errs, fmt.Errorf("%s is set but %s is empty", EnvSMTPHost, EnvAlertEmailTo))
	}
	return l, errors.Join(errs...)
}

// splitList parses "a@x.com, b@y.com" into trimmed, non-empty entries.
func splitList(v string) []string {
	var out []string
	for _, part := range strings.Split(v, ",") {
		if p := strings.TrimSpace(part); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// isOn reads an on/off setting ("true", "1", "yes" or "on").
func isOn(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case SettingOn, "1", "yes", "on":
		return true
	}
	return false
}

func or(v, def string) string {
	if v != "" {
		return v
	}
	return def
}

func intValue(getenv Getenv, key string, def int) (int, error) {
	v := getenv(key)
	if v == "" {
		return def, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return def, fmt.Errorf("%s: %w", key, err)
	}
	return n, nil
}

func durationValue(getenv Getenv, key string, def time.Duration) (time.Duration, error) {
	v := getenv(key)
	if v == "" {
		return def, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return def, fmt.Errorf("%s: %w", key, err)
	}
	return d, nil
}
