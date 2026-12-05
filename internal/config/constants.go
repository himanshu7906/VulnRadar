// Package config holds every tunable constant and the runtime configuration.
// All magic strings, limits and defaults live here so they are easy to change.
package config

import "time"

// Application identity.
const (
	AppName = "vulnradar"
)

// Supported ecosystems (OSV ecosystem names).
const (
	EcosystemNPM = "npm"
)

// Environment variable names.
const (
	EnvAddr                  = "RADAR_ADDR"
	EnvDBPath                = "RADAR_DB_PATH"
	EnvPublicURL             = "RADAR_PUBLIC_URL"
	EnvWorkers               = "RADAR_WORKERS"
	EnvSyncInterval          = "RADAR_SYNC_INTERVAL"
	EnvDashboardUser         = "RADAR_DASHBOARD_USER"
	EnvDashboardPassword     = "RADAR_DASHBOARD_PASSWORD"
	EnvGitHubAppID           = "GITHUB_APP_ID"
	EnvGitHubPrivateKey      = "GITHUB_APP_PRIVATE_KEY_PATH"
	EnvGitHubPrivateKeyPEM   = "GITHUB_APP_PRIVATE_KEY" // PEM text (saved by the setup wizard)
	EnvGitHubAppURL          = "GITHUB_APP_URL"
	EnvDashboardPasswordHash = "RADAR_DASHBOARD_PASSWORD_HASH"
	EnvPollInterval          = "RADAR_POLL_INTERVAL"
	EnvNoBrowser             = "RADAR_NO_BROWSER" // set to skip opening the setup page
	EnvGitHubWebhookToken    = "GITHUB_WEBHOOK_SECRET"
	EnvAnthropicAPIKey       = "ANTHROPIC_API_KEY"
	EnvLLMModel              = "RADAR_LLM_MODEL" // older name for AI_MODEL
	EnvAIProvider            = "AI_PROVIDER"
	EnvAIAPIKey              = "AI_API_KEY"
	EnvAIModel               = "AI_MODEL"
	EnvAIBaseURL             = "AI_BASE_URL"
	EnvSlackWebhookURL       = "SLACK_WEBHOOK_URL"
	EnvSMTPHost              = "SMTP_HOST"
	EnvSMTPPort              = "SMTP_PORT"
	EnvSMTPUsername          = "SMTP_USERNAME"
	EnvSMTPPassword          = "SMTP_PASSWORD"
	EnvAlertEmailFrom        = "ALERT_EMAIL_FROM"
	EnvAlertEmailTo          = "ALERT_EMAIL_TO"
)

// Defaults.
const (
	DefaultAddr            = ":8080"
	DefaultDBPath          = "radar.db"
	DefaultPublicURL       = "http://localhost:8080"
	DefaultLLMModel        = "claude-haiku-5-5"
	DefaultWorkers         = 4
	DefaultSyncInterval    = 15 * time.Minute
	DefaultPollInterval    = 5 * time.Minute
	DefaultDashboardUser   = "admin"
	DefaultJobPollInterval = 2 * time.Second
	DefaultJobTimeout      = 10 * time.Minute
	HTTPClientTimeout      = 60 * time.Second
	LargeDownloadTimeout   = 60 * time.Minute // upper bound; stalls are caught by DownloadStallTimeout
	ShutdownTimeout        = 15 * time.Second
)

// Job retry policy.
const (
	MaxJobAttempts    = 5
	JobRetryBaseDelay = 30 * time.Second
)

// GitHub App.
const (
	GitHubAPIBaseURL         = "https://api.github.com"
	GitHubAPIVersion         = "2022-11-28"
	GitHubJWTLifetime        = 9 * time.Minute
	GitHubJWTClockSkew       = 60 * time.Second
	GitHubTokenRefreshMargin = time.Minute
	HeaderGitHubEvent        = "X-GitHub-Event"
	HeaderGitHubSignature    = "X-Hub-Signature-256"
	HeaderGitHubAPIVersion   = "X-GitHub-Api-Version"
	GitHubSignaturePrefix    = "sha256="
	GitHubAcceptJSON         = "application/vnd.github+json"
	GitHubAcceptRaw          = "application/vnd.github.raw+json"
	GitHubBranchRefPrefix    = "refs/heads/"
	GitHubDefaultRef         = "HEAD"
	GitHubPageSize           = 100
	// GitHubInstallationsFallbackURL lists the user's App installations when the App page is unknown.
	GitHubInstallationsFallbackURL       = "https://github.com/settings/installations"
	MaxWebhookBodyBytes            int64 = 5 << 20
)

// GitHub webhook event names and actions.
const (
	EventPing              = "ping"
	EventPush              = "push"
	EventInstallation      = "installation"
	EventInstallationRepos = "installation_repositories"
	ActionCreated          = "created"
	ActionDeleted          = "deleted"
	ActionAdded            = "added"
	ActionRemoved          = "removed"
)

// OSV advisory data.
const (
	OSVBaseURL           = "https://osv-vulnerabilities.storage.googleapis.com"
	OSVAllZipName        = "all.zip"
	OSVModifiedIndexName = "modified_id.csv"
	OSVVulnPageURL       = "https://osv.dev/vulnerability/"
	OSVRangeSemver       = "SEMVER"
	OSVRangeEcosystem    = "ECOSYSTEM"
	OSVIntroducedZero    = "0"
	KVKeyOSVCursorPrefix = "osv_cursor:"
	MaxAdvisoryBytes     = 2 << 20
	// OSVMaliciousIDPrefix marks malicious-package reports (OpenSSF malicious-packages).
	OSVMaliciousIDPrefix = "MAL-"
	// MaxAdvisoryDetailsRunes caps stored advisory details (only used in the LLM prompt).
	MaxAdvisoryDetailsRunes = 4000
	// AdvisoryImportBatchSize is how many advisories are written per transaction.
	AdvisoryImportBatchSize = 1000
)

// Reachability scanning limits.
const (
	MaxSourceFileBytes        = 512 << 10
	MaxSourceFiles            = 5000
	MaxTarballBytes     int64 = 300 << 20
	SnippetContextLines       = 2
	MaxEvidencePerMatch       = 10
)

// LLM verdicts.
const (
	AIRequestTimeout = 2 * time.Minute // local models can be slow
	LLMMaxTokens     = 16000
	LLMFallbackBeta  = "server-side-fallback-2026-07-01"
)

// ModelsWithServerFallback lists models that accept Anthropic's server-side refusal
// fallback. Claude Haiku 5.5 does not, so requests to it are sent without it.
var ModelsWithServerFallback = []string{
	"claude-opus-5-5",
	"claude-sonnet-5-5",
	"claude-fable-5-2",
	"claude-fable-5-1",
	"claude-opus-5",
}

// Email alerts (SMTP).
const (
	DefaultSMTPPort     = 587 // STARTTLS submission port
	SMTPImplicitTLSPort = 465 // TLS from the first byte
	SMTPTimeout         = 30 * time.Second
)

// Storage.
const (
	TimestampLayout = "2006-01-02T15:04:05.000Z"
	SQLiteDriver    = "sqlite"
	SQLiteDSNSuffix = "?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)"
)

// HTTP routes.
const (
	RouteWebhook   = "/webhook"
	RouteDashboard = "/"
	RouteHealth    = "/healthz"

	RouteRepo        = "/repos/{id}"
	RouteRepoAnalyze = "/repos/{id}/analyze"
	RouteRepoAuto    = "/repos/{id}/auto"
	RouteAnalyzeAll  = "/analyze-all"
	RouteSettings    = "/settings"
	RouteTestEmail   = "/settings/test-email"
)

// Slow / flaky network handling.
const (
	TLSHandshakeTimeout   = 30 * time.Second // Go's default 10 s fails on slow links
	DownloadStallTimeout  = 90 * time.Second // abort a download that sends no data this long
	DownloadProgressBytes = 25 << 20         // log large-download progress every 25 MB
	SyncRetryMinDelay     = time.Minute      // first retry after a failed advisory sync (doubles up to the sync interval)
	RepoSyncAttempts      = 3                // tries to list repos right after the GitHub install
	RepoSyncRetryDelay    = 3 * time.Second  // pause between those tries (doubles)
)

// KVKeyLastAdvisoryCheck stores when the advisory sources were last checked (RFC 3339).
const KVKeyLastAdvisoryCheck = "last_advisory_check"

// Lockfiles, source files and paths.
var (
	NPMLockfiles        = []string{"package-lock.json", "npm-shrinkwrap.json"}
	YarnLockfiles       = []string{"yarn.lock"}
	PNPMLockfiles       = []string{"pnpm-lock.yaml"}
	SourceExtensions    = []string{".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts", ".vue", ".svelte"}
	IgnoredPathSegments = []string{"node_modules/", "dist/", "build/", ".next/", "coverage/", "vendor/"}
	SyncEcosystems      = []string{EcosystemNPM}
)

// Setup wizard.
const (
	// SettingKeyPrefix namespaces settings saved by the wizard in the kv table.
	SettingKeyPrefix = "setting:"
	// MinPasswordLength is the shortest dashboard password the wizard accepts.
	MinPasswordLength = 10
	// SetupCookie holds the one-time setup token printed at first start.
	SetupCookie       = "vulnradar_setup"
	GitHubStateCookie = "vulnradar_gh_state"
	// GitHubWebURL is where users create and install GitHub Apps.
	GitHubWebURL = "https://github.com"

	RouteSetup           = "/setup"
	RouteSetupPassword   = "/setup/password"
	RouteSetupGitHub     = "/setup/github"
	RouteSetupGitHubDone = "/setup/github/callback"
	RouteGitHubInstalled = "/github/installed"
	RouteSettingsAI      = "/settings/ai"
	RouteSettingsEmail   = "/settings/email"
)
