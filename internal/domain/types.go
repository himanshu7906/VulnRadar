// Package domain defines the core types shared by every component.
package domain

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Verdict is the outcome of an impact assessment.
type Verdict string

const (
	VerdictAffected     Verdict = "affected"
	VerdictNotReachable Verdict = "not_reachable"
	VerdictNotAffected  Verdict = "not_affected"
)

// Valid reports whether v is a known verdict.
func (v Verdict) Valid() bool {
	switch v {
	case VerdictAffected, VerdictNotReachable, VerdictNotAffected:
		return true
	}
	return false
}

// JobKind identifies what a queued job does.
type JobKind string

const (
	JobKindScan   JobKind = "scan"   // re-read lockfiles of a repo and assess all advisories
	JobKindImpact JobKind = "impact" // assess one new advisory against one repo
	// JobKindPRCheck checks one pull request commit for newly added vulnerable packages.
	// Its Job.AdvisoryID carries the pull request as PullRef.String().
	JobKindPRCheck JobKind = "pr_check"
)

// JobStatus is the lifecycle state of a job.
type JobStatus string

const (
	JobStatusQueued  JobStatus = "queued"
	JobStatusRunning JobStatus = "running"
	JobStatusDone    JobStatus = "done"
	JobStatusFailed  JobStatus = "failed"
)

// Repo is a GitHub repository the admin granted access to.
type Repo struct {
	ID             int64 // GitHub repository id
	InstallationID int64
	FullName       string // owner/name
	HeadSHA        string
	LastScanAt     *time.Time
	Active         bool
	AutoMode       bool // watch for new advisories and email new problems
}

// Dependency is one resolved package version found in a lockfile.
type Dependency struct {
	Ecosystem string
	Name      string
	Version   string
	Direct    bool
	Lockfile  string
}

// FileEntry is one file in a repository and its git blob SHA.
type FileEntry struct {
	Path string
	SHA  string
}

// PackageRef identifies a package within an ecosystem.
type PackageRef struct {
	Ecosystem string
	Name      string
}

// RangeEvent is one OSV range event; exactly one field is set.
type RangeEvent struct {
	Introduced   string
	Fixed        string
	LastAffected string
}

// Range is an OSV affected range.
type Range struct {
	Type   string
	Events []RangeEvent
}

// Affected describes the vulnerable versions of one package.
type Affected struct {
	Ecosystem string
	Package   string
	Ranges    []Range
	Versions  []string
}

// Advisory is a normalized OSV vulnerability record.
type Advisory struct {
	ID         string
	Summary    string
	Details    string
	Aliases    []string
	References []string
	Severity   string
	Modified   time.Time
	Withdrawn  bool
	Affected   []Affected
}

// AdvisoryRecord is a compact OSV record ready to persist.
type AdvisoryRecord struct {
	ID       string
	Modified time.Time
	Raw      []byte // compact OSV JSON (only the fields VulnRadar uses)
	Packages []PackageRef
}

// Match is a dependency whose installed version falls in an advisory's range.
type Match struct {
	Advisory     Advisory
	Dependency   Dependency
	FixedVersion string
}

// Evidence is a code location that uses the vulnerable package.
type Evidence struct {
	Path    string `json:"path"`
	Line    int    `json:"line"`
	Snippet string `json:"snippet"`
}

// Assessment is the verdict produced by a Judge.
type Assessment struct {
	Verdict    Verdict `json:"verdict"`
	Reason     string  `json:"reason"`
	FixVersion string  `json:"fix_version"`
}

// Finding is a persisted assessment of one advisory against one repo.
type Finding struct {
	RepoID       int64
	RepoFullName string
	AdvisoryID   string
	Summary      string
	Severity     string
	Ecosystem    string
	Package      string
	Version      string
	Direct       bool   // the project depends on the package itself
	Lockfile     string // where the version was found
	IssueNumber  int    // GitHub issue opened for it (0: none)
	FixPRURL     string // pull request that upgrades the package ("": none)
	Verdict      Verdict
	Reason       string
	FixVersion   string
	Evidence     []Evidence
	Sources      []string
	CommitSHA    string
	Notified     bool
	UpdatedAt    time.Time
}

// Job is a unit of work bound to exactly one repo.
type Job struct {
	ID         int64
	RepoID     int64
	Kind       JobKind
	AdvisoryID string // impact: the advisory; pr_check: the pull request (PullRef.String())
	Attempts   int
}

// PullRef names one commit of a pull request.
type PullRef struct {
	Number  int
	HeadSHA string
}

// String encodes the reference as "number:sha" for the job queue.
func (p PullRef) String() string { return strconv.Itoa(p.Number) + ":" + p.HeadSHA }

// ParsePullRef decodes PullRef.String().
func ParsePullRef(s string) (PullRef, error) {
	num, sha, ok := strings.Cut(s, ":")
	n, err := strconv.Atoi(num)
	if !ok || err != nil || n <= 0 || sha == "" {
		return PullRef{}, fmt.Errorf("invalid pull request reference %q", s)
	}
	return PullRef{Number: n, HeadSHA: sha}, nil
}
