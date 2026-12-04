CREATE TABLE IF NOT EXISTS repos (
    id              INTEGER PRIMARY KEY,          -- GitHub repository id
    installation_id INTEGER NOT NULL,
    full_name       TEXT    NOT NULL UNIQUE,
    head_sha        TEXT    NOT NULL DEFAULT '',
    last_scan_at    TEXT,
    active          INTEGER NOT NULL DEFAULT 1,
    auto_mode       INTEGER NOT NULL DEFAULT 1   -- 1: watch new advisories + email alerts
);

CREATE TABLE IF NOT EXISTS dependencies (
    repo_id   INTEGER NOT NULL REFERENCES repos(id) ON DELETE CASCADE,
    ecosystem TEXT    NOT NULL,
    name      TEXT    NOT NULL,
    version   TEXT    NOT NULL,
    direct    INTEGER NOT NULL DEFAULT 0,
    lockfile  TEXT    NOT NULL DEFAULT '',
    PRIMARY KEY (repo_id, ecosystem, name, version)
);
CREATE INDEX IF NOT EXISTS idx_dependencies_package ON dependencies (ecosystem, name);

CREATE TABLE IF NOT EXISTS advisories (
    id       TEXT PRIMARY KEY,
    modified TEXT NOT NULL,
    raw      BLOB NOT NULL                       -- original OSV JSON (source of truth)
);

CREATE TABLE IF NOT EXISTS advisory_packages (
    advisory_id TEXT NOT NULL REFERENCES advisories(id) ON DELETE CASCADE,
    ecosystem   TEXT NOT NULL,
    name        TEXT NOT NULL,
    PRIMARY KEY (advisory_id, ecosystem, name)
);
CREATE INDEX IF NOT EXISTS idx_advisory_packages_package ON advisory_packages (ecosystem, name);

CREATE TABLE IF NOT EXISTS findings (
    repo_id     INTEGER NOT NULL REFERENCES repos(id) ON DELETE CASCADE,
    advisory_id TEXT    NOT NULL,
    package     TEXT    NOT NULL,
    version     TEXT    NOT NULL,
    summary     TEXT    NOT NULL DEFAULT '',
    severity    TEXT    NOT NULL DEFAULT '',
    verdict     TEXT    NOT NULL,
    reason      TEXT    NOT NULL DEFAULT '',
    fix_version TEXT    NOT NULL DEFAULT '',
    evidence    TEXT    NOT NULL DEFAULT '[]',
    sources     TEXT    NOT NULL DEFAULT '[]',
    commit_sha  TEXT    NOT NULL DEFAULT '',
    notified    INTEGER NOT NULL DEFAULT 0,
    updated_at  TEXT    NOT NULL,
    PRIMARY KEY (repo_id, advisory_id, package, version)
);

CREATE TABLE IF NOT EXISTS jobs (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    repo_id     INTEGER NOT NULL,
    kind        TEXT    NOT NULL,
    advisory_id TEXT    NOT NULL DEFAULT '',
    status      TEXT    NOT NULL,
    attempts    INTEGER NOT NULL DEFAULT 0,
    last_error  TEXT    NOT NULL DEFAULT '',
    run_after   TEXT    NOT NULL,
    created_at  TEXT    NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_jobs_status ON jobs (status, run_after);
CREATE INDEX IF NOT EXISTS idx_jobs_repo ON jobs (repo_id, status);

CREATE TABLE IF NOT EXISTS kv (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

-- Saved AI answers, keyed by a hash of everything the AI saw (model, advisory version,
-- package version, code). Re-analyses reuse them instead of paying for the same question.
CREATE TABLE IF NOT EXISTS ai_verdicts (
    key        TEXT PRIMARY KEY,
    assessment TEXT NOT NULL,                    -- JSON domain.Assessment
    created_at TEXT NOT NULL
);
