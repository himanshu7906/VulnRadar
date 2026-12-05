# VulnRadar

Tells you when a newly published vulnerability **actually affects your code**: which repo, which file and line, why, how to fix it, and the official source.

One Go binary + one SQLite file. No Redis, no Postgres, no repo cloning by default.

## How it works

1. **Connect GitHub.** An admin installs the GitHub App and picks *Only select repositories*. Each selected repo gets a `scan` job.
2. **Inventory.** A scan fetches only the lockfile (`package-lock.json`, `yarn.lock` or `pnpm-lock.yaml`) through the GitHub API (no clone) and stores every resolved `package@version`.
3. **Watch your code.** On a push to the default branch, the webhook checks the changed files; only a lockfile change triggers a rescan.
4. **Watch advisories.** The first start imports the full OSV database for each ecosystem, then every 15 minutes it downloads only the advisories that changed.
5. **Fan out.** A changed advisory → which repos use that package? → one `impact` job per affected repo.
6. **Match.** Installed version vs. the advisory's affected ranges (OSV semantics).
7. **Reachability.** Only when a version matches, the repo tarball is streamed once and source files are searched for imports of the package (`node_modules/`, `dist/`, … skipped).
8. **Verdict.** `affected` / `not_reachable` / `not_affected`. With an AI connected (`AI_PROVIDER`, `AI_API_KEY`, `AI_MODEL`), the AI reads the advisory plus the importing code. Any AI works: Anthropic Claude (default `claude-haiku-5-5`, about $0.001 per verdict), or OpenAI, Gemini, Groq, Mistral, DeepSeek, OpenRouter, Together, local Ollama / LM Studio, or any OpenAI-compatible endpoint (`AI_PROVIDER=custom` + `AI_BASE_URL`). Without it, a heuristic is used: imported → affected, otherwise not reachable. Matches with no imports never call the LLM.
9. **Alert.** New `affected` findings go to the log, email and Slack once (one message per repo per check), with file:line, the reason, the fix version and source links.

**Per-repo processing:** jobs live in SQLite. A job is claimed only if no other job for the same repo is running, so repos run in parallel and never block each other, while one repo's jobs never race. Failed jobs retry with backoff (5 attempts), and jobs interrupted by a restart are re-queued.

## Footprint (measured, npm, Windows, Dec 2026)

| | |
|---|---|
| Binary (stripped) | ~37 MB, single file, no cgo |
| First start: full OSV npm import | 233,645 advisories (≈225k are `MAL-*` malicious-package reports) in ~50 s, including the 223 MB download |
| Database after import | ~147 MB (malware report text is dropped and details are capped; the OSV link stays the source of truth) |
| Delta sync (every 15 min) | ~3 s |
| Memory when idle | ~50 MB |

## Layout

```
cmd/radar            main: wires everything, runs the HTTP server, workers and sync loop
internal/config      every constant + env config (single place to tune)
internal/domain      shared types
internal/githubapp   webhook signature/payloads, App JWT, installation tokens, file + tarball reads
internal/lockfile    lockfile parsers (npm, Yarn, pnpm); add ecosystems by implementing Parser
internal/osv         OSV parsing, range evaluation, full + delta sync
internal/matcher     dependency × advisory matching
internal/reach       import detection with file:line snippets
internal/verdict     Judge interface: Claude judge + heuristic judge
internal/notify      alert formatting, log + Slack notifiers
internal/engine      scan / impact job handlers, worker pool
internal/store       SQLite schema, queries, job queue
internal/web         webhook endpoint, dashboard (basic auth), health check
```

## Run

[![CI](https://github.com/himanshu7906/VulnRadar/actions/workflows/ci.yml/badge.svg)](https://github.com/himanshu7906/VulnRadar/actions/workflows/ci.yml)

**Step-by-step guide: [SETUP.md](SETUP.md).**

**Download** the file for your system from the [latest release](https://github.com/himanshu7906/VulnRadar/releases/latest) (Windows, macOS, Linux), unzip it, and run `vulnradar`. Or use Docker:

```powershell
docker run -p 8080:8080 -v radar-data:/data ghcr.io/himanshu7906/vulnradar:latest
```

From source: `go run ./cmd/radar`.

On first start your browser opens a **setup wizard** (the link is also printed in the window):

1. **Choose a dashboard password** (sign in as `admin`).
2. **Create GitHub App** – one click. VulnRadar sends GitHub a ready-made, read-only App (Contents + Metadata), GitHub creates it, and the key and ID are saved for you. Works for a personal account or an organization.
3. **Pick repositories** on GitHub. You come back to the dashboard and the first scans start.

AI review and email alerts are set on the **Settings** page; changes apply without a restart. No `.env` is needed; anything you put in `.env` (see `example.env`) wins and is locked in the UI.

**Updates without a public URL:** VulnRadar checks GitHub every 5 minutes (`RADAR_POLL_INTERVAL`) for newly selected or removed repos and changed lockfiles, so it works on a laptop behind NAT. With a public `RADAR_PUBLIC_URL`, the wizard also sets up a webhook for instant updates.

- Dashboard: `http://localhost:8080/`
- Health check: `/healthz`


Back up the database continuously with [Litestream](https://litestream.io) to S3 or R2.

## Release

Push a version tag and GitHub Actions publishes the downloads and the Docker image:

```powershell
git tag v0.1.0
git push origin v0.1.0
```

## Test

```powershell
go test ./...
```

## MVP limits / next steps

- Only the **npm** ecosystem (`package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock` from Yarn 1 or 2+, `pnpm-lock.yaml` v5 to v9), and only **root-level** lockfiles (no monorepo sub-folders yet). Add `pip`, `go.mod`, Maven and others by implementing `lockfile.Parser` and adding the ecosystem to `config.SyncEcosystems`.
- Reachability is **import-level**. Function-level call paths (tree-sitter / Semgrep) would be the next step.
- Dashboard auth is a single basic-auth user. Sign-in with GitHub OAuth would be next.
- Teams and Jira notifiers are not built yet; they plug into `notify.Notifier`.

## License

MIT. See [LICENSE](LICENSE).
