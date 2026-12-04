# Setting up VulnRadar

About 5 minutes. You need a GitHub account and one of the following:

- **Go 1.27+** ([download](https://go.dev/dl/)), or
- **Docker**.

## 1. Get the code

```bash
git clone https://github.com/himanshu7906/VulnRadar.git
cd VulnRadar
```

## 2. Start it

| System | Command |
|---|---|
| Windows (PowerShell) | `.\start.ps1` |
| macOS / Linux | `go run ./cmd/radar` |
| Docker | `docker build -t vulnradar . && docker run -p 8080:8080 -v radar-data:/data vulnradar` |

The first start downloads the vulnerability database. This takes about a minute.

## 3. Finish setup in the browser

Your browser opens the setup page. If it doesn't, copy the link printed in the terminal; it looks like `http://localhost:8080/setup?token=...`. With Docker, run `docker logs <container>` to see it.

1. **Choose a password** for the dashboard. You sign in as `admin`.
2. **Click "Create GitHub App".** GitHub asks you to confirm and creates a read-only app for you. For an organization, enter its name first.
3. **Pick the repositories** to watch, then click **Install**.

You return to the dashboard, and the first scans start on their own.

## 4. Optional: AI review and email alerts

Open **Settings** in the dashboard:

- **AI review:** pick a provider (OpenAI, Claude, Gemini, Groq, Ollama for a free local model, …) and paste your own API key. Without AI, VulnRadar still works: it flags vulnerable packages that your code imports.
- **Email alerts:** enter your SMTP details. For Gmail, use an [app password](https://myaccount.google.com/apppasswords), not your normal password. Click **Send test email** to check it.

## Optional: configure with a `.env` file instead

Every setting can also come from environment variables. This is useful on servers.

```bash
cp .env.example .env    # Windows: Copy-Item .env.example .env
```

Edit `.env`. Each line is explained in [`.env.example`](.env.example). Then load it and start:

- **Windows:** `.\start.ps1`. It reads `.env` for you.
- **macOS / Linux:** `set -a; . ./.env; set +a; go run ./cmd/radar`
- **Docker:** add `--env-file .env` to `docker run`.

A value set in `.env` wins over the setup page and shows as locked in Settings.

## How updates reach VulnRadar

- **New vulnerabilities:** VulnRadar downloads them every 15 minutes (`RADAR_SYNC_INTERVAL`).
- **Your repos:** VulnRadar checks GitHub every 5 minutes (`RADAR_POLL_INTERVAL`), so it works on a laptop with no public address.
- **Instant updates (optional):** run VulnRadar on a public URL and set `RADAR_PUBLIC_URL`. The setup wizard then adds a webhook to the GitHub App.

## Troubleshooting

| Problem | Fix |
|---|---|
| "cannot listen on :8080" | Another program uses the port. Set `RADAR_ADDR=:8090`. |
| Setup page says "open the setup link" | Use the full link with `?token=` from the terminal. Restarting prints a new one until a password is set. |
| Forgot the dashboard password | Stop VulnRadar, set `RADAR_DASHBOARD_PASSWORD=new-password` in `.env`, and start again. |
| A repo is missing | Add it on GitHub (Settings → Applications → your app → Configure). It shows up within 5 minutes. |
| No alerts | Only repos with **Auto mode** on send alerts. Turn it on with the switch next to each repo. |

Health check: `http://localhost:8080/healthz`
