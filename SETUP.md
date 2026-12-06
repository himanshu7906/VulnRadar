# Setting up VulnRadar

About 5 minutes. All you need is a GitHub account.

## 1. Download

Get the file for your system from the [latest release](https://github.com/himanshu7906/VulnRadar/releases/latest):

| System | File |
|---|---|
| Windows | `vulnradar_<version>_windows_x86_64.zip` |
| Mac (Apple Silicon, M1 or newer) | `vulnradar_<version>_macos_arm64.tar.gz` |
| Mac (Intel) | `vulnradar_<version>_macos_x86_64.tar.gz` |
| Linux | `vulnradar_<version>_linux_x86_64.tar.gz` (or `_arm64` for Raspberry Pi and ARM servers) |

## 2. Start it

- **Windows:** unzip, then double-click `vulnradar.exe`. If SmartScreen warns about an unknown app, click **More info → Run anyway**.
- **Mac:** unpack, then in Terminal run `xattr -d com.apple.quarantine ./vulnradar` once (the app isn't signed by Apple yet), then `./vulnradar`.
- **Linux:** unpack, then run `./vulnradar`.
- **Docker:** `docker run -p 8080:8080 -v radar-data:/data ghcr.io/himanshu7906/vulnradar:latest`

Keep the window open while VulnRadar runs. It stores everything in `radar.db` next to where you start it.

The first start downloads the vulnerability database. This takes a few minutes, longer on a slow connection; the dashboard says so while it's downloading.

<details>
<summary>Run from source instead (needs Go 1.27+)</summary>

```bash
git clone https://github.com/himanshu7906/VulnRadar.git
cd VulnRadar
go run ./cmd/radar        # Windows: .\start.ps1
```
</details>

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
- **Write to GitHub:** tick what VulnRadar may do in your repositories: open an issue for each real problem, check pull requests, or open pull requests that upgrade vulnerable packages. Each one needs the GitHub App to have write access:
  - If you ticked **Also let VulnRadar open issues…** when creating the app, it already has it.
  - Otherwise open the app on GitHub (**Settings → Developer settings → GitHub Apps → your app → Permissions & events**), set **Contents**, **Issues**, **Checks** and **Pull requests** to *Read and write*, and save. GitHub then asks you to accept the new permissions on the installation (**Settings → Applications → Installed GitHub Apps → your app**).

## Optional: configure with a `.env` file instead

Every setting can also come from environment variables. This is useful on servers.

```bash
cp example.env .env    # Windows: Copy-Item example.env .env
```

Edit `.env`. Each line is explained in [`example.env`](example.env). Keep `.env` in the folder you start VulnRadar from; it's read automatically on start. With Docker, add `--env-file .env` to `docker run` instead.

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
