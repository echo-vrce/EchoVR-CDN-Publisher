# EchoVR CDN Publisher (`cdn-publisher`)

Self-hosted staging upload portal and 2-person GitHub `manifest.json` promoter for a local static CDN.

- **Discord OAuth2 portal (`publish.example.com`):** Checks server membership and required role ID(s) from `discordconfig.json` (hot-reloaded on every request, no Discord bot required).
- **Multi-GB chunked uploads:** Slices uploads in the browser into ≤25 MiB chunks (below Cloudflare's 100 MiB proxy cap), reassembles into private `staging/`, computes SHA-256, and displays a copy-paste `manifest.json` snippet.
- **2-person approval via GitHub repo (public audit trail):** Only files whose path & exact SHA-256 are merged into `manifest.json` on your protected branch are promoted into `cdn-files/`. Because uploads are gated by Discord roles and the repo holds only hashes/paths (no binaries), the manifest repo can be **public** for full transparency.
- **Instant GitHub Webhook + Polling fallback:** Promotes immediately on PR merge via HMAC-SHA256 verified webhooks (`POST /webhooks/github`), plus a 60-second polling fallback and a manual **Sync from GitHub Now** button.

---

## 1. Build the Standalone Executable

```powershell
cargo build --release
```

Copy `target\release\cdn-publisher.exe` onto your CDN host into your CDN directory (e.g., `C:\echovr-cdn\`).

---

## 2. Folder Layout on the CDN Server

Keep all configs, `staging/`, `trash/`, and `audit.jsonl` **outside** `cdn-files/` so your web server (Caddy/Nginx) never serves them publicly (`cdn-publisher` refuses to start if any of them are inside `cdn-files/`):

```text
C:\echovr-cdn\
├── Caddyfile
├── cdn-publisher.exe
├── discordconfig.json        <-- Discord OAuth2 + guild/role IDs (hot-reloaded)
├── publisherconfig.json      <-- GitHub repo/webhook secret + paths
├── start-cdn.bat
├── audit.jsonl               <-- Created automatically
├── staging\                  <-- Private uploads (created automatically)
├── trash\                    <-- Soft-deleted files removed from manifest.json
└── cdn-files\                <-- ONLY folder served publicly by Caddy
    └── randomDownloadTestFile
```

Copy `discordconfig.example.json` → `discordconfig.json` and `publisherconfig.example.json` → `publisherconfig.json`, then fill in your values.

Generate strong random secrets for `session_secret` and `github.webhook_secret` in PowerShell:
```powershell
-join ((1..32) | ForEach-Object { "{0:x2}" -f (Get-Random -Max 256) })
```

---

## 3. Configure Discord OAuth2 (`discordconfig.json`)

No Discord bot is required—this uses the user OAuth2 `guilds.members.read` scope.

1. Go to the [Discord Developer Portal](https://discord.com/developers/applications) → **New Application** (e.g., `CDN Publisher`).
2. Open **OAuth2**:
   - Copy **Client ID** and **Client Secret** into `discordconfig.json`.
   - Under **Redirects**, add:
     ```text
     https://publish.example.com/auth/discord/callback
     ```
   - Click **Save Changes**.
3. In Discord (with **User Settings → Advanced → Developer Mode** enabled):
   - Right-click your Discord server → **Copy Server ID** → paste into `guild_id`.
   - Right-click the approved role(s) → **Copy Role ID** → paste into `required_role_ids`.

Example `discordconfig.json`:
```json
{
  "client_id": "1234567890123456789",
  "client_secret": "your-discord-client-secret",
  "redirect_uri": "https://publish.example.com/auth/discord/callback",
  "guild_id": "1111111111111111111",
  "required_role_ids": [
    "2222222222222222222"
  ]
}
```
> Editing `guild_id` or `required_role_ids` in `discordconfig.json` takes effect immediately—even for active sessions—without restarting `cdn-publisher`.

---

## 4. Configure the GitHub Manifest Repo (Public 2-Person Audit Gate)

1. Create a **public** GitHub repository (e.g., `cdn-manifest`) containing:
   - `manifest.json` (start from `manifest.example.json`)
   - `.github/CODEOWNERS`:
     ```text
     manifest.json @approved-user-1 @approved-user-2 @approved-user-3
     ```
2. Enable **2-person Branch Protection / Ruleset** on `main` (**Settings → Rules → Rulesets → New branch ruleset**):
   - Target branch: `main`
   - Enable **Require a pull request before merging**:
     - Required approvals: **`1`** *(PR author + 1 different reviewer = 2 people)*
     - Check **Dismiss stale pull request approvals when new commits are pushed**
     - Check **Require review from Code Owners**
   - Enable **Block force pushes** and leave the bypass list empty so nobody can push straight to `main`.
3. Add the **GitHub Webhook** (**Repo Settings → Webhooks → Add webhook**):
   - **Payload URL:** `https://publish.example.com/webhooks/github`
   - **Content type:** `application/json`
   - **Secret:** same string as `github.webhook_secret` in `publisherconfig.json`
   - **Events:** Just the `push` event
4. *(Optional)* **GitHub Token:** For a public repo, leave `"token": ""` in `publisherconfig.json` (conditional `If-None-Match` polling returns `304 Not Modified`, which does not count against GitHub's unauthenticated rate limit). If you want a higher API quota (5,000 req/hr) or choose to make the repo private later, create a Fine-Grained Personal Access Token with **Contents: Read-only** on the manifest repo and paste it into `github.token`.

---

## 5. Expose the Portal on Your Cloudflare Tunnel

1. In [Cloudflare Zero Trust](https://one.dash.cloudflare.com/) → **Networks → Tunnels** → select your CDN tunnel → **Routes → + Add route**:
   - **Subdomain:** `publish`
   - **Domain:** `example.com`
   - **Service Type:** `HTTP`
   - **URL:** `localhost:8081`
2. Save. *(Make sure your DNS has no conflicting `publish` record first.)*

---

## 6. Run Everything on the CDN Server

Test manually first from your CDN directory:
```powershell
.\cdn-publisher.exe --config C:\echovr-cdn\publisherconfig.json
```

To start `cloudflared`, `caddy`, and `cdn-publisher` together in `start-cdn.bat` (e.g., via Windows Task Scheduler at startup):
```bat
@echo off
setlocal

set "CDN_DIR=C:\echovr-cdn"
set "CADDY_EXE=C:\path\to\caddy.exe"
set "PUBLISHER_EXE=C:\echovr-cdn\cdn-publisher.exe"

:: 1. Ensure cloudflared service is running
tasklist /FI "IMAGENAME eq cloudflared.exe" 2>NUL | find /I "cloudflared.exe" >NUL
if errorlevel 1 (
    net start cloudflared >NUL 2>&1
)

:: 2. Ensure cdn-publisher is running
tasklist /FI "IMAGENAME eq cdn-publisher.exe" 2>NUL | find /I "cdn-publisher.exe" >NUL
if errorlevel 1 (
    start "" /B "%PUBLISHER_EXE%" --config "%CDN_DIR%\publisherconfig.json" >> "%CDN_DIR%\publisher.log" 2>&1
)

:: 3. Ensure caddy is running (foreground so Task Scheduler monitors it)
tasklist /FI "IMAGENAME eq caddy.exe" 2>NUL | find /I "caddy.exe" >NUL
if errorlevel 1 (
    cd /d "%CDN_DIR%"
    "%CADDY_EXE%" run --config "%CDN_DIR%\Caddyfile" >> "%CDN_DIR%\caddy.log" 2>&1
)

endlocal
```

---

## Day-to-Day Publishing Workflow

1. **Person A** signs into `https://publish.example.com` with Discord, drops the build file, sets the target CDN path (e.g., `builds/v35/echovr.zip`), and clicks **Upload to Staging**.
2. **Person A** clicks **Copy manifest.json snippet**, opens `manifest.json` in the GitHub manifest repo, and opens a Pull Request.
3. **Person B** (another approved CODEOWNER) reviews the PR and clicks **Approve & Merge**.
4. GitHub fires the signed webhook → `cdn-publisher` verifies the staged file's SHA-256 and promotes it atomically into `cdn-files/` → live immediately on `https://cdn.example.com/...`.
