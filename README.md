# EchoVR CDN Publisher

Self-hosted staging upload portal and 2-person GitHub `manifest.json` promoter for a local static CDN.

- **Discord OAuth2 portal (`publish.example.com`):** Checks server membership and required role ID(s) from `discordconfig.json` (hot-reloaded on every request, no Discord bot required).
- **Multi-GB chunked uploads:** Slices uploads in the browser into ≤25 MiB chunks (below Cloudflare's 100 MiB proxy cap), reassembles into private `staging/`, computes SHA-256, and displays a copy-paste `manifest.json` snippet.
- **2-person approval via GitHub repo (public audit trail):** Only files whose path & exact SHA-256 are merged into `manifest.json` on your protected branch are promoted into `cdn-files/`. Because uploads are gated by Discord roles and the repo holds only hashes/paths (no binaries), the manifest repo can be **public** for full transparency.
- **Instant GitHub Webhook + Polling fallback:** Promotes immediately on PR merge via HMAC-SHA256 verified webhooks (`POST /webhooks/github`), plus a 60-second polling fallback and a manual **Sync from GitHub Now** button.

---

## 1. Build the Standalone Executables

```powershell
cargo build --release
```

This builds two standalone executables in `target\release\`:
- **`cdn-publisher.exe`** — Runs on your **primary** CDN host (Discord staging portal + GitHub manifest promoter).
- **`cdn-failover.exe`** — Runs on any **failover / backup** CDN host (read-only mirror that syncs live files immediately from primary and verifies every SHA-256 against GitHub `manifest.json`).

Copy `target\release\cdn-publisher.exe` onto your primary CDN host into your CDN directory (e.g., `C:\echovr-cdn\`).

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
5. *(With failover enabled)* GitHub also fires the failover webhook → `cdn-failover` pulls the newly approved file from primary (with automatic retry if primary is still promoting), verifies its SHA-256 against `manifest.json`, and promotes it live on your backup tunnel (e.g., `https://cdn2.example.com/...`).

---

## 7. Failover / Backup CDN Server (`cdn-failover.exe`)

The failover server runs **no Discord auth, no staging uploads, and no portal UI**—it watches the same GitHub `manifest.json`, pulls missing/updated files from your primary CDN using resumable HTTP `Range` downloads, verifies every file's SHA-256 against `manifest.json` before going live, and serves `cdn-files/` through its own Caddy + `cloudflared` tunnel.

### Folder Layout on the Failover Server

```text
C:\echovr-cdn-failover\
├── Caddyfile
├── cdn-failover.exe
├── failoverconfig.json       <-- Copied from failoverconfig.example.json
├── start-failover.bat
├── failover-audit.jsonl      <-- Created automatically
├── trash\                    <-- Soft-deleted files removed from manifest.json
└── cdn-files\                <-- ONLY folder served publicly by Caddy
```

### Failover `Caddyfile`

Route `/webhooks/github` to `cdn-failover.exe` (`127.0.0.1:8082`) and serve `cdn-files/` for everything else—so your failover server only needs **one** Cloudflare Tunnel route (e.g., `cdn2.example.com` → `http://127.0.0.1:8080`):

```caddyfile
127.0.0.1:8080 {
    handle /webhooks/github {
        reverse_proxy 127.0.0.1:8082
    }

    handle {
        @blocked not method GET HEAD
        respond @blocked 405

        root * C:\echovr-cdn-failover\cdn-files

        file_server {
            hide .git .DS_Store
        }

        @compressible path *.json *.txt *.sig
        encode @compressible zstd gzip

        header Cache-Control "no-store"
        header Access-Control-Allow-Origin *
        header X-Content-Type-Options "nosniff"
    }
}
```

### Failover Setup Steps

1. **Create a second Cloudflare Tunnel** on the failover server and add a **Published application** route:
   - **Subdomain:** `cdn2` *(or `cdn-backup`)* | **Domain:** `example.com`
   - **Service Type:** `HTTP` | **URL:** `127.0.0.1:8080`
   - Add `cdn2.example.com` to your Cloudflare **Bypass cache** rule as well (change operator from `equals` to `is in`: `cdn.example.com`, `cdn2.example.com`).
2. **Create `failoverconfig.json`** (from `failoverconfig.example.json`) pointing `primary_cdn_base_url` at `https://cdn.example.com` and `github` at your `cdn-manifest` repo.
3. **Add a second GitHub Webhook** on `cdn-manifest` for instant sync on merge:
   - **Payload URL:** `https://cdn2.example.com/webhooks/github`
   - **Content type:** `application/json`
   - **Secret:** same string as `github.webhook_secret` in `failoverconfig.json`
   - **Events:** Just the `push` event
   - *(Even if a webhook is missed, `cdn-failover.exe` also polls `manifest.json` every 30s using free ETag `304` checks, and automatically retries with `5s → 15s → 30s → 60s` backoff if the primary is still promoting a large file.)*
4. **Startup batch file (`start-failover.bat`):**
   ```bat
   @echo off
   setlocal

   set "CDN_DIR=C:\echovr-cdn-failover"
   set "CADDY_EXE=C:\path\to\caddy.exe"
   set "FAILOVER_EXE=C:\echovr-cdn-failover\cdn-failover.exe"

   tasklist /FI "IMAGENAME eq cloudflared.exe" 2>NUL | find /I "cloudflared.exe" >NUL
   if errorlevel 1 (
       net start cloudflared >NUL 2>&1
   )

   tasklist /FI "IMAGENAME eq cdn-failover.exe" 2>NUL | find /I "cdn-failover.exe" >NUL
   if errorlevel 1 (
       start "CDN Failover" "%FAILOVER_EXE%" --config "%CDN_DIR%\failoverconfig.json"
   )

   tasklist /FI "IMAGENAME eq caddy.exe" 2>NUL | find /I "caddy.exe" >NUL
   if errorlevel 1 (
       cd /d "%CDN_DIR%"
       "%CADDY_EXE%" run --config "%CDN_DIR%\Caddyfile"
   )

   endlocal
   ```
5. **Check failover health locally:** `curl.exe http://127.0.0.1:8082/status` shows every manifest file's sync state (`live` vs `pending`) and recent audit events.

### Running the Failover Server in Docker Compose (Linux / NAS / Windows)

You can run **`cdn-failover`**, **Caddy**, and **`cloudflared`** together in Docker with **zero host ports exposed**:

1. Clone this repo onto your failover machine and copy the template files:
   ```bash
   cp failoverconfig.example.json failoverconfig.json
   cp Caddyfile.failover.example Caddyfile.failover
   mkdir -p cdn-files trash logs
   ```
2. Edit **`failoverconfig.json`** with two Docker-specific values (plus your primary URL, repo, and webhook secret):
   ```json
   "bind_addr": "0.0.0.0:8082",
   "audit_log_path": "logs/failover-audit.jsonl",
   ```
3. Create a `.env` file with your failover tunnel token from Cloudflare Zero Trust:
   ```text
   CLOUDFLARED_TOKEN=eyJhIjoi...your_failover_tunnel_token...
   ```
4. In Cloudflare Zero Trust → your failover tunnel → **Routes**, point `cdn2.example.com` to **`http://caddy:8080`** (using the Docker service name `caddy`, not `127.0.0.1`).
5. Build and start the stack:
   ```bash
   docker compose -f docker-compose.failover.yml up -d --build
   ```
6. Check logs or sync status anytime:
   ```bash
   docker compose -f docker-compose.failover.yml logs -f failover
   docker compose -f docker-compose.failover.yml exec caddy wget -qO- http://failover:8082/status
   ```

### How Clients Fail Over Automatically
- **Launcher Multi-Mirror (Free):** Configure both `https://cdn.example.com/` and `https://cdn2.example.com/` in your launcher's mirror list—it probes both concurrently via `randomDownloadTestFile` and automatically falls back to the healthy mirror if primary goes down.
- **Single-URL Failover (Optional):** Use Cloudflare Load Balancing (or swap the `cdn` tunnel route) to point `cdn.example.com` at the backup tunnel during an outage.

---

## 8. Ed25519 Package & Manifest Signing (`cdn-sign`)

To ensure neither a compromised CDN host nor an unapproved GitHub commit can serve tampered packages, signing keys live exclusively inside a protected **`cdn-signing` GitHub Environment** on your `cdn-manifest` repository, while `cdn-publisher`, `cdn-failover`, and `EVR-Runtime` pin only the public keys.

1. **Generate a signing keypair** (once, on a trusted machine):
   ```powershell
   .\cdn-sign.exe keygen --out cdn1.key --label CDN1
   ```
   - Store the contents of `cdn1.key` in your `cdn-manifest` repository's **`cdn-signing`** GitHub Environment secret as `CDN_SIGNING_KEY` (and then delete or archive `cdn1.key` offline).
   - Add the printed `CDN1 <base64_pubkey>` line to:
     - `EVR-Runtime/keys/cdn_pinned.txt`
     - `signing.trusted_keys` in `publisherconfig.json` and `failoverconfig.json`.
2. **Backfill existing live packages without changing archive bytes (zero redownload)**:
   ```powershell
   .\cdn-sign.exe enrich-manifest --manifest path\to\cdn-manifest\manifest.json --cdn-dir C:\echovr-cdn\cdn-files
   ```
   Open a PR on `cdn-manifest` (`main`) with the enriched `manifest.json` (`size` and `content_hashes` added; archive SHA-256s unchanged).
3. **Install the signing workflow** from `cdn-manifest-sign.yml.example` into `cdn-manifest/.github/workflows/sign-manifest.yml`.
   - When a PR merges to `main`, the `cdn-signing` Environment workflow signs `manifest.json.sig` (with a monotonic `serial`, no hard expiry) and `sigs/<path>.sig` for every file, and pushes an atomic commit to the `signed` branch.
   - Point `github.branch` in `publisherconfig.json` and `failoverconfig.json` at `"signed"` and enable `require_signed_manifest` and `require_signed_packages`.
   - Existing `EVR-Runtime` clients reading `main/manifest.json` remain unaffected while signed clients verify `signed/manifest.json.sig` and `<path>.sig` in place with zero redownload.
