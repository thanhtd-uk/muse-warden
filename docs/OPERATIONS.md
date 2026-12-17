# Operations Runbook (`muse-warden`)

## 1. Local Lab on Windows (Docker Desktop)

1. Generate a Fernet master key (never commit or reuse across environments):
   ```powershell
   uv run python -m muse_warden keygen
   ```
2. Copy `.env.example` to `.env`, set `WARDEN_MASTER_KEY=<generated-key>` and keep `WARDEN_AUTH_MODE=none` for local lab only.
3. Ensure `./data` exists and start the container:
   ```powershell
   mkdir data -Force
   docker compose up --build -d
   ```
4. Verify:
   - `http://127.0.0.1:8080/healthz` returns HTTP `200` with body `ok`.
   - `http://127.0.0.1:8080/` opens the self-hosted Admin Web UI (no external CDN requests).

### Live Lab Findings (Muse VM Lifecycle)
- Muse VMs hibernate after **~10 minutes** of chat/inference inactivity, surfacing as `Refused WebSocket upgrade: 502` on `wss://hatch.metaaivm.com/v1/noise` (while `GET /api/session` still returns `vm_id`).
- Lightweight read probes (`vm.health`, `chat.unread_count`) and proactive `/api/hatch/vm/wake` calls while awake do not reset the ~10-minute idle timer.
- **Measured real wake latency**: With `WARDEN_WAKING_RETRY_DELAY_SEC=3` and `WARDEN_WAKING_MAX_RETRIES=10` on live lab (`acc-test`), `WAKE_SENT` (`attempt=1/10`) fired at `16:44:01.583` and `PROBE_OK` (`WAKING -> ALIVE`) succeeded on the very first 3s re-probe at `16:44:05.258` (**~3.68s total**, including 1.05s WS probe).
- `muse-warden` automatically detects WS `502/503/504`, calls `/api/hatch/vm/wake`, and production defaults are tuned to **`WARDEN_WAKING_RETRY_DELAY_SEC=8`** and **`WARDEN_WAKING_MAX_RETRIES=8`** (~8s first check + up to ~64s slow-boot budget). For interactive chat, `MuseAccountService.send_message()` uses progressive wake-waits (`3s -> 4s -> 6s -> 10s -> 15s -> 22s`, 60s total).
- Recommended production interval: **`WARDEN_DEFAULT_INTERVAL_SEC=600`** (`chat.poke` keep-alive investigation is intentionally deferred post-v1).

---

## 2. Backup & Master Key Separation Policy (CRITICAL)

- **Never store `WARDEN_MASTER_KEY` inside `/data` or alongside database backups.**
  - Keep `WARDEN_MASTER_KEY` in an external password manager (Bitwarden / 1Password).
  - Keep `.env` on the VPS with `chmod 600 .env`.
- **Safe hot backup of SQLite WAL (`/data/warden.db`)**:
  Do NOT `cp` `/data/warden.db` directly while the daemon is writing without copying WAL or using SQLite's online backup API. Use Python's `sqlite3.Connection.backup()` inside the running container:
  ```bash
  mkdir -p ./backups
  docker exec muse-warden python -c "
  import sqlite3
  src = sqlite3.connect('/data/warden.db')
  dst = sqlite3.connect('/data/warden-backup.db')
  with dst:
      src.backup(dst)
  src.close(); dst.close()
  "
  mv ./data/warden-backup.db "./backups/warden-$(date +%F-%H%M).db"
  ```
  The backed-up `.db` still has all cookies and channel secrets Fernet-encrypted; restoring it requires the matching `WARDEN_MASTER_KEY` from your password manager.

---

## 3. ARM64 Build & Deployment on Oracle VPS (`ARM-2`)

### Option A — Cross-build ARM64 image on Windows / CI
```powershell
docker buildx build --platform linux/arm64 --load -t muse-warden:arm64 .
```

### Option B — Build natively on Oracle ARM-2 (`aarch64`)
1. Clone repository with submodules to the VPS (e.g. `/opt/muse-warden`):
   ```bash
   git clone --recurse-submodules https://github.com/thanhtd-uk/muse-warden.git /opt/muse-warden
   ```
2. Prepare data directory with UID/GID `1000` (matching non-root `warden` user inside container):
   ```bash
   mkdir -p /opt/muse-warden/data
   chown -R 1000:1000 /opt/muse-warden/data
   ```
3. Configure `.env` for production (fail-closed `cf_access`):
   ```ini
   WARDEN_MASTER_KEY=<from-password-manager>
   WARDEN_AUTH_MODE=cf_access
   CF_ACCESS_TEAM_DOMAIN=<your-team>.cloudflareaccess.com
   CF_ACCESS_AUD=<your-access-policy-aud>
   CF_ACCESS_ALLOWED_EMAILS=<your-email>
   ```
   Set strict permissions: `chmod 600 .env`.
4. Build and start:
   ```bash
   docker compose up --build -d
   docker compose logs -f muse-warden
   ```

### Optional — Cloudflare WARP Sidecar for Datacenter IPs (Oracle Cloud)
If `muse.ai/api/session` returns `unavailable` (`retryable`) or `/api/hatch/token` returns `401` from a datacenter IP, enable the lightweight non-root `wireproxy` + `wgcf` pure-WireGuard WARP sidecar (`docker-compose.warp.yml`, `mem_limit: 64m`, zero `NET_ADMIN`, built-in `/readyz` + self-healing watchdog) or point `WARDEN_PROXY_URL` to a clean US/JP proxy in `.env`:
```ini
COMPOSE_FILE=docker-compose.yml:docker-compose.warp.yml
WARDEN_PROXY_URL=socks5h://warp:1080
WARDEN_PROXY_WSS_MODE=hybrid
WARDEN_VOICE_PROXY_WSS_MODE=always
```
In `hybrid` mode, newly minted `hatch_token`s activate cleanly through WARP (~565ms once per 15 minutes), while subsequent Noise-XX WebSocket probes run directly from the VPS at ~144ms latency. Meanwhile, `WARDEN_VOICE_PROXY_WSS_MODE=always` (the default when `WARDEN_PROXY_URL` is configured) pins Voice Test Call WSS signaling to the proxy (only a few KB of control traffic) without affecting WebRTC audio latency (browser RTP still goes directly to Cosmos EdgeRay `:3478`).

---

## 4. End-to-End Verification Checklist (Tunnel + Cloudflare Access)

1. **Container & non-root check**:
   - `docker exec muse-warden id` -> `uid=1000(warden) gid=1000(warden)`
   - `curl -fsS http://127.0.0.1:8080/healthz` -> `ok`
2. **Fail-closed unauthenticated check on localhost**:
   - `curl -i http://127.0.0.1:8080/api/system` -> `401` (`Missing Cloudflare Access token`)
3. **End-to-end via Tunnel (`https://muse-warden.example.com`)**:
   - In an incognito browser, open `https://muse-warden.example.com`: must hit Cloudflare Access login first.
   - Sign in with an unauthorized email -> blocked at Cloudflare Access (and even if bypassed, app returns `403`).
   - Sign in with your allowlisted email -> Admin UI loads cleanly, SSE badge shows `SSE Live`, and `curl` from browser devtools shows valid responses.
   - Verify `https://muse-warden.example.com/healthz` returns `ok` (if Access rule excludes `/healthz`, or returns `ok` once authenticated).
4. **Persistence check**:
   - Add 1 test account, run `docker compose restart muse-warden`, reload UI -> account remains intact.

---

## 5. Upgrading & Verifying Ephemeral Test Call on Oracle ARM64 VPS (`v0.2.0`)

1. **Take a hot SQLite WAL backup before pulling/rebuilding** (per Section 2):
   ```bash
   cd /opt/muse-warden
   mkdir -p ./backups
   docker exec muse-warden python -c "
   import sqlite3
   src = sqlite3.connect('/data/warden.db')
   dst = sqlite3.connect('/data/warden-backup.db')
   with dst:
       src.backup(dst)
   src.close(); dst.close()
   "
   mv ./data/warden-backup.db "./backups/warden-pre-v0.2.0-$(date +%F-%H%M).db"
   ```
2. **Pull release & sync `vendor/muse-cli` submodule (`v0.3.31`)**:
   ```bash
   git fetch --tags origin
   git checkout main && git pull --ff-only
   git submodule update --init --recursive
   git -C vendor/muse-cli log -n 1 --oneline
   ```
3. **Optional `.env` Test Call tuning** (all have safe defaults in `config.py`):
   - `WARDEN_TEST_CALL_HEARTBEAT_INTERVAL_SEC=20` (must remain `< WARDEN_TEST_CALL_HEARTBEAT_TTL_SEC`)
   - `WARDEN_TEST_CALL_HEARTBEAT_TTL_SEC=180`
   - `WARDEN_TEST_CALL_MAX_DURATION_SEC=1800`
   - `WARDEN_TEST_CALL_MAX_CONCURRENT=3`
4. **Rebuild & start on ARM64** (automatically uses `docker-compose.warp.yml` if `COMPOSE_FILE` is set in `.env`; SQLite creates `test_voice_calls` table automatically on startup):
   ```bash
   docker compose up --build -d
   docker compose logs --tail=60 -f muse-warden
   ```
5. **Ephemeral Test Call Verification (Tunnel HTTPS + Split-Egress)**:
   - Open the Cloudflare Access HTTPS URL in Chromium (`window.isSecureContext === true`) and check one `ALIVE` account via **Call -> Check Capabilities**.
   - **Autoplay & two-way audio**: Click **Start Call** and verify `Live` state (`PC: connected`, `ICE: connected`, `DTLS: connected`) and audio playback without requiring the fallback tap button.
   - **Split-egress media & latency check**: Verify inside **Diagnostics** that the selected pair routes directly from your browser to Cosmos EdgeRay (`:3478` UDP primary, or TCP passive fallback on UDP-restricted networks) with acceptable RTT/jitter (remember VPS handles signaling/WARP while your browser handles RTP directly to EdgeRay).
   - **Keepalive >60s**: Hold the call past `01:15` and verify STUN consent counters keep climbing without dropping audio.
   - **Tab reload/close & Main Chat isolation**: Reload tab (`F5`) mid-call, confirm `Pending call cleanup` returns to `0`, and verify via **Test Chat** (or `muse.ai`) that main chat has zero leaked call transcript or leftover side chat.
6. **Rollback (if needed)**:
   ```bash
   docker compose down
   git checkout <previous-commit-or-tag>
   git submodule update --init --recursive
   cp ./backups/warden-pre-v0.2.0-<timestamp>.db ./data/warden.db
   docker compose up --build -d
   ```

---

## 6. Long-Lived Sessions (`Set-Cookie` Rotation + Native One-Tap) & Offline MV3 Extension SOP

`muse-warden` automatically persists `Set-Cookie` rotations on every `muse.ai` HTTPS response (including sleeping `/api/session` responses), refreshes `/api/session` every 12h, and runs `muse.ai`'s native **One-Tap Silent Renewal** (`/api/auth/native/restart` → `/saved-accounts` → `/one-tap-login`) proactively every **5 days (120h)** (before the 168h admission cliff) and reactively on `HTTP 401` whenever an account's cookie jar includes `__Host-hatch_one_tap`.

### Zero-Friction Incognito Cookie Capture (No Cloudflare Access Friction)
1. Click **Extension** in the `muse-warden` topbar and download `muse-warden-extension.zip` (`GET /api/extension.zip`).
2. Unzip → open `chrome://extensions/` → enable **Developer mode** → **Load unpacked** → open **Details** and turn on **Allow in Incognito**.
3. Turn on a clean US VPN, log into each `muse.ai` account in a fresh **Incognito** window (accept **Save Login / One-Tap** if prompted), press `Alt+Shift+M`, verify the green `One-Tap 90d ✓` pill, and click **+ Hàng đợi & Đóng** (or **Copy Cookie & Đóng** for a single account). The extension closes the Incognito window automatically without logging out.
4. Turn off VPN, open `muse-warden`, click **Copy & Xóa** in the extension popup, and paste all queued lines once into **Bulk Import** with **Smart Upsert** enabled. `muse-warden` automatically matches existing accounts by `vm_id` / slug / name and revives them in place.
