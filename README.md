# muse-warden

Lightweight single-container Python 3.12 daemon wrapping [`vendor/muse-cli`](vendor/muse-cli) in-process to keep 30–50 isolated Muse accounts awake on low-CPU hosts (Oracle ARM64 2 OCPU / 6GB RAM), with a self-hosted Admin Web UI and channel-agnostic hooks for Phase 2 chat bridges.

## Key Features
- **In-process `muse_cli.gateway`**: isolated per-account cookies, `vm_id`, `node_id`, and 15-minute token cache without spawning subprocesses.
- **Resilient Keep-Alive**: short-lived `chat.unread_count` probes + automatic WS `502/503/504` sleep detection & `/api/hatch/vm/wake` (using cached `vm_id` + Bearer `access_token`), `8 × 8s` waking retries (~64s budget) -> `ERROR` + 60m slow-retry, progressive `send_message()` wake ladder (`3s -> 4s -> 6s -> 10s -> 15s -> 22s`, 60s total), immediate stop on `COOKIE_EXPIRED`, adaptive HTTP 429 throttling, and a global Circuit Breaker (default `min_accounts=25`).
- **2 OCPU Concurrency Hygiene**: bounded `ThreadPoolExecutor` (6 workers), staggered jitter, separate interactive vs background lanes, and per-account `asyncio.Lock`.
- **Self-Hosted Admin UI**: FastAPI + SSE + Alpine.js bundled locally (0 external CDNs), bulk import (`acc-01`, `acc-02`, ...), async staggered Wake All with cancel, live `auth/check` on cookie paste.
- **Ephemeral Test Chat**: right-side drawer for `ALIVE` accounts supporting burst sends + ~2s history polling, bounded auto-wake, optional session-only system prompt, zero message persistence on VPS, and automatic remote `session.delete` + background orphan sweeper (`WARDEN_TEST_CHAT_IDLE_TTL_SEC`).
- **Security**: SQLite WAL with Fernet-encrypted credentials (`WARDEN_MASTER_KEY` fail-fast), Fail-Closed `cf_access` JWT + cached JWKS default, stdlib `scrypt` backup Basic Auth, and strict log/SSE redaction.

## Clone & Quick Start

```bash
git clone --recurse-submodules https://github.com/thanhtd-uk/muse-warden.git
cd muse-warden
```

See [docs/OPERATIONS.md](docs/OPERATIONS.md) for local Docker lab, backups, and Oracle ARM-2 deployment, and [docs/PHASE2_CHANNELS.md](docs/PHASE2_CHANNELS.md) for the channel-agnostic Phase 2 design.
