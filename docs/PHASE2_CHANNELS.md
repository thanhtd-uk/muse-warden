# Phase 2 Architecture: Channel-Agnostic Bridges (Lark Demo & Future Channels)

## 1. Design Principle: Core is Channel-Agnostic

`muse-warden` v1 treats chat channels as replaceable adapters behind a clean boundary:
- Core service ([`MuseAccountService`](../src/muse_warden/service.py)) exposes:
  - `send_message(account_id, text, session_id=None, on_event=None, wait_timeout=60.0) -> ChatReply`
  - `list_sessions(account_id) -> list[dict]`
- Channel adapters implement [`ChannelAdapter`](../src/muse_warden/channels/base.py).
- Persistence uses the generic `channel_bindings` table (`account_id`, `channel_type`, `enabled`, `config_enc`, `config_public_json`), with zero Lark-specific columns in core tables.
- Admin auth middleware ([`AdminAuthMiddleware`](../src/muse_warden/auth.py)) bypasses `/channels/*` (and `/lark/*`) so each adapter enforces its own inbound signature verification.

Because **Lark is only a small demo channel** (and a custom self-built channel may replace it later), **do not hardcode Lark concepts into `service.py`, `db.py`, or `runtime.py`**.

---

## 2. Phase 2 Warm Window (10 Minutes) Plan

`AccountRuntime` already reserves `_active_gw` and `_warm_until`. When Phase 2 adds live chat traffic:
1. `send_message()` keeps the Noise WebSocket open for `10 minutes` after the last message on that account (`_warm_until = now + 600`).
2. While warm, subsequent messages reuse `_active_gw` under `AccountRuntime.lock` without paying the 2–3s TLS/Noise handshake.
3. Once idle past `_warm_until`, the scheduler closes `_active_gw` cleanly and returns the account to short-lived periodic probes.

---

## 3. Lark Demo Adapter & Pre-Phase-2 Quota Checklist

Before enabling 30–50 Lark custom apps on one Lark Tenant (for the demo):
1. Check tenant quota in **Lark Admin -> Billing -> My Quota**:
   - Free/Starter plans cap **10,000 Basic API calls/month** shared across all custom apps in the tenant, plus custom app count & concurrent WebSocket Long-Connection limits.
2. Prefer **WebSocket Long-Connection** per demo bot where quota permits (avoids exposing `/lark/*` webhooks through Cloudflare Access).
3. Put API call metering / rate guards inside the `lark_bridge` adapter only — never leak Lark quota workarounds into `muse-warden` core.
4. When moving to a self-built chat channel later, implement a new `ChannelAdapter` calling `MuseAccountService.send_message(...)` and disable `lark_bridge`.
