function newChatState(gen = 0, accountId = "", open = false) {
  return {
    gen,
    open,
    accountId,
    pickerSearch: "",
    chatId: null,
    museSessionId: null,
    hasSent: false,
    sending: false,
    closing: false,
    deleted: false,
    showInstructions: false,
    instructions: "",
    instructionsApplied: false,
    draft: "",
    localSeq: 0,
    localMessages: [],
    serverMessages: [],
    lastWakeMs: null,
    errorMsg: "",
    pendingCleanupMsg: "",
    deliveryUnknown: false,
    cookieExpired: false,
    sessionExpired: false,
    cleanupDeferred: false,
    cleanupDeferredState: "",
    expiresAtMs: 0,
    expiryTimer: null,
    waitingReply: false,
    inFollowUp: false,
    waitStartedAt: 0,
    lastHistoryChangeAt: 0,
    lastSignature: "",
    pollInFlight: false,
    pollTimer: null,
    tickTimer: null,
    nowTick: Date.now(),
    pendingApprovals: [],
    resolvedApprovalIds: new Set(),
    decidingApprovalId: null,
    approvalsVersion: 0,
    reconnectAttempts: 0,
    reconnectTimer: null,
    streamEs: null,
    streamConnected: false,
    streamingMsg: null,
    liveActivity: "",
    traceStartedAt: 0,
    traceSteps: [],
    showTimeline: false,
    mediaBlobs: {},
  };
}

function newCallState(gen = 0, accountId = "", open = false) {
  return {
    gen,
    open,
    secureContext: Boolean(window.isSecureContext),
    accountId,
    pickerSearch: "",
    callId: null,
    clientCallKey: null,
    museSessionId: null,
    isolatedSession: true,
    phase: "idle",
    ending: false,
    errorMsg: "",
    pendingCleanupMsg: "",
    cleanupDeferred: false,
    cleanupDeferredState: "",
    lastWakeMs: null,
    capabilitiesLoading: false,
    capabilities: null,
    activeVoiceName: "",
    opusPt: null,
    opusPtMatchesCosmos: true,
    gatewayAlive: true,
    needsAudioTap: false,
    hasLocalMic: false,
    muted: false,
    micLevelPct: 0,
    mics: [],
    selectedMicId: "",
    startedAtMs: 0,
    elapsedSec: 0,
    leaseDeadlineMs: 0,
    maxDeadlineMs: 0,
    iceState: "new",
    dtlsState: "new",
    pcState: "new",
    showDiagnostics: false,
    stats: { pair: "—", rttJitter: "—", stun: "—", rtp: "—" },
    pc: null,
    localStream: null,
    audioCtx: null,
    meterTimer: null,
    statsTimer: null,
    clockTimer: null,
    heartbeatTimer: null,
    disconnectGraceTimer: null,
  };
}

function makeCallIdempotencyKey() {
  if (window.crypto && typeof window.crypto.randomUUID === "function") {
    return window.crypto.randomUUID();
  }
  return "ck-" + Date.now().toString(36) + "-" + Math.random().toString(36).slice(2, 12);
}

function preferOpusOnPeer(pc) {
  try {
    if (!pc || typeof pc.getTransceivers !== "function") return;
    if (!window.RTCRtpSender || typeof RTCRtpSender.getCapabilities !== "function") return;
    const caps = RTCRtpSender.getCapabilities("audio");
    if (!caps || !Array.isArray(caps.codecs) || caps.codecs.length === 0) return;
    const opus = caps.codecs.filter((c) => (c.mimeType || "").toLowerCase() === "audio/opus");
    const rest = caps.codecs.filter((c) => (c.mimeType || "").toLowerCase() !== "audio/opus");
    if (opus.length === 0) return;
    const ordered = [...opus, ...rest];
    for (const tr of pc.getTransceivers()) {
      if (typeof tr.setCodecPreferences === "function") {
        tr.setCodecPreferences(ordered);
      }
    }
  } catch (_) {}
}

function sameChatMessage(draft, id, seq) {
  if (draft.id && id) return draft.id === id;
  return draft.seq != null && draft.seq === seq;
}

function draftMatchesHistory(draft, message) {
  if (message.seq != null && draft.seq != null && message.seq < draft.seq) return false;
  return sameChatMessage(draft, message.id, message.seq);
}

function chatSessionGone(err) {
  return err.status === 404 || (err.status === 409 && err.chatCode === "session_closed");
}

const _EPHEMERAL_COOKIE_NAMES = new Set([
  "hatch_native_auth_csrf",
  "hatch_native_auth_state",
  "hatch_native_auth_temp",
  "hatch_native_auth_save_login",
  "hatch_native_auth_provider_sso",
  "hatch_native_auth_provider_disclosure",
  "hatch_native_auth_provider_completion",
  "oauth_csrf_token",
  "hatch_post_login_oauth_url",
]);

function _isMuseCookieDomain(domain) {
  if (!domain) return true;
  const d = String(domain).trim().toLowerCase();
  return d === "muse.ai" || d === ".muse.ai";
}

function splitLabeledCookieLine(raw) {
  const s = (raw || "").trim();
  if (!s || s.startsWith("{") || s.startsWith("[") || s.startsWith("#") || /[\r\n]/.test(s)) {
    return { label: "", body: raw || "" };
  }
  const pipeIdx = s.indexOf("|");
  if (pipeIdx > 0) {
    const left = s.slice(0, pipeIdx).trim();
    const right = s.slice(pipeIdx + 1).trim();
    if (left && right && !left.includes("=") && !left.includes(";")) {
      return { label: left, body: right };
    }
  }
  const tabParts = s.split("\t");
  if (tabParts.length === 2) {
    const left = tabParts[0].trim();
    const right = tabParts[1].trim();
    if (left && right && !left.includes("=") && !left.includes(";")) {
      return { label: left, body: right };
    }
  }
  return { label: "", body: raw || "" };
}

function inspectPastedCookies(raw, { detectMulti = false } = {}) {
  const text = String(raw || "").trim();
  if (!text) return null;

  const nonCommentLines = text
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l && !l.startsWith("#"));
  const looksNetscape = nonCommentLines.some(
    (l) => l.replace(/^#HttpOnly_/, "").split("\t").length >= 7
  );

  if (detectMulti && nonCommentLines.length >= 2 && !looksNetscape) {
    let singleJson = false;
    if (text.startsWith("{") || text.startsWith("[")) {
      try {
        JSON.parse(text);
        singleJson = true;
      } catch (_) {}
    }
    if (!singleJson) {
      return {
        kind: "multi",
        isMulti: true,
        lineCount: nonCommentLines.length,
        text: `Phát hiện ${nonCommentLines.length} dòng tài khoản (Hàng đợi Extension).`,
      };
    }
  }

  const { label, body } = splitLabeledCookieLine(text);
  const trimmed = body.trim();
  const map = Object.create(null);

  if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
    try {
      const parsed = JSON.parse(trimmed);
      if (Array.isArray(parsed)) {
        for (const item of parsed) {
          if (!item || typeof item !== "object") continue;
          if (!_isMuseCookieDomain(item.domain)) continue;
          const k = String(item.name || "").trim();
          const v = String(item.value || "").trim();
          if (k && v && !_EPHEMERAL_COOKIE_NAMES.has(k)) map[k] = v;
        }
      } else if (parsed && typeof parsed === "object") {
        const inner =
          parsed.cookies && typeof parsed.cookies === "object" && !Array.isArray(parsed.cookies)
            ? parsed.cookies
            : parsed;
        for (const [rk, rv] of Object.entries(inner)) {
          if (rv == null || typeof rv === "object") continue;
          const k = String(rk).trim();
          const v = String(rv).trim();
          if (k && v && !_EPHEMERAL_COOKIE_NAMES.has(k)) map[k] = v;
        }
      }
    } catch (_) {
      return {
        kind: "bad",
        isMulti: false,
        text: "✗ JSON cookie không hợp lệ — hãy kiểm tra lại đoạn dán.",
      };
    }
  } else if (looksNetscape) {
    for (const line of body.split(/\r?\n/)) {
      const cleaned = line.replace(/^#HttpOnly_/, "");
      const s = cleaned.trim();
      if (!s || s.startsWith("#")) continue;
      const cols = cleaned.split("\t");
      if (cols.length >= 7 && _isMuseCookieDomain(cols[0])) {
        const k = String(cols[5] || "").trim();
        const v = String(cols[6] || "").trim();
        if (k && v && !_EPHEMERAL_COOKIE_NAMES.has(k)) map[k] = v;
      }
    }
  } else if (
    !/[\s;\t]/.test(trimmed) &&
    !trimmed.toLowerCase().startsWith("hatch_sess=") &&
    trimmed.includes(".v1") &&
    trimmed.length >= 20
  ) {
    map.hatch_sess = trimmed;
  } else {
    const stripped = trimmed.replace(/^cookie:\s*/i, "");
    for (const part of stripped.split(";")) {
      const idx = part.indexOf("=");
      if (idx <= 0) continue;
      const k = part.slice(0, idx).trim();
      const v = part.slice(idx + 1).trim();
      if (k && v && !_EPHEMERAL_COOKIE_NAMES.has(k)) map[k] = v;
    }
  }

  const count = Object.keys(map).length;
  const hasSess = Boolean(map.hatch_sess);
  const hasOneTap = Boolean(map["__Host-hatch_one_tap"]);
  if (!hasSess) {
    return {
      kind: "bad",
      isMulti: false,
      label,
      cookiePart: body,
      count,
      hasOneTap: false,
      text: "✗ Chưa tìm thấy cookie hatch_sess hợp lệ của muse.ai.",
    };
  }
  const labelHint = label ? ` · tên: ${label}` : "";
  if (hasOneTap) {
    return {
      kind: "ok",
      isMulti: false,
      label,
      cookiePart: body,
      count,
      hasOneTap: true,
      text: `✓ Đủ bộ One-Tap (${count} cookies · có __Host-hatch_one_tap 90 ngày${labelHint}) — tự gia hạn ngầm liên tục.`,
    };
  }
  return {
    kind: "warn",
    isMulti: false,
    label,
    cookiePart: body,
    count,
    hasOneTap: false,
    text: `⚠ Chỉ có phiên ngắn hạn (${count} cookie, thiếu __Host-hatch_one_tap${labelHint}) — acc sẽ chỉ sống ~7 ngày. Khuyên lấy bằng Extension.`,
  };
}

document.addEventListener("alpine:init", () => {
  Alpine.data("wardenApp", () => ({
    accounts: [],
    system: {
      circuit_state: "NORMAL",
      bg_concurrency_limit: 3,
      bg_concurrency_default: 3,
      bg_active: 0,
      default_interval_sec: 600,
      counts: {},
      total_accounts: 0,
      wake_all: { running: false, total: 0, completed: 0, succeeded: 0, failed: 0 },
      test_chat_pending_cleanup: 0,
      test_call_pending_cleanup: 0,
    },
    sseConnected: false,
    filterStatus: "ALL",
    search: "",
    busyIds: {},
    toastMsg: "",
    toastTimer: null,
    traceSeq: 0,

    // Modals
    showAddModal: false,
    addForm: { id: "", name: "", cookies: "", vm_id: "", wake_interval_sec: "", notes: "", skip_live_check: false, upsert_existing: true },
    addError: "",
    addBusy: false,

    showBulkModal: false,
    bulkForm: { raw_lines: "", prefix: "acc-", validate_live: false, upsert_existing: true, wake_interval_sec: "" },
    bulkResult: null,
    bulkError: "",
    bulkBusy: false,

    showExtensionModal: false,

    showCookieModal: false,
    cookieTarget: null,
    cookieForm: { cookies: "", skip_live_check: false },
    cookieError: "",
    cookieBusy: false,

    showEditModal: false,
    editTarget: null,
    editForm: { name: "", vm_id: "", wake_interval_sec: "", notes: "", enabled: true },
    editError: "",
    editBusy: false,

    showEventsModal: false,
    eventsTarget: null,
    eventsList: [],
    eventsGen: 0,

    chatState: newChatState(),
    callState: newCallState(),

    async init() {
      window.addEventListener("pagehide", () => {
        this.cleanupTestChatOnUnload();
        this.cleanupTestCallOnUnload();
      });
      await this.refreshAll();
      this.connectSse();
      setInterval(() => {
        if (!this.sseConnected) this.refreshAll();
      }, 15000);
    },

    toast(msg) {
      this.toastMsg = msg;
      clearTimeout(this.toastTimer);
      this.toastTimer = setTimeout(() => { this.toastMsg = ""; }, 3500);
    },

    async api(url, opts = {}) {
      const res = await fetch(url, {
        headers: { "Content-Type": "application/json", ...(opts.headers || {}) },
        ...opts,
      });
      const ctype = (res.headers.get("content-type") || "").toLowerCase();
      if (!ctype.includes("application/json") && (res.redirected || ctype.includes("text/html"))) {
        const err = new Error("Session expired; please re-authenticate.");
        err.status = 401;
        err.authRequired = true;
        throw err;
      }
      if (!res.ok) {
        let detail = `HTTP ${res.status}`;
        let payload = null;
        try {
          payload = await res.json();
          if (payload && payload.detail) {
            detail = typeof payload.detail === "string" ? payload.detail : JSON.stringify(payload.detail);
          }
        } catch (_) {}
        const err = new Error(detail);
        err.status = res.status;
        err.chatCode = res.headers.get("X-Test-Chat-Error");
        err.callId = payload?.call_id || res.headers.get("X-Test-Call-Id") || null;
        err.callState = payload?.state || null;
        err.errorCode = payload?.error_code || null;
        throw err;
      }
      if (!ctype.includes("application/json")) {
        const err = new Error("Unexpected non-JSON API response.");
        err.status = res.status;
        throw err;
      }
      return res.json();
    },

    async refreshAll() {
      try {
        const [sys, accs] = await Promise.all([
          this.api("/api/system"),
          this.api("/api/accounts"),
        ]);
        this.system = sys;
        this.accounts = accs;
      } catch (err) {
        this.toast(`Load failed: ${err.message}`);
      }
    },

    connectSse() {
      const es = new EventSource("/api/stream");
      es.addEventListener("connected", () => {
        this.sseConnected = true;
      });
      es.addEventListener("account_updated", (e) => {
        const acc = JSON.parse(e.data);
        const idx = this.accounts.findIndex((a) => a.id === acc.id);
        if (idx >= 0) this.accounts.splice(idx, 1, acc);
        else this.accounts.push(acc);
      });
      es.addEventListener("account_deleted", (e) => {
        const { id } = JSON.parse(e.data);
        this.accounts = this.accounts.filter((a) => a.id !== id);
      });
      es.addEventListener("accounts_reloaded", () => {
        this.refreshAll();
      });
      es.addEventListener("system_updated", (e) => {
        this.system = JSON.parse(e.data);
      });
      es.addEventListener("wake_all_progress", (e) => {
        this.system.wake_all = JSON.parse(e.data);
      });
      es.onerror = () => {
        this.sseConnected = false;
      };
    },

    get filteredAccounts() {
      const q = this.search.trim().toLowerCase();
      return this.accounts.filter((a) => {
        if (this.filterStatus !== "ALL" && a.status !== this.filterStatus) return false;
        if (!q) return true;
        return (
          a.id.toLowerCase().includes(q) ||
          a.name.toLowerCase().includes(q) ||
          (a.vm_id || "").toLowerCase().includes(q)
        );
      });
    },

    fmtTime(ts) {
      if (!ts) return "—";
      const d = new Date(ts * 1000);
      return d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
    },

    fmtRel(ts) {
      if (!ts) return "—";
      const diff = Math.round(ts - Date.now() / 1000);
      if (Math.abs(diff) < 60) return diff >= 0 ? `in ${diff}s` : `${-diff}s ago`;
      const mins = Math.round(diff / 60);
      if (Math.abs(mins) < 120) return mins >= 0 ? `in ${mins}m` : `${-mins}m ago`;
      const hrs = Math.round(mins / 60);
      return hrs >= 0 ? `in ${hrs}h` : `${-hrs}h ago`;
    },

    fmtCookieTooltip(acc) {
      const parts = [`Cookies: ${acc.cookie_count || 1}`];
      if (acc.one_tap_ready) {
        parts.push(
          acc.onetap_expires_at
            ? `One-Tap ready (exp ${this.fmtRel(acc.onetap_expires_at)})`
            : "One-Tap 90d ready (auto-renewal enabled)"
        );
      } else {
        parts.push("Sess only (missing __Host-hatch_one_tap — import full cookies via Extension for 30-90d auto-renewal)");
      }
      if (acc.sess_expires_at) parts.push(`hatch_sess exp ${this.fmtRel(acc.sess_expires_at)}`);
      if (acc.cookie_rotated_at) parts.push(`Last auto-renew: ${this.fmtRel(acc.cookie_rotated_at)}`);
      return parts.join(" · ");
    },

    openAdd() {
      this.addForm = { id: "", name: "", cookies: "", vm_id: "", wake_interval_sec: "", notes: "", skip_live_check: false, upsert_existing: true };
      this.addError = "";
      this.showAddModal = true;
    },

    get addCookiePreview() {
      return inspectPastedCookies(this.addForm.cookies, { detectMulti: true });
    },

    get updateCookiePreview() {
      return inspectPastedCookies(this.cookieForm.cookies, { detectMulti: false });
    },

    onAddCookieInput() {
      const split = splitLabeledCookieLine(this.addForm.cookies);
      if (split.label && !this.addForm.name.trim()) {
        this.addForm.name = split.label;
        this.addForm.cookies = split.body;
      }
    },

    moveAddToBulk() {
      const raw = this.addForm.cookies;
      this.closeAddModal();
      this.openBulk();
      this.bulkForm.raw_lines = raw;
      this.bulkForm.upsert_existing = true;
    },

    async submitAdd() {
      this.addError = "";
      this.addBusy = true;
      try {
        const prevIds = new Set(this.accounts.map((a) => a.id));
        const body = {
          id: this.addForm.id.trim() || null,
          name: this.addForm.name.trim() || null,
          cookies: this.addForm.cookies,
          vm_id: this.addForm.vm_id.trim() || null,
          wake_interval_sec: this.addForm.wake_interval_sec ? Number(this.addForm.wake_interval_sec) : null,
          notes: this.addForm.notes,
          skip_live_check: this.addForm.skip_live_check,
          upsert_existing: Boolean(this.addForm.upsert_existing),
        };
        const acc = await this.api("/api/accounts", { method: "POST", body: JSON.stringify(body) });
        this.closeAddModal();
        if (prevIds.has(acc.id)) {
          this.toast(`Updated existing account ${acc.name} (${acc.id})`);
        } else {
          this.toast(`Account added: ${acc.name} (${acc.id})`);
        }
      } catch (err) {
        this.addError = err.message;
      } finally {
        this.addBusy = false;
      }
    },

    openBulk() {
      this.bulkForm = { raw_lines: "", prefix: "acc-", validate_live: false, upsert_existing: true, wake_interval_sec: "" };
      this.bulkResult = null;
      this.bulkError = "";
      this.showBulkModal = true;
    },

    closeAddModal() {
      this.addForm.cookies = "";
      this.showAddModal = false;
    },

    closeBulkModal() {
      this.bulkForm.raw_lines = "";
      this.showBulkModal = false;
    },

    closeCookieModal() {
      this.cookieForm.cookies = "";
      this.showCookieModal = false;
    },

    async submitBulk() {
      this.bulkError = "";
      this.bulkResult = null;
      this.bulkBusy = true;
      try {
        const body = {
          raw_lines: this.bulkForm.raw_lines,
          prefix: this.bulkForm.prefix.trim() || "acc-",
          validate_live: this.bulkForm.validate_live,
          upsert_existing: Boolean(this.bulkForm.upsert_existing),
          wake_interval_sec: this.bulkForm.wake_interval_sec ? Number(this.bulkForm.wake_interval_sec) : null,
        };
        const res = await this.api("/api/accounts/bulk", { method: "POST", body: JSON.stringify(body) });
        this.bulkResult = res;
        if (this.bulkForm.raw_lines === body.raw_lines) {
          // Keep failed-line indexes aligned with Python splitlines() and strip().
          const rows = body.raw_lines.split(/\r\n|[\r\n\u2028\u2029\x0b\x0c\x1c-\x1e\x85]/)
            .filter((s) => !/^[\t \x1f\xa0\u1680\u2000-\u200a\u202f\u205f\u3000]*(?:#|$)/.test(s));
          this.bulkForm.raw_lines = res.results.filter((r) => !r.ok).map((r) => rows[r.index]).join("\n");
        }
        await this.refreshAll();
        this.toast(
          `Created ${res.created_count}, Updated ${res.updated_count || 0} (${res.failed_count} failed)`
        );
      } catch (err) {
        this.bulkError = err.message;
      } finally {
        this.bulkBusy = false;
      }
    },

    openCookie(acc) {
      this.cookieTarget = acc;
      this.cookieForm = { cookies: "", skip_live_check: false };
      this.cookieError = "";
      this.showCookieModal = true;
    },

    async submitCookie() {
      this.cookieError = "";
      this.cookieBusy = true;
      try {
        await this.api(`/api/accounts/${this.cookieTarget.id}/cookie`, {
          method: "PUT",
          body: JSON.stringify(this.cookieForm),
        });
        this.closeCookieModal();
        this.toast(`Cookie updated for ${this.cookieTarget.id}`);
      } catch (err) {
        this.cookieError = err.message;
      } finally {
        this.cookieBusy = false;
      }
    },

    openEdit(acc) {
      this.editTarget = acc;
      this.editForm = {
        name: acc.name,
        vm_id: acc.vm_id || "",
        wake_interval_sec: acc.wake_interval_sec || "",
        notes: acc.notes || "",
        enabled: acc.enabled,
      };
      this.editError = "";
      this.showEditModal = true;
    },

    async submitEdit() {
      this.editError = "";
      this.editBusy = true;
      try {
        const intervalVal = this.editForm.wake_interval_sec;
        const body = {
          name: this.editForm.name.trim(),
          vm_id: this.editForm.vm_id.trim(),
          wake_interval_sec: intervalVal ? Number(intervalVal) : null,
          clear_wake_interval: !intervalVal,
          notes: this.editForm.notes,
          enabled: this.editForm.enabled,
        };
        await this.api(`/api/accounts/${this.editTarget.id}`, {
          method: "PATCH",
          body: JSON.stringify(body),
        });
        this.showEditModal = false;
        this.toast(`Saved ${this.editTarget.id}`);
      } catch (err) {
        this.editError = err.message;
      } finally {
        this.editBusy = false;
      }
    },

    async deleteAccount(acc) {
      if (!confirm(`Delete account ${acc.name} (${acc.id})?`)) return;
      try {
        await this.api(`/api/accounts/${acc.id}`, { method: "DELETE" });
        this.toast(`Deleted ${acc.id}`);
      } catch (err) {
        this.toast(`Delete failed: ${err.message}`);
      }
    },

    isBusy(id) {
      return Object.prototype.hasOwnProperty.call(this.busyIds, id) && Boolean(this.busyIds[id]);
    },

    async runAction(acc, action) {
      this.busyIds = { ...this.busyIds, [acc.id]: true };
      try {
        const res = await this.api(`/api/accounts/${acc.id}/${action}`, { method: "POST" });
        this.toast(`${acc.id}: ${res.status}`);
      } catch (err) {
        this.toast(`${action} failed: ${err.message}`);
      } finally {
        this.busyIds = { ...this.busyIds, [acc.id]: false };
      }
    },

    async startWakeAll() {
      try {
        this.system.wake_all = await this.api("/api/jobs/wake-all", { method: "POST" });
      } catch (err) {
        this.toast(`Wake All error: ${err.message}`);
      }
    },

    async cancelWakeAll() {
      try {
        this.system.wake_all = await this.api("/api/jobs/wake-all/cancel", { method: "POST" });
      } catch (err) {
        this.toast(`Cancel error: ${err.message}`);
      }
    },

    async openEvents(acc) {
      const gen = ++this.eventsGen;
      this.eventsTarget = acc;
      this.eventsList = [];
      this.showEventsModal = true;
      try {
        const events = await this.api(`/api/accounts/${acc.id}/events?limit=50`);
        if (gen === this.eventsGen && this.showEventsModal) this.eventsList = events;
      } catch (err) {
        if (gen === this.eventsGen && this.showEventsModal) this.toast(`Events load failed: ${err.message}`);
      }
    },

    // -- Ephemeral Test Chat ------------------------------------------------

    get aliveAccounts() {
      return this.accounts.filter((a) => a.enabled && a.status === "ALIVE");
    },

    get filteredAliveAccounts() {
      const q = this.chatState.pickerSearch.trim().toLowerCase();
      return this.aliveAccounts.filter((a) => {
        if (a.id === this.chatState.accountId) return true;
        if (!q) return true;
        return a.id.toLowerCase().includes(q) || a.name.toLowerCase().includes(q);
      });
    },

    get chatAccount() {
      if (!this.chatState.accountId) return null;
      return this.accounts.find((a) => a.id === this.chatState.accountId) || null;
    },

    get chatHasRemoteSession() {
      if (this.chatState.sessionExpired || this.chatState.cleanupDeferred) return false;
      return Boolean(
        this.chatState.hasSent ||
          this.chatState.sending ||
          this.chatState.museSessionId ||
          this.chatState.localMessages.some((m) => m.status === "queued" || m.status === "sending" || m.status === "unknown")
      );
    },

    get chatActive() {
      return this.chatState.open && !this.chatState.closing &&
        !this.chatState.sessionExpired && !this.chatState.cleanupDeferred;
    },

    get canComposeTestChat() {
      const acc = this.chatAccount;
      return Boolean(
        acc &&
          acc.enabled &&
          acc.status === "ALIVE" &&
          this.chatActive &&
          !this.chatState.cookieExpired &&
          !this.chatState.deliveryUnknown
      );
    },

    get chatWaitElapsedSec() {
      if (!this.chatState.waitingReply || !this.chatState.waitStartedAt) return 0;
      return Math.max(0, Math.floor((this.chatState.nowTick - this.chatState.waitStartedAt) / 1000));
    },

    get chatInFollowUpWindow() {
      return Boolean(this.chatState.waitingReply && this.chatState.inFollowUp);
    },

    fmtMsgTime(atMs) {
      if (!atMs) return "";
      const d = new Date(atMs);
      return d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
    },

    get chatTimelineHeadline() {
      if (this.chatState.pendingApprovals.length > 0) {
        return "Waiting for your approval…";
      }
      if (this.chatState.streamingMsg) {
        return "Streaming reply…";
      }
      if (this.chatState.liveActivity && (this.chatState.waitingReply || this.chatState.streamConnected)) {
        return this.chatState.liveActivity;
      }
      if (this.chatState.waitingReply) {
        return this.chatInFollowUpWindow
          ? "Listening for follow-up…"
          : `Waiting for reply… (${this.chatWaitElapsedSec}s)`;
      }
      if (this.chatState.traceSteps.length > 0) {
        return this.chatState.traceSteps[this.chatState.traceSteps.length - 1].label;
      }
      return "";
    },

    get chatDisplayMessages() {
      const usedKeys = new Set();
      const uniqueKey = (base) => {
        let key = base;
        let n = 1;
        while (usedKeys.has(key)) {
          n += 1;
          key = `${base}-${n}`;
        }
        usedKeys.add(key);
        return key;
      };
      const serverKey = (m) => "srv-" + JSON.stringify([
        m.role, m.seq ?? null, m.id || null,
        m.seq == null && !m.id ? m.at_ms ?? m.media?.[0]?.media_id ?? m.text : null,
      ]);
      const localKeys = new Map(
        this.chatState.localMessages.filter((m) => m.matchedSeq != null)
          .map((m) => [m.matchedSeq, `loc-${m.localId}`])
      );
      const server = this.chatState.serverMessages || [];
      const out = server.map((m) => ({
        ...m,
        media: m.media || [],
        cards: m.cards || [],
        reactions: m.reactions || [],
        _key: uniqueKey((m.role === "user" && localKeys.get(m.seq)) || serverKey(m)),
        _localStatus: null,
        _error: "",
        _streaming: false,
      }));

      const sm = this.chatState.streamingMsg;
      if (sm) {
        const draftIdx = out.findIndex(
          (m) =>
            m.role === "assistant" &&
            m.final === false &&
            draftMatchesHistory(sm, m)
        );
        const finalIdx = out.findIndex(
          (m) =>
            m.role === "assistant" &&
            m.final !== false &&
            draftMatchesHistory(sm, m)
        );
        if (draftIdx >= 0) {
          if ((sm.text || "").length >= (out[draftIdx].text || "").length) {
            out[draftIdx].text = sm.text || "";
          }
          out[draftIdx]._streaming = true;
        } else if (finalIdx < 0) {
          out.push({
            seq: sm.seq || null,
            id: sm.id || null,
            role: "assistant",
            text: sm.text || "",
            at_ms: sm.at_ms || Date.now(),
            final: false,
            media_badges: [],
            media: [],
            cards: [],
            reactions: [],
            _key: uniqueKey(serverKey({ ...sm, role: "assistant" })),
            _localStatus: null,
            _error: "",
            _streaming: true,
          });
        }
      }

      for (const lm of this.chatState.localMessages) {
        if (lm.matchedSeq != null) continue;
        out.push({
          seq: null,
          id: null,
          role: "user",
          text: lm.text,
          final: true,
          media_badges: [],
          media: [],
          cards: [],
          reactions: [],
          _key: uniqueKey(`loc-${lm.localId}`),
          _localStatus: lm.status,
          _error: lm.error || "",
          _streaming: false,
        });
      }
      return out;
    },

    resetChatState(accountId = "", open = true) {
      this.stopChatTimers();
      this.revokeChatMediaBlobs();
      const nextGen = (this.chatState.gen || 0) + 1;
      this.chatState = newChatState(nextGen, accountId, open);
    },

    async openTestChat(acc) {
      if (this.chatState.open && this.chatState.cleanupDeferred) return;
      if (this.chatState.open && this.chatHasRemoteSession && (!acc || acc.id !== this.chatState.accountId)) {
        this.toast("End & delete the active Test Chat first.");
        return;
      }
      if (this.chatState.open && this.chatState.chatId && !this.chatHasRemoteSession) {
        await this.closeCleanDrawer();
        if (this.chatState.open) return;
      }
      if (this.chatState.open && acc && acc.id === this.chatState.accountId) {
        return;
      }
      this.resetChatState(acc ? acc.id : "", true);
    },

    onChatAccountPicked() {
      this.chatState.errorMsg = "";
      this.chatState.chatId = null;
      this.chatState.deleted = false;
    },

    fmtBytes(bytes) {
      if (bytes == null || !Number.isFinite(bytes)) return "";
      if (bytes < 1024) return `${bytes} B`;
      if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
      return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
    },

    isMediaLoading(mediaId) {
      return Boolean(this.chatState.mediaBlobs[mediaId]?.loading);
    },

    mediaBlobUrl(mediaId) {
      return this.chatState.mediaBlobs[mediaId]?.url || "";
    },

    mediaBlobError(mediaId) {
      return this.chatState.mediaBlobs[mediaId]?.error || "";
    },

    revokeChatMediaBlobs(keep = new Set()) {
      const blobs = this.chatState.mediaBlobs || {};
      for (const [id, entry] of Object.entries(blobs)) {
        if (keep.has(id)) continue;
        entry.controller?.abort();
        if (entry.url) URL.revokeObjectURL(entry.url);
        delete blobs[id];
      }
    },

    async loadChatMediaBlob(item) {
      if (!item || !item.media_id || !item.url) return;
      const cur = (this.chatState.mediaBlobs || {})[item.media_id];
      if (cur && (cur.loading || cur.url)) return;
      if (!this.chatActive) return;
      const myGen = this.chatState.gen;
      const controller = new AbortController();
      this.chatState.mediaBlobs = {
        ...(this.chatState.mediaBlobs || {}),
        [item.media_id]: { controller, url: null, loading: true, error: "" },
      };
      this.pushChatTrace(`Loading ${item.kind}: ${item.label}…`, "info");
      try {
        const res = await fetch(item.url, { credentials: "same-origin", signal: controller.signal });
        if (!res.ok) {
          let detail = `HTTP ${res.status}`;
          try {
            const j = await res.json();
            if (j.detail) detail = typeof j.detail === "string" ? j.detail : JSON.stringify(j.detail);
          } catch (_) {}
          throw new Error(detail);
        }
        const blob = await res.blob();
        const blobUrl = URL.createObjectURL(blob);
        if (controller.signal.aborted || myGen !== this.chatState.gen || !this.chatActive) {
          URL.revokeObjectURL(blobUrl);
          return;
        }
        this.chatState.mediaBlobs = {
          ...(this.chatState.mediaBlobs || {}),
          [item.media_id]: { url: blobUrl, loading: false, error: "" },
        };
        this.pushChatTrace(`Ready: ${item.label}`, "ok");
        this.scrollChatToBottom();
      } catch (err) {
        if (controller.signal.aborted || myGen !== this.chatState.gen || !this.chatActive) return;
        this.chatState.mediaBlobs = {
          ...(this.chatState.mediaBlobs || {}),
          [item.media_id]: { url: null, loading: false, error: err.message || "Load failed" },
        };
      }
    },

    stopChatTimers() {
      this.closeTestChatStream();
      clearTimeout(this.chatState.expiryTimer);
      this.chatState.expiryTimer = null;
      clearTimeout(this.chatState.reconnectTimer);
      this.chatState.reconnectTimer = null;
      if (this.chatState.pollTimer) {
        clearTimeout(this.chatState.pollTimer);
        this.chatState.pollTimer = null;
      }
      if (this.chatState.tickTimer) {
        clearInterval(this.chatState.tickTimer);
        this.chatState.tickTimer = null;
      }
    },

    toggleChatTimeline() {
      this.chatState.showTimeline = !this.chatState.showTimeline;
      if (this.chatState.showTimeline) {
        const myGen = this.chatState.gen;
        const scroll = () => {
          if (myGen !== this.chatState.gen || !this.chatState.showTimeline) return;
          const el = this.$refs.chatTimelineList;
          if (el) el.scrollTop = el.scrollHeight;
        };
        this.$nextTick(() => {
          scroll();
          requestAnimationFrame(() => requestAnimationFrame(scroll));
        });
      }
    },

    pushChatTrace(label, kind = "info") {
      const clean = String(label || "").trim();
      if (!clean) return;
      const now = Date.now();
      if (!this.chatState.traceStartedAt) {
        this.chatState.traceStartedAt = now;
      }
      const steps = this.chatState.traceSteps || [];
      const last = steps.length > 0 ? steps[steps.length - 1] : null;
      if (last && last.label === clean && now - last._at < 1500) {
        return;
      }
      const offsetSec = ((now - this.chatState.traceStartedAt) / 1000).toFixed(1);
      this.traceSeq += 1;
      const nextSteps = [
        ...steps,
        {
          id: `t-${this.chatState.gen}-${this.traceSeq}`,
          offsetSec,
          label: clean,
          kind,
          _at: now,
        },
      ];
      this.chatState.traceSteps =
        nextSteps.length > 50 ? nextSteps.slice(nextSteps.length - 50) : nextSteps;
      if (this.chatState.showTimeline) {
        this.$nextTick(() => {
          const el = this.$refs.chatTimelineList;
          if (el) el.scrollTop = el.scrollHeight;
        });
      }
    },

    closeTestChatStream() {
      if (this.chatState.streamEs) {
        try {
          this.chatState.streamEs.close();
        } catch (_) {}
        this.chatState.streamEs = null;
      }
      this.chatState.streamConnected = false;
    },

    connectTestChatStream() {
      if (
        !this.chatActive || this.chatState.cookieExpired ||
        this.chatState.reconnectTimer ||
        !this.chatState.chatId ||
        !this.chatState.museSessionId ||
        this.chatState.streamEs
      ) {
        return;
      }
      const myGen = this.chatState.gen;
      let maxSeq = 0;
      for (const m of this.chatState.serverMessages || []) {
        if (m.seq && m.seq > maxSeq) maxSeq = m.seq;
      }
      const url = `/api/test-chat/${encodeURIComponent(this.chatState.chatId)}/stream?after_seq=${maxSeq}`;
      const es = new EventSource(url);
      this.chatState.streamEs = es;

      const isActive = () =>
        myGen === this.chatState.gen &&
        this.chatState.open &&
        !this.chatState.closing &&
        this.chatState.streamEs === es;

      es.addEventListener("stream_ready", () => {
        if (!isActive()) return;
        this.chatState.streamConnected = true;
        this.chatState.reconnectAttempts = 0;
        this.pushChatTrace("Live stream connected", "ok");
      });

      es.addEventListener("activity", (e) => {
        if (!isActive()) return;
        let data = {};
        try { data = JSON.parse(e.data); } catch (_) { return; }
        const label = data.text || data.code || "";
        if (!label) return;
        const textLine = `Muse: ${data.emoji ? data.emoji + " " : ""}${label}${data.detail ? " — " + data.detail : ""}`;
        this.chatState.liveActivity = textLine;
        this.pushChatTrace(textLine, "info");
      });

      es.addEventListener("tool", (e) => {
        if (!isActive()) return;
        let data = {};
        try { data = JSON.parse(e.data); } catch (_) { return; }
        const target = data.summary || data.name || "tool";
        if (data.phase === "start") {
          this.chatState.liveActivity = `Tool: ${target}`;
          this.pushChatTrace(`Tool started: ${target}`, "tool");
        } else {
          this.pushChatTrace(`Tool done: ${target}`, "ok");
        }
      });

      const handleText = (phase, e) => {
        if (!isActive()) return;
        let data = {};
        try { data = JSON.parse(e.data); } catch (_) { return; }
        if (phase === "delta" && !data.text) return;
        if (!data.message_id && data.seq == null) {
          if (phase !== "delta") this.scheduleChatPoll(300);
          return;
        }
        let draft = this.chatState.streamingMsg;
        if (draft && !sameChatMessage(draft, data.message_id, data.seq)) {
          const ordered = data.seq != null && draft.seq != null;
          if (ordered ? data.seq <= draft.seq : phase !== "start") {
            if (phase === "done") this.scheduleChatPoll(300);
            return;
          }
          draft = null;
        }
        if (draft && (draft.done || phase === "start")) return;
        const now = Date.now();
        const done = phase === "done";
        const previous = draft?.text || "";
        this.chatState.streamingMsg = {
          id: draft?.id || data.message_id || "",
          seq: draft?.seq ?? data.seq ?? null,
          text: done ? data.text || previous : previous + (data.text || ""),
          at_ms: draft?.at_ms ?? data.ts_ms ?? now,
          updatedAt: now,
          done,
        };
        this.chatState.liveActivity = done ? "" : "Streaming reply…";
        this.chatState.waitingReply = true;
        this.chatState.inFollowUp = false;
        if (!this.chatState.waitStartedAt) this.chatState.waitStartedAt = now;
        this.chatState.lastHistoryChangeAt = now;
        this.ensureChatTickTimer();
        if (!draft && !done) this.pushChatTrace("Streaming reply…", "stream");
        if (done) {
          this.pushChatTrace("Reply finished", "ok");
          this.scheduleChatPoll(300);
        }
        this.scrollChatToBottom();
      };
      es.addEventListener("text_start", (e) => handleText("start", e));
      es.addEventListener("text_delta", (e) => handleText("delta", e));
      es.addEventListener("text_done", (e) => handleText("done", e));

      es.addEventListener("reactions", (e) => {
        if (!isActive()) return;
        let data = {};
        try { data = JSON.parse(e.data); } catch (_) { return; }
        const mid = data.message_id;
        if (!mid) return;
        const emojis = data.reactions || [];
        let updated = false;
        this.chatState.serverMessages = (this.chatState.serverMessages || []).map((m) => {
          if (m.id === mid) {
            updated = true;
            return { ...m, reactions: emojis };
          }
          return m;
        });
        if (emojis.length > 0) {
          this.pushChatTrace(`Muse reacted: ${emojis.join(" ")}`, "ok");
        }
        if (!updated) {
          this.scheduleChatPoll(350);
        }
      });

      es.addEventListener("approvals", (e) => {
        if (!isActive()) return;
        let data = {};
        try { data = JSON.parse(e.data); } catch (_) { return; }
        if (!Array.isArray(data.pending_approvals)) return;
        this.chatState.approvalsVersion++;
        if (this.updateChatApprovals(data.pending_approvals)) this.scrollChatToBottom();
      });

      es.addEventListener("history_hint", () => {
        if (!isActive()) return;
        this.scheduleChatPoll(450);
      });

      const handleDisconnect = (reason) => {
        if (!isActive()) return;
        this.closeTestChatStream();
        this.chatState.streamingMsg = null;
        this.chatState.liveActivity = "";
        if (reason === "cookie_expired") {
          this.chatState.cookieExpired = true;
          this.chatState.waitingReply = false;
          this.pushChatTrace("Cookie expired", "warn");
          return;
        }
        if (reason === "session_not_found") {
          this.expireChatSession();
          return;
        }
        this.scheduleChatPoll(1200);
        if (!this.chatState.cookieExpired && this.chatState.reconnectAttempts < 5) {
          const attempt = ++this.chatState.reconnectAttempts;
          this.chatState.reconnectTimer = setTimeout(() => {
            if (myGen !== this.chatState.gen) return;
            this.chatState.reconnectTimer = null;
            this.connectTestChatStream();
          }, attempt * 2000);
        }
      };

      es.addEventListener("stream_error", (e) => {
        let data = {};
        try { data = JSON.parse(e.data); } catch (_) {}
        handleDisconnect(data.reason || "stream_error");
      });

      es.addEventListener("stream_end", () => {
        handleDisconnect("stream_end");
      });

      es.onerror = () => {
        handleDisconnect("error");
      };
    },

    ensureChatTickTimer() {
      if (this.chatState.tickTimer) return;
      this.chatState.tickTimer = setInterval(() => {
        this.chatState.nowTick = Date.now();
        const draft = this.chatState.streamingMsg;
        if (draft && this.chatState.nowTick - draft.updatedAt >= 60000) {
          this.chatState.streamingMsg = null;
          this.chatState.liveActivity = "";
          this.scheduleChatPoll(0);
        }
        if (!this.chatState.waitingReply && !this.chatState.streamingMsg) {
          clearInterval(this.chatState.tickTimer);
          this.chatState.tickTimer = null;
        }
      }, 1000);
    },

    scrollChatToBottom() {
      this.$nextTick(() => {
        const el = this.$refs.chatTranscript;
        if (el) el.scrollTop = el.scrollHeight;
      });
    },

    handleChatKeydown(ev) {
      if (ev.shiftKey || ev.isComposing) return;
      ev.preventDefault();
      this.enqueueChatMessage();
    },

    enqueueChatMessage() {
      if (!this.canComposeTestChat) return;
      const text = this.chatState.draft.trim();
      if (!text) return;
      this.chatState.draft = "";
      this.chatState.errorMsg = "";
      this.chatState.reconnectAttempts = 0;
      this.chatState.localSeq += 1;
      this.chatState.localMessages.push({
        localId: this.chatState.localSeq,
        text,
        status: "queued",
        matchedSeq: null,
        error: "",
      });
      this.scrollChatToBottom();
      this.drainChatQueue();
    },

    failPendingSends(reason) {
      for (const item of this.chatState.localMessages) {
        if (item.status === "sending" || item.status === "queued") {
          item.status = "failed";
          item.error = reason;
        }
      }
    },

    trackChatExpiry(expiresAt) {
      if (!Number.isFinite(expiresAt) || expiresAt <= 0) return;
      // History can arrive after a send or decision that extended the deadline.
      this.chatState.expiresAtMs = Math.max(this.chatState.expiresAtMs, expiresAt * 1000);
      this.scheduleChatExpiry();
    },

    scheduleChatExpiry() {
      clearTimeout(this.chatState.expiryTimer);
      this.chatState.expiryTimer = null;
      if (!this.chatActive || !this.chatState.expiresAtMs) return;
      const myGen = this.chatState.gen;
      const remainingMs = this.chatState.expiresAtMs - Date.now();
      const delayMs = remainingMs > 0 ? Math.min(remainingMs, 60000) : 1000;
      this.chatState.expiryTimer = setTimeout(() => {
        if (myGen !== this.chatState.gen || !this.chatActive) return;
        this.chatState.expiryTimer = null;
        if (Date.now() < this.chatState.expiresAtMs || this.chatState.sending ||
            this.chatState.decidingApprovalId || this.chatState.pollInFlight) {
          this.scheduleChatExpiry();
          return;
        }
        this.pollChatHistory(false);
      }, delayMs);
    },

    expireChatSession() {
      this.stopChatTimers();
      this.revokeChatMediaBlobs();
      this.failPendingSends("Chat closed or expired.");
      Object.assign(this.chatState, {
        gen: this.chatState.gen + 1, sessionExpired: true, sending: false,
        waitingReply: false, inFollowUp: false, deliveryUnknown: false, pollInFlight: false,
        pendingApprovals: [], decidingApprovalId: null, streamingMsg: null, liveActivity: "", errorMsg: "",
      });
    },

    async drainChatQueue() {
      if (this.chatState.sending) return;
      const myGen = this.chatState.gen;
      this.chatState.sending = true;
      try {
        while (
          myGen === this.chatState.gen &&
          this.chatActive &&
          !this.chatState.deliveryUnknown &&
          !this.chatState.cookieExpired
        ) {
          const nextItem = this.chatState.localMessages.find((m) => m.status === "queued");
          if (!nextItem) break;
          nextItem.status = "sending";
          let postingMessage = false;
          try {
            if (!this.chatState.chatId) {
              this.pushChatTrace("Creating temporary side chat…", "info");
              const created = await this.api("/api/test-chat", {
                method: "POST",
                body: JSON.stringify({ account_id: this.chatState.accountId }),
              });
              if (myGen !== this.chatState.gen || !this.chatState.open || this.chatState.closing) {
                if (created && created.chat_id) {
                  this.api(`/api/test-chat/${created.chat_id}`, { method: "DELETE" }).catch(() => {});
                }
                break;
              }
              this.chatState.chatId = created.chat_id;
              this.trackChatExpiry(created.expires_at);
            }
            const sendBody = { text: nextItem.text };
            if (!this.chatState.hasSent) {
              const instr = this.chatState.instructions.trim();
              if (instr) sendBody.instructions = instr;
            }
            this.pushChatTrace("Sending message…", "info");
            postingMessage = true;
            const res = await this.api(`/api/test-chat/${this.chatState.chatId}/messages`, {
              method: "POST",
              body: JSON.stringify(sendBody),
            });
            if (myGen !== this.chatState.gen || !this.chatActive) {
              break;
            }
            this.trackChatExpiry(res.expires_at);
            if (res.muse_session_id) this.chatState.museSessionId = res.muse_session_id;
            if (res.instructions_applied) this.chatState.instructionsApplied = true;
            if (res.woke_vm && res.wake_ms != null) {
              this.chatState.lastWakeMs = res.wake_ms;
              this.pushChatTrace(`⚡ Auto-woke VM (${(res.wake_ms / 1000).toFixed(1)}s)`, "ok");
            }
            this.chatState.hasSent = true;
            this.connectTestChatStream();
            if (res.status === "delivery_unknown") {
              nextItem.status = "unknown";
              this.chatState.deliveryUnknown = true;
              this.pushChatTrace("Send outcome unconfirmed; checking history…", "warn");
              await this.pollChatHistory(true);
              break;
            }
            nextItem.status = "sent";
            this.pushChatTrace("Message sent", "ok");
            this.chatState.waitingReply = true;
            this.chatState.inFollowUp = false;
            this.chatState.waitStartedAt = Date.now();
            this.chatState.lastHistoryChangeAt = Date.now();
            this.ensureChatTickTimer();
            this.scheduleChatPoll(350);
          } catch (err) {
            if (myGen !== this.chatState.gen || !this.chatActive) break;
            const st = err.status || 0;
            if (postingMessage && chatSessionGone(err)) {
              this.expireChatSession();
            } else if (!postingMessage || [400, 401, 404, 409, 422, 429].includes(st)) {
              nextItem.status = "failed";
              nextItem.error = err.message;
              this.failPendingSends("Not sent because an earlier send failed.");
              this.chatState.errorMsg = err.message;
              if (st === 401 || err.message.toLowerCase().includes("cookie")) {
                this.chatState.cookieExpired = true;
              }
            } else {
              // Network/5xx timeout after POST may have dispatched upstream -> check history
              nextItem.status = "unknown";
              this.chatState.deliveryUnknown = true;
              this.chatState.errorMsg = err.message;
              await this.pollChatHistory(true);
            }
            break;
          }
        }
      } finally {
        if (myGen === this.chatState.gen) {
          this.chatState.sending = false;
          if (this.canComposeTestChat && this.chatState.localMessages.some((m) => m.status === "queued")) {
            this.drainChatQueue();
          }
        }
      }
    },

    reconcileLocalMessages(serverMsgs) {
      const serverUsers = serverMsgs.filter((m) => m.role === "user");
      let minSeq = 0;
      for (const lm of this.chatState.localMessages) {
        if (lm.matchedSeq != null && lm.matchedSeq > minSeq) {
          minSeq = lm.matchedSeq;
        }
      }
      for (const lm of this.chatState.localMessages) {
        if (lm.matchedSeq != null) continue;
        if (lm.status !== "sent" && lm.status !== "unknown") continue;
        const match = serverUsers.find(
          (su) => (su.seq || 0) > minSeq && (su.text || "").trim() === (lm.text || "").trim()
        );
        if (match && match.seq != null) {
          lm.matchedSeq = match.seq;
          lm.status = "sent";
          minSeq = match.seq;
        }
      }
      const stillUnknown = this.chatState.localMessages.some(
        (lm) => lm.status === "unknown" && lm.matchedSeq == null
      );
      if (this.chatState.deliveryUnknown && !stillUnknown) {
        this.chatState.deliveryUnknown = false;
        this.chatState.errorMsg = "";
      }
    },

    scheduleChatPoll(delayMs = 2000) {
      if (this.chatState.pollTimer) clearTimeout(this.chatState.pollTimer);
      if (!this.chatActive || !this.chatState.chatId) {
        return;
      }
      this.chatState.pollTimer = setTimeout(() => {
        this.chatState.pollTimer = null;
        this.pollChatHistory(false);
      }, delayMs);
    },

    updateChatApprovals(approvals) {
      const previous = this.chatState.pendingApprovals;
      const pending = approvals.filter((a) => !this.chatState.resolvedApprovalIds.has(a.approval_id));
      if (JSON.stringify(previous) === JSON.stringify(pending)) return false;
      const prevIds = new Set(previous.map((a) => a.approval_id));
      this.chatState.pendingApprovals = pending;
      for (const ap of pending) {
        if (!prevIds.has(ap.approval_id)) this.pushChatTrace(`Approval required: ${ap.action_label}`, "warn");
      }
      return true;
    },

    async pollChatHistory(manual = false) {
      if (!this.chatActive || !this.chatState.chatId) {
        return;
      }
      if (this.chatState.pollInFlight) return;
      const myGen = this.chatState.gen;
      const approvalsVersion = this.chatState.approvalsVersion;
      this.chatState.pollInFlight = true;
      let nextDelay = 2000;
      let shouldResumeQueue = false;
      try {
        const res = await this.api(`/api/test-chat/${this.chatState.chatId}/history?limit=200`);
        if (myGen !== this.chatState.gen || !this.chatActive) {
          return;
        }
        this.trackChatExpiry(res.expires_at);
        const msgs = res.messages || [];
        const hadApprovals = this.chatState.pendingApprovals.length > 0;
        const wasUnknown = this.chatState.deliveryUnknown;
        this.reconcileLocalMessages(msgs);
        if (wasUnknown && !this.chatState.deliveryUnknown) {
          shouldResumeQueue = true;
          this.chatState.hasSent = true;
          this.chatState.waitingReply = true;
          this.chatState.waitStartedAt = Date.now();
          this.ensureChatTickTimer();
        }
        const sig = JSON.stringify(msgs);
        let changed = res.approvals_available !== false &&
          approvalsVersion === this.chatState.approvalsVersion &&
          this.chatState.decidingApprovalId === null &&
          this.updateChatApprovals(res.pending_approvals || []);
        if (sig !== this.chatState.lastSignature) {
          this.chatState.lastSignature = sig;
          this.chatState.serverMessages = msgs;
          this.revokeChatMediaBlobs(new Set(msgs.flatMap((m) => (m.media || []).map((item) => item.media_id))));
          changed = true;
        }
        if (res.muse_session_id && !this.chatState.museSessionId) {
          this.chatState.museSessionId = res.muse_session_id;
          this.connectTestChatStream();
        }
        if (changed) {
          this.chatState.lastHistoryChangeAt = Date.now();
          this.scrollChatToBottom();
        }
        if (res.instructions_applied) {
          this.chatState.instructionsApplied = true;
        }

        const hasOpenDraft = msgs.some((m) => m.role === "assistant" && m.final === false);
        let lastUserSeq = 0;
        let hasFinalReplyAfterUser = false;
        for (const m of msgs) {
          if (m.role === "user" && m.seq) lastUserSeq = Math.max(lastUserSeq, m.seq);
        }
        for (const m of msgs) {
          if (m.role === "assistant" && m.final && (m.seq || 0) > lastUserSeq) {
            hasFinalReplyAfterUser = true;
          }
        }
        const sm = this.chatState.streamingMsg;
        if (sm) {
          const matchedFinal = msgs.some(
            (m) =>
              m.role === "assistant" &&
              m.final !== false &&
              draftMatchesHistory(sm, m)
          );
          if (matchedFinal) {
            this.chatState.streamingMsg = null;
            this.chatState.liveActivity = "";
          }
        }
        if (this.chatState.pendingApprovals.length > 0) {
          this.chatState.inFollowUp = false;
          nextDelay = this.chatState.streamConnected ? 5000 : 3500;
        } else if (hadApprovals) {
          this.chatState.waitingReply = true;
          this.chatState.inFollowUp = false;
          this.chatState.waitStartedAt = Date.now();
          this.ensureChatTickTimer();
          nextDelay = this.chatState.streamConnected ? 3000 : 1200;
        } else {
          const quietMs = Date.now() - (this.chatState.lastHistoryChangeAt || Date.now());
          const waitMs = Date.now() - (this.chatState.waitStartedAt || Date.now());
          const stillStreaming = Boolean(this.chatState.streamingMsg && !this.chatState.streamingMsg.done);
          this.chatState.inFollowUp = Boolean(hasFinalReplyAfterUser && !hasOpenDraft && !stillStreaming);
          if (!manual && this.chatState.waitingReply) {
            if (hasFinalReplyAfterUser && !hasOpenDraft && !stillStreaming && quietMs >= 10000) {
              this.chatState.waitingReply = false;
              this.chatState.inFollowUp = false;
              this.chatState.liveActivity = "";
            } else if (waitMs >= 60000 && !hasOpenDraft && !stillStreaming) {
              this.chatState.waitingReply = false;
              this.chatState.inFollowUp = false;
              this.chatState.liveActivity = "";
            }
          }
          if (this.chatState.streamConnected) {
            nextDelay = 4500;
          } else {
            nextDelay = this.chatState.inFollowUp ? 2000 : 1200;
          }
        }
      } catch (err) {
        if (myGen !== this.chatState.gen || !this.chatActive) return;
        const st = err.status || 0;
        if (chatSessionGone(err)) {
          this.expireChatSession();
          return;
        }
        if (st === 401 || err.message.toLowerCase().includes("cookie")) {
          this.chatState.cookieExpired = true;
          this.chatState.waitingReply = false;
          this.chatState.pendingApprovals = [];
          this.chatState.errorMsg = err.message;
          return;
        }
        if (manual) this.chatState.errorMsg = err.message;
        nextDelay = 4000;
      } finally {
        if (myGen === this.chatState.gen) {
          this.chatState.pollInFlight = false;
        }
      }
      if (myGen === this.chatState.gen && this.chatActive) {
        if (shouldResumeQueue) {
          this.drainChatQueue();
        }
        const expiryCheckDue = this.chatState.expiresAtMs > 0 &&
          Date.now() >= this.chatState.expiresAtMs && !this.chatState.expiryTimer;
        if (this.chatState.deliveryUnknown || this.chatState.waitingReply ||
            this.chatState.pendingApprovals.length > 0 || expiryCheckDue) {
          this.scheduleChatPoll(nextDelay);
        }
      }
    },

    async decideChatApproval(approvalId, decision) {
      if (!this.chatActive || !this.chatState.chatId || this.chatState.cookieExpired) return;
      if (this.chatState.decidingApprovalId) return;
      const myGen = this.chatState.gen;
      this.chatState.decidingApprovalId = approvalId;
      this.chatState.approvalsVersion++;
      this.chatState.errorMsg = "";
      try {
        const res = await this.api(
          `/api/test-chat/${encodeURIComponent(this.chatState.chatId)}/approvals/${encodeURIComponent(approvalId)}/decide`,
          {
            method: "POST",
            body: JSON.stringify({ decision }),
          }
        );
        if (myGen !== this.chatState.gen || !this.chatActive) return;
        this.trackChatExpiry(res.expires_at);
        this.chatState.resolvedApprovalIds.add(approvalId);
        this.updateChatApprovals(this.chatState.pendingApprovals);
        this.chatState.waitingReply = true;
        this.chatState.inFollowUp = false;
        this.chatState.waitStartedAt = Date.now();
        this.chatState.lastHistoryChangeAt = Date.now();
        this.ensureChatTickTimer();
        this.pushChatTrace(
          decision === "allow_once" ? "Approval granted (allow once)" : "Approval denied",
          decision === "allow_once" ? "ok" : "warn"
        );
        this.toast(decision === "allow_once" ? "Allowed once." : "Denied.");
        this.scheduleChatPoll(500);
      } catch (err) {
        if (myGen !== this.chatState.gen || !this.chatActive) return;
        const st = err.status || 0;
        if (st === 404 && err.chatCode === "approval_not_pending") {
          this.chatState.resolvedApprovalIds.add(approvalId);
          this.updateChatApprovals(this.chatState.pendingApprovals);
          this.toast("Approval already resolved.");
          this.scheduleChatPoll(400);
        } else if (chatSessionGone(err)) {
          this.expireChatSession();
        } else {
          this.chatState.errorMsg = `Approval action failed: ${err.message}`;
          if (st === 401 || err.message.toLowerCase().includes("cookie")) {
            this.chatState.cookieExpired = true;
          }
        }
      } finally {
        if (myGen === this.chatState.gen) {
          this.chatState.decidingApprovalId = null;
          this.chatState.approvalsVersion++;
        }
      }
    },

    async closeCleanDrawer() {
      if (this.chatState.closing) return;
      if (this.chatState.cleanupDeferred) {
        this.resetChatState("", false);
        return;
      }
      await this.endTestChat();
    },

    async endTestChat(forceDismissUnknown = false) {
      if (this.chatState.closing) return;
      const cid = this.chatState.chatId;
      if (!cid || this.chatState.sessionExpired) {
        this.resetChatState("", false);
        return;
      }
      const myGen = this.chatState.gen;
      const previousCleanupMsg = this.chatState.pendingCleanupMsg;
      this.stopChatTimers();
      this.revokeChatMediaBlobs();
      this.chatState.waitingReply = false;
      this.chatState.closing = true;
      this.chatState.errorMsg = "";
      this.chatState.pendingCleanupMsg = "Deleting chat...";
      try {
        const query = forceDismissUnknown ? "?force_dismiss_unknown=true" : "";
        const res = await this.api(`/api/test-chat/${encodeURIComponent(cid)}${query}`, { method: "DELETE" });
        if (myGen !== this.chatState.gen) return;
        if (res.deleted) {
          this.resetChatState("", false);
          this.chatState.deleted = true;
          this.toast(forceDismissUnknown ? "Local test chat record dismissed." : "Test chat deleted from VPS and muse.ai.");
        } else {
          this.resetChatState(this.chatState.accountId, true);
          this.chatState.chatId = cid;
          this.chatState.cleanupDeferred = true;
          this.chatState.cleanupDeferredState = res.state;
          this.chatState.pendingCleanupMsg = res.state === "start_unknown"
            ? "Muse may have created a chat. Its session ID is unknown, so deletion cannot be confirmed."
            : "Deletion is pending. Background cleanup will retry.";
        }
      } catch (err) {
        if (myGen !== this.chatState.gen) return;
        this.chatState.closing = false;
        if (err.status === 404) {
          this.resetChatState("", false);
          return;
        }
        // A POST may have completed while DELETE was pending. Reconcile it on Refresh.
        this.chatState.gen++;
        this.chatState.sending = false;
        this.chatState.pollInFlight = false;
        this.chatState.decidingApprovalId = null;
        this.chatState.streamingMsg = null;
        for (const item of this.chatState.localMessages) {
          if (item.status === "sending") {
            item.status = "unknown";
            this.chatState.deliveryUnknown = true;
          }
        }
        this.failPendingSends("Not sent because the chat was being closed.");
        this.chatState.errorMsg = `Close failed: ${err.message}`;
        this.chatState.pendingCleanupMsg = previousCleanupMsg;
        this.scheduleChatExpiry();
        if (this.chatState.deliveryUnknown) this.scheduleChatPoll();
      }
    },

    cleanupTestChatOnUnload() {
      const cid = this.chatState.chatId;
      this.resetChatState("", false);
      if (!cid) return;
      try {
        fetch(`/api/test-chat/${encodeURIComponent(cid)}`, {
          method: "DELETE",
          keepalive: true,
          credentials: "same-origin",
        }).catch(() => {});
      } catch (_) {}
    },

    // -- Ephemeral Test Call (Cosmos WebRTC) --------------------------------

    get callAccount() {
      if (!this.callState.accountId) return null;
      return this.accounts.find((a) => a.id === this.callState.accountId) || null;
    },

    get filteredCallAliveAccounts() {
      const q = this.callState.pickerSearch.trim().toLowerCase();
      return this.aliveAccounts.filter((a) => {
        if (a.id === this.callState.accountId) return true;
        if (!q) return true;
        return a.id.toLowerCase().includes(q) || a.name.toLowerCase().includes(q);
      });
    },

    get callHasRemoteSession() {
      if (this.callState.cleanupDeferred) return true;
      return Boolean(
        this.callState.callId ||
          this.callState.phase === "starting" ||
          this.callState.phase === "connecting" ||
          this.callState.phase === "live"
      );
    },

    get callActive() {
      return this.callState.open && !this.callState.ending && !this.callState.cleanupDeferred;
    },

    get callCanStart() {
      const acc = this.callAccount;
      return Boolean(
        this.callState.secureContext &&
          acc &&
          acc.enabled &&
          acc.status === "ALIVE" &&
          this.callState.open &&
          (this.callState.phase === "idle" || this.callState.phase === "error") &&
          !this.callState.ending &&
          !this.callState.cleanupDeferred
      );
    },

    get callDurationFormatted() {
      const s = Math.max(0, Number(this.callState.elapsedSec || 0));
      return String(Math.floor(s / 60)).padStart(2, "0") + ":" + String(s % 60).padStart(2, "0");
    },

    get callPhaseLabel() {
      const p = this.callState.phase;
      if (p === "live") return "Live";
      if (p === "connecting") return "Connecting…";
      if (p === "starting") return "Signaling…";
      if (p === "ending") return "Ending…";
      if (p === "cleanup_pending") return "Cleanup pending";
      if (p === "disconnected") return "ICE disconnected";
      if (p === "error") return "Error";
      return "Ready";
    },

    get callPhaseBadgeClass() {
      const p = this.callState.phase;
      if (p === "live") return "badge-ALIVE";
      if (p === "connecting" || p === "starting" || p === "ending" || p === "cleanup_pending") {
        return "badge-WAKING";
      }
      if (p === "disconnected" || p === "error") return "badge-ERROR";
      return "badge-NEW";
    },

    stopCallMedia() {
      clearInterval(this.callState.meterTimer);
      this.callState.meterTimer = null;
      clearInterval(this.callState.statsTimer);
      this.callState.statsTimer = null;
      clearInterval(this.callState.clockTimer);
      this.callState.clockTimer = null;
      clearInterval(this.callState.heartbeatTimer);
      this.callState.heartbeatTimer = null;
      clearTimeout(this.callState.disconnectGraceTimer);
      this.callState.disconnectGraceTimer = null;
      this.callState.leaseDeadlineMs = 0;
      this.callState.maxDeadlineMs = 0;
      this.callState.micLevelPct = 0;
      if (this.callState.audioCtx) {
        this.callState.audioCtx.close().catch(() => {});
        this.callState.audioCtx = null;
      }
      if (this.callState.localStream) {
        for (const t of this.callState.localStream.getTracks()) {
          try { t.stop(); } catch (_) {}
        }
        this.callState.localStream = null;
      }
      if (this.callState.pc) {
        try { this.callState.pc.close(); } catch (_) {}
        this.callState.pc = null;
      }
      const audioEl = this.$refs.callRemoteAudio;
      if (audioEl) {
        try { audioEl.pause(); } catch (_) {}
        audioEl.srcObject = null;
      }
      this.callState.hasLocalMic = false;
      this.callState.muted = false;
      this.callState.needsAudioTap = false;
    },

    updateCallDeadlines(expiresAt, maxEndsAt, serverNow) {
      const refSec = Number.isFinite(Number(serverNow)) ? Number(serverNow) : Date.now() / 1000;
      const nowMs = Date.now();
      if (Number.isFinite(Number(expiresAt))) {
        this.callState.leaseDeadlineMs = nowMs + Math.max(0, (Number(expiresAt) - refSec) * 1000);
      }
      if (Number.isFinite(Number(maxEndsAt))) {
        this.callState.maxDeadlineMs = nowMs + Math.max(0, (Number(maxEndsAt) - refSec) * 1000);
      }
    },

    applyFoundCallStatus(found, customMsg = "") {
      if (!found || !found.call_id) return;
      this.callState.callId = found.call_id;
      this.callState.museSessionId = found.muse_session_id || null;
      this.callState.isolatedSession = Boolean(found.isolated_session);
      this.callState.phase = "cleanup_pending";
      this.callState.cleanupDeferred = true;
      this.callState.cleanupDeferredState = found.state || "";
      if (customMsg) {
        this.callState.pendingCleanupMsg = customMsg;
      } else if (found.state === "start_unknown") {
        this.callState.pendingCleanupMsg = "Call setup status unknown; cleanup cannot be confirmed.";
      } else if (found.state === "active" || found.state === "starting") {
        this.callState.pendingCleanupMsg = "An active or starting call exists on the server; hang up to clear it.";
      } else {
        this.callState.pendingCleanupMsg = "Cleanup pending; retry or wait for background scheduler.";
      }
    },

    async reconcileCallAfterStartFailure(myGen, accId, clientCallKey, err) {
      if (myGen !== this.callState.gen) return;
      let found = null;
      let ownedByThisAttempt = false;
      if (err && err.callId && err.callState) {
        found = {
          call_id: err.callId,
          state: err.callState,
          isolated_session: this.callState.isolatedSession,
          muse_session_id: null,
        };
      } else if (accId && clientCallKey) {
        try {
          found = await this.api(
            `/api/test-call/accounts/${encodeURIComponent(accId)}/lookup?client_call_key=${encodeURIComponent(clientCallKey)}`
          );
          if (found && found.call_id) {
            ownedByThisAttempt = true;
          }
        } catch (_) {
          found = null;
        }
      }
      if (myGen !== this.callState.gen || !found) return;
      if (ownedByThisAttempt && (found.state === "active" || found.state === "starting")) {
        this.callState.callId = found.call_id;
        this.callState.museSessionId = found.muse_session_id || null;
        await this.endTestCall(false, "Call started on server after network timeout; ended automatically.");
        return;
      }
      this.applyFoundCallStatus(found);
    },

    resetCallState(accountId = "", open = true) {
      this.stopCallMedia();
      const nextGen = (this.callState.gen || 0) + 1;
      this.callState = newCallState(nextGen, accountId, open);
    },

    async openTestCall(acc) {
      if (this.callState.open && this.callState.cleanupDeferred) return;
      if (this.callState.open && this.callHasRemoteSession && (!acc || acc.id !== this.callState.accountId)) {
        this.toast("Hang up the active Test Call first.");
        return;
      }
      if (this.callState.open && acc && acc.id === this.callState.accountId) {
        return;
      }
      this.resetCallState(acc ? acc.id : "", true);
      this.refreshCallMics().catch(() => {});
      if (acc) {
        await this.checkCallCapabilities();
      }
    },

    async onCallAccountPicked() {
      this.callState.errorMsg = "";
      this.callState.capabilities = null;
      this.callState.activeVoiceName = "";
      if (this.callState.accountId) {
        await this.checkCallCapabilities();
      }
    },

    async closeCleanCallDrawer() {
      if (this.callState.ending) return;
      if (this.callHasRemoteSession) {
        await this.endTestCall(false);
        return;
      }
      this.resetCallState("", false);
    },

    async refreshCallMics() {
      if (!navigator.mediaDevices || typeof navigator.mediaDevices.enumerateDevices !== "function") return;
      const devs = await navigator.mediaDevices.enumerateDevices();
      const prev = this.callState.selectedMicId;
      const mics = devs
        .filter((d) => d.kind === "audioinput")
        .map((d, idx) => ({
          deviceId: d.deviceId,
          label: d.label || `Microphone ${idx + 1}`,
        }));
      this.callState.mics = mics;
      if (prev && mics.some((m) => m.deviceId === prev)) {
        this.callState.selectedMicId = prev;
      }
    },

    async checkCallCapabilities() {
      if (!this.callState.accountId || !this.callState.open) return;
      const myGen = this.callState.gen;
      const accId = this.callState.accountId;
      this.callState.capabilitiesLoading = true;
      this.callState.errorMsg = "";
      try {
        const res = await this.api(`/api/test-call/accounts/${encodeURIComponent(accId)}/capabilities`);
        if (myGen !== this.callState.gen || this.callState.accountId !== accId) return;
        this.callState.capabilities = res;
        this.callState.activeVoiceName = res.active_voice?.voice_name || "";
        if (res.woke_vm && res.wake_ms != null) {
          this.callState.lastWakeMs = res.wake_ms;
        }
        if (!this.callHasRemoteSession && (this.callState.phase === "idle" || this.callState.phase === "error")) {
          try {
            const existing = await this.api(`/api/test-call/accounts/${encodeURIComponent(accId)}/lookup`);
            if (myGen === this.callState.gen && this.callState.accountId === accId && existing) {
              this.applyFoundCallStatus(existing);
            }
          } catch (_) {}
        }
      } catch (err) {
        if (myGen !== this.callState.gen || this.callState.accountId !== accId) return;
        this.callState.capabilities = null;
        this.callState.errorMsg = `Voice check failed: ${err.message}`;
      } finally {
        if (myGen === this.callState.gen) {
          this.callState.capabilitiesLoading = false;
        }
      }
    },

    startCallMicMeter(myGen, stream) {
      try {
        const Ctx = window.AudioContext || window.webkitAudioContext;
        if (!Ctx) return null;
        const ctx = new Ctx();
        this.callState.audioCtx = ctx;
        const src = ctx.createMediaStreamSource(stream);
        const analyser = ctx.createAnalyser();
        analyser.fftSize = 256;
        src.connect(analyser);
        const buf = new Uint8Array(analyser.frequencyBinCount);
        const meterTimer = setInterval(() => {
          if (myGen !== this.callState.gen || !this.callState.open) return;
          analyser.getByteTimeDomainData(buf);
          let sum = 0;
          for (let i = 0; i < buf.length; i++) {
            const v = (buf[i] - 128) / 128;
            sum += v * v;
          }
          const rms = Math.sqrt(sum / buf.length);
          this.callState.micLevelPct = Math.min(100, Math.round(rms * 280));
        }, 90);
        this.callState.meterTimer = meterTimer;
        return { ctx, meterTimer };
      } catch (_) {
        return null;
      }
    },

    startCallStatsLoop(myGen, peer) {
      this.callState.statsTimer = setInterval(async () => {
        if (myGen !== this.callState.gen || !peer || this.callState.pc !== peer) return;
        try {
          const stats = await peer.getStats();
          let selectedPair = null;
          const locals = new Map();
          const remotes = new Map();
          let outStat = null;
          let inStat = null;
          let dtlsState = "—";
          stats.forEach((r) => {
            if (r.type === "local-candidate") locals.set(r.id, r);
            else if (r.type === "remote-candidate") remotes.set(r.id, r);
            else if (r.type === "candidate-pair" && (r.nominated || r.state === "succeeded")) {
              selectedPair = r;
            } else if (r.type === "transport") {
              dtlsState = r.dtlsState || "—";
              if (!selectedPair && r.selectedCandidatePairId) {
                selectedPair = stats.get(r.selectedCandidatePairId);
              }
            } else if (r.type === "outbound-rtp" && r.kind === "audio") {
              outStat = r;
            } else if (r.type === "inbound-rtp" && r.kind === "audio") {
              inStat = r;
            }
          });
          if (myGen !== this.callState.gen) return;
          this.callState.dtlsState = dtlsState;
          if (selectedPair) {
            const lc = locals.get(selectedPair.localCandidateId);
            const rc = remotes.get(selectedPair.remoteCandidateId);
            const lTxt = lc ? `${lc.protocol}:${lc.address || lc.ip}:${lc.port}` : "?";
            const rTxt = rc ? `${rc.protocol}:${rc.address || rc.ip}:${rc.port}` : "?";
            const rtt = selectedPair.currentRoundTripTime != null
              ? Math.round(selectedPair.currentRoundTripTime * 1000) + "ms"
              : "—";
            const jit = inStat?.jitter != null ? Math.round(inStat.jitter * 1000) + "ms" : "—";
            this.callState.stats = {
              pair: `${lTxt} -> ${rTxt}`,
              rttJitter: `${rtt} / ${jit}`,
              stun: `${selectedPair.requestsSent ?? 0} / ${selectedPair.responsesReceived ?? 0} / ${selectedPair.consentRequestsSent ?? 0}`,
              rtp: `in ${inStat?.packetsReceived ?? 0} / out ${outStat?.packetsSent ?? 0}`,
            };
          }
        } catch (_) {}
      }, 1000);
    },

    startCallHeartbeatLoop(myGen, callId, intervalSec) {
      const ms = Math.max(5000, Number(intervalSec || 20) * 1000);
      this.callState.heartbeatTimer = setInterval(async () => {
        if (myGen !== this.callState.gen || this.callState.callId !== callId || this.callState.ending) {
          return;
        }
        try {
          const hb = await this.api(`/api/test-call/${encodeURIComponent(callId)}/heartbeat`, {
            method: "POST",
          });
          if (myGen !== this.callState.gen || this.callState.callId !== callId) return;
          this.callState.gatewayAlive = hb.gateway_alive !== false;
          this.updateCallDeadlines(hb.expires_at, hb.max_ends_at, hb.server_now);
        } catch (err) {
          if (myGen !== this.callState.gen || this.callState.callId !== callId) return;
          if (err.status === 401 || err.status === 403 || err.authRequired) {
            this.stopCallMedia();
            await this.endTestCall(false, "Authentication expired; microphone stopped.");
            return;
          }
          if (err.status === 404 || err.status === 409) {
            this.stopCallMedia();
            await this.endTestCall(
              false,
              err.status === 404 ? "Call ended on server; microphone stopped." : (err.message || "Call lease ended; microphone stopped.")
            );
            return;
          }
          this.callState.gatewayAlive = false;
        }
      }, ms);
    },

    async startTestCall() {
      if (!this.callCanStart) return;
      const myGen = ++this.callState.gen;
      const accId = this.callState.accountId;
      const isolated = Boolean(this.callState.isolatedSession);
      const clientCallKey = makeCallIdempotencyKey();
      this.callState.clientCallKey = clientCallKey;
      this.callState.errorMsg = "";
      this.callState.pendingCleanupMsg = "";
      this.callState.gatewayAlive = true;
      this.callState.opusPt = null;
      this.callState.opusPtMatchesCosmos = true;
      this.callState.elapsedSec = 0;
      this.callState.phase = "starting";

      // Synchronously attach remote stream and unlock audio element within user click gesture
      const remoteStream = new MediaStream();
      const audioEl = this.$refs.callRemoteAudio;
      if (audioEl) {
        audioEl.srcObject = remoteStream;
        audioEl.play().catch(() => {});
      }

      let ownStream = null;
      let ownPeer = null;
      let ownMeter = null;
      let admittedCallId = null;

      const cleanupOwnAttempt = () => {
        if (ownMeter) {
          clearInterval(ownMeter.meterTimer);
          try { ownMeter.ctx.close().catch(() => {}); } catch (_) {}
          if (this.callState.meterTimer === ownMeter.meterTimer) this.callState.meterTimer = null;
          if (this.callState.audioCtx === ownMeter.ctx) this.callState.audioCtx = null;
          ownMeter = null;
        }
        if (ownStream) {
          for (const t of ownStream.getTracks()) {
            try { t.stop(); } catch (_) {}
          }
          if (this.callState.localStream === ownStream) this.callState.localStream = null;
          ownStream = null;
        }
        if (ownPeer) {
          try { ownPeer.close(); } catch (_) {}
          if (this.callState.pc === ownPeer) this.callState.pc = null;
          ownPeer = null;
        }
      };

      const sendBeaconEnd = (cid) => {
        if (!cid) return;
        fetch(`/api/test-call/${encodeURIComponent(cid)}/end`, {
          method: "POST",
          keepalive: true,
          credentials: "same-origin",
        }).catch(() => {});
      };

      try {
        const micId = this.callState.selectedMicId;
        ownStream = await navigator.mediaDevices.getUserMedia({
          audio: {
            ...(micId ? { deviceId: { exact: micId } } : {}),
            echoCancellation: true,
            noiseSuppression: true,
            autoGainControl: true,
          },
        });
        if (myGen !== this.callState.gen) {
          cleanupOwnAttempt();
          return;
        }
        this.callState.localStream = ownStream;
        this.callState.hasLocalMic = true;
        this.refreshCallMics().catch(() => {});
        ownMeter = this.startCallMicMeter(myGen, ownStream);

        ownPeer = new RTCPeerConnection({ iceServers: [] });
        if (myGen !== this.callState.gen) {
          cleanupOwnAttempt();
          return;
        }
        this.callState.pc = ownPeer;
        this.callState.iceState = ownPeer.iceConnectionState;
        this.callState.pcState = ownPeer.connectionState;
        this.callState.dtlsState = "new";

        const scheduleDisconnectTeardown = () => {
          if (this.callState.disconnectGraceTimer) return;
          this.callState.disconnectGraceTimer = setTimeout(() => {
            this.callState.disconnectGraceTimer = null;
            if (myGen !== this.callState.gen || this.callState.pc !== ownPeer || this.callState.ending) return;
            this.stopCallMedia();
            this.endTestCall(false, "ICE remained disconnected; call ended.");
          }, 12000);
        };

        const syncPeerPhase = () => {
          if (myGen !== this.callState.gen || this.callState.pc !== ownPeer) return;
          const ice = ownPeer.iceConnectionState;
          const pcSt = ownPeer.connectionState;
          this.callState.iceState = ice;
          this.callState.pcState = pcSt;
          if (pcSt === "failed" || ice === "failed") {
            clearTimeout(this.callState.disconnectGraceTimer);
            this.callState.disconnectGraceTimer = null;
            this.stopCallMedia();
            this.endTestCall(false, "WebRTC connection failed (ICE/DTLS); call ended.");
            return;
          }
          const isConnected = typeof pcSt === "string"
            ? pcSt === "connected"
            : (ice === "connected" || ice === "completed");
          if (isConnected) {
            clearTimeout(this.callState.disconnectGraceTimer);
            this.callState.disconnectGraceTimer = null;
            this.callState.phase = "live";
          } else if (ice === "disconnected" || pcSt === "disconnected") {
            this.callState.phase = "disconnected";
            scheduleDisconnectTeardown();
          }
        };

        ownPeer.oniceconnectionstatechange = syncPeerPhase;
        ownPeer.onconnectionstatechange = syncPeerPhase;

        ownPeer.ontrack = (ev) => {
          if (myGen !== this.callState.gen || this.callState.pc !== ownPeer) return;
          const tracks = ev.streams?.[0]?.getAudioTracks() || [ev.track];
          for (const tr of tracks) {
            if (!remoteStream.getTracks().includes(tr)) {
              remoteStream.addTrack(tr);
            }
          }
          if (audioEl) {
            audioEl.play().catch(() => {
              if (myGen === this.callState.gen) this.callState.needsAudioTap = true;
            });
          }
        };

        for (const tr of ownStream.getAudioTracks()) {
          ownPeer.addTrack(tr, ownStream);
        }
        preferOpusOnPeer(ownPeer);

        const offer = await ownPeer.createOffer();
        await ownPeer.setLocalDescription(offer);
        if (myGen !== this.callState.gen) {
          cleanupOwnAttempt();
          return;
        }

        const res = await this.api("/api/test-call", {
          method: "POST",
          body: JSON.stringify({
            account_id: accId,
            client_call_key: clientCallKey,
            offer_sdp: ownPeer.localDescription.sdp,
            isolated_session: isolated,
            transport_mode: "udp+tcp",
          }),
        });
        admittedCallId = res?.call_id || null;
        if (myGen !== this.callState.gen) {
          sendBeaconEnd(admittedCallId);
          cleanupOwnAttempt();
          return;
        }

        this.callState.callId = admittedCallId;
        this.callState.museSessionId = res.muse_session_id || null;
        this.callState.opusPt = res.opus_pt;
        this.callState.opusPtMatchesCosmos = res.opus_pt_matches_cosmos !== false;
        if (res.active_voice?.voice_name) {
          this.callState.activeVoiceName = res.active_voice.voice_name;
        }
        if (res.woke_vm && res.wake_ms != null) {
          this.callState.lastWakeMs = res.wake_ms;
        }

        await ownPeer.setRemoteDescription({ type: "answer", sdp: res.answer_sdp });
        if (myGen !== this.callState.gen) {
          sendBeaconEnd(admittedCallId);
          cleanupOwnAttempt();
          return;
        }

        this.callState.phase = "connecting";
        this.callState.startedAtMs = Date.now();
        this.updateCallDeadlines(res.expires_at, res.max_ends_at, res.server_now);
        this.callState.clockTimer = setInterval(() => {
          if (myGen !== this.callState.gen || this.callState.pc !== ownPeer) return;
          const nowMs = Date.now();
          this.callState.elapsedSec = Math.max(0, Math.floor((nowMs - this.callState.startedAtMs) / 1000));
          const hardLimitMs = Math.min(
            this.callState.leaseDeadlineMs || Infinity,
            this.callState.maxDeadlineMs || Infinity
          );
          if (Number.isFinite(hardLimitMs) && nowMs >= hardLimitMs && !this.callState.ending) {
            this.stopCallMedia();
            this.endTestCall(false, "Call lease or max duration expired; microphone stopped.");
          }
        }, 500);
        this.startCallStatsLoop(myGen, ownPeer);
        this.startCallHeartbeatLoop(myGen, res.call_id, res.heartbeat_interval_sec);
      } catch (err) {
        cleanupOwnAttempt();
        if (myGen !== this.callState.gen) {
          sendBeaconEnd(admittedCallId);
          return;
        }
        this.stopCallMedia();
        if (admittedCallId) {
          this.callState.callId = admittedCallId;
          await this.endTestCall(false, err.message || "Failed to apply WebRTC answer; call ended.");
          return;
        }
        this.callState.phase = "error";
        this.callState.errorMsg = err.message || "Could not start call";
        this.callState.callId = null;
        await this.reconcileCallAfterStartFailure(myGen, accId, clientCallKey, err);
      }
    },

    toggleCallMute() {
      if (!this.callState.localStream) return;
      this.callState.muted = !this.callState.muted;
      for (const tr of this.callState.localStream.getAudioTracks()) {
        tr.enabled = !this.callState.muted;
      }
    },

    async enableCallAudio() {
      const audioEl = this.$refs.callRemoteAudio;
      if (!audioEl) return;
      try {
        await audioEl.play();
        this.callState.needsAudioTap = false;
      } catch (err) {
        this.callState.errorMsg = `Audio playback failed: ${err.message}`;
      }
    },

    async endTestCall(forceDismissUnknown = false, reasonMsg = "") {
      if (this.callState.ending && !forceDismissUnknown) return;
      const cid = this.callState.callId;
      const accId = this.callState.accountId;
      this.callState.gen++;
      this.stopCallMedia();
      if (!cid) {
        this.resetCallState(reasonMsg ? accId : "", Boolean(reasonMsg));
        if (reasonMsg) {
          this.callState.phase = "error";
          this.callState.errorMsg = reasonMsg;
        }
        return;
      }
      const myGen = this.callState.gen;
      this.callState.ending = true;
      this.callState.phase = "ending";
      this.callState.errorMsg = "";
      this.callState.pendingCleanupMsg = this.callState.isolatedSession
        ? "Ending call & deleting side chat…"
        : "Ending call…";
      try {
        const query = forceDismissUnknown ? "?force_dismiss_unknown=true" : "";
        const res = await this.api(`/api/test-call/${encodeURIComponent(cid)}/end${query}`, {
          method: "POST",
        });
        if (myGen !== this.callState.gen) return;
        if (res.deleted) {
          if (reasonMsg) {
            this.resetCallState(accId, true);
            this.callState.phase = "error";
            this.callState.errorMsg = reasonMsg;
          } else {
            this.resetCallState("", false);
            this.toast(
              forceDismissUnknown
                ? "Local test call record dismissed."
                : "Test call ended and cleaned up."
            );
          }
        } else {
          this.resetCallState(accId, true);
          this.callState.callId = cid;
          this.callState.phase = "cleanup_pending";
          this.callState.cleanupDeferred = true;
          this.callState.cleanupDeferredState = res.state || "";
          if (reasonMsg) {
            this.callState.errorMsg = reasonMsg;
          }
          this.callState.pendingCleanupMsg =
            res.state === "start_unknown"
              ? "Call setup status unknown; cleanup cannot be confirmed."
              : "Cleanup pending; background scheduler will retry.";
        }
      } catch (err) {
        if (myGen !== this.callState.gen) return;
        this.callState.ending = false;
        if (err.status === 404) {
          if (reasonMsg) {
            this.resetCallState(accId, true);
            this.callState.phase = "error";
            this.callState.errorMsg = reasonMsg;
          } else {
            this.resetCallState("", false);
          }
          return;
        }
        this.callState.callId = cid;
        this.callState.phase = "cleanup_pending";
        this.callState.cleanupDeferred = true;
        this.callState.errorMsg = reasonMsg
          ? `${reasonMsg} (Hang up failed: ${err.message})`
          : `Hang up failed: ${err.message}`;
      }
    },

    cleanupTestCallOnUnload() {
      const cid = this.callState.callId;
      this.resetCallState("", false);
      if (!cid) return;
      try {
        fetch(`/api/test-call/${encodeURIComponent(cid)}/end`, {
          method: "POST",
          keepalive: true,
          credentials: "same-origin",
        }).catch(() => {});
      } catch (_) {}
    },
  }));
});
