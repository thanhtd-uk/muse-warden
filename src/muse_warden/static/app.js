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
    addForm: { id: "", name: "", cookies: "", vm_id: "", wake_interval_sec: "", notes: "", skip_live_check: false },
    addError: "",
    addBusy: false,

    showBulkModal: false,
    bulkForm: { raw_lines: "", prefix: "acc-", validate_live: false, wake_interval_sec: "" },
    bulkResult: null,
    bulkError: "",
    bulkBusy: false,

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

    async init() {
      window.addEventListener("pagehide", () => this.cleanupTestChatOnUnload());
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
      if (!res.ok) {
        let detail = `HTTP ${res.status}`;
        try {
          const j = await res.json();
          if (j.detail) detail = typeof j.detail === "string" ? j.detail : JSON.stringify(j.detail);
        } catch (_) {}
        const err = new Error(detail);
        err.status = res.status;
        err.chatCode = res.headers.get("X-Test-Chat-Error");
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

    openAdd() {
      this.addForm = { id: "", name: "", cookies: "", vm_id: "", wake_interval_sec: "", notes: "", skip_live_check: false };
      this.addError = "";
      this.showAddModal = true;
    },

    async submitAdd() {
      this.addError = "";
      this.addBusy = true;
      try {
        const body = {
          id: this.addForm.id.trim() || null,
          name: this.addForm.name.trim(),
          cookies: this.addForm.cookies,
          vm_id: this.addForm.vm_id.trim() || null,
          wake_interval_sec: this.addForm.wake_interval_sec ? Number(this.addForm.wake_interval_sec) : null,
          notes: this.addForm.notes,
          skip_live_check: this.addForm.skip_live_check,
        };
        await this.api("/api/accounts", { method: "POST", body: JSON.stringify(body) });
        this.closeAddModal();
        this.toast("Account added");
      } catch (err) {
        this.addError = err.message;
      } finally {
        this.addBusy = false;
      }
    },

    openBulk() {
      this.bulkForm = { raw_lines: "", prefix: "acc-", validate_live: false, wake_interval_sec: "" };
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
        this.toast(`Imported ${res.created_count} accounts (${res.failed_count} failed)`);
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
  }));
});
