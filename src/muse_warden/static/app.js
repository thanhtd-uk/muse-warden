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

    chatState: {
      gen: 0,
      open: false,
      accountId: "",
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
      decidingApprovalId: null,
      streamEs: null,
      streamConnected: false,
      streamingMsg: null,
      liveActivity: "",
      traceStartedAt: 0,
      traceSteps: [],
      showTimeline: false,
      mediaBlobs: {},
    },

    async init() {
      await this.refreshAll();
      this.connectSse();
      setInterval(() => {
        if (!this.sseConnected) this.refreshAll();
      }, 15000);
      window.addEventListener("pagehide", () => {
        this.cleanupTestChatOnUnload();
      });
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
        this.showAddModal = false;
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
        this.showCookieModal = false;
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
      return Boolean(this.busyIds[id]);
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
      this.eventsTarget = acc;
      this.eventsList = [];
      this.showEventsModal = true;
      try {
        this.eventsList = await this.api(`/api/accounts/${acc.id}/events?limit=50`);
      } catch (err) {
        this.toast(`Events load failed: ${err.message}`);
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
      return Boolean(
        this.chatState.hasSent ||
          this.chatState.sending ||
          this.chatState.museSessionId ||
          this.chatState.localMessages.some((m) => m.status === "queued" || m.status === "sending" || m.status === "unknown")
      );
    },

    get canComposeTestChat() {
      const acc = this.chatAccount;
      return Boolean(
        acc &&
          acc.enabled &&
          acc.status === "ALIVE" &&
          !this.chatState.closing &&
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
      const server = this.chatState.serverMessages || [];
      const out = server.map((m, idx) => ({
        ...m,
        media: m.media || [],
        cards: m.cards || [],
        reactions: m.reactions || [],
        _key: `srv-${m.seq ?? idx}-${m.role}`,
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
            ((sm.id && m.id === sm.id) || (sm.seq != null && m.seq === sm.seq))
        );
        const finalIdx = out.findIndex(
          (m) =>
            m.role === "assistant" &&
            m.final !== false &&
            ((sm.id && m.id === sm.id) || (sm.seq != null && m.seq === sm.seq))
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
            _key: `stream-${sm.id || sm.seq || "live"}`,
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
          _key: `loc-${lm.localId}`,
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
      this.chatState = {
        gen: nextGen,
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
        decidingApprovalId: null,
        streamEs: null,
        streamConnected: false,
        streamingMsg: null,
        liveActivity: "",
        traceStartedAt: 0,
        traceSteps: [],
        showTimeline: false,
        mediaBlobs: {},
      };
    },

    async openTestChat(acc) {
      if (this.chatState.open && this.chatHasRemoteSession && (!acc || acc.id !== this.chatState.accountId)) {
        this.toast("End & delete the active Test Chat first.");
        return;
      }
      if (this.chatState.open && this.chatState.chatId && !this.chatHasRemoteSession) {
        await this.closeCleanDrawer();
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

    revokeChatMediaBlobs() {
      const blobs = this.chatState.mediaBlobs || {};
      for (const entry of Object.values(blobs)) {
        if (entry && entry.url) {
          try { URL.revokeObjectURL(entry.url); } catch (_) {}
        }
      }
      this.chatState.mediaBlobs = {};
    },

    async loadChatMediaBlob(item) {
      if (!item || !item.media_id || !item.url) return;
      const cur = (this.chatState.mediaBlobs || {})[item.media_id];
      if (cur && (cur.loading || cur.url)) return;
      if (!this.chatState.open || this.chatState.closing) return;
      const myGen = this.chatState.gen;
      this.chatState.mediaBlobs = {
        ...(this.chatState.mediaBlobs || {}),
        [item.media_id]: { url: null, loading: true, error: "" },
      };
      this.pushChatTrace(`Loading ${item.kind}: ${item.label}…`, "info");
      try {
        const res = await fetch(item.url, { credentials: "same-origin" });
        if (!res.ok) {
          let detail = `HTTP ${res.status}`;
          try {
            const j = await res.json();
            if (j.detail) detail = typeof j.detail === "string" ? j.detail : JSON.stringify(j.detail);
          } catch (_) {}
          throw new Error(detail);
        }
        const blob = await res.blob();
        if (myGen !== this.chatState.gen || !this.chatState.open || this.chatState.closing) {
          return;
        }
        const blobUrl = URL.createObjectURL(blob);
        this.chatState.mediaBlobs = {
          ...(this.chatState.mediaBlobs || {}),
          [item.media_id]: { url: blobUrl, loading: false, error: "" },
        };
        this.pushChatTrace(`Ready: ${item.label}`, "ok");
        this.scrollChatToBottom();
      } catch (err) {
        if (myGen !== this.chatState.gen || !this.chatState.open) return;
        this.chatState.mediaBlobs = {
          ...(this.chatState.mediaBlobs || {}),
          [item.media_id]: { url: null, loading: false, error: err.message || "Load failed" },
        };
      }
    },

    stopChatTimers() {
      this.closeTestChatStream();
      if (this.chatState.pollTimer) {
        clearTimeout(this.chatState.pollTimer);
        this.chatState.pollTimer = null;
      }
      if (this.chatState.tickTimer) {
        clearInterval(this.chatState.tickTimer);
        this.chatState.tickTimer = null;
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
      steps.push({
        id: `${now}-${steps.length + 1}`,
        offsetSec,
        label: clean,
        kind,
        _at: now,
      });
      if (steps.length > 50) {
        steps.splice(0, steps.length - 50);
      }
      this.chatState.traceSteps = steps;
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
        !this.chatState.open ||
        this.chatState.closing ||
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

      es.addEventListener("text_start", (e) => {
        if (!isActive()) return;
        let data = {};
        try { data = JSON.parse(e.data); } catch (_) { return; }
        this.chatState.streamingMsg = {
          id: data.message_id || "",
          seq: data.seq || null,
          text: "",
          at_ms: data.ts_ms || Date.now(),
          done: false,
        };
        this.chatState.liveActivity = "Streaming reply…";
        this.chatState.waitingReply = true;
        this.chatState.inFollowUp = false;
        this.chatState.lastHistoryChangeAt = Date.now();
        this.ensureChatTickTimer();
        this.pushChatTrace("Streaming reply…", "stream");
        this.scrollChatToBottom();
      });

      es.addEventListener("text_delta", (e) => {
        if (!isActive()) return;
        let data = {};
        try { data = JSON.parse(e.data); } catch (_) { return; }
        if (!data.text) return;
        if (!this.chatState.streamingMsg) {
          this.chatState.streamingMsg = {
            id: data.message_id || "",
            seq: data.seq || null,
            text: "",
            at_ms: data.ts_ms || Date.now(),
            done: false,
          };
          this.pushChatTrace("Streaming reply…", "stream");
        }
        if (data.message_id && !this.chatState.streamingMsg.id) {
          this.chatState.streamingMsg.id = data.message_id;
        }
        if (data.seq && !this.chatState.streamingMsg.seq) {
          this.chatState.streamingMsg.seq = data.seq;
        }
        this.chatState.streamingMsg = {
          ...this.chatState.streamingMsg,
          text: (this.chatState.streamingMsg.text || "") + data.text,
        };
        this.chatState.liveActivity = "Streaming reply…";
        this.chatState.waitingReply = true;
        this.chatState.inFollowUp = false;
        this.chatState.lastHistoryChangeAt = Date.now();
        this.scrollChatToBottom();
      });

      es.addEventListener("text_done", (e) => {
        if (!isActive()) return;
        let data = {};
        try { data = JSON.parse(e.data); } catch (_) { return; }
        if (this.chatState.streamingMsg) {
          this.chatState.streamingMsg = {
            ...this.chatState.streamingMsg,
            text: data.text || this.chatState.streamingMsg.text || "",
            done: true,
          };
        }
        this.chatState.liveActivity = "";
        this.chatState.lastHistoryChangeAt = Date.now();
        this.pushChatTrace("Reply finished", "ok");
        this.scheduleChatPoll(300);
      });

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
        const approvals = data.pending_approvals || [];
        const prevIds = new Set((this.chatState.pendingApprovals || []).map((a) => a.approval_id));
        this.chatState.pendingApprovals = approvals;
        for (const ap of approvals) {
          if (!prevIds.has(ap.approval_id)) {
            this.pushChatTrace(`Approval required: ${ap.action_label}`, "warn");
          }
        }
        this.scrollChatToBottom();
      });

      es.addEventListener("history_hint", () => {
        if (!isActive()) return;
        this.scheduleChatPoll(450);
      });

      const handleDisconnect = (reason) => {
        if (this.chatState.streamEs === es) {
          this.closeTestChatStream();
        }
        if (myGen !== this.chatState.gen || !this.chatState.open || this.chatState.closing) return;
        if (reason === "cookie_expired") {
          this.chatState.cookieExpired = true;
          this.chatState.waitingReply = false;
          this.pushChatTrace("Cookie expired", "warn");
          return;
        }
        if (reason === "session_not_found") {
          this.chatState.waitingReply = false;
          this.chatState.errorMsg = "Session was already closed or expired.";
          this.pushChatTrace("Session missing on VM", "warn");
          return;
        }
        if (this.chatState.waitingReply || this.chatState.pendingApprovals.length > 0) {
          this.scheduleChatPoll(1200);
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
        if (!this.chatState.waitingReply) {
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

    async drainChatQueue() {
      if (this.chatState.sending) return;
      const myGen = this.chatState.gen;
      this.chatState.sending = true;
      try {
        while (
          myGen === this.chatState.gen &&
          this.chatState.open &&
          !this.chatState.closing &&
          !this.chatState.deliveryUnknown &&
          !this.chatState.cookieExpired
        ) {
          const nextItem = this.chatState.localMessages.find((m) => m.status === "queued");
          if (!nextItem) break;
          nextItem.status = "sending";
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
            }
            const sendBody = { text: nextItem.text };
            if (!this.chatState.hasSent) {
              const instr = this.chatState.instructions.trim();
              if (instr) sendBody.instructions = instr;
            }
            this.pushChatTrace("Sending message…", "info");
            const res = await this.api(`/api/test-chat/${this.chatState.chatId}/messages`, {
              method: "POST",
              body: JSON.stringify(sendBody),
            });
            if (myGen !== this.chatState.gen || !this.chatState.open) {
              break;
            }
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
            if (myGen !== this.chatState.gen || !this.chatState.open) break;
            const st = err.status || 0;
            if (st === 400 || st === 401 || st === 409 || st === 422) {
              nextItem.status = "failed";
              nextItem.error = err.message;
              this.chatState.errorMsg = err.message;
              if (st === 401 || err.message.toLowerCase().includes("cookie")) {
                this.chatState.cookieExpired = true;
              }
            } else {
              // Network/5xx timeout after POST may have dispatched upstream -> check history
              nextItem.status = "unknown";
              this.chatState.deliveryUnknown = true;
              this.chatState.errorMsg = err.message;
              if (this.chatState.chatId && this.chatState.museSessionId) {
                await this.pollChatHistory(true);
              }
            }
            break;
          }
        }
      } finally {
        if (myGen === this.chatState.gen) {
          this.chatState.sending = false;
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
      if (!this.chatState.open || this.chatState.closing || !this.chatState.chatId || !this.chatState.museSessionId) {
        return;
      }
      this.chatState.pollTimer = setTimeout(() => {
        this.pollChatHistory(false);
      }, delayMs);
    },

    async pollChatHistory(manual = false) {
      if (!this.chatState.open || this.chatState.closing || !this.chatState.chatId || !this.chatState.museSessionId) {
        return;
      }
      if (this.chatState.pollInFlight) return;
      const myGen = this.chatState.gen;
      this.chatState.pollInFlight = true;
      let nextDelay = 2000;
      let shouldResumeQueue = false;
      try {
        const res = await this.api(`/api/test-chat/${this.chatState.chatId}/history?limit=200`);
        if (myGen !== this.chatState.gen || !this.chatState.open || this.chatState.closing) {
          return;
        }
        const msgs = res.messages || [];
        const approvals = res.pending_approvals || [];
        const hadApprovals = this.chatState.pendingApprovals.length > 0;
        const wasUnknown = this.chatState.deliveryUnknown;
        this.reconcileLocalMessages(msgs);
        if (wasUnknown && !this.chatState.deliveryUnknown) {
          shouldResumeQueue = true;
        }
        const prevAppSig = this.chatState.pendingApprovals
          .map((a) => `${a.approval_id}:${(a.decision_options || []).join(",")}`)
          .join("|");
        const nextAppSig = approvals
          .map((a) => `${a.approval_id}:${(a.decision_options || []).join(",")}`)
          .join("|");
        const sig = msgs
          .map(
            (m) =>
              `${m.seq}:${m.final}:${m.text}:${(m.media_badges || []).join(",")}:${(m.media || []).map((x) => x.media_id).join(",")}:${(m.cards || []).map((c) => `${c.title}|${c.url || ""}`).join(",")}:${(m.reactions || []).join(",")}`
          )
          .join("|");
        let changed = false;
        if (sig !== this.chatState.lastSignature) {
          this.chatState.lastSignature = sig;
          this.chatState.serverMessages = msgs;
          changed = true;
        }
        if (nextAppSig !== prevAppSig) {
          this.chatState.pendingApprovals = approvals;
          for (const ap of approvals) {
            this.pushChatTrace(`Approval required: ${ap.action_label}`, "warn");
          }
          changed = true;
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
              ((sm.id && m.id === sm.id) ||
                (sm.seq != null && (m.seq || 0) >= sm.seq) ||
                (sm.done && hasFinalReplyAfterUser))
          );
          if (matchedFinal) {
            this.chatState.streamingMsg = null;
            this.chatState.liveActivity = "";
          }
        }
        if (approvals.length > 0) {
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
        if (myGen !== this.chatState.gen || !this.chatState.open) return;
        const st = err.status || 0;
        if (st === 404 || st === 409) {
          this.chatState.waitingReply = false;
          this.chatState.pendingApprovals = [];
          this.chatState.errorMsg = "Session was already closed or expired.";
          return;
        }
        if (st === 401 || err.message.toLowerCase().includes("cookie")) {
          this.chatState.cookieExpired = true;
          this.chatState.waitingReply = false;
          this.chatState.pendingApprovals = [];
          this.chatState.errorMsg = err.message;
          return;
        }
        nextDelay = 4000;
      } finally {
        if (myGen === this.chatState.gen) {
          this.chatState.pollInFlight = false;
        }
      }
      if (myGen === this.chatState.gen && this.chatState.open && !this.chatState.closing) {
        if (shouldResumeQueue) {
          this.drainChatQueue();
        }
        if (this.chatState.waitingReply || this.chatState.pendingApprovals.length > 0) {
          this.scheduleChatPoll(nextDelay);
        }
      }
    },

    async decideChatApproval(approvalId, decision) {
      if (!this.chatState.open || this.chatState.closing || !this.chatState.chatId) return;
      if (this.chatState.decidingApprovalId) return;
      const myGen = this.chatState.gen;
      this.chatState.decidingApprovalId = approvalId;
      this.chatState.errorMsg = "";
      try {
        await this.api(
          `/api/test-chat/${encodeURIComponent(this.chatState.chatId)}/approvals/${encodeURIComponent(approvalId)}/decide`,
          {
            method: "POST",
            body: JSON.stringify({ decision }),
          }
        );
        if (myGen !== this.chatState.gen || !this.chatState.open || this.chatState.closing) return;
        this.chatState.pendingApprovals = this.chatState.pendingApprovals.filter(
          (a) => a.approval_id !== approvalId
        );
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
        if (myGen !== this.chatState.gen || !this.chatState.open) return;
        const st = err.status || 0;
        if (st === 404) {
          this.chatState.pendingApprovals = this.chatState.pendingApprovals.filter(
            (a) => a.approval_id !== approvalId
          );
          this.toast("Approval already resolved.");
          this.scheduleChatPoll(400);
        } else {
          this.chatState.errorMsg = `Approval action failed: ${err.message}`;
          if (st === 401 || err.message.toLowerCase().includes("cookie")) {
            this.chatState.cookieExpired = true;
          }
        }
      } finally {
        if (myGen === this.chatState.gen) {
          this.chatState.decidingApprovalId = null;
        }
      }
    },

    async closeCleanDrawer() {
      const cid = this.chatState.chatId;
      this.resetChatState("", false);
      if (cid) {
        try {
          const res = await this.api(`/api/test-chat/${cid}`, { method: "DELETE" });
          if (res && !res.deleted) {
            this.toast("Cleanup deferred to background sweeper.");
          }
        } catch (err) {
          this.toast(`Cleanup check failed: ${err.message}`);
        }
      }
    },

    async endTestChat() {
      if (this.chatState.closing) return;
      this.stopChatTimers();
      this.chatState.waitingReply = false;
      const cid = this.chatState.chatId;
      if (!cid) {
        this.resetChatState("", false);
        return;
      }
      const myGen = this.chatState.gen;
      this.chatState.closing = true;
      this.chatState.errorMsg = "";
      this.chatState.pendingCleanupMsg = "Deleting chat...";
      try {
        const res = await this.api(`/api/test-chat/${cid}`, { method: "DELETE" });
        if (myGen !== this.chatState.gen) return;
        if (res.deleted) {
          this.resetChatState("", false);
          this.chatState.deleted = true;
          this.toast("Test chat deleted from VPS and muse.ai.");
        } else {
          this.chatState.closing = false;
          this.chatState.pendingCleanupMsg = `Cleanup pending in background (${res.error_code || res.state}).`;
          this.toast("Cleanup deferred to background sweeper.");
        }
      } catch (err) {
        if (myGen !== this.chatState.gen) return;
        this.chatState.closing = false;
        this.chatState.errorMsg = `Close failed: ${err.message}`;
        this.chatState.pendingCleanupMsg = "";
      }
    },

    cleanupTestChatOnUnload() {
      this.closeTestChatStream();
      this.revokeChatMediaBlobs();
      if (!this.chatState.open || !this.chatState.chatId || this.chatState.deleted) return;
      try {
        fetch(`/api/test-chat/${encodeURIComponent(this.chatState.chatId)}`, {
          method: "DELETE",
          keepalive: true,
          credentials: "same-origin",
        });
      } catch (_) {}
    },
  }));
});
