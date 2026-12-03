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

    async init() {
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
        throw new Error(detail);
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
  }));
});
