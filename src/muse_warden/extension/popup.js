/* Muse Warden Cookie Helper (MV3 Offline Extension)
 * - Reads full HttpOnly muse.ai cookies (hatch_sess, __Host-hatch_one_tap, hatch_native_auth_device, hatch_vml)
 *   + exact expirationDate timestamps from the active tab's cookieStore (Incognito-safe).
 * - Zero network requests: works smoothly with Cloudflare Access & US VPN Incognito SOP.
 */

const QUEUE_KEY = "mw_cookie_queue_v1";
const PREFS_KEY = "mw_helper_prefs_v1";

const SESS_COOKIE = "hatch_sess";
const ONE_TAP_COOKIE = "__Host-hatch_one_tap";
const DEVICE_COOKIE = "hatch_native_auth_device";
const VML_COOKIE = "hatch_vml";

const EPHEMERAL_COOKIES = new Set([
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

const $ = (id) => document.getElementById(id);

let currentTab = null;
let currentCapture = null;
let queueItems = [];

function fmtDaysLeft(expSec) {
  if (!expSec || expSec <= 0) return "";
  const diffSec = expSec - Math.floor(Date.now() / 1000);
  if (diffSec <= 0) return "hết hạn";
  const hours = diffSec / 3600;
  if (hours < 48) return `${Math.max(1, Math.round(hours))}h`;
  return `${Math.round(hours / 24)}d`;
}

function fmtRelAgo(ms) {
  const sec = Math.max(0, Math.floor((Date.now() - ms) / 1000));
  if (sec < 60) return `${sec}s`;
  const min = Math.floor(sec / 60);
  if (min < 60) return `${min}m`;
  return `${Math.floor(min / 60)}h`;
}

async function shortHash(text) {
  try {
    const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
    return Array.from(new Uint8Array(buf))
      .slice(0, 4)
      .map((b) => b.toString(16).padStart(2, "0"))
      .join("");
  } catch (_) {
    let h = 2166136261;
    for (let i = 0; i < text.length; i++) {
      h ^= text.charCodeAt(i);
      h = Math.imul(h, 16777619);
    }
    return (h >>> 0).toString(16).padStart(8, "0");
  }
}

function setStatus(text, kind = "") {
  const box = $("statusBox");
  box.textContent = text;
  box.className = "status-box" + (kind ? " " + kind : "");
}

function makePill(text, kind = "muted") {
  const span = document.createElement("span");
  span.className = `pill pill-${kind}`;
  span.textContent = text;
  return span;
}

async function copyText(text) {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch (_) {
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    const ok = document.execCommand("copy");
    document.body.removeChild(ta);
    return ok;
  }
}

async function updateBadge(count) {
  try {
    await chrome.action.setBadgeText({ text: count > 0 ? String(count) : "" });
    if (count > 0) {
      await chrome.action.setBadgeBackgroundColor({ color: "#1f6feb" });
    }
  } catch (_) {}
}

async function loadState() {
  const res = await chrome.storage.local.get([QUEUE_KEY, PREFS_KEY]);
  queueItems = Array.isArray(res[QUEUE_KEY]) ? res[QUEUE_KEY] : [];
  const prefs = res[PREFS_KEY] && typeof res[PREFS_KEY] === "object" ? res[PREFS_KEY] : {};
  $("autoCloseCheck").checked = prefs.autoClose !== false;
  await updateBadge(queueItems.length);
  renderQueue();
}

async function saveQueue() {
  await chrome.storage.local.set({ [QUEUE_KEY]: queueItems });
  await updateBadge(queueItems.length);
  renderQueue();
}

async function savePrefs() {
  await chrome.storage.local.set({
    [PREFS_KEY]: { autoClose: Boolean($("autoCloseCheck").checked) },
  });
}

function formatLine(payloadObj, label) {
  const jsonStr = JSON.stringify(payloadObj);
  const cleanLabel = (label || "").replace(/[\r\n|]+/g, " ").trim();
  return cleanLabel ? `${cleanLabel} | ${jsonStr}` : jsonStr;
}

function renderQueue() {
  const count = queueItems.length;
  $("queueCount").textContent = String(count);
  $("btnCopyQueue").textContent = `Copy tất cả (${count} dòng)`;
  $("btnCopyQueue").disabled = count === 0;
  $("btnCopyAndClear").disabled = count === 0;
  $("btnClearQueue").disabled = count === 0;
  $("queueEmpty").style.display = count === 0 ? "block" : "none";

  const ul = $("queueList");
  ul.textContent = "";
  queueItems.forEach((item, idx) => {
    const li = document.createElement("li");
    li.className = "queue-item";

    const meta = document.createElement("div");
    meta.className = "queue-meta";
    const title = item.label ? `${item.label} (${item.fp})` : `fp:${item.fp}`;
    const otTag = item.hasOneTap ? "One-Tap ✓" : "Sess-only";
    meta.textContent = `#${idx + 1} · ${title} · ${otTag} · ${item.cookieCount}ck · ${fmtRelAgo(item.capturedAt)}`;
    meta.title = title;

    const del = document.createElement("button");
    del.className = "del-btn";
    del.type = "button";
    del.textContent = "×";
    del.title = "Xóa khỏi hàng đợi";
    del.addEventListener("click", async () => {
      queueItems.splice(idx, 1);
      await saveQueue();
    });

    li.appendChild(meta);
    li.appendChild(del);
    ul.appendChild(li);
  });
}

async function inspectCurrentWindow() {
  const chips = $("cookieChips");
  chips.textContent = "";
  currentCapture = null;
  $("btnCopyOne").disabled = true;
  $("btnQueueOne").disabled = true;

  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  currentTab = tab || null;

  const winBadge = $("winBadge");
  if (!tab) {
    winBadge.textContent = "No Tab";
    winBadge.className = "pill pill-bad";
    setStatus("Không xác định được tab hiện tại.", "bad");
    return;
  }

  if (tab.incognito) {
    winBadge.textContent = "Ẩn danh ✓";
    winBadge.className = "pill pill-ok";
    $("btnCopyOne").textContent = "Copy Cookie & Đóng";
    $("btnQueueOne").textContent = "+ Hàng đợi & Đóng";
  } else {
    winBadge.textContent = "Cửa sổ thường";
    winBadge.className = "pill pill-warn";
    $("btnCopyOne").textContent = "Copy Cookie";
    $("btnQueueOne").textContent = "+ Đưa vào Hàng đợi";
  }

  const stores = await chrome.cookies.getAllCookieStores();
  const store = stores.find((s) => Array.isArray(s.tabIds) && s.tabIds.includes(tab.id));
  if (!store) {
    setStatus(
      "Không tìm thấy Cookie Store của cửa sổ hiện tại.\nHãy vào chrome://extensions → Muse Warden Cookie Helper → bật 'Cho phép ở chế độ ẩn danh (Allow in Incognito)'.",
      "bad"
    );
    return;
  }

  const all = await chrome.cookies.getAll({
    url: "https://muse.ai/api/session",
    storeId: store.id,
  });

  const cookies = Object.create(null);
  const expires = Object.create(null);
  for (const c of all) {
    if (!c.name || !c.value) continue;
    if (EPHEMERAL_COOKIES.has(c.name)) continue;
    if (Object.prototype.hasOwnProperty.call(cookies, c.name)) continue;
    cookies[c.name] = c.value;
    if (c.expirationDate && c.expirationDate > 0) {
      expires[c.name] = Math.floor(c.expirationDate);
    }
  }

  const count = Object.keys(cookies).length;
  const hasSess = Boolean(cookies[SESS_COOKIE]);
  const hasOneTap = Boolean(cookies[ONE_TAP_COOKIE]);
  const hasDevice = Boolean(cookies[DEVICE_COOKIE]);
  const hasVml = Boolean(cookies[VML_COOKIE]);

  chips.appendChild(
    makePill(
      hasSess ? `hatch_sess ✓ ${fmtDaysLeft(expires[SESS_COOKIE])}`.trim() : "hatch_sess ✗",
      hasSess ? "ok" : "bad"
    )
  );
  chips.appendChild(
    makePill(
      hasOneTap ? `One-Tap 90d ✓ ${fmtDaysLeft(expires[ONE_TAP_COOKIE])}`.trim() : "Thiếu One-Tap",
      hasOneTap ? "ok" : "warn"
    )
  );
  if (hasDevice) {
    chips.appendChild(makePill(`device ✓ ${fmtDaysLeft(expires[DEVICE_COOKIE])}`.trim(), "ok"));
  }
  if (hasVml) {
    chips.appendChild(makePill(`vml ✓ ${fmtDaysLeft(expires[VML_COOKIE])}`.trim(), "muted"));
  }

  if (!hasSess) {
    setStatus(
      count === 0
        ? "Chưa có cookie muse.ai trong cửa sổ này.\nMở https://muse.ai/ và đăng nhập trước (nếu bạn chỉ cần Copy Hàng đợi đã gom thì bấm nút bên dưới)."
        : `Đọc được ${count} cookie nhưng thiếu hatch_sess. Hãy hoàn tất đăng nhập https://muse.ai/.`,
      "warn"
    );
    return;
  }

  const fp = await shortHash(cookies[SESS_COOKIE]);
  currentCapture = {
    fp,
    payload: { cookies, expires },
    hasOneTap,
    cookieCount: count,
  };
  $("btnCopyOne").disabled = false;
  $("btnQueueOne").disabled = false;

  if (hasOneTap) {
    setStatus(
      `Sẵn sàng (${count} cookies · fp:${fp}). Đủ __Host-hatch_one_tap → muse-warden sẽ tự gia hạn ngầm 30–90 ngày!`,
      "ok"
    );
  } else {
    setStatus(
      `Đã lấy được hatch_sess (${count} cookies · fp:${fp}) nhưng THIẾU __Host-hatch_one_tap.\nAcc sẽ chỉ sống ~7 ngày. Nếu muse.ai hỏi lưu đăng nhập (One-Tap), hãy chọn Save trước khi lấy cookie.`,
      "warn"
    );
  }
}

function maybeCloseIncognito() {
  if (currentTab && currentTab.incognito && $("autoCloseCheck").checked) {
    setTimeout(() => {
      chrome.windows.remove(currentTab.windowId);
    }, 150);
  }
}

async function handleCopyOne() {
  if (!currentCapture) return;
  const line = formatLine(currentCapture.payload, $("labelInput").value);
  const ok = await copyText(line);
  if (!ok) {
    setStatus("Không ghi được vào Clipboard. Hãy thử lại.", "bad");
    return;
  }
  setStatus(
    `✓ Đã copy full cookie (${currentCapture.cookieCount} cookies)${
      currentTab && currentTab.incognito && $("autoCloseCheck").checked
        ? " — đang đóng cửa sổ Ẩn danh…"
        : "."
    }`,
    "ok"
  );
  maybeCloseIncognito();
}

async function handleQueueOne() {
  if (!currentCapture) return;
  const label = $("labelInput").value.trim();
  const entry = {
    fp: currentCapture.fp,
    label,
    line: formatLine(currentCapture.payload, label),
    hasOneTap: currentCapture.hasOneTap,
    cookieCount: currentCapture.cookieCount,
    capturedAt: Date.now(),
  };
  const existingIdx = queueItems.findIndex((x) => x.fp === entry.fp);
  if (existingIdx >= 0) {
    queueItems[existingIdx] = entry;
  } else {
    queueItems.push(entry);
  }
  await saveQueue();
  $("labelInput").value = "";
  setStatus(
    `✓ Đã thêm vào Hàng đợi (#${queueItems.length})${
      currentTab && currentTab.incognito && $("autoCloseCheck").checked
        ? " — đang đóng cửa sổ Ẩn danh…"
        : "."
    }`,
    "ok"
  );
  maybeCloseIncognito();
}

async function handleCopyQueue(clearAfter) {
  if (!queueItems.length) return;
  const text = queueItems.map((x) => x.line).join("\n");
  const ok = await copyText(text);
  if (!ok) {
    setStatus("Không ghi được Hàng đợi vào Clipboard.", "bad");
    return;
  }
  const n = queueItems.length;
  if (clearAfter) {
    queueItems = [];
    await saveQueue();
    setStatus(`✓ Đã copy ${n} dòng và xóa sạch Hàng đợi. Dán vào Bulk Import (Smart Upsert) của muse-warden!`, "ok");
  } else {
    setStatus(`✓ Đã copy ${n} dòng vào Clipboard. Dán vào Bulk Import (Smart Upsert) của muse-warden!`, "ok");
  }
}

document.addEventListener("DOMContentLoaded", async () => {
  await loadState();
  await inspectCurrentWindow();

  $("autoCloseCheck").addEventListener("change", savePrefs);
  $("btnCopyOne").addEventListener("click", handleCopyOne);
  $("btnQueueOne").addEventListener("click", handleQueueOne);
  $("btnCopyQueue").addEventListener("click", () => handleCopyQueue(false));
  $("btnCopyAndClear").addEventListener("click", () => handleCopyQueue(true));
  $("btnClearQueue").addEventListener("click", async () => {
    queueItems = [];
    await saveQueue();
    setStatus("Đã xóa sạch Hàng đợi.", "warn");
  });
});
