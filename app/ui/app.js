"use strict";

async function api(cmd, args = {}) {
  try {
    if (window.__TAURI__) {
      const r = await window.__TAURI__.core.invoke("api", { cmd, args: JSON.stringify(args) });
      return JSON.parse(r);
    }
    const r = await fetch("/api", { method: "POST", body: JSON.stringify({ cmd, args }) });
    const t = await r.json();
    if (!r.ok) throw t;
    return t;
  } catch (e) {
    throw new Error(typeof e === "string" ? e : e && e.message ? e.message : "request failed");
  }
}

function h(tag, props, ...kids) {
  const e = document.createElement(tag);
  if (props) for (const [k, v] of Object.entries(props)) {
    if (v == null || v === false) continue;
    if (k === "class") e.className = v;
    else if (k === "text") e.textContent = v;
    else if (k.startsWith("on")) e.addEventListener(k.slice(2), v);
    else e.setAttribute(k, v === true ? "" : v);
  }
  for (const c of kids.flat(2)) if (c != null && c !== false) e.append(c.nodeType ? c : document.createTextNode(String(c)));
  return e;
}
const $ = (s) => document.querySelector(s);

const fmtBtc = (s) => { const n = Number(s); return Math.floor(n / 1e8).toLocaleString("en-US") + "." + String(n % 1e8).padStart(8, "0"); };
const short = (s, a = 10, b = 8) => (s && s.length > a + b + 1 ? s.slice(0, a) + "…" + s.slice(-b) : s || "");
const when = (t) => (t ? new Date(t * 1000).toLocaleString() : "—");
const ago = (t) => {
  const d = Math.max(0, Date.now() / 1000 - t);
  if (d < 90) return "just now";
  if (d < 5400) return Math.round(d / 60) + " min ago";
  if (d < 129600) return Math.round(d / 3600) + " h ago";
  return Math.round(d / 86400) + " d ago";
};
const agoIso = (iso) => (iso ? ago(Date.parse(iso) / 1000) : "never");
const pct = (x) => (x * 100).toFixed(x > 0 && x < 0.01 ? 2 : 1) + "%";
const isHex64 = (s) => /^[0-9a-fA-F]{64}$/.test(s);
const plural = (n, w) => n.toLocaleString() + " " + w + (n === 1 ? "" : /s$/.test(w) ? "es" : "s");

function toast(msg, kind) {
  const t = h("div", { class: "toast" + (kind === "ok" ? " ok" : ""), role: "alert", text: msg });
  document.body.append(t);
  setTimeout(() => t.remove(), 7000);
}
async function copy(text) {
  try { await navigator.clipboard.writeText(text); toast("Copied.", "ok"); } catch (_) { toast("Could not copy."); }
}

function showText(title, text) {
  const ta = h("textarea", { class: "in mono", readonly: true, rows: 12 });
  ta.value = text;
  const close = () => m.remove();
  const m = h("div", { class: "modal", onclick: (e) => e.target === m && close() },
    h("div", { class: "card" }, h("h2", { text: title }), ta,
      h("div", { class: "row", style: "margin-top:12px;justify-content:flex-end" },
        h("button", { class: "btn", text: "Copy", onclick: () => copy(text) }),
        h("button", { class: "btn primary", text: "Close", onclick: close }))));
  document.body.append(m);
  ta.focus(); ta.select();
}

async function pickPath(name, ext) {
  const d = window.__TAURI__ && window.__TAURI__.dialog;
  if (!d) return null;
  return await d.save({ defaultPath: name, filters: [{ name: ext.toUpperCase(), extensions: [ext] }] });
}
async function saveText(title, name, ext, text) {
  try {
    const p = await pickPath(name, ext);
    if (p) { await api("save_text", { path: p, text }); toast("Saved to " + p, "ok"); }
    else if (!window.__TAURI__) showText(title, text);
  } catch (e) { toast(e.message); }
}
async function savePdf(report) {
  try {
    const p = await pickPath("provenance-assay-certificate.pdf", "pdf");
    if (p) { const r = await api("report_pdf", { path: p, report }); toast("Certificate saved. Fingerprint " + short(r.fingerprint, 10, 6), "ok"); }
    else if (!window.__TAURI__) toast("PDF export is available in the desktop app.");
  } catch (e) { toast(e.message); }
}

const S = { status: { connected: false, taint_list: { count: 0 } }, settings: {}, labels: {}, hist: [], cur: null, token: 0, live: [] };
const SYNC = { state: "idle", at: null, msg: "" };

const LIST_EVERY = 5 * 60 * 1000;
const TIP_EVERY = 60 * 1000;
const LIVE = { busy: false, tipBusy: false, next: 0, tipNext: 0, tip: null, tipError: false, signed: false, heartbeat: "" };
const STATES = {
  idle: ["", "Standing by"],
  off: ["", "Updates are off"],
  checking: ["warn busy", "Verifying…"],
  syncing: ["warn busy", "Downloading…"],
  available: ["warn", "Update available"],
  synced: ["ok", "Up to date"],
  error: ["bad", "Check failed"],
};

const since = (t) => {
  const d = Math.max(0, Math.floor((Date.now() - t) / 1000));
  return d < 60 ? d + " s ago" : ago(t / 1000);
};
const clock = (ms) => { const s = Math.max(0, Math.ceil(ms / 1000)); return Math.floor(s / 60) + ":" + String(s % 60).padStart(2, "0"); };

LIVE.node = (() => {
  const dot = h("span", { class: "beacon" }), title = h("span"), sub = h("div", { class: "sub" }), tip = h("div", { class: "sub" }), err = h("div", { class: "sub err" });
  const open = h("button", { class: "live-head", onclick: () => go("settings", "taint") }, dot, title);
  const now = h("button", { class: "live-now", text: "Check now", onclick: () => { checkTaint(); checkTip(); } });
  const node = h("div", { class: "live" }, open, sub, tip, err, now);
  node.parts = { dot, title, sub, tip, err, open, now };
  return node;
})();

function paintLive() {
  const p = LIVE.node.parts, [cls, name] = STATES[SYNC.state], f = S.status.taint_list || {};
  p.dot.className = "beacon " + cls;
  p.title.textContent = name;
  const signed = LIVE.heartbeat ? (LIVE.signed ? "Publisher signed " : "Published ") + agoIso(LIVE.heartbeat) : "";
  p.open.title = [signed, "Open taint list settings"].filter(Boolean).join(" · ");
  p.now.disabled = LIVE.busy;
  p.sub.textContent = (f.count ? plural(f.count, "address") : "No list loaded") + (SYNC.at ? " · checked " + since(SYNC.at) : "");
  p.tip.textContent = LIVE.tipError ? "Node did not answer" : LIVE.tip ? "Block " + LIVE.tip.height.toLocaleString() + " · " + since(LIVE.tip.time * 1000) : "";
  p.err.textContent = SYNC.state === "error" ? SYNC.msg : "";
  p.err.title = p.err.textContent;
}

function track(handle) { if (handle) S.live.push(handle); return handle; }
function clearLive() { S.live.forEach((x) => x.stop()); S.live = []; }

function applyTheme() {
  const pref = S.settings.theme || "system";
  const mode = pref === "system" ? (matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark") : pref;
  document.documentElement.dataset.theme = mode;
  const sun = "M12 4V2m0 20v-2m8-8h2M2 12h2m13.7-5.7 1.4-1.4M4.9 19.1l1.4-1.4m0-11.4L4.9 4.9m14.2 14.2-1.4-1.4M12 8a4 4 0 1 0 0 8 4 4 0 0 0 0-8z";
  const moon = "M20 14.5A8 8 0 0 1 9.5 4 8 8 0 1 0 20 14.5z";
  const btn = $("#theme"); btn.textContent = "";
  const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg"); svg.setAttribute("viewBox", "0 0 24 24");
  const p = document.createElementNS("http://www.w3.org/2000/svg", "path"); p.setAttribute("d", mode === "dark" ? sun : moon);
  svg.append(p); btn.append(svg);
  btn.title = mode === "dark" ? "Switch to light" : "Switch to dark";
}
$("#theme").onclick = async () => {
  const now = document.documentElement.dataset.theme;
  await saveSettings({ theme: now === "dark" ? "light" : "dark" });
  applyTheme();
  if (S.cur && S.cur.type === "settings") render();
};
matchMedia("(prefers-color-scheme: light)").addEventListener("change", () => { if ((S.settings.theme || "system") === "system") applyTheme(); });

const NAV = [
  ["chain", "Explorer", "M3 7l9-4 9 4-9 4-9-4zm0 5l9 4 9-4M3 17l9 4 9-4"],
  ["graph", "Graph", "M5 6h4v4H5zM15 14h4v4h-4zM15 4h4v4h-4zM9 8l6-2M9 9l6 6"],
  ["assay", "Assay", "M12 3l9 16H3L12 3zm0 6v5m0 3v.01"],
  ["labels", "Labels", "M4 4h8l8 8-8 8-8-8V4zm4 3v.01"],
  ["settings", "Settings", "M4 6h16M4 12h16M4 18h16M9 4v4m6 2v4m-8 2v4"],
];
const RAIL_OF = { chain: "chain", block: "chain", tx: "chain", graph: "graph", addr: "chain", assay: "assay", labels: "labels", settings: "settings" };

function drawRail() {
  const on = S.cur ? RAIL_OF[S.cur.type] : "chain";
  const nav = $("#nav"); nav.textContent = "";
  for (const [id, name, d] of NAV) {
    const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
    svg.setAttribute("viewBox", "0 0 24 24");
    const p = document.createElementNS("http://www.w3.org/2000/svg", "path"); p.setAttribute("d", d); svg.append(p);
    nav.append(h("button", { class: id === on ? "on" : "", onclick: () => go(id) }, svg, name));
  }
  const c = $("#conn"); c.textContent = "";
  c.append(LIVE.node);
  paintLive();
  const st = S.status;
  if (st.connected) {
    const [cls, privacy] = { local: ["ok", "Searches stay on this computer"], lan: ["warn", "On your private network"], remote: ["bad", "It can see your searches"] }[st.locality] || ["warn", ""];
    c.append(h("div", { class: "row", title: st.note }, h("span", { class: "dot " + cls }), h("span", { class: "host", text: st.label })),
      h("div", { class: "faint", style: "margin:4px 0 0 15px", text: privacy }));
  } else c.append(h("div", { class: "row" }, h("span", { class: "dot" }), h("span", { class: "dim", text: "Not connected" })));
  $("#back").disabled = S.hist.length < 2;
}
async function refreshStatus() { S.status = await api("status"); drawRail(); }
async function refreshLabels() { try { S.labels = await api("labels"); } catch (_) { S.labels = {}; } }

async function saveSettings(patch) {
  S.settings = { ...S.settings, ...patch };
  const clean = { ...S.settings }; delete clean.first_run;
  try { await api("settings_save", { settings: clean }); } catch (e) { toast("Could not save settings: " + e.message); }
}

function setSync(state, msg) {
  SYNC.state = state; SYNC.msg = msg || "";
  if (state === "synced" || state === "available" || state === "error") SYNC.at = Date.now();
  paintLive();
}
async function syncTaint() {
  const s = S.settings;
  setSync("syncing");
  try {
    const r = await api("taint_sync", { from: s.taint_url, token: s.taint_token, pin_root: s.pin_root });
    await refreshStatus();
    setSync("synced");
    return true;
  } catch (e) { setSync("error", e.message); throw e; }
}
async function checkTaint() {
  const s = S.settings;
  if (LIVE.busy) return;
  if (!s.taint_url) return setSync("off");
  LIVE.busy = true;
  LIVE.next = Date.now() + LIST_EVERY;
  setSync("checking");
  try {
    const r = await api("taint_check", { from: s.taint_url });
    LIVE.signed = !!r.signed;
    LIVE.heartbeat = r.heartbeat || (r.remote && r.remote.generated_at) || "";
    if (r.available) {
      if (s.auto_sync) await syncTaint().catch(() => {});
      else setSync("available");
    } else setSync("synced");
  } catch (e) { setSync("error", e.message); }
  finally { LIVE.busy = false; paintLive(); }
}
async function checkTip() {
  if (!S.status.connected || LIVE.tipBusy) return;
  LIVE.tipBusy = true;
  LIVE.tipNext = Date.now() + TIP_EVERY;
  try {
    const [b] = await api("blocks", { count: 1 });
    if (!b) return;
    const fresh = LIVE.tip && b.height > LIVE.tip.height;
    LIVE.tip = b;
    LIVE.tipError = false;
    if (fresh) {
      LIVE.node.classList.remove("fresh"); void LIVE.node.offsetWidth; LIVE.node.classList.add("fresh");
      if (S.cur && S.cur.type === "chain" && $("#view").scrollTop < 5) render();
    }
    paintLive();
  } catch (e) { LIVE.tipError = true; paintLive(); }
  finally { LIVE.tipBusy = false; }
}
function scheduleSync() {
  LIVE.next = S.settings.auto_sync ? Date.now() + LIST_EVERY : 0;
  paintLive();
}
function tick() {
  if (document.hidden) return;
  if (LIVE.next && Date.now() >= LIVE.next) checkTaint();
  if (S.status.connected && Date.now() >= LIVE.tipNext) checkTip();
  paintLive();
}
function startLive() {
  setInterval(tick, 1000);
  document.addEventListener("visibilitychange", tick);
  window.addEventListener("online", () => { checkTaint(); checkTip(); });
}

function go(type, arg, extra) {
  S.cur = { type, arg, extra };
  S.hist.push(S.cur);
  if (S.hist.length > 80) S.hist.shift();
  render();
}
$("#back").onclick = () => { if (S.hist.length > 1) { S.hist.pop(); S.cur = S.hist[S.hist.length - 1]; render(); } };

async function render() {
  const my = ++S.token;
  clearLive();
  drawRail();
  const v = $("#view"); v.textContent = "";
  const wrap = h("div", { class: "wrap" }); v.append(wrap);
  v.scrollTop = 0;
  try { await VIEWS[S.cur.type](wrap, S.cur.arg, S.cur.extra, () => my === S.token); }
  catch (e) { if (my === S.token) { wrap.textContent = ""; wrap.append(errorBox(e.message)); } }
}
const errorBox = (m) => h("div", { class: "note bad" }, h("b", { text: "Could not complete. " }), m);
const loading = (t) => h("div", { class: "dim" }, t);

function pour(text) {
  const cv = h("canvas");
  const box = h("div", { class: "pour" }, cv, h("div", { text }));
  setTimeout(() => track(window.HOBLiquid.mount(cv, { style: "marble", seed: 11, scale: 0.5, loop: 18 })), 0);
  return box;
}

$("#search").addEventListener("submit", (e) => {
  e.preventDefault();
  const q = $("#q").value.trim();
  if (!q) return;
  if (!S.status.connected) { toast("Connect a node first (Settings)."); return go("settings"); }
  if (/^\d{1,9}$/.test(q)) return go("block", q);
  if (/^[0-9a-fA-F]{64}:\d{1,6}$/.test(q)) { const [t, n] = q.split(":"); return go("tx", t.toLowerCase(), { vout: Number(n) }); }
  if (isHex64(q)) return /^0{8}/.test(q) ? go("block", q.toLowerCase()) : go("tx", q.toLowerCase());
  if (/^[0-9A-Za-z]{14,120}$/.test(q)) return go("addr", q);
  toast("That is not a block, transaction, address or txid:vout.");
});
document.addEventListener("keydown", (e) => { if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") { e.preventDefault(); $("#q").focus(); $("#q").select(); } });

const taintBadge = (f) => f && h("span", { class: "badge " + (f.category.includes("ransomware") && !f.category.includes("sanctions") ? "warn" : "bad"), title: [f.label, f.source].filter(Boolean).join(" · ") || "On the local risk list", text: f.category.includes("ransomware") && f.category.includes("sanctions") ? "sanctions + ransomware risk" : f.category === "ransomware" ? "ransomware risk" : f.category });
const stat = (k, v) => h("div", { class: "stat" }, h("span", { text: k }), h("b", { title: typeof v === "string" ? v : "" }, v));
const link = (text, fn, cls = "") => h("button", { class: "lnk " + cls, onclick: fn, text });
const txLink = (t, n) => link(short(t, 12, 8), () => go("tx", t, n != null ? { vout: n } : null), "mono");
const addrLink = (a) => (a ? link(short(a, 14, 8), () => go("addr", a), "mono") : h("span", { class: "dim", text: "no address (non-standard script)" }));
const labelKey = (kind, ref) => kind + ":" + ref;

function labelEditor(key) {
  const box = h("span");
  const draw = () => {
    box.textContent = "";
    const cur = S.labels[key];
    box.append(h("button", { class: "lnk", style: "border-bottom-color:transparent", onclick: edit },
      cur && cur.label ? h("span", { class: "tag", text: "⌗ " + cur.label }) : h("span", { class: "faint", text: "+ label" })));
  };
  const edit = () => {
    const cur = S.labels[key] || { label: "", note: "" };
    const l = h("input", { class: "in", placeholder: "Label (exported)", maxlength: 200, value: cur.label });
    const n = h("textarea", { class: "in", placeholder: "Private note (never exported)", maxlength: 2000 }); n.value = cur.note || "";
    const save = async (clear) => {
      try { await api("label_set", { key, label: clear ? "" : l.value, note: clear ? "" : n.value }); await refreshLabels(); draw(); }
      catch (e) { toast(e.message); }
    };
    box.textContent = "";
    box.append(h("div", { style: "width:min(300px,100%);margin:6px 0" }, l, h("div", { style: "height:6px" }), n,
      h("div", { class: "row", style: "margin-top:6px" },
        h("button", { class: "btn sm primary", text: "Save", onclick: () => save(false) }),
        h("button", { class: "btn sm", text: "Clear", onclick: () => save(true) }),
        h("button", { class: "btn sm", text: "Cancel", onclick: draw }))));
    l.focus();
  };
  draw();
  return box;
}

const VIEWS = {};

VIEWS.chain = async (w, _a, _x, live) => {
  if (!S.status.connected) {
    w.append(h("div", { class: "empty" }, h("h1", { text: "No node connected" }),
      h("p", { text: "Provenance reads the blockchain from a node you choose. Connect your own Bitcoin Core node for fully private lookups, or use the House of Bitcoin node." }),
      h("button", { class: "btn primary", text: "Open settings", onclick: () => go("settings") })));
    return;
  }
  w.append(h("div", { class: "head" }, h("h1", { text: "Latest blocks" }),
    h("button", { class: "btn", text: "Refresh", onclick: () => render() })));
  const body = h("div", { class: "card" }, loading("Reading the chain…"));
  w.append(body);
  const blocks = await api("blocks", { count: 12 });
  if (!live()) return;
  const tb = h("tbody");
  const more = h("button", { class: "btn", text: "Older blocks" });
  const add = (list) => list.forEach((b) => tb.append(h("tr", {},
    h("td", {}, link(b.height.toLocaleString(), () => go("block", String(b.height)))),
    h("td", { class: "dim", title: when(b.time), text: ago(b.time) }),
    h("td", { class: "r", text: b.tx_count.toLocaleString() }),
    h("td", { class: "r dim", text: (b.size / 1e6).toFixed(2) + " MB" }),
    h("td", {}, h("span", { class: "mono faint", text: short(b.hash, 14, 10) })))));
  add(blocks);
  let oldest = blocks.length ? blocks[blocks.length - 1].height : 0;
  more.onclick = async () => {
    more.disabled = true;
    try { const l = await api("blocks", { from: oldest - 1, count: 12 }); add(l); if (l.length) oldest = l[l.length - 1].height; more.disabled = oldest <= 0; }
    catch (e) { toast(e.message); more.disabled = false; }
  };
  body.textContent = "";
  body.append(h("table", {}, h("thead", {}, h("tr", {}, h("th", { text: "Height" }), h("th", { text: "Mined" }), h("th", { class: "r", text: "Txs" }), h("th", { class: "r", text: "Size" }), h("th", { text: "Hash" }))), tb),
    h("div", { style: "margin-top:14px" }, more));
};

VIEWS.block = async (w, id, _x, live) => {
  w.append(loading("Opening block…"));
  const b = await api("block", { id });
  if (!live()) return;
  w.textContent = "";
  w.append(h("div", { class: "head" },
    h("div", {}, h("h1", { text: "Block " + b.height.toLocaleString() }), h("div", { class: "mono dim sub", text: b.hash })),
    h("div", { class: "row" },
      b.prev_hash && h("button", { class: "btn", text: "← Previous", onclick: () => go("block", b.prev_hash) }),
      h("button", { class: "btn", text: "Next →", onclick: () => go("block", String(b.height + 1)) }))),
    h("div", { class: "grid g4" }, stat("Mined", when(b.time)), stat("Transactions", b.tx_count.toLocaleString()), stat("Size", (b.size / 1e6).toFixed(2) + " MB"), stat("Age", ago(b.time))),
    h("div", { style: "height:16px" }));
  const tb = h("tbody"); let shown = 0;
  const more = h("button", { class: "btn", text: "Show more" });
  const page = () => {
    b.txids.slice(shown, shown + 50).forEach((t, i) => tb.append(h("tr", {},
      h("td", { class: "dim", text: shown + i + (shown + i === 0 ? " · coinbase" : "") }), h("td", {}, link(t, () => go("tx", t), "mono")))));
    shown = Math.min(b.txids.length, shown + 50);
    more.style.display = shown < b.txids.length ? "" : "none";
  };
  more.onclick = page; page();
  w.append(exportBar(() => ({
    kind: "Block record", subject: b.hash,
    summary: [["Height", b.height], ["Block hash", b.hash], ["Mined (UTC)", utc(b.time)], ["Transactions", b.tx_count], ["Size (bytes)", b.size]],
    tables: [{ title: "Transactions", columns: ["Position", "Transaction id"], rows: b.txids.map((t, i) => [i, t]) }],
  })));
  w.append(h("div", { class: "card" }, h("h2", { text: "Transactions" }), h("table", {}, h("thead", {}, h("tr", {}, h("th", { text: "#" }), h("th", { text: "Transaction id" }))), tb),
    h("div", { style: "margin-top:12px" }, more)));
};

function ioRow(o, kind, hl, depth, txid) {
  const row = h("div", { class: "it" + (hl ? " hl" : "") });
  const left = h("div", { class: "row", style: "gap:8px" },
    kind === "in"
      ? (o.coinbase ? [h("span", { class: "badge ok", text: "coinbase" }), h("span", { class: "dim", text: "newly minted coins" })] : [addrLink(o.address), taintBadge(o.taint)])
      : [h("span", { class: "faint mono", text: "#" + o.n }), addrLink(o.address), taintBadge(o.taint)]);
  row.append(left, h("div", { class: "val" }, o.coinbase ? "" : fmtBtc(o.value), o.coinbase ? "" : h("span", { class: "dim", text: " BTC" })));
  const sub = h("div", { class: "sub" });
  const child = h("div", { class: "child", style: "display:none" });
  if (kind === "in" && !o.coinbase) {
    sub.append(h("span", {}, "spends ", txLink(o.prev_txid, o.prev_vout), ":" + o.prev_vout));
    let open = false, loaded = false;
    const btn = h("button", { class: "btn sm", text: "Trace back ▸" });
    btn.onclick = async () => {
      open = !open; child.style.display = open ? "" : "none"; btn.textContent = open ? "Hide ▾" : "Trace back ▸";
      if (open && !loaded) {
        if (depth >= 8) { child.append(h("div", { class: "dim", text: "Open this transaction to keep tracing deeper." })); loaded = true; return; }
        child.append(loading("Fetching parent…"));
        try { const t = await api("tx", { txid: o.prev_txid }); child.textContent = ""; child.append(txBlock(t, o.prev_vout, depth + 1)); loaded = true; }
        catch (e) { child.textContent = ""; child.append(errorBox(e.message)); open = false; }
      }
    };
    sub.append(btn);
  }
  if (kind === "out") {
    sub.append(labelEditor(labelKey("output", txid + ":" + o.n)),
      h("button", { class: "btn sm", text: "Assay this output", onclick: () => go("assay", txid + ":" + o.n, { run: true }) }));
  }
  row.append(sub, child);
  return row;
}

function txBlock(t, hlVout, depth) {
  const meta = [t.height != null ? "block " + t.height.toLocaleString() : "unconfirmed", t.fee != null ? "fee " + t.fee.toLocaleString() + " sats" : null].filter(Boolean).join(" · ");
  const cap = (text, border) => h("div", { class: "dim", style: "padding:6px 14px;font-size:11px;letter-spacing:.07em;text-transform:uppercase;" + (border ? "border-top:1px solid var(--line)" : ""), text });
  return h("div", { class: "io" }, h("header", {}, h("span", {}, "↳ ", txLink(t.txid), " "), h("span", { text: meta })),
    cap(t.coinbase ? "Coinbase" : plural(t.inputs.length, "input")), t.inputs.map((i) => ioRow(i, "in", false, depth, t.txid)),
    cap(plural(t.outputs.length, "output"), true), t.outputs.map((o) => ioRow(o, "out", o.n === hlVout, depth, t.txid)));
}

VIEWS.tx = async (w, txid, extra, live) => {
  w.append(loading("Opening transaction…"));
  const t = await api("tx", { txid });
  if (!live()) return;
  w.textContent = "";
  const status = t.confirmations != null ? "Confirmed · " + plural(t.confirmations, "confirmation") : t.height != null ? "Confirmed" : "Not yet in a block";
  w.append(h("div", { class: "head" },
    h("div", {}, h("h1", { text: t.coinbase ? "Coinbase transaction" : "Transaction" }), h("div", { class: "mono dim sub", text: t.txid }), h("div", { style: "margin-top:6px" }, labelEditor(labelKey("tx", t.txid)))),
    h("div", { class: "row" }, h("button", { class: "btn", text: "Copy id", onclick: () => copy(t.txid) }),
      h("button", { class: "btn", text: "Explore transaction graph", onclick: () => go("graph", t.txid) }),
      h("button", { class: "btn primary", text: "Assay this transaction", onclick: () => go("assay", t.txid, { run: true }) }))),
    h("div", { class: "grid g4" },
      stat("Status", status),
      stat("Block", t.height != null ? link(t.height.toLocaleString(), () => go("block", String(t.height))) : "—"),
      stat("Time", when(t.time)),
      stat("Fee", t.fee != null ? t.fee.toLocaleString() + " sats" + (t.feerate != null ? " · " + t.feerate + " sat/vB" : "") : t.coinbase ? "none" : "unknown"),
      stat("Size", t.vsize != null ? t.vsize.toLocaleString() + " vB" : "—"),
      stat("Total out", fmtBtc(t.total_out) + " BTC"),
      stat("Inputs", String(t.inputs.length)), stat("Outputs", String(t.outputs.length))),
    h("div", { style: "height:16px" }));
  w.append(exportBar(() => ({
    kind: "Transaction record", subject: t.txid,
    summary: [["Transaction id", t.txid], ["Status", status], ["Block", t.height ?? "unconfirmed"], ["Time (UTC)", utc(t.time)], ["Fee (sats)", t.fee ?? "unknown"], ["Total in", btc(t.total_in)], ["Total out", btc(t.total_out)]],
    tables: [
      { title: "Inputs", columns: ["Address", "BTC", "Spends", "Exposure"], rows: t.inputs.map((i) => [i.coinbase ? "coinbase" : i.address || "non-standard", btc(i.value), i.coinbase ? "" : i.prev_txid + ":" + i.prev_vout, i.taint ? i.taint.category : ""]) },
      { title: "Outputs", columns: ["Address", "BTC", "Output", "Exposure"], rows: t.outputs.map((o) => [o.address || "non-standard", btc(o.value), String(o.n), o.taint ? o.taint.category : ""]) },
    ],
  })));
  const hl = extra && extra.vout != null ? extra.vout : -1;
  const inputs = h("div", { class: "io" }, h("header", {}, h("span", { text: t.coinbase ? "Coinbase" : "Inputs" }), h("span", { text: fmtBtc(t.total_in) + " BTC" })), t.inputs.map((i) => ioRow(i, "in", false, 0, t.txid)));
  const outputs = h("div", { class: "io" }, h("header", {}, h("span", { text: "Outputs" }), h("span", { text: fmtBtc(t.total_out) + " BTC" })), t.outputs.map((o) => ioRow(o, "out", o.n === hl, 0, t.txid)));
  w.append(h("div", { class: "grid g2", style: "align-items:start" }, inputs, outputs));
  w.append(h("p", { class: "faint", style: "margin-top:16px", text: "Trace back on any input to walk the funding history toward the coinbase that minted the coins." }));
};

VIEWS.graph = async (w, txid, _extra, live) => {
  if (!txid) {
    const input = h("input", { class: "in mono", placeholder: "64-character transaction ID", "aria-label": "Transaction ID" });
    const open = () => {
      const value = input.value.trim();
      if (!isHex64(value)) { input.setCustomValidity("Enter a 64-character transaction ID."); input.reportValidity(); return; }
      input.setCustomValidity(""); go("graph", value.toLowerCase());
    };
    input.addEventListener("input", () => input.setCustomValidity(""));
    input.addEventListener("keydown", (e) => { if (e.key === "Enter") open(); });
    w.append(h("div", { class: "head" }, h("div", {}, h("h1", { text: "Bitcoin transaction graph" }), h("div", { class: "dim sub", text: "Follow inputs to parent transactions and inspect outputs against your local list." }))),
      h("div", { class: "card graph-start" }, h("h2", { text: "Open a transaction" }),
        h("p", { class: "dim", text: "Enter a transaction ID to see its input and output relationships. Select an input to follow its parent, or an output to assay it." }),
        h("div", { class: "row" }, input, h("button", { class: "btn primary", text: "Explore graph", onclick: open })),
        h("button", { class: "btn", style: "margin-top:12px", text: "Show one from the latest block", onclick: async (e) => {
          const b = e.currentTarget; b.disabled = true;
          try {
            const [tip] = await api("blocks", { count: 1 });
            const block = await api("block", { id: tip.hash });
            if (live()) go("graph", block.txids[1] || block.txids[0]);
          } catch (x) { toast(x.message); b.disabled = false; }
        } })));
    input.focus();
    return;
  }
  w.append(loading("Loading transaction graph…"));
  const t = await api("tx", { txid });
  if (!live()) return;
  w.textContent = "";
  const column = (title, nodes) => h("section", { class: "graph-col" }, h("h2", { text: title }), ...nodes);
  const inputs = t.inputs.map((i) => {
    const node = h("button", { class: "graph-node graph-input-node", onclick: () => !i.coinbase && go("graph", i.prev_txid) },
      h("b", { text: i.coinbase ? "Coinbase" : short(i.prev_txid, 12, 8) }),
      h("span", { text: i.coinbase ? "newly minted" : fmtBtc(i.value) + " BTC" }),
      !i.coinbase && h("small", { text: "Open parent transaction →" }), taintBadge(i.taint));
    return node;
  });
  const outputs = t.outputs.map((o) => h("button", { class: "graph-node graph-output-node", onclick: () => go("assay", t.txid + ":" + o.n, { run: true }) },
    h("b", { text: "Output " + o.n }), h("span", { text: fmtBtc(o.value) + " BTC" }),
    o.address ? h("small", { text: short(o.address, 14, 8) }) : h("small", { text: "Non-standard script" }), taintBadge(o.taint)));
  const current = h("button", { class: "graph-node graph-current", onclick: () => go("tx", t.txid) },
    h("b", { text: "Transaction" }), h("span", { text: short(t.txid, 14, 10) }),
    h("small", { text: (t.height == null ? "Unconfirmed" : "Block " + t.height.toLocaleString()) + " · " + t.inputs.length + " in → " + t.outputs.length + " out" }));
  const graph = h("div", { class: "graph-view" }, column("Inputs · prior outputs", inputs), column("Selected transaction", [current]), column("Outputs", outputs));
  w.append(h("div", { class: "head" }, h("div", {}, h("h1", { text: "Interactive transaction graph" }), h("div", { class: "mono dim sub", text: t.txid })),
    h("div", { class: "row" }, h("button", { class: "btn", text: "Open transaction", onclick: () => go("tx", t.txid) }), h("button", { class: "btn", text: "Back to Explorer", onclick: () => go("chain") }))),
    h("p", { class: "dim", text: "Follow parent transactions toward earlier blocks. Select an output to assay its provenance. All chain lookups use the node selected in Settings." }),
    graph);
  const drawEdges = () => {
    const box = graph.getBoundingClientRect();
    if (!box.width || !box.height) return;
    graph.querySelector("svg.graph-edges")?.remove();
    const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
    svg.setAttribute("class", "graph-edges"); svg.setAttribute("width", String(graph.scrollWidth)); svg.setAttribute("height", String(graph.scrollHeight));
    const centerRect = current.getBoundingClientRect();
    const edge = (from, to, direction) => {
      const a = from.getBoundingClientRect(), b = to.getBoundingClientRect();
      const x1 = direction === "in" ? a.right - box.left : centerRect.right - box.left;
      const y1 = direction === "in" ? a.top + a.height / 2 - box.top : centerRect.top + centerRect.height / 2 - box.top;
      const x2 = direction === "in" ? centerRect.left - box.left : b.left - box.left;
      const y2 = direction === "in" ? centerRect.top + centerRect.height / 2 - box.top : b.top + b.height / 2 - box.top;
      const bend = (x2 - x1) * 0.5;
      const path = document.createElementNS("http://www.w3.org/2000/svg", "path");
      path.setAttribute("d", `M ${x1} ${y1} C ${x1 + bend} ${y1}, ${x2 - bend} ${y2}, ${x2} ${y2}`);
      path.setAttribute("class", "graph-edge"); svg.append(path);
    };
    graph.querySelectorAll(".graph-input-node").forEach((node) => edge(node, current, "in"));
    graph.querySelectorAll(".graph-output-node").forEach((node) => edge(current, node, "out"));
    graph.prepend(svg);
  };
  requestAnimationFrame(drawEdges);
  const graphObserver = new ResizeObserver(() => {
    if (!graph.isConnected) graphObserver.disconnect();
    else drawEdges();
  });
  graphObserver.observe(graph);
};

VIEWS.addr = async (w, addr, _x, live) => {
  const slow = S.status.label && /Bitcoin Core/.test(S.status.label);
  w.append(h("div", { class: "head" }, h("div", {}, h("h1", { text: "Address" }), h("div", { class: "mono dim sub", text: addr }), h("div", { style: "margin-top:6px" }, labelEditor(labelKey("addr", addr)))),
    h("div", { class: "row" }, h("button", { class: "btn", text: "Copy", onclick: () => copy(addr) }),
      h("button", { class: "btn primary", text: "Assay this address", onclick: () => go("assay", addr, { run: true }) }))));
  const box = h("div", { class: "card" }, loading(slow ? "Scanning the UTXO set. On Bitcoin Core this can take several minutes…" : "Reading unspent outputs…"));
  w.append(box);
  const a = await api("address", { address: addr });
  if (!live()) return;
  box.textContent = "";
  box.append(exportBar(() => ({
    kind: "Address record", subject: addr,
    summary: [["Address", addr], ["Unspent balance", btc(a.total)], ["Unspent outputs", a.utxos.length], ["On the list", a.taint ? [a.taint.category, a.taint.label].filter(Boolean).join(": ") : "not listed"]],
    tables: [{ title: "Unspent outputs", columns: ["Output", "Block", "BTC"], rows: a.utxos.map((u) => [u.txid + ":" + u.vout, u.height ?? "unconfirmed", btc(u.value)]) }],
  })));
  if (a.taint) box.append(h("div", { class: "note bad" }, taintBadge(a.taint), " This address is on the taint list" + (a.taint.label ? ": " + a.taint.label : "") + "."));
  box.append(h("div", { class: "grid g3", style: "margin-bottom:16px" }, stat("Unspent balance", fmtBtc(a.total) + " BTC"), stat("Unspent outputs", String(a.utxos.length)), stat("Scope", "Unspent only")));
  if (!a.utxos.length) box.append(h("div", { class: "dim", text: "No unspent outputs. Spent outputs are explored by their transaction." }));
  else box.append(h("table", {}, h("thead", {}, h("tr", {}, h("th", { text: "Output" }), h("th", { text: "Block" }), h("th", { class: "r", text: "Value" }), h("th", {}))),
    h("tbody", {}, a.utxos.map((u) => h("tr", {}, h("td", {}, txLink(u.txid, u.vout), ":" + u.vout), h("td", { class: "dim", text: u.height != null ? u.height.toLocaleString() : "—" }),
      h("td", { class: "r", text: fmtBtc(u.value) + " BTC" }), h("td", { class: "r" }, h("button", { class: "btn sm", text: "Assay", onclick: () => go("assay", u.txid + ":" + u.vout, { run: true }) })))))));
};

const EXPLAIN = {
  pure: "No exposure to the taint list was found within the traced history.",
  trace: "A small share of this value traces back to addresses on the taint list.",
  tainted: "A material share of this value traces back to addresses on the taint list, or the address itself is listed.",
  inconclusive: "The trace ended before the history could be resolved. This is not a clean result: the remainder is unexplored.",
  unassayed: "No taint list is loaded, so nothing could be marked tainted. Load one in Settings, then assay again.",
  empty: "Nothing to assay: there are no unspent outputs.",
};

const meter = (label, x, color) => h("div", {},
  h("div", { class: "row", style: "justify-content:space-between" }, h("span", { class: "dim", text: label }), h("b", { style: "font-weight:500", text: pct(x) })),
  h("div", { class: "meter" }, h("i", { style: "width:" + Math.max(0, Math.min(100, x * 100)) + "%;background:" + color })));

function reportCsv(r) {
  const q = (x) => '"' + String(x == null ? "" : x).replace(/"/g, '""') + '"';
  const rows = [["section", "reference", "value_btc", "category_or_age", "tainted_share", "unexplored_share", "hops"].join(",")];
  rows.push(["summary", q(r.query), (r.total_sats / 1e8).toFixed(8), q(r.verdict), r.exposure.tainted, r.exposure.unexplored, ""].join(","));
  for (const h2 of r.hits) rows.push(["exposure", q(h2.address), "", q(h2.category), h2.share, "", h2.hops].join(","));
  for (const u of r.utxos) rows.push(["output", q(u.txid + ":" + u.vout), (u.value_sats / 1e8).toFixed(8), q(u.age_band || ""), u.tainted, u.unknown, ""].join(","));
  return rows.join("\n") + "\n";
}

function drawAssay(r) {
  const wrap = h("div", { class: "stack" });
  const cert = r.fineness != null;
  const canvas = h("canvas");
  const color = { pure: "var(--ok)", trace: "var(--warn)", tainted: "var(--bad)" }[r.verdict] || "var(--dim)";
  wrap.append(h("div", { class: "verdict" }, canvas, h("div", { class: "body" },
    h("div", {}, h("div", { class: "word", style: "color:" + color, text: r.verdict }), h("div", { class: "dim", style: "max-width:560px", text: EXPLAIN[r.verdict] || "" })),
    h("div", { class: "fine" }, cert ? h("b", { text: r.fineness + " / 1000" }) : h("b", { class: "dim", text: "not certified" }), h("div", { class: "dim", text: cert ? r.karat.toFixed(1) + " karat · " + fmtBtc(r.total_sats) + " BTC" : fmtBtc(r.total_sats) + " BTC" })))));
  setTimeout(() => track(window.HOBLiquid.mount(canvas, { style: "liquid", seed: 7, scale: 0.75, fill: cert ? r.fineness / 1000 : 0, loop: 14 })), 0);

  const ex = r.exposure;
  wrap.append(h("div", { class: "card" }, h("h2", { text: "Where the value comes from" }),
    h("div", { class: "grid g3" }, meter("Tainted", ex.tainted, "var(--bad)"), meter("Unexplored", ex.unexplored, "var(--warn)"), meter("Proven back to coinbase", ex.coinbase_proven, "var(--ok)"))));
  if (r.direct_hit) wrap.append(h("div", { class: "note bad" }, taintBadge(r.direct_hit), " This address is itself on the taint list" + (r.direct_hit.label ? ": " + r.direct_hit.label : "") + "."));
  if (r.hits.length) wrap.append(h("div", { class: "card" }, h("h2", { text: "Exposure found" }), h("table", {}, h("thead", {}, h("tr", {}, h("th", { text: "Listed address" }), h("th", { text: "Category" }), h("th", { class: "r", text: "Share of value" }), h("th", { class: "r", text: "Hops back" }), h("th", { text: "Path" }))),
    h("tbody", {}, r.hits.map((x) => h("tr", {}, h("td", {}, addrLink(x.address)), h("td", {}, h("span", { class: "badge bad", text: x.category })), h("td", { class: "r", text: pct(x.share) }), h("td", { class: "r", text: x.hops }),
      h("td", {}, (x.path || []).slice(0, 6).map((t, i) => [i ? " → " : "", txLink(t)]))))))));
  if (r.utxos.length > 1 || (r.utxos[0] && r.kind === "address")) wrap.append(h("div", { class: "card" }, h("h2", { text: "Outputs assayed" }), h("table", {}, h("thead", {}, h("tr", {}, h("th", { text: "Output" }), h("th", { class: "r", text: "Value" }), h("th", { text: "Age" }), h("th", { class: "r", text: "Tainted" }), h("th", { class: "r", text: "Unexplored" }))),
    h("tbody", {}, r.utxos.map((u) => h("tr", {}, h("td", {}, txLink(u.txid, u.vout), ":" + u.vout), h("td", { class: "r", text: fmtBtc(u.value_sats) }), h("td", { class: "dim", text: u.age_band || "unknown" }), h("td", { class: "r", text: pct(u.tainted) }), h("td", { class: "r", text: pct(u.unknown) })))))));
  for (const m of r.warnings) wrap.append(h("div", { class: "note", text: m }));
  const t = r.trace, f = r.taint_list;
  wrap.append(h("div", { class: "card" }, h("h2", { text: "Method" }),
    h("div", { class: "dim", style: "line-height:1.7" },
      "Haircut taint: each output inherits the value-weighted exposure of its inputs. An input held by an address on the taint list counts as fully exposed and stops the walk. A coinbase input is clean. Anything beyond the hop or transaction limit is reported as unexplored, never as clean. Treat the result as a risk indicator, not proof of wrongdoing."),
    h("div", { class: "grid g2 mono dim", style: "margin-top:14px" },
      h("div", { text: "Trace  " + t.txs_examined + " txs · depth " + t.depth_reached + "/" + t.depth_limit + (t.budget_exhausted ? " · budget reached" : "") }),
      h("div", { text: "Source  " + r.source.label }), h("div", { text: "Privacy  " + r.source.note }),
      h("div", { text: "Taint list  " + plural(f.count, "address") + " · root " + short(f.merkle_root, 16, 0) })),
    h("div", { class: "row", style: "margin-top:16px" },
      h("button", { class: "btn primary", text: "Download certificate (PDF)", onclick: () => savePdf(r) }),
      h("button", { class: "btn", text: "Export CSV", onclick: () => saveText("Assay CSV", "provenance-assay.csv", "csv", reportCsv(r)) })),
    exportBar(() => ({
      kind: "Record of assay", subject: r.query,
      summary: [["Subject", r.query], ["Verdict", r.verdict.toUpperCase()], ["Fineness", cert ? r.fineness + " / 1000" : "not certified"], ["Karat", cert ? r.karat.toFixed(1) : "not certified"], ["Value assayed", btc(r.total_sats)], ["Tainted share", pct(r.exposure.tainted)], ["Unexplored share", pct(r.exposure.unexplored)], ["Proven to coinbase", pct(r.exposure.coinbase_proven)], ["Transactions examined", t.txs_examined], ["Depth reached", t.depth_reached + " of " + t.depth_limit], ["Source", r.source.label], ["Merkle root", f.merkle_root]],
      tables: [
        { title: "Exposure found", columns: ["Listed address", "Category", "Share", "Hops"], rows: r.hits.map((x) => [x.address, x.category, pct(x.share), x.hops]) },
        { title: "Outputs assayed", columns: ["Output", "BTC", "Tainted", "Unexplored"], rows: r.utxos.map((u) => [u.txid + ":" + u.vout, btc(u.value_sats), pct(u.tainted), pct(u.unknown)]) },
      ],
      notes: [...r.warnings, "Haircut taint model. A risk indicator, not proof of wrongdoing and not legal advice."],
    }))));
  return wrap;
}

VIEWS.assay = async (w, query, extra, live) => {
  const q = h("input", { class: "in mono", placeholder: "Address, transaction id, or txid:vout", value: query || "", spellcheck: "false" });
  const depth = h("input", { class: "in", type: "number", min: 1, max: 64, value: S.settings.depth || 12, style: "width:90px" });
  const budget = h("input", { class: "in", type: "number", min: 10, max: 5000, value: S.settings.budget || 250, style: "width:110px" });
  const out = h("div", { style: "margin-top:18px" });
  const go1 = h("button", { class: "btn primary", text: "Run assay" });
  const run = async () => {
    clearLive(); out.textContent = "";
    if (!S.status.connected) { out.append(errorBox("Connect a node first.")); return; }
    if (!q.value.trim()) return;
    go1.disabled = true;
    out.append(pour("Tracing ancestry back toward the coinbase. Reading from " + S.status.label + "."));
    try {
      const r = await api("assay", { query: q.value.trim(), depth: Number(depth.value), budget: Number(budget.value) });
      if (!live()) return;
      clearLive(); out.textContent = ""; out.append(drawAssay(r));
    } catch (e) { clearLive(); out.textContent = ""; out.append(errorBox(e.message)); }
    go1.disabled = false;
  };
  go1.onclick = run;
  q.addEventListener("keydown", (e) => e.key === "Enter" && run());
  w.append(h("div", { class: "head" }, h("div", {}, h("h1", { text: "Assay" }), h("div", { class: "dim sub", text: "Weigh the history of any address, transaction or output against your taint list." }))),
    h("div", { class: "card" }, h("label", { class: "f" }, h("span", { text: "Subject" }), q),
      h("div", { class: "row" }, h("label", { class: "f", style: "margin:0" }, h("span", { text: "Hops back" }), depth), h("label", { class: "f", style: "margin:0" }, h("span", { text: "Transaction budget" }), budget), h("div", { style: "flex:1" }), go1)),
    out);
  if (S.status.connected && !(S.status.taint_list && S.status.taint_list.count)) out.before(h("div", { class: "note", style: "margin-top:16px" }, "No taint list is loaded, so results will read ", h("b", { text: "unassayed" }), ". Load one in ", link("Settings", () => go("settings", "taint")), "."));
  if (extra && extra.run) run();
};

VIEWS.labels = async (w) => {
  await refreshLabels();
  const keys = Object.keys(S.labels);
  const exp = (cmd, title, name, ext) => async () => { try { saveText(title, name, ext, await api(cmd)); } catch (e) { toast(e.message); } };
  w.append(h("div", { class: "head" }, h("div", {}, h("h1", { text: "Labels" }), h("div", { class: "dim sub", text: "Business meaning for transactions, outputs and addresses. Stored only on this computer." })),
    h("div", { class: "row" },
      h("button", { class: "btn", text: "Export CSV", onclick: exp("labels_csv", "Labels CSV", "provenance-labels.csv", "csv") }),
      h("button", { class: "btn", text: "Export BIP-329", onclick: exp("labels_export", "BIP-329 labels (private notes not included)", "provenance-labels.jsonl", "jsonl") }))));
  if (!keys.length) { w.append(h("div", { class: "empty" }, h("p", { text: "No labels yet. Open any transaction, output or address and choose “+ label”." }))); return; }
  w.append(exportBar(() => ({
    kind: "Label register", subject: "All labels",
    summary: [["Labelled items", keys.length]],
    tables: [{ title: "Labels", columns: ["Type", "Reference", "Label"], rows: keys.filter((k) => S.labels[k].label).map((k) => [k.slice(0, k.indexOf(":")), k.slice(k.indexOf(":") + 1), S.labels[k].label]) }],
    notes: ["Private notes are never exported."],
  })));
  w.append(h("div", { class: "card" }, h("table", {}, h("thead", {}, h("tr", {}, h("th", { text: "Type" }), h("th", { text: "Item" }), h("th", { text: "Label" }), h("th", { text: "Note" }))),
    h("tbody", {}, keys.map((k) => {
      const [kind, ...rest] = k.split(":"), ref = rest.join(":"), e = S.labels[k];
      const open = kind === "tx" ? () => go("tx", ref) : kind === "addr" ? () => go("addr", ref) : () => go("tx", ref.split(":")[0], { vout: Number(ref.split(":")[1]) });
      return h("tr", {}, h("td", { class: "dim", text: kind }), h("td", {}, link(short(ref, 16, 10), open, "mono")), h("td", { text: e.label }), h("td", { class: "dim", text: e.note }));
    })))));
};

function nodeCard() {
  const s = S.settings; let kind = s.kind || "explorer";
  const rpc = h("input", { class: "in mono", value: s.rpc_url || "http://127.0.0.1:8332" });
  const cookie = h("input", { class: "in mono", placeholder: "~/.bitcoin/.cookie  (full path)", value: s.cookie || "" });
  const esp = h("input", { class: "in mono", value: s.esplora_url || "" });
  const coreBox = h("div", {}, h("label", { class: "f" }, h("span", { text: "RPC address" }), rpc), h("label", { class: "f" }, h("span", { text: "Cookie file (or set HOB_RPC_USER and HOB_RPC_PASS)" }), cookie),
    h("div", { class: "note", text: "Your own node: lookups never leave your machine. Needs Bitcoin Core 25 or newer, unpruned, with txindex=1 and server=1. Address search uses a UTXO scan, which can take minutes on mainnet; transaction and output lookups are fast." }));
  const espBox = h("div", {}, h("label", { class: "f" }, h("span", { text: "Explorer API address (Esplora)" }), esp),
    h("div", { class: "note", text: "The House of Bitcoin node is the default. Whoever runs an explorer can see the searches sent to it; run your own node for zero-knowledge." }));
  const seg = h("div", { class: "seg" }), res = h("div", { style: "margin-top:14px" });
  const draw = () => {
    seg.textContent = "";
    seg.append(h("button", { class: kind === "explorer" ? "on" : "", text: "Explorer", onclick: () => { kind = "explorer"; draw(); } }),
      h("button", { class: kind === "core" ? "on" : "", text: "My Bitcoin Core node", onclick: () => { kind = "core"; draw(); } }));
    coreBox.style.display = kind === "core" ? "" : "none"; espBox.style.display = kind === "explorer" ? "" : "none";
  };
  draw();
  const btn = h("button", { class: "btn primary", text: S.status.connected ? "Reconnect" : "Connect" });
  btn.onclick = async () => {
    btn.disabled = true; res.textContent = ""; res.append(loading("Connecting…"));
    try {
      const r = await connect({ kind, rpc_url: rpc.value, cookie: cookie.value, esplora_url: esp.value });
      res.textContent = ""; res.append(h("div", { class: "note ok" }, h("b", { text: "Connected. " }), r.label + " · tip " + r.tip.toLocaleString() + ". " + r.note));
    } catch (e) { res.textContent = ""; res.append(errorBox(e.message)); }
    btn.disabled = false;
  };
  return h("div", { class: "card" }, h("h2", { text: "Node" }), seg, coreBox, espBox,
    h("div", { class: "row" }, btn, h("button", { class: "btn", text: "Use House of Bitcoin defaults", onclick: async () => {
      try {
        const d = await api("settings_defaults"); esp.value = d.esplora_url; kind = "explorer"; draw();
        await saveSettings({ kind, esplora_url: d.esplora_url });
        btn.click();
      } catch (e) { toast(e.message); }
    } }), S.status.connected && h("button", { class: "btn", text: "Disconnect", onclick: async () => { await api("disconnect"); resetTip(); await refreshStatus(); render(); } })), res);
}

function taintCard() {
  const f = S.status.taint_list || {}, s = S.settings;
  const from = h("input", { class: "in", value: s.taint_url || "" });
  const token = h("input", { class: "in", type: "password", placeholder: "Access token (optional, for the premium list)", value: s.taint_token || "", autocomplete: "off" });
  const pin = h("input", { class: "in mono", placeholder: "Pinned Merkle root (optional, rejects any other list)", value: s.pin_root || "" });
  const auto = h("input", { type: "checkbox" }); auto.checked = !!s.auto_sync;
  const res = h("div", { style: "margin-top:12px" });
  const persist = () => saveSettings({ taint_url: from.value.trim(), taint_token: token.value.trim(), pin_root: pin.value.trim(), auto_sync: auto.checked });
  auto.onchange = async () => { await persist(); scheduleSync(); drawRail(); };
  const act = (fn) => async (e) => {
    const b = e.currentTarget; b.disabled = true; res.textContent = "";
    try { await persist(); await fn(); render(); } catch (x) { res.append(errorBox(x.message)); b.disabled = false; }
  };
  const file = h("input", { type: "file", accept: ".csv,.txt", style: "display:none" });
  file.onchange = async () => {
    const x = file.files[0]; if (!x) return;
    try { const text = await x.text(); const r = await api("taint_import", { text, name: x.name }); toast("Imported " + plural(r.count, "address") + " (" + r.skipped + " lines skipped).", "ok"); await refreshStatus(); setSync("synced"); render(); }
    catch (e) { toast(e.message); }
  };
  return h("div", { class: "card", id: "taintcard" }, h("h2", { text: "Taint list" }),
    h("p", { class: "dim", style: "margin-top:0", text: "The list is downloaded to this computer. Every search runs locally against it, so what you look up is never sent back." }),
    h("div", { class: "grid g4", style: "margin-bottom:14px" }, stat("Addresses", (f.count || 0).toLocaleString()), stat("Tier", f.tier || "none"), stat("Publisher", f.publisher || "none"), stat("Generated", f.generated ? agoIso(f.generated) : "never")),
    h("div", { class: "mono faint", style: "margin-bottom:16px;word-break:break-all", text: f.root && f.count ? "Merkle root  " + f.root : "No list loaded." }),
    h("label", { class: "f" }, h("span", { text: "Service address" }), from), h("label", { class: "f" }, h("span", { text: "Token" }), token), h("label", { class: "f" }, h("span", { text: "Pin root" }), pin),
    h("label", { class: "check" }, auto, h("span", {}, "Check for updates every 5 minutes and download them automatically")),
    h("div", { class: "row" },
      h("button", { class: "btn primary", text: "Download now", onclick: act(syncTaint) }),
      h("button", { class: "btn", text: "Check for updates", onclick: act(checkTaint) }),
      h("button", { class: "btn", text: "Import a CSV…", onclick: () => file.click() }), file), res);
}

function appearanceCard() {
  const cur = S.settings.theme || "system";
  const seg = h("div", { class: "seg", style: "margin:0" });
  for (const [v, name] of [["system", "System"], ["light", "Light"], ["dark", "Dark"]]) {
    seg.append(h("button", { class: cur === v ? "on" : "", text: name, onclick: async () => { await saveSettings({ theme: v }); applyTheme(); render(); } }));
  }
  return h("div", { class: "card" }, h("h2", { text: "Appearance" }), seg);
}

VIEWS.settings = async (w, focus) => {
  await refreshStatus();
  w.append(h("div", { class: "head" }, h("div", {}, h("h1", { text: "Settings" }), h("div", { class: "dim sub", text: "Provenance only reads the blockchain. It never creates, signs or broadcasts anything." }))),
    h("div", { class: "grid g2", style: "align-items:start" }, h("div", { class: "stack" }, nodeCard(), appearanceCard()), taintCard()));
  if (focus === "taint") setTimeout(() => { const c = $("#taintcard"); if (c) c.scrollIntoView({ block: "start" }); }, 0);
};

function resetTip() { LIVE.tip = null; LIVE.tipError = false; LIVE.tipNext = 0; }
async function connect(p) {
  const r = await api("connect", p);
  await saveSettings({ kind: p.kind, rpc_url: p.rpc_url, cookie: p.cookie, esplora_url: p.esplora_url });
  resetTip();
  await refreshStatus();
  return r;
}

(async function start() {
  const started = Date.now();
  const splash = window.HOBLiquid ? window.HOBLiquid.mount($("#splashcv"), { style: "marble", seed: 7, scale: 0.5, loop: 20 }) : null;
  const logo = window.HOBLiquid ? window.HOBLiquid.mount($("#logo"), { style: "liquid", seed: 3, scale: 1, loop: 10 }) : null;
  void logo;
  try { S.settings = await api("settings_load"); } catch (_) { S.settings = {}; }
  applyTheme();
  await refreshLabels();
  await refreshStatus();
  S.cur = { type: "chain" }; S.hist = [S.cur];
  let failed = null;
  try { await connect({ kind: S.settings.kind, rpc_url: S.settings.rpc_url || "", cookie: S.settings.cookie || "", esplora_url: S.settings.esplora_url || "" }); }
  catch (e) { failed = e.message; S.cur = { type: "settings" }; S.hist = [S.cur]; }
  render();
  const wait = Math.max(0, 2200 - (Date.now() - started));
  setTimeout(() => {
    $("#splash").classList.add("out");
    setTimeout(() => { if (splash) splash.stop(); $("#splash").remove(); }, 800);
    if (failed && /RPC credentials missing/.test(failed)) toast("Bitcoin Core mode is saved, but no RPC credentials are configured. In Settings, choose Explorer and “Use House of Bitcoin defaults”, or configure your own node cookie.");
    else if (failed) toast("Could not reach your node: " + failed);
  }, wait);
  scheduleSync();
  startLive();
  checkTaint();
  checkTip();
})();
