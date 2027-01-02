"use strict";

/* Purity Check, address book, statement of funds and legal.
   Loaded before app.js; everything here runs only once app.js has set up. */

const MAX_LIST_AGE = 72 * 3600 * 1000;
const BULK_MAX = 100;
const LEGAL_URL = "https://houseofbitcoin.com/legal";

const VERDICT = { direct: "Direct match", exposed: "Exposure", clear: "No findings", unscreened: "Not assessed" };
const TONE = { direct: "bad", exposed: "warn", clear: "ok", unscreened: "dim" };
const RANK = { direct: 3, exposed: 2, unscreened: 1, clear: 0 };
const NEXT_STEP = {
  direct: "Do not transact. Escalate to your compliance officer or legal counsel and confirm the match against the official list.",
  exposed: "Review the findings and paths below, and obtain source-of-funds evidence before accepting these funds.",
  clear: "Keep this report on file and screen again before acting, because lists change.",
  unscreened: "Do not treat this as clear. Resolve the reason given above and screen again.",
};
const SCOPE = [
  "Scope: the subject is matched against the screening list held on this computer, and the funding history of its unspent value is traced back within the stated limits. Spent funds are not examined when an address is screened.",
  "Method: proportional (haircut) tracing. Each output inherits the value-weighted exposure of its inputs; history beyond the limits is reported as untraced. Exposure is a risk indicator, not proof of wrongdoing.",
  "Ransomware data is crime intelligence, not a sanctions list. No findings does not certify that an address is clean or lawful to receive.",
];

const UNDECLARED = "“Not confirmed” means the loaded list does not state which sources it was built from. The subject is still matched against every address in it; only the per-source breakdown is unknown.";

const DATASETS = [
  { id: "ofac", label: "OFAC SDN list", authority: "US Treasury", kind: "sanctions", test: /ofac|\bsdn\b/i },
  { id: "uk", label: "UK Sanctions List", authority: "UK government", kind: "sanctions", test: /\buk\b|ofsi|fcdo/i },
  { id: "eu", label: "EU consolidated list", authority: "European Commission", kind: "sanctions", test: /\beu\b|europ/i },
  { id: "other", label: "Other or unattributed sanctions", authority: "National authorities", kind: "sanctions", test: null },
  { id: "ransomware", label: "Ransomware addresses", authority: "Crime intelligence", kind: "ransomware", test: /ransom/i },
];

const BECH32 = /^(bc1|tb1|bcrt1)[02-9ac-hj-np-z]{11,87}$/i;
const BASE58 = /^[123mn][1-9A-HJ-NP-Za-km-z]{25,34}$/;
const isAddress = (s) => BECH32.test(s) || BASE58.test(s);
/* Private keys, extended private keys and seed phrases must never leave the input box. */
const isSecret = (s) => /^[5KL9c][1-9A-HJ-NP-Za-km-z]{50,51}$/.test(s) || /^[xyztuvYZUV]prv[1-9A-HJ-NP-Za-km-z]{50,}$/.test(s) || /^([a-z]{3,8}\s+){11,}[a-z]{3,8}$/i.test(s.trim());
const SECRET_WARNING = "That looks like a private key or seed phrase. It was not sent anywhere. Never enter one into any screening tool.";

const store = {
  get(k, d) { try { return JSON.parse(localStorage.getItem(k)) ?? d; } catch (_) { return d; } },
  set(k, v) { try { localStorage.setItem(k, JSON.stringify(v)); } catch (_) { /* storage is a convenience only */ } },
};

function listState() {
  const f = S.status.taint_list || {};
  let at = Date.parse(f.generated) || 0;
  /* A signed list the publisher has confirmed as current is as fresh as that confirmation. */
  if (f.version && LIVE.signed && SYNC.state === "synced") at = Math.max(at, Date.parse(LIVE.heartbeat) || 0);
  const loaded = !!f.count;
  return { f, loaded, at, fresh: loaded && !!at && Date.now() - at <= MAX_LIST_AGE };
}

const categoryText = (c) => (!c ? "listed" : c.includes("ransomware") && c.includes("sanctions") ? "Sanctions and ransomware" : c === "ransomware" ? "Ransomware" : c === "sanctions" ? "Sanctions" : c[0].toUpperCase() + c.slice(1));

function datasetRows(findings, list) {
  const text = (x) => [x.category, x.label, x.source].filter(Boolean).join(" ");
  const declared = Array.isArray(list.f.datasets) && list.f.datasets.length ? list.f.datasets : null;
  const named = (x) => DATASETS.filter((d) => d.test && d.test.test(text(x)));
  const hits = (d) => findings.filter((x) => {
    if (d.id === "ransomware") return /ransom/i.test(text(x));
    if (d.id === "other") return /sanction/i.test(x.category || "") && !named(x).some((n) => n.kind === "sanctions");
    return d.test.test(text(x));
  });
  if (declared) {
    const date = list.at ? new Date(list.at).toISOString().slice(0, 10) : "not stated";
    const names = (x) => (x.source || "").split(";").map((n) => n.trim());
    const rows = declared.map((d) => ({
      label: d.label, authority: /ransom/i.test(d.label) ? "Crime intelligence" : "Sanctions list", entries: d.entries,
      state: findings.some((x) => names(x).includes(d.label)) ? "Match" : list.fresh ? "No match" : "Not checked", updated: date,
    }));
    if (list.f.version && !declared.some((d) => /ransom/i.test(d.label))) rows.push({ label: "Ransomware addresses", authority: "Crime intelligence", entries: 0, state: "Not checked", updated: "not in this list" });
    return rows;
  }
  return DATASETS.map((d) => ({
    label: d.label, authority: d.authority,
    state: hits(d).length ? "Match" : list.loaded ? "Not confirmed" : "Not checked",
    updated: hits(d).length && list.at ? new Date(list.at).toISOString().slice(0, 10) : "not stated",
  }));
}

function assess(r) {
  const list = listState();
  const self = r.direct_hit ? [{ relation: "self", address: r.query, ...r.direct_hit }] : [];
  const others = r.hits.filter((x) => !(r.direct_hit && x.address === r.query)).map((x) => ({ relation: "counterparty", ...x }));
  const findings = [...self, ...others];
  let status, title, detail;
  if (self.length) {
    const c = r.direct_hit.category || "";
    status = "direct";
    title = c.includes("sanctions") && c.includes("ransomware") ? "Listed for sanctions and ransomware" : c.includes("ransomware") ? "Known ransomware address" : c.includes("sanction") ? "Sanctioned address" : "Address is on the screening list";
    detail = (r.kind === "address" ? "The address itself appears" : "An address holding these funds appears") + " on the screening list" + (r.direct_hit.label ? " as " + r.direct_hit.label : "") + ".";
  } else if (others.length || r.exposure.tainted > 0) {
    status = "exposed";
    title = "Funds trace back to listed addresses";
    detail = pct(r.exposure.tainted) + " of the value examined traces back to " + (others.length ? plural(others.length, "listed address") : "listed addresses") + ".";
  } else if (!list.loaded || r.verdict === "unassayed") {
    status = "unscreened"; title = "No screening list loaded"; detail = "Nothing was compared. Download or import a list in Settings.";
  } else if (!list.fresh) {
    status = "unscreened";
    title = list.at ? "Screening list is out of date" : "Screening list has no publication date";
    detail = "Nothing matched, but a list that is not confirmed within 72 hours cannot support a no-match result.";
  } else if (r.verdict === "empty") {
    status = "unscreened"; title = "Address not listed; no funds to trace"; detail = "The address itself did not match. It holds no unspent outputs, so its history was not examined.";
  } else if (r.verdict === "inconclusive") {
    status = "unscreened"; title = "Funding history not fully traced";
    detail = "No match in the history reached, but " + pct(r.exposure.unexplored) + " of the value is untraced. Raise the hop or transaction limit to go further.";
  } else {
    status = "clear"; title = "No matches in the list checked";
    detail = "Nothing matched among " + plural(list.f.count, "listed address") + " within the traced history.";
  }
  return { status, title, detail, findings, list, datasets: datasetRows(findings, list) };
}

const remember = (ref, a) => store.set("hob.screened", { ...store.get("hob.screened", {}), [ref]: { status: a.status, title: a.title, at: Date.now() } });
const screenParams = (query) => ({ query, depth: Number(S.settings.depth || 12), budget: Number(S.settings.budget || 250) });
const labelOf = (ref) => { const k = Object.keys(S.labels).find((x) => x.slice(x.indexOf(":") + 1) === ref); return k ? S.labels[k].label : ""; };
const verdictBadge = (status) => h("span", { class: "badge " + TONE[status], text: VERDICT[status] });
const dataTable = (cols, rows) => h("table", {}, h("thead", {}, h("tr", {}, cols.map((c) => h("th", { text: c })))), h("tbody", {}, rows.map((r) => h("tr", {}, r.map((c) => h("td", {}, c))))));

/* Optional case details printed on every report. */
const reportDetails = () => store.get("hob.details", {});
const detailRows = () => { const d = reportDetails(); return [["Reference", d.reference], ["Prepared for", d.client], ["Prepared by", d.preparer]].filter((x) => x[1]); };
function detailsForm() {
  const d = reportDetails();
  const field = (key, label) => {
    const i = h("input", { class: "in", value: d[key] || "", maxlength: 120 });
    i.addEventListener("input", () => store.set("hob.details", { ...reportDetails(), [key]: i.value.trim() }));
    return h("label", { class: "f" }, h("span", { text: label }), i);
  };
  return h("details", { class: "more" }, h("summary", { text: "Report details (printed on exports)" }),
    h("div", { class: "grid g3" }, field("reference", "Case or file reference"), field("client", "Prepared for"), field("preparer", "Prepared by")));
}

function screeningModel(r, a, screened) {
  const t = r.trace, label = labelOf(r.query);
  return {
    kind: "Screening report", subject: r.query,
    banner: { label: VERDICT[a.status], title: a.title, detail: a.detail, tone: TONE[a.status] },
    summary: [...detailRows(), ["Subject", r.query], ["Subject type", r.kind], ...(label ? [["Address book label", label]] : []), ["Screened (UTC)", screened], ["Result", VERDICT[a.status]],
      ["Unspent value examined", btc(r.total_sats)], ["Exposed to listed addresses", pct(r.exposure.tainted)], ["Untraced", pct(r.exposure.unexplored)], ["Traced to newly mined coins", pct(r.exposure.coinbase_proven)],
      ["Trace limits", t.txs_examined + (t.txs_examined === 1 ? " transaction" : " transactions") + " examined, depth " + t.depth_reached + " of " + t.depth_limit + (t.budget_exhausted ? ", transaction limit reached" : "")],
      ["Chain data source", r.source.label], ["Suggested next step", NEXT_STEP[a.status]]],
    tables: [
      { title: "Datasets", columns: ["Dataset", "Type", "Result", "List date"], rows: a.datasets.map((d) => [d.entries ? d.label + " (" + d.entries.toLocaleString("en-US") + (d.entries === 1 ? " address)" : " addresses)") : d.label, d.authority, d.state, d.updated]), widths: [0.42, 0.24, 0.17, 0.17] },
      { title: "Findings", columns: ["Relation", "Category", "Address", "Detail"], widths: [0.18, 0.16, 0.42, 0.24], rows: a.findings.map((f) => [f.relation === "self" ? "Subject" : "Counterparty", categoryText(f.category), f.address, [f.label, f.source, f.share != null ? pct(f.share) + " of value" : "", f.hops != null ? plural(f.hops, "hop") : ""].filter(Boolean).join("; ")]) },
      { title: "Unspent outputs examined", columns: ["Output", "BTC", "Exposed", "Untraced"], widths: [0.58, 0.16, 0.13, 0.13], rows: r.utxos.map((u) => [u.txid + ":" + u.vout, btc(u.value_sats), pct(u.tainted), pct(u.unknown)]) },
    ],
    notes: [...r.warnings, ...(a.datasets.some((d) => d.state === "Not confirmed") ? [UNDECLARED] : []), ...SCOPE],
  };
}

function datasetCard(datasets, list) {
  const state = { Match: "bad", "No match": "ok", "Not confirmed": "dim", "Not checked": "warn" };
  const declared = Array.isArray(list.f.datasets) && list.f.datasets.length;
  return h("div", { class: "card" }, h("h2", { text: "Lists and datasets" }),
    dataTable(["Dataset", "Type", "Addresses", "Result", "List date"], datasets.map((d) => [d.label, h("span", { class: "dim", text: d.authority }), h("span", { class: "dim", text: d.entries == null ? "—" : d.entries.toLocaleString("en-US") }), h("span", { class: "badge " + state[d.state], text: d.state }), h("span", { class: "dim", text: d.updated })])),
    !declared && list.loaded && h("p", { class: "fineprint", text: UNDECLARED }));
}

function listPanel() {
  const l = listState(), f = l.f;
  const health = !l.loaded ? ["bad", "No list loaded"] : l.fresh ? ["ok", "Current"] : ["warn", l.at ? "Out of date" : "Date unknown"];
  return h("div", { class: "card" }, h("div", { class: "row between" }, h("h2", { text: "Screening list on this computer" }), h("span", { class: "badge " + health[0], text: health[1] })),
    h("div", { class: "grid g4" }, stat("Listed addresses", (f.count || 0).toLocaleString("en-US")), stat("Publisher", f.publisher || "none"), stat("Version", f.version || (l.loaded ? "unsigned or local" : "none")), stat("Published", f.generated ? agoIso(f.generated) : "not stated")),
    f.root && l.loaded && h("p", { class: "mono faint wrapany", text: "Merkle root " + f.root }),
    h("div", { class: "row", style: "margin-top:12px" }, h("button", { class: "btn sm", text: l.loaded ? "Manage list" : "Get the list", onclick: () => go("settings", "taint") })));
}

function drawResult(r) {
  const a = assess(r), screened = new Date().toISOString().replace("T", " ").slice(0, 19);
  remember(r.query, a);
  const ex = r.exposure, t = r.trace;
  const wrap = h("div", { class: "stack" });
  const main = h("div", { class: "stack" }), side = h("div", { class: "stack" });
  const bar = h("canvas", { role: "img", "aria-label": "Purity bar" });
  const fill = a.status === "direct" || a.status === "unscreened" || r.fineness == null ? 0 : r.fineness / 1000;
  setTimeout(() => { if (window.HOBLiquid) track(window.HOBLiquid.mount(bar, { style: "liquid", seed: 7, scale: 0.75, fill, loop: 14 })); }, 0);
  wrap.append(h("div", { class: "goldbar" }, bar), h("div", { class: "split" }, main, side));
  main.append(h("section", { class: "result " + TONE[a.status], "aria-live": "polite" },
    h("span", { class: "result-badge", text: VERDICT[a.status] }), h("h2", { text: a.title }), h("p", { class: "mono wrapany", text: r.query }), h("p", { text: a.detail }),
    h("p", { class: "next" }, h("b", { text: "Next step. " }), NEXT_STEP[a.status]),
    detailsForm(), exportBar(() => screeningModel(r, a, screened))));
  main.append(h("div", { class: "grid g4 figures" }, stat("Value examined", fmtBtc(r.total_sats) + " BTC"), stat("Exposed", pct(ex.tainted)), stat("Untraced", pct(ex.unexplored)), stat("Traced to mining", pct(ex.coinbase_proven))));
  if (a.findings.length) main.append(h("div", { class: "card" }, h("h2", { text: "Findings" }), dataTable(["Relation", "Category", "Address", "Detail", "Path"],
    a.findings.map((f) => [f.relation === "self" ? "Subject" : "Counterparty", h("span", { class: "badge " + (f.category === "ransomware" ? "warn" : "bad"), text: categoryText(f.category) }),
      isAddress(f.address) ? addrLink(f.address) : h("span", { class: "mono wrapany", text: f.address }),
      [f.label, f.source, f.share != null ? pct(f.share) + " of value" : "", f.hops != null ? plural(f.hops, "hop") : ""].filter(Boolean).join(" · ") || "—",
      (f.path || []).slice(0, 6).map((x, i) => [i ? " → " : "", txLink(x)])]))));
  side.append(datasetCard(a.datasets, a.list));
  if (r.utxos.length) main.append(h("div", { class: "card" }, h("h2", { text: "Unspent outputs examined" }), dataTable(["Output", "BTC", "Age", "Exposed", "Untraced"],
    r.utxos.map((u) => [h("span", {}, txLink(u.txid, u.vout), ":" + u.vout), fmtBtc(u.value_sats), h("span", { class: "dim", text: u.age_band || "unknown" }), pct(u.tainted), pct(u.unknown)]))));
  for (const m of r.warnings) main.append(h("div", { class: "note", text: m }));
  side.append(h("div", { class: "card" }, h("h2", { text: "Scope and method" }), SCOPE.map((s) => h("p", { class: "fineprint", text: s })),
    h("p", { class: "mono faint", text: "Examined " + t.txs_examined + (t.txs_examined === 1 ? " transaction" : " transactions") + ", depth " + t.depth_reached + "/" + t.depth_limit + (t.budget_exhausted ? " (limit reached)" : "") + " · chain data from " + r.source.label + " · " + r.source.note }),
    h("button", { class: "btn sm", text: "Export CSV", onclick: () => saveText("Screening CSV", "provenance-screening.csv", "csv", reportCsv(r)) })));
  return wrap;
}

function reportCsv(r) {
  const q = (x) => { let s = String(x == null ? "" : x); if (/^[=+\-@]/.test(s)) s = "'" + s; return '"' + s.replace(/"/g, '""') + '"'; };
  const rows = [["section", "reference", "value_btc", "category_or_age", "exposed_share", "untraced_share", "hops"].join(",")];
  rows.push(["summary", q(r.query), (r.total_sats / 1e8).toFixed(8), q(VERDICT[assess(r).status]), r.exposure.tainted, r.exposure.unexplored, ""].join(","));
  for (const x of r.hits) rows.push(["finding", q(x.address), "", q(x.category), x.share, "", x.hops].join(","));
  for (const u of r.utxos) rows.push(["output", q(u.txid + ":" + u.vout), (u.value_sats / 1e8).toFixed(8), q(u.age_band || ""), u.tainted, u.unknown, ""].join(","));
  return rows.join("\n") + "\n";
}

function parseBulk(text) {
  const addresses = [], seen = new Set();
  let rejected = 0, secrets = 0;
  for (const line of text.split(/\r?\n/)) {
    if (isSecret(line.trim())) { secrets++; continue; }
    for (const raw of line.split(/[,;\t]/)) {
      const s = raw.trim().replace(/^["']|["']$/g, "");
      if (!s) continue;
      if (isSecret(s) || isHex64(s)) secrets++;
      else if (!isAddress(s)) rejected++;
      else if (!seen.has(s)) { seen.add(s); addresses.push(s); }
    }
  }
  return { addresses, rejected, secrets };
}

/* Screen addresses one at a time. `alive` lets navigation or a Stop button end the run. */
async function screenMany(addresses, alive, onRow) {
  const rows = [];
  for (let i = 0; i < addresses.length && alive(); i++) {
    const address = addresses[i];
    let row;
    try {
      const r = await api("assay", screenParams(address));
      const a = assess(r);
      remember(address, a);
      row = { address, status: a.status, title: a.title, sats: r.total_sats };
    } catch (e) { row = { address, status: "unscreened", title: "Failed: " + e.message, sats: null }; }
    rows.push(row);
    if (alive()) onRow(row, rows.length);
  }
  return rows;
}

function bulkPanel(live) {
  const area = h("textarea", { class: "in mono", rows: 8, spellcheck: "false", placeholder: "One address per line, or paste a spreadsheet column.", "aria-label": "Addresses to screen" });
  const file = h("input", { type: "file", accept: ".csv,.txt", style: "display:none" });
  const out = h("div", { class: "stack" }), progress = h("span", { class: "dim", role: "status" });
  let running = false, stop = false;
  const run = h("button", { class: "btn gold", text: "Screen list" });
  file.onchange = async () => {
    const x = file.files[0];
    if (!x) return;
    if (x.size > 1e6) return toast("That file is over 1 MB.");
    area.value = await x.text();
  };
  run.onclick = async () => {
    if (running) { stop = true; return; }
    if (!S.status.connected) return toast("Connect a node first.");
    const p = parseBulk(area.value);
    if (p.secrets) { area.value = p.addresses.join("\n"); toast("Removed " + p.secrets + " entries that could be private keys or seed phrases. Nothing was sent."); return; }
    if (!p.addresses.length) return toast("No valid bitcoin addresses found.");
    const todo = p.addresses.slice(0, BULK_MAX);
    running = true; stop = false; run.textContent = "Stop"; out.textContent = "";
    const body = h("tbody"), summary = h("div", { class: "note" });
    out.append(summary, h("div", { class: "card" }, h("table", {}, h("thead", {}, h("tr", {}, ["Address", "Result", "Detail", "Unspent BTC"].map((c) => h("th", { text: c })))), body)));
    summary.textContent = [p.rejected ? p.rejected + (p.rejected === 1 ? " entry was not an address" : " entries were not addresses") : "", p.addresses.length > BULK_MAX ? "only the first " + BULK_MAX + " are screened in one run" : "", plural(todo.length, "address") + " to screen"].filter(Boolean).join(" · ");
    progress.textContent = "Screening 1 of " + todo.length + "…";
    const rows = await screenMany(todo, () => live() && !stop && area.isConnected, (row, n) => {
      progress.textContent = n < todo.length ? "Screening " + (n + 1) + " of " + todo.length + "…" : "";
      body.append(h("tr", {}, h("td", {}, link(short(row.address, 16, 10), () => go("screen", row.address, { run: true }), "mono")), h("td", {}, verdictBadge(row.status)), h("td", { class: "dim", text: row.title }), h("td", { text: row.sats == null ? "—" : fmtBtc(row.sats) })));
    });
    running = false; run.textContent = "Screen list"; progress.textContent = stop ? "Stopped after " + rows.length + " of " + todo.length + "." : "";
    if (!rows.length || !area.isConnected) return;
    const count = (s) => rows.filter((r) => r.status === s).length;
    out.append(exportBar(() => ({
      kind: "Bulk screening report", subject: plural(rows.length, "address"),
      summary: [...detailRows(), ["Screened (UTC)", new Date().toISOString().slice(0, 19).replace("T", " ")], ["Addresses screened", rows.length + " of " + todo.length], ...["direct", "exposed", "unscreened", "clear"].map((s) => [VERDICT[s], count(s)])],
      tables: [{ title: "Results", columns: ["Address", "Result", "Detail", "BTC"], widths: [0.44, 0.15, 0.27, 0.14], rows: rows.map((r) => [r.address, VERDICT[r.status], r.title, r.sats == null ? "" : btc(r.sats)]) }],
      notes: SCOPE,
    })));
  };
  return h("div", { class: "card" }, area,
    h("div", { class: "row", style: "margin-top:12px" }, run, h("button", { class: "btn", text: "Load file", onclick: () => file.click() }), file, progress, h("span", { class: "faint", text: "Up to " + BULK_MAX + " per run" })),
    h("p", { class: "fineprint", text: "Public addresses only. Never paste a seed phrase, private key or password." }), detailsForm(), out);
}

async function viewScreen(w, query, extra, live) {
  const q = h("input", { class: "in mono big", placeholder: "bc1q…, 1…, 3…, transaction id, or txid:vout", value: query || "", spellcheck: "false", autocomplete: "off", "aria-label": "Address, transaction or output to screen" });
  const depth = h("input", { class: "in", type: "number", min: 1, max: 64, value: S.settings.depth || 12, style: "width:90px" });
  const budget = h("input", { class: "in", type: "number", min: 10, max: 5000, value: S.settings.budget || 250, style: "width:110px" });
  const out = h("div", { style: "margin-top:16px" });
  const idle = () => { const l = listState(); out.textContent = ""; out.append(h("div", { class: "split" }, datasetCard(datasetRows([], l), l), listPanel())); };
  const button = h("button", { class: "btn gold big", text: "Screen" });
  const run = async () => {
    const value = q.value.trim();
    if (!value) return;
    if (isSecret(value)) { q.value = ""; return toast(SECRET_WARNING); }
    if (!isAddress(value) && !/^[0-9a-fA-F]{64}(:\d{1,6})?$/.test(value)) return toast("Enter one address, transaction id or txid:vout.");
    if (!S.status.connected) { out.textContent = ""; out.append(errorBox("Connect a node first, in Settings.")); return; }
    button.disabled = true;
    clearLive(); out.textContent = "";
    out.append(pour("Checking the screening list and tracing funding history. Reading from " + S.status.label + "."));
    try {
      const r = await api("assay", { query: value, depth: Number(depth.value), budget: Number(budget.value) });
      if (!live()) return;
      clearLive(); out.textContent = ""; out.append(drawResult(r));
    } catch (e) { if (live()) { clearLive(); out.textContent = ""; out.append(errorBox(e.message)); } }
    button.disabled = false;
  };
  button.onclick = run;
  q.addEventListener("keydown", (e) => e.key === "Enter" && run());
  const single = h("div", {}, h("div", { class: "row nowrap" }, q, button),
    h("div", { class: "row between underbar" }, h("details", { class: "more" }, h("summary", { text: "Trace limits" }), h("div", { class: "row" }, h("label", { class: "f" }, h("span", { text: "Hops back" }), depth), h("label", { class: "f" }, h("span", { text: "Transaction limit" }), budget))),
      h("span", { class: "fineprint", text: "Matching runs on this computer. Chain data is read from your selected node." })), out);
  const bulk = bulkPanel(live);
  bulk.style.display = "none";
  const seg = h("div", { class: "seg" });
  const tab = (name, on) => h("button", { class: on ? "on" : "", text: name, onclick: () => {
    const many = name === "List of addresses";
    single.style.display = many ? "none" : ""; bulk.style.display = many ? "" : "none";
    seg.querySelectorAll("button").forEach((b) => b.classList.toggle("on", b.textContent === name));
  } });
  seg.append(tab("Single check", true), tab("List of addresses", false));
  w.append(h("div", { class: "head" }, h("h1", { text: "Purity Check" }), seg), single, bulk);
  idle();
  if (extra && extra.run) await run(); else q.focus();
}

async function viewRegister(w, _a, _x, live) {
  await refreshLabels();
  if (!live()) return;
  const keys = Object.keys(S.labels).sort((a, b) => (S.labels[a].label || "").localeCompare(S.labels[b].label || ""));
  const history = store.get("hob.screened", {});
  const split = (k) => [k.slice(0, k.indexOf(":")), k.slice(k.indexOf(":") + 1)];
  const picked = new Set();
  const out = h("div", { class: "stack" });
  const ref = h("input", { class: "in mono", placeholder: "Bitcoin address", spellcheck: "false", "aria-label": "Address to add" });
  const name = h("input", { class: "in", placeholder: "Label, e.g. Family trust · cold storage", maxlength: 200, "aria-label": "Label" });
  const note = h("input", { class: "in", placeholder: "Private note (never exported)", maxlength: 2000, "aria-label": "Private note" });
  const add = async () => {
    const v = ref.value.trim();
    if (isSecret(v)) { ref.value = ""; return toast(SECRET_WARNING); }
    if (!isAddress(v)) return toast("Enter a valid bitcoin address.");
    if (!name.value.trim()) return toast("Give the address a label.");
    try { await api("label_set", { key: "addr:" + v, label: name.value.trim(), note: note.value }); render(); } catch (e) { toast(e.message); }
  };
  const chosen = () => (picked.size ? keys.filter((k) => picked.has(k)) : keys);
  const addresses = () => chosen().filter((k) => k.startsWith("addr:")).map((k) => split(k)[1]);
  const busy = (on) => w.querySelectorAll(".act").forEach((b) => { b.disabled = on; });

  const screenAll = async (statement) => {
    const todo = addresses();
    if (!todo.length) return toast("No addresses in the selection.");
    if (!S.status.connected) return toast("Connect a node first.");
    busy(true); out.textContent = "";
    const progress = h("div", { class: "note", role: "status", text: "Screening 1 of " + todo.length + "…" });
    out.append(progress);
    const rows = await screenMany(todo, live, (_r, n) => { progress.textContent = "Screening " + Math.min(n + 1, todo.length) + " of " + todo.length + "…"; });
    if (!live()) return;
    if (!statement) return render();
    try {
      let total = 0;
      for (const row of rows) { progress.textContent = "Reading balance of " + short(row.address) + "…"; const a = await api("address", { address: row.address }); row.sats = a.total; total += a.total; }
      if (!live()) return;
      out.textContent = "";
      out.append(statementCard(rows, total));
    } catch (e) { if (live()) { out.textContent = ""; out.append(errorBox("Statement not produced, because a balance could not be read: " + e.message)); } }
    busy(false);
  };

  const saved = keys.length > 0;
  const exports = () => exportBar(() => ({
    kind: "Address book", subject: plural(keys.length, "item"),
    summary: [...detailRows(), ["Items", keys.length], ["As at (UTC)", new Date().toISOString().slice(0, 19).replace("T", " ")]],
    tables: [{ title: "Saved items", columns: ["Label", "Type", "Reference", "Last screening"], widths: [0.24, 0.1, 0.46, 0.2], rows: keys.filter((k) => S.labels[k].label).map((k) => { const [kind, value] = split(k), x = history[value]; return [S.labels[k].label, kind, value, x ? VERDICT[x.status] + " (" + new Date(x.at).toISOString().slice(0, 10) + ")" : "Never"]; }) }],
    notes: ["Private notes are never exported.", "Screening results are those recorded on this computer on the date shown."],
  }));
  w.append(h("div", { class: "head" }, h("h1", { text: "Address Book" }),
    saved && h("div", { class: "row" },
      h("button", { class: "btn act", text: "Re-screen", title: "Ticked rows, or all addresses", onclick: () => screenAll(false) }),
      h("button", { class: "btn primary act", text: "Statement of funds", title: "Ticked rows, or all addresses", onclick: () => screenAll(true) }))),
    h("div", { class: "addline" }, ref, name, note, h("button", { class: "btn primary", text: "Add address", onclick: add })), out);
  if (!saved) { w.append(h("p", { class: "dim", text: "No addresses saved yet. Add one here, or choose “+ label” on any transaction, output or address." })); return; }

  const rows = keys.map((k) => {
    const [kind, value] = split(k), e = S.labels[k], seen = history[value];
    const box = h("input", { type: "checkbox", "aria-label": "Select " + (e.label || value) });
    box.onchange = () => (box.checked ? picked.add(k) : picked.delete(k));
    const open = kind === "addr" ? () => go("addr", value) : kind === "tx" ? () => go("tx", value) : () => go("tx", value.split(":")[0], { vout: Number(value.split(":")[1]) });
    const del = h("button", { class: "btn sm", text: "Delete", onclick: async () => {
      if (del.textContent === "Delete") { del.textContent = "Confirm delete"; return; }
      try { await api("label_set", { key: k, label: "", note: "" }); render(); } catch (x) { toast(x.message); }
    } });
    return [box, h("span", { class: "label", text: e.label || "(note only)" }), link(short(value, 18, 12), open, "mono"),
      h("span", { class: "dim", text: kind === "addr" ? "Address" : kind === "tx" ? "Transaction" : "Output" }),
      h("span", { class: "dim", text: e.note || "" }),
      seen ? h("span", { title: seen.title }, verdictBadge(seen.status), h("span", { class: "faint", text: "  " + ago(seen.at / 1000) })) : h("span", { class: "faint", text: "Never" }),
      h("div", { class: "row end" }, h("button", { class: "btn sm", text: "Screen", onclick: () => go("screen", value, { run: true }) }), del)];
  });
  w.append(h("div", { class: "book" }, dataTable(["", "Label", "Reference", "Type", "Private note", "Last screened", ""], rows)),
    h("div", { class: "row between underbar" }, detailsForm(), h("div", { class: "row" }, exports(),
      h("button", { class: "btn", text: "CSV", onclick: exportCmd("labels_csv", "Labels CSV", "provenance-labels.csv", "csv") }),
      h("button", { class: "btn", title: "Portable wallet label format; private notes are not included", text: "BIP-329", onclick: exportCmd("labels_export", "BIP-329 labels", "provenance-labels.jsonl", "jsonl") }))));
}

function exportCmd(cmd, title, name, ext) {
  return async () => { try { saveText(title, name, ext, await api(cmd)); } catch (e) { toast(e.message); } };
}

function statementCard(rows, total) {
  const worst = rows.reduce((w, r) => (RANK[r.status] > RANK[w] ? r.status : w), "clear");
  const flagged = rows.filter((r) => r.status !== "clear").length;
  const at = new Date().toISOString().slice(0, 19).replace("T", " ");
  const block = LIVE.tip ? LIVE.tip.height : null;
  const detail = flagged ? flagged + " of " + rows.length + " addresses need attention; see each result." : "No matches for any address in this statement.";
  const model = () => ({
    kind: "Statement of funds", subject: plural(rows.length, "address"),
    banner: { label: "Screening result: " + VERDICT[worst], title: "Total observed balance " + fmtBtc(total) + " BTC", detail, tone: TONE[worst] },
    summary: [...detailRows(), ["As at (UTC)", at], ...(block ? [["Latest block seen", block]] : []), ["Total balance (BTC)", btc(total)], ["Addresses", rows.length], ["Chain data source", S.status.label || ""]],
    tables: [{ title: "Holdings", columns: ["Label", "Address", "BTC", "Screening"], widths: [0.2, 0.46, 0.18, 0.16], rows: rows.map((r) => [labelOf(r.address), r.address, btc(r.sats), VERDICT[r.status]]) }],
    notes: ["This statement records balances observed on the Bitcoin blockchain at the time shown. It does not prove who controls these addresses. Proof of control needs a signed message or an agreed test transaction.", ...SCOPE],
  });
  return h("section", { class: "result " + TONE[worst] }, h("span", { class: "result-badge", text: VERDICT[worst] }), h("h2", { text: "Statement of funds · " + fmtBtc(total) + " BTC" }),
    h("p", { text: detail }), h("p", { class: "fineprint", text: "Shows balances seen on chain. It does not by itself prove control of the keys." }), exportBar(model));
}

async function viewLegal(w) {
  const card = (title, ...text) => h("div", { class: "card" }, h("h2", { text: title }), text.map((t) => h("p", { text: t })));
  w.append(h("div", { class: "head" }, h("div", {}, h("h1", { text: "Legal and privacy" }), h("div", { class: "dim sub", text: "A summary of House of Bitcoin terms, version 2026-12-16. The published page is authoritative." })),
    h("div", { class: "row" }, h("button", { class: "btn", text: "Copy link", onclick: () => copy(LEGAL_URL) }), h("a", { class: "btn", href: LEGAL_URL, target: "_blank", rel: "noopener noreferrer", text: "Full terms ↗" }))),
    h("div", { class: "stack" },
      card("Not advice, not a compliance service", "Sanctions matches and address checks are general information only. They are not legal, financial or compliance advice, and must not be relied on to meet a legal or regulatory obligation. For that, use a regulated provider and check the official lists directly.", "No findings is not a statement that coins are clean."),
      card("Your data", "Provenance runs on your computer. It has no accounts, tracking or telemetry, and nothing about your lookups is sent to House of Bitcoin. The screening list is sent one way, to you.", "Whoever runs the node or explorer you select can see the searches sent to it. Use your own Bitcoin Core node to keep them private."),
      card("Keys and safety", "Provenance never creates, signs or broadcasts transactions. Never enter a private key, seed phrase or password."),
      card("Warranty and liability", "The software is provided as is, under its open-source licence, without warranty. Data comes from third parties and may be delayed or wrong. Liability is excluded to the fullest extent the law allows. You are responsible for complying with your local law. Digital assets are volatile and you can lose all your money.")));
}
