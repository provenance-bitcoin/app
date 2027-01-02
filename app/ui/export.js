"use strict";

const HOB = { name: "HOUSE OF BITCOIN", ink: "1D1D1B", paper: "FFFFFF", rule: "D9D9D8", muted: "3C3C3B", font: "Satoshi", mono: "IBM Plex Mono" };

const utc = (t) => (t ? new Date(t * 1000).toISOString().replace("T", " ").slice(0, 19) : "unknown");
const btc = (sats) => ({ btc: (Number(sats) / 1e8).toFixed(8) });
const plain = (v) => (v && v.btc !== undefined ? v.btc : String(v ?? ""));
const xml = (v) => String(v).replace(/[^\t\n\r\x20-\uD7FF\uE000-\uFFFD\u{10000}-\u{10FFFF}]/gu, "").replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" })[c]);
const HEAD = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>';

const isCode = (v) => typeof v === "string" && /^(bc1[0-9a-z]{20,}|[13][1-9A-HJ-NP-Za-km-z]{25,34}|[0-9a-fA-F]{32,}(:\d+)?)$/.test(v);
const unbase64 = (t) => Uint8Array.from(atob(t), (c) => c.charCodeAt(0));
const R = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
const A = "http://schemas.openxmlformats.org/drawingml/2006/main";
const picture = (cx, cy) => '<pic:pic xmlns:pic="http://schemas.openxmlformats.org/drawingml/2006/picture"><pic:nvPicPr><pic:cNvPr id="1" name="House of Bitcoin"/><pic:cNvPicPr/></pic:nvPicPr><pic:blipFill><a:blip r:embed="rIdLogo"/><a:stretch><a:fillRect/></a:stretch></pic:blipFill><pic:spPr><a:xfrm><a:off x="0" y="0"/><a:ext cx="' + cx + '" cy="' + cy + '"/></a:xfrm><a:prstGeom prst="rect"><a:avLst/></a:prstGeom></pic:spPr></pic:pic>';

const FONT_FILES = [
  { data: "regular", file: "font1.odttf", key: "{6F1C2A52-8B3D-4E17-9C0A-2D5E7B91A4F3}" },
  { data: "bold", file: "font2.odttf", key: "{B4A7D913-52C6-4F8E-A1D0-93E6C25F7B18}" },
  { data: "mono", file: "font3.odttf", key: "{2E9B4C71-D6A8-43F5-8B12-7C0F5A3E9D64}" },
];

function obfuscate(bytes, guid) {
  const key = guid.replace(/[{}-]/g, "").match(/../g).map((x) => parseInt(x, 16)).reverse();
  const out = bytes.slice();
  for (let i = 0; i < 32; i++) out[i] ^= key[i % 16];
  return out;
}

const CRC = Array.from({ length: 256 }, (_, n) => { for (let k = 0; k < 8; k++) n = n & 1 ? 0xedb88320 ^ (n >>> 1) : n >>> 1; return n >>> 0; });
const crc32 = (b) => { let c = 0xffffffff; for (const x of b) c = CRC[(c ^ x) & 255] ^ (c >>> 8); return (c ^ 0xffffffff) >>> 0; };

function zip(files) {
  const enc = new TextEncoder(), parts = [], dir = [];
  let offset = 0;
  const le = (...fields) => Uint8Array.from(fields.flatMap(([v, n]) => Array.from({ length: n }, (_, i) => (v >>> (8 * i)) & 255)));
  for (const [name, text] of files) {
    const n = enc.encode(name), d = typeof text === "string" ? enc.encode(text) : text, c = crc32(d);
    const common = [[20, 2], [0x800, 2], [0, 2], [0, 2], [0x21, 2], [c, 4], [d.length, 4], [d.length, 4], [n.length, 2], [0, 2]];
    const local = le([0x04034b50, 4], ...common);
    dir.push(le([0x02014b50, 4], [20, 2], ...common, [0, 2], [0, 2], [0, 2], [0, 4], [offset, 4]), n);
    parts.push(local, n, d);
    offset += local.length + n.length + d.length;
  }
  const size = dir.reduce((s, p) => s + p.length, 0);
  const all = [...parts, ...dir, le([0x06054b50, 4], [0, 2], [0, 2], [files.length, 2], [files.length, 2], [size, 4], [offset, 4], [0, 2])];
  const out = new Uint8Array(all.reduce((s, p) => s + p.length, 0));
  all.reduce((at, p) => { out.set(p, at); return at + p.length; }, 0);
  return out;
}

const verification = (m) => [
  ["Record fingerprint (SHA-256)", m.fingerprint],
  ["Created (UTC)", m.created],
  ["Screening list", m.list.count ? m.list.count + (m.list.count === 1 ? " address" : " addresses") + (m.list.version ? " · signed snapshot " + m.list.version : " · unsigned or local list") : "none loaded"],
  ["List published", m.list.generated || "date not stated"],
  ["List Merkle root", m.list.root || "none"],
  ...(m.list.version ? [["List publisher key", m.list.key]] : []),
  ["How to verify", "Export the matching record file (.json) and run: shasum -a 256 <file>. The result must equal the fingerprint above. A fingerprint shows the record is unchanged; it is not a signature."],
];

const rels = (list) => HEAD + '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">' + list.map(([id, type, target]) => '<Relationship Id="' + id + '" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/' + type + '" Target="' + target + '"/>').join("") + "</Relationships>";
const types = (overrides) => HEAD + '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Default Extension="png" ContentType="image/png"/><Default Extension="odttf" ContentType="application/vnd.openxmlformats-officedocument.obfuscatedFont"/>' + overrides.map(([p, t]) => '<Override PartName="' + p + '" ContentType="application/vnd.openxmlformats-officedocument.' + t + '+xml"/>').join("") + "</Types>";

function xlsx(m) {
  const font = (size, color, bold, name = HOB.font) => "<font>" + (bold ? "<b/>" : "") + '<sz val="' + size + '"/><color rgb="FF' + color + '"/><name val="' + name + '"/></font>';
  const fill = (c) => '<fill><patternFill patternType="solid"><fgColor rgb="FF' + c + '"/></patternFill></fill>';
  const xf = (f, fl, b, fmt = 0) => '<xf numFmtId="' + fmt + '" fontId="' + f + '" fillId="' + fl + '" borderId="' + b + '" applyNumberFormat="1" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="left" vertical="top" wrapText="1"/></xf>';
  const styles = HEAD + '<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><numFmts count="1"><numFmt numFmtId="164" formatCode="#,##0.00000000"/></numFmts>' +
    '<fonts count="7">' + font(11, HOB.ink) + font(20, HOB.ink, true) + font(10, HOB.muted, false) + font(10, HOB.paper, true) + font(13, HOB.ink, true) + font(10, HOB.muted) + font(10, HOB.ink, false, HOB.mono) + "</fonts>" +
    '<fills count="4"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill>' + fill(HOB.ink) + fill(HOB.paper) + "</fills>" +
    '<borders count="2"><border/><border><bottom style="thin"><color rgb="FF' + HOB.rule + '"/></bottom></border></borders><cellStyleXfs count="1"><xf/></cellStyleXfs>' +
    '<cellXfs count="9">' + [xf(0, 0, 0), xf(1, 0, 0), xf(2, 0, 1), xf(3, 2, 0), xf(4, 0, 1), xf(5, 3, 1), xf(0, 0, 1), xf(0, 0, 1, 164), xf(6, 0, 1)].join("") + "</cellXfs></styleSheet>";

  const width = Math.max(4, ...m.tables.map((t) => t.columns.length));
  const rows = [], merges = [];
  const col = (i) => String.fromCharCode(65 + i);
  const cell = (ref, v, s) => v && v.btc !== undefined ? '<c r="' + ref + '" s="7"><v>' + v.btc + "</v></c>"
    : typeof v === "number" ? '<c r="' + ref + '" s="' + s + '"><v>' + v + "</v></c>"
    : '<c r="' + ref + '" s="' + (isCode(v) ? 8 : s) + '" t="inlineStr"><is><t xml:space="preserve">' + xml(v ?? "") + "</t></is></c>";
  const add = (values, s, height, span) => {
    const r = rows.length + 1;
    const all = span ? [...values, ...Array(width - values.length).fill("")] : values;
    rows.push('<row r="' + r + '"' + (height ? ' ht="' + height + '" customHeight="1"' : "") + ">" + all.map((v, i) => cell(col(i) + r, v, s)).join("") + "</row>");
    if (span) merges.push(col(span - 1) + r + ":" + col(width - 1) + r);
  };
  add([""], 1, 30, 1);
  add([m.kind], 2, 20, 1);
  add([]);
  const pairs = (title, list) => {
    add([title], 4, 22, 1);
    for (const [k, v] of list) add([k, v], 6, plain(v).length > 90 ? 48 : 0, 2);
    add([]);
  };
  if (m.banner) pairs("Result", [[m.banner.label, m.banner.title], ["Detail", m.banner.detail || ""]]);
  pairs("Summary", m.summary);
  for (const t of m.tables) {
    add([t.title], 4, 22, 1);
    add(t.columns, 3, 18);
    if (t.rows.length) for (const r of t.rows) add(r, 6);
    else add(["None"], 6, 0, 1);
    add([]);
  }
  if (m.notes.length) pairs("Notes", m.notes.map((n, i) => [String(i + 1), n]));
  pairs("Verification", verification(m));

  const sheet = HEAD + '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="' + R + '"><sheetPr><pageSetUpPr fitToPage="1"/></sheetPr><sheetViews><sheetView workbookViewId="0" showGridLines="0"/></sheetViews><sheetFormatPr defaultRowHeight="16"/><cols>' +
    Array.from({ length: width }, (_, i) => '<col min="' + (i + 1) + '" max="' + (i + 1) + '" width="' + [46, 30, 30, 22][Math.min(i, 3)] + '" customWidth="1"/>').join("") +
    "</cols><sheetData>" + rows.join("") + '</sheetData><mergeCells count="' + merges.length + '">' + merges.map((r) => '<mergeCell ref="' + r + '"/>').join("") + "</mergeCells>" +
    '<pageMargins left="0.5" right="0.5" top="0.6" bottom="0.6" header="0.3" footer="0.3"/><pageSetup paperSize="9" orientation="landscape" fitToHeight="0"/><headerFooter><oddFooter>&amp;LHouse of Bitcoin&amp;RPage &amp;P of &amp;N</oddFooter></headerFooter><drawing r:id="rIdDrawing"/></worksheet>';

  const cy = 182880, cx = Math.round((cy * BRAND.logoWidth) / BRAND.logoHeight);
  const drawing = HEAD + '<xdr:wsDr xmlns:xdr="http://schemas.openxmlformats.org/drawingml/2006/spreadsheetDrawing" xmlns:a="' + A + '" xmlns:r="' + R + '"><xdr:oneCellAnchor><xdr:from><xdr:col>0</xdr:col><xdr:colOff>0</xdr:colOff><xdr:row>0</xdr:row><xdr:rowOff>95250</xdr:rowOff></xdr:from><xdr:ext cx="' + cx + '" cy="' + cy + '"/>' + picture(cx, cy).replace(/pic:pic/g, "xdr:pic").replace(/pic:(nvPicPr|cNvPr|cNvPicPr|blipFill|spPr)/g, "xdr:$1") + "<xdr:clientData/></xdr:oneCellAnchor></xdr:wsDr>";

  return zip([
    ["xl/media/logo.png", unbase64(BRAND.logo)],
    ["xl/drawings/drawing1.xml", drawing],
    ["xl/drawings/_rels/drawing1.xml.rels", rels([["rIdLogo", "image", "../media/logo.png"]])],
    ["xl/worksheets/_rels/sheet1.xml.rels", rels([["rIdDrawing", "drawing", "../drawings/drawing1.xml"]])],
    ["[Content_Types].xml", types([["/xl/drawings/drawing1.xml", "drawing"], ["/xl/workbook.xml", "spreadsheetml.sheet.main"], ["/xl/worksheets/sheet1.xml", "spreadsheetml.worksheet"], ["/xl/styles.xml", "spreadsheetml.styles"]])],
    ["_rels/.rels", rels([["rId1", "officeDocument", "xl/workbook.xml"]])],
    ["xl/workbook.xml", HEAD + '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Record" sheetId="1" r:id="rId1"/></sheets></workbook>'],
    ["xl/_rels/workbook.xml.rels", rels([["rId1", "worksheet", "worksheets/sheet1.xml"], ["rId2", "styles", "styles.xml"]])],
    ["xl/styles.xml", styles],
    ["xl/worksheets/sheet1.xml", sheet],
  ]);
}

function docx(m) {
  const W = 'xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"';
  const run = (text, o = {}) => "<w:r><w:rPr>" + '<w:rFonts w:ascii="' + (o.font || HOB.font) + '" w:cs="' + (o.font || HOB.font) + '" w:hAnsi="' + (o.font || HOB.font) + '"/>' + (o.bold ? "<w:b/>" : "") + '<w:color w:val="' + (o.color || HOB.ink) + '"/>' + (o.spacing ? '<w:spacing w:val="' + o.spacing + '"/>' : "") + '<w:sz w:val="' + (o.size || 20) + '"/></w:rPr><w:t xml:space="preserve">' + xml(text) + "</w:t></w:r>";
  const para = (text, o = {}) => "<w:p><w:pPr>" + (o.keep ? "<w:keepNext/>" : "") + (o.rule ? '<w:pBdr><w:bottom w:val="single" w:sz="12" w:space="6" w:color="' + HOB.ink + '"/></w:pBdr>' : "") + '<w:spacing w:before="' + (o.before || 0) + '" w:after="' + (o.after ?? 60) + '"/>' + (o.align ? '<w:jc w:val="' + o.align + '"/>' : "") + "</w:pPr>" + run(text, o) + "</w:p>";
  const TOTAL = 9638;
  const table = (head, rows, widths) => {
    const cell = (v, i, header) => '<w:tc><w:tcPr><w:tcW w:w="' + widths[i] + '" w:type="dxa"/>' + (header ? '<w:shd w:val="clear" w:fill="' + HOB.ink + '"/>' : "") + "</w:tcPr>" + para(plain(v), { font: isCode(v) ? HOB.mono : HOB.font, size: isCode(v) ? 15 : 17, bold: header, color: header ? HOB.paper : HOB.ink, after: 0, align: v && v.btc !== undefined ? "right" : "" }) + "</w:tc>";
    const row = (r, header) => "<w:tr><w:trPr><w:cantSplit/>" + (header ? "<w:tblHeader/>" : "") + "</w:trPr>" + r.map((v, i) => cell(v, i, header)).join("") + "</w:tr>";
    return '<w:tbl><w:tblPr><w:tblW w:w="' + TOTAL + '" w:type="dxa"/><w:tblBorders><w:bottom w:val="single" w:sz="4" w:color="' + HOB.rule + '"/><w:insideH w:val="single" w:sz="4" w:color="' + HOB.rule + '"/></w:tblBorders><w:tblLayout w:type="fixed"/><w:tblCellMar><w:top w:w="60" w:type="dxa"/><w:left w:w="90" w:type="dxa"/><w:bottom w:w="60" w:type="dxa"/><w:right w:w="90" w:type="dxa"/></w:tblCellMar></w:tblPr><w:tblGrid>' + widths.map((w) => '<w:gridCol w:w="' + w + '"/>').join("") + "</w:tblGrid>" + (head ? row(head, true) : "") + rows.map((r) => row(r)).join("") + "</w:tbl>";
  };
  const heading = (t) => para(t, { size: 26, color: HOB.ink, before: 280, after: 120, keep: true });
  const widthsFor = (n) => {
    const share = n === 4 ? [44, 24, 20, 12] : n === 3 ? [16, 58, 26] : n === 2 ? [18, 82] : Array(n).fill(100 / n);
    return share.map((s) => Math.floor((TOTAL * s) / 100));
  };

  const cx = 1371600, cy = Math.round((cx * BRAND.logoHeight) / BRAND.logoWidth);
  const logo = '<w:p><w:pPr><w:pBdr><w:bottom w:val="single" w:sz="8" w:space="12" w:color="' + HOB.ink + '"/></w:pBdr><w:spacing w:after="360"/></w:pPr><w:r><w:drawing><wp:inline xmlns:wp="http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing" distT="0" distB="0" distL="0" distR="0"><wp:extent cx="' + cx + '" cy="' + cy + '"/><wp:docPr id="1" name="House of Bitcoin" descr="House of Bitcoin"/><a:graphic xmlns:a="' + A + '"><a:graphicData uri="http://schemas.openxmlformats.org/drawingml/2006/picture">' + picture(cx, cy) + "</a:graphicData></a:graphic></wp:inline></w:drawing></w:r></w:p>";

  const body = [
    logo,
    para(m.kind, { size: 34, after: 40 }),
    para(m.subject, { font: HOB.mono, size: 18, color: HOB.muted }),
    ...(m.banner ? [para(m.banner.label.toUpperCase() + ": " + m.banner.title, { size: 28, bold: true, before: 200, keep: true }), para(m.banner.detail || "", { color: HOB.muted })] : []),
    heading("Summary"),
    table(null, m.summary.map(([k, v]) => [k, plain(v)]), [2900, TOTAL - 2900]),
    ...m.tables.flatMap((t) => [heading(t.title), t.rows.length ? table(t.columns, t.rows, t.widths ? t.widths.map((w) => Math.floor(TOTAL * w)) : widthsFor(t.columns.length)) : para("None")]),
    ...(m.notes.length ? [heading("Notes"), ...m.notes.map((n) => para(n))] : []),
    heading("Verification"),
    table(null, verification(m), [2900, TOTAL - 2900]),
  ].join("");

  const page = '<w:fldSimple w:instr="PAGE">' + run("1", { size: 16, color: HOB.muted }) + "</w:fldSimple>";
  const footer = HEAD + "<w:ftr " + W + '><w:p><w:pPr><w:pBdr><w:top w:val="single" w:sz="4" w:space="6" w:color="' + HOB.ink + '"/></w:pBdr><w:jc w:val="center"/></w:pPr>' + run("House of Bitcoin · " + m.fingerprint.slice(0, 16) + " · Page ", { size: 16, color: HOB.muted }) + page + "</w:p></w:ftr>";
  const document = HEAD + "<w:document " + W + "><w:body>" + body + '<w:p/><w:sectPr><w:footerReference w:type="default" r:id="rId1"/><w:pgSz w:w="11906" w:h="16838"/><w:pgMar w:top="1134" w:right="1134" w:bottom="1134" w:left="1134" w:header="567" w:footer="567" w:gutter="0"/></w:sectPr></w:body></w:document>';

  const embed = (style, i) => "<w:embed" + style + ' r:id="rIdFont' + i + '" w:fontKey="' + FONT_FILES[i].key + '"/>';

  return zip([
    ["[Content_Types].xml", types([["/word/document.xml", "wordprocessingml.document.main"], ["/word/footer1.xml", "wordprocessingml.footer"], ["/word/fontTable.xml", "wordprocessingml.fontTable"], ["/word/settings.xml", "wordprocessingml.settings"]])],
    ["_rels/.rels", rels([["rId1", "officeDocument", "word/document.xml"]])],
    ["word/document.xml", document],
    ["word/_rels/document.xml.rels", rels([["rId1", "footer", "footer1.xml"], ["rId2", "fontTable", "fontTable.xml"], ["rId3", "settings", "settings.xml"], ["rIdLogo", "image", "media/logo.png"]])],
    ["word/footer1.xml", footer],
    ["word/media/logo.png", unbase64(BRAND.logo)],
    ["word/settings.xml", HEAD + "<w:settings " + W + "><w:embedTrueTypeFonts/></w:settings>"],
    ["word/fontTable.xml", HEAD + "<w:fonts " + W + '><w:font w:name="' + HOB.font + '">' + embed("Regular", 0) + embed("Bold", 1) + '</w:font><w:font w:name="' + HOB.mono + '">' + embed("Regular", 2) + "</w:font></w:fonts>"],
    ["word/_rels/fontTable.xml.rels", rels(FONT_FILES.map((f, i) => ["rIdFont" + i, "font", "fonts/" + f.file]))],
    ...FONT_FILES.map((f) => ["word/fonts/" + f.file, obfuscate(unbase64(BRAND[f.data]), f.key)]),
  ]);
}

async function seal(model, list) {
  const data = { format: "hob-record-1", publisher: "House of Bitcoin", created: new Date().toISOString(), kind: model.kind, subject: model.subject, summary: model.summary, tables: model.tables, notes: model.notes || [], ...(model.banner ? { banner: model.banner } : {}), list: { generated: list.generated || "", count: list.count || 0, root: list.root || "", version: list.version || "", key: list.key || "" } };
  const text = JSON.stringify(data, null, 2) + "\n";
  const hash = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return { model: { ...data, fingerprint: Array.from(new Uint8Array(hash), (b) => b.toString(16).padStart(2, "0")).join("") }, text };
}

const base64 = (bytes) => { let s = ""; for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode(...bytes.subarray(i, i + 0x8000)); return btoa(s); };

async function saveBytes(name, ext, bytes) {
  if (window.__TAURI__) {
    const path = await pickPath(name, ext);
    if (path) { await api("save_binary", { path, data: base64(bytes) }); toast("Saved to " + path, "ok"); }
    return;
  }
  const a = h("a", { href: URL.createObjectURL(new Blob([bytes])), download: name });
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}

function exportBar(build) {
  let sealed = null, content = "";
  const run = (ext) => async (e) => {
    const button = e.currentTarget;
    button.disabled = true;
    try {
      const model = build();
      if (!model) return;
      const now = JSON.stringify([model, S.status.taint_list || {}]);
      if (now !== content) { sealed = await seal(model, S.status.taint_list || {}); content = now; }
      const name = "house-of-bitcoin-" + sealed.model.kind.toLowerCase().replace(/[^a-z0-9]+/g, "-") + "-" + sealed.model.fingerprint.slice(0, 8) + "." + ext;
      if (ext === "json") return await saveText("Record", name, "json", sealed.text);
      await saveBytes(name, ext, ext === "pdf" ? await pdf(sealed.model) : ext === "xlsx" ? xlsx(sealed.model) : docx(sealed.model));
    } catch (err) { toast(err.message); }
    finally { button.disabled = false; }
  };
  return h("div", { class: "export-bar" }, h("span", { text: "Export" }),
    h("button", { class: "btn gold", text: "PDF report", onclick: run("pdf") }),
    h("button", { class: "btn", text: "Word", onclick: run("docx") }),
    h("button", { class: "btn", text: "Spreadsheet", onclick: run("xlsx") }),
    h("button", { class: "btn", title: "The exact data the fingerprint is taken from", text: "Record file", onclick: run("json") }));
}

if (typeof module !== "undefined") module.exports = { xlsx, docx, seal, btc };
