"use strict";

/* A small PDF writer: embedded TrueType brand fonts, the House of Bitcoin wordmark,
   wrapped tables with repeating headers, and a footer on every page. No dependencies. */

const PDF_DISCLAIMER = "General information only. Not legal or financial advice, not proof of ownership, and not a certificate of legal status.";

function parseFont(bytes) {
  const v = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const tables = {};
  for (let i = 0; i < v.getUint16(4); i++) {
    const at = 12 + 16 * i;
    tables[String.fromCharCode(...bytes.subarray(at, at + 4))] = v.getUint32(at + 8);
  }
  const unit = v.getUint16(tables.head + 18);
  const k = 1000 / unit;
  const metrics = v.getUint16(tables.hhea + 34);
  const count = v.getUint16(tables.maxp + 4);
  const widths = [];
  for (let g = 0; g < count; g++) widths.push(Math.round(v.getUint16(tables.hmtx + 4 * Math.min(g, metrics - 1)) * k));
  const map = new Map();
  const cmap = tables.cmap;
  for (let i = 0; i < v.getUint16(cmap + 2); i++) {
    const sub = cmap + v.getUint32(cmap + 8 + 8 * i);
    const format = v.getUint16(sub);
    if (format === 4) {
      const n = v.getUint16(sub + 6) / 2;
      for (let s = 0; s < n; s++) {
        const end = v.getUint16(sub + 14 + 2 * s), start = v.getUint16(sub + 16 + 2 * n + 2 * s);
        const delta = v.getUint16(sub + 16 + 4 * n + 2 * s), roAt = sub + 16 + 6 * n + 2 * s, ro = v.getUint16(roAt);
        for (let c = start; c <= end && c !== 0xffff; c++) {
          let g = ro ? v.getUint16(roAt + ro + 2 * (c - start)) : c;
          if (g || !ro) g = (g + delta) & 0xffff;
          if (g && !map.has(c)) map.set(c, g);
        }
      }
    } else if (format === 12) {
      for (let s = 0; s < v.getUint32(sub + 12); s++) {
        const at = sub + 16 + 12 * s, start = v.getUint32(at), end = v.getUint32(at + 4), g = v.getUint32(at + 8);
        for (let c = start; c <= end; c++) if (!map.has(c)) map.set(c, g + c - start);
      }
    }
  }
  const s16 = (at) => Math.round(v.getInt16(at) * k);
  return {
    bytes, widths, map,
    ascent: s16(tables.hhea + 4), descent: s16(tables.hhea + 6),
    bbox: [36, 38, 40, 42].map((o) => s16(tables.head + o)),
  };
}

function buildPdf(m, brand, logoJpeg) {
  const W = 595.28, H = 841.89, M = 48, CW = W - 2 * M, BOTTOM = 70;
  const fonts = ["regular", "bold", "mono"].map((key, i) => ({ ...parseFont(unbase64(brand[key])), id: "F" + i, used: new Map(), name: ["HOBSans-Regular", "HOBSans-Bold", "HOBMono-Regular"][i] }));
  const [REG, BOLD, MONO] = fonts;

  const glyphs = (f, text) => Array.from(String(text), (ch) => {
    let c = ch.codePointAt(0);
    if (!f.map.has(c)) c = c === 0x2192 ? 0x3e : f.map.has(0x3f) ? 0x3f : 0x20;
    const g = f.map.get(c) || 0;
    f.used.set(g, c);
    return g;
  });
  const width = (f, text, size) => glyphs(f, text).reduce((s, g) => s + (f.widths[g] || 0), 0) * size / 1000;

  function wrap(f, text, size, max) {
    const out = [];
    for (const para of String(text).split("\n")) {
      let line = "";
      for (let word of para.split(/(?<= )/)) {
        if (line && width(f, line + word.trimEnd(), size) > max) { out.push(line.trimEnd()); line = ""; }
        while (width(f, word.trimEnd(), size) > max) {
          let n = 1;
          while (n < word.length && width(f, word.slice(0, n + 1), size) <= max) n++;
          out.push(word.slice(0, n));
          word = word.slice(n);
        }
        line += word;
      }
      out.push(line.trimEnd());
    }
    return out;
  }

  const pages = [];
  let ops, y;
  const num = (n) => Number(n.toFixed(2));
  const rgb = (hex) => [0, 2, 4].map((i) => num(parseInt(hex.slice(i, i + 2), 16) / 255)).join(" ");
  const rect = (x, top, w, h, color) => ops.push(rgb(color) + " rg " + [num(x), num(H - top - h), num(w), num(h)].join(" ") + " re f");
  const frame = (x, top, w, h, color, lw) => ops.push(rgb(color) + " RG " + lw + " w " + [num(x), num(H - top - h), num(w), num(h)].join(" ") + " re S");
  const text = (x, base, str, f, size, color = HOB.ink, spacing = 0) => {
    const hex = glyphs(f, str).map((g) => g.toString(16).padStart(4, "0")).join("");
    ops.push("BT " + rgb(color) + " rg /" + f.id + " " + size + " Tf " + spacing + " Tc " + num(x) + " " + num(H - base) + " Td <" + hex + "> Tj ET");
  };
  const right = (x, base, str, f, size, color, spacing = 0) => text(x - width(f, str, size) - spacing * str.length, base, str, f, size, color, spacing);

  function newPage() {
    ops = [];
    pages.push(ops);
    frame(20, 20, W - 40, H - 40, HOB.ink, 0.9);
    frame(23.5, 23.5, W - 47, H - 47, HOB.rule, 0.5);
    if (pages.length === 1) {
      const lw = 170, lh = lw * brand.logoHeight / brand.logoWidth;
      if (logoJpeg) ops.push("q " + [num(lw), 0, 0, num(lh), M, num(H - 46 - lh)].join(" ") + " cm /Logo Do Q");
      else text(M, 60, "HOUSE OF BITCOIN", BOLD, 14);
      right(W - M, 54, "PROVENANCE", BOLD, 9, HOB.ink, 2);
      right(W - M, 66, "Vires in Numeris", REG, 8, "6B6B6A");
      rect(M, 78, CW, 2, HOB.ink);
      y = 104;
    } else {
      text(M, 48, "HOUSE OF BITCOIN", BOLD, 8, HOB.ink, 1.5);
      right(W - M, 48, m.kind, REG, 8, "6B6B6A");
      rect(M, 56, CW, 0.6, HOB.ink);
      y = 76;
    }
  }
  const room = (h) => { if (y + h > H - BOTTOM) { newPage(); return true; } return false; };

  const para = (str, o = {}) => {
    const f = o.font || REG, size = o.size || 9.5, lead = size * 1.45;
    for (const line of wrap(f, str, size, o.width || CW)) {
      room(lead);
      text(o.x || M, y + size, line, f, size, o.color || HOB.ink);
      y += lead;
    }
    y += o.after ?? 4;
  };
  const heading = (t) => {
    room(70);
    y += 14;
    text(M, y + 9, t.toUpperCase(), BOLD, 9, HOB.ink, 1.2);
    rect(M, y + 15, CW, 0.8, HOB.ink);
    y += 20;
  };

  function table(columns, rows, shares) {
    const widths = shares.map((s) => CW * s);
    const layout = (row, header) => row.map((v, i) => {
      const value = plain(v), code = !header && isCode(value);
      const f = header ? BOLD : code ? MONO : REG, size = header ? 7.5 : code ? 7.2 : 8.5;
      return { f, size, right: !!(columns && v && v.btc !== undefined), lines: wrap(f, value, size, widths[i] - 10) };
    });
    const draw = (cells, header) => {
      const height = Math.max(...cells.map((c) => c.lines.length)) * 11 + 8;
      if (header) rect(M, y, CW, height, HOB.ink);
      let x = M;
      cells.forEach((c, i) => {
        c.lines.forEach((line, n) => {
          const color = header ? HOB.paper : HOB.ink;
          if (c.right) right(x + widths[i] - 5, y + 12 + n * 11, line, c.f, c.size, color);
          else text(x + 5, y + 12 + n * 11, line, c.f, c.size, color);
        });
        x += widths[i];
      });
      y += height;
      if (!header) rect(M, y, CW, 0.4, HOB.rule);
    };
    const head = columns && layout(columns, true);
    if (head) { room(50); draw(head, true); }
    for (const row of rows) {
      const cells = layout(row, false);
      if (room(Math.max(...cells.map((c) => c.lines.length)) * 11 + 8) && head) draw(head, true);
      draw(cells, false);
    }
    y += 4;
  }

  newPage();
  for (const line of wrap(BOLD, m.kind, 20, CW)) { text(M, y + 18, line, BOLD, 20); y += 26; }
  para(m.subject, { font: isCode(m.subject) ? MONO : REG, size: 9, color: "3C3C3B", after: 8 });

  if (m.banner) {
    const tone = { bad: "9E2A23", warn: "8A5A00", ok: "14603C" }[m.banner.tone] || "3C3C3B";
    const title = wrap(BOLD, m.banner.title, 14, CW - 36), detail = wrap(REG, m.banner.detail || "", 9, CW - 36);
    const height = 30 + title.length * 18 + detail.length * 13;
    room(height + 8);
    rect(M, y, 5, height, tone);
    frame(M, y, CW, height, tone, 0.8);
    text(M + 20, y + 17, m.banner.label.toUpperCase(), BOLD, 8, tone, 1.5);
    let b = y + 34;
    for (const line of title) { text(M + 20, b, line, BOLD, 14); b += 18; }
    for (const line of detail) { text(M + 20, b, line, REG, 9, "3C3C3B"); b += 13; }
    y += height + 6;
  }

  const SHARES = { 2: [0.3, 0.7], 3: [0.3, 0.44, 0.26], 4: [0.44, 0.22, 0.18, 0.16], 5: [0.3, 0.19, 0.17, 0.17, 0.17] };
  heading("Summary");
  table(null, m.summary, [0.3, 0.7]);
  for (const t of m.tables) {
    heading(t.title);
    if (t.rows.length) table(t.columns, t.rows, t.widths || SHARES[t.columns.length] || Array(t.columns.length).fill(1 / t.columns.length));
    else para("None.", { color: "3C3C3B" });
  }
  if (m.notes.length) { heading("Scope and notes"); for (const n of m.notes) para(n, { size: 8.5 }); }
  heading("Verification");
  table(null, verification(m), [0.3, 0.7]);

  pages.forEach((page, i) => {
    ops = page;
    rect(M, H - 56, CW, 0.6, HOB.ink);
    text(M, H - 45, PDF_DISCLAIMER, REG, 6.8, "3C3C3B");
    text(M, H - 34, "houseofbitcoin.com/legal  ·  Record " + m.fingerprint.slice(0, 16), MONO, 6.5, "6B6B6A");
    right(W - M, H - 34, "Page " + (i + 1) + " of " + pages.length, REG, 7.5, HOB.ink);
  });

  const objects = [];
  const add = (dict, stream) => { objects.push({ dict, stream }); return objects.length; };
  const set = (id, dict) => { objects[id - 1].dict = dict; };
  const catalog = add(""), tree = add("");
  const ascii = (s) => new TextEncoder().encode(s);
  const hex4 = (n) => n.toString(16).padStart(4, "0");

  const fontRefs = fonts.map((f) => {
    const file = add("<< /Length1 " + f.bytes.length + " >>", f.bytes);
    const descriptor = add("<< /Type /FontDescriptor /FontName /" + f.name + " /Flags 4 /FontBBox [" + f.bbox.join(" ") + "] /ItalicAngle 0 /Ascent " + f.ascent + " /Descent " + f.descent + " /CapHeight 700 /StemV 80 /FontFile2 " + file + " 0 R >>");
    const used = [...f.used].sort((a, b) => a[0] - b[0]);
    const cid = add("<< /Type /Font /Subtype /CIDFontType2 /BaseFont /" + f.name + " /CIDSystemInfo << /Registry (Adobe) /Ordering (Identity) /Supplement 0 >> /FontDescriptor " + descriptor + " 0 R /CIDToGIDMap /Identity /W [" + used.map(([g]) => g + " [" + (f.widths[g] || 0) + "]").join(" ") + "] >>");
    const chunks = [];
    for (let i = 0; i < used.length; i += 100) {
      const part = used.slice(i, i + 100);
      chunks.push(part.length + " beginbfchar\n" + part.map(([g, c]) => "<" + hex4(g) + "> <" + Array.from({ length: String.fromCodePoint(c).length }, (_, n) => hex4(String.fromCodePoint(c).charCodeAt(n))).join("") + ">").join("\n") + "\nendbfchar\n");
    }
    const cmap = add("<< >>", ascii("/CIDInit /ProcSet findresource begin 12 dict begin begincmap /CMapName /HOB def /CMapType 2 def 1 begincodespacerange <0000> <FFFF> endcodespacerange\n" + chunks.join("") + "endcmap CMapName currentdict /CMap defineresource pop end end"));
    return add("<< /Type /Font /Subtype /Type0 /BaseFont /" + f.name + " /Encoding /Identity-H /DescendantFonts [" + cid + " 0 R] /ToUnicode " + cmap + " 0 R >>");
  });

  let xobject = "";
  if (logoJpeg) xobject = " /XObject << /Logo " + add("<< /Type /XObject /Subtype /Image /Width " + brand.logoWidth + " /Height " + brand.logoHeight + " /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /DCTDecode >>", logoJpeg) + " 0 R >>";
  const resources = "<< /Font << " + fontRefs.map((ref, i) => "/F" + i + " " + ref + " 0 R").join(" ") + " >>" + xobject + " >>";
  const kids = pages.map((page) => {
    const content = add("<< >>", ascii(page.join("\n")));
    return add("<< /Type /Page /Parent " + tree + " 0 R /MediaBox [0 0 " + W + " " + H + "] /Resources " + resources + " /Contents " + content + " 0 R >>");
  });
  set(tree, "<< /Type /Pages /Count " + kids.length + " /Kids [" + kids.map((k) => k + " 0 R").join(" ") + "] >>");
  set(catalog, "<< /Type /Catalog /Pages " + tree + " 0 R >>");
  const title = "FEFF" + Array.from(m.kind, (c) => hex4(c.charCodeAt(0))).join("");
  const info = add("<< /Title <" + title + "> /Author (House of Bitcoin) /Producer (Provenance) /CreationDate (D:" + m.created.replace(/[-:T]/g, "").slice(0, 14) + "Z) >>");

  const parts = [ascii("%PDF-1.7\n%\u00e2\u00e3\u00cf\u00d3\n")];
  let offset = parts[0].length;
  const offsets = [];
  const push = (b) => { parts.push(b); offset += b.length; };
  objects.forEach((o, i) => {
    offsets.push(offset);
    if (!o.stream) return push(ascii((i + 1) + " 0 obj\n" + o.dict + "\nendobj\n"));
    push(ascii((i + 1) + " 0 obj\n" + o.dict.replace("<<", "<< /Length " + o.stream.length) + "\nstream\n"));
    push(o.stream);
    push(ascii("\nendstream\nendobj\n"));
  });
  const xref = offset;
  push(ascii("xref\n0 " + (objects.length + 1) + "\n0000000000 65535 f \n" + offsets.map((o) => String(o).padStart(10, "0") + " 00000 n \n").join("") + "trailer\n<< /Size " + (objects.length + 1) + " /Root " + catalog + " 0 R /Info " + info + " 0 R >>\nstartxref\n" + xref + "\n%%EOF\n"));
  const out = new Uint8Array(offset);
  parts.reduce((at, p) => { out.set(p, at); return at + p.length; }, 0);
  return out;
}

async function logoAsJpeg(brand) {
  const img = new Image();
  img.src = "data:image/png;base64," + brand.logo;
  await img.decode();
  const canvas = document.createElement("canvas");
  canvas.width = brand.logoWidth; canvas.height = brand.logoHeight;
  const g = canvas.getContext("2d");
  g.fillStyle = "#fff"; g.fillRect(0, 0, canvas.width, canvas.height);
  g.drawImage(img, 0, 0, canvas.width, canvas.height);
  return unbase64(canvas.toDataURL("image/jpeg", 0.94).split(",")[1]);
}

async function pdf(model) { return buildPdf(model, BRAND, await logoAsJpeg(BRAND).catch(() => null)); }
