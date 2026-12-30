use crate::json::Json;
use crate::sha256::{hex, sha256};
use crate::util::{now_secs, short};

const W: f64 = 595.28;
const H: f64 = 841.89;
const M: f64 = 48.0;
const TOP: f64 = H - 40.0;
const BOTTOM: f64 = 74.0;

type Rgb = (f64, f64, f64);
const GOLD: Rgb = (0.69, 0.55, 0.27);
const INK: Rgb = (0.09, 0.10, 0.12);
const DIM: Rgb = (0.42, 0.44, 0.48);
const RULE: Rgb = (0.86, 0.85, 0.82);
const PAPER: Rgb = (0.975, 0.965, 0.94);
const GOOD: Rgb = (0.16, 0.5, 0.34);
const WARN: Rgb = (0.75, 0.5, 0.08);
const BAD: Rgb = (0.72, 0.22, 0.2);

#[derive(Clone, Copy)]
enum Font {
    Sans,
    Bold,
    Mono,
    Serif,
}

fn font_name(f: Font) -> &'static str {
    match f {
        Font::Sans => "F1",
        Font::Bold => "F2",
        Font::Mono => "F3",
        Font::Serif => "F4",
    }
}

fn helvetica(c: char) -> f64 {
    let w: u32 = match c {
        ' ' | '!' | ',' | '.' | '/' | ':' | ';' | 'I' | '[' | '\\' | ']' | 'f' | 't' => 278,
        '"' => 355,
        '#' | '$' | '0'..='9' | '?' | '_' | 'L' | 'a' | 'b' | 'd' | 'e' | 'g' | 'h' | 'n' | 'o' | 'p' | 'q' | 'u' => 556,
        '%' => 889,
        '&' | 'A' | 'B' | 'E' | 'K' | 'P' | 'S' | 'V' | 'X' | 'Y' => 667,
        '\'' => 191,
        '(' | ')' | '-' | '`' | 'r' => 333,
        '*' => 389,
        '+' | '<' | '=' | '>' | '~' => 584,
        '@' => 1015,
        'C' | 'D' | 'H' | 'N' | 'R' | 'U' | 'w' => 722,
        'F' | 'T' | 'Z' => 611,
        'G' | 'O' | 'Q' => 778,
        'J' | 'c' | 'k' | 's' | 'v' | 'x' | 'y' | 'z' => 500,
        'l' | 'i' | 'j' => 222,
        'M' | 'm' => 833,
        'W' => 944,
        '^' => 469,
        '{' | '}' => 334,
        '|' => 260,
        _ => 556,
    };
    w as f64 / 1000.0
}

fn text_width(f: Font, s: &str, size: f64) -> f64 {
    let n = s.chars().count() as f64;
    match f {
        Font::Mono => n * 0.6 * size,
        Font::Serif => s.chars().map(|c| helvetica(c) * 0.9).sum::<f64>() * size,
        Font::Bold => s.chars().map(|c| helvetica(c) * 1.07).sum::<f64>() * size,
        Font::Sans => s.chars().map(helvetica).sum::<f64>() * size,
    }
}

fn encode(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len() + 8);
    for c in s.chars() {
        let b: u8 = match c {
            '·' => 0xB7,
            '…' => 0x85,
            '—' => 0x97,
            '–' => 0x96,
            '’' | '‘' => 0x27,
            '“' | '”' => 0x22,
            '×' => 0xD7,
            '→' => b'>',
            c if (' '..='~').contains(&c) => c as u8,
            _ => b'?',
        };
        match b {
            b'(' | b')' | b'\\' => {
                out.push(b'\\');
                out.push(b);
            }
            0x80..=0xFF => out.extend_from_slice(format!("\\{:03o}", b).as_bytes()),
            _ => out.push(b),
        }
    }
    out
}

fn wrap(f: Font, size: f64, maxw: f64, s: &str) -> Vec<String> {
    let mut lines = Vec::new();
    let mut cur = String::new();
    for word in s.split_whitespace() {
        let mut word = word.to_string();
        while text_width(f, &word, size) > maxw {
            let mut cut = word.len();
            while cut > 1 && text_width(f, &word[..cut], size) > maxw {
                cut -= 1;
                while !word.is_char_boundary(cut) {
                    cut -= 1;
                }
            }
            if !cur.is_empty() {
                lines.push(std::mem::take(&mut cur));
            }
            lines.push(word[..cut].to_string());
            word = word[cut..].to_string();
        }
        let t = if cur.is_empty() { word.clone() } else { format!("{cur} {word}") };
        if text_width(f, &t, size) > maxw && !cur.is_empty() {
            lines.push(std::mem::take(&mut cur));
            cur = word;
        } else {
            cur = t;
        }
    }
    if !cur.is_empty() {
        lines.push(cur);
    }
    lines
}

struct Doc {
    pages: Vec<Vec<u8>>,
    y: f64,
}

impl Doc {
    fn new() -> Doc {
        let mut d = Doc { pages: vec![Vec::new()], y: TOP };
        d.running_header();
        d
    }

    fn page(&mut self) -> &mut Vec<u8> {
        self.pages.last_mut().unwrap()
    }

    fn running_header(&mut self) {
        let n = self.pages.len();
        if n == 1 {
            return;
        }
        self.text(Font::Bold, 7.5, M, H - 34.0, GOLD, "PROVENANCE");
        self.right(Font::Sans, 7.5, W - M, H - 34.0, DIM, "Assay certificate (continued)");
        self.hline(M, W - M, H - 42.0, RULE, 0.5);
        self.y = H - 66.0;
    }

    fn ensure(&mut self, need: f64) {
        if self.y - need < BOTTOM {
            self.pages.push(Vec::new());
            self.y = TOP;
            self.running_header();
        }
    }

    fn color(c: Rgb) -> String {
        format!("{:.3} {:.3} {:.3}", c.0, c.1, c.2)
    }

    fn text(&mut self, f: Font, size: f64, x: f64, y: f64, c: Rgb, s: &str) {
        let mut op = format!("BT /{} {:.2} Tf {} rg {:.2} {:.2} Td (", font_name(f), size, Self::color(c), x, y).into_bytes();
        op.extend(encode(s));
        op.extend_from_slice(b") Tj ET\n");
        self.page().extend(op);
    }

    fn right(&mut self, f: Font, size: f64, x: f64, y: f64, c: Rgb, s: &str) {
        let w = text_width(f, s, size);
        self.text(f, size, x - w, y, c, s);
    }

    fn rect(&mut self, x: f64, y: f64, w: f64, h: f64, c: Rgb) {
        let op = format!("{} rg {:.2} {:.2} {:.2} {:.2} re f\n", Self::color(c), x, y, w, h);
        self.page().extend(op.into_bytes());
    }

    fn hline(&mut self, x1: f64, x2: f64, y: f64, c: Rgb, w: f64) {
        let op = format!("{} RG {:.2} w {:.2} {:.2} m {:.2} {:.2} l S\n", Self::color(c), w, x1, y, x2, y);
        self.page().extend(op.into_bytes());
    }

    fn label(&mut self, s: &str) {
        self.ensure(30.0);
        self.text(Font::Bold, 7.5, M, self.y, DIM, &s.to_uppercase());
        self.y -= 4.0;
        self.hline(M, W - M, self.y, RULE, 0.5);
        self.y -= 16.0;
    }

    fn paragraph(&mut self, f: Font, size: f64, c: Rgb, s: &str) {
        for line in wrap(f, size, W - 2.0 * M, s) {
            self.ensure(size * 1.5);
            self.text(f, size, M, self.y, c, &line);
            self.y -= size * 1.5;
        }
    }

    fn gauge(&mut self, x: f64, y: f64, w: f64, h: f64, share: f64, c: Rgb) {
        self.rect(x, y, w, h, (0.92, 0.91, 0.88));
        self.rect(x, y, w * share.clamp(0.0, 1.0), h, c);
    }
}

fn s_of<'a>(j: &'a Json, k: &str) -> &'a str {
    j.get(k).and_then(|v| v.as_str()).unwrap_or("")
}
fn f_of(j: &Json, k: &str) -> f64 {
    j.get(k).and_then(|v| v.as_f64()).unwrap_or(0.0)
}
fn pct(x: f64) -> String {
    if x > 0.0 && x < 0.01 {
        format!("{:.2}%", x * 100.0)
    } else {
        format!("{:.1}%", x * 100.0)
    }
}
fn btc(sats: f64) -> String {
    let n = sats.max(0.0) as u64;
    format!("{}.{:08}", n / 100_000_000, n % 100_000_000)
}

fn explain(verdict: &str) -> &'static str {
    match verdict {
        "pure" => "No exposure to the taint list was found within the traced history.",
        "trace" => "A small share of this value traces back to addresses on the taint list.",
        "tainted" => "A material share of this value traces back to addresses on the taint list, or the address itself is listed.",
        "inconclusive" => "The trace ended before the history could be fully resolved. The unexplored remainder is not a clean result.",
        "unassayed" => "No taint list was loaded, so nothing could be marked tainted. This is not a purity assessment.",
        "empty" => "There was nothing to assay: no unspent outputs were found.",
        _ => "",
    }
}

pub fn fingerprint(report: &Json) -> String {
    hex(&sha256(report.to_string().as_bytes()))
}

pub fn certificate(report: &Json) -> Result<Vec<u8>, String> {
    if report.get("verdict").and_then(|v| v.as_str()).is_none() {
        return Err("that is not an assay report".into());
    }
    let fp = fingerprint(report);
    let mut d = Doc::new();

    d.rect(0.0, H - 8.0, W, 8.0, GOLD);
    d.text(Font::Bold, 9.0, M, H - 40.0, GOLD, "PROVENANCE");
    d.right(Font::Sans, 8.0, W - M, H - 40.0, DIM, "HOUSE OF BITCOIN");
    d.text(Font::Serif, 30.0, M, H - 84.0, INK, "Assay Certificate");
    d.right(Font::Mono, 7.5, W - M, H - 72.0, DIM, &format!("No. {}", &fp[..16].to_uppercase()));
    d.hline(M, W - M, H - 100.0, RULE, 0.5);
    d.y = H - 124.0;

    let query = s_of(report, "query");
    let kind = s_of(report, "kind");
    d.text(Font::Bold, 7.5, M, d.y, DIM, "SUBJECT");
    d.text(Font::Sans, 8.5, M + 360.0, d.y, DIM, &format!("Type: {kind}"));
    d.y -= 14.0;
    for line in wrap(Font::Mono, 9.0, W - 2.0 * M, query) {
        d.text(Font::Mono, 9.0, M, d.y, INK, &line);
        d.y -= 12.5;
    }
    let when = report.get("generated_at").and_then(|v| v.as_str()).map(|s| s.to_string()).unwrap_or_else(|| crate::util::iso8601(now_secs()));
    d.text(Font::Sans, 8.5, M, d.y - 2.0, DIM, &format!("Assayed {when} UTC"));
    d.y -= 30.0;

    let verdict = s_of(report, "verdict");
    let vcolor = match verdict {
        "pure" => GOOD,
        "trace" => WARN,
        "tainted" => BAD,
        _ => DIM,
    };
    let top = d.y;
    d.rect(M, top - 74.0, W - 2.0 * M, 74.0, PAPER);
    d.rect(M, top - 74.0, 3.0, 74.0, vcolor);
    let word: String = {
        let mut c = verdict.chars();
        c.next().map(|f| f.to_uppercase().collect::<String>() + c.as_str()).unwrap_or_default()
    };
    d.text(Font::Serif, 30.0, M + 20.0, top - 38.0, vcolor, &word);
    let fineness = report.get("fineness").and_then(|v| v.as_f64());
    let total = f_of(report, "total_sats");
    match fineness {
        Some(f) => {
            d.right(Font::Serif, 26.0, W - M - 18.0, top - 34.0, INK, &format!("{} / 1000", f as u32));
            let karat = f_of(report, "karat");
            d.right(Font::Sans, 9.0, W - M - 18.0, top - 52.0, DIM, &format!("{karat:.1} karat · {} BTC", btc(total)));
        }
        None => {
            d.right(Font::Serif, 20.0, W - M - 18.0, top - 32.0, DIM, "not certified");
            d.right(Font::Sans, 9.0, W - M - 18.0, top - 52.0, DIM, &format!("{} BTC", btc(total)));
        }
    }
    d.y = top - 74.0 - 16.0;
    let share = fineness.map(|f| f / 1000.0).unwrap_or(0.0);
    d.gauge(M, d.y, W - 2.0 * M, 7.0, share, GOLD);
    for i in 1..10 {
        let x = M + (W - 2.0 * M) * i as f64 / 10.0;
        d.rect(x - 0.3, d.y, 0.6, 7.0, (1.0, 1.0, 1.0));
    }
    d.y -= 20.0;
    d.paragraph(Font::Sans, 9.5, INK, explain(verdict));
    d.y -= 8.0;

    if let Some(ex) = report.get("exposure") {
        d.label("Where the value comes from");
        let rows = [
            ("Tainted", f_of(ex, "tainted"), BAD),
            ("Unexplored", f_of(ex, "unexplored"), WARN),
            ("Proven back to coinbase", f_of(ex, "coinbase_proven"), GOOD),
        ];
        for (name, v, c) in rows {
            d.ensure(20.0);
            d.text(Font::Sans, 9.0, M, d.y, INK, name);
            d.gauge(M + 170.0, d.y - 1.5, 250.0, 6.0, v, c);
            d.right(Font::Sans, 9.0, W - M, d.y, INK, &pct(v));
            d.y -= 17.0;
        }
        d.y -= 6.0;
    }

    if let Some(hit) = report.get("direct_hit").filter(|h| !h.is_null()) {
        d.ensure(40.0);
        d.rect(M, d.y - 26.0, W - 2.0 * M, 34.0, (0.98, 0.93, 0.92));
        d.rect(M, d.y - 26.0, 3.0, 34.0, BAD);
        d.text(Font::Bold, 9.0, M + 14.0, d.y - 4.0, BAD, "THIS ADDRESS IS ON THE TAINT LIST");
        let lbl = hit.get("label").and_then(|v| v.as_str()).unwrap_or("no label");
        d.text(Font::Sans, 8.5, M + 14.0, d.y - 17.0, INK, &format!("{} · {}", s_of(hit, "category"), lbl));
        d.y -= 44.0;
    }

    if let Some(hits) = report.get("hits").and_then(|h| h.as_array()).filter(|h| !h.is_empty()) {
        d.label("Exposure found");
        d.text(Font::Bold, 7.0, M, d.y, DIM, "ADDRESS");
        d.text(Font::Bold, 7.0, M + 215.0, d.y, DIM, "CATEGORY");
        d.right(Font::Bold, 7.0, W - M - 70.0, d.y, DIM, "SHARE");
        d.right(Font::Bold, 7.0, W - M, d.y, DIM, "HOPS BACK");
        d.y -= 13.0;
        for h in hits.iter().take(25) {
            d.ensure(16.0);
            d.text(Font::Mono, 7.5, M, d.y, INK, &short_mid(s_of(h, "address"), 34));
            d.text(Font::Sans, 8.5, M + 215.0, d.y, BAD, s_of(h, "category"));
            d.right(Font::Sans, 8.5, W - M - 70.0, d.y, INK, &pct(f_of(h, "share")));
            d.right(Font::Sans, 8.5, W - M, d.y, INK, &format!("{}", f_of(h, "hops") as u32));
            d.y -= 14.0;
        }
        if hits.len() > 25 {
            d.text(Font::Sans, 8.0, M, d.y, DIM, &format!("and {} more in the JSON report", hits.len() - 25));
            d.y -= 14.0;
        }
        d.y -= 8.0;
    }

    if let Some(u) = report.get("utxos").and_then(|h| h.as_array()).filter(|h| !h.is_empty()) {
        d.label("Outputs assayed");
        d.text(Font::Bold, 7.0, M, d.y, DIM, "OUTPUT");
        d.right(Font::Bold, 7.0, M + 290.0, d.y, DIM, "VALUE (BTC)");
        d.text(Font::Bold, 7.0, M + 305.0, d.y, DIM, "AGE");
        d.right(Font::Bold, 7.0, W - M - 60.0, d.y, DIM, "TAINTED");
        d.right(Font::Bold, 7.0, W - M, d.y, DIM, "UNEXPLORED");
        d.y -= 13.0;
        for o in u.iter().take(30) {
            d.ensure(16.0);
            let r = format!("{}:{}", short(s_of(o, "txid")), f_of(o, "vout") as u32);
            d.text(Font::Mono, 7.5, M, d.y, INK, &r);
            d.right(Font::Sans, 8.5, M + 290.0, d.y, INK, &btc(f_of(o, "value_sats")));
            d.text(Font::Sans, 8.5, M + 305.0, d.y, DIM, o.get("age_band").and_then(|v| v.as_str()).unwrap_or("unknown"));
            d.right(Font::Sans, 8.5, W - M - 60.0, d.y, INK, &pct(f_of(o, "tainted")));
            d.right(Font::Sans, 8.5, W - M, d.y, INK, &pct(f_of(o, "unknown")));
            d.y -= 14.0;
        }
        if u.len() > 30 {
            d.text(Font::Sans, 8.0, M, d.y, DIM, &format!("and {} more in the JSON report", u.len() - 30));
            d.y -= 14.0;
        }
        d.y -= 8.0;
    }

    if let Some(w) = report.get("warnings").and_then(|h| h.as_array()).filter(|h| !h.is_empty()) {
        d.label("Notes");
        for n in w {
            if let Some(t) = n.as_str() {
                d.paragraph(Font::Sans, 9.0, INK, &format!("- {t}"));
            }
        }
        d.y -= 6.0;
    }

    d.label("Method and provenance of this document");
    d.paragraph(
        Font::Sans,
        8.5,
        DIM,
        "Haircut taint: each output inherits the value-weighted exposure of its inputs. An input held by an address on the taint list counts as fully exposed and ends that branch of the trace. A coinbase input is clean. Anything beyond the hop or transaction limit is reported as unexplored, never as clean. The result is a risk indicator, not proof of wrongdoing, and not legal advice.",
    );
    d.y -= 6.0;
    let mut meta: Vec<(String, String, bool)> = Vec::new();
    if let Some(s) = report.get("source") {
        meta.push(("Chain source".into(), s_of(s, "label").into(), false));
        meta.push(("Privacy".into(), s_of(s, "note").into(), false));
    }
    if let Some(t) = report.get("trace") {
        let b = if t.get("budget_exhausted").and_then(|v| v.as_bool()).unwrap_or(false) { " · budget reached" } else { "" };
        meta.push((
            "Trace".into(),
            format!("{} transactions · depth {} of {}{}", f_of(t, "txs_examined") as u64, f_of(t, "depth_reached") as u64, f_of(t, "depth_limit") as u64, b),
            false,
        ));
    }
    if let Some(l) = report.get("taint_list") {
        meta.push(("Taint list".into(), format!("{} addresses · generated {}", f_of(l, "count") as u64, s_of(l, "generated_at")), false));
        meta.push(("List Merkle root".into(), s_of(l, "merkle_root").into(), true));
    }
    for (k, v, mono) in meta {
        let (f, size) = if mono { (Font::Mono, 7.2) } else { (Font::Sans, 8.5) };
        let lines = wrap(f, size, W - 2.0 * M - 110.0, &v);
        d.ensure(14.0 * lines.len().max(1) as f64);
        d.text(Font::Bold, 8.0, M, d.y, INK, &k);
        for (i, l) in lines.iter().enumerate() {
            d.text(f, size, M + 110.0, d.y - 13.0 * i as f64, INK, l);
        }
        d.y -= 13.0 * lines.len().max(1) as f64 + 3.0;
    }

    Ok(assemble(d, &fp))
}

fn short_mid(s: &str, max: usize) -> String {
    let c: Vec<char> = s.chars().collect();
    if c.len() <= max {
        return s.to_string();
    }
    let keep = (max - 1) / 2;
    format!("{}…{}", c[..keep].iter().collect::<String>(), c[c.len() - keep..].iter().collect::<String>())
}

fn assemble(mut d: Doc, fp: &str) -> Vec<u8> {
    let total = d.pages.len();
    for i in 0..total {
        let mut t = Doc { pages: vec![Vec::new()], y: 0.0 };
        t.hline(M, W - M, 62.0, RULE, 0.5);
        t.text(Font::Bold, 6.5, M, 50.0, DIM, "DOCUMENT FINGERPRINT (SHA-256 OF THE REPORT DATA)");
        t.text(Font::Mono, 6.5, M, 41.0, INK, fp);
        t.text(Font::Sans, 6.5, M, 30.0, DIM, "House of Bitcoin · Provenance. A risk indicator based on the taint list named above; not proof of wrongdoing or legal advice.");
        t.right(Font::Sans, 7.5, W - M, 50.0, DIM, &format!("Page {} of {}", i + 1, total));
        let footer = t.pages.remove(0);
        d.pages[i].extend(footer);
    }

    let mut objs: Vec<Vec<u8>> = Vec::new();
    objs.push(b"<< /Type /Catalog /Pages 2 0 R >>".to_vec());
    let kids: Vec<String> = (0..total).map(|i| format!("{} 0 R", 7 + i * 2)).collect();
    objs.push(format!("<< /Type /Pages /Count {} /Kids [{}] >>", total, kids.join(" ")).into_bytes());
    for base in ["Helvetica", "Helvetica-Bold", "Courier", "Times-Roman"] {
        objs.push(format!("<< /Type /Font /Subtype /Type1 /BaseFont /{base} /Encoding /WinAnsiEncoding >>").into_bytes());
    }
    for (i, content) in d.pages.iter().enumerate() {
        let content_id = 8 + i * 2;
        objs.push(
            format!(
                "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {W:.2} {H:.2}] /Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R /F4 6 0 R >> >> /Contents {content_id} 0 R >>"
            )
            .into_bytes(),
        );
        let mut c = format!("<< /Length {} >>\nstream\n", content.len()).into_bytes();
        c.extend_from_slice(content);
        c.extend_from_slice(b"\nendstream");
        objs.push(c);
    }
    let stamp = {
        let t = crate::util::iso8601(now_secs());
        let digits: String = t.chars().filter(|c| c.is_ascii_digit()).collect();
        format!("D:{digits}Z")
    };
    let info_id = objs.len() + 1;
    objs.push(format!("<< /Title (Provenance Assay Certificate) /Producer (House of Bitcoin Provenance) /CreationDate ({stamp}) /Subject (SHA-256 {fp}) >>").into_bytes());

    let mut out = b"%PDF-1.4\n%\xE2\xE3\xCF\xD3\n".to_vec();
    let mut offsets = Vec::new();
    for (i, o) in objs.iter().enumerate() {
        offsets.push(out.len());
        out.extend_from_slice(format!("{} 0 obj\n", i + 1).as_bytes());
        out.extend_from_slice(o);
        out.extend_from_slice(b"\nendobj\n");
    }
    let xref = out.len();
    out.extend_from_slice(format!("xref\n0 {}\n0000000000 65535 f \n", objs.len() + 1).as_bytes());
    for o in offsets {
        out.extend_from_slice(format!("{o:010} 00000 n \n").as_bytes());
    }
    out.extend_from_slice(format!("trailer\n<< /Size {} /Root 1 0 R /Info {info_id} 0 R >>\nstartxref\n{xref}\n%%EOF\n", objs.len() + 1).as_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Json {
        Json::parse(
            r#"{"query":"bc1qexampleexampleexampleexampleexample0","kind":"address","verdict":"tainted","fineness":750,"karat":18.0,"total_sats":4000000000,
            "exposure":{"tainted":0.25,"unexplored":0.0,"assayed_clean":0.75,"coinbase_proven":0.75},"direct_hit":null,
            "hits":[{"address":"bc1qlistedlistedlistedlisted0000","category":"exploit","label":null,"hops":1,"share":0.25,"path":[]}],
            "utxos":[{"txid":"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc","vout":0,"value_sats":4000000000,"age_days":10,"age_band":"under a month","tainted":0.25,"unknown":0}],
            "trace":{"txs_examined":3,"depth_limit":12,"depth_reached":1,"budget":250,"budget_exhausted":false},
            "source":{"kind":"esplora","label":"Explorer (test)","locality":"remote","note":"Searches are visible to the host."},
            "taint_list":{"count":1,"merkle_root":"b29ac6a7502748ef912fa9b03f4aab180c5793904eafe1751ac662f01ee35ff4","generated_at":"2026-10-31T16:10:38Z"},
            "warnings":["Example note (with parentheses) and a backslash \\ character."]}"#,
        )
        .unwrap()
    }

    #[test]
    fn builds_a_well_formed_document() {
        let pdf = certificate(&sample()).unwrap();
        assert!(pdf.starts_with(b"%PDF-1.4"));
        assert!(pdf.ends_with(b"%%EOF\n"));
        let tail = String::from_utf8_lossy(&pdf[pdf.len() - 40..]).to_string();
        let off: usize = tail.lines().rev().nth(1).unwrap().parse().unwrap();
        assert!(pdf[off..].starts_with(b"xref"));
    }

    #[test]
    fn fingerprint_changes_with_the_data() {
        let a = sample();
        let mut b = a.clone();
        if let Json::Obj(v) = &mut b {
            for (k, val) in v.iter_mut() {
                if k == "verdict" {
                    *val = Json::s("pure");
                }
            }
        }
        assert_ne!(fingerprint(&a), fingerprint(&b));
        assert_eq!(fingerprint(&a), fingerprint(&sample()));
    }

    #[test]
    fn rejects_non_reports() {
        assert!(certificate(&Json::parse("{}").unwrap()).is_err());
    }

    #[test]
    fn escapes_parentheses_and_backslashes() {
        assert_eq!(encode("a(b)c\\"), b"a\\(b\\)c\\\\".to_vec());
    }
}
