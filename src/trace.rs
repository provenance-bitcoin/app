use crate::taint_list::{norm_addr, TaintEntry, TaintList};
use crate::json::{obj, Json};
use crate::model::*;
use crate::util::*;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Instant;

#[derive(Clone, Debug)]
pub struct Options {
    pub max_depth: u32,
    pub budget: usize,
    pub max_utxos: usize,
}

impl Default for Options {
    fn default() -> Self {
        Options { max_depth: 12, budget: 250, max_utxos: 25 }
    }
}

#[derive(Clone, Copy, Default, Debug)]
struct Exp {
    t: f64,
    u: f64,
}

#[derive(Clone, Debug)]
pub struct Hit {
    pub entry: TaintEntry,
    pub hops: u32,
    pub share: f64,
    pub path: Vec<String>,
}

#[derive(Debug, PartialEq)]
pub enum Query {
    Address(String),
    Tx(String),
    Outpoint(String, u32),
}

pub fn parse_query(q: &str) -> Result<Query, String> {
    let q = q.trim();
    if q.is_empty() {
        return Err("Enter an address, a transaction id, or txid:vout.".into());
    }
    if let Some((a, b)) = q.split_once(':') {
        if is_hex64(a) {
            let v: u32 = b.parse().map_err(|_| "The output index after ':' must be a number.".to_string())?;
            return Ok(Query::Outpoint(a.to_ascii_lowercase(), v));
        }
        return Err("Unrecognised format. Use an address, a 64-character txid, or txid:vout.".into());
    }
    if is_hex64(q) {
        return Ok(Query::Tx(q.to_ascii_lowercase()));
    }
    if valid_address(q) {
        return Ok(Query::Address(norm_addr(q)));
    }
    Err("That does not look like a bitcoin address, txid or outpoint.".into())
}

struct Ctx<'a> {
    src: &'a dyn ChainSource,
    taint_list: &'a TaintList,
    opts: &'a Options,
    cache: HashMap<String, Arc<Tx>>,
    fetches: usize,
    visits: usize,
    exhausted: bool,
    hits: HashMap<String, Hit>,
    depth_reached: u32,
    coinbase: f64,
    warnings: Vec<String>,
}

impl<'a> Ctx<'a> {
    fn warn(&mut self, m: String) {
        if self.warnings.len() < 5 && !self.warnings.contains(&m) {
            self.warnings.push(m);
        }
    }

    fn fetch(&mut self, txid: &str) -> Result<Arc<Tx>, String> {
        if let Some(t) = self.cache.get(txid) {
            return Ok(t.clone());
        }
        if self.fetches >= self.opts.budget {
            self.exhausted = true;
            return Err("budget".into());
        }
        self.fetches += 1;
        let tx = Arc::new(self.src.get_tx(txid)?);
        self.cache.insert(txid.to_string(), tx.clone());
        Ok(tx)
    }

    fn record_hit(&mut self, entry: &TaintEntry, hops: u32, share: f64, path: &[String]) {
        let h = self
            .hits
            .entry(entry.address.clone())
            .or_insert_with(|| Hit { entry: entry.clone(), hops, share: 0.0, path: path.to_vec() });
        h.share += share;
        if hops < h.hops {
            h.hops = hops;
            h.path = path.to_vec();
        }
    }

    fn walk(&mut self, txid: &str, depth: u32, weight: f64, path: &mut Vec<String>) -> Exp {
        let taint_list = self.taint_list;
        self.visits += 1;
        if self.visits > self.opts.budget * 30 + 1000 {
            self.exhausted = true;
            return Exp { t: 0.0, u: 1.0 };
        }
        let tx = match self.fetch(txid) {
            Ok(t) => t,
            Err(e) => {
                if e != "budget" {
                    self.warn(format!("Could not read transaction {}: {e}", short(txid)));
                }
                return Exp { t: 0.0, u: 1.0 };
            }
        };
        self.depth_reached = self.depth_reached.max(depth + 1);
        if tx.is_coinbase() {
            self.coinbase += weight;
            return Exp::default();
        }
        let total: u128 = tx.inputs.iter().map(|i| i.value as u128).sum();
        if total == 0 {
            return Exp { t: 0.0, u: 1.0 };
        }
        path.push(txid.to_string());
        let mut acc = Exp::default();
        for inp in tx.inputs.iter() {
            let w = inp.value as f64 / total as f64;
            if w == 0.0 {
                continue;
            }
            if let Some(entry) = inp.address.as_deref().and_then(|a| taint_list.lookup(a)) {
                acc.t += w;
                let hops = path.len() as u32;
                self.record_hit(entry, hops, weight * w, path);
                continue;
            }
            if depth + 1 >= self.opts.max_depth {
                acc.u += w;
                continue;
            }
            let e = self.walk(&inp.prev_txid, depth + 1, weight * w, path);
            acc.t += w * e.t;
            acc.u += w * e.u;
        }
        path.pop();
        acc
    }
}

#[derive(Clone, Debug)]
pub struct UtxoRow {
    pub txid: String,
    pub vout: u32,
    pub value: u64,
    pub age_days: Option<u64>,
    pub tainted: f64,
    pub unknown: f64,
}

#[derive(Clone, Debug)]
pub struct Report {
    pub query: String,
    pub kind: &'static str,
    pub source_kind: &'static str,
    pub source_label: String,
    pub locality: Locality,
    pub list_count: usize,
    pub list_root: String,
    pub list_generated: String,
    pub total_sats: u64,
    pub tainted: f64,
    pub unknown: f64,
    pub coinbase_share: f64,
    pub verdict: &'static str,
    pub direct: Option<TaintEntry>,
    pub hits: Vec<Hit>,
    pub utxos: Vec<UtxoRow>,
    pub txs_examined: usize,
    pub depth_limit: u32,
    pub depth_reached: u32,
    pub budget: usize,
    pub budget_exhausted: bool,
    pub warnings: Vec<String>,
    pub elapsed_ms: u128,
    pub generated_at: String,
}

pub fn age_band(days: u64) -> &'static str {
    match days {
        0 => "under a day",
        1..=6 => "under a week",
        7..=29 => "under a month",
        30..=89 => "1–3 months",
        90..=179 => "3–6 months",
        180..=364 => "6–12 months",
        365..=729 => "1–2 years",
        730..=1824 => "2–5 years",
        _ => "5+ years",
    }
}

fn verdict_for(list_empty: bool, total: u64, tainted: f64, unknown: f64, direct: bool) -> &'static str {
    if list_empty {
        "unassayed"
    } else if direct || tainted >= 0.10 {
        "tainted"
    } else if tainted > 0.0 {
        "trace"
    } else if total == 0 {
        "empty"
    } else if unknown > 0.05 {
        "inconclusive"
    } else {
        "pure"
    }
}

pub fn assay(src: &dyn ChainSource, taint_list: &TaintList, opts: &Options, query: &str) -> Result<Report, String> {
    let started = Instant::now();
    let q = parse_query(query)?;
    let info = src.info();
    let mut ctx = Ctx {
        src,
        taint_list,
        opts,
        cache: HashMap::new(),
        fetches: 0,
        visits: 0,
        exhausted: false,
        hits: HashMap::new(),
        depth_reached: 0,
        coinbase: 0.0,
        warnings: Vec::new(),
    };
    let mut warnings: Vec<String> = Vec::new();
    let mut rows: Vec<UtxoRow> = Vec::new();
    let mut agg = Exp::default();
    let total: u64;
    let mut direct: Option<TaintEntry> = None;
    let (kind, shown) = match &q {
        Query::Address(a) => ("address", a.clone()),
        Query::Tx(t) => ("transaction", t.clone()),
        Query::Outpoint(t, v) => ("outpoint", format!("{t}:{v}")),
    };

    match q {
        Query::Address(a) => {
            direct = taint_list.lookup(&a).cloned();
            let mut utxos = src.address_utxos(&a)?;
            utxos.sort_by(|x, y| y.value.cmp(&x.value));
            if utxos.len() > opts.max_utxos {
                warnings.push(format!(
                    "This address holds {} outputs; the largest {} were assayed.",
                    utxos.len(),
                    opts.max_utxos
                ));
                utxos.truncate(opts.max_utxos);
            }
            let tip = src.tip_height().ok();
            total = utxos.iter().map(|u| u.value).sum();
            for u in utxos {
                let w = if total > 0 { u.value as f64 / total as f64 } else { 0.0 };
                let e = ctx.walk(&u.txid, 0, w, &mut Vec::new());
                agg.t += w * e.t;
                agg.u += w * e.u;
                rows.push(UtxoRow {
                    age_days: match (tip, u.height) {
                        (Some(t), Some(h)) if t >= h => Some((t - h) / 144),
                        _ => None,
                    },
                    txid: u.txid,
                    vout: u.vout,
                    value: u.value,
                    tainted: e.t,
                    unknown: e.u,
                });
            }
            if rows.is_empty() && direct.is_none() {
                warnings.push("No unspent outputs found for this address. Query a transaction id or txid:vout to assay a spent output.".into());
            }
        }
        Query::Tx(txid) => {
            let tx = ctx.fetch(&txid).map_err(|e| format!("Transaction not found: {e}"))?;
            total = tx.outputs.iter().map(|o| o.value).sum();
            let e = ctx.walk(&txid, 0, 1.0, &mut Vec::new());
            agg = e;
        }
        Query::Outpoint(txid, vout) => {
            let tx = ctx.fetch(&txid).map_err(|e| format!("Transaction not found: {e}"))?;
            let out = tx.outputs.get(vout as usize).ok_or("That transaction has no such output index.")?;
            total = out.value;
            direct = out.address.as_deref().and_then(|a| taint_list.lookup(a)).cloned();
            agg = ctx.walk(&txid, 0, 1.0, &mut Vec::new());
        }
    }

    if direct.is_some() {

        agg = Exp { t: 1.0, u: 0.0 };
        ctx.coinbase = 0.0;
        for row in rows.iter_mut() {
            row.tainted = 1.0;
            row.unknown = 0.0;
        }
    }
    if ctx.exhausted {
        warnings.push(format!(
            "Fetch budget of {} transactions was reached. Raise --budget (or the budget in the request) for a deeper assay.",
            opts.budget
        ));
    }
    warnings.extend(ctx.warnings.clone());
    if taint_list.is_empty() {
        warnings.push("No taint list is loaded, so nothing can be marked tainted. This result is not a purity assessment.".into());
    }
    let mut hits: Vec<Hit> = ctx.hits.values().cloned().collect();
    hits.sort_by(|a, b| b.share.partial_cmp(&a.share).unwrap_or(std::cmp::Ordering::Equal).then(a.hops.cmp(&b.hops)));

    let tainted = agg.t.clamp(0.0, 1.0);
    let unknown = agg.u.clamp(0.0, 1.0 - tainted);
    Ok(Report {
        query: shown,
        kind,
        source_kind: info.kind,
        source_label: info.label,
        locality: info.locality,
        list_count: taint_list.len(),
        list_root: taint_list.merkle_root.clone(),
        list_generated: taint_list.generated_at.clone(),
        total_sats: total,
        tainted,
        unknown,
        coinbase_share: ctx.coinbase.clamp(0.0, 1.0),
        verdict: verdict_for(taint_list.is_empty(), total, tainted, unknown, direct.is_some()),
        direct,
        hits,
        utxos: rows,
        txs_examined: ctx.fetches,
        depth_limit: opts.max_depth,
        depth_reached: ctx.depth_reached,
        budget: opts.budget,
        budget_exhausted: ctx.exhausted,
        warnings,
        elapsed_ms: started.elapsed().as_millis(),
        generated_at: iso8601(now_secs()),
    })
}

impl Report {

    pub fn fineness(&self) -> Option<u32> {
        match self.verdict {
            "pure" | "trace" | "tainted" => Some(((1.0 - self.tainted) * 1000.0).round().clamp(0.0, 1000.0) as u32),
            _ => None,
        }
    }
    pub fn karat(&self) -> Option<f64> {
        self.fineness().map(|f| (f as f64 * 24.0 / 1000.0 * 10.0).round() / 10.0)
    }

    pub fn to_json(&self) -> Json {
        let entry = |e: &TaintEntry| {
            obj(vec![
                ("address", Json::s(&e.address)),
                ("category", Json::s(&e.category)),
                ("label", Json::opt_s(&e.label)),
                ("source", Json::opt_s(&e.source)),
            ])
        };
        let hits = self
            .hits
            .iter()
            .map(|h| {
                obj(vec![
                    ("address", Json::s(&h.entry.address)),
                    ("category", Json::s(&h.entry.category)),
                    ("label", Json::opt_s(&h.entry.label)),
                    ("source", Json::opt_s(&h.entry.source)),
                    ("hops", Json::n(h.hops as f64)),
                    ("share", Json::n(h.share)),
                    ("path", Json::Arr(h.path.iter().map(|p| Json::s(p)).collect())),
                ])
            })
            .collect();
        let utxos = self
            .utxos
            .iter()
            .map(|u| {
                obj(vec![
                    ("txid", Json::s(&u.txid)),
                    ("vout", Json::n(u.vout as f64)),
                    ("value_sats", Json::n(u.value as f64)),
                    ("age_days", u.age_days.map(|d| Json::n(d as f64)).unwrap_or(Json::Null)),
                    ("age_band", u.age_days.map(|d| Json::s(age_band(d))).unwrap_or(Json::Null)),
                    ("tainted", Json::n(u.tainted)),
                    ("unknown", Json::n(u.unknown)),
                ])
            })
            .collect();
        obj(vec![
            ("query", Json::s(&self.query)),
            ("kind", Json::s(self.kind)),
            ("verdict", Json::s(self.verdict)),
            ("fineness", self.fineness().map(|f| Json::n(f as f64)).unwrap_or(Json::Null)),
            ("karat", self.karat().map(Json::n).unwrap_or(Json::Null)),
            ("total_sats", Json::n(self.total_sats as f64)),
            (
                "exposure",
                obj(vec![
                    ("tainted", Json::n(self.tainted)),
                    ("unexplored", Json::n(self.unknown)),
                    ("assayed_clean", Json::n((1.0 - self.tainted - self.unknown).max(0.0))),
                    ("coinbase_proven", Json::n(self.coinbase_share)),
                ]),
            ),
            ("direct_hit", self.direct.as_ref().map(entry).unwrap_or(Json::Null)),
            ("hits", Json::Arr(hits)),
            ("utxos", Json::Arr(utxos)),
            (
                "trace",
                obj(vec![
                    ("txs_examined", Json::n(self.txs_examined as f64)),
                    ("depth_limit", Json::n(self.depth_limit as f64)),
                    ("depth_reached", Json::n(self.depth_reached as f64)),
                    ("budget", Json::n(self.budget as f64)),
                    ("budget_exhausted", Json::Bool(self.budget_exhausted)),
                ]),
            ),
            (
                "source",
                obj(vec![
                    ("kind", Json::s(self.source_kind)),
                    ("label", Json::s(&self.source_label)),
                    ("locality", Json::s(self.locality.code())),
                    ("note", Json::Str(self.locality.note())),
                ]),
            ),
            (
                "taint_list",
                obj(vec![
                    ("count", Json::n(self.list_count as f64)),
                    ("merkle_root", Json::s(&self.list_root)),
                    ("generated_at", Json::s(&self.list_generated)),
                ]),
            ),
            ("warnings", Json::Arr(self.warnings.iter().map(|w| Json::s(w)).collect())),
            ("elapsed_ms", Json::n(self.elapsed_ms as f64)),
            ("generated_at", Json::s(&self.generated_at)),
            ("tool", Json::s("hob-provenance 0.1.0")),
        ])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixtures::Fixture;

    fn run(addr: &str, depth: u32) -> Report {
        let opts = Options { max_depth: depth, ..Options::default() };
        assay(&Fixture::new(), &Fixture::taint_list(), &opts, addr).unwrap()
    }

    #[test]
    fn pure_lineage_reaches_coinbase() {
        let r = run("fxpurevault", 12);
        assert_eq!(r.verdict, "pure");
        assert_eq!(r.tainted, 0.0);
        assert!((r.coinbase_share - 1.0).abs() < 1e-9);
        assert_eq!(r.fineness(), Some(1000));
        assert_eq!(r.karat(), Some(24.0));
    }

    #[test]
    fn alloyed_is_about_thirty_percent() {
        let r = run("fxalloyedvault", 12);
        assert_eq!(r.verdict, "tainted");
        assert!((r.tainted - 0.30).abs() < 0.001, "got {}", r.tainted);
        assert_eq!(r.hits.len(), 1);
        assert_eq!(r.hits[0].entry.address, "fxexchangehack01");
        assert_eq!(r.hits[0].hops, 2);
        assert!((r.hits[0].share - r.tainted).abs() < 1e-9);

        assert!((r.coinbase_share - (1.0 - r.tainted)).abs() < 1e-9);
    }

    #[test]
    fn trace_exposure_is_small_but_reported() {
        let r = run("fxtracevault", 12);
        assert_eq!(r.verdict, "trace");
        assert!(r.tainted > 0.03 && r.tainted < 0.05, "got {}", r.tainted);
        assert_eq!(r.hits[0].entry.category, "darknet");
        assert_eq!(r.hits[0].hops, 3);
    }

    #[test]
    fn deep_chain_is_inconclusive_not_clean() {
        let shallow = run("fxunwoundvault", 12);
        assert_eq!(shallow.verdict, "inconclusive");
        assert!(shallow.unknown > 0.99);
        assert_eq!(shallow.coinbase_share, 0.0);
        assert_eq!(shallow.fineness(), None, "an inconclusive assay must not report a fineness");
        assert_eq!(shallow.karat(), None);
        let deep = run("fxunwoundvault", 24);
        assert_eq!(deep.verdict, "pure");
        assert!((deep.coinbase_share - 1.0).abs() < 1e-9);
    }

    #[test]
    fn listed_address_itself_is_a_direct_hit() {
        let r = run("fxsanctioned03", 12);
        assert_eq!(r.verdict, "tainted");
        assert!(r.direct.is_some());
        assert_eq!(r.fineness(), Some(0));
        assert_eq!(r.coinbase_share, 0.0, "a listed address cannot also be proven clean");
        assert!(r.utxos.iter().all(|u| u.tainted == 1.0), "output rows must agree with the headline");
    }

    #[test]
    fn empty_taint_list_never_certifies() {
        let r = assay(&Fixture::new(), &TaintList::empty(), &Options::default(), "fxpurevault").unwrap();
        assert_eq!(r.verdict, "unassayed");
        assert!(r.warnings.iter().any(|w| w.contains("No taint list")));
    }

    #[test]
    fn budget_exhaustion_is_reported_as_unknown() {
        let opts = Options { budget: 3, max_depth: 30, ..Options::default() };
        let r = assay(&Fixture::new(), &Fixture::taint_list(), &opts, "fxunwoundvault").unwrap();
        assert!(r.budget_exhausted);
        assert_eq!(r.verdict, "inconclusive");
    }

    #[test]
    fn unfunded_address_says_so() {
        let r = run("fxnobodyhere", 12);
        assert_eq!(r.verdict, "empty");
        assert!(r.warnings.iter().any(|w| w.contains("No unspent outputs")));
    }

    #[test]
    fn query_parsing() {
        assert_eq!(parse_query(&format!("{}:3", "ab".repeat(32))).unwrap(), Query::Outpoint("ab".repeat(32), 3));
        assert_eq!(parse_query(&"AB".repeat(32)).unwrap(), Query::Tx("ab".repeat(32)));
        assert!(matches!(parse_query("bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq"), Ok(Query::Address(_))));
        assert!(parse_query("").is_err());
        assert!(parse_query("not valid!").is_err());
        assert!(parse_query("zz:1").is_err());
    }

    #[test]
    fn report_json_is_valid() {
        let r = run("fxalloyedvault", 12);
        let parsed = Json::parse(&r.to_json().to_string()).unwrap();
        assert_eq!(parsed.get("verdict").unwrap().as_str(), Some("tainted"));
        assert_eq!(parsed.get("fineness").unwrap().as_u64(), Some(700));
        let none = run("fxunwoundvault", 12).to_json();
        assert!(none.get("fineness").unwrap().is_null());
    }

    #[test]
    fn age_bands() {
        assert_eq!(age_band(0), "under a day");
        assert_eq!(age_band(400), "1–2 years");
        assert_eq!(age_band(4000), "5+ years");
    }
}
