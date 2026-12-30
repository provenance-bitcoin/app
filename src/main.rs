use hob_provenance::api::{default_dir, DEFAULT_NODE_URL};
use hob_provenance::{esplora, http, model, rpc, server, sync, taint_list, trace, util};

use model::ChainSource;
use std::collections::HashMap;
use taint_list::{import_text, TaintList};
use trace::{age_band, assay, Options, Report};
use util::short;

const HELP: &str = "\
HOUSE OF BITCOIN · PROVENANCE

USAGE
  hob check  <address|txid|txid:vout> [options]     assay from the terminal
  hob sync   --from <url> [--token T] [--pin-root HEX] [--out FILE]
  hob taint  import <file.csv> [--out FILE] [--tier free|premium] [--publisher NAME]
  hob taint  info [--taint-list FILE]
  hob serve  [options]                              run the cloud API (never logs queries)

CHAIN SOURCE
  --rpc-url URL          Bitcoin Core, e.g. http://127.0.0.1:8332 (private)
  --rpc-cookie PATH      path to the node's .cookie (or HOB_RPC_USER / HOB_RPC_PASS)
  --esplora-url URL      Esplora API (default https://node.houseofbitcoin.org)
  --throttle-ms N        delay between explorer requests (default 150 for remote hosts)

TAINT LIST
  --taint-list FILE      bundle file (default: ~/.hob/taint-list.json)

TRACE
  --depth N              hops back to follow (default 12)
  --budget N             max transactions fetched per assay (default 250)
  --json                 machine-readable output

SERVER
  --bind ADDR            default 127.0.0.1:8787
  --allow-origin URL     website origin allowed to call the API from a browser
  HOB_PREMIUM_TOKEN (16+ characters) unlocks labels and sources; the free tier is public
  HOB_FREE_TOKEN (optional) gates the free tier too
";

struct Args {
    cmd: Vec<String>,
    opt: HashMap<String, String>,
    flag: Vec<String>,
}

fn parse_args() -> Result<Args, String> {
    let mut cmd = Vec::new();
    let mut opt = HashMap::new();
    let mut flag = Vec::new();
    let mut it = std::env::args().skip(1);
    while let Some(a) = it.next() {
        if let Some(name) = a.strip_prefix("--") {
            if matches!(name, "json" | "help") {
                flag.push(name.to_string());
            } else {
                let v = it.next().ok_or(format!("--{name} needs a value"))?;
                opt.insert(name.to_string(), v);
            }
        } else if a == "-h" {
            flag.push("help".into());
        } else {
            cmd.push(a);
        }
    }
    Ok(Args { cmd, opt, flag })
}

impl Args {
    fn get(&self, k: &str) -> Option<&str> {
        self.opt.get(k).map(|s| s.as_str())
    }
    fn has(&self, k: &str) -> bool {
        self.flag.iter().any(|f| f == k)
    }
    fn num<T: std::str::FromStr>(&self, k: &str, default: T) -> Result<T, String> {
        match self.get(k) {
            Some(v) => v.parse().map_err(|_| format!("--{k} must be a number")),
            None => Ok(default),
        }
    }
}

fn default_list_path() -> String {
    default_dir().join("taint-list.json").to_string_lossy().into_owned()
}

fn build_source(a: &Args) -> Result<Box<dyn ChainSource>, String> {
    if let Some(url) = a.get("rpc-url") {
        return Ok(Box::new(rpc::CoreRpc::new(url, a.get("rpc-cookie"))?));
    }
    let url = a.get("esplora-url").unwrap_or(DEFAULT_NODE_URL);
    let remote = matches!(model::Locality::from_host(&http::parse_url(url)?.host), model::Locality::Remote(_));
    let throttle = a.num("throttle-ms", if remote { 150u64 } else { 0 })?;
    Ok(Box::new(esplora::Esplora::new(url, throttle)?))
}

fn load_list(a: &Args) -> Result<(TaintList, String), String> {
    let p = a.get("taint-list").map(|s| s.to_string()).unwrap_or_else(default_list_path);
    if std::path::Path::new(&p).exists() {
        return Ok((TaintList::load(&p)?, p));
    }
    eprintln!("warning: no taint list at {p}. Run `hob sync` or `hob taint import` first; until then nothing can be marked tainted.");
    Ok((TaintList::empty(), p))
}

fn options(a: &Args) -> Result<Options, String> {
    let d = Options::default();
    Ok(Options { max_depth: a.num("depth", d.max_depth)?.clamp(1, 64), budget: a.num("budget", d.budget)?.clamp(10, 5000), max_utxos: d.max_utxos })
}

fn fmt_btc(sats: u64) -> String {
    format!("{}.{:08}", sats / 100_000_000, sats % 100_000_000)
}

fn print_report(r: &Report) {
    let rule = "─".repeat(64);
    println!("{rule}\n  PROVENANCE ASSAY · {}\n{rule}", r.verdict.to_uppercase());
    println!("  subject     {} ({})", short(&r.query), r.kind);
    println!("  holding     {} BTC", fmt_btc(r.total_sats));
    match (r.fineness(), r.karat()) {
        (Some(f), Some(k)) => println!("  fineness    {f} / 1000  ·  {k:.1} karat"),
        _ => println!("  fineness    not certified ({})", r.verdict),
    }
    println!("  tainted     {:.2}%   unexplored {:.2}%   proven to coinbase {:.2}%", r.tainted * 100.0, r.unknown * 100.0, r.coinbase_share * 100.0);
    if let Some(d) = &r.direct {
        println!("  DIRECT HIT  this address is on the taint list: {} ({})", d.category, d.label.as_deref().unwrap_or("no label"));
    }
    for h in &r.hits {
        println!("  exposure    {} · {} · {:.2}% of value · {} hop(s) back", short(&h.entry.address), h.entry.category, h.share * 100.0, h.hops);
    }
    for u in &r.utxos {
        println!("  output      {}:{}  {} BTC  age {}  tainted {:.1}%", short(&u.txid), u.vout, fmt_btc(u.value), u.age_days.map(age_band).unwrap_or("unknown"), u.tainted * 100.0);
    }
    for w in &r.warnings {
        println!("  note        {w}");
    }
    println!("{rule}");
    println!("  source      {} [{}]\n  privacy     {}", r.source_label, r.locality.code(), r.locality.note());
    println!("  taint list  {} addresses · root {:.16}…", r.list_count, r.list_root);
    println!("  trace       {} txs · depth {}/{} · {} ms", r.txs_examined, r.depth_reached, r.depth_limit, r.elapsed_ms);
    println!("{rule}");
}

fn ensure_parent(path: &str) -> Result<(), String> {
    if let Some(dir) = std::path::Path::new(path).parent() {
        std::fs::create_dir_all(dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    }
    Ok(())
}

fn run() -> Result<(), String> {
    let a = parse_args()?;
    if a.has("help") || a.cmd.is_empty() {
        print!("{HELP}");
        return Ok(());
    }
    match a.cmd[0].as_str() {
        "serve" => {
            let source = build_source(&a)?;
            let (list, path) = load_list(&a)?;
            let cfg = server::Config {
                bind: a.get("bind").unwrap_or("127.0.0.1:8787").to_string(),
                opts: options(&a)?,
                taint_path: Some(path),
                allow_origin: a.get("allow-origin").map(|s| s.to_string()),
                free_token: std::env::var("HOB_FREE_TOKEN").ok().filter(|t| t.len() >= 16),
                premium_token: std::env::var("HOB_PREMIUM_TOKEN").ok().filter(|t| t.len() >= 16),
            };
            server::serve(cfg, source, list)
        }
        "check" => {
            let q = a.cmd.get(1).ok_or("usage: hob check <address|txid|txid:vout>")?;
            let source = build_source(&a)?;
            let (list, _) = load_list(&a)?;
            let r = assay(source.as_ref(), &list, &options(&a)?, q)?;
            if a.has("json") {
                println!("{}", r.to_json());
            } else {
                print_report(&r);
            }
            Ok(())
        }
        "sync" => {
            let from = a.get("from").ok_or("--from <url> is required")?;
            let token = a.get("token").map(|s| s.to_string()).or_else(|| std::env::var("HOB_TOKEN").ok());
            let set = sync::fetch_bundle(from, token.as_deref())?;
            if let Some(pin) = a.get("pin-root") {
                if !pin.eq_ignore_ascii_case(&set.merkle_root) {
                    return Err(format!("pinned root mismatch: expected {pin:.16}… but the bundle hashes to {:.16}…. Not saved.", set.merkle_root));
                }
            }
            let out = a.get("out").map(|s| s.to_string()).unwrap_or_else(default_list_path);
            ensure_parent(&out)?;
            set.save(&out)?;
            println!("saved {} addresses ({} tier) to {out}\nmerkle root {}", set.len(), set.tier, set.merkle_root);
            Ok(())
        }
        "taint" => match a.cmd.get(1).map(|s| s.as_str()) {
            Some("import") => {
                let file = a.cmd.get(2).ok_or("usage: hob taint import <file.csv>")?;
                let text = std::fs::read_to_string(file).map_err(|e| format!("cannot read {file}: {e}"))?;
                let (entries, skipped) = import_text(&text, file);
                let set = TaintList::from_entries(entries, util::now_secs(), a.get("tier").unwrap_or("premium"), a.get("publisher").unwrap_or("local"));
                let out = a.get("out").map(|s| s.to_string()).unwrap_or_else(default_list_path);
                ensure_parent(&out)?;
                set.save(&out)?;
                println!("imported {} addresses ({skipped} invalid lines skipped) → {out}\nmerkle root {}", set.len(), set.merkle_root);
                Ok(())
            }
            Some("info") => {
                let p = a.get("taint-list").map(|s| s.to_string()).unwrap_or_else(default_list_path);
                let s = TaintList::load(&p)?;
                println!("{p}\n  addresses  {}\n  tier       {}\n  publisher  {}\n  generated  {}\n  root       {}", s.len(), s.tier, s.publisher, s.generated_at, s.merkle_root);
                Ok(())
            }
            _ => Err("usage: hob taint import <file> | hob taint info".into()),
        },
        other => Err(format!("unknown command '{other}'. Run `hob --help`.")),
    }
}

fn main() {
    if let Err(e) = run() {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}
