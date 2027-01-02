use crate::connect::{self, Kind};
use crate::snapshot;
use crate::taint_list::{import_text, TaintEntry, TaintList};
use crate::json::{obj, Json};
use crate::model::ChainSource;
use crate::trace::{assay, Options};
use crate::util::{iso8601, is_hex64, now_secs, valid_address};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

pub const DEFAULT_NODE_URL: &str = "https://node.houseofbitcoin.org";
pub const DEFAULT_TAINT_URL: &str = "https://api.houseofbitcoin.com";

pub struct Api {
    dir: PathBuf,
    source: Mutex<Option<Arc<dyn ChainSource>>>,
    taint_list: Mutex<Arc<TaintList>>,
    files: Mutex<()>,
}

fn num(v: u64) -> Json {
    Json::Num(v as f64)
}
fn opt_num(v: Option<u64>) -> Json {
    v.map(num).unwrap_or(Json::Null)
}
fn arg<'a>(a: &'a Json, k: &str) -> &'a str {
    a.get(k).and_then(|v| v.as_str()).unwrap_or("")
}

pub fn default_dir() -> PathBuf {
    if let Ok(d) = std::env::var("HOB_DIR") {
        return PathBuf::from(d);
    }
    let home = std::env::var("HOME").or_else(|_| std::env::var("USERPROFILE")).unwrap_or_else(|_| ".".into());
    Path::new(&home).join(".hob")
}

fn write_atomic(path: &Path, data: &[u8], private: bool) -> Result<(), String> {
    if let Some(d) = path.parent() {
        std::fs::create_dir_all(d).map_err(|e| format!("cannot create {}: {e}", d.display()))?;
    }
    let tmp = path.with_extension("tmp");
    {
        use std::io::Write;
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        if private {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        #[cfg(not(unix))]
        let _ = private;
        let mut f = opts.open(&tmp).map_err(|e| format!("cannot write {}: {e}", tmp.display()))?;
        f.write_all(data).map_err(|e| e.to_string())?;
        f.sync_all().ok();
    }
    std::fs::rename(&tmp, path).map_err(|e| format!("cannot save {}: {e}", path.display()))
}

fn taint_json(e: Option<&TaintEntry>) -> Json {
    match e {
        None => Json::Null,
        Some(e) => obj(vec![("category", Json::s(&e.category)), ("label", Json::opt_s(&e.label)), ("source", Json::opt_s(&e.source))]),
    }
}

fn valid_label_key(k: &str) -> bool {
    if let Some(t) = k.strip_prefix("tx:") {
        return is_hex64(t);
    }
    if let Some(r) = k.strip_prefix("output:") {
        return match r.split_once(':') {
            Some((t, v)) => is_hex64(t) && !v.is_empty() && v.len() <= 6 && v.bytes().all(|c| c.is_ascii_digit()),
            None => false,
        };
    }
    if let Some(a) = k.strip_prefix("addr:") {
        return valid_address(a);
    }
    false
}

fn default_list_url() -> &'static str {
    snapshot::public_snapshot_url()
}

fn unbase64(s: &str) -> Result<Vec<u8>, String> {
    let (mut out, mut acc, mut bits) = (Vec::with_capacity(s.len() / 4 * 3), 0u32, 0u8);
    for c in s.bytes().take_while(|&c| c != b'=') {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return Err("file data is not valid".into()),
        };
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Ok(out)
}

fn default_settings() -> Vec<(String, Json)> {
    vec![
        ("kind".into(), Json::s("explorer")),
        ("rpc_url".into(), Json::s("http://127.0.0.1:8332")),
        ("cookie".into(), Json::s("")),
        ("esplora_url".into(), Json::s(DEFAULT_NODE_URL)),
        ("taint_url".into(), Json::s(default_list_url())),
        ("taint_token".into(), Json::s("")),
        ("pin_root".into(), Json::s("")),
        ("auto_sync".into(), Json::Bool(true)),
        ("theme".into(), Json::s("system")),
        ("depth".into(), Json::n(12.0)),
        ("budget".into(), Json::n(250.0)),
    ]
}

fn checked_save_path(p: &str, allowed: &[&str]) -> Result<PathBuf, String> {
    let path = PathBuf::from(p);
    if !path.is_absolute() {
        return Err("choose a location to save to".into());
    }
    let ext = path.extension().and_then(|e| e.to_str()).map(|e| e.to_ascii_lowercase()).unwrap_or_default();
    if !allowed.contains(&ext.as_str()) {
        return Err(format!("the file must end in .{}", allowed.join(" or .")));
    }
    if path.is_dir() {
        return Err("that is a folder, not a file".into());
    }
    Ok(path)
}

impl Api {
    pub fn new(dir: PathBuf) -> Api {
        let taint_list = TaintList::load(&dir.join("taint-list.json").to_string_lossy()).unwrap_or_else(|_| TaintList::empty());
        Api { dir, source: Mutex::new(None), taint_list: Mutex::new(Arc::new(taint_list)), files: Mutex::new(()) }
    }

    fn src(&self) -> Result<Arc<dyn ChainSource>, String> {
        self.source.lock().unwrap().clone().ok_or_else(|| "Not connected. Open Node and connect to a Bitcoin Core node or an explorer.".to_string())
    }
    fn list_now(&self) -> Arc<TaintList> {
        self.taint_list.lock().unwrap().clone()
    }

    pub fn call(&self, cmd: &str, a: &Json) -> Result<Json, String> {
        match cmd {
            "settings_load" => {
                let _g = self.files.lock().unwrap();
                let file = std::fs::read_to_string(self.dir.join("app.json"));
                let mut base = default_settings();
                let existed = file.is_ok();
                let mut migrated_list_url = false;
                if let Ok(Json::Obj(saved)) = Json::parse(&file.unwrap_or_default()) {
                    for (k, mut v) in saved {
                        if k == "taint_url" && (v.as_str() == Some(DEFAULT_TAINT_URL) || v.as_str().is_some_and(|u| {
                            u.contains(".supabase.co/storage/v1/object/public/")
                                || u.contains("cdn.houseofbitcoin.com/sanctions")
                                || u.contains("houseofbitcoin.com/api/sanctions/snapshot")
                        })) {
                            v = Json::s(default_list_url());
                            migrated_list_url = true;
                        }
                        match base.iter_mut().find(|(bk, _)| *bk == k) {
                            Some(slot) => slot.1 = v,
                            None => base.push((k, v)),
                        }
                    }
                }
                // Persist the migration so the old Supabase/CDN URL is removed from local settings,
                // not just hidden in the settings form for this session.
                if migrated_list_url {
                    write_atomic(&self.dir.join("app.json"), Json::Obj(base.clone()).to_string().as_bytes(), true)?;
                }
                base.push(("first_run".into(), Json::Bool(!existed)));
                Ok(Json::Obj(base))
            }
            "settings_defaults" => Ok(Json::Obj(default_settings())),
            "settings_save" => {
                let s = a.get("settings").ok_or("no settings")?;
                if !matches!(s, Json::Obj(_)) {
                    return Err("settings must be an object".into());
                }
                let text = s.to_string();
                if text.len() > 16 * 1024 {
                    return Err("settings too large".into());
                }
                let _g = self.files.lock().unwrap();
                write_atomic(&self.dir.join("app.json"), text.as_bytes(), true)?;
                Ok(Json::Bool(true))
            }
            "connect" => {
                let kind = match arg(a, "kind") {
                    "core" => Kind::Core,
                    "explorer" => Kind::Explorer,
                    other => return Err(format!("unknown connection type '{other}'")),
                };
                let src = connect::build(kind, arg(a, "rpc_url"), arg(a, "cookie"), arg(a, "esplora_url"))?;
                let tip = src.tip_height().map_err(|e| format!("could not reach the node: {e}"))?;
                let info = src.info();
                *self.source.lock().unwrap() = Some(Arc::from(src));
                Ok(obj(vec![
                    ("label", Json::s(&info.label)),
                    ("locality", Json::s(info.locality.code())),
                    ("note", Json::s(&info.locality.note())),
                    ("tip", num(tip)),
                ]))
            }
            "disconnect" => {
                *self.source.lock().unwrap() = None;
                Ok(Json::Bool(true))
            }
            "status" => {
                let f = self.list_now();
                let taint_list = obj(vec![
                    ("count", num(f.len() as u64)),
                    ("root", Json::s(&f.merkle_root)),
                    ("generated", Json::s(&f.generated_at)),
                    ("tier", Json::s(&f.tier)),
                    ("publisher", Json::s(&f.publisher)),
                    ("version", Json::s(&snapshot::load_state(&self.dir).version)),
                    ("key", Json::s(snapshot::PUBLISHER_FINGERPRINT)),
                    (
                        "datasets",
                        Json::Arr(f.sources().iter().map(|(name, n)| obj(vec![("label", Json::s(name)), ("entries", num(*n as u64))])).collect()),
                    ),
                ]);
                match self.source.lock().unwrap().as_ref() {
                    Some(s) => {
                        let i = s.info();
                        Ok(obj(vec![
                            ("connected", Json::Bool(true)),
                            ("label", Json::s(&i.label)),
                            ("locality", Json::s(i.locality.code())),
                            ("note", Json::s(&i.locality.note())),
                            ("taint_list", taint_list),
                        ]))
                    }
                    None => Ok(obj(vec![("connected", Json::Bool(false)), ("taint_list", taint_list)])),
                }
            }
            "blocks" => {
                let from = a.get("from").and_then(|v| v.as_u64());
                let count = a.get("count").and_then(|v| v.as_u64()).unwrap_or(10).clamp(1, 50) as usize;
                let list = self.src()?.recent_blocks(from, count)?;
                Ok(Json::Arr(
                    list.iter()
                        .map(|b| obj(vec![("height", num(b.height)), ("hash", Json::s(&b.hash)), ("time", num(b.time)), ("tx_count", num(b.tx_count)), ("size", num(b.size))]))
                        .collect(),
                ))
            }
            "block" => {
                let b = self.src()?.block(arg(a, "id").trim())?;
                Ok(obj(vec![
                    ("height", num(b.summary.height)),
                    ("hash", Json::s(&b.summary.hash)),
                    ("time", num(b.summary.time)),
                    ("tx_count", num(b.summary.tx_count)),
                    ("size", num(b.summary.size)),
                    ("prev_hash", Json::opt_s(&b.prev_hash)),
                    ("txids", Json::Arr(b.txids.iter().map(|t| Json::s(t)).collect())),
                ]))
            }
            "tx" => {
                let txid = arg(a, "txid").trim().to_ascii_lowercase();
                if !is_hex64(&txid) {
                    return Err("a transaction id is 64 hex characters".into());
                }
                let src = self.src()?;
                let taint_list = self.list_now();
                let tx = src.get_tx(&txid)?;
                let meta = src.tx_meta(&txid).unwrap_or_default();
                let height = tx.height.or(meta.height);
                let tip = src.tip_height().ok();
                let confirmations = match (height, tip) {
                    (Some(h), Some(t)) if t >= h => Some(t - h + 1),
                    _ => None,
                };
                let coinbase = tx.is_coinbase();
                let total_in: u64 = tx.inputs.iter().map(|i| i.value).sum();
                let total_out: u64 = tx.outputs.iter().map(|o| o.value).sum();
                let fee = if !coinbase && total_in >= total_out && total_in > 0 { Some(total_in - total_out) } else { None };
                let feerate = match (fee, meta.vsize) {
                    (Some(f), Some(v)) if v > 0 => Json::Num((f as f64 / v as f64 * 10.0).round() / 10.0),
                    _ => Json::Null,
                };
                let look = |addr: &Option<String>| taint_json(addr.as_deref().and_then(|x| taint_list.lookup(x)));
                Ok(obj(vec![
                    ("txid", Json::s(&txid)),
                    ("coinbase", Json::Bool(coinbase)),
                    ("height", opt_num(height)),
                    ("time", opt_num(tx.time)),
                    ("block_hash", Json::opt_s(&meta.block_hash)),
                    ("confirmations", opt_num(confirmations)),
                    ("vsize", opt_num(meta.vsize)),
                    ("weight", opt_num(meta.weight)),
                    ("fee", opt_num(fee)),
                    ("feerate", feerate),
                    ("total_in", num(total_in)),
                    ("total_out", num(total_out)),
                    (
                        "inputs",
                        Json::Arr(
                            tx.inputs
                                .iter()
                                .map(|i| {
                                    obj(vec![
                                        ("prev_txid", Json::s(&i.prev_txid)),
                                        ("prev_vout", num(i.prev_vout as u64)),
                                        ("address", Json::opt_s(&i.address)),
                                        ("value", num(i.value)),
                                        ("coinbase", Json::Bool(i.coinbase)),
                                        ("taint", look(&i.address)),
                                    ])
                                })
                                .collect(),
                        ),
                    ),
                    (
                        "outputs",
                        Json::Arr(
                            tx.outputs
                                .iter()
                                .enumerate()
                                .map(|(n, o)| obj(vec![("n", num(n as u64)), ("address", Json::opt_s(&o.address)), ("value", num(o.value)), ("taint", look(&o.address))]))
                                .collect(),
                        ),
                    ),
                ]))
            }
            "address" => {
                let addr = arg(a, "address").trim();
                if !valid_address(addr) {
                    return Err("that does not look like a bitcoin address".into());
                }
                let utxos = self.src()?.address_utxos(addr)?;
                let total: u64 = utxos.iter().map(|u| u.value).sum();
                Ok(obj(vec![
                    ("address", Json::s(addr)),
                    ("taint", taint_json(self.list_now().lookup(addr))),
                    ("total", num(total)),
                    (
                        "utxos",
                        Json::Arr(utxos.iter().map(|u| obj(vec![("txid", Json::s(&u.txid)), ("vout", num(u.vout as u64)), ("value", num(u.value)), ("height", opt_num(u.height))])).collect()),
                    ),
                ]))
            }
            "assay" => {
                let d = Options::default();
                let opts = Options {
                    max_depth: a.get("depth").and_then(|v| v.as_u64()).map(|v| v as u32).unwrap_or(d.max_depth).clamp(1, 64),
                    budget: a.get("budget").and_then(|v| v.as_u64()).map(|v| v as usize).unwrap_or(d.budget).clamp(10, 5000),
                    max_utxos: d.max_utxos,
                };
                let src = self.src()?;
                let taint_list = self.list_now();
                let r = assay(src.as_ref(), &taint_list, &opts, arg(a, "query").trim())?;
                Json::parse(&r.to_json().to_string())
            }
            "taint_import" => {
                let text = arg(a, "text");
                if text.len() > 64 * 1024 * 1024 {
                    return Err("file too large".into());
                }
                let (entries, skipped) = import_text(text, arg(a, "name"));
                if entries.is_empty() {
                    return Err("no valid addresses found. Expected lines of: address,category,label".into());
                }
                let set = TaintList::from_entries(entries, now_secs(), "local", "local import");
                set.save(&self.dir.join("taint-list.json").to_string_lossy())?;
                *self.taint_list.lock().unwrap() = Arc::new(set);
                let mut state = snapshot::load_state(&self.dir);
                state.version.clear();
                snapshot::save_state(&self.dir, &state)?;
                let mut j = self.call("taint_info", &obj(vec![]))?;
                if let Json::Obj(ref mut v) = j {
                    v.push(("skipped".into(), num(skipped as u64)));
                }
                Ok(j)
            }
            "taint_sync" => {
                let from = arg(a, "from").trim();
                if from.is_empty() {
                    return Err("enter the address of the taint list service".into());
                }
                let token = arg(a, "token").trim();
                let mut state = snapshot::load_state(&self.dir);
                let set = if snapshot::is_snapshot_url(from) {
                    let m = snapshot::fetch_manifest(from, &state)?;
                    let set = snapshot::fetch_list(from, &m)?;
                    state = snapshot::State { version: m.version, generated_at: m.generated_at };
                    set
                } else {
                    state.version.clear();
                    crate::sync::fetch_bundle(from, if token.is_empty() { None } else { Some(token) })?
                };
                let pin = arg(a, "pin_root").trim();
                if !pin.is_empty() && !pin.eq_ignore_ascii_case(&set.merkle_root) {
                    return Err(format!("pinned root mismatch: expected {:.16}… but the bundle hashes to {:.16}…. Not saved.", pin, set.merkle_root));
                }
                set.save(&self.dir.join("taint-list.json").to_string_lossy())?;
                snapshot::save_state(&self.dir, &state)?;
                *self.taint_list.lock().unwrap() = Arc::new(set);
                self.call("taint_info", &obj(vec![]))
            }
            "taint_info" => {
                let f = self.list_now();
                Ok(obj(vec![
                    ("count", num(f.len() as u64)),
                    ("root", Json::s(&f.merkle_root)),
                    ("generated", Json::s(&f.generated_at)),
                    ("tier", Json::s(&f.tier)),
                    ("publisher", Json::s(&f.publisher)),
                ]))
            }
            "taint_check" => {
                let from = arg(a, "from").trim();
                let from = if from.is_empty() { DEFAULT_TAINT_URL } else { from };
                if snapshot::is_snapshot_url(from) {
                    let mut state = snapshot::load_state(&self.dir);
                    let m = snapshot::fetch_manifest(from, &state)?;
                    let available = m.version != state.version || self.list_now().tier != "signed";
                    if !available {
                        state.generated_at = m.generated_at.clone();
                        snapshot::save_state(&self.dir, &state)?;
                    }
                    return Ok(obj(vec![
                        ("available", Json::Bool(available)),
                        ("signed", Json::Bool(true)),
                        ("version", Json::s(&m.version)),
                        ("heartbeat", Json::s(&m.generated_at)),
                        ("checked_at", Json::s(&iso8601(now_secs()))),
                    ]));
                }
                let m = crate::sync::fetch_manifest(from)?;
                let local = self.list_now();
                Ok(obj(vec![
                    ("available", Json::Bool(m.merkle_root != local.merkle_root)),
                    (
                        "remote",
                        obj(vec![
                            ("merkle_root", Json::s(&m.merkle_root)),
                            ("count", num(m.count)),
                            ("generated_at", Json::s(&m.generated_at)),
                            ("publisher", Json::s(&m.publisher)),
                        ]),
                    ),
                    ("local_root", Json::s(&local.merkle_root)),
                    ("checked_at", Json::s(&iso8601(now_secs()))),
                ]))
            }
            "save_text" => {
                let path = checked_save_path(arg(a, "path"), &["json", "jsonl", "csv", "txt"])?;
                let text = arg(a, "text");
                if text.len() > 64 * 1024 * 1024 {
                    return Err("file too large".into());
                }
                write_atomic(&path, text.as_bytes(), false)?;
                Ok(Json::Bool(true))
            }
            "save_binary" => {
                let path = checked_save_path(arg(a, "path"), &["xlsx", "docx", "pdf"])?;
                let data = arg(a, "data");
                if data.len() > 64 * 1024 * 1024 {
                    return Err("file too large".into());
                }
                write_atomic(&path, &unbase64(data)?, false)?;
                Ok(Json::Bool(true))
            }
            "report_pdf" => {
                let path = checked_save_path(arg(a, "path"), &["pdf"])?;
                let report = a.get("report").ok_or("no report to export")?;
                let bytes = crate::pdf::certificate(report)?;
                write_atomic(&path, &bytes, false)?;
                Ok(obj(vec![("fingerprint", Json::s(&crate::pdf::fingerprint(report))), ("bytes", num(bytes.len() as u64))]))
            }
            "labels_csv" => {
                let _g = self.files.lock().unwrap();
                let text = std::fs::read_to_string(self.dir.join("labels.json")).unwrap_or_else(|_| "{}".into());
                let mut out = String::from("type,reference,label\n");
                if let Ok(Json::Obj(v)) = Json::parse(&text) {
                    for (k, e) in v {
                        let (ty, r) = k.split_once(':').unwrap_or(("", ""));
                        let cell = |x: &str| format!("\"{}\"", x.replace('"', "\"\""));
                        out.push_str(&format!(
                            "{},{},{}\n",
                            ty,
                            cell(r),
                            cell(e.get("label").and_then(|l| l.as_str()).unwrap_or(""))
                        ));
                    }
                }
                Ok(Json::s(&out))
            }
            "labels" => {
                let _g = self.files.lock().unwrap();
                let text = std::fs::read_to_string(self.dir.join("labels.json")).unwrap_or_else(|_| "{}".into());
                Ok(Json::parse(&text).unwrap_or_else(|_| obj(vec![])))
            }
            "label_set" => {
                let key = arg(a, "key");
                if !valid_label_key(key) {
                    return Err("labels can only be attached to a transaction, an output or an address".into());
                }
                let label: String = arg(a, "label").trim().chars().take(200).collect();
                let note: String = arg(a, "note").trim().chars().take(2000).collect();
                let _g = self.files.lock().unwrap();
                let path = self.dir.join("labels.json");
                let mut all: Vec<(String, Json)> = match Json::parse(&std::fs::read_to_string(&path).unwrap_or_else(|_| "{}".into())) {
                    Ok(Json::Obj(v)) => v,
                    _ => Vec::new(),
                };
                all.retain(|(k, _)| k != key);
                if !label.is_empty() || !note.is_empty() {
                    all.push((key.to_string(), obj(vec![("label", Json::s(&label)), ("note", Json::s(&note))])));
                }
                all.sort_by(|x, y| x.0.cmp(&y.0));
                write_atomic(&path, Json::Obj(all).to_string().as_bytes(), true)?;
                Ok(Json::Bool(true))
            }
            "labels_export" => {

                let _g = self.files.lock().unwrap();
                let text = std::fs::read_to_string(self.dir.join("labels.json")).unwrap_or_else(|_| "{}".into());
                let mut out = String::new();
                if let Ok(Json::Obj(v)) = Json::parse(&text) {
                    for (k, e) in v {
                        let label = e.get("label").and_then(|l| l.as_str()).unwrap_or("");
                        if label.is_empty() {
                            continue;
                        }
                        let (ty, r) = match k.split_once(':') {
                            Some(("tx", r)) => ("tx", r.to_string()),
                            Some(("output", r)) => ("output", r.to_string()),
                            Some(("addr", r)) => ("addr", r.to_string()),
                            _ => continue,
                        };
                        out.push_str(&obj(vec![("type", Json::s(ty)), ("ref", Json::s(&r)), ("label", Json::s(label))]).to_string());
                        out.push('\n');
                    }
                }
                Ok(Json::s(&out))
            }
            other => Err(format!("unknown command '{other}'")),
        }
    }
}
