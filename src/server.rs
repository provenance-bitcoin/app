use crate::json::{obj, Json};
use crate::model::ChainSource;
use crate::taint_list::TaintList;
use crate::trace::{assay, Options};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime};

const MAX_CONNS: usize = 64;
const MAX_ASSAYS: usize = 4;

pub struct Config {
    pub bind: String,
    pub opts: Options,
    pub taint_path: Option<String>,
    pub allow_origin: Option<String>,
    pub free_token: Option<String>,
    pub premium_token: Option<String>,
}

struct State {
    cfg: Config,
    source: Box<dyn ChainSource>,
    list: RwLock<(TaintList, Option<SystemTime>)>,
    conns: AtomicUsize,
    assays: AtomicUsize,
}

impl State {
    fn current_list(&self) -> TaintList {
        if let Some(path) = &self.cfg.taint_path {
            let mtime = std::fs::metadata(path).and_then(|m| m.modified()).ok();
            let stale = { self.list.read().unwrap().1 != mtime };
            if stale {
                if let Ok(fresh) = TaintList::load(path) {
                    *self.list.write().unwrap() = (fresh, mtime);
                }
            }
        }
        self.list.read().unwrap().0.clone()
    }
}

struct Req {
    method: String,
    path: String,
    host: String,
    origin: Option<String>,
    auth: Option<String>,
    body: Vec<u8>,
}

fn read_req(s: &mut TcpStream) -> Result<Req, (u16, &'static str)> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let head_end = loop {
        if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break p;
        }
        if buf.len() > 16 * 1024 {
            return Err((431, "headers too large"));
        }
        let n = s.read(&mut tmp).map_err(|_| (408, "read failed"))?;
        if n == 0 {
            return Err((400, "connection closed"));
        }
        buf.extend_from_slice(&tmp[..n]);
    };
    let head = std::str::from_utf8(&buf[..head_end]).map_err(|_| (400, "bad headers"))?;
    let mut lines = head.split("\r\n");
    let mut first = lines.next().unwrap_or("").split_whitespace();
    let method = first.next().unwrap_or("").to_string();
    let path = first.next().unwrap_or("").to_string();
    let (mut host, mut origin, mut auth, mut clen) = (String::new(), None, None, 0usize);
    for l in lines {
        if let Some((k, v)) = l.split_once(':') {
            let v = v.trim();
            match k.trim().to_ascii_lowercase().as_str() {
                "host" => host = v.to_string(),
                "origin" => origin = Some(v.to_string()),
                "authorization" => auth = Some(v.to_string()),
                "content-length" => clen = v.parse().map_err(|_| (400, "bad content-length"))?,
                _ => {}
            }
        }
    }
    if clen > 8 * 1024 {
        return Err((413, "request too large"));
    }
    let mut body = buf[head_end + 4..].to_vec();
    while body.len() < clen {
        let n = s.read(&mut tmp).map_err(|_| (408, "read failed"))?;
        if n == 0 {
            return Err((400, "truncated body"));
        }
        body.extend_from_slice(&tmp[..n]);
    }
    body.truncate(clen);
    Ok(Req { method, path, host, origin, auth, body })
}

fn respond(s: &mut TcpStream, code: u16, ctype: &str, body: &[u8], extra: &str) {
    let reason = match code {
        200 => "OK",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        413 => "Payload Too Large",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        503 => "Service Unavailable",
        _ => "Error",
    };
    let head = format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\nX-Frame-Options: DENY\r\nConnection: close\r\n{extra}\r\n",
        body.len()
    );
    let _ = s.write_all(head.as_bytes());
    let _ = s.write_all(body);
}

fn cors(st: &State, origin: &Option<String>) -> String {
    match (&st.cfg.allow_origin, origin) {
        (Some(a), Some(o)) if a == o => format!(
            "Access-Control-Allow-Origin: {a}\r\nVary: Origin\r\nAccess-Control-Allow-Methods: GET, POST, OPTIONS\r\nAccess-Control-Allow-Headers: Content-Type, Authorization\r\nAccess-Control-Max-Age: 600\r\n"
        ),
        _ => String::new(),
    }
}

fn json_resp(s: &mut TcpStream, code: u16, j: &Json, extra: &str) {
    respond(s, code, "application/json; charset=utf-8", j.to_string().as_bytes(), extra);
}

fn err_resp(s: &mut TcpStream, code: u16, msg: &str, extra: &str) {
    json_resp(s, code, &obj(vec![("error", Json::s(msg))]), extra);
}

fn ct_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    let mut d = (a.len() != b.len()) as u8;
    for i in 0..a.len().max(b.len()) {
        d |= a.get(i).copied().unwrap_or(0) ^ b.get(i).copied().unwrap_or(0);
    }
    d == 0
}

fn origin_allowed(st: &State, req: &Req) -> bool {
    match &req.origin {
        None => true,
        Some(o) => {
            *o == format!("http://{}", req.host)
                || *o == format!("https://{}", req.host)
                || st.cfg.allow_origin.as_deref() == Some(o.as_str())
        }
    }
}

fn manifest_json(list: &TaintList) -> Json {
    obj(vec![
        ("format", Json::s("hob-taintlist")),
        ("version", Json::n(1.0)),
        ("count", Json::n(list.len() as f64)),
        ("merkle_root", Json::s(&list.merkle_root)),
        ("generated_at", Json::s(&list.generated_at)),
        ("publisher", Json::s(&list.publisher)),
    ])
}

fn handle(st: &Arc<State>, mut s: TcpStream) {
    s.set_read_timeout(Some(Duration::from_secs(15))).ok();
    s.set_write_timeout(Some(Duration::from_secs(60))).ok();
    let req = match read_req(&mut s) {
        Ok(r) => r,
        Err((c, m)) => return err_resp(&mut s, c, m, ""),
    };
    let ch = cors(st, &req.origin);
    let path = req.path.split('?').next().unwrap_or("/");
    match (req.method.as_str(), path) {
        ("OPTIONS", _) => respond(&mut s, 204, "text/plain", b"", &ch),
        ("GET", "/api/status") => {
            let info = st.source.info();
            let f = st.current_list();
            let mut m = manifest_json(&f);
            if let Json::Obj(v) = &mut m {
                v.retain(|(k, _)| k != "format" && k != "version");
            }
            json_resp(
                &mut s,
                200,
                &obj(vec![
                    ("tool", Json::s("hob-provenance")),
                    ("version", Json::s(env!("CARGO_PKG_VERSION"))),
                    ("source", obj(vec![("kind", Json::s(info.kind)), ("label", Json::s(&info.label))])),
                    ("taint_list", m),
                    ("no_logs", Json::Bool(true)),
                ]),
                &ch,
            );
        }
        ("GET", "/v1/manifest") => json_resp(&mut s, 200, &manifest_json(&st.current_list()), &ch),
        ("POST", "/api/assay") => {
            if !origin_allowed(st, &req) {
                return err_resp(&mut s, 403, "cross-origin request refused", "");
            }
            let body = match std::str::from_utf8(&req.body).ok().and_then(|t| Json::parse(t).ok()) {
                Some(b) => b,
                None => return err_resp(&mut s, 400, "body must be JSON", &ch),
            };
            let q = body.get("query").and_then(|q| q.as_str()).unwrap_or("");
            let mut opts = st.cfg.opts.clone();
            if let Some(d) = body.get("depth").and_then(|d| d.as_u64()) {
                opts.max_depth = d.clamp(1, 64) as u32;
            }
            if let Some(b) = body.get("budget").and_then(|b| b.as_u64()) {
                opts.budget = b.clamp(10, 500) as usize;
            }
            if st.assays.fetch_add(1, Ordering::SeqCst) >= MAX_ASSAYS {
                st.assays.fetch_sub(1, Ordering::SeqCst);
                return err_resp(&mut s, 429, "The assay bench is busy. Try again in a moment.", &ch);
            }
            let list = st.current_list();
            let result = assay(st.source.as_ref(), &list, &opts, q);
            st.assays.fetch_sub(1, Ordering::SeqCst);
            match result {
                Ok(r) => json_resp(&mut s, 200, &r.to_json(), &ch),
                Err(e) => err_resp(&mut s, 400, &e, &ch),
            }
        }
        ("GET", "/v1/taint-list") => {
            let token = req.auth.as_deref().and_then(|a| a.strip_prefix("Bearer ")).unwrap_or("");
            let premium = st.cfg.premium_token.as_deref().map_or(false, |t| ct_eq(t, token));
            let free = st.cfg.free_token.as_deref().map_or(false, |t| ct_eq(t, token));
            let tier = if premium {
                "premium"
            } else if !token.is_empty() && !free {
                return err_resp(&mut s, 401, "that token is not valid", &ch);
            } else if st.cfg.free_token.is_none() || free {
                "free"
            } else {
                return err_resp(&mut s, 401, "a valid bearer token is required", &ch);
            };
            let f = st.current_list();
            let out = if tier == "premium" { f } else { f.strip_premium() };
            let mut j = out.to_bundle_json();
            if let Json::Obj(v) = &mut j {
                for (k, val) in v.iter_mut() {
                    if k == "tier" {
                        *val = Json::s(tier);
                    }
                }
            }
            json_resp(&mut s, 200, &j, &ch);
        }
        ("GET", _) | ("POST", _) => err_resp(&mut s, 404, "not found", &ch),
        _ => err_resp(&mut s, 405, "method not allowed", &ch),
    }
}

pub fn serve(cfg: Config, source: Box<dyn ChainSource>, list: TaintList) -> Result<(), String> {
    let mtime = cfg.taint_path.as_ref().and_then(|p| std::fs::metadata(p).and_then(|m| m.modified()).ok());
    let bind = cfg.bind.clone();
    if cfg.premium_token.is_none() {
        eprintln!("note: HOB_PREMIUM_TOKEN is not set, so only the free tier is served");
    }
    let listener = TcpListener::bind(&bind).map_err(|e| format!("cannot listen on {bind}: {e}"))?;
    let info = source.info();
    println!("House of Bitcoin · Provenance {}", env!("CARGO_PKG_VERSION"));
    println!("  source      {} [{}]", info.label, info.locality.code());
    println!("  taint list  {} addresses · root {:.16}…", list.len(), list.merkle_root);
    println!("  listening   http://{bind} (no query logging; put TLS in front)");
    let st = Arc::new(State { cfg, source, list: RwLock::new((list, mtime)), conns: AtomicUsize::new(0), assays: AtomicUsize::new(0) });
    for stream in listener.incoming() {
        let Ok(stream) = stream else { continue };
        if st.conns.fetch_add(1, Ordering::SeqCst) >= MAX_CONNS {
            st.conns.fetch_sub(1, Ordering::SeqCst);
            let mut s = stream;
            err_resp(&mut s, 503, "server busy", "");
            continue;
        }
        let st2 = st.clone();
        std::thread::spawn(move || {
            handle(&st2, stream);
            st2.conns.fetch_sub(1, Ordering::SeqCst);
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constant_time_compare() {
        assert!(ct_eq("secret", "secret"));
        assert!(!ct_eq("secret", "secreT"));
        assert!(!ct_eq("secret", "secret2"));
        assert!(!ct_eq("", "x"));
    }

    #[test]
    fn manifest_carries_the_root_only() {
        let l = crate::fixtures::Fixture::taint_list();
        let j = manifest_json(&l).to_string();
        assert!(j.contains(&l.merkle_root));
        assert!(!j.contains("fxexchangehack01"));
    }
}
