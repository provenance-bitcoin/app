use crate::http;
use crate::json::Json;
use crate::taint_list::TaintList;
use std::io::Write;
use std::process::{Command, Stdio};
use std::time::Duration;

fn token_ok(t: &str) -> bool {
    !t.is_empty() && t.len() <= 256 && t.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.~+/=".contains(&b))
}

fn endpoint(from: &str, name: &str) -> String {
    let suffix = format!("/v1/{name}");
    let base = from.trim().trim_end_matches('/');
    if base.ends_with(&suffix) {
        base.to_string()
    } else if let Some(stem) = base.strip_suffix("/v1/taint-list").or_else(|| base.strip_suffix("/v1/manifest")) {
        format!("{stem}{suffix}")
    } else {
        format!("{base}{suffix}")
    }
}

pub fn bundle_url(from: &str) -> String {
    endpoint(from, "taint-list")
}

pub fn manifest_url(from: &str) -> String {
    endpoint(from, "manifest")
}

#[derive(Clone, Debug)]
pub struct Manifest {
    pub merkle_root: String,
    pub count: u64,
    pub generated_at: String,
    pub publisher: String,
}

fn download_once(url: &str, token: Option<&str>, timeout: u64, max: usize) -> Result<Vec<u8>, String> {
    let u = http::parse_url(url)?;
    let token = token.map(|t| t.trim()).filter(|t| !t.is_empty());
    if let Some(t) = token {
        if !token_ok(t) {
            return Err("the token contains unexpected characters".into());
        }
    }
    let (status, body) = if u.https {
        let mut cmd = Command::new("curl");
        cmd.args(["-sS", "--proto", "=https", "-m", &timeout.to_string(), "-w", "\n%{http_code}"]);
        if token.is_some() {
            cmd.args(["-K", "-"]);
        }
        cmd.args(["--", url])
            .stdin(if token.is_some() { Stdio::piped() } else { Stdio::null() })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = cmd.spawn().map_err(|e| format!("could not run curl (needed for https): {e}"))?;
        if let (Some(t), Some(mut stdin)) = (token, child.stdin.take()) {
            let _ = stdin.write_all(format!("header = \"Authorization: Bearer {t}\"\n").as_bytes());
        }
        let out = child.wait_with_output().map_err(|e| format!("curl failed: {e}"))?;
        if !out.status.success() {
            return Err(format!("could not reach the server: {}", String::from_utf8_lossy(&out.stderr).trim()));
        }
        let mut b = out.stdout;
        let nl = b.iter().rposition(|&c| c == b'\n').ok_or("empty response")?;
        let code: u16 = String::from_utf8_lossy(&b[nl + 1..]).trim().parse().map_err(|_| "bad status")?;
        b.truncate(nl);
        (code, b)
    } else {
        let h: Vec<(&str, String)> = token.iter().map(|t| ("Authorization", format!("Bearer {t}"))).collect();
        http::http_request("GET", &u, &h, None, Duration::from_secs(timeout), max)?
    };
    if status == 401 {
        return Err("the server rejected the token".into());
    }
    if status != 200 {
        return Err(format!("the server answered HTTP {status}"));
    }
    if body.len() > max {
        return Err("the response was larger than expected".into());
    }
    Ok(body)
}

pub(crate) fn download(url: &str, token: Option<&str>, timeout: u64, max: usize) -> Result<Vec<u8>, String> {
    let mut last = String::new();
    for attempt in 0..3 {
        match download_once(url, token, timeout, max) {
            Ok(body) => return Ok(body),
            Err(err) if (err.contains("HTTP 429") || err.contains("HTTP 5")) && attempt < 2 => {
                last = err;
                std::thread::sleep(Duration::from_secs(5 * (attempt + 1)));
            }
            Err(err) => return Err(err),
        }
    }
    Err(last)
}

pub fn fetch_bundle(from: &str, token: Option<&str>) -> Result<TaintList, String> {
    let body = download(&bundle_url(from), token, 180, 256 * 1024 * 1024)?;
    TaintList::parse_bundle(&String::from_utf8(body).map_err(|_| "bundle is not UTF-8")?)
}

pub fn fetch_manifest(from: &str) -> Result<Manifest, String> {
    let body = download(&manifest_url(from), None, 20, 64 * 1024)?;
    let j = Json::parse(&String::from_utf8(body).map_err(|_| "manifest is not UTF-8")?)?;
    let root = j.get("merkle_root").and_then(|v| v.as_str()).ok_or("manifest has no merkle_root")?;
    if root.len() != 64 || !root.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("manifest merkle_root is malformed".into());
    }
    Ok(Manifest {
        merkle_root: root.to_ascii_lowercase(),
        count: j.get("count").and_then(|v| v.as_u64()).unwrap_or(0),
        generated_at: j.get("generated_at").and_then(|v| v.as_str()).unwrap_or("").to_string(),
        publisher: j.get("publisher").and_then(|v| v.as_str()).unwrap_or("").to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls_and_tokens() {
        assert_eq!(bundle_url("https://api.example.com/"), "https://api.example.com/v1/taint-list");
        assert_eq!(bundle_url("https://api.example.com/v1/taint-list"), "https://api.example.com/v1/taint-list");
        assert_eq!(manifest_url("https://api.example.com"), "https://api.example.com/v1/manifest");
        assert_eq!(manifest_url("https://api.example.com/v1/taint-list"), "https://api.example.com/v1/manifest");
        assert!(token_ok("abc-DEF_123.~+/="));
        assert!(!token_ok("bad\"token"));
        assert!(!token_ok("line\nbreak"));
        assert!(!token_ok(""));
    }
}
