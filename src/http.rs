use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::process::{Command, Stdio};
use std::time::Duration;

#[derive(Clone, Debug)]
pub struct Url {
    pub https: bool,
    pub host: String,
    pub port: u16,
    pub path: String,
}

pub fn parse_url(u: &str) -> Result<Url, String> {
    let (https, rest) = if let Some(r) = u.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = u.strip_prefix("http://") {
        (false, r)
    } else {
        return Err(format!("URL must start with http:// or https:// (got '{u}')"));
    };
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    if authority.is_empty() || authority.contains('@') || authority.bytes().any(|b| b <= b' ') {
        return Err("invalid host in URL".into());
    }
    let (host, port) = if let Some(stripped) = authority.strip_prefix('[') {
        let end = stripped.find(']').ok_or("invalid IPv6 host")?;
        let host = format!("[{}]", &stripped[..end]);
        let after = &stripped[end + 1..];
        let port = match after.strip_prefix(':') {
            Some(p) => p.parse().map_err(|_| "invalid port")?,
            None => if https { 443 } else { 80 },
        };
        (host, port)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        (h.to_string(), p.parse().map_err(|_| "invalid port")?)
    } else {
        (authority.to_string(), if https { 443 } else { 80 })
    };
    Ok(Url { https, host, port, path: path.to_string() })
}

pub fn base64(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity((data.len() + 2) / 3 * 4);
    for c in data.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        out.push(T[(n >> 18 & 63) as usize] as char);
        out.push(T[(n >> 12 & 63) as usize] as char);
        out.push(if c.len() > 1 { T[(n >> 6 & 63) as usize] as char } else { '=' });
        out.push(if c.len() > 2 { T[(n & 63) as usize] as char } else { '=' });
    }
    out
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

fn dechunk(mut b: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    loop {
        let eol = find(b, b"\r\n").ok_or("bad chunked encoding")?;
        let size_str = std::str::from_utf8(&b[..eol]).map_err(|_| "bad chunk size")?;
        let size = usize::from_str_radix(size_str.split(';').next().unwrap_or("").trim(), 16)
            .map_err(|_| "bad chunk size")?;
        b = &b[eol + 2..];
        if size == 0 {
            return Ok(out);
        }
        if b.len() < size + 2 {
            return Err("truncated chunk".into());
        }
        out.extend_from_slice(&b[..size]);
        b = &b[size + 2..];
    }
}

pub fn http_request(
    method: &str,
    url: &Url,
    headers: &[(&str, String)],
    body: Option<&[u8]>,
    timeout: Duration,
    max_bytes: usize,
) -> Result<(u16, Vec<u8>), String> {
    if url.https {
        return Err("internal error: https requested on the plain transport".into());
    }
    let host_for_dns = url.host.trim_matches(|c| c == '[' || c == ']');
    let addr = (host_for_dns, url.port)
        .to_socket_addrs()
        .map_err(|e| format!("cannot resolve {}: {e}", url.host))?
        .next()
        .ok_or_else(|| format!("no address for {}", url.host))?;
    let mut s = TcpStream::connect_timeout(&addr, Duration::from_secs(10))
        .map_err(|e| format!("cannot connect to {}:{}: {e}", url.host, url.port))?;
    s.set_read_timeout(Some(timeout)).ok();
    s.set_write_timeout(Some(Duration::from_secs(30))).ok();

    let mut req = format!("{method} {} HTTP/1.1\r\nHost: {}:{}\r\nConnection: close\r\nUser-Agent: hob-provenance/0.1\r\nAccept: application/json, text/plain\r\n", url.path, url.host, url.port);
    for (k, v) in headers {
        if k.contains(['\r', '\n']) || v.contains(['\r', '\n']) {
            return Err("illegal header".into());
        }
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if let Some(b) = body {
        req.push_str(&format!("Content-Length: {}\r\n", b.len()));
    }
    req.push_str("\r\n");
    s.write_all(req.as_bytes()).map_err(|e| e.to_string())?;
    if let Some(b) = body {
        s.write_all(b).map_err(|e| e.to_string())?;
    }

    let mut raw = Vec::new();
    s.take(max_bytes as u64 + 1).read_to_end(&mut raw).map_err(|e| format!("read failed: {e}"))?;
    if raw.len() > max_bytes {
        return Err("response too large".into());
    }
    let split = find(&raw, b"\r\n\r\n").ok_or("malformed HTTP response")?;
    let head = std::str::from_utf8(&raw[..split]).map_err(|_| "non-UTF-8 headers")?;
    let mut lines = head.split("\r\n");
    let status: u16 = lines
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse().ok())
        .ok_or("malformed status line")?;
    let mut chunked = false;
    let mut clen: Option<usize> = None;
    for l in lines {
        if let Some((k, v)) = l.split_once(':') {
            let k = k.trim().to_ascii_lowercase();
            let v = v.trim().to_ascii_lowercase();
            if k == "transfer-encoding" && v.contains("chunked") {
                chunked = true;
            }
            if k == "content-length" {
                clen = v.parse().ok();
            }
        }
    }
    let rest = &raw[split + 4..];
    let body = if chunked {
        dechunk(rest)?
    } else if let Some(n) = clen {
        rest[..n.min(rest.len())].to_vec()
    } else {
        rest.to_vec()
    };
    Ok((status, body))
}

pub fn curl_get(url: &str, timeout_secs: u64, max_bytes: usize) -> Result<(u16, Vec<u8>), String> {
    let mut attempt = 0;
    let out = loop {
        let out = Command::new("curl")
            .args(["-sS", "--proto", "=https", "--proto-redir", "=https", "-L", "--max-redirs", "3"])
            .args(["--connect-timeout", "10"])
            .args(["-m", &timeout_secs.to_string(), "--max-filesize", &max_bytes.to_string()])
            .args(["-A", "hob-provenance/0.1", "-w", "\n%{http_code}", "--", url])
            .stdin(Stdio::null())
            .output()
            .map_err(|e| format!("could not run curl (needed for https): {e}"))?;
        // 7: no connection, 35: TLS handshake, 52: empty reply, 56: connection reset
        let transient = matches!(out.status.code(), Some(7 | 35 | 52 | 56));
        if out.status.success() || !transient || attempt == 2 {
            break out;
        }
        attempt += 1;
        std::thread::sleep(Duration::from_millis(400 * attempt));
    };
    if !out.status.success() {
        return Err(curl_error(url, out.status.code(), String::from_utf8_lossy(&out.stderr).trim()));
    }
    let mut body = out.stdout;
    let nl = body.iter().rposition(|&b| b == b'\n').ok_or("curl returned no status")?;
    let code: u16 = std::str::from_utf8(&body[nl + 1..]).ok().and_then(|s| s.trim().parse().ok()).ok_or("bad curl status")?;
    body.truncate(nl);
    Ok((code, body))
}

fn curl_error(url: &str, code: Option<i32>, detail: &str) -> String {
    let host = parse_url(url).map(|u| u.host).unwrap_or_else(|_| url.to_string());
    let hint = match code {
        Some(6) => "the name could not be found. Check the spelling and your internet connection",
        Some(7) => "nothing accepted the connection",
        Some(28) => "it took too long to answer",
        Some(35 | 52 | 56) => "the connection was cut off. A VPN, firewall or network filter can cause this; try another network or node",
        Some(60) => "its security certificate could not be verified",
        _ => "the request failed",
    };
    format!("{host}: {hint}. ({detail})")
}

pub fn get(url: &str, timeout_secs: u64, max_bytes: usize) -> Result<(u16, Vec<u8>), String> {
    let u = parse_url(url)?;
    if u.https {
        curl_get(url, timeout_secs, max_bytes)
    } else {
        http_request("GET", &u, &[], None, Duration::from_secs(timeout_secs), max_bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn urls() {
        let u = parse_url("http://127.0.0.1:8332").unwrap();
        assert_eq!((u.https, u.host.as_str(), u.port, u.path.as_str()), (false, "127.0.0.1", 8332, "/"));
        let u = parse_url("https://mempool.space/api").unwrap();
        assert_eq!((u.https, u.port, u.path.as_str()), (true, 443, "/api"));
        let u = parse_url("http://[::1]:3000/x").unwrap();
        assert_eq!((u.host.as_str(), u.port), ("[::1]", 3000));
        assert!(parse_url("ftp://x").is_err());
        assert!(parse_url("http://user@host/").is_err());
    }
    #[test]
    fn base64_vectors() {
        assert_eq!(base64(b""), "");
        assert_eq!(base64(b"f"), "Zg==");
        assert_eq!(base64(b"fo"), "Zm8=");
        assert_eq!(base64(b"foo"), "Zm9v");
        assert_eq!(base64(b"user:pass"), "dXNlcjpwYXNz");
    }
    #[test]
    fn chunked() {
        assert_eq!(dechunk(b"4\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n").unwrap(), b"Wikipedia");
        assert!(dechunk(b"zz\r\n").is_err());
    }
}
