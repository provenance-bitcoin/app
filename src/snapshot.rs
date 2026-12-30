use crate::json::{obj, Json};
use crate::sha256::{hex, sha256};
use crate::sync::download;
use crate::taint_list::{TaintEntry, TaintList};
use crate::util::{now_secs, valid_address};
use pgp::composed::{Deserializable, DetachedSignature, SignedPublicKey};
use std::path::Path;

pub const PUBLISHER_FINGERPRINT: &str = "CD2580498E3117E6D9CB0720C7BDE5743EDE1667";

const DEFAULT_SNAPSHOT_URL: &str = "https://api.houseofbitcoin.com/sanctions/snapshot/latest";
pub const SNAPSHOT_URL: &str = match option_env!("HOB_SNAPSHOT_URL") {
    Some(u) => u,
    None => DEFAULT_SNAPSHOT_URL,
};

pub fn public_snapshot_url() -> &'static str {
    if SNAPSHOT_URL.contains(".supabase.co/storage/v1/object/public/")
        || SNAPSHOT_URL.contains("cdn.houseofbitcoin.com/sanctions")
        || SNAPSHOT_URL.contains("houseofbitcoin.com/api/sanctions/snapshot")
        || SNAPSHOT_URL.is_empty()
    {
        DEFAULT_SNAPSHOT_URL
    } else {
        SNAPSHOT_URL
    }
}

#[derive(Clone, Debug, Default)]
pub struct State {
    pub version: String,
    pub generated_at: String,
}

#[derive(Debug)]
pub struct Manifest {
    pub version: String,
    pub generated_at: String,
    pub count: u64,
    pub file_sha256: String,
    pub risk_file_sha256: Option<String>,
    pub risk_count: u64,
}

pub fn is_snapshot_url(from: &str) -> bool {
    from.trim().trim_end_matches('/').ends_with("/latest")
}

pub fn load_state(dir: &Path) -> State {
    let text = std::fs::read_to_string(dir.join("snapshot.json")).unwrap_or_default();
    let j = Json::parse(&text).unwrap_or_else(|_| obj(vec![]));
    let get = |k: &str| j.get(k).and_then(|v| v.as_str()).unwrap_or("").to_string();
    State { version: get("version"), generated_at: get("generated_at") }
}

pub fn save_state(dir: &Path, s: &State) -> Result<(), String> {
    std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let j = obj(vec![("version", Json::s(&s.version)), ("generated_at", Json::s(&s.generated_at))]);
    let tmp = dir.join("snapshot.tmp");
    std::fs::write(&tmp, j.to_string()).map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, dir.join("snapshot.json")).map_err(|e| e.to_string())
}

fn verify_signature(key_armor: &str, fingerprint: &str, data: &[u8], signature: &str) -> Result<(), String> {
    let (key, _) = SignedPublicKey::from_string(key_armor).map_err(|_| "the built-in publisher key is unreadable")?;
    key.verify_bindings().map_err(|_| "the built-in publisher key is invalid")?;
    let found = format!("{:X}", pgp::types::KeyDetails::fingerprint(&key.primary_key));
    if found != fingerprint {
        return Err("the built-in publisher key does not match its fingerprint".into());
    }
    let (sig, _) = DetachedSignature::from_string(signature).map_err(|_| "update rejected: the signature is unreadable")?;
    if sig.verify(&key.primary_key, data).is_ok() {
        return Ok(());
    }
    // The snapshot is signed by a dedicated signing subkey. Its key ID differs
    // from the primary fingerprint, so accept it only when its binding to the
    // pinned primary key verifies and the detached signature verifies with it.
    if key.public_subkeys.iter().any(|subkey| {
        subkey.verify_bindings(&key.primary_key).is_ok()
            && sig.verify(&subkey.key, data).is_ok()
    }) {
        return Ok(());
    }
    Err("update rejected: not signed by House of Bitcoin".into())
}

fn parse_manifest(bytes: &[u8], fingerprint: &str) -> Result<(Manifest, String), String> {
    let text = std::str::from_utf8(bytes).map_err(|_| "manifest is not UTF-8")?;
    let j = Json::parse(text)?;
    let get = |k: &str| j.get(k).and_then(|v| v.as_str()).unwrap_or("").to_string();
    if j.get("schema").and_then(|v| v.as_u64()) != Some(1) {
        return Err("unsupported snapshot schema; update the app".into());
    }
    if get("pgp_fingerprint") != fingerprint {
        return Err("update rejected: the manifest names a different key".into());
    }
    let pgp_public_key = get("pgp_public_key");
    if pgp_public_key.is_empty() {
        return Err("update rejected: manifest has no publisher public key".into());
    }
    let version = get("version");
    if version.is_empty() || version.len() > 32 || !version.bytes().all(|b| b.is_ascii_digit() || b == b'-' || b == b'.') || version.contains("..") {
        return Err("manifest version is malformed".into());
    }
    let generated_at = get("generated_at");
    if generated_at.len() != 24 || !generated_at.ends_with('Z') {
        return Err("manifest date is malformed".into());
    }
    let file_sha256 = j
        .get("files")
        .and_then(|f| f.get("sanctions.json"))
        .and_then(|f| f.get("sha256"))
        .and_then(|v| v.as_str())
        .ok_or("manifest does not list sanctions.json")?
        .to_string();
    let count = j.get("address_count").and_then(|v| v.as_u64()).ok_or("manifest has no address count")?;
    let risk_file_sha256 = j.get("files").and_then(|f| f.get("ransomware.json")).and_then(|f| f.get("sha256")).and_then(|v| v.as_str()).map(str::to_string);
    let risk_count = j.get("risk_lists").and_then(|r| r.as_array()).and_then(|r| r.iter().find(|x| x.get("source").and_then(|v| v.as_str()) == Some("Ransomwhere"))).and_then(|r| r.get("entry_count")).and_then(|v| v.as_u64()).unwrap_or(0);
    Ok((Manifest { version, generated_at, count, file_sha256, risk_file_sha256, risk_count }, pgp_public_key))
}

fn open_manifest(fingerprint: &str, bytes: &[u8], signature: &str, last: &State) -> Result<Manifest, String> {
    let (m, publisher_key) = parse_manifest(bytes, fingerprint)?;
    verify_signature(&publisher_key, fingerprint, bytes, signature)?;
    if m.generated_at < last.generated_at {
        return Err("update rejected: older than the list already accepted".into());
    }
    Ok(m)
}

pub fn fetch_manifest(from: &str, last: &State) -> Result<Manifest, String> {
    let base = from.trim().trim_end_matches('/');
    let mut last_error = String::new();
    for attempt in 0..3 {
        let bytes = download(&format!("{base}/manifest.json"), None, 20, 64 * 1024)?;
        let sig = download(&format!("{base}/manifest.json.asc"), None, 20, 16 * 1024)?;
        let sig = String::from_utf8(sig).map_err(|_| "signature is not UTF-8")?;
        match open_manifest(PUBLISHER_FINGERPRINT, &bytes, &sig, last) {
            Ok(manifest) => return Ok(manifest),
            Err(err) if err.contains("not signed by House of Bitcoin") && attempt < 2 => {
                // A publisher updates manifest.json and its detached signature separately.
                // If a request lands between those uploads, retry a fresh uncached pair.
                last_error = err;
                std::thread::sleep(std::time::Duration::from_millis(500));
            }
            Err(err) => return Err(err),
        }
    }
    Err(last_error)
}

fn read_list(m: &Manifest, body: &[u8], risk_body: Option<&[u8]>) -> Result<TaintList, String> {
    if hex(&sha256(body)) != m.file_sha256 {
        return Err("update rejected: the list does not match the signed manifest".into());
    }
    let j = Json::parse(std::str::from_utf8(body).map_err(|_| "list is not UTF-8")?)?;
    let rows = j.get("addresses").and_then(|v| v.as_array()).ok_or("list has no addresses")?;
    if rows.len() as u64 != m.count || rows.is_empty() {
        return Err("update rejected: address count does not match".into());
    }
    let mut entries = Vec::with_capacity(rows.len());
    for row in rows {
        let address = row.get("address").and_then(|v| v.as_str()).ok_or("entry without address")?;
        if !valid_address(address) {
            return Err("update rejected: the list holds an address this app cannot read".into());
        }
        let listings = row.get("listings").and_then(|v| v.as_array()).ok_or("entry without listings")?;
        let join = |k: &str| {
            let mut out: Vec<&str> = listings.iter().filter_map(|l| l.get(k).and_then(|v| v.as_str())).collect();
            out.dedup();
            let s: String = out.join("; ").chars().take(200).collect();
            (!s.is_empty()).then_some(s)
        };
        entries.push(TaintEntry { address: address.to_string(), category: "sanctions".into(), label: join("name"), source: join("list") });
    }
    if m.risk_file_sha256.is_some() && risk_body.is_none() {
        return Err("update rejected: the signed ransomware list is missing".into());
    }
    if let (Some(expected), Some(risk_body)) = (&m.risk_file_sha256, risk_body) {
        if hex(&sha256(risk_body)) != *expected {
            return Err("update rejected: the ransomware list does not match the signed manifest".into());
        }
        let r = Json::parse(std::str::from_utf8(risk_body).map_err(|_| "ransomware list is not UTF-8")?)?;
        let rows = r.get("addresses").and_then(|v| v.as_array()).ok_or("ransomware list has no addresses")?;
        if rows.len() as u64 != m.risk_count {
            return Err("update rejected: ransomware address count does not match".into());
        }
        for row in rows {
            let address = row.get("address").and_then(|v| v.as_str()).ok_or("ransomware entry without address")?;
            if !valid_address(address) { return Err("update rejected: ransomware list has an invalid Bitcoin address".into()); }
            let family = row.get("family").and_then(|v| v.as_str()).map(str::to_string);
            if let Some(existing) = entries.iter_mut().find(|e| e.address.eq_ignore_ascii_case(address)) {
                if !existing.category.contains("ransomware") { existing.category.push_str(" + ransomware"); }
                existing.label = match (existing.label.take(), family) {
                    (Some(a), Some(b)) => Some(format!("{a}; {b}")),
                    (Some(a), None) => Some(a),
                    (None, b) => b,
                };
                existing.source = Some(existing.source.take().map_or_else(|| "Ransomwhere".into(), |s| format!("{s}; Ransomwhere")));
            } else {
                entries.push(TaintEntry { address: address.to_string(), category: "ransomware".into(), label: family, source: Some("Ransomwhere".into()) });
            }
        }
    }
    let mut list = TaintList::from_entries(entries, now_secs(), "signed", "House of Bitcoin");
    list.generated_at = m.generated_at.clone();
    Ok(list)
}

pub fn fetch_list(from: &str, m: &Manifest) -> Result<TaintList, String> {
    let base = from.trim().trim_end_matches('/');
    let root = base.strip_suffix("/latest").ok_or("the snapshot address must end in /latest")?;
    let body = download(&format!("{root}/v/{}/sanctions.json", m.version), None, 180, 64 * 1024 * 1024)?;
    let risk_body = match &m.risk_file_sha256 {
        Some(_) => Some(download(&format!("{root}/v/{}/ransomware.json", m.version), None, 180, 64 * 1024 * 1024)?),
        None => None,
    };
    read_list(m, &body, risk_body.as_deref())
}

#[cfg(test)]
mod tests {
    use super::*;

    const PUBLISHER_KEY: &str = include_str!("publisher.asc");

    #[test]
    fn built_in_key_matches_the_fingerprint() {
        let err = verify_signature(PUBLISHER_KEY, PUBLISHER_FINGERPRINT, b"x", "nonsense").unwrap_err();
        assert!(err.contains("signature is unreadable"), "{err}");
    }

    #[test]
    fn tampered_list_is_refused() {
        let m = Manifest { version: "2026-01-01.1".into(), generated_at: "2026-01-01T00:00:00.000Z".into(), count: 1, file_sha256: hex(&sha256(b"a")), risk_file_sha256: None, risk_count: 0 };
        assert!(read_list(&m, b"b", None).unwrap_err().contains("does not match"));
    }
}
