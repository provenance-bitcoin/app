use crate::json::{obj, Json};
use crate::sha256::{hex, sha256};
use crate::util::{iso8601, now_secs, valid_address};
use std::collections::HashMap;

#[derive(Clone, Debug)]
pub struct TaintEntry {
    pub address: String,
    pub category: String,
    pub label: Option<String>,
    pub source: Option<String>,
}

#[derive(Clone, Debug, Default)]
pub struct TaintList {
    pub generated_at: String,
    pub tier: String,
    pub publisher: String,
    pub entries: Vec<TaintEntry>,
    index: HashMap<String, usize>,
    pub merkle_root: String,
}

pub fn norm_addr(a: &str) -> String {
    let lower = a.to_ascii_lowercase();
    if lower.starts_with("bc1") || lower.starts_with("tb1") || lower.starts_with("bcrt1") {
        lower
    } else {
        a.to_string()
    }
}

pub fn merkle_root(entries: &[TaintEntry]) -> String {
    if entries.is_empty() {
        return hex(&sha256(b"hob-empty-taintlist"));
    }
    let mut level: Vec<[u8; 32]> = entries
        .iter()
        .map(|e| {
            let mut b = vec![0u8];
            b.extend_from_slice(e.address.as_bytes());
            b.push(0);
            b.extend_from_slice(e.category.as_bytes());
            sha256(&b)
        })
        .collect();
    while level.len() > 1 {
        let mut next = Vec::with_capacity((level.len() + 1) / 2);
        for pair in level.chunks(2) {
            let r = pair.get(1).unwrap_or(&pair[0]);
            let mut b = Vec::with_capacity(65);
            b.push(1u8);
            b.extend_from_slice(&pair[0]);
            b.extend_from_slice(r);
            next.push(sha256(&b));
        }
        level = next;
    }
    hex(&level[0])
}

impl TaintList {
    pub fn empty() -> TaintList {
        TaintList::from_entries(Vec::new(), now_secs(), "free", "")
    }

    pub fn from_entries(mut entries: Vec<TaintEntry>, generated: u64, tier: &str, publisher: &str) -> TaintList {
        for e in entries.iter_mut() {
            e.address = norm_addr(&e.address);
        }
        entries.sort_by(|a, b| a.address.cmp(&b.address));
        entries.dedup_by(|a, b| a.address == b.address);
        let index = entries.iter().enumerate().map(|(i, e)| (e.address.clone(), i)).collect();
        let merkle_root = merkle_root(&entries);
        TaintList {
            generated_at: iso8601(generated),
            tier: tier.to_string(),
            publisher: publisher.to_string(),
            entries,
            index,
            merkle_root,
        }
    }

    pub fn lookup(&self, addr: &str) -> Option<&TaintEntry> {
        self.index.get(&norm_addr(addr)).map(|&i| &self.entries[i])
    }
    pub fn len(&self) -> usize {
        self.entries.len()
    }
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The source lists named by the entries, with how many addresses each one contributes.
    pub fn sources(&self) -> Vec<(String, usize)> {
        let mut counts = std::collections::BTreeMap::new();
        for e in &self.entries {
            let mut names: Vec<&str> = e.source.as_deref().unwrap_or("").split(';').map(str::trim).filter(|n| !n.is_empty()).collect();
            names.sort_unstable();
            names.dedup();
            for name in names {
                *counts.entry(name.to_string()).or_insert(0) += 1;
            }
        }
        counts.into_iter().collect()
    }

    pub fn strip_premium(&self) -> TaintList {
        let entries = self
            .entries
            .iter()
            .map(|e| TaintEntry { address: e.address.clone(), category: e.category.clone(), label: None, source: None })
            .collect();
        let mut s = TaintList::from_entries(entries, 0, "free", &self.publisher);
        s.generated_at = self.generated_at.clone();
        s
    }

    pub fn to_bundle_json(&self) -> Json {
        let entries = self
            .entries
            .iter()
            .map(|e| {
                let mut v = vec![("address", Json::s(&e.address)), ("category", Json::s(&e.category))];
                if let Some(l) = &e.label {
                    v.push(("label", Json::s(l)));
                }
                if let Some(s) = &e.source {
                    v.push(("source", Json::s(s)));
                }
                obj(v)
            })
            .collect();
        obj(vec![
            ("format", Json::s("hob-taintlist")),
            ("version", Json::n(1.0)),
            ("generated_at", Json::s(&self.generated_at)),
            ("tier", Json::s(&self.tier)),
            ("publisher", Json::s(&self.publisher)),
            ("count", Json::n(self.entries.len() as f64)),
            ("merkle_root", Json::s(&self.merkle_root)),

            ("signature", Json::Null),
            ("entries", Json::Arr(entries)),
        ])
    }

    pub fn from_bundle_json(j: &Json) -> Result<TaintList, String> {
        if j.get("format").and_then(|v| v.as_str()) != Some("hob-taintlist") {
            return Err("not a House of Bitcoin taint list bundle".into());
        }
        if j.get("version").and_then(|v| v.as_u64()) != Some(1) {
            return Err("unsupported bundle version".into());
        }
        let arr = j.get("entries").and_then(|v| v.as_array()).ok_or("bundle has no entries array")?;
        let mut entries = Vec::with_capacity(arr.len());
        for e in arr {
            let address = e.get("address").and_then(|v| v.as_str()).ok_or("entry without address")?;
            if !valid_address(address) {
                return Err(format!("entry has an invalid address: {address:.40}"));
            }
            entries.push(TaintEntry {
                address: address.to_string(),
                category: e.get("category").and_then(|v| v.as_str()).unwrap_or("unclassified").to_string(),
                label: e.get("label").and_then(|v| v.as_str()).map(|s| s.chars().take(200).collect()),
                source: e.get("source").and_then(|v| v.as_str()).map(|s| s.chars().take(200).collect()),
            });
        }
        let tier = j.get("tier").and_then(|v| v.as_str()).unwrap_or("free");
        let publisher = j.get("publisher").and_then(|v| v.as_str()).unwrap_or("");
        let mut set = TaintList::from_entries(entries, 0, tier, publisher);
        set.generated_at = j.get("generated_at").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let declared = j.get("merkle_root").and_then(|v| v.as_str()).ok_or("bundle has no merkle_root")?;
        if declared != set.merkle_root {
            return Err(format!(
                "integrity check failed: bundle declares root {declared:.16}… but its entries hash to {:.16}…",
                set.merkle_root
            ));
        }
        Ok(set)
    }

    pub fn parse_bundle(text: &str) -> Result<TaintList, String> {
        TaintList::from_bundle_json(&Json::parse(text)?)
    }

    pub fn load(path: &str) -> Result<TaintList, String> {
        let text = std::fs::read_to_string(path).map_err(|e| format!("cannot read {path}: {e}"))?;
        TaintList::parse_bundle(&text)
    }

    pub fn save(&self, path: &str) -> Result<(), String> {
        if let Some(dir) = std::path::Path::new(path).parent() {
            std::fs::create_dir_all(dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
        }
        let tmp = format!("{path}.tmp");
        std::fs::write(&tmp, self.to_bundle_json().to_string()).map_err(|e| format!("cannot write {tmp}: {e}"))?;
        std::fs::rename(&tmp, path).map_err(|e| format!("cannot move bundle into place: {e}"))
    }
}

pub fn import_text(text: &str, source: &str) -> (Vec<TaintEntry>, usize) {
    let mut out = Vec::new();
    let mut skipped = 0;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.splitn(3, ',');
        let address = parts.next().unwrap_or("").trim();
        if !valid_address(address) {
            skipped += 1;
            continue;
        }
        let category = parts.next().map(|c| c.trim()).filter(|c| !c.is_empty()).unwrap_or("unclassified");
        let label = parts.next().map(|c| c.trim().to_string()).filter(|c| !c.is_empty());
        out.push(TaintEntry {
            address: address.to_string(),
            category: category.to_ascii_lowercase().chars().take(40).collect(),
            label: label.map(|l| l.chars().take(200).collect()),
            source: Some(source.to_string()),
        });
    }
    (out, skipped)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> TaintList {
        let (e, skipped) = import_text(
            "# comment\nbc1qexampleexampleexample0001,exploit,Fictional exploit\nbad addr,x\n1ExampleLegacyAddress000000001,darknet\n",
            "test",
        );
        assert_eq!(skipped, 1);
        TaintList::from_entries(e, 0, "premium", "tester")
    }

    #[test]
    fn root_is_stable_and_order_independent() {
        let a = sample();
        let mut rev: Vec<TaintEntry> = a.entries.clone();
        rev.reverse();
        let b = TaintList::from_entries(rev, 0, "premium", "tester");
        assert_eq!(a.merkle_root, b.merkle_root);
        assert_eq!(a.merkle_root.len(), 64);
    }

    #[test]
    fn free_and_premium_share_a_root() {
        let p = sample();
        let f = p.strip_premium();
        assert_eq!(p.merkle_root, f.merkle_root);
        assert!(f.entries.iter().all(|e| e.label.is_none()));
    }

    #[test]
    fn bundle_roundtrip_and_tamper_detection() {
        let a = sample();
        let text = a.to_bundle_json().to_string();
        let back = TaintList::parse_bundle(&text).unwrap();
        assert_eq!(back.len(), 2);
        assert_eq!(back.merkle_root, a.merkle_root);
        let tampered = text.replace("exploit", "sanctns");
        assert!(TaintList::parse_bundle(&tampered).unwrap_err().contains("integrity"));
    }

    #[test]
    fn bech32_lookup_is_case_insensitive() {
        let s = sample();
        assert!(s.lookup("BC1QEXAMPLEEXAMPLEEXAMPLE0001").is_some());
        assert!(s.lookup("1examplelegacyaddress000000001").is_none());
        assert!(s.lookup("1ExampleLegacyAddress000000001").is_some());
    }

    #[test]
    fn sources_are_counted_once_per_address() {
        let entry = |address: &str, source: &str| TaintEntry { address: address.into(), category: "sanctions".into(), label: None, source: Some(source.into()) };
        let list = TaintList::from_entries(vec![entry("1ExampleAddressA", "List A; Ransomwhere"), entry("1ExampleAddressB", "List A")], 0, "signed", "t");
        assert_eq!(list.sources(), vec![("List A".to_string(), 2), ("Ransomwhere".to_string(), 1)]);
    }

    #[test]
    fn empty_set_has_a_defined_root() {
        assert_eq!(TaintList::empty().merkle_root.len(), 64);
    }
}
