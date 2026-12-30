use crate::esplora::Esplora;
use crate::http::parse_url;
use crate::model::{ChainSource, Locality};
use crate::rpc::CoreRpc;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Core,
    Explorer,
}

pub fn build(kind: Kind, rpc_url: &str, cookie: &str, esplora_url: &str) -> Result<Box<dyn ChainSource>, String> {
    match kind {
        Kind::Core => {
            let c = cookie.trim();
            Ok(Box::new(CoreRpc::new(rpc_url.trim(), if c.is_empty() { None } else { Some(c) })?))
        }
        Kind::Explorer => {
            let url = &normalize_explorer(esplora_url);
            let remote = matches!(Locality::from_host(&parse_url(url)?.host), Locality::Remote(_));
            Ok(Box::new(Esplora::new(url, if remote { 150 } else { 0 })?))
        }
    }
}

pub fn normalize_explorer(input: &str) -> String {
    let mut url = input.trim().trim_end_matches('/').to_string();
    if url.is_empty() {
        return url;
    }
    if !url.contains("://") {
        let local = url.starts_with("localhost") || url.starts_with("127.");
        url = format!("{}://{url}", if local { "http" } else { "https" });
    }
    if matches!(url.as_str(), "https://mempool.space" | "https://blockstream.info") {
        url.push_str("/api");
    }
    url
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explorer_locality_follows_host() {
        let local = build(Kind::Explorer, "", "", "http://127.0.0.1:3000").unwrap();
        assert_eq!(local.info().locality, Locality::Local);
        let remote = build(Kind::Explorer, "", "", "https://example.org/api").unwrap();
        assert!(matches!(remote.info().locality, Locality::Remote(_)));
    }

    #[test]
    fn completes_short_addresses() {
        assert_eq!(normalize_explorer("node.houseofbitcoin.org"), "https://node.houseofbitcoin.org");
        assert_eq!(normalize_explorer(" mempool.space/ "), "https://mempool.space/api");
        assert_eq!(normalize_explorer("https://mempool.space/api"), "https://mempool.space/api");
        assert_eq!(normalize_explorer("127.0.0.1:3000"), "http://127.0.0.1:3000");
    }

    #[test]
    fn rejects_garbage_urls() {
        assert!(build(Kind::Explorer, "", "", "ftp://garbage").is_err());
    }
}
