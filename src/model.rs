#[derive(Clone, Debug)]
pub struct TxIn {
    pub prev_txid: String,
    pub prev_vout: u32,

    pub address: Option<String>,
    pub value: u64,
    pub coinbase: bool,
}

#[derive(Clone, Debug)]
pub struct TxOut {
    pub address: Option<String>,
    pub value: u64,
}

#[derive(Clone, Debug)]
pub struct Tx {
    pub txid: String,
    pub inputs: Vec<TxIn>,
    pub outputs: Vec<TxOut>,
    pub height: Option<u64>,
    pub time: Option<u64>,
}

impl Tx {
    pub fn is_coinbase(&self) -> bool {
        self.inputs.iter().any(|i| i.coinbase)
    }
}

#[derive(Clone, Debug)]
pub struct Utxo {
    pub txid: String,
    pub vout: u32,
    pub value: u64,
    pub height: Option<u64>,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Locality {

    Local,

    Lan(String),

    Remote(String),
}

impl Locality {
    pub fn from_host(host: &str) -> Locality {
        let h = host.trim_matches(|c| c == '[' || c == ']').to_ascii_lowercase();
        if h == "localhost" || h == "::1" || h.starts_with("127.") {
            return Locality::Local;
        }
        if h.ends_with(".local") || h.starts_with("10.") || h.starts_with("192.168.") {
            return Locality::Lan(host.to_string());
        }
        if let Some(rest) = h.strip_prefix("172.") {
            if let Some(Ok(n)) = rest.split('.').next().map(|x| x.parse::<u8>()) {
                if (16..=31).contains(&n) {
                    return Locality::Lan(host.to_string());
                }
            }
        }
        Locality::Remote(host.to_string())
    }

    pub fn code(&self) -> &'static str {
        match self {
            Locality::Local => "local",
            Locality::Lan(_) => "lan",
            Locality::Remote(_) => "remote",
        }
    }

    pub fn note(&self) -> String {
        match self {
            Locality::Local => "Zero-knowledge: searches stay on this machine.".into(),
            Locality::Lan(h) => format!("Searches go to {h} on your private network."),
            Locality::Remote(h) => format!(
                "Searches are visible to {h}. Point the app at your own node for zero-knowledge."
            ),
        }
    }
}

pub struct SourceInfo {
    pub kind: &'static str,
    pub label: String,
    pub locality: Locality,
}

#[derive(Clone, Debug)]
pub struct BlockSummary {
    pub height: u64,
    pub hash: String,
    pub time: u64,
    pub tx_count: u64,
    pub size: u64,
}

#[derive(Clone, Debug)]
pub struct BlockDetail {
    pub summary: BlockSummary,
    pub prev_hash: Option<String>,
    pub txids: Vec<String>,
}

#[derive(Clone, Debug, Default)]
pub struct TxMeta {
    pub block_hash: Option<String>,
    pub height: Option<u64>,
    pub vsize: Option<u64>,
    pub weight: Option<u64>,
}

pub trait ChainSource: Send + Sync {
    fn info(&self) -> SourceInfo;
    fn tip_height(&self) -> Result<u64, String>;
    fn get_tx(&self, txid: &str) -> Result<Tx, String>;
    fn address_utxos(&self, address: &str) -> Result<Vec<Utxo>, String>;

    fn recent_blocks(&self, _from: Option<u64>, _count: usize) -> Result<Vec<BlockSummary>, String> {
        Err("this source cannot list blocks".into())
    }

    fn block(&self, _id: &str) -> Result<BlockDetail, String> {
        Err("this source cannot show blocks".into())
    }
    fn tx_meta(&self, _txid: &str) -> Result<TxMeta, String> {
        Ok(TxMeta::default())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn locality() {
        assert_eq!(Locality::from_host("127.0.0.1"), Locality::Local);
        assert_eq!(Locality::from_host("localhost"), Locality::Local);
        assert_eq!(Locality::from_host("[::1]"), Locality::Local);
        assert!(matches!(Locality::from_host("192.168.1.20"), Locality::Lan(_)));
        assert!(matches!(Locality::from_host("172.20.0.5"), Locality::Lan(_)));
        assert!(matches!(Locality::from_host("172.32.0.5"), Locality::Remote(_)));
        assert!(matches!(Locality::from_host("mempool.space"), Locality::Remote(_)));
    }
}
