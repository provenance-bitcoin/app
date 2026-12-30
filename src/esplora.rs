use crate::http::{get, parse_url};
use crate::json::Json;
use crate::model::*;
use crate::util::{is_hex64, valid_address};
use std::time::Duration;

pub struct Esplora {
    base: String,
    host: String,
    throttle: Duration,
}

impl Esplora {
    pub fn new(base: &str, throttle_ms: u64) -> Result<Esplora, String> {
        let u = parse_url(base)?;
        Ok(Esplora { base: base.trim_end_matches('/').to_string(), host: u.host, throttle: Duration::from_millis(throttle_ms) })
    }

    fn fetch(&self, path: &str) -> Result<String, String> {
        if !self.throttle.is_zero() {
            std::thread::sleep(self.throttle);
        }
        let (status, body) = get(&format!("{}{}", self.base, path), 30, 16 * 1024 * 1024)?;
        let text = String::from_utf8(body).map_err(|_| "explorer returned non-UTF-8".to_string())?;
        match status {
            200 => Ok(text),
            404 => Err("not found on the explorer".into()),
            429 => Err("rate limited by the explorer: slow down or run your own instance".into()),
            s => Err(format!("explorer answered HTTP {s}: {}", text.chars().take(120).collect::<String>())),
        }
    }
}

fn esplora_block(b: &Json) -> BlockSummary {
    BlockSummary {
        height: b.get("height").and_then(|h| h.as_u64()).unwrap_or(0),
        hash: b.get("id").and_then(|h| h.as_str()).unwrap_or("").to_string(),
        time: b.get("timestamp").and_then(|t| t.as_u64()).unwrap_or(0),
        tx_count: b.get("tx_count").and_then(|t| t.as_u64()).unwrap_or(0),
        size: b.get("size").and_then(|t| t.as_u64()).unwrap_or(0),
    }
}

impl ChainSource for Esplora {
    fn info(&self) -> SourceInfo {
        SourceInfo { kind: "esplora", label: format!("Explorer · {}", self.host), locality: Locality::from_host(&self.host) }
    }

    fn tip_height(&self) -> Result<u64, String> {
        self.fetch("/blocks/tip/height")?.trim().parse().map_err(|_| "bad tip height".to_string())
    }

    fn get_tx(&self, txid: &str) -> Result<Tx, String> {
        if !is_hex64(txid) {
            return Err("refusing to look up a malformed txid".into());
        }
        let j = Json::parse(&self.fetch(&format!("/tx/{txid}"))?)?;
        let mut inputs = Vec::new();
        for vin in j.get("vin").and_then(|v| v.as_array()).ok_or("transaction has no vin")? {
            if vin.get("is_coinbase").and_then(|b| b.as_bool()).unwrap_or(false) {
                inputs.push(TxIn { prev_txid: "coinbase".into(), prev_vout: 0, address: None, value: 0, coinbase: true });
                continue;
            }
            let prevout = vin.get("prevout");
            inputs.push(TxIn {
                prev_txid: vin.get("txid").and_then(|t| t.as_str()).ok_or("input without txid")?.to_string(),
                prev_vout: vin.get("vout").and_then(|v| v.as_u64()).unwrap_or(0) as u32,
                address: prevout.and_then(|p| p.get("scriptpubkey_address")).and_then(|a| a.as_str()).map(|s| s.to_string()),
                value: prevout.and_then(|p| p.get("value")).and_then(|v| v.as_u64()).unwrap_or(0),
                coinbase: false,
            });
        }
        let outputs = j
            .get("vout")
            .and_then(|v| v.as_array())
            .ok_or("transaction has no vout")?
            .iter()
            .map(|o| TxOut {
                address: o.get("scriptpubkey_address").and_then(|a| a.as_str()).map(|s| s.to_string()),
                value: o.get("value").and_then(|v| v.as_u64()).unwrap_or(0),
            })
            .collect();
        let status = j.get("status");
        Ok(Tx {
            txid: txid.to_string(),
            inputs,
            outputs,
            height: status.and_then(|s| s.get("block_height")).and_then(|h| h.as_u64()),
            time: status.and_then(|s| s.get("block_time")).and_then(|h| h.as_u64()),
        })
    }

    fn recent_blocks(&self, from: Option<u64>, count: usize) -> Result<Vec<BlockSummary>, String> {
        let mut out = Vec::new();
        let mut start = from;
        while out.len() < count.min(50) {
            let path = match start {
                Some(h) => format!("/blocks/{h}"),
                None => "/blocks".to_string(),
            };
            let j = Json::parse(&self.fetch(&path)?)?;
            let arr = j.as_array().ok_or("unexpected block list")?;
            if arr.is_empty() {
                break;
            }
            for b in arr {
                if out.len() < count.min(50) {
                    out.push(esplora_block(b));
                }
            }
            let last = out.last().map(|b| b.height).unwrap_or(0);
            if last == 0 {
                break;
            }
            start = Some(last - 1);
        }
        Ok(out)
    }

    fn block(&self, id: &str) -> Result<BlockDetail, String> {
        let hash = if is_hex64(id) {
            id.to_ascii_lowercase()
        } else if !id.is_empty() && id.len() <= 9 && id.bytes().all(|c| c.is_ascii_digit()) {
            self.fetch(&format!("/block-height/{id}"))?.trim().to_string()
        } else {
            return Err("a block is a height or a 64-character hash".into());
        };
        if !is_hex64(&hash) {
            return Err("explorer returned an unexpected block hash".into());
        }
        let b = Json::parse(&self.fetch(&format!("/block/{hash}"))?)?;
        let ids = Json::parse(&self.fetch(&format!("/block/{hash}/txids"))?)?;
        let txids = ids.as_array().ok_or("unexpected txid list")?.iter().filter_map(|t| t.as_str().map(|s| s.to_string())).collect();
        Ok(BlockDetail {
            summary: esplora_block(&b),
            prev_hash: b.get("previousblockhash").and_then(|p| p.as_str()).map(|s| s.to_string()),
            txids,
        })
    }

    fn tx_meta(&self, txid: &str) -> Result<TxMeta, String> {
        if !is_hex64(txid) {
            return Err("malformed txid".into());
        }
        let j = Json::parse(&self.fetch(&format!("/tx/{txid}"))?)?;
        let st = j.get("status");
        let weight = j.get("weight").and_then(|w| w.as_u64());
        Ok(TxMeta {
            block_hash: st.and_then(|s| s.get("block_hash")).and_then(|h| h.as_str()).map(|s| s.to_string()),
            height: st.and_then(|s| s.get("block_height")).and_then(|h| h.as_u64()),
            vsize: weight.map(|w| (w + 3) / 4),
            weight,
        })
    }

    fn address_utxos(&self, address: &str) -> Result<Vec<Utxo>, String> {
        if !valid_address(address) {
            return Err("malformed address".into());
        }
        let j = Json::parse(&self.fetch(&format!("/address/{address}/utxo"))?)?;
        let mut out = Vec::new();
        for u in j.as_array().ok_or("unexpected UTXO response")? {
            out.push(Utxo {
                txid: u.get("txid").and_then(|t| t.as_str()).ok_or("utxo without txid")?.to_string(),
                vout: u.get("vout").and_then(|v| v.as_u64()).unwrap_or(0) as u32,
                value: u.get("value").and_then(|v| v.as_u64()).unwrap_or(0),
                height: u.get("status").and_then(|s| s.get("block_height")).and_then(|h| h.as_u64()),
            });
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn locality_follows_host() {
        assert_eq!(Esplora::new("http://127.0.0.1:3000", 0).unwrap().info().locality, Locality::Local);
        assert!(matches!(Esplora::new("https://mempool.space/api", 0).unwrap().info().locality, Locality::Remote(_)));
    }
}
