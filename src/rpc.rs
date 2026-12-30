use crate::http::{base64, http_request, parse_url, Url};
use crate::json::{obj, Json};
use crate::model::*;
use crate::util::is_hex64;
use std::time::Duration;

pub struct CoreRpc {
    url: Url,
    auth: String,
}

impl CoreRpc {
    pub fn new(url: &str, cookie_file: Option<&str>) -> Result<CoreRpc, String> {
        let u = parse_url(url)?;
        if u.https {
            return Err("Bitcoin Core's RPC port speaks plain HTTP. Use http://127.0.0.1:8332, or an SSH tunnel for remote nodes.".into());
        }
        let creds = if let Some(path) = cookie_file {
            std::fs::read_to_string(path)
                .map_err(|e| format!("cannot read RPC cookie {path}: {e}"))?
                .trim()
                .to_string()
        } else {
            match (std::env::var("HOB_RPC_USER"), std::env::var("HOB_RPC_PASS")) {
                (Ok(u), Ok(p)) => format!("{u}:{p}"),
                _ => return Err("RPC credentials missing: pass --rpc-cookie <path to .cookie> or set HOB_RPC_USER and HOB_RPC_PASS".into()),
            }
        };
        Ok(CoreRpc { url: u, auth: format!("Basic {}", base64(creds.as_bytes())) })
    }

    fn call(&self, method: &str, params: Json, timeout: Duration) -> Result<Json, String> {
        let body = obj(vec![("jsonrpc", Json::s("1.0")), ("id", Json::s("hob")), ("method", Json::s(method)), ("params", params)])
            .to_string();
        let (status, bytes) = http_request(
            "POST",
            &self.url,
            &[("Authorization", self.auth.clone()), ("Content-Type", "application/json".to_string())],
            Some(body.as_bytes()),
            timeout,
            64 * 1024 * 1024,
        )?;
        let text = String::from_utf8(bytes).map_err(|_| "node returned non-UTF-8".to_string())?;
        if status == 401 {
            return Err("the node rejected the RPC credentials".into());
        }
        let j = Json::parse(&text).map_err(|e| format!("node returned unreadable JSON (HTTP {status}): {e}"))?;
        if let Some(err) = j.get("error").filter(|e| !e.is_null()) {
            let msg = err.get("message").and_then(|m| m.as_str()).unwrap_or("unknown RPC error");
            let code = err.get("code").and_then(|c| c.as_f64()).unwrap_or(0.0) as i64;
            return Err(if code == -5 {
                format!("{msg} (is the node running with txindex=1 and unpruned?)")
            } else {
                msg.to_string()
            });
        }
        j.get("result").cloned().ok_or_else(|| "node response had no result".to_string())
    }
}

fn sats(v: &Json) -> Option<u64> {
    v.as_f64().map(|f| (f * 1e8).round() as u64)
}

fn block_summary(b: &Json, hash: &str, height: u64) -> BlockSummary {
    BlockSummary {
        height: b.get("height").and_then(|h| h.as_u64()).unwrap_or(height),
        hash: hash.to_string(),
        time: b.get("time").and_then(|t| t.as_u64()).unwrap_or(0),
        tx_count: b.get("nTx").and_then(|n| n.as_u64()).unwrap_or_else(|| b.get("tx").and_then(|t| t.as_array()).map(|a| a.len() as u64).unwrap_or(0)),
        size: b.get("size").and_then(|n| n.as_u64()).unwrap_or(0),
    }
}

fn spk_address(spk: &Json) -> Option<String> {
    if let Some(a) = spk.get("address").and_then(|a| a.as_str()) {
        return Some(a.to_string());
    }
    spk.get("addresses").and_then(|a| a.at(0)).and_then(|a| a.as_str()).map(|s| s.to_string())
}

impl ChainSource for CoreRpc {
    fn info(&self) -> SourceInfo {
        SourceInfo {
            kind: "rpc",
            label: format!("Bitcoin Core · {}:{}", self.url.host, self.url.port),
            locality: Locality::from_host(&self.url.host),
        }
    }

    fn tip_height(&self) -> Result<u64, String> {
        self.call("getblockcount", Json::Arr(vec![]), Duration::from_secs(30))?
            .as_u64()
            .ok_or_else(|| "unexpected getblockcount result".into())
    }

    fn get_tx(&self, txid: &str) -> Result<Tx, String> {
        if !is_hex64(txid) {
            return Err("refusing to look up a malformed txid".into());
        }
        let r = self.call("getrawtransaction", Json::Arr(vec![Json::s(txid), Json::n(2.0)]), Duration::from_secs(60))?;
        let mut inputs = Vec::new();
        for vin in r.get("vin").and_then(|v| v.as_array()).ok_or("transaction has no vin")? {
            if vin.get("coinbase").is_some() {
                inputs.push(TxIn { prev_txid: "coinbase".into(), prev_vout: 0, address: None, value: 0, coinbase: true });
                continue;
            }
            let prevout = vin.get("prevout").ok_or(
                "node did not return prevout data (needs Bitcoin Core 25+ and txindex=1)".to_string(),
            )?;
            let prev_txid = vin.get("txid").and_then(|t| t.as_str()).ok_or("input without txid")?.to_string();
            inputs.push(TxIn {
                prev_txid,
                prev_vout: vin.get("vout").and_then(|v| v.as_u64()).unwrap_or(0) as u32,
                address: prevout.get("scriptPubKey").and_then(spk_address),
                value: prevout.get("value").and_then(sats).unwrap_or(0),
                coinbase: false,
            });
        }
        let outputs = r
            .get("vout")
            .and_then(|v| v.as_array())
            .ok_or("transaction has no vout")?
            .iter()
            .map(|o| TxOut { address: o.get("scriptPubKey").and_then(spk_address), value: o.get("value").and_then(sats).unwrap_or(0) })
            .collect();
        Ok(Tx { txid: txid.to_string(), inputs, outputs, height: None, time: r.get("blocktime").and_then(|t| t.as_u64()) })
    }

    fn recent_blocks(&self, from: Option<u64>, count: usize) -> Result<Vec<BlockSummary>, String> {
        let tip = self.tip_height()?;
        let start = from.unwrap_or(tip).min(tip);
        let mut out = Vec::new();
        for i in 0..count.min(50) as u64 {
            if i > start {
                break;
            }
            let h = start - i;
            let hash = self.call("getblockhash", Json::Arr(vec![Json::n(h as f64)]), Duration::from_secs(30))?;
            let hash = hash.as_str().ok_or("bad block hash")?.to_string();

            let b = self.call("getblock", Json::Arr(vec![Json::s(&hash), Json::n(1.0)]), Duration::from_secs(60))?;
            out.push(block_summary(&b, &hash, h));
        }
        Ok(out)
    }

    fn block(&self, id: &str) -> Result<BlockDetail, String> {
        let hash = if is_hex64(id) {
            id.to_ascii_lowercase()
        } else if !id.is_empty() && id.len() <= 9 && id.bytes().all(|c| c.is_ascii_digit()) {
            let h: f64 = id.parse().map_err(|_| "bad height".to_string())?;
            self.call("getblockhash", Json::Arr(vec![Json::n(h)]), Duration::from_secs(30))?
                .as_str()
                .ok_or("bad block hash")?
                .to_string()
        } else {
            return Err("a block is a height or a 64-character hash".into());
        };
        let b = self.call("getblock", Json::Arr(vec![Json::s(&hash), Json::n(1.0)]), Duration::from_secs(60))?;
        let height = b.get("height").and_then(|h| h.as_u64()).unwrap_or(0);
        let txids = b
            .get("tx")
            .and_then(|t| t.as_array())
            .map(|a| a.iter().filter_map(|t| t.as_str().map(|s| s.to_string())).collect())
            .unwrap_or_default();
        Ok(BlockDetail {
            summary: block_summary(&b, &hash, height),
            prev_hash: b.get("previousblockhash").and_then(|p| p.as_str()).map(|s| s.to_string()),
            txids,
        })
    }

    fn tx_meta(&self, txid: &str) -> Result<TxMeta, String> {
        if !is_hex64(txid) {
            return Err("malformed txid".into());
        }
        let r = self.call("getrawtransaction", Json::Arr(vec![Json::s(txid), Json::n(1.0)]), Duration::from_secs(60))?;
        let mut m = TxMeta {
            block_hash: r.get("blockhash").and_then(|h| h.as_str()).map(|s| s.to_string()),
            vsize: r.get("vsize").and_then(|v| v.as_u64()),
            weight: r.get("weight").and_then(|v| v.as_u64()),
            height: None,
        };
        if let Some(conf) = r.get("confirmations").and_then(|c| c.as_u64()) {
            if conf > 0 {
                m.height = self.tip_height().ok().map(|t| (t + 1).saturating_sub(conf));
            }
        }
        Ok(m)
    }

    fn address_utxos(&self, address: &str) -> Result<Vec<Utxo>, String> {
        if !crate::util::valid_address(address) {
            return Err("malformed address".into());
        }
        let desc = format!("addr({address})");
        let r = self.call(
            "scantxoutset",
            Json::Arr(vec![Json::s("start"), Json::Arr(vec![Json::s(&desc)])]),
            Duration::from_secs(30 * 60),
        )?;
        let mut out = Vec::new();
        for u in r.get("unspents").and_then(|v| v.as_array()).cloned().unwrap_or_default() {
            out.push(Utxo {
                txid: u.get("txid").and_then(|t| t.as_str()).ok_or("unspent without txid")?.to_string(),
                vout: u.get("vout").and_then(|v| v.as_u64()).unwrap_or(0) as u32,
                value: u.get("amount").and_then(sats).unwrap_or(0),
                height: u.get("height").and_then(|h| h.as_u64()),
            });
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn refuses_https_and_missing_credentials() {
        assert!(CoreRpc::new("https://node.example:8332", Some("/nonexistent")).is_err());
        std::env::remove_var("HOB_RPC_USER");
        std::env::remove_var("HOB_RPC_PASS");
        match CoreRpc::new("http://127.0.0.1:8332", None) {
            Err(e) => assert!(e.contains("credentials")),
            Ok(_) => panic!("expected a credentials error"),
        }
    }
    #[test]
    fn sat_conversion_is_exact() {
        assert_eq!(sats(&Json::n(0.00000001)), Some(1));
        assert_eq!(sats(&Json::n(0.29999999)), Some(29_999_999));
        assert_eq!(sats(&Json::n(21_000_000.0)), Some(2_100_000_000_000_000));
    }
}
