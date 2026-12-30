use crate::taint_list::{TaintEntry, TaintList};
use crate::model::*;
use std::collections::HashMap;

fn btc(x: f64) -> u64 {
    (x * 1e8).round() as u64
}

pub const TIP: u64 = 900_000;

pub struct Fixture {
    txs: HashMap<String, Tx>,
    utxos: HashMap<String, Vec<Utxo>>,
}

struct Builder {
    txs: HashMap<String, Tx>,
    utxos: HashMap<String, Vec<Utxo>>,
    height: u64,
}

impl Builder {
    fn coinbase(&mut self, id: &str, to: &str, amount: f64) {
        self.height += 10;
        let tx = Tx {
            txid: id.into(),
            inputs: vec![TxIn { prev_txid: "coinbase".into(), prev_vout: 0, address: None, value: 0, coinbase: true }],
            outputs: vec![TxOut { address: Some(to.into()), value: btc(amount) }],
            height: Some(self.height),
            time: None,
        };
        self.txs.insert(id.into(), tx);
    }

    fn spend(&mut self, id: &str, ins: &[(&str, u32)], outs: &[(&str, f64)]) {
        self.height += 10;
        let inputs = ins
            .iter()
            .map(|(prev, n)| {
                let o = &self.txs[*prev].outputs[*n as usize];
                TxIn { prev_txid: (*prev).into(), prev_vout: *n, address: o.address.clone(), value: o.value, coinbase: false }
            })
            .collect();
        let outputs = outs.iter().map(|(a, v)| TxOut { address: Some((*a).into()), value: btc(*v) }).collect();
        self.txs.insert(id.into(), Tx { txid: id.into(), inputs, outputs, height: Some(self.height), time: None });
    }

    fn unspent(&mut self, txid: &str, vout: u32) {
        let tx = &self.txs[txid];
        let out = &tx.outputs[vout as usize];
        let addr = out.address.clone().unwrap();
        self.utxos.entry(addr).or_default().push(Utxo { txid: txid.into(), vout, value: out.value, height: tx.height });
    }
}

impl Fixture {
    pub fn new() -> Fixture {
        let mut b = Builder { txs: HashMap::new(), utxos: HashMap::new(), height: 700_000 };

        b.coinbase("fxcba", "fxminera", 50.0);
        b.spend("fxa1", &[("fxcba", 0)], &[("fxhopa1", 49.99)]);
        b.spend("fxa2", &[("fxa1", 0)], &[("fxhopa2", 49.98)]);
        b.spend("fxa3", &[("fxa2", 0)], &[("fxpurevault", 49.97)]);
        b.unspent("fxa3", 0);

        b.coinbase("fxcbb", "fxminerb", 7.0);
        b.spend("fxb1", &[("fxcbb", 0)], &[("fxhopb1", 6.999)]);
        b.coinbase("fxcbx", "fxexchangehotwallet", 100.0);
        b.spend("fxhack", &[("fxcbx", 0)], &[("fxexchangehack01", 3.0), ("fxhackrest", 96.99)]);
        b.spend("fxb2", &[("fxhack", 0)], &[("fxhopb2", 2.999)]);
        b.spend("fxb3", &[("fxb1", 0), ("fxb2", 0)], &[("fxalloyedvault", 9.997)]);
        b.unspent("fxb3", 0);

        b.coinbase("fxcbc", "fxminerc", 12.0);
        let mut prev = "fxcbc".to_string();
        for i in 1..=20 {
            let id = format!("fxc{i}");
            let to = if i == 20 { "fxunwoundvault".to_string() } else { format!("fxpeel{i}") };
            let value = 12.0 - 0.001 * i as f64;
            b.spend(&id, &[(prev.as_str(), 0)], &[(to.as_str(), value)]);
            prev = id;
        }
        b.unspent("fxc20", 0);

        b.coinbase("fxcbd", "fxminerd", 24.0);
        b.spend("fxd1", &[("fxcbd", 0)], &[("fxhopd1", 23.999)]);
        b.coinbase("fxcbm", "fxmarketfloat", 50.0);
        b.spend("fxdm1", &[("fxcbm", 0)], &[("fxdarknetmarket07", 1.0), ("fxmarketrest", 48.99)]);
        b.spend("fxd2", &[("fxdm1", 0)], &[("fxhopd2", 0.999)]);
        b.spend("fxd2b", &[("fxd2", 0)], &[("fxhopd2b", 0.998)]);
        b.spend("fxd3", &[("fxd1", 0), ("fxd2b", 0)], &[("fxtracevault", 24.99)]);
        b.unspent("fxd3", 0);

        b.coinbase("fxcbe", "fxminere", 5.0);
        b.spend("fxe1", &[("fxcbe", 0)], &[("fxsanctioned03", 4.999)]);
        b.unspent("fxe1", 0);

        Fixture { txs: b.txs, utxos: b.utxos }
    }

    pub fn taint_list() -> TaintList {
        let e = |a: &str, c: &str, l: &str| TaintEntry {
            address: a.into(),
            category: c.into(),
            label: Some(l.into()),
            source: Some("fixture".into()),
        };
        TaintList::from_entries(
            vec![
                e("fxexchangehack01", "exploit", "fictional exchange exploit"),
                e("fxdarknetmarket07", "darknet", "fictional darknet marketplace"),
                e("fxsanctioned03", "sanctions", "fictional sanctioned entity"),
            ],
            1_761_782_400,
            "premium",
            "fixture",
        )
    }
}

impl ChainSource for Fixture {
    fn info(&self) -> SourceInfo {
        SourceInfo { kind: "fixture", label: "Fixture chain (synthetic)".into(), locality: Locality::Local }
    }
    fn tip_height(&self) -> Result<u64, String> {
        Ok(TIP)
    }
    fn get_tx(&self, txid: &str) -> Result<Tx, String> {
        self.txs.get(txid).cloned().ok_or_else(|| "unknown transaction in the fixture".to_string())
    }
    fn address_utxos(&self, address: &str) -> Result<Vec<Utxo>, String> {
        Ok(self.utxos.get(address).cloned().unwrap_or_default())
    }
}
