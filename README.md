# Provenance

Trace any Bitcoin address, transaction or output back toward its coinbase, screen it against sanctions and ransomware addresses, and export a report.

**Version 0.1.1.** Mainnet. Read-only: it never creates, signs or broadcasts a transaction, and never asks for a private key or seed phrase.

[Website](https://provenancebitcoin.com) · [Download](https://github.com/provenance-bitcoin/app/releases/latest) · [Legal & privacy](https://houseofbitcoin.com/legal)

- **Purity Check**: screen an address, transaction or output, or up to 100 addresses in one run.
- **Explore** blocks, transactions and addresses, and follow inputs in the transaction graph.
- **Address Book**: label addresses, re-screen them together and produce a statement of funds.
- **Export** PDF, Word and spreadsheet reports, CSV, a JSON record file with a SHA-256 fingerprint, and BIP-329 labels.
- **Stay current**: list updates are checked against House of Bitcoin's signature before use.

## Install

Download the file for your system from [Releases](https://github.com/provenance-bitcoin/app/releases/latest). HTTPS connections use the system `curl`.

Check the download against `SHA256SUMS`, and check that file's signature:

```
gpg --import provenance-release-key.asc
gpg --verify SHA256SUMS.asc SHA256SUMS
```

The key is at <https://provenancebitcoin.com/provenance-release-key.asc>. Primary key fingerprint:

```
CD25 8049 8E31 17E6 D9CB  0720 C7BD E574 3EDE 1667
```

On first launch the app connects to the House of Bitcoin node (`node.houseofbitcoin.org`) and downloads the public list. Open **Settings** to use your own instead.

## Privacy

Most people don't run a node, so the app works out of the box with the House of Bitcoin public node. If you don't want your lookups leaving your device, connect your own node on the same machine.

| Node | Who receives your lookups |
|---|---|
| House of Bitcoin public node (default) | House of Bitcoin and its infrastructure providers |
| Your own node on this machine | nobody else |

Matching against the list always happens on your computer. See the [privacy notice](https://houseofbitcoin.com/legal#privacy).

## Using your own node

Bitcoin Core 25 or newer, unpruned, with `server=1` and `txindex=1`. Core has no address index, so an address search scans the UTXO set and can take minutes. For fast address search, run an Esplora-compatible indexer beside Core and choose **Explorer** in Settings.

## Results

| Result | Meaning |
|---|---|
| **Direct match** | the subject, or an address holding these funds, is on the list |
| **Exposure** | some of the traced value comes from, or goes to, a listed address |
| **No findings** | nothing matched within the history traced |
| **Not assessed** | no list, a list not confirmed within 72 hours, nothing to trace, or too much history untraced |

The list covers addresses from public sanctions lists and [Ransomwhere](https://ransomwhe.re/). It does not cover every theft, scam or illicit service.

Tracing is proportional (haircut): each output inherits the value-weighted exposure of its inputs. An input from a listed address counts as fully exposed and ends that branch. History beyond the hop or transaction limit is untraced. An address check covers unspent outputs only, the 25 largest.

## Important

A result is a risk indicator based on one list at one moment. No findings does not mean coins are clean or lawful, and a match is not proof of wrongdoing. This is not financial, legal, tax or compliance advice, and not a sanctions screening service. Do not rely on it to meet a legal or regulatory obligation. Full terms: <https://houseofbitcoin.com/legal>.

## Command line

```
hob check <address|txid|txid:vout> [--rpc-url URL --rpc-cookie PATH | --esplora-url URL] [--json]
hob taint import list.csv --out taint-list.json
hob taint info
hob serve --taint-list taint-list.json --esplora-url http://127.0.0.1:3000
```

`hob check` uses the House of Bitcoin node unless you pass another, and reads the list in `~/.hob/taint-list.json`.

## Build from source

Needs Rust and Node. Windows needs the Visual Studio C++ build tools; macOS needs `xcode-select --install`; Linux needs `libwebkit2gtk-4.1-dev libappindicator3-dev librsvg2-dev patchelf`.

```
cargo test                     # engine
cd app
npm install
npx tauri icon icon-source.png
npx tauri dev                  # run the app
```

Releases are built by running the `build` workflow (`.github/workflows/main.yml`) from the Actions tab.

## Layout

```
src/            engine: trace, taint list, node clients, API, PDF, sync, server
app/ui/         interface (HTML, CSS, JS; no build step)
app/src-tauri/  desktop shell (Tauri)
```

## Security

Please report vulnerabilities privately. See [SECURITY.md](SECURITY.md).

## Licence and credits

Code: MIT, see [LICENSE](LICENSE). The licence covers the code, not the list data or the House of Bitcoin name and logos. Data credits: [NOTICE.md](NOTICE.md).
