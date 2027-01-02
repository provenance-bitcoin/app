# Provenance

**By House of Bitcoin.** A bitcoin explorer and purity assay for people who need to know where their coins have been.

Read-only. It never creates, signs or broadcasts a transaction. Searches stay on your machine.

- **Explore** blocks, transactions and addresses, and trace any input back toward the coinbase that minted it.
- **Assay** an address, transaction or output against a taint list: a fineness out of 1000 and a karat figure, with every exposure shown.
- **Certify**: export an assay as a PDF certificate (with a SHA-256 fingerprint of the data), CSV or JSON.
- **Label** transactions, outputs and addresses; export them as BIP-329.
- **Stay current**: the app checks for the latest taint list and verifies it against its Merkle root before using it.

Open source so it can be verified. The taint list itself (the vault) is House of Bitcoin's data and is not in this repository.

## Install

Download the installer for your system from the Releases page. Nothing else is needed.

On first launch the app connects to the House of Bitcoin explorer and downloads the free taint list. Choose **Settings** to use your own Bitcoin Core node instead, which makes every lookup private to your machine.

## Privacy

| Node | Who can see your searches |
|---|---|
| Your own Bitcoin Core | nobody |
| Your own electrs / Esplora | nobody |
| House of Bitcoin explorer (default) | House of Bitcoin, which does not log queries |
| A public explorer | that explorer's operator |

The app shows the real answer for the node you are connected to, derived from the address. The taint list is downloaded; matching happens locally, so the list never learns what you looked up.

## Using your own node

Bitcoin Core 25 or newer, unpruned, with `txindex=1` and `server=1`. Core has no address index, so an address search is a UTXO scan that can take minutes; transaction and output lookups are fast. For fast address search, run an Esplora-compatible indexer (electrs) beside Core and choose **Explorer** in Settings.

## How the assay works

Haircut taint. Each output inherits the value-weighted exposure of its inputs. An input held by a listed address counts as fully exposed and ends that branch. A coinbase input is clean. Anything beyond the hop or transaction limit is reported as **unexplored**, never as clean.

Verdicts: `pure`, `trace` (under 10% exposed), `tainted` (10% or more, or the address itself is listed), `inconclusive`, `unassayed` (no list loaded), `empty`. A fineness is only certified when the verdict supports a number.

It is a risk indicator, not proof of wrongdoing, and not legal advice. A listed address is only as good as the list.

## Publishing the taint list

See [docs/taint-list-format.md](docs/taint-list-format.md): the CSV format, how to build and serve the bundle, the endpoints, and the TLS proxy.

## Build from source

You only need this to develop or to build your own copy.

```
cargo test                     # engine
cd app
npm install
npx tauri icon icon-source.png
npx tauri dev                  # run the app
```

Needs Rust and Node. Windows needs the Visual Studio C++ build tools; macOS needs `xcode-select --install`; Linux needs `libwebkit2gtk-4.1-dev libappindicator3-dev librsvg2-dev patchelf`.

To develop the interface in a browser without the desktop shell:

```
cargo run --example devbridge -- app/ui 8790
```

Releases are built by GitHub Actions (`.github/workflows/release.yml`) for Windows, macOS and Linux. Run the workflow from the Actions tab, or push a tag such as `v1.0.0` to also create a draft release. Unsigned builds show an "unidentified developer" warning until signing certificates are added.

## Command line

```
hob check <address|txid|txid:vout> [--rpc-url URL --rpc-cookie PATH | --esplora-url URL] [--json]
hob sync --from https://api.houseofbitcoin.com [--token T] [--pin-root HEX]
hob taint import vault.csv --out taint-list.json --tier premium
hob taint info
hob serve --taint-list taint-list.json --esplora-url http://127.0.0.1:3000
```

## Layout

```
src/            engine: trace, taint list, node clients, API, PDF, sync, server
app/ui/         interface (HTML, CSS, JS; no build step)
app/src-tauri/  desktop shell (Tauri)
examples/       browser development bridge
docs/           taint list format and publishing
```

## Security

- Core RPC credentials come from a cookie file or environment variables; HTTPS to Core is refused (use a tunnel).
- Inputs are validated before they reach a node; the interface builds its DOM with `textContent` only, so nothing from a node or a list can inject markup.
- The cloud server never writes a query, address or txid to disk or logs. Bearer tokens are compared in constant time and passed to `curl` over stdin, not on the command line.
- Settings and labels are stored in `~/.hob/` with owner-only permissions.
- HTTPS is done through the system `curl` rather than hand-written TLS.

## Known limits

- Taint lists are not yet digitally signed. Authenticity today is the Merkle root plus pinning.
- Address search covers unspent outputs only. There is no address clustering or change-address heuristic.
- One taint model (haircut). Poison and FIFO give different numbers for mixed outputs.
- The Core and Esplora clients were tested against mock servers that speak the documented formats, not a live mainnet node.
- PDF certificates are fingerprinted, not digitally signed.

## Licence

MIT. See [LICENSE](LICENSE).
