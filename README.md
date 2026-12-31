# Decred Koban

A pure-Rust, Slint-powered desktop wallet for [Decred](https://decred.org), built on `dcr-purse` and `dcroxide`.

![Decred Koban's Overview dashboard in Obsidian & Koban Gold dark mode](docs/images/overview.png)

## Features

- **Full Decrediton feature parity** (excluding Lightning Network and DCRDEX/Bison Wallet): zero-config SPV sync, optional bundled managed `dcroxide` full node or external RPC, StakeShuffle CoinJoin privacy mixing, VSP directory selector with Auto-VSP staking and live `30D` / `90D` / `1Y` / `ALL` reward curves, Politeia / consensus / treasury governance, multi-wallet & BIP0044 account management, message signing/verification tools, `decred:` payment URI deep-links (`?amount=&op_return=`) with standard 0-DCR `OP_RETURN` outputs (for bridges and protocols such as Rosen Bridge), and **Trezor** & **Ledger** hardware wallet support.
- **Built-in `dcrtime` file timestamping & verification:** Hash local files in streaming 64 KiB chunks (file contents never leave the device) to anchor SHA-256 digests on the Decred blockchain for free, track hourly anchoring in a persisted per-wallet proof ledger, export `.dcrtime.json` proofs, and cryptographically verify Merkle inclusion paths locally (online or offline).
- **Modern seed & recovery ergonomics:** Defaults to **24-word BIP-39 recovery seeds** (SLIP-0044 `m/44'/42'/0'`, compatible with Trezor, Ledger, and `paper.dcr.pw`) with optional BIP-39 passphrases and **33-word Decred PGP seeds** under Advanced, displayed in 3 numbered columns, plus flexible wallet restore birthdays accepting either a block height or `YYYY-MM-DD` date with automatic safety lookbacks.
- **Automation-first defaults:** Zero-config SPV out of the box, one-click automatic StakeShuffle privacy routing, single-input Liquid Reserve auto-staking with automatic healthy low-fee VSP selection, and one-click verified live `.redb` backups.
- **Built-in Tor & SOCKS5 privacy:** Choose between Direct, one-click built-in Tor via **Arti**, or an external SOCKS5 proxy with per-circuit stream isolation and fail-closed clearnet-leak protection.
- **Native Rust aesthetics & speed:** Five Polished Glass themes (**Obsidian & Koban Gold** dark mode, **Washi & Ink** light mode, pure-black **Decred Modern**, **Decred Blue**, and jet-black **Stealth**) rendered with Slint's GPU-accelerated `femtovg` backend (with software fallback), a collapsible floating navigation rail (`Ctrl`/`Cmd`+`B`), a `Ctrl`/`Cmd`+`K` Quick Actions command palette, branded `EcLevel::H` Receive QR PNG/SVG export, HiDPI SVG vector indicators and gauges, and keyboard navigation (`Ctrl`/`Cmd`+`1`–`9` and `Escape`).

## Workspace Crates

| Crate | Purpose |
| --- | --- |
| `koban-core` | Pure-ISC wallet controller, BIP-39 & PGP seed derivation, `dcrtime` proof ledger, domain models, and automation orchestrator (zero Slint/Tokio dependency) |
| `koban-tor` | Embedded Arti Tor client + authenticated ephemeral loopback SOCKS5 bridge with stream isolation |
| `koban-services` | Pure-Rust HTTPS clients for Politeia, the Decred VSP Registry, `dcrtime` v2 timestamping with local SHA-256 Merkle verification, and optional fiat exchange rates |
| `koban-node` | Supervised `dcroxide` full-node child-process lifecycle over loopback TLS JSON-RPC |
| `koban-hw` | Trezor (Direct USB + USB HID + Bridge), Passport Prime (QR / Airlock), Keystone 3 Pro (QR + USB), and Ledger (USB HID + Speculos) hardware wallet transports and Decred signers |
| `koban-ui` | Slint design tokens, vector icons, reusable components, and desktop views |
| `koban-app` | Desktop application entrypoint (`dcr-koban`) |

## Building & Running

```sh
cargo run -p koban-app
```

To enable one-click **Managed `dcroxide` Full Node** mode during local development, build the pinned `dcroxide` sibling binary next to `dcr-koban` (packaged releases bundle `dcroxide` automatically):

```sh
./packaging/build-dcroxide.sh
```

Run checks, unit tests, and integration tests:

```sh
cargo test --locked --workspace
cargo clippy --locked --workspace --all-targets -- -D warnings
```

Build an optimized distribution binary:

```sh
cargo build --profile dist -p koban-app
```

## Desktop Packaging

- **Linux:** Nix flake (`flake.nix` / `flake.lock`), Flatpak manifest (`packaging/pw.dcr.Koban.yml`) + offline `packaging/cargo-sources.py`, Arch AUR (`packaging/aur/PKGBUILD`), desktop entry (`packaging/linux/pw.dcr.Koban.desktop`), AppStream metainfo (`packaging/linux/pw.dcr.Koban.metainfo.xml`), and rendered icon set (`packaging/icons.sh` / `packaging/icons/`).
- **macOS:** Universal `.app` bundle builder (`packaging/macos-bundle.sh`), offline Developer ID signing/notarization (`packaging/macos-sign.sh`), and Homebrew cask (`packaging/homebrew/`).
- **Windows:** Static-CRT standalone `.exe` + per-user Inno Setup 7.1.1 installer (`packaging/windows/dcr-koban.iss`, `packaging/windows-imports.ps1`) and winget manifests (`packaging/winget/manifest/`).
- **CI & Releases:** Multi-platform CI (`.github/workflows/ci.yml`), draft release builder (`.github/workflows/release.yml`), and unified checksum generator (`.github/workflows/checksums.yml`).

## Privacy & Network Security

- **Zero-config SPV** (`purse-spv`) by default, with one-click switching to a **Managed `dcroxide` Full Node** or **External RPC** (`purse-rpcsync`).
- **Built-In Tor via Arti** (`koban-tor`): embeds `arti-client` behind an authenticated ephemeral loopback SOCKS5 bridge (`127.0.0.1:0`) with per-connection `IsolationToken` circuit isolation and a **fail-closed leak guard** that blocks clearnet until Tor circuits are ready.
- **External SOCKS5 Proxy**: supports an external Tor daemon or SOCKS5 proxy with stream isolation across SPV, RPC, VSPs, Politeia, `dcrtime`, and managed `dcroxide`.
- **Strict Privacy Mode**: disables optional fiat exchange rate lookups, Politeia sync, `dcrtime` network requests (offline `.dcrtime.json` Merkle proof verification stays available), and external block explorer links (`data.dcr.pw` default / `dcrdata.org`).

## License & Attribution

Decred Koban source code is licensed under the **ISC License** — see [LICENSE](LICENSE).

Copyright (c) 2026 The Decred Koban developers.

The GUI uses [Slint](https://slint.dev) under its Royalty-Free Desktop License:

<a href="https://slint.dev"><picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/made-with-slint-dark.svg">
  <img src="docs/images/made-with-slint-light.svg" alt="Made with Slint" width="110">
</picture></a>

Bundled typefaces: **Sora** and **JetBrains Mono** (licensed under the SIL Open Font License 1.1; see `crates/koban-ui/assets/fonts/OFL-*.txt`).
