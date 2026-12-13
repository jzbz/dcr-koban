# Decred Koban

A pure-Rust, Slint-powered desktop wallet for [Decred](https://decred.org), built on `dcr-purse` and `dcroxide`.

## Design Goals

- **Full Decrediton feature parity** (excluding Lightning Network and DCRDEX/Bison Wallet): SPV sync, optional bundled managed `dcroxide` full node, StakeShuffle CoinJoin privacy mixing, VSP and solo staking, automated ticket buying, Politeia / consensus / treasury governance, multi-wallet & account management, signing/verification tools, and Trezor & Ledger hardware wallet support.
- **Automation-first defaults:** Zero-config SPV out of the box, one-click automatic StakeShuffle privacy routing, single-input Liquid Reserve auto-staking with automatic VSP health selection, and one-click verified live `.redb` backups.
- **Built-in Tor & SOCKS5 privacy:** Choose between Direct, one-click built-in Tor via **Arti**, or an external SOCKS5 proxy with per-circuit stream isolation and fail-closed clearnet-leak protection.
- **Native Rust aesthetics & speed:** Dual themes (**Obsidian & Koban Gold** dark mode and **Washi & Ink** light mode) rendered with Slint's native GPU-accelerated backend (`femtovg` + software fallback).

## Workspace Crates

| Crate | Purpose |
| --- | --- |
| `koban-core` | Pure-ISC wallet controller, domain models, and automation orchestrator (zero Slint/Tokio dependency) |
| `koban-tor` | Embedded Arti Tor client + authenticated ephemeral loopback SOCKS5 bridge with stream isolation |
| `koban-services` | Pure-Rust HTTPS clients for Politeia, Decred VSP Registry, and optional fiat exchange rates |
| `koban-node` | Supervised `dcroxide` full-node child-process lifecycle (pipe IPC) and external RPC support |
| `koban-hw` | Trezor (Bridge + USB HID) and Ledger (USB HID + Speculos) hardware wallet transports and Decred signers |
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
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

Build an optimized distribution binary:

```sh
cargo build --profile dist -p koban-app
```

## Desktop Packaging

- **Linux:** Nix flake (`flake.nix` / `flake.lock`), Flatpak manifest (`packaging/pw.dcr.Koban.yml`) + offline `packaging/cargo-sources.py`, Arch AUR (`packaging/aur/PKGBUILD`), desktop entry (`packaging/linux/pw.dcr.Koban.desktop`), AppStream metainfo (`packaging/linux/pw.dcr.Koban.metainfo.xml`), and rendered icon set (`packaging/icons.sh` / `packaging/icons/`).
- **macOS:** Universal `.app` bundle builder (`packaging/macos-bundle.sh`), offline Developer ID signing/notarization (`packaging/macos-sign.sh`), and Homebrew cask (`packaging/homebrew/`).
- **Windows:** Static-CRT standalone `.exe` + per-user Inno Setup 7.1.0 installer (`packaging/windows/dcr-koban.iss`, `packaging/windows-imports.ps1`) and winget manifests (`packaging/winget/manifest/`).
- **CI & Releases:** Multi-platform CI (`.github/workflows/ci.yml`), draft release builder (`.github/workflows/release.yml`), and unified checksum generator (`.github/workflows/checksums.yml`).

## Privacy & Network Security

- **Zero-config SPV** (`purse-spv`) by default, with one-click switching to a **Managed `dcroxide` Full Node** or **External RPC** (`purse-rpcsync`).
- **Built-In Tor via Arti** (`koban-tor`): embeds `arti-client` behind an authenticated ephemeral loopback SOCKS5 bridge (`127.0.0.1:0`) with per-connection `IsolationToken` circuit isolation and a **fail-closed leak guard** that blocks clearnet until Tor circuits are ready.
- **External SOCKS5 Proxy**: supports an external Tor daemon or SOCKS5 proxy with stream isolation across SPV, RPC, VSPs, Politeia, and managed `dcroxide`.
- **Strict Privacy Mode**: disables optional fiat exchange rate lookups, Politeia sync, and external block explorer links (`data.dcr.pw` default / `dcrdata.org`).

## License & Attribution

Decred Koban source code is licensed under the **ISC License** — see [LICENSE](LICENSE).

Copyright (c) 2026 The Decred Koban developers.

The GUI uses [Slint](https://slint.dev) under its Royalty-Free Desktop License:

<a href="https://slint.dev"><picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/made-with-slint-dark.svg">
  <img src="docs/images/made-with-slint-light.svg" alt="Made with Slint" width="110">
</picture></a>

Bundled typefaces: **Sora** and **JetBrains Mono** (licensed under the SIL Open Font License 1.1; see `crates/koban-ui/assets/fonts/OFL-*.txt`).
