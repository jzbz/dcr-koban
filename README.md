# Decred Koban

A pure-Rust, Slint-powered desktop wallet for [Decred](https://decred.org), built on `dcr-purse` and `dcroxide`.

## Design Goals

- **Full Decrediton feature parity** (excluding Lightning Network and DCRDEX/Bison Wallet): SPV sync, optional managed `dcroxide` full node, StakeShuffle CoinJoin privacy mixing, VSP and solo staking, automated ticket buying, Politeia / consensus / treasury governance, multi-wallet & account management, signing/verification tools, and hardware wallets (planned for M8).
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
| `koban-hw` | Hardware wallet signer abstraction (scheduled for final milestone M8) |
| `koban-ui` | Slint design tokens, vector icons, reusable components, and desktop views |
| `koban-app` | Desktop application entrypoint (`dcr-koban`) |

## Building & Running

```sh
cargo run -p koban-app
```

Run checks and tests:

```sh
cargo test --workspace
cargo clippy --workspace --all-targets
```

## License & Attribution

Decred Koban source code is licensed under the **ISC License** — see [LICENSE](LICENSE).

Copyright (c) 2026 The Decred Koban developers.

The GUI uses [Slint](https://slint.dev) under its Royalty-Free Desktop License:

<a href="https://slint.dev"><picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/made-with-slint-dark.svg">
  <img src="docs/images/made-with-slint-light.svg" alt="Made with Slint" width="110">
</picture></a>

Bundled typefaces: **Sora** and **JetBrains Mono** (licensed under the SIL Open Font License 1.1; see `crates/koban-ui/assets/fonts/OFL-*.txt`).
