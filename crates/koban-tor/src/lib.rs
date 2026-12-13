// Copyright (c) 2026 The Decred Koban developers
// Use of this source code is governed by an ISC license that can be found in
// the LICENSE file.

//! Embedded **Arti** Tor client and authenticated ephemeral loopback SOCKS5
//! bridge for Decred Koban (Phase M6).
//!
//! By exposing an authenticated `127.0.0.1:<ephemeral>` SOCKS5 bridge that
//! maps RFC 1929 `(username, password)` credentials directly to Arti
//! `IsolationToken`s, every Decred Koban subsystem — `purse-spv`, `purse-vsp`,
//! `purse-mixclient`, `koban-services`, and the managed `dcroxide` full node —
//! routes through built-in Tor with per-circuit stream isolation and zero
//! patches to upstream crates.

use std::net::SocketAddr;

/// Runtime lifecycle state of the embedded Arti Tor subsystem.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArtiState {
    /// Embedded Tor is inactive.
    Stopped,
    /// Bootstrapping Tor directory & guard circuits (`0..=100`).
    Bootstrapping {
        /// Bootstrap completion percentage.
        percent: u8,
        /// Human-readable phase description.
        status: String,
    },
    /// Ready and serving authenticated loopback SOCKS5 streams.
    Ready {
        /// Bound ephemeral loopback SOCKS5 listener address.
        socks_addr: SocketAddr,
    },
    /// Failed to bootstrap; fail-closed policy keeps outbound traffic blocked.
    Failed {
        /// Diagnostic error summary.
        reason: String,
    },
}

/// Configuration for the embedded Arti Tor bridge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArtiConfig {
    /// Directory storing Arti's Tor state and consensus cache (outside repo).
    pub state_dir: std::path::PathBuf,
    /// Directory storing Arti's microdescriptor cache.
    pub cache_dir: std::path::PathBuf,
    /// Fail closed: never allow clearnet fallback if Tor fails or is booting.
    pub fail_closed: bool,
}
