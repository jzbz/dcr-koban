// Copyright (c) 2026 The Decred Koban developers
// Use of this source code is governed by an ISC license that can be found in
// the LICENSE file.

//! Managed `dcroxide` full-node child-process supervisor (Phase M6).
//!
//! Launches `dcroxide` via its native pipe IPC lifecycle (`--pipetx`/`--piperx`),
//! routes outbound node traffic through Koban's SOCKS5 / built-in Arti bridge
//! when Tor privacy is enabled, and supervises graceful shutdown and restarts.

use std::path::PathBuf;

/// Configuration for launching a managed local `dcroxide` full node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManagedNodeConfig {
    /// Path to the `dcroxide` executable.
    pub binary_path: PathBuf,
    /// Node data directory (must live outside the source repository).
    pub appdata_dir: PathBuf,
    /// Optional SOCKS5 proxy address (external or built-in Arti bridge).
    pub proxy_addr: Option<String>,
    /// Enable Tor stream isolation (`--torisolation`) when proxying.
    pub tor_isolation: bool,
}

/// Current operational state of the managed `dcroxide` full node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ManagedNodeState {
    /// Not started (SPV mode active).
    Stopped,
    /// Starting process and waiting for TLS RPC readiness over pipe IPC.
    Starting,
    /// Running and serving local TLS WebSocket JSON-RPC to `purse-rpcsync`.
    Running {
        /// Current validated chain height.
        block_height: u32,
        /// Connected P2P peer count.
        peers: u32,
    },
    /// Exited unexpectedly; supervisor can restart or fall back cleanly.
    Crashed {
        /// Diagnostic exit reason.
        reason: String,
    },
}
