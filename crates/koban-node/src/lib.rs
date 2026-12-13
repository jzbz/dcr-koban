// Copyright (c) 2026 The Decred Koban developers
// Use of this source code is governed by an ISC license that can be found in
// the LICENSE file.

//! Managed `dcroxide` full-node child-process supervisor for Decred Koban.
//!
//! Launches `dcroxide` (or `dcrd` fallback) on an ephemeral loopback RPC port
//! with per-session random RPC credentials, optional SOCKS5/Arti proxy flags,
//! automatic TLS `rpc.cert` discovery, bounded log capture, and clean shutdown
//! on drop.

use std::collections::VecDeque;
use std::fs;
use std::io::{BufRead, BufReader};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};

use crossbeam_channel::Sender;

/// Maximum log lines retained in memory for the live node log viewer.
const MAX_LOG_LINES: usize = 120;

/// Configuration for launching a supervised `dcroxide` full node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManagedNodeConfig {
    /// Optional explicit binary path; when `None`, searches `PATH` for `dcroxide` then `dcrd`.
    pub binary_path: Option<PathBuf>,
    /// Dedicated node application data directory (`--appdata`).
    pub data_dir: PathBuf,
    /// Network name (`"mainnet"`, `"testnet3"`, or `"simnet"`).
    pub network: String,
    /// Optional SOCKS5 proxy `(host:port, username, password)` for Tor / proxy routing.
    pub socks_proxy: Option<(String, String, String)>,
    /// Enable `--torisolation` on the managed node when using an external Tor proxy.
    pub tor_isolation: bool,
}

/// Live telemetry snapshot of a supervised `dcroxide` full node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManagedNodeStatus {
    /// Whether the child process is running.
    pub running: bool,
    /// Resolved executable filename or path.
    pub binary_name: String,
    /// Bound loopback RPC address (`127.0.0.1:<port>`).
    pub rpc_addr: String,
    /// Ephemeral RPC username.
    pub rpc_user: String,
    /// Ephemeral RPC password.
    pub rpc_pass: String,
    /// Expected path to the node's self-signed TLS certificate (`rpc.cert`).
    pub cert_path: PathBuf,
    /// Human-readable status summary.
    pub stage: String,
    /// Most recent stdout/stderr log lines.
    pub recent_logs: Vec<String>,
}

/// Supervised `dcroxide` full-node child process. Terminates cleanly on drop.
pub struct ManagedNodeSupervisor {
    child: Option<Child>,
    status: Arc<Mutex<ManagedNodeStatus>>,
    logs: Arc<Mutex<VecDeque<String>>>,
    stdout_thread: Option<JoinHandle<()>>,
    stderr_thread: Option<JoinHandle<()>>,
}

impl ManagedNodeSupervisor {
    /// Resolves `dcroxide` (or `dcrd`), generates ephemeral loopback RPC
    /// credentials, spawns the managed child process, and starts background log
    /// readers.
    ///
    /// # Errors
    /// Returns an error if the binary cannot be found, the data directory cannot
    /// be created, or spawning the process fails.
    pub fn start(cfg: ManagedNodeConfig, on_update: Option<Sender<()>>) -> Result<Self, String> {
        let bin = resolve_node_binary(cfg.binary_path.as_deref())?;
        fs::create_dir_all(&cfg.data_dir)
            .map_err(|err| format!("Failed to create node data dir: {err}"))?;

        let rpc_port = pick_free_loopback_port()?;
        let rpc_addr = format!("127.0.0.1:{rpc_port}");
        let rpc_user = "koban".to_string();
        let rpc_pass = generate_rpc_secret()?;
        let cert_path = cfg.data_dir.join("rpc.cert");

        let args = build_node_args(&cfg, &rpc_addr, &rpc_user, &rpc_pass);
        let mut cmd = Command::new(&bin);
        cmd.args(&args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let mut child = cmd.spawn().map_err(|err| {
            format!(
                "Failed to launch managed node ({}): {err}",
                bin.display()
            )
        })?;

        let binary_name = bin
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("dcroxide")
            .to_string();
        let logs = Arc::new(Mutex::new(VecDeque::with_capacity(MAX_LOG_LINES)));
        let status = Arc::new(Mutex::new(ManagedNodeStatus {
            running: true,
            binary_name: binary_name.clone(),
            rpc_addr,
            rpc_user,
            rpc_pass,
            cert_path,
            stage: format!("Managed {binary_name} running"),
            recent_logs: Vec::new(),
        }));

        let stdout_thread = child.stdout.take().and_then(|out| {
            let logs_bg = Arc::clone(&logs);
            let upd = on_update.clone();
            thread::Builder::new()
                .name("koban-node-stdout".to_string())
                .spawn(move || {
                    let reader = BufReader::new(out);
                    for line in reader.lines().map_while(Result::ok) {
                        push_log_line(&logs_bg, &line);
                        if let Some(ref tx) = upd {
                            let _ = tx.try_send(());
                        }
                    }
                })
                .ok()
        });

        let stderr_thread = child.stderr.take().and_then(|err_pipe| {
            let logs_bg = Arc::clone(&logs);
            let upd = on_update;
            thread::Builder::new()
                .name("koban-node-stderr".to_string())
                .spawn(move || {
                    let reader = BufReader::new(err_pipe);
                    for line in reader.lines().map_while(Result::ok) {
                        push_log_line(&logs_bg, &line);
                        if let Some(ref tx) = upd {
                            let _ = tx.try_send(());
                        }
                    }
                })
                .ok()
        });

        Ok(Self {
            child: Some(child),
            status,
            logs,
            stdout_thread,
            stderr_thread,
        })
    }

    /// Returns a live status snapshot including captured log lines and process liveness.
    pub fn status(&mut self) -> ManagedNodeStatus {
        let mut alive = false;
        if let Some(ref mut child) = self.child {
            alive = matches!(child.try_wait(), Ok(None));
        }
        let recent_logs: Vec<String> = self
            .logs
            .lock()
            .map(|g| g.iter().cloned().collect())
            .unwrap_or_default();
        if let Ok(mut g) = self.status.lock() {
            g.running = alive;
            if !alive {
                g.stage = format!("Managed {} exited", g.binary_name);
            }
            g.recent_logs = recent_logs;
            g.clone()
        } else {
            ManagedNodeStatus {
                running: alive,
                binary_name: "dcroxide".to_string(),
                rpc_addr: String::new(),
                rpc_user: String::new(),
                rpc_pass: String::new(),
                cert_path: PathBuf::new(),
                stage: "Unavailable".to_string(),
                recent_logs,
            }
        }
    }

    /// Reads the managed node's generated TLS `rpc.cert` PEM bytes once ready.
    #[must_use]
    pub fn read_rpc_cert_pem(&self) -> Option<Vec<u8>> {
        let path = self.status.lock().ok()?.cert_path.clone();
        fs::read(path).ok().filter(|b| !b.is_empty())
    }

    /// Terminates the supervised child process and joins its log readers.
    pub fn stop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        if let Some(h) = self.stdout_thread.take() {
            let _ = h.join();
        }
        if let Some(h) = self.stderr_thread.take() {
            let _ = h.join();
        }
        if let Ok(mut g) = self.status.lock() {
            g.running = false;
            g.stage = format!("Managed {} stopped", g.binary_name);
        }
    }
}

impl Drop for ManagedNodeSupervisor {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Builds CLI arguments for launching `dcroxide` / `dcrd`.
#[must_use]
pub fn build_node_args(
    cfg: &ManagedNodeConfig,
    rpc_addr: &str,
    rpc_user: &str,
    rpc_pass: &str,
) -> Vec<String> {
    let mut args = vec![
        format!("--appdata={}", cfg.data_dir.display()),
        format!("--rpclisten={rpc_addr}"),
        format!("--rpcuser={rpc_user}"),
        format!("--rpcpass={rpc_pass}"),
    ];
    if cfg.network.starts_with("test") {
        args.push("--testnet".to_string());
    } else if cfg.network.eq_ignore_ascii_case("simnet") {
        args.push("--simnet".to_string());
    }
    if let Some((ref proxy_addr, ref user, ref pass)) = cfg.socks_proxy {
        args.push(format!("--proxy={proxy_addr}"));
        if !user.is_empty() {
            args.push(format!("--proxyuser={user}"));
        }
        if !pass.is_empty() {
            args.push(format!("--proxypass={pass}"));
        }
        if cfg.tor_isolation {
            args.push("--torisolation".to_string());
        }
    }
    args
}

/// Searches explicit path or `PATH` for `dcroxide` (preferred) or `dcrd`.
///
/// # Errors
/// Returns a user-facing error if neither binary is installed on `PATH`.
pub fn resolve_node_binary(explicit: Option<&Path>) -> Result<PathBuf, String> {
    if let Some(p) = explicit {
        if p.is_file() {
            return Ok(p.to_path_buf());
        }
        return Err(format!("Configured node binary not found: {}", p.display()));
    }
    let path_var = std::env::var_os("PATH").unwrap_or_default();
    let names = if cfg!(windows) {
        ["dcroxide.exe", "dcrd.exe"]
    } else {
        ["dcroxide", "dcrd"]
    };
    for name in names {
        for dir in std::env::split_paths(&path_var) {
            let candidate = dir.join(name);
            if candidate.is_file() {
                return Ok(candidate);
            }
        }
    }
    Err(
        "No `dcroxide` (or `dcrd`) binary found on PATH — install dcroxide or switch to SPV / External RPC"
            .to_string(),
    )
}

fn pick_free_loopback_port() -> Result<u16, String> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .map_err(|err| format!("Failed to allocate local RPC port: {err}"))?;
    let port = listener
        .local_addr()
        .map_err(|err| format!("Failed to read local RPC port: {err}"))?
        .port();
    Ok(port)
}

fn generate_rpc_secret() -> Result<String, String> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|err| format!("OS CSPRNG failed: {err}"))?;
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(32);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    Ok(out)
}

fn push_log_line(logs: &Arc<Mutex<VecDeque<String>>>, line: &str) {
    if let Ok(mut g) = logs.lock() {
        if g.len() >= MAX_LOG_LINES {
            g.pop_front();
        }
        g.push_back(line.to_string());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_dcroxide_args_with_network_and_proxy() {
        let cfg = ManagedNodeConfig {
            binary_path: None,
            data_dir: PathBuf::from("/tmp/koban-node-test"),
            network: "testnet3".to_string(),
            socks_proxy: Some((
                "127.0.0.1:19050".to_string(),
                "dcroxide".to_string(),
                "secret123".to_string(),
            )),
            tor_isolation: false,
        };
        let args = build_node_args(&cfg, "127.0.0.1:19109", "koban", "rpcpass");
        assert!(args.contains(&"--appdata=/tmp/koban-node-test".to_string()));
        assert!(args.contains(&"--rpclisten=127.0.0.1:19109".to_string()));
        assert!(args.contains(&"--testnet".to_string()));
        assert!(args.contains(&"--proxy=127.0.0.1:19050".to_string()));
        assert!(args.contains(&"--proxyuser=dcroxide".to_string()));
        assert!(args.contains(&"--proxypass=secret123".to_string()));
        assert!(!args.contains(&"--torisolation".to_string()));
    }
}
