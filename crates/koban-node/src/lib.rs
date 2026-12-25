// Copyright (c) 2026 The Decred Koban developers
// Use of this source code is governed by an ISC license that can be found in
// the LICENSE file.

//! Managed `dcroxide` full-node child-process supervisor for Decred Koban.
//!
//! Launches a bundled or host-installed `dcroxide` (or `dcrd` fallback) on an
//! ephemeral loopback RPC port with per-session random RPC credentials,
//! `--nolisten`, optional SOCKS5/Arti proxy flags, automatic TLS `rpc.cert`
//! discovery, bounded log capture, and graceful shutdown (`stop` JSON-RPC /
//! `SIGTERM` with timeout fallback) on drop.

use std::collections::VecDeque;
use std::fmt;
use std::fs;
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use crossbeam_channel::Sender;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    ClientConfig, ClientConnection, DigitallySignedStruct, Error as TlsError, SignatureScheme,
    StreamOwned,
};

/// Maximum log lines retained in memory for the live node log viewer.
const MAX_LOG_LINES: usize = 120;

/// Maximum time to wait for a graceful node shutdown before forcing exit.
const GRACEFUL_STOP_TIMEOUT: Duration = Duration::from_secs(10);

/// Optional environment variable pointing directly at a `dcroxide` binary.
pub const DCROXIDE_BIN_ENV: &str = "KOBAN_DCROXIDE_BIN";

/// Configuration for launching a supervised `dcroxide` full node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManagedNodeConfig {
    /// Optional explicit binary path; when `None`, searches bundled sibling
    /// locations (`<exe_dir>/dcroxide`, `<exe_dir>/../lib/dcr-koban/dcroxide`)
    /// and `PATH` for `dcroxide` then `dcrd`.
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
#[derive(Clone, PartialEq, Eq)]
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
    /// Live peer count parsed from `dcroxide` log lines.
    pub peer_count: u32,
    /// Latest block height parsed from `dcroxide` log lines, if known.
    pub sync_height: Option<u32>,
    /// Latest sync progress in tenths of a percent (`0..=1000`, e.g. `62` = `6.2%`).
    pub sync_progress_tenths: Option<u16>,
    /// Concise live sync label for the sidebar status pill (e.g. `"Headers 6.2%"`).
    pub sync_summary: Option<String>,
    /// Most recent stdout/stderr log lines.
    pub recent_logs: Vec<String>,
}

impl fmt::Debug for ManagedNodeStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ManagedNodeStatus")
            .field("running", &self.running)
            .field("binary_name", &self.binary_name)
            .field("rpc_addr", &self.rpc_addr)
            .field("rpc_user", &self.rpc_user)
            .field("rpc_pass", &"[REDACTED]")
            .field("cert_path", &self.cert_path)
            .field("stage", &self.stage)
            .field("peer_count", &self.peer_count)
            .field("sync_height", &self.sync_height)
            .field("sync_progress_tenths", &self.sync_progress_tenths)
            .field("sync_summary", &self.sync_summary)
            .field("recent_logs_len", &self.recent_logs.len())
            .finish()
    }
}

/// Supervised `dcroxide` full-node child process. Shuts down gracefully on drop.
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
        tighten_dir_permissions(&cfg.data_dir)?;

        let rpc_port = pick_free_loopback_port()?;
        let rpc_addr = format!("127.0.0.1:{rpc_port}");
        let rpc_user = "koban".to_string();
        let rpc_pass = generate_rpc_secret()?;
        let cert_path = cfg.data_dir.join("rpc.cert");

        write_managed_node_config(&cfg, &rpc_user, &rpc_pass)?;
        let args = build_node_args(&cfg, &rpc_addr, &rpc_user, &rpc_pass);
        let mut cmd = Command::new(&bin);
        cmd.args(&args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        // Prevent a stray black console window from appearing on Windows GUI builds.
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }

        let mut child = cmd
            .spawn()
            .map_err(|err| format!("Failed to launch managed node ({}): {err}", bin.display()))?;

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
            peer_count: 0,
            sync_height: None,
            sync_progress_tenths: None,
            sync_summary: Some("Starting node...".to_string()),
            recent_logs: Vec::new(),
        }));

        let stdout_thread = if let Some(out) = child.stdout.take() {
            let logs_bg = Arc::clone(&logs);
            let status_bg = Arc::clone(&status);
            let upd = on_update.clone();
            match thread::Builder::new()
                .name("koban-node-stdout".to_string())
                .spawn(move || {
                    ingest_node_log_stream(BufReader::new(out), &logs_bg, &status_bg, upd.as_ref());
                }) {
                Ok(h) => Some(h),
                Err(err) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!("Failed to spawn managed node stdout reader: {err}"));
                }
            }
        } else {
            None
        };

        let stderr_thread = if let Some(err_pipe) = child.stderr.take() {
            let logs_bg = Arc::clone(&logs);
            let status_bg = Arc::clone(&status);
            let upd = on_update;
            match thread::Builder::new()
                .name("koban-node-stderr".to_string())
                .spawn(move || {
                    ingest_node_log_stream(
                        BufReader::new(err_pipe),
                        &logs_bg,
                        &status_bg,
                        upd.as_ref(),
                    );
                }) {
                Ok(h) => Some(h),
                Err(err) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    if let Some(h) = stdout_thread {
                        let _ = h.join();
                    }
                    return Err(format!("Failed to spawn managed node stderr reader: {err}"));
                }
            }
        } else {
            None
        };

        Ok(Self {
            child: Some(child),
            status,
            logs,
            stdout_thread,
            stderr_thread,
        })
    }

    /// Returns a snapshot of the node's parsed telemetry without locking or
    /// cloning `recent_logs` (for high-frequency UI polling).
    #[must_use]
    pub fn telemetry_snapshot(&self) -> ManagedNodeStatus {
        let g = self.status.lock().unwrap_or_else(PoisonError::into_inner);
        g.clone()
    }

    /// Returns up to `max_lines` of the most recent captured node log lines.
    #[must_use]
    pub fn recent_logs_tail(&self, max_lines: usize) -> Vec<String> {
        if max_lines == 0 {
            return Vec::new();
        }
        let g = self.logs.lock().unwrap_or_else(PoisonError::into_inner);
        let skip = g.len().saturating_sub(max_lines);
        g.iter().skip(skip).cloned().collect()
    }

    /// Returns a snapshot of the node's parsed telemetry and recent logs without
    /// requiring mutable access to the child process handle.
    #[must_use]
    pub fn status_snapshot(&self) -> ManagedNodeStatus {
        let recent_logs: Vec<String> = self
            .logs
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .cloned()
            .collect();
        let mut snap = self.telemetry_snapshot();
        snap.recent_logs = recent_logs;
        snap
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
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .cloned()
            .collect();
        let mut snap = {
            let mut g = self.status.lock().unwrap_or_else(PoisonError::into_inner);
            g.running = alive;
            if !alive {
                g.stage = format!("Managed {} exited", g.binary_name);
            }
            // Keep `self.status.recent_logs` empty so telemetry_snapshot() never clones stale logs.
            g.clone()
        };
        snap.recent_logs = recent_logs;
        snap
    }

    /// Reads the managed node's generated TLS `rpc.cert` PEM bytes once ready.
    #[must_use]
    pub fn read_rpc_cert_pem(&self) -> Option<Vec<u8>> {
        let path = self
            .status
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .cert_path
            .clone();
        read_bounded_cert_pem(&path).ok()
    }

    /// Gracefully stops the supervised node so its UTXO cache flushes cleanly,
    /// falling back to forced termination if it does not exit within the timeout.
    pub fn stop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let already_exited = match child.try_wait() {
                Ok(Some(_)) => true,
                Ok(None) => false,
                Err(_) => true,
            };
            if !already_exited {
                let rpc_info = {
                    let g = self.status.lock().unwrap_or_else(PoisonError::into_inner);
                    (
                        g.rpc_addr.clone(),
                        g.rpc_user.clone(),
                        g.rpc_pass.clone(),
                        g.cert_path.clone(),
                    )
                };
                let rpc_stopped =
                    send_rpc_stop(&rpc_info.0, &rpc_info.1, &rpc_info.2, &rpc_info.3).is_ok();
                if !rpc_stopped {
                    request_os_graceful_stop(&child);
                }

                let deadline = Instant::now() + GRACEFUL_STOP_TIMEOUT;
                let mut exited = false;
                let backoff_ms = [2u64, 5, 10, 25, 50];
                let mut step = 0usize;
                while Instant::now() < deadline {
                    match child.try_wait() {
                        Ok(Some(_)) => {
                            exited = true;
                            break;
                        }
                        Ok(None) => {}
                        Err(_) => {
                            // Wait state is indeterminate; avoid polling for 10 s or signaling a stale PID.
                            exited = true;
                            break;
                        }
                    }
                    let wait_ms = backoff_ms[step.min(backoff_ms.len() - 1)];
                    step = step.saturating_add(1);
                    thread::sleep(Duration::from_millis(wait_ms));
                }
                if !exited {
                    let _ = child.kill();
                    let _ = child.wait();
                }
            }
        }
        if let Some(h) = self.stdout_thread.take() {
            let _ = h.join();
        }
        if let Some(h) = self.stderr_thread.take() {
            let _ = h.join();
        }
        let mut g = self.status.lock().unwrap_or_else(PoisonError::into_inner);
        g.running = false;
        g.stage = format!("Managed {} stopped", g.binary_name);
    }
}

impl Drop for ManagedNodeSupervisor {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Name of the owner-only config file written inside `data_dir` for managed
/// node credentials so secrets never appear on process `argv`.
const MANAGED_CONF_NAME: &str = "koban-managed.conf";

fn tighten_dir_permissions(path: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).map_err(|err| {
            format!(
                "Failed to set 0700 permissions on {}: {err}",
                path.display()
            )
        })?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

fn write_managed_node_config(
    cfg: &ManagedNodeConfig,
    rpc_user: &str,
    rpc_pass: &str,
) -> Result<PathBuf, String> {
    if rpc_user.contains(['\r', '\n']) || rpc_pass.contains(['\r', '\n']) {
        return Err("RPC credentials must not contain newlines".to_string());
    }
    let mut conf = format!("[Application Options]\nrpcuser={rpc_user}\nrpcpass={rpc_pass}\n");
    if let Some((_, ref user, ref pass)) = cfg.socks_proxy {
        if user.contains(['\r', '\n']) || pass.contains(['\r', '\n']) {
            return Err("Proxy credentials must not contain newlines".to_string());
        }
        if !user.is_empty() {
            conf.push_str(&format!("proxyuser={user}\n"));
        }
        if !pass.is_empty() {
            conf.push_str(&format!("proxypass={pass}\n"));
        }
    }
    let conf_path = cfg.data_dir.join(MANAGED_CONF_NAME);
    if let Ok(meta) = fs::symlink_metadata(&conf_path)
        && meta.file_type().is_symlink()
    {
        return Err(format!(
            "Refusing to overwrite symlinked node config: {}",
            conf_path.display()
        ));
    }
    let nonce = generate_rpc_secret()?;
    let tmp_path = cfg
        .data_dir
        .join(format!(".{MANAGED_CONF_NAME}.{nonce}.tmp"));
    let write_res = (|| -> std::io::Result<()> {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp_path)?;
        f.write_all(conf.as_bytes())?;
        f.sync_all()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            f.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("Failed to write managed node config: {err}"));
    }
    if let Err(err) = fs::rename(&tmp_path, &conf_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("Failed to commit managed node config: {err}"));
    }
    Ok(conf_path)
}

/// Builds CLI arguments for launching `dcroxide` / `dcrd`.
///
/// Credentials (`rpcuser`, `rpcpass`, `proxyuser`, `proxypass`) are passed via
/// the owner-only `--configfile` rather than process `argv`.
#[must_use]
pub fn build_node_args(
    cfg: &ManagedNodeConfig,
    rpc_addr: &str,
    _rpc_user: &str,
    _rpc_pass: &str,
) -> Vec<String> {
    let conf_path = cfg.data_dir.join(MANAGED_CONF_NAME);
    let mut args = vec![
        format!("--appdata={}", cfg.data_dir.display()),
        format!("--configfile={}", conf_path.display()),
        format!("--rpclisten={rpc_addr}"),
        "--nolisten".to_string(),
    ];
    if cfg.network.starts_with("test") {
        args.push("--testnet".to_string());
    } else if cfg.network.eq_ignore_ascii_case("simnet") {
        args.push("--simnet".to_string());
    }
    if let Some((ref proxy_addr, _, _)) = cfg.socks_proxy {
        let trimmed = proxy_addr.trim();
        if !trimmed.is_empty() {
            args.push(format!("--proxy={trimmed}"));
            if cfg.tor_isolation {
                args.push("--torisolation".to_string());
            }
        }
    }
    args
}

/// Searches explicit path, `KOBAN_DCROXIDE_BIN`, bundled locations adjacent to
/// the running `dcr-koban` executable, and `PATH` for `dcroxide` (preferred) or
/// `dcrd`.
///
/// # Errors
/// Returns a user-facing error if no node binary is found.
pub fn resolve_node_binary(explicit: Option<&Path>) -> Result<PathBuf, String> {
    let env_override = std::env::var_os(DCROXIDE_BIN_ENV)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf));
    let path_dirs: Vec<PathBuf> = std::env::var_os("PATH")
        .map(|p| std::env::split_paths(&p).collect())
        .unwrap_or_default();

    resolve_node_binary_in(
        explicit,
        env_override.as_deref(),
        exe_dir.as_deref(),
        &path_dirs,
    )
}

fn is_safe_node_binary_candidate(path: &Path) -> bool {
    if !path.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // Reject world-writable executables and executables residing in non-sticky world-writable dirs.
        if let Ok(meta) = fs::metadata(path)
            && meta.permissions().mode() & 0o002 != 0
        {
            return false;
        }
        if let Some(parent) = path.parent()
            && let Ok(pmeta) = fs::metadata(parent)
        {
            let mode = pmeta.permissions().mode();
            if mode & 0o002 != 0 && mode & 0o1000 == 0 {
                return false;
            }
        }
    }
    true
}

fn resolve_node_binary_in(
    explicit: Option<&Path>,
    env_override: Option<&Path>,
    exe_dir: Option<&Path>,
    path_dirs: &[PathBuf],
) -> Result<PathBuf, String> {
    if let Some(p) = explicit {
        if is_safe_node_binary_candidate(p) {
            return Ok(p.to_path_buf());
        }
        return Err(format!(
            "Configured node binary not found or unsafe: {}",
            p.display()
        ));
    }
    if let Some(p) = env_override {
        if is_safe_node_binary_candidate(p) {
            return Ok(p.to_path_buf());
        }
        return Err(format!(
            "{DCROXIDE_BIN_ENV} not found or unsafe: {}",
            p.display()
        ));
    }

    let names = if cfg!(windows) {
        ["dcroxide.exe", "dcrd.exe"]
    } else {
        ["dcroxide", "dcrd"]
    };

    // 1. Bundled binary directories relative to `dcr-koban`:
    //    - same directory (`/app/bin`, `$out/bin`, `Contents/MacOS`, Windows `{app}`, `target/debug`)
    //    - private libexec/lib sibling (`../lib/dcr-koban` for Linux distro packages such as AUR)
    let mut bundled_dirs = Vec::new();
    if let Some(dir) = exe_dir {
        bundled_dirs.push(dir.to_path_buf());
        if let Some(parent) = dir.parent() {
            bundled_dirs.push(parent.join("lib").join("dcr-koban"));
        }
    }
    for name in names {
        for dir in &bundled_dirs {
            let candidate = dir.join(name);
            if is_safe_node_binary_candidate(&candidate) {
                return Ok(candidate);
            }
        }
    }

    // 2. Host PATH fallback (ignore empty or relative PATH components).
    for name in names {
        for dir in path_dirs {
            if !dir.is_absolute() {
                continue;
            }
            let candidate = dir.join(name);
            if is_safe_node_binary_candidate(&candidate) {
                return Ok(candidate);
            }
        }
    }

    Err(
        "No bundled `dcroxide` (or `dcrd`) binary found next to dcr-koban or on PATH — build/install dcroxide or switch to SPV / External RPC"
            .to_string(),
    )
}

/// Verifies that the managed node presents the exact self-signed `rpc.cert`
/// generated in its `--appdata` directory (which carries `BasicConstraints: CA=TRUE`
/// like `dcrd`, so webpki's default end-entity verifier rejects it).
#[derive(Debug)]
struct PinnedSelfSignedVerifier {
    expected: Vec<Vec<u8>>,
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for PinnedSelfSignedVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        if self
            .expected
            .iter()
            .any(|c| c.as_slice() == end_entity.as_ref())
        {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(TlsError::InvalidCertificate(
                rustls::CertificateError::UnknownIssuer,
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

const MAX_RPC_CERT_BYTES: u64 = 256 * 1024;

fn read_bounded_cert_pem(cert_path: &Path) -> Result<Vec<u8>, String> {
    let lmeta = fs::symlink_metadata(cert_path).map_err(|e| format!("stat cert: {e}"))?;
    if lmeta.file_type().is_symlink() || !lmeta.is_file() {
        return Err("refusing non-regular or symlinked rpc.cert".to_string());
    }
    let f = fs::File::open(cert_path).map_err(|e| format!("open cert: {e}"))?;
    let meta = f.metadata().map_err(|e| format!("fstat cert: {e}"))?;
    if meta.len() > MAX_RPC_CERT_BYTES {
        return Err(format!("rpc.cert exceeds {MAX_RPC_CERT_BYTES} bytes"));
    }
    let mut pem = Vec::with_capacity(meta.len() as usize);
    f.take(MAX_RPC_CERT_BYTES + 1)
        .read_to_end(&mut pem)
        .map_err(|e| format!("read cert: {e}"))?;
    if pem.is_empty() {
        return Err("empty cert".to_string());
    }
    if (pem.len() as u64) > MAX_RPC_CERT_BYTES {
        return Err(format!("rpc.cert exceeds {MAX_RPC_CERT_BYTES} bytes"));
    }
    Ok(pem)
}

/// Sends a JSON-RPC `stop` command to the managed node over loopback HTTPS so
/// it flushes its UTXO cache and closes its block database cleanly on all OSes.
fn send_rpc_stop(
    rpc_addr: &str,
    rpc_user: &str,
    rpc_pass: &str,
    cert_path: &Path,
) -> Result<(), String> {
    let pem = read_bounded_cert_pem(cert_path)?;
    let expected: Vec<Vec<u8>> = CertificateDer::pem_slice_iter(&pem)
        .flatten()
        .map(|c| c.as_ref().to_vec())
        .collect();
    if expected.is_empty() {
        return Err("no PEM certs parsed".to_string());
    }

    let provider = Arc::new(dcroxide_tlscrypto::default_provider());
    let verifier = Arc::new(PinnedSelfSignedVerifier {
        expected,
        provider: Arc::clone(&provider),
    });
    let tls_cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("tls versions: {e}"))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();

    let sock_addr: std::net::SocketAddr = rpc_addr.parse().map_err(|e| format!("addr: {e}"))?;
    let tcp = TcpStream::connect_timeout(&sock_addr, Duration::from_secs(2))
        .map_err(|e| format!("tcp: {e}"))?;
    tcp.set_read_timeout(Some(Duration::from_secs(2)))
        .map_err(|e| format!("set_read_timeout: {e}"))?;
    tcp.set_write_timeout(Some(Duration::from_secs(2)))
        .map_err(|e| format!("set_write_timeout: {e}"))?;

    let server_name = ServerName::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST).into());
    let conn = ClientConnection::new(Arc::new(tls_cfg), server_name)
        .map_err(|e| format!("tls conn: {e}"))?;
    let mut tls = StreamOwned::new(conn, tcp);

    let auth = BASE64_STD.encode(format!("{rpc_user}:{rpc_pass}"));
    let body = r#"{"jsonrpc":"1.0","id":"koban-stop","method":"stop","params":[]}"#;
    let req = format!(
        "POST / HTTP/1.1\r\nHost: {rpc_addr}\r\nAuthorization: Basic {auth}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    tls.write_all(req.as_bytes())
        .map_err(|e| format!("tls write: {e}"))?;
    tls.flush().map_err(|e| format!("tls flush: {e}"))?;

    read_rpc_stop_status(&mut tls)
}

fn read_rpc_stop_status<R: Read>(reader: &mut R) -> Result<(), String> {
    const MAX_STATUS_BYTES: usize = 1024;
    let mut buf = Vec::with_capacity(64);
    let mut chunk = [0u8; 64];
    loop {
        let n = reader
            .read(&mut chunk)
            .map_err(|e| format!("tls read: {e}"))?;
        if n == 0 {
            break;
        }
        let remain = MAX_STATUS_BYTES.saturating_sub(buf.len());
        buf.extend_from_slice(&chunk[..n.min(remain)]);
        if buf.contains(&b'\n') || buf.len() >= MAX_STATUS_BYTES {
            break;
        }
    }
    let line_end = buf.iter().position(|&b| b == b'\n').unwrap_or(buf.len());
    let status_line = String::from_utf8_lossy(&buf[..line_end]);
    let trimmed = status_line.trim_end_matches('\r');
    let mut parts = trimmed.split_whitespace();
    let proto = parts.next().unwrap_or("");
    let code = parts.next().unwrap_or("");
    if (proto == "HTTP/1.1" || proto == "HTTP/1.0") && code == "200" {
        Ok(())
    } else {
        Err(format!("unexpected RPC reply: {trimmed}"))
    }
}

#[cfg(unix)]
fn request_os_graceful_stop(child: &Child) {
    let kill_bin = if Path::new("/bin/kill").is_file() {
        "/bin/kill"
    } else if Path::new("/usr/bin/kill").is_file() {
        "/usr/bin/kill"
    } else {
        return;
    };
    let _ = Command::new(kill_bin)
        .args(["-TERM", &child.id().to_string()])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

#[cfg(not(unix))]
fn request_os_graceful_stop(_child: &Child) {}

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

const MAX_LOG_LINE_BYTES: usize = 8 * 1024;

fn read_bounded_log_line_into<R: BufRead>(
    reader: &mut R,
    max_bytes: usize,
    kept: &mut Vec<u8>,
) -> std::io::Result<Option<String>> {
    kept.clear();
    let mut saw_any = false;
    loop {
        let avail = match reader.fill_buf() {
            Ok(buf) => buf,
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        };
        if avail.is_empty() {
            break;
        }
        saw_any = true;
        if let Some(nl) = avail.iter().position(|&b| b == b'\n') {
            let rem = max_bytes.saturating_sub(kept.len());
            if rem > 0 {
                let take = nl.min(rem);
                kept.extend_from_slice(&avail[..take]);
            }
            reader.consume(nl + 1);
            break;
        }
        let len = avail.len();
        let rem = max_bytes.saturating_sub(kept.len());
        if rem > 0 {
            let take = len.min(rem);
            kept.extend_from_slice(&avail[..take]);
        }
        reader.consume(len);
    }
    if !saw_any {
        return Ok(None);
    }
    if kept.last().copied() == Some(b'\r') {
        kept.pop();
    }
    Ok(Some(String::from_utf8_lossy(kept).into_owned()))
}

enum ParsedLogTelemetry {
    PeerAdded,
    PeerRemoved,
    SyncSummary(&'static str),
    SyncHeadersStart,
    Progress {
        tenths: u16,
        height: Option<u32>,
        is_header: bool,
        is_block: bool,
    },
}

fn parse_log_telemetry(line: &str) -> Option<ParsedLogTelemetry> {
    if line.contains("New valid peer ") {
        return Some(ParsedLogTelemetry::PeerAdded);
    }
    if line.contains("Lost peer ") || line.contains("Disconnected peer ") {
        return Some(ParsedLogTelemetry::PeerRemoved);
    }
    if line.contains("Loading block database") || line.contains("Loading block index") {
        return Some(ParsedLogTelemetry::SyncSummary("Loading chain DB..."));
    }
    if line.contains("UTXO cache initializing") {
        return Some(ParsedLogTelemetry::SyncSummary("Loading UTXO cache..."));
    }
    if line.contains("Syncing headers to block height ") {
        return Some(ParsedLogTelemetry::SyncHeadersStart);
    }
    if let Some(pct) = parse_progress_pct(line) {
        let tenths = (pct.clamp(0.0, 100.0) * 10.0).round() as u16;
        return Some(ParsedLogTelemetry::Progress {
            tenths,
            height: parse_height_field(line),
            is_header: line.contains(" header"),
            is_block: line.contains(" block"),
        });
    }
    None
}

fn ingest_node_log_stream<R: BufRead>(
    mut reader: R,
    logs: &Arc<Mutex<VecDeque<String>>>,
    status: &Arc<Mutex<ManagedNodeStatus>>,
    on_update: Option<&Sender<()>>,
) {
    let mut scratch = Vec::with_capacity(256);
    while let Ok(Some(line)) =
        read_bounded_log_line_into(&mut reader, MAX_LOG_LINE_BYTES, &mut scratch)
    {
        let telemetry_changed = if let Some(ev) = parse_log_telemetry(&line) {
            let mut g = status.lock().unwrap_or_else(PoisonError::into_inner);
            apply_telemetry_event(&mut g, ev)
        } else {
            false
        };
        push_log_line(logs, line);
        if telemetry_changed && let Some(tx) = on_update {
            let _ = tx.try_send(());
        }
    }
}

fn push_log_line(logs: &Arc<Mutex<VecDeque<String>>>, line: String) {
    let mut g = logs.lock().unwrap_or_else(PoisonError::into_inner);
    if g.len() >= MAX_LOG_LINES {
        g.pop_front();
    }
    g.push_back(line);
}

#[cfg(test)]
fn apply_log_line_to_status(st: &mut ManagedNodeStatus, line: &str) {
    if let Some(ev) = parse_log_telemetry(line) {
        let _ = apply_telemetry_event(st, ev);
    }
}

fn apply_telemetry_event(st: &mut ManagedNodeStatus, ev: ParsedLogTelemetry) -> bool {
    match ev {
        ParsedLogTelemetry::PeerAdded => {
            st.peer_count = st.peer_count.saturating_add(1);
            true
        }
        ParsedLogTelemetry::PeerRemoved => {
            let next = st.peer_count.saturating_sub(1);
            let changed = next != st.peer_count;
            st.peer_count = next;
            changed
        }
        ParsedLogTelemetry::SyncSummary(label) => {
            let changed = st.sync_summary.as_deref() != Some(label);
            if changed {
                st.sync_summary = Some(label.to_string());
            }
            changed
        }
        ParsedLogTelemetry::SyncHeadersStart => {
            if st.sync_progress_tenths.is_none()
                && st.sync_summary.as_deref() != Some("Headers 0.0%")
            {
                st.sync_summary = Some("Headers 0.0%".to_string());
                true
            } else {
                false
            }
        }
        ParsedLogTelemetry::Progress {
            tenths,
            height,
            is_header,
            is_block,
        } => {
            let mut changed = st.sync_progress_tenths != Some(tenths);
            st.sync_progress_tenths = Some(tenths);
            if let Some(h) = height {
                if st.sync_height != Some(h) {
                    changed = true;
                }
                st.sync_height = Some(h);
            }
            let whole = tenths / 10;
            let frac = tenths % 10;
            let new_summary = if is_header {
                Some(format!("Headers {whole}.{frac}%"))
            } else if is_block {
                Some(match st.sync_height {
                    Some(h) if tenths >= 1000 => {
                        format!("Synced · #{}", format_u64_commas(u64::from(h)))
                    }
                    Some(h) => format!(
                        "Blocks {whole}.{frac}% · #{}",
                        format_u64_commas(u64::from(h))
                    ),
                    None if tenths >= 1000 => "Synced".to_string(),
                    None => format!("Blocks {whole}.{frac}%"),
                })
            } else {
                None
            };
            if let Some(summary) = new_summary
                && st.sync_summary.as_deref() != Some(summary.as_str())
            {
                st.sync_summary = Some(summary);
                changed = true;
            }
            changed
        }
    }
}

fn parse_progress_pct(line: &str) -> Option<f32> {
    let idx = line.find("progress ")?;
    let rest = &line[idx + "progress ".len()..];
    let end = rest.find('%')?;
    rest[..end].trim().parse::<f32>().ok()
}

fn parse_height_field(line: &str) -> Option<u32> {
    let idx = line.find("height ")?;
    let rest = &line[idx + "height ".len()..];
    let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
    if digits.is_empty() {
        None
    } else {
        digits.parse::<u32>().ok()
    }
}

fn format_u64_commas(value: u64) -> String {
    let digits = value.to_string();
    let len = digits.len();
    let mut out = String::with_capacity(len + len / 3);
    for (idx, ch) in digits.chars().enumerate() {
        if idx > 0 && (len - idx).is_multiple_of(3) {
            out.push(',');
        }
        out.push(ch);
    }
    out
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
        let expected_appdata = format!("--appdata={}", cfg.data_dir.display());
        let expected_conf = format!(
            "--configfile={}",
            cfg.data_dir.join("koban-managed.conf").display()
        );
        assert!(args.contains(&expected_appdata));
        assert!(args.contains(&expected_conf));
        assert!(args.contains(&"--rpclisten=127.0.0.1:19109".to_string()));
        assert!(args.contains(&"--nolisten".to_string()));
        assert!(args.contains(&"--testnet".to_string()));
        assert!(args.contains(&"--proxy=127.0.0.1:19050".to_string()));
        assert!(!args.iter().any(|a| a.starts_with("--rpcpass=")));
        assert!(!args.iter().any(|a| a.starts_with("--proxypass=")));
        assert!(!args.contains(&"--torisolation".to_string()));
    }

    #[test]
    fn build_node_args_omits_secrets_from_argv() {
        let dir =
            std::env::temp_dir().join(format!("koban-node-sec-{}", generate_rpc_secret().unwrap()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        tighten_dir_permissions(&dir).unwrap();

        let cfg = ManagedNodeConfig {
            binary_path: None,
            data_dir: dir.clone(),
            network: "testnet3".to_string(),
            socks_proxy: Some((
                "127.0.0.1:19050".to_string(),
                "dcroxide".to_string(),
                "supersecretproxy".to_string(),
            )),
            tor_isolation: false,
        };
        let conf_path = write_managed_node_config(&cfg, "koban", "supersecretrpc").unwrap();
        let conf_text = fs::read_to_string(&conf_path).unwrap();
        assert!(conf_text.contains("rpcuser=koban\n"));
        assert!(conf_text.contains("rpcpass=supersecretrpc\n"));
        assert!(conf_text.contains("proxyuser=dcroxide\n"));
        assert!(conf_text.contains("proxypass=supersecretproxy\n"));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir_mode = fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
            let conf_mode = fs::metadata(&conf_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(dir_mode, 0o700);
            assert_eq!(conf_mode, 0o600);
        }

        let args = build_node_args(&cfg, "127.0.0.1:19109", "koban", "supersecretrpc");
        assert!(
            !args
                .iter()
                .any(|a| a.contains("supersecretrpc") || a.contains("supersecretproxy")),
            "RPC and proxy passwords must not appear on process argv: {args:?}"
        );
        assert!(
            args.iter().any(|a| a.starts_with("--configfile=")),
            "credentials must be passed via owner-only --configfile: {args:?}"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn node_log_reader_bounds_oversized_lines() {
        let src = include_str!("lib.rs");
        let code = src.split("#[cfg(test)]").next().unwrap_or(src);
        assert!(
            !code.contains("reader.lines()"),
            "managed node log threads must use a bounded line reader instead of unbounded BufRead::lines()"
        );

        let mut raw = vec![b'X'; 128 * 1024];
        raw.push(b'\n');
        raw.extend_from_slice(b"2026-12-12 [INF] New valid peer 1.2.3.4:19108\n");

        let logs = Arc::new(Mutex::new(VecDeque::new()));
        let status = Arc::new(Mutex::new(ManagedNodeStatus {
            running: true,
            binary_name: "dcroxide".to_string(),
            rpc_addr: String::new(),
            rpc_user: String::new(),
            rpc_pass: String::new(),
            cert_path: PathBuf::new(),
            stage: String::new(),
            peer_count: 0,
            sync_height: None,
            sync_progress_tenths: None,
            sync_summary: None,
            recent_logs: Vec::new(),
        }));
        ingest_node_log_stream(std::io::Cursor::new(raw), &logs, &status, None);
        let captured = logs.lock().unwrap();
        assert_eq!(captured.len(), 2);
        assert_eq!(captured[0].len(), MAX_LOG_LINE_BYTES);
        assert!(captured[1].contains("New valid peer"));
        assert_eq!(status.lock().unwrap().peer_count, 1);
    }

    #[test]
    fn rpc_stop_status_rejects_non_200_and_handles_split_reads() {
        struct OneByteReader<'a>(&'a [u8]);
        impl Read for OneByteReader<'_> {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if self.0.is_empty() || buf.is_empty() {
                    return Ok(0);
                }
                buf[0] = self.0[0];
                self.0 = &self.0[1..];
                Ok(1)
            }
        }

        let src = include_str!("lib.rs");
        let code = src.split("#[cfg(test)]").next().unwrap_or(src);
        assert!(
            !code.contains("status.contains(\"200\")"),
            "send_rpc_stop must parse HTTP status code strictly rather than substring-matching \"200\""
        );

        let mut split_ok = OneByteReader(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
        assert!(read_rpc_stop_status(&mut split_ok).is_ok());

        let mut err_with_200 =
            std::io::Cursor::new(b"HTTP/1.1 500 Internal Server Error (took 200ms)\r\n\r\n");
        assert!(read_rpc_stop_status(&mut err_with_200).is_err());

        let mut unauth = std::io::Cursor::new(b"HTTP/1.1 401 Unauthorized\r\n\r\n");
        assert!(read_rpc_stop_status(&mut unauth).is_err());
    }

    #[test]
    fn resolves_bundled_sibling_and_private_lib_before_path() {
        let root = std::env::temp_dir().join(format!(
            "koban-node-resolve-{}",
            generate_rpc_secret().unwrap()
        ));
        let _ = fs::remove_dir_all(&root);
        let bin_dir = root.join("bin");
        let lib_dir = root.join("lib").join("dcr-koban");
        let path_dir = root.join("path");
        fs::create_dir_all(&bin_dir).unwrap();
        fs::create_dir_all(&lib_dir).unwrap();
        fs::create_dir_all(&path_dir).unwrap();

        let exe_name = if cfg!(windows) {
            "dcroxide.exe"
        } else {
            "dcroxide"
        };
        let path_bin = path_dir.join(exe_name);
        let lib_bin = lib_dir.join(exe_name);
        let sibling_bin = bin_dir.join(exe_name);

        fs::write(&path_bin, b"path").unwrap();
        assert_eq!(
            resolve_node_binary_in(None, None, Some(&bin_dir), std::slice::from_ref(&path_dir))
                .unwrap(),
            path_bin
        );

        fs::write(&lib_bin, b"lib").unwrap();
        assert_eq!(
            resolve_node_binary_in(None, None, Some(&bin_dir), std::slice::from_ref(&path_dir))
                .unwrap(),
            lib_bin
        );

        fs::write(&sibling_bin, b"sibling").unwrap();
        assert_eq!(
            resolve_node_binary_in(None, None, Some(&bin_dir), &[path_dir]).unwrap(),
            sibling_bin
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn parses_dcroxide_header_block_and_peer_progress_lines() {
        let mut st = ManagedNodeStatus {
            running: true,
            binary_name: "dcroxide".to_string(),
            rpc_addr: String::new(),
            rpc_user: String::new(),
            rpc_pass: String::new(),
            cert_path: PathBuf::new(),
            stage: String::new(),
            peer_count: 0,
            sync_height: None,
            sync_progress_tenths: None,
            sync_summary: None,
            recent_logs: Vec::new(),
        };

        apply_log_line_to_status(
            &mut st,
            "2026-12-12 22:23:00.041 [INF] SRVR: New valid peer 51.75.121.157:19108 (outbound)",
        );
        assert_eq!(st.peer_count, 1);

        apply_log_line_to_status(
            &mut st,
            "2026-12-12 22:24:09.355 [INF] SYNC: Processed 18000 headers in the last 11.03s (progress 6.22%)",
        );
        assert_eq!(st.sync_summary.as_deref(), Some("Headers 6.2%"));

        apply_log_line_to_status(
            &mut st,
            "2026-12-12 22:25:00.000 [INF] SYNC: Processed 200 blocks in the last 10.01s (5 transactions, 1 ticket, 10 votes, 1 revocation, height 1042300, progress 50.45%)",
        );
        assert_eq!(st.sync_height, Some(1_042_300));
        assert_eq!(
            st.sync_summary.as_deref(),
            Some("Blocks 50.5% · #1,042,300")
        );

        apply_log_line_to_status(
            &mut st,
            "2026-12-12 22:30:00.000 [INF] SYNC: Processed 1 block in the last 2.00s (1 transaction, 0 tickets, 0 votes, 0 revocations, height 2066658, progress 100.00%)",
        );
        assert_eq!(st.sync_summary.as_deref(), Some("Synced · #2,066,658"));
    }

    #[test]
    fn telemetry_snapshot_omits_log_clones_while_status_snapshot_includes_them() {
        let mut logs = VecDeque::new();
        logs.push_back("line 1".to_string());
        logs.push_back("line 2".to_string());
        let sup = ManagedNodeSupervisor {
            child: None,
            status: Arc::new(Mutex::new(ManagedNodeStatus {
                running: true,
                binary_name: "dcroxide".to_string(),
                rpc_addr: "127.0.0.1:19109".to_string(),
                rpc_user: String::new(),
                rpc_pass: String::new(),
                cert_path: PathBuf::new(),
                stage: "Syncing".to_string(),
                peer_count: 4,
                sync_height: Some(1234),
                sync_progress_tenths: Some(500),
                sync_summary: Some("Blocks 50.0% · #1,234".to_string()),
                recent_logs: Vec::new(),
            })),
            logs: Arc::new(Mutex::new(logs)),
            stdout_thread: None,
            stderr_thread: None,
        };

        let telem = sup.telemetry_snapshot();
        assert!(telem.recent_logs.is_empty());
        assert_eq!(telem.peer_count, 4);
        assert_eq!(telem.sync_height, Some(1234));
        assert_eq!(telem.sync_progress_tenths, Some(500));

        let full = sup.status_snapshot();
        assert_eq!(full.recent_logs.len(), 2);
        assert_eq!(full.peer_count, 4);
        assert_eq!(sup.recent_logs_tail(1), vec!["line 2".to_string()]);
        // Debug formatting must redact rpc_pass
        let mut st_redacted = full;
        st_redacted.rpc_pass = "top-secret-password".to_string();
        assert!(!format!("{st_redacted:?}").contains("top-secret-password"));
    }

    #[test]
    fn empty_proxy_addr_is_not_emitted_and_non_telemetry_lines_do_not_notify() {
        let cfg = ManagedNodeConfig {
            binary_path: None,
            data_dir: PathBuf::from("/tmp/koban-node-proxy-test"),
            network: "mainnet".to_string(),
            socks_proxy: Some(("   ".to_string(), String::new(), String::new())),
            tor_isolation: true,
        };
        let args = build_node_args(&cfg, "127.0.0.1:19109", "koban", "pass");
        assert!(!args.iter().any(|a| a.starts_with("--proxy=")));
        assert!(!args.contains(&"--torisolation".to_string()));

        let logs = Arc::new(Mutex::new(VecDeque::new()));
        let status = Arc::new(Mutex::new(ManagedNodeStatus {
            running: true,
            binary_name: "dcroxide".to_string(),
            rpc_addr: String::new(),
            rpc_user: String::new(),
            rpc_pass: String::new(),
            cert_path: PathBuf::new(),
            stage: String::new(),
            peer_count: 0,
            sync_height: None,
            sync_progress_tenths: None,
            sync_summary: None,
            recent_logs: Vec::new(),
        }));
        let (tx, rx) = crossbeam_channel::bounded(8);
        ingest_node_log_stream(
            std::io::Cursor::new(b"unrelated debug noise\nanother ordinary line\n"),
            &logs,
            &status,
            Some(&tx),
        );
        assert!(
            rx.try_recv().is_err(),
            "non-telemetry lines must not fire on_update"
        );
        assert_eq!(logs.lock().unwrap().len(), 2);
    }

    #[test]
    #[ignore = "requires a compiled dcroxide binary in target/debug or PATH"]
    fn live_managed_dcroxide_starts_generates_cert_and_stops_gracefully() {
        let data_dir =
            std::env::temp_dir().join(format!("koban-live-dcroxide-simnet-{}", std::process::id()));
        let _ = fs::remove_dir_all(&data_dir);

        let cfg = ManagedNodeConfig {
            binary_path: None,
            data_dir: data_dir.clone(),
            network: "simnet".to_string(),
            socks_proxy: None,
            tor_isolation: false,
        };
        let mut sup = ManagedNodeSupervisor::start(cfg, None).expect("start managed dcroxide");

        // Wait up to 10s for dcroxide to generate rpc.cert and bind its RPC listener.
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut cert_ready = false;
        while Instant::now() < deadline {
            if sup.read_rpc_cert_pem().is_some() {
                cert_ready = true;
                break;
            }
            thread::sleep(Duration::from_millis(100));
        }
        let st = sup.status();
        assert!(
            st.running,
            "managed dcroxide exited early; logs:\n{}",
            st.recent_logs.join("\n")
        );
        assert!(cert_ready, "dcroxide did not write rpc.cert within 10s");

        // Give the RPC listener a moment to finish starting, then verify graceful JSON-RPC stop.
        thread::sleep(Duration::from_millis(400));
        let rpc_res = send_rpc_stop(&st.rpc_addr, &st.rpc_user, &st.rpc_pass, &st.cert_path);
        assert!(
            rpc_res.is_ok(),
            "graceful JSON-RPC stop failed ({rpc_res:?}); logs:\n{}",
            sup.status().recent_logs.join("\n")
        );
        sup.stop();
        assert!(!sup.status().running);

        let _ = fs::remove_dir_all(&data_dir);
    }
}
