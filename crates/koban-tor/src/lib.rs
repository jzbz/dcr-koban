// Copyright (c) 2026 The Decred Koban developers
// Use of this source code is governed by an ISC license that can be found in
// the LICENSE file.

//! Embedded pure-Rust Tor client via **Arti** (`arti-client`) with an
//! authenticated ephemeral loopback SOCKS5 bridge (`127.0.0.1:0`) and
//! per-connection stream isolation (`arti_client::IsolationToken`).
//!
//! All async Tokio machinery stays strictly confined inside this crate; the
//! rest of Decred Koban interacts via synchronous [`ArtiBridge`] handles and
//! standard [`purse_wsrpc::DialFn`] closures.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::{self, JoinHandle};

use arti_client::config::TorClientConfigBuilder;
use arti_client::{ErrorKind as ArtiErrorKind, HasKind, IsolationToken, StreamPrefs, TorClient};
use crossbeam_channel::Sender;
use futures::StreamExt;
use purse_config::socks::{SocksProxy, socks5_connect};
use purse_ctx::Ctx;
use purse_wsrpc::DialFn;
use tokio::io::{AsyncBufRead, AsyncReadExt, AsyncWriteExt, BufReader, copy_bidirectional};
use tokio::net::TcpListener;
use tokio::sync::watch;

const SOCKS5_VERSION: u8 = 5;
const AUTH_USER_PASS: u8 = 2;
const AUTH_NO_ACCEPTABLE: u8 = 0xff;
const CMD_CONNECT: u8 = 1;
const ATYP_IPV4: u8 = 1;
const ATYP_DOMAIN: u8 = 3;
const ATYP_IPV6: u8 = 4;

/// Live bootstrap and connectivity snapshot of the embedded Arti Tor client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArtiStatus {
    /// Bootstrap progress percentage (`0..=100`).
    pub bootstrap_pct: u8,
    /// Human-readable bootstrap stage or active status.
    pub stage: String,
    /// Whether the Tor circuit manager is fully bootstrapped and ready to dial.
    pub ready: bool,
    /// Bound ephemeral loopback SOCKS5 address (`127.0.0.1:<port>`).
    pub socks_addr: Option<SocketAddr>,
    /// Last fatal error if startup or bootstrap failed.
    pub error: Option<String>,
}

impl Default for ArtiStatus {
    fn default() -> Self {
        Self {
            bootstrap_pct: 0,
            stage: "Starting Built-In Tor (Arti)...".to_string(),
            ready: false,
            socks_addr: None,
            error: None,
        }
    }
}

/// Running embedded Arti Tor client + authenticated ephemeral loopback SOCKS5
/// bridge. Shuts down cleanly when dropped.
pub struct ArtiBridge {
    status: Arc<Mutex<ArtiStatus>>,
    ready_flag: Arc<AtomicBool>,
    stream_isolation: Arc<AtomicBool>,
    socks_addr: SocketAddr,
    auth_secret: Arc<String>,
    shutdown_tx: Option<watch::Sender<bool>>,
    worker: Option<JoinHandle<()>>,
}

impl ArtiBridge {
    /// Spawns a confined Tokio runtime on a dedicated OS thread, binds an
    /// ephemeral loopback SOCKS5 listener (`127.0.0.1:0`), and asynchronously
    /// bootstraps an embedded Arti Tor client storing state under `tor_dir`.
    ///
    /// # Errors
    /// Returns an error if the local loopback socket or Tokio runtime cannot be
    /// initialized.
    pub fn start(tor_dir: PathBuf, on_update: Option<Sender<()>>) -> Result<Self, String> {
        // Ensure a pure-Rust process-wide rustls CryptoProvider is installed before
        // `tor-rtcompat` constructs `RustlsProvider` (which panics otherwise).
        let _ = dcroxide_tlscrypto::default_provider().install_default();

        let auth_secret = Arc::new(generate_session_secret()?);
        let std_listener = std::net::TcpListener::bind("127.0.0.1:0")
            .map_err(|err| format!("Failed to bind local Arti SOCKS5 bridge: {err}"))?;
        std_listener
            .set_nonblocking(true)
            .map_err(|err| format!("Failed to set non-blocking mode on SOCKS5 bridge: {err}"))?;
        let socks_addr = std_listener
            .local_addr()
            .map_err(|err| format!("Failed to read SOCKS5 bridge local address: {err}"))?;

        let status = Arc::new(Mutex::new(ArtiStatus {
            bootstrap_pct: 2,
            stage: "Bootstrapping Built-In Tor (Arti)...".to_string(),
            ready: false,
            socks_addr: Some(socks_addr),
            error: None,
        }));
        let ready_flag = Arc::new(AtomicBool::new(false));
        let stream_isolation = Arc::new(AtomicBool::new(true));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let status_bg = Arc::clone(&status);
        let ready_bg = Arc::clone(&ready_flag);
        let iso_bg = Arc::clone(&stream_isolation);
        let secret_bg = Arc::clone(&auth_secret);

        let worker = thread::Builder::new()
            .name("koban-arti".to_string())
            .spawn(move || {
                let rt = match tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(2)
                    .thread_name("koban-arti-rt")
                    .enable_all()
                    .build()
                {
                    Ok(rt) => rt,
                    Err(err) => {
                        set_arti_error(
                            &status_bg,
                            &ready_bg,
                            &on_update,
                            format!("Failed to initialize Arti runtime: {err}"),
                        );
                        return;
                    }
                };
                rt.block_on(run_arti_loop(
                    ArtiLoopConfig {
                        tor_dir,
                        std_listener,
                        auth_secret: secret_bg,
                        status: status_bg,
                        ready_flag: ready_bg,
                        stream_isolation: iso_bg,
                        on_update,
                    },
                    shutdown_rx,
                ));
            })
            .map_err(|err| format!("Failed to spawn Arti worker thread: {err}"))?;

        Ok(Self {
            status,
            ready_flag,
            stream_isolation,
            socks_addr,
            auth_secret,
            shutdown_tx: Some(shutdown_tx),
            worker: Some(worker),
        })
    }

    /// Returns the current live bootstrap status snapshot.
    #[must_use]
    pub fn status(&self) -> ArtiStatus {
        self.status
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Returns `true` once Arti has finished bootstrapping circuits.
    #[must_use]
    pub fn is_ready(&self) -> bool {
        self.ready_flag.load(Ordering::Acquire)
    }

    /// Updates whether new Arti streams use distinct per-connection `IsolationToken`s.
    pub fn set_stream_isolation(&self, enabled: bool) {
        self.stream_isolation.store(enabled, Ordering::Relaxed);
    }

    /// Returns whether per-connection Arti stream isolation is enabled.
    #[must_use]
    pub fn stream_isolation(&self) -> bool {
        self.stream_isolation.load(Ordering::Relaxed)
    }

    /// Returns the bound ephemeral loopback SOCKS5 address (`127.0.0.1:<port>`).
    #[must_use]
    pub const fn socks_addr(&self) -> SocketAddr {
        self.socks_addr
    }

    /// Returns the per-session RFC 1929 password required to authenticate with
    /// this loopback SOCKS5 bridge (for passing to a supervised `dcroxide`).
    #[must_use]
    pub fn auth_secret(&self) -> &str {
        self.auth_secret.as_str()
    }

    /// Builds a **fail-closed** [`DialFn`] that routes all non-loopback TCP dials
    /// through this authenticated Arti SOCKS5 bridge with per-connection Arti
    /// stream isolation (`IsolationToken`).
    ///
    /// If Arti is still bootstrapping or errored, non-loopback dials immediately
    /// fail with `ErrorKind::NotConnected` — never falling back to clearnet.
    #[must_use]
    pub fn dial_fn(&self) -> DialFn {
        build_fail_closed_dial_fn(
            self.socks_addr,
            Arc::clone(&self.auth_secret),
            Arc::clone(&self.ready_flag),
        )
    }

    /// Gracefully shuts down the loopback SOCKS5 bridge and embedded Arti runtime.
    pub fn shutdown(&mut self) {
        self.ready_flag.store(false, Ordering::Release);
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(true);
        }
        if let Some(handle) = self.worker.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for ArtiBridge {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn is_strict_loopback_target(address: &str) -> bool {
    let trimmed = address.trim();
    let host = if let Some(rest) = trimmed.strip_prefix('[') {
        match rest.split_once(']') {
            Some((h, suffix)) if suffix.is_empty() || suffix.starts_with(':') => h,
            _ => return false,
        }
    } else if let Some((h, port)) = trimmed.rsplit_once(':') {
        if h.contains(':') {
            // Bare IPv6 literal without brackets
            trimmed
        } else if port.parse::<u16>().is_ok() {
            h
        } else {
            return false;
        }
    } else {
        trimmed
    };
    host.eq_ignore_ascii_case("localhost")
        || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

fn build_fail_closed_dial_fn(
    socks_addr: SocketAddr,
    auth_secret: Arc<String>,
    ready_flag: Arc<AtomicBool>,
) -> DialFn {
    let proxy_addr = socks_addr.to_string();
    Arc::new(move |ctx: &Ctx, address: &str| {
        if is_strict_loopback_target(address) {
            return purse_config::socks::direct_dial(ctx, address);
        }
        if !ready_flag.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "Built-in Tor (Arti) is still bootstrapping — clearnet blocked",
            ));
        }
        let proxy = SocksProxy {
            addr: proxy_addr.clone(),
            username: "koban".to_string(),
            password: (*auth_secret).clone(),
            tor_isolation: false,
            circuit_limit: 0,
        };
        socks5_connect(ctx, &proxy, address)
            .map_err(|err| io::Error::new(err.kind(), format!("Arti Tor dial {address}: {err}")))
    })
}

struct ArtiLoopConfig {
    tor_dir: PathBuf,
    std_listener: std::net::TcpListener,
    auth_secret: Arc<String>,
    status: Arc<Mutex<ArtiStatus>>,
    ready_flag: Arc<AtomicBool>,
    stream_isolation: Arc<AtomicBool>,
    on_update: Option<Sender<()>>,
}

async fn run_arti_loop(cfg: ArtiLoopConfig, mut shutdown_rx: watch::Receiver<bool>) {
    let ArtiLoopConfig {
        tor_dir,
        std_listener,
        auth_secret,
        status,
        ready_flag,
        stream_isolation,
        on_update,
    } = cfg;
    let listener = match TcpListener::from_std(std_listener) {
        Ok(l) => l,
        Err(err) => {
            set_arti_error(
                &status,
                &ready_flag,
                &on_update,
                format!("SOCKS5 listener adoption failed: {err}"),
            );
            return;
        }
    };

    let state_dir = tor_dir.join("state");
    let cache_dir = tor_dir.join("cache");
    if let Err(err) = ensure_private_dir(&tor_dir)
        .and_then(|()| ensure_private_dir(&state_dir))
        .and_then(|()| ensure_private_dir(&cache_dir))
    {
        set_arti_error(
            &status,
            &ready_flag,
            &on_update,
            format!("Failed to prepare Arti state directories: {err}"),
        );
        return;
    }

    let mut cfg_builder = TorClientConfigBuilder::from_directories(state_dir, cache_dir);
    cfg_builder.storage().permissions().ignore_prefix(&tor_dir);
    let config = match cfg_builder.build() {
        Ok(c) => c,
        Err(err) => {
            set_arti_error(
                &status,
                &ready_flag,
                &on_update,
                format!("Invalid Arti configuration: {err}"),
            );
            return;
        }
    };

    let tor_client = match TorClient::builder()
        .config(config)
        .bootstrap_behavior(arti_client::BootstrapBehavior::Manual)
        .create_unbootstrapped()
    {
        Ok(c) => Arc::new(c),
        Err(err) => {
            set_arti_error(
                &status,
                &ready_flag,
                &on_update,
                format!("Failed to construct Arti TorClient: {err}"),
            );
            return;
        }
    };

    // Drive bootstrap and its progress event stream inside a single select loop
    // so there is no unawaited progress task race and ready_flag is only raised
    // once bootstrap() itself returns Ok(()).
    let mut events = tor_client.bootstrap_events();
    let bootstrap_fut = tor_client.bootstrap();
    tokio::pin!(bootstrap_fut);
    let mut last_pct: Option<u8> = None;
    let mut last_stage = String::new();
    let mut events_open = true;

    let bootstrap_res = loop {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                return;
            }
            res = &mut bootstrap_fut => {
                break res;
            }
            maybe_st = events.next(), if events_open => {
                let Some(bs) = maybe_st else {
                    events_open = false;
                    continue;
                };
                let pct = (bs.as_frac().clamp(0.0, 1.0) * 100.0).round() as u8;
                let stage = if bs.ready_for_traffic() {
                    "Built-In Tor (Arti) · Finalizing...".to_string()
                } else {
                    format!("Bootstrapping Tor ({pct}%): {bs}")
                };
                if last_pct == Some(pct) && last_stage == stage {
                    continue;
                }
                last_pct = Some(pct);
                last_stage.clone_from(&stage);
                {
                    let mut g = status.lock().unwrap_or_else(PoisonError::into_inner);
                    g.bootstrap_pct = pct;
                    g.ready = false;
                    g.stage = stage;
                    g.error = None;
                }
                if let Some(ref tx) = on_update {
                    let _ = tx.try_send(());
                }
            }
        }
    };

    if let Err(err) = bootstrap_res {
        set_arti_error(
            &status,
            &ready_flag,
            &on_update,
            format!("Tor bootstrap failed: {err}"),
        );
        return;
    }

    {
        let mut g = status.lock().unwrap_or_else(PoisonError::into_inner);
        g.bootstrap_pct = 100;
        g.ready = true;
        g.stage = "Built-In Tor (Arti) · Connected".to_string();
        g.error = None;
    }
    ready_flag.store(true, Ordering::Release);
    if let Some(ref tx) = on_update {
        let _ = tx.try_send(());
    }

    // Serve authenticated SOCKS5 connections until shutdown. Keep pre-auth
    // handshakes bounded separately so stalled unauthenticated peers cannot
    // exhaust the authenticated relay permit pool.
    let handshake_limiter = Arc::new(tokio::sync::Semaphore::new(MAX_SOCKS5_HANDSHAKES));
    let conn_limiter = Arc::new(tokio::sync::Semaphore::new(MAX_SOCKS5_CONCURRENT_CONNS));
    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => break,
            accepted = listener.accept() => {
                let Ok((stream, _peer)) = accepted else {
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                    continue;
                };
                let Ok(hs_permit) = Arc::clone(&handshake_limiter).try_acquire_owned() else {
                    drop(stream);
                    continue;
                };
                let relay_limiter = Arc::clone(&conn_limiter);
                let client = Arc::clone(&tor_client);
                let secret = Arc::clone(&auth_secret);
                let iso_flag = Arc::clone(&stream_isolation);
                tokio::spawn(async move {
                    let mut stream = BufReader::with_capacity(512, stream);
                    let handshake_res =
                        handshake_socks5_client(&mut stream, &secret).await;
                    drop(hs_permit);
                    let Ok((target_host, target_port)) = handshake_res else {
                        return;
                    };
                    let Ok(_relay_permit) = relay_limiter.try_acquire_owned() else {
                        let _ = write_socks5_reply(&mut stream, 0x01).await;
                        return;
                    };
                    // Apply per-stream IsolationToken whenever Tor Stream Isolation is enabled.
                    let mut prefs = StreamPrefs::new();
                    if iso_flag.load(Ordering::Relaxed) {
                        prefs.set_isolation(IsolationToken::new());
                    }
                    let mut tor_stream = match client
                        .connect_with_prefs((target_host.as_str(), target_port), &prefs)
                        .await
                    {
                        Ok(s) => s,
                        Err(err) => {
                            let rep = arti_err_to_socks5_reply(err.kind());
                            let _ = write_socks5_reply(&mut stream, rep).await;
                            return;
                        }
                    };
                    if write_socks5_reply(&mut stream, 0x00).await.is_ok() {
                        let _ = copy_bidirectional(&mut stream, &mut tor_stream).await;
                    }
                });
            }
        }
    }
}

const MAX_SOCKS5_HANDSHAKES: usize = 32;
const MAX_SOCKS5_CONCURRENT_CONNS: usize = 128;
#[cfg(not(test))]
const SOCKS5_HANDSHAKE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(1);
#[cfg(test)]
const SOCKS5_HANDSHAKE_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(150);

fn arti_err_to_socks5_reply(kind: ArtiErrorKind) -> u8 {
    match kind {
        ArtiErrorKind::RemoteConnectionRefused => 0x05,
        ArtiErrorKind::RemoteHostNotFound
        | ArtiErrorKind::RemoteNetworkFailed
        | ArtiErrorKind::OnionServiceNotFound
        | ArtiErrorKind::OnionServiceNotRunning => 0x04,
        ArtiErrorKind::RemoteNetworkTimeout | ArtiErrorKind::TorAccessFailed => 0x06,
        ArtiErrorKind::ForbiddenStreamTarget => 0x02,
        _ => 0x01,
    }
}

async fn handshake_socks5_client<S>(
    stream: &mut S,
    expected_secret: &str,
) -> io::Result<(String, u16)>
where
    S: AsyncBufRead + AsyncWriteExt + Unpin,
{
    tokio::time::timeout(
        SOCKS5_HANDSHAKE_TIMEOUT,
        handshake_socks5_client_inner(stream, expected_secret),
    )
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "SOCKS5 handshake timed out"))?
}

async fn handshake_socks5_client_inner<S>(
    stream: &mut S,
    expected_secret: &str,
) -> io::Result<(String, u16)>
where
    S: AsyncBufRead + AsyncWriteExt + Unpin,
{
    let mut scratch = [0u8; 255];

    // 1. Greeting: VER, NMETHODS, METHODS...
    let mut head = [0u8; 2];
    stream.read_exact(&mut head).await?;
    if head[0] != SOCKS5_VERSION {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid SOCKS5 version",
        ));
    }
    let nmethods = usize::from(head[1]);
    stream.read_exact(&mut scratch[..nmethods]).await?;
    if !scratch[..nmethods].contains(&AUTH_USER_PASS) {
        let _ = stream
            .write_all(&[SOCKS5_VERSION, AUTH_NO_ACCEPTABLE])
            .await;
        let _ = stream.flush().await;
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "RFC 1929 authentication required",
        ));
    }
    stream.write_all(&[SOCKS5_VERSION, AUTH_USER_PASS]).await?;
    stream.flush().await?;

    // 2. RFC 1929 Username/Password subnegotiation.
    let mut auth_ver = [0u8; 2];
    stream.read_exact(&mut auth_ver).await?;
    if auth_ver[0] != 1 {
        let _ = stream.write_all(&[1, 1]).await;
        let _ = stream.flush().await;
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid RFC 1929 version",
        ));
    }
    let ulen = usize::from(auth_ver[1]);
    stream.read_exact(&mut scratch[..ulen]).await?;

    let mut pass_len = [0u8; 1];
    stream.read_exact(&mut pass_len).await?;
    let plen = usize::from(pass_len[0]);
    stream.read_exact(&mut scratch[..plen]).await?;

    let authed = ct_eq(&scratch[..plen], expected_secret.as_bytes());
    scratch[..plen].fill(0);
    std::hint::black_box(&scratch[..plen]);

    if !authed {
        let _ = stream.write_all(&[1, 1]).await;
        let _ = stream.flush().await;
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "invalid SOCKS5 bridge secret",
        ));
    }
    stream.write_all(&[1, 0]).await?;
    stream.flush().await?;

    // 3. CONNECT request: VER, CMD, RSV, ATYP, DST.ADDR, DST.PORT
    let mut req_hdr = [0u8; 4];
    stream.read_exact(&mut req_hdr).await?;
    if req_hdr[0] != SOCKS5_VERSION || req_hdr[1] != CMD_CONNECT {
        let _ = write_socks5_reply(stream, 0x07).await;
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "only SOCKS5 CONNECT is supported",
        ));
    }

    read_socks5_target(stream, req_hdr[3]).await
}

async fn read_socks5_target<S>(stream: &mut S, atyp: u8) -> io::Result<(String, u16)>
where
    S: AsyncBufRead + AsyncWriteExt + Unpin,
{
    let host = match atyp {
        ATYP_IPV4 => {
            let mut buf = [0u8; 4];
            stream.read_exact(&mut buf).await?;
            IpAddr::V4(Ipv4Addr::from(buf)).to_string()
        }
        ATYP_IPV6 => {
            let mut buf = [0u8; 16];
            stream.read_exact(&mut buf).await?;
            IpAddr::V6(Ipv6Addr::from(buf)).to_string()
        }
        ATYP_DOMAIN => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            let mut buf = vec![0u8; usize::from(len[0])];
            stream.read_exact(&mut buf).await?;
            String::from_utf8(buf)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF8 SOCKS5 domain"))?
        }
        _ => {
            let _ = write_socks5_reply(stream, 0x08).await;
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unsupported SOCKS5 ATYP",
            ));
        }
    };
    let mut port_buf = [0u8; 2];
    stream.read_exact(&mut port_buf).await?;
    Ok((host, u16::from_be_bytes(port_buf)))
}

async fn write_socks5_reply<S>(stream: &mut S, rep: u8) -> io::Result<()>
where
    S: AsyncWriteExt + Unpin,
{
    // VER=5, REP, RSV=0, ATYP=IPv4, BND.ADDR=0.0.0.0, BND.PORT=0
    stream
        .write_all(&[SOCKS5_VERSION, rep, 0x00, ATYP_IPV4, 0, 0, 0, 0, 0, 0])
        .await?;
    stream.flush().await
}

fn ensure_private_dir(path: &std::path::Path) -> Result<(), String> {
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(format!(
                "refusing to use symlinked Arti directory: {}",
                path.display()
            ));
        }
        if !meta.is_dir() {
            return Err(format!(
                "Arti path exists and is not a directory: {}",
                path.display()
            ));
        }
    } else {
        std::fs::create_dir_all(path)
            .map_err(|err| format!("failed creating {}: {err}", path.display()))?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
            .map_err(|err| format!("failed setting 0700 on {}: {err}", path.display()))?;
    }
    Ok(())
}

fn set_arti_error(
    status: &Arc<Mutex<ArtiStatus>>,
    ready_flag: &Arc<AtomicBool>,
    on_update: &Option<Sender<()>>,
    msg: String,
) {
    ready_flag.store(false, Ordering::Release);
    {
        let mut g = status.lock().unwrap_or_else(PoisonError::into_inner);
        g.ready = false;
        g.stage = msg.clone();
        g.error = Some(msg);
    }
    if let Some(tx) = on_update {
        let _ = tx.try_send(());
    }
}

fn generate_session_secret() -> Result<String, String> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes)
        .map_err(|err| format!("OS CSPRNG failed for Arti bridge secret: {err}"))?;
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(32);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    Ok(out)
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fail_closed_dialer_blocks_clearnet_and_private_lan_before_bootstrap() {
        let addr: SocketAddr = "127.0.0.1:19999".parse().unwrap();
        let ready = Arc::new(AtomicBool::new(false));
        let dial = build_fail_closed_dial_fn(addr, Arc::new("secret".to_string()), ready);
        let ctx = Ctx::background();
        for target in [
            "api.decred.org:443",
            "10.0.0.1:9108",
            "192.168.1.5:9108",
            "[fd00::1]:9108",
        ] {
            let err = dial(&ctx, target).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::NotConnected, "target={target}");
            assert!(err.to_string().contains("clearnet blocked"));
        }
        assert!(is_strict_loopback_target("127.0.0.1:9109"));
        assert!(is_strict_loopback_target("[::1]:9109"));
        assert!(is_strict_loopback_target("localhost:9109"));
        assert!(!is_strict_loopback_target("10.0.0.1:9109"));
        assert!(!is_strict_loopback_target("[::1]evil.com:9109"));
    }

    #[test]
    fn session_secret_and_constant_time_eq_work() {
        let s1 = generate_session_secret().unwrap();
        let s2 = generate_session_secret().unwrap();
        assert_eq!(s1.len(), 32);
        assert_ne!(s1, s2);
        assert!(ct_eq(s1.as_bytes(), s1.as_bytes()));
        assert!(!ct_eq(s1.as_bytes(), s2.as_bytes()));
        assert!(!ct_eq(b"abc", b"abcd"));
    }

    #[test]
    fn socks5_handshake_times_out_for_stalled_local_client() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let _idle_client = tokio::net::TcpStream::connect(addr).await.unwrap();
            let (server_stream, _) = listener.accept().await.unwrap();
            let mut buffered = BufReader::with_capacity(512, server_stream);

            let res = tokio::time::timeout(
                std::time::Duration::from_millis(400),
                handshake_socks5_client(&mut buffered, "secret"),
            )
            .await;
            let inner =
                res.expect("handshake_socks5_client must enforce its own timeout before 400ms");
            let err = inner.expect_err("stalled client must fail handshake");
            assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        });
    }

    #[test]
    fn socks5_pre_auth_permits_are_isolated_from_relay_permits() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let handshake_limiter = Arc::new(tokio::sync::Semaphore::new(2));
            let relay_limiter = Arc::new(tokio::sync::Semaphore::new(1));

            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();

            // Exhaust both pre-auth handshake slots with stalled unauthenticated peers.
            let _stall1 = tokio::net::TcpStream::connect(addr).await.unwrap();
            let _stall2 = tokio::net::TcpStream::connect(addr).await.unwrap();
            let (s1, _) = listener.accept().await.unwrap();
            let (s2, _) = listener.accept().await.unwrap();
            let hs1 = Arc::clone(&handshake_limiter).try_acquire_owned().unwrap();
            let hs2 = Arc::clone(&handshake_limiter).try_acquire_owned().unwrap();
            assert!(Arc::clone(&handshake_limiter).try_acquire_owned().is_err());
            // Relay pool must still be completely untouched.
            assert_eq!(relay_limiter.available_permits(), 1);

            let j1 = tokio::spawn(async move {
                let mut b = BufReader::with_capacity(512, s1);
                let _ = handshake_socks5_client(&mut b, "secret").await;
                drop(hs1);
            });
            let j2 = tokio::spawn(async move {
                let mut b = BufReader::with_capacity(512, s2);
                let _ = handshake_socks5_client(&mut b, "secret").await;
                drop(hs2);
            });
            j1.await.unwrap();
            j2.await.unwrap();
            assert_eq!(handshake_limiter.available_permits(), 2);
            assert_eq!(relay_limiter.available_permits(), 1);
        });
    }

    #[test]
    fn arti_client_initializes_with_dcroxide_tlscrypto_provider() {
        let _ = dcroxide_tlscrypto::default_provider().install_default();
        let nonce = generate_session_secret().unwrap();
        let dir = std::env::temp_dir().join(format!("koban-arti-init-{nonce}"));
        let state_dir = dir.join("state");
        let cache_dir = dir.join("cache");
        ensure_private_dir(&dir).unwrap();
        ensure_private_dir(&state_dir).unwrap();
        ensure_private_dir(&cache_dir).unwrap();

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let mut builder = TorClientConfigBuilder::from_directories(&state_dir, &cache_dir);
            builder.storage().permissions().ignore_prefix(&dir);
            let cfg = builder.build().unwrap();
            let client = TorClient::builder()
                .config(cfg)
                .bootstrap_behavior(arti_client::BootstrapBehavior::Manual)
                .create_unbootstrapped();
            assert!(client.is_ok(), "TorClient init failed: {:?}", client.err());
        });
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    #[ignore = "requires live internet access to bootstrap against the Tor network"]
    fn live_arti_bootstrap_reaches_ready() {
        let dir = std::env::temp_dir().join(format!("koban-arti-live-{}", std::process::id()));
        let mut bridge = ArtiBridge::start(dir.clone(), None).expect("start ArtiBridge");
        let start = std::time::Instant::now();
        while start.elapsed() < std::time::Duration::from_secs(60) {
            let st = bridge.status();
            if st.ready {
                bridge.shutdown();
                let _ = std::fs::remove_dir_all(&dir);
                return;
            }
            if let Some(err) = st.error {
                bridge.shutdown();
                let _ = std::fs::remove_dir_all(&dir);
                panic!("Arti bootstrap failed: {err}");
            }
            std::thread::sleep(std::time::Duration::from_millis(500));
        }
        let last = bridge.status();
        bridge.shutdown();
        let _ = std::fs::remove_dir_all(&dir);
        panic!("Arti did not reach ready within 60s; last status: {last:?}");
    }
}
