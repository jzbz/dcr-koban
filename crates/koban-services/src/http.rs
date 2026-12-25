// Copyright (c) 2026 The Decred Koban developers
// Use of this source code is governed by an ISC license that can be found in
// the LICENSE file.

//! Minimal pure-Rust synchronous HTTP/1.1 + TLS client over `rustls` and
//! `dcroxide-tlscrypto`, supporting optional SOCKS5 / Arti [`DialFn`] routing,
//! chunked transfer decoding, and gzip decompression.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use flate2::read::GzDecoder;
use purse_ctx::Ctx;
use purse_wsrpc::DialFn;
use rustls::pki_types::ServerName;
use rustls::{AlertDescription, ClientConfig, ClientConnection, RootCertStore, StreamOwned};

/// Default per-operation socket timeout for ecosystem API requests.
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(15);

/// Overall wall-clock deadline for a single HTTP request (connect + TLS + response).
const DEFAULT_REQUEST_DEADLINE: Duration = Duration::from_secs(30);

/// Per-IP connect timeout when multiple DNS A/AAAA records are available.
const MULTI_IP_CONNECT_TIMEOUT: Duration = Duration::from_secs(3);

/// Maximum HTTP response payload accepted (8 MiB — accommodates large Mainnet
/// `/ticketvote/v1/details` eligible ticket lists with comfortable headroom).
const MAX_BODY_BYTES: usize = 8 * 1024 * 1024;

/// Maximum initial buffer capacity reserved from untrusted `Content-Length` / chunk headers.
const INITIAL_BODY_CAPACITY_CAP: usize = 64 * 1024;

/// Maximum body size coalesced with HTTP headers into a single `write_all` buffer.
const COALESCE_BODY_LIMIT: usize = 64 * 1024;

/// Maximum number of `(host, port)` endpoints remembered as TLS 1.2-only in memory.
const MAX_TLS12_CACHE_HOSTS: usize = 64;

/// TTL for remembered TLS 1.2-only host/port fallback entries.
const TLS12_CACHE_TTL: Duration = Duration::from_secs(3600);

trait ReadWrite: Read + Write + Send {
    fn set_io_timeout(&mut self, timeout: Duration) -> Result<(), String>;
}

impl ReadWrite for TcpStream {
    fn set_io_timeout(&mut self, timeout: Duration) -> Result<(), String> {
        self.set_read_timeout(Some(timeout))
            .map_err(|err| format!("failed to set read timeout: {err}"))?;
        self.set_write_timeout(Some(timeout))
            .map_err(|err| format!("failed to set write timeout: {err}"))
    }
}

impl ReadWrite for StreamOwned<ClientConnection, TcpStream> {
    fn set_io_timeout(&mut self, timeout: Duration) -> Result<(), String> {
        self.sock
            .set_read_timeout(Some(timeout))
            .map_err(|err| format!("failed to set read timeout: {err}"))?;
        self.sock
            .set_write_timeout(Some(timeout))
            .map_err(|err| format!("failed to set write timeout: {err}"))
    }
}

struct PooledHttpConn {
    is_https: bool,
    host: String,
    port: u16,
    dial: Option<DialFn>,
    reader: BufReader<Box<dyn ReadWrite>>,
}

fn same_dialer(a: Option<&DialFn>, b: Option<&DialFn>) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(x), Some(y)) => Arc::ptr_eq(x, y),
        _ => false,
    }
}

fn remaining_timeout(deadline: Instant) -> Result<Duration, String> {
    let now = Instant::now();
    if now >= deadline {
        return Err("HTTP request deadline exceeded".to_string());
    }
    Ok((deadline - now).min(DEFAULT_TIMEOUT))
}

fn parse_addr_port(addr: &str) -> u16 {
    addr.rsplit_once(':')
        .and_then(|(_, p)| p.parse::<u16>().ok())
        .unwrap_or(443)
}

/// Reusable HTTP/1.1 Keep-Alive client over `rustls` and `dcroxide-tlscrypto`.
///
/// Reuses a single TCP/TLS connection across consecutive requests to the same
/// `(scheme, host, port)` origin, avoiding per-request TLS handshakes and
/// firewall connection rate-limits on endpoints such as `proposals.decred.org`.
/// Automatically reconnects once if the server closes an idle socket.
pub struct HttpKeepAliveClient {
    conn: Option<PooledHttpConn>,
}

impl Default for HttpKeepAliveClient {
    fn default() -> Self {
        Self::new()
    }
}

impl HttpKeepAliveClient {
    /// Creates an empty HTTP/1.1 Keep-Alive client with no open connection yet.
    #[must_use]
    pub const fn new() -> Self {
        Self { conn: None }
    }

    /// Performs an HTTP/1.1 `GET` request, reusing an open connection to the
    /// same origin and dialer when available.
    ///
    /// # Errors
    /// Returns a user-facing error on malformed URL, TLS failure, timeout, or
    /// non-`2xx` HTTP status.
    pub fn get(&mut self, url: &str, dial: Option<&DialFn>) -> Result<Vec<u8>, String> {
        self.request("GET", url, None, dial, true)
    }

    /// Performs an idempotent HTTP/1.1 `POST` with a JSON body (e.g. Politeia
    /// read queries or `dcrtime` `/verify/batch`), reusing an open connection
    /// to the same origin and dialer when available and reconnecting once if an
    /// idle keep-alive socket was closed by the peer.
    ///
    /// # Errors
    /// Returns a user-facing error on malformed URL, TLS failure, timeout, or
    /// non-`2xx` HTTP status.
    pub fn post_json(
        &mut self,
        url: &str,
        json_body: &[u8],
        dial: Option<&DialFn>,
    ) -> Result<Vec<u8>, String> {
        self.request("POST", url, Some(json_body), dial, true)
    }

    /// Performs a non-idempotent HTTP/1.1 `POST` with a JSON body (e.g.
    /// Politeia `castballot` or `dcrtime` `timestamp/batch`), reusing an open
    /// connection when available but NEVER re-sending the request if the socket
    /// fails after bytes have been written to the wire.
    ///
    /// # Errors
    /// Returns a user-facing error on malformed URL, TLS failure, timeout, or
    /// non-`2xx` HTTP status.
    pub fn post_json_non_idempotent(
        &mut self,
        url: &str,
        json_body: &[u8],
        dial: Option<&DialFn>,
    ) -> Result<Vec<u8>, String> {
        self.request("POST", url, Some(json_body), dial, false)
    }

    fn request(
        &mut self,
        method: &str,
        url: &str,
        body: Option<&[u8]>,
        dial: Option<&DialFn>,
        retry_on_stale: bool,
    ) -> Result<Vec<u8>, String> {
        let deadline = Instant::now() + DEFAULT_REQUEST_DEADLINE;
        let (is_https, host, port, path) = parse_url(url)?;
        let (req_header, body_tail) =
            format_http_request_parts(method, is_https, &host, port, &path, body, true);

        let same_origin = self.conn.as_ref().is_some_and(|c| {
            c.is_https == is_https
                && c.host == host
                && c.port == port
                && same_dialer(c.dial.as_ref(), dial)
        });
        if !same_origin {
            self.conn = None;
        }

        if let Some(mut pooled) = self.conn.take() {
            match send_and_read_buffered(
                &mut pooled.reader,
                &req_header,
                body_tail,
                deadline,
                retry_on_stale,
            ) {
                Ok((resp, can_reuse)) => {
                    if can_reuse {
                        self.conn = Some(pooled);
                    }
                    return Ok(resp);
                }
                Err(BufferedHttpError::StaleConnection(_)) if retry_on_stale => {
                    // Server closed the idle keep-alive socket; reconnect once below.
                }
                Err(BufferedHttpError::StaleConnection(err) | BufferedHttpError::Fatal(err)) => {
                    return Err(err);
                }
            }
        }

        let mut pooled = open_pooled_conn(is_https, &host, port, dial, deadline)?;
        match send_and_read_buffered(&mut pooled.reader, &req_header, body_tail, deadline, false) {
            Ok((resp, can_reuse)) => {
                if can_reuse {
                    self.conn = Some(pooled);
                }
                Ok(resp)
            }
            Err(BufferedHttpError::StaleConnection(err) | BufferedHttpError::Fatal(err)) => {
                Err(err)
            }
        }
    }
}

enum BufferedHttpError {
    StaleConnection(String),
    Fatal(String),
}

fn format_http_request_parts<'a>(
    method: &str,
    is_https: bool,
    host: &str,
    port: u16,
    path: &str,
    body: Option<&'a [u8]>,
    keep_alive: bool,
) -> (Vec<u8>, Option<&'a [u8]>) {
    let default_port = if is_https { 443 } else { 80 };
    let host_base = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    let host_header = if port == default_port {
        host_base
    } else {
        format!("{host_base}:{port}")
    };
    let conn_hdr = if keep_alive { "keep-alive" } else { "close" };
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\n\
         Host: {host_header}\r\n\
         User-Agent: dcr-koban/0.1.0\r\n\
         Accept: application/json\r\n\
         Accept-Encoding: gzip\r\n\
         Connection: {conn_hdr}\r\n"
    );
    if let Some(b) = body {
        req.push_str("Content-Type: application/json\r\n");
        req.push_str(&format!("Content-Length: {}\r\n", b.len()));
    }
    req.push_str("\r\n");
    let mut head = req.into_bytes();
    if let Some(b) = body {
        if b.len() <= COALESCE_BODY_LIMIT {
            head.extend_from_slice(b);
            return (head, None);
        }
        return (head, Some(b));
    }
    (head, None)
}

fn open_pooled_conn(
    is_https: bool,
    host: &str,
    port: u16,
    dial: Option<&DialFn>,
    deadline: Instant,
) -> Result<PooledHttpConn, String> {
    let addr = if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    let stream: Box<dyn ReadWrite> = if is_https {
        Box::new(establish_tls_stream_with_deadline(
            host, &addr, dial, deadline,
        )?)
    } else {
        Box::new(dial_stream(host, &addr, dial, deadline)?)
    };
    Ok(PooledHttpConn {
        is_https,
        host: host.to_string(),
        port,
        dial: dial.cloned(),
        reader: BufReader::new(stream),
    })
}

fn send_and_read_buffered(
    reader: &mut BufReader<Box<dyn ReadWrite>>,
    req_head: &[u8],
    body_tail: Option<&[u8]>,
    deadline: Instant,
    allow_stale_on_eof: bool,
) -> Result<(Vec<u8>, bool), BufferedHttpError> {
    let rem = remaining_timeout(deadline).map_err(BufferedHttpError::Fatal)?;
    reader
        .get_mut()
        .set_io_timeout(rem)
        .map_err(BufferedHttpError::Fatal)?;

    {
        let writer = reader.get_mut();
        writer.write_all(req_head).map_err(|err| {
            if allow_stale_on_eof && is_stale_io_error(&err) {
                BufferedHttpError::StaleConnection(format!("write request failed: {err}"))
            } else {
                BufferedHttpError::Fatal(format!("write request failed: {err}"))
            }
        })?;
        if let Some(b) = body_tail {
            writer
                .write_all(b)
                .map_err(|err| BufferedHttpError::Fatal(format!("write body failed: {err}")))?;
        }
        writer.flush().map_err(|err| {
            if allow_stale_on_eof && is_stale_io_error(&err) {
                BufferedHttpError::StaleConnection(format!("flush failed: {err}"))
            } else {
                BufferedHttpError::Fatal(format!("flush failed: {err}"))
            }
        })?;
    }
    read_http_response_buffered_with_deadline(reader, Some(deadline), allow_stale_on_eof)
}

/// Performs an HTTP/1.1 `GET` request against an `https://` or `http://` URL
/// and returns the response body bytes on `2xx`.
///
/// # Errors
/// Returns a user-facing error on malformed URL, TLS failure, timeout, or
/// non-`2xx` HTTP status.
pub fn http_get(url: &str, dial: Option<&DialFn>) -> Result<Vec<u8>, String> {
    http_request("GET", url, None, dial)
}

/// Performs an HTTP/1.1 `POST` with a JSON body against an `https://` or
/// `http://` URL and returns the response body bytes on `2xx`.
///
/// # Errors
/// Returns a user-facing error on malformed URL, TLS failure, timeout, or
/// non-`2xx` HTTP status.
pub fn http_post_json(
    url: &str,
    json_body: &[u8],
    dial: Option<&DialFn>,
) -> Result<Vec<u8>, String> {
    http_request("POST", url, Some(json_body), dial)
}

fn http_request(
    method: &str,
    url: &str,
    body: Option<&[u8]>,
    dial: Option<&DialFn>,
) -> Result<Vec<u8>, String> {
    let deadline = Instant::now() + DEFAULT_REQUEST_DEADLINE;
    let (is_https, host, port, path) = parse_url(url)?;
    let (req_head, body_tail) =
        format_http_request_parts(method, is_https, &host, port, &path, body, false);
    let mut pooled = open_pooled_conn(is_https, &host, port, dial, deadline)?;
    match send_and_read_buffered(&mut pooled.reader, &req_head, body_tail, deadline, false) {
        Ok((resp, _)) => Ok(resp),
        Err(BufferedHttpError::StaleConnection(err) | BufferedHttpError::Fatal(err)) => Err(err),
    }
}

fn dial_stream(
    host: &str,
    addr: &str,
    dial: Option<&DialFn>,
    deadline: Instant,
) -> Result<TcpStream, String> {
    let rem = remaining_timeout(deadline)?;
    let stream = if let Some(dial_fn) = dial {
        let ctx = Ctx::background();
        dial_fn(&ctx, addr).map_err(|err| format!("proxy dial {addr} failed: {err}"))?
    } else {
        let addrs: Vec<_> = addr
            .to_socket_addrs()
            .map_err(|err| format!("DNS resolution for {host} failed: {err}"))?
            .collect();
        if addrs.is_empty() {
            return Err(format!("no IP addresses resolved for {host}"));
        }
        let mut connected = None;
        let mut last_err = None;
        let total_addrs = addrs.len();
        for (idx, sock) in addrs.into_iter().enumerate() {
            let rem_now = remaining_timeout(deadline)?;
            let attempt_timeout = if total_addrs > 1 && idx + 1 < total_addrs {
                rem_now.min(MULTI_IP_CONNECT_TIMEOUT)
            } else {
                rem_now
            };
            match TcpStream::connect_timeout(&sock, attempt_timeout) {
                Ok(s) => {
                    connected = Some(s);
                    break;
                }
                Err(err) => last_err = Some(err),
            }
        }
        match connected {
            Some(s) => s,
            None => {
                let err = last_err
                    .map(|e| e.to_string())
                    .unwrap_or_else(|| "no reachable IP address".to_string());
                return Err(format!("connect {addr} failed: {err}"));
            }
        }
    };

    let io_timeout = remaining_timeout(deadline).unwrap_or(rem);
    stream
        .set_read_timeout(Some(io_timeout))
        .map_err(|err| format!("failed to set socket read timeout: {err}"))?;
    stream
        .set_write_timeout(Some(io_timeout))
        .map_err(|err| format!("failed to set socket write timeout: {err}"))?;
    Ok(stream)
}

fn tls12_hosts_cache() -> &'static Mutex<BTreeMap<(String, u16), Instant>> {
    static TLS12_HOSTS: OnceLock<Mutex<BTreeMap<(String, u16), Instant>>> = OnceLock::new();
    TLS12_HOSTS.get_or_init(|| Mutex::new(BTreeMap::new()))
}

fn host_prefers_tls12(host: &str, port: u16) -> bool {
    let key = (host.to_ascii_lowercase(), port);
    let now = Instant::now();
    let Ok(mut guard) = tls12_hosts_cache().lock() else {
        return false;
    };
    if let Some(&recorded_at) = guard.get(&key) {
        if now.saturating_duration_since(recorded_at) < TLS12_CACHE_TTL {
            return true;
        }
        guard.remove(&key);
    }
    false
}

fn remember_tls12_host(host: &str, port: u16) {
    let key = (host.to_ascii_lowercase(), port);
    let now = Instant::now();
    if let Ok(mut guard) = tls12_hosts_cache().lock() {
        guard.retain(|_, ts| now.saturating_duration_since(*ts) < TLS12_CACHE_TTL);
        if guard.len() >= MAX_TLS12_CACHE_HOSTS
            && !guard.contains_key(&key)
            && let Some(oldest_key) = guard
                .iter()
                .min_by_key(|(_, ts)| *ts)
                .map(|(k, _)| k.clone())
        {
            guard.remove(&oldest_key);
        }
        guard.insert(key, now);
    }
}

fn is_tls13_intolerance_error(err: &std::io::Error) -> bool {
    let Some(tls_err) = err
        .get_ref()
        .and_then(|e| e.downcast_ref::<rustls::Error>())
    else {
        return false;
    };
    matches!(
        tls_err,
        rustls::Error::AlertReceived(
            AlertDescription::DecodeError
                | AlertDescription::ProtocolVersion
                | AlertDescription::HandshakeFailure
                | AlertDescription::IllegalParameter
        )
    )
}

fn complete_tls_handshake(
    tls_cfg: Arc<ClientConfig>,
    host: &str,
    mut stream: TcpStream,
    deadline: Instant,
) -> Result<StreamOwned<ClientConnection, TcpStream>, (String, bool)> {
    let server_name = ServerName::try_from(host.to_string())
        .map_err(|_| (format!("invalid TLS server name: {host}"), false))?;
    let mut conn = ClientConnection::new(tls_cfg, server_name)
        .map_err(|err| (format!("TLS handshake init failed: {err}"), false))?;
    while conn.is_handshaking() {
        let rem = remaining_timeout(deadline).map_err(|e| (e, false))?;
        stream
            .set_read_timeout(Some(rem))
            .map_err(|e| (format!("failed to set TLS read timeout: {e}"), false))?;
        stream
            .set_write_timeout(Some(rem))
            .map_err(|e| (format!("failed to set TLS write timeout: {e}"), false))?;
        conn.complete_io(&mut stream).map_err(|err| {
            let allow_fallback = is_tls13_intolerance_error(&err);
            (format!("TLS handshake failed: {err}"), allow_fallback)
        })?;
    }
    Ok(StreamOwned::new(conn, stream))
}

#[cfg(test)]
fn establish_tls_stream(
    host: &str,
    addr: &str,
    dial: Option<&DialFn>,
) -> Result<StreamOwned<ClientConnection, TcpStream>, String> {
    establish_tls_stream_with_deadline(host, addr, dial, Instant::now() + DEFAULT_REQUEST_DEADLINE)
}

fn establish_tls_stream_with_deadline(
    host: &str,
    addr: &str,
    dial: Option<&DialFn>,
    deadline: Instant,
) -> Result<StreamOwned<ClientConnection, TcpStream>, String> {
    let port = parse_addr_port(addr);
    if host_prefers_tls12(host, port) {
        let stream = dial_stream(host, addr, dial, deadline)?;
        return complete_tls_handshake(build_tls12_config()?, host, stream, deadline)
            .map_err(|(err, _)| err);
    }

    let first_stream = dial_stream(host, addr, dial, deadline)?;
    match complete_tls_handshake(build_tls_config()?, host, first_stream, deadline) {
        Ok(tls_stream) => Ok(tls_stream),
        Err((first_err, false)) => Err(first_err),
        Err((first_err, true)) => {
            // Some legacy TLS 1.2-only Decred endpoints (such as time.decred.org:49152)
            // abort with a decode_error alert when ClientHello advertises TLS 1.3.
            // Retry once with TLS 1.2 ONLY for explicit TLS 1.3 intolerance alerts,
            // never for certificate errors, timeouts, or network resets.
            let retry_stream = dial_stream(host, addr, dial, deadline)?;
            match complete_tls_handshake(build_tls12_config()?, host, retry_stream, deadline) {
                Ok(tls_stream) => {
                    remember_tls12_host(host, port);
                    Ok(tls_stream)
                }
                Err((retry_err, _)) => Err(format!("{first_err} (TLS 1.2 fallback: {retry_err})")),
            }
        }
    }
}

fn build_tls_config_for_versions(
    versions: &[&'static rustls::SupportedProtocolVersion],
    label: &str,
) -> Result<Arc<ClientConfig>, String> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let provider = Arc::new(dcroxide_tlscrypto::default_provider());
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
        .map_err(|err| format!("{label} failed: {err}"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    // Privacy hardening: disable TLS session tickets/IDs so cross-circuit Tor
    // streams can never be correlated by session resumption state.
    cfg.resumption = rustls::client::Resumption::disabled();
    Ok(Arc::new(cfg))
}

fn build_tls_config() -> Result<Arc<ClientConfig>, String> {
    static TLS_CONFIG: OnceLock<Result<Arc<ClientConfig>, String>> = OnceLock::new();
    TLS_CONFIG
        .get_or_init(|| {
            build_tls_config_for_versions(
                &[&rustls::version::TLS13, &rustls::version::TLS12],
                "TLS config",
            )
        })
        .clone()
}

fn build_tls12_config() -> Result<Arc<ClientConfig>, String> {
    static TLS12_CONFIG: OnceLock<Result<Arc<ClientConfig>, String>> = OnceLock::new();
    TLS12_CONFIG
        .get_or_init(|| build_tls_config_for_versions(&[&rustls::version::TLS12], "TLS 1.2 config"))
        .clone()
}

pub(crate) fn parse_url(url: &str) -> Result<(bool, String, u16, String), String> {
    let trimmed = url.trim();
    if trimmed
        .bytes()
        .any(|b| b <= 0x20 || b >= 0x7f || b == b'#' || b == b'\\')
    {
        return Err(
            "URL contains invalid control, non-ASCII, fragment, or whitespace characters"
                .to_string(),
        );
    }
    let (is_https, rest) = if trimmed.len() >= 8 && trimmed[..8].eq_ignore_ascii_case("https://") {
        (true, &trimmed[8..])
    } else if trimmed.len() >= 7 && trimmed[..7].eq_ignore_ascii_case("http://") {
        (false, &trimmed[7..])
    } else {
        return Err(format!("unsupported URL scheme: {trimmed}"));
    };
    let (authority, path) = match rest.find(['/', '?']) {
        Some(idx) if rest.as_bytes()[idx] == b'?' => (&rest[..idx], format!("/{}", &rest[idx..])),
        Some(idx) => (&rest[..idx], rest[idx..].to_string()),
        None => (rest, "/".to_string()),
    };
    if authority.contains('@') {
        return Err(format!("URL userinfo is not permitted: {trimmed}"));
    }
    let default_port = if is_https { 443 } else { 80 };
    let (host, port) = if let Some(after_open) = authority.strip_prefix('[') {
        let Some((ipv6_host, tail)) = after_open.split_once(']') else {
            return Err(format!("unclosed IPv6 bracket in URL: {trimmed}"));
        };
        if ipv6_host.is_empty() {
            return Err(format!("missing host in URL: {trimmed}"));
        }
        let port = if tail.is_empty() {
            default_port
        } else if let Some(p) = tail.strip_prefix(':') {
            p.parse::<u16>()
                .map_err(|_| format!("invalid port in URL: {trimmed}"))?
        } else {
            return Err(format!("invalid authority in URL: {trimmed}"));
        };
        (ipv6_host.to_string(), port)
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) => {
                let parsed = p
                    .parse::<u16>()
                    .map_err(|_| format!("invalid port in URL: {trimmed}"))?;
                (h.to_string(), parsed)
            }
            None => (authority.to_string(), default_port),
        }
    };
    if port == 0 {
        return Err(format!("invalid port 0 in URL: {trimmed}"));
    }
    if host.is_empty() || host.contains(['[', ']', ':']) && !authority.starts_with('[') {
        return Err(format!("missing or invalid host in URL: {trimmed}"));
    }
    Ok((is_https, host, port, path))
}

const MAX_HTTP_LINE_BYTES: usize = 16 * 1024;
const MAX_HTTP_HEADERS: usize = 128;

fn is_stale_io_error(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        ErrorKind::UnexpectedEof
            | ErrorKind::ConnectionReset
            | ErrorKind::BrokenPipe
            | ErrorKind::ConnectionAborted
    )
}

enum LineReadError {
    Stale(String),
    Fatal(String),
}

fn check_deadline(deadline: Option<Instant>) -> Result<(), String> {
    if let Some(d) = deadline
        && Instant::now() >= d
    {
        return Err("HTTP request deadline exceeded".to_string());
    }
    Ok(())
}

fn read_bounded_line_checked<R: BufRead>(
    reader: &mut R,
    max_bytes: usize,
    context: &str,
    deadline: Option<Instant>,
    allow_stale: bool,
) -> Result<String, LineReadError> {
    let mut buf = Vec::new();
    loop {
        if let Err(err) = check_deadline(deadline) {
            return Err(LineReadError::Fatal(err));
        }
        let avail = match reader.fill_buf() {
            Ok(a) => a,
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(err) => {
                let msg = format!("failed to read {context}: {err}");
                if allow_stale && buf.is_empty() && is_stale_io_error(&err) {
                    return Err(LineReadError::Stale(msg));
                }
                return Err(LineReadError::Fatal(msg));
            }
        };
        if avail.is_empty() {
            break;
        }
        if let Some(nl) = avail.iter().position(|&b| b == b'\n') {
            let take = nl + 1;
            if buf.len().saturating_add(take) > max_bytes {
                return Err(LineReadError::Fatal(format!(
                    "{context} exceeds {max_bytes}-byte safety limit"
                )));
            }
            buf.extend_from_slice(&avail[..take]);
            reader.consume(take);
            break;
        }
        let len = avail.len();
        if buf.len().saturating_add(len) > max_bytes {
            return Err(LineReadError::Fatal(format!(
                "{context} exceeds {max_bytes}-byte safety limit"
            )));
        }
        buf.extend_from_slice(avail);
        reader.consume(len);
    }
    String::from_utf8(buf).map_err(|_| LineReadError::Fatal(format!("non-UTF8 {context}")))
}

fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    max_bytes: usize,
    context: &str,
    deadline: Option<Instant>,
) -> Result<String, String> {
    read_bounded_line_checked(reader, max_bytes, context, deadline, false).map_err(
        |err| match err {
            LineReadError::Stale(msg) | LineReadError::Fatal(msg) => msg,
        },
    )
}

#[cfg(test)]
fn read_http_response<R: Read>(reader: R) -> Result<Vec<u8>, String> {
    let mut buf_reader = BufReader::new(reader);
    read_http_response_buffered(&mut buf_reader)
        .map(|(body, _)| body)
        .map_err(|err| match err {
            BufferedHttpError::StaleConnection(msg) | BufferedHttpError::Fatal(msg) => msg,
        })
}

#[cfg(test)]
fn read_http_response_buffered<R: BufRead>(
    buf_reader: &mut R,
) -> Result<(Vec<u8>, bool), BufferedHttpError> {
    read_http_response_buffered_with_deadline(buf_reader, None, true)
}

fn read_http_response_buffered_with_deadline<R: BufRead>(
    buf_reader: &mut R,
    deadline: Option<Instant>,
    allow_stale_on_status: bool,
) -> Result<(Vec<u8>, bool), BufferedHttpError> {
    let status_line = read_bounded_line_checked(
        buf_reader,
        MAX_HTTP_LINE_BYTES,
        "HTTP status",
        deadline,
        allow_stale_on_status,
    )
    .map_err(|err| match err {
        LineReadError::Stale(msg) => BufferedHttpError::StaleConnection(msg),
        LineReadError::Fatal(msg) => BufferedHttpError::Fatal(msg),
    })?;
    if status_line.is_empty() {
        let msg = "connection closed before HTTP status line".to_string();
        return Err(if allow_stale_on_status {
            BufferedHttpError::StaleConnection(msg)
        } else {
            BufferedHttpError::Fatal(msg)
        });
    }
    let mut parts = status_line.split_whitespace();
    let version = parts.next().unwrap_or("");
    let is_http11 = match version {
        "HTTP/1.1" => true,
        "HTTP/1.0" => false,
        _ => {
            return Err(BufferedHttpError::Fatal(format!(
                "malformed HTTP status line: {}",
                status_line.trim()
            )));
        }
    };
    let status_code = parts
        .next()
        .and_then(|s| s.parse::<u16>().ok())
        .filter(|&c| (100..=599).contains(&c))
        .ok_or_else(|| {
            BufferedHttpError::Fatal(format!(
                "malformed HTTP status line: {}",
                status_line.trim()
            ))
        })?;

    let mut chunked = false;
    let mut is_gzip = false;
    let mut conn_close = false;
    let mut content_len: Option<usize> = None;
    let mut header_count: usize = 0;

    loop {
        let line = read_bounded_line(buf_reader, MAX_HTTP_LINE_BYTES, "HTTP header", deadline)
            .map_err(BufferedHttpError::Fatal)?;
        if line == "\r\n" || line == "\n" || line.is_empty() {
            break;
        }
        header_count += 1;
        if header_count > MAX_HTTP_HEADERS {
            return Err(BufferedHttpError::Fatal(format!(
                "HTTP response exceeds {MAX_HTTP_HEADERS}-header safety limit"
            )));
        }
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim();
            let val = v.trim();
            if key.eq_ignore_ascii_case("transfer-encoding") {
                let codings: Vec<&str> = val
                    .split(',')
                    .map(str::trim)
                    .filter(|t| !t.is_empty())
                    .collect();
                if codings
                    .last()
                    .is_some_and(|c| c.eq_ignore_ascii_case("chunked"))
                    && codings.iter().all(|c| {
                        c.eq_ignore_ascii_case("chunked") || c.eq_ignore_ascii_case("identity")
                    })
                {
                    chunked = true;
                } else if !codings.is_empty()
                    && !codings.iter().all(|c| c.eq_ignore_ascii_case("identity"))
                {
                    return Err(BufferedHttpError::Fatal(format!(
                        "unsupported Transfer-Encoding: {val}"
                    )));
                }
            } else if key.eq_ignore_ascii_case("content-encoding") {
                for tok in val.split(',').map(str::trim).filter(|t| !t.is_empty()) {
                    if tok.eq_ignore_ascii_case("gzip") || tok.eq_ignore_ascii_case("x-gzip") {
                        is_gzip = true;
                    } else if !tok.eq_ignore_ascii_case("identity") {
                        return Err(BufferedHttpError::Fatal(format!(
                            "unsupported Content-Encoding: {val}"
                        )));
                    }
                }
            } else if key.eq_ignore_ascii_case("connection") {
                if val
                    .split(',')
                    .any(|tok| tok.trim().eq_ignore_ascii_case("close"))
                {
                    conn_close = true;
                }
            } else if key.eq_ignore_ascii_case("content-length") {
                // Reject malformed or conflicting duplicate Content-Length headers.
                let mut parsed_for_header: Option<usize> = None;
                for tok in val.split(',').map(str::trim) {
                    let n = tok.parse::<usize>().map_err(|_| {
                        BufferedHttpError::Fatal(format!("malformed Content-Length header: {val}"))
                    })?;
                    if let Some(prev) = parsed_for_header
                        && prev != n
                    {
                        return Err(BufferedHttpError::Fatal(
                            "conflicting duplicate Content-Length values".to_string(),
                        ));
                    }
                    parsed_for_header = Some(n);
                }
                let n = parsed_for_header.ok_or_else(|| {
                    BufferedHttpError::Fatal("empty Content-Length header".to_string())
                })?;
                if let Some(prev) = content_len
                    && prev != n
                {
                    return Err(BufferedHttpError::Fatal(
                        "conflicting duplicate Content-Length headers".to_string(),
                    ));
                }
                content_len = Some(n);
            }
        }
    }

    if chunked && content_len.is_some() {
        return Err(BufferedHttpError::Fatal(
            "HTTP response contained both Transfer-Encoding: chunked and Content-Length"
                .to_string(),
        ));
    }
    if let Some(len) = content_len
        && len > MAX_BODY_BYTES
    {
        return Err(BufferedHttpError::Fatal(
            "HTTP response exceeds maximum allowed size".to_string(),
        ));
    }

    let (decoded, framing_complete) = if chunked {
        read_body_from_chunked(buf_reader, is_gzip, deadline).map_err(BufferedHttpError::Fatal)?
    } else if let Some(len) = content_len {
        read_body_from_exact_len(buf_reader, len, is_gzip, deadline)
            .map_err(BufferedHttpError::Fatal)?
    } else {
        let body =
            read_body_to_eof(buf_reader, is_gzip, deadline).map_err(BufferedHttpError::Fatal)?;
        (body, false)
    };

    if !(200..300).contains(&status_code) {
        let snippet = String::from_utf8_lossy(&decoded);
        return Err(BufferedHttpError::Fatal(format!(
            "HTTP {status_code}: {}",
            snippet.chars().take(160).collect::<String>()
        )));
    }
    let can_reuse = is_http11 && !conn_close && framing_complete;
    Ok((decoded, can_reuse))
}

struct ExactLenReader<'a, R> {
    inner: &'a mut R,
    remaining: usize,
    deadline: Option<Instant>,
}

impl<R: Read> Read for ExactLenReader<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.remaining == 0 {
            return Ok(0);
        }
        if let Err(msg) = check_deadline(self.deadline) {
            return Err(std::io::Error::new(ErrorKind::TimedOut, msg));
        }
        let max_to_read = buf.len().min(self.remaining);
        let n = self.inner.read(&mut buf[..max_to_read])?;
        if n == 0 {
            return Err(std::io::Error::new(
                ErrorKind::UnexpectedEof,
                "unexpected EOF before Content-Length bytes received",
            ));
        }
        self.remaining -= n;
        Ok(n)
    }
}

struct BoundedEofReader<'a, R> {
    inner: &'a mut R,
    read_so_far: usize,
    deadline: Option<Instant>,
}

impl<R: Read> Read for BoundedEofReader<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if let Err(msg) = check_deadline(self.deadline) {
            return Err(std::io::Error::new(ErrorKind::TimedOut, msg));
        }
        let n = self.inner.read(buf)?;
        self.read_so_far = self.read_so_far.saturating_add(n);
        if self.read_so_far > MAX_BODY_BYTES {
            return Err(std::io::Error::new(
                ErrorKind::InvalidData,
                "HTTP response exceeds maximum allowed size",
            ));
        }
        Ok(n)
    }
}

struct ChunkedBodyReader<'a, R> {
    inner: &'a mut R,
    chunk_remaining: usize,
    total_wire_bytes: usize,
    done: bool,
    deadline: Option<Instant>,
}

impl<'a, R: BufRead> ChunkedBodyReader<'a, R> {
    fn new(inner: &'a mut R, deadline: Option<Instant>) -> Self {
        Self {
            inner,
            chunk_remaining: 0,
            total_wire_bytes: 0,
            done: false,
            deadline,
        }
    }

    fn read_next_chunk_header(&mut self) -> std::io::Result<usize> {
        let size_line = read_bounded_line(
            self.inner,
            MAX_HTTP_LINE_BYTES,
            "HTTP chunk size",
            self.deadline,
        )
        .map_err(|msg| std::io::Error::new(ErrorKind::InvalidData, msg))?;
        let hex_part = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(hex_part, 16).map_err(|_| {
            std::io::Error::new(
                ErrorKind::InvalidData,
                format!("invalid chunk length: {hex_part}"),
            )
        })?;
        if chunk_len == 0 {
            let mut trailer_count = 0usize;
            loop {
                let trailer = read_bounded_line(
                    self.inner,
                    MAX_HTTP_LINE_BYTES,
                    "HTTP chunk trailer",
                    self.deadline,
                )
                .map_err(|msg| std::io::Error::new(ErrorKind::InvalidData, msg))?;
                if trailer == "\r\n" || trailer == "\n" || trailer.is_empty() {
                    break;
                }
                trailer_count += 1;
                if trailer_count > MAX_HTTP_HEADERS {
                    return Err(std::io::Error::new(
                        ErrorKind::InvalidData,
                        format!(
                            "HTTP chunk trailers exceed {MAX_HTTP_HEADERS}-header safety limit"
                        ),
                    ));
                }
            }
            self.done = true;
            return Ok(0);
        }
        if self.total_wire_bytes.saturating_add(chunk_len) > MAX_BODY_BYTES {
            return Err(std::io::Error::new(
                ErrorKind::InvalidData,
                "chunked HTTP response exceeds maximum allowed size",
            ));
        }
        self.chunk_remaining = chunk_len;
        Ok(chunk_len)
    }
}

impl<R: BufRead> Read for ChunkedBodyReader<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.done {
            return Ok(0);
        }
        if let Err(msg) = check_deadline(self.deadline) {
            return Err(std::io::Error::new(ErrorKind::TimedOut, msg));
        }
        if self.chunk_remaining == 0 && self.read_next_chunk_header()? == 0 {
            return Ok(0);
        }
        let max_to_read = buf.len().min(self.chunk_remaining);
        let n = self.inner.read(&mut buf[..max_to_read])?;
        if n == 0 {
            return Err(std::io::Error::new(
                ErrorKind::UnexpectedEof,
                "chunk data read failed: unexpected EOF",
            ));
        }
        self.chunk_remaining -= n;
        self.total_wire_bytes = self.total_wire_bytes.saturating_add(n);
        if self.chunk_remaining == 0 {
            let mut crlf = [0u8; 2];
            self.inner.read_exact(&mut crlf)?;
            if crlf != *b"\r\n" {
                return Err(std::io::Error::new(
                    ErrorKind::InvalidData,
                    "malformed HTTP chunk terminator (expected CRLF)",
                ));
            }
        }
        Ok(n)
    }
}

fn read_all_bounded<R: Read>(
    reader: &mut R,
    hint: usize,
    deadline: Option<Instant>,
    err_prefix: &str,
) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(hint.min(INITIAL_BODY_CAPACITY_CAP));
    let mut buf = [0u8; 16 * 1024];
    loop {
        check_deadline(deadline)?;
        match reader.read(&mut buf) {
            Ok(0) => return Ok(out),
            Ok(n) => {
                if out.len().saturating_add(n) > MAX_BODY_BYTES {
                    return Err("HTTP response exceeds maximum allowed size".to_string());
                }
                out.extend_from_slice(&buf[..n]);
            }
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(err) => return Err(format!("{err_prefix}: {err}")),
        }
    }
}

fn stream_gzip_bounded<R: Read>(
    mut reader: R,
    deadline: Option<Instant>,
) -> Result<(Vec<u8>, R), String> {
    let mut gz = GzDecoder::new(&mut reader);
    let out = read_all_bounded(
        &mut gz,
        INITIAL_BODY_CAPACITY_CAP,
        deadline,
        "failed to decompress gzip body",
    )?;
    Ok((out, reader))
}

fn read_body_from_exact_len<R: BufRead>(
    buf_reader: &mut R,
    len: usize,
    is_gzip: bool,
    deadline: Option<Instant>,
) -> Result<(Vec<u8>, bool), String> {
    if len == 0 {
        return Ok((Vec::new(), true));
    }
    let mut exact = ExactLenReader {
        inner: buf_reader,
        remaining: len,
        deadline,
    };
    if is_gzip {
        let (out, mut exact) = stream_gzip_bounded(exact, deadline)?;
        // Drain any remaining framing bytes (typically 0) to keep keep-alive aligned.
        let mut drain_buf = [0u8; 256];
        let mut drained = 0usize;
        while exact.remaining > 0 && drained < 1024 {
            match exact.read(&mut drain_buf) {
                Ok(0) => break,
                Ok(n) => drained += n,
                Err(_) => return Ok((out, false)),
            }
        }
        Ok((out, exact.remaining == 0))
    } else {
        let out = read_all_bounded(&mut exact, len, deadline, "failed to read HTTP body")?;
        Ok((out, exact.remaining == 0))
    }
}

fn read_body_from_chunked<R: BufRead>(
    buf_reader: &mut R,
    is_gzip: bool,
    deadline: Option<Instant>,
) -> Result<(Vec<u8>, bool), String> {
    let mut chunked = ChunkedBodyReader::new(buf_reader, deadline);
    if is_gzip {
        let (out, mut chunked) = stream_gzip_bounded(chunked, deadline)?;
        let mut drain_buf = [0u8; 256];
        let mut drained = 0usize;
        while !chunked.done && drained < 1024 {
            match chunked.read(&mut drain_buf) {
                Ok(0) => break,
                Ok(n) => drained += n,
                Err(_) => return Ok((out, false)),
            }
        }
        Ok((out, chunked.done))
    } else {
        let out = read_all_bounded(
            &mut chunked,
            INITIAL_BODY_CAPACITY_CAP,
            deadline,
            "chunk read failed",
        )?;
        Ok((out, chunked.done))
    }
}

fn read_body_to_eof<R: BufRead>(
    buf_reader: &mut R,
    is_gzip: bool,
    deadline: Option<Instant>,
) -> Result<Vec<u8>, String> {
    let mut eof_reader = BoundedEofReader {
        inner: buf_reader,
        read_so_far: 0,
        deadline,
    };
    if is_gzip {
        let (out, _) = stream_gzip_bounded(eof_reader, deadline)?;
        Ok(out)
    } else {
        read_all_bounded(
            &mut eof_reader,
            INITIAL_BODY_CAPACITY_CAP,
            deadline,
            "failed to read HTTP body",
        )
    }
}

#[cfg(test)]
fn read_chunked_body<R: BufRead>(reader: &mut R) -> Result<Vec<u8>, String> {
    read_body_from_chunked(reader, false, None).map(|(body, _)| body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_https_and_http_urls() {
        let (https, host, port, path) = parse_url("https://api.decred.org/?c=vsp").unwrap();
        assert!(https);
        assert_eq!(host, "api.decred.org");
        assert_eq!(port, 443);
        assert_eq!(path, "/?c=vsp");

        let (https2, host2, port2, path2) =
            parse_url("http://127.0.0.1:8080/api/v3/vspinfo").unwrap();
        assert!(!https2);
        assert_eq!(host2, "127.0.0.1");
        assert_eq!(port2, 8080);
        assert_eq!(path2, "/api/v3/vspinfo");
    }

    #[test]
    fn decodes_chunked_transfer_body() {
        let mut cursor = std::io::Cursor::new(b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n");
        let body = read_chunked_body(&mut cursor).unwrap();
        assert_eq!(body, b"hello world");
    }

    #[test]
    fn rejects_oversized_gzip_unbounded_headers_and_bad_chunk_crlf() {
        use flate2::{Compression, write::GzEncoder};

        // 1. Oversized gzip payload (> MAX_BODY_BYTES) must error instead of silently truncating.
        let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
        enc.write_all(&vec![b'A'; MAX_BODY_BYTES + 1024]).unwrap();
        let gz_bytes = enc.finish().unwrap();
        let mut resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n",
            gz_bytes.len()
        )
        .into_bytes();
        resp.extend_from_slice(&gz_bytes);
        assert!(
            read_http_response(std::io::Cursor::new(resp)).is_err(),
            "gzip response expanding past MAX_BODY_BYTES must return Err"
        );

        // 2. Oversized header line without newline must be rejected.
        let mut huge_hdr = b"HTTP/1.1 200 OK\r\nX-Junk: ".to_vec();
        huge_hdr.extend_from_slice(&vec![b'x'; 32 * 1024]);
        huge_hdr.extend_from_slice(b"\r\n\r\n");
        assert!(
            read_http_response(std::io::Cursor::new(huge_hdr)).is_err(),
            "oversized HTTP header line must return Err"
        );

        // 3. Chunk missing trailing CRLF must be rejected.
        let mut bad_chunk = std::io::Cursor::new(b"5\r\nhelloXX0\r\n\r\n");
        assert!(
            read_chunked_body(&mut bad_chunk).is_err(),
            "chunk without trailing CRLF must return Err"
        );
    }

    #[test]
    fn parse_url_rejects_crlf_and_parses_ipv6_and_query_without_slash() {
        assert!(
            parse_url("https://vsp.example.com/api\r\nX-Injected: 1").is_err(),
            "URL containing CRLF must be rejected to prevent HTTP header injection"
        );
        assert!(
            parse_url("https://vsp.example.com/api HTTP/1.1").is_err(),
            "URL containing whitespace must be rejected"
        );
        let (is_https, host, port, path) = parse_url("http://[::1]:8080/api/v3/vspinfo").unwrap();
        assert!(!is_https);
        assert_eq!(host, "::1");
        assert_eq!(port, 8080);
        assert_eq!(path, "/api/v3/vspinfo");

        let (is_https2, host2, port2, path2) = parse_url("https://[2001:db8::1]").unwrap();
        assert!(is_https2);
        assert_eq!(host2, "2001:db8::1");
        assert_eq!(port2, 443);
        assert_eq!(path2, "/");

        let (_, host3, port3, path3) = parse_url("https://example.com?c=vsp").unwrap();
        assert_eq!(host3, "example.com");
        assert_eq!(port3, 443);
        assert_eq!(path3, "/?c=vsp");
    }

    #[test]
    fn build_tls_config_reuses_cached_arc() {
        let first = build_tls_config().expect("first TLS config");
        let second = build_tls_config().expect("second TLS config");
        assert!(
            Arc::ptr_eq(&first, &second),
            "build_tls_config must reuse the cached Arc<ClientConfig>"
        );

        let first12 = build_tls12_config().expect("first TLS 1.2 config");
        let second12 = build_tls12_config().expect("second TLS 1.2 config");
        assert!(
            Arc::ptr_eq(&first12, &second12),
            "build_tls12_config must reuse the cached Arc<ClientConfig>"
        );
    }

    #[test]
    fn tls_handshake_retries_with_tls12_only_on_decode_error_alert() {
        use std::net::TcpListener;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock TLS listener");
        let addr = listener.local_addr().expect("local addr");
        let attempts = Arc::new(AtomicUsize::new(0));
        let attempts_srv = Arc::clone(&attempts);

        let server = std::thread::spawn(move || {
            let mut client_hellos: Vec<Vec<u8>> = Vec::new();
            for _ in 0..2 {
                let (mut sock, _) = listener.accept().expect("accept");
                attempts_srv.fetch_add(1, Ordering::SeqCst);
                let _ = sock.set_read_timeout(Some(Duration::from_secs(3)));
                let mut buf = [0u8; 2048];
                let n = sock.read(&mut buf).unwrap_or(0);
                client_hellos.push(buf[..n].to_vec());
                // Send fatal TLS decode_error alert (level=2, desc=50) just like
                // a TLS 1.3-intolerant terminator.
                let _ = sock.write_all(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x32]);
                let _ = sock.flush();
            }
            client_hellos
        });

        let err = establish_tls_stream("time.decred.org", &addr.to_string(), None)
            .expect_err("mock alert listener should fail after both attempts");
        assert!(
            err.contains("TLS 1.2 fallback"),
            "expected TLS 1.2 fallback error annotation, got: {err}"
        );
        let hellos = server.join().expect("server thread");
        assert_eq!(attempts.load(Ordering::SeqCst), 2);
        assert_eq!(hellos.len(), 2);
        // The first ClientHello includes the TLS 1.3+1.2 supported_versions extension
        // (0x002b, len=5, list_len=4, TLS1.3=0x0304, TLS1.2=0x0303); the TLS 1.2-only
        // fallback omits TLS 1.3 and key_share extensions.
        let tls13_supported_versions = [0x00, 0x2b, 0x00, 0x05, 0x04, 0x03, 0x04, 0x03, 0x03];
        assert!(
            hellos[0]
                .windows(tls13_supported_versions.len())
                .any(|w| w == tls13_supported_versions),
            "initial ClientHello should offer TLS 1.3 + TLS 1.2 in supported_versions"
        );
        assert!(
            !hellos[1]
                .windows(tls13_supported_versions.len())
                .any(|w| w == tls13_supported_versions),
            "fallback ClientHello must not offer TLS 1.3 in supported_versions"
        );
        assert!(
            hellos[1].len() < hellos[0].len(),
            "TLS 1.2 fallback ClientHello should be smaller without TLS 1.3 key_share"
        );
    }

    #[test]
    fn decodes_back_to_back_keep_alive_chunked_gzip_responses_with_trailers() {
        use flate2::{Compression, write::GzEncoder};

        let make_chunked_gz_resp = |payload: &[u8], trailer: &str| -> Vec<u8> {
            let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
            enc.write_all(payload).unwrap();
            let gz = enc.finish().unwrap();
            let mut out = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Encoding: gzip\r\nConnection: keep-alive\r\n\r\n".to_vec();
            out.extend_from_slice(format!("{:x}\r\n", gz.len()).as_bytes());
            out.extend_from_slice(&gz);
            out.extend_from_slice(b"\r\n0\r\n");
            if !trailer.is_empty() {
                out.extend_from_slice(trailer.as_bytes());
            }
            out.extend_from_slice(b"\r\n");
            out
        };

        let mut combined = make_chunked_gz_resp(br#"{"step":1}"#, "X-Trailer: ok\r\n");
        combined.extend_from_slice(&make_chunked_gz_resp(br#"{"step":2}"#, ""));

        let mut reader = BufReader::new(std::io::Cursor::new(combined));
        let (first, reuse1) = read_http_response_buffered(&mut reader)
            .ok()
            .expect("first chunked gzip response");
        assert_eq!(first, br#"{"step":1}"#);
        assert!(reuse1);

        let (second, reuse2) = read_http_response_buffered(&mut reader)
            .ok()
            .expect("second chunked gzip response");
        assert_eq!(second, br#"{"step":2}"#);
        assert!(reuse2);
    }

    #[test]
    fn keep_alive_client_reuses_single_socket_and_reconnects_if_closed() {
        use std::net::TcpListener;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind keep-alive test server");
        let addr = listener.local_addr().expect("local addr");
        let accepts = Arc::new(AtomicUsize::new(0));
        let accepts_srv = Arc::clone(&accepts);

        let server = std::thread::spawn(move || {
            let read_one_req = |reader: &mut BufReader<&TcpStream>| -> bool {
                let mut content_len = 0usize;
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 {
                    return false;
                }
                loop {
                    line.clear();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 {
                        return false;
                    }
                    if line == "\r\n" || line == "\n" {
                        break;
                    }
                    if let Some((k, v)) = line.split_once(':')
                        && k.trim().eq_ignore_ascii_case("content-length")
                    {
                        content_len = v.trim().parse().unwrap_or(0);
                    }
                }
                if content_len > 0 {
                    let mut body = vec![0u8; content_len];
                    if reader.read_exact(&mut body).is_err() {
                        return false;
                    }
                }
                true
            };

            // First connection serves 2 keep-alive requests, then closes the socket.
            let (sock1, _) = listener.accept().expect("accept 1");
            accepts_srv.fetch_add(1, Ordering::SeqCst);
            let _ = sock1.set_read_timeout(Some(Duration::from_secs(3)));
            let mut w1 = sock1.try_clone().expect("clone sock1");
            let mut r1 = BufReader::new(&sock1);
            assert!(read_one_req(&mut r1));
            let resp1 = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n7\r\n{\"n\":1}\r\n0\r\n\r\n";
            w1.write_all(resp1).unwrap();
            w1.flush().unwrap();

            assert!(read_one_req(&mut r1));
            let resp2 =
                b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: keep-alive\r\n\r\n{\"n\":2}";
            w1.write_all(resp2).unwrap();
            w1.flush().unwrap();
            drop(r1);
            drop(w1);
            drop(sock1); // Close idle socket unexpectedly before request #3.

            // Second connection handles the transparent reconnect for request #3.
            let (sock2, _) = listener.accept().expect("accept 2");
            accepts_srv.fetch_add(1, Ordering::SeqCst);
            let _ = sock2.set_read_timeout(Some(Duration::from_secs(3)));
            let mut w2 = sock2.try_clone().expect("clone sock2");
            let mut r2 = BufReader::new(&sock2);
            assert!(read_one_req(&mut r2));
            let resp3 =
                b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\n{\"n\":3}";
            w2.write_all(resp3).unwrap();
            w2.flush().unwrap();
        });

        let url = format!("http://{addr}/api/test");
        let mut client = HttpKeepAliveClient::new();
        let b1 = client.post_json(&url, b"{}", None).expect("req 1");
        assert_eq!(b1, br#"{"n":1}"#);
        let b2 = client.post_json(&url, b"{}", None).expect("req 2");
        assert_eq!(b2, br#"{"n":2}"#);
        assert_eq!(
            accepts.load(Ordering::SeqCst),
            1,
            "first two requests must reuse a single TCP connection"
        );

        let b3 = client
            .post_json(&url, b"{}", None)
            .expect("req 3 reconnect");
        assert_eq!(b3, br#"{"n":3}"#);
        server.join().expect("server thread");
        assert_eq!(
            accepts.load(Ordering::SeqCst),
            2,
            "client must reconnect transparently once the server closes an idle socket"
        );
    }

    #[test]
    fn rejects_fragments_userinfo_port_zero_and_framing_smuggling() {
        assert!(parse_url("https://example.com/path#frag").is_err());
        assert!(parse_url("https://user:pass@example.com/").is_err());
        assert!(parse_url("https://example.com:0/").is_err());

        let (head, tail) =
            format_http_request_parts("GET", true, "time.decred.org", 49152, "/", None, true);
        assert!(tail.is_none());
        let head_str = std::str::from_utf8(&head).unwrap();
        assert!(head_str.contains("Host: time.decred.org:49152\r\n"));

        // Conflicting Content-Length headers must fail.
        let conflicting = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nContent-Length: 5\r\n\r\nhello";
        assert!(read_http_response(std::io::Cursor::new(conflicting)).is_err());

        // Malformed Content-Length must fail.
        let malformed = b"HTTP/1.1 200 OK\r\nContent-Length: abc\r\n\r\nhello";
        assert!(read_http_response(std::io::Cursor::new(malformed)).is_err());

        // Both Transfer-Encoding: chunked and Content-Length must fail.
        let both = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
        assert!(read_http_response(std::io::Cursor::new(both)).is_err());

        // HTTP/1.0 response must not advertise keep-alive reuse.
        let mut r10 = BufReader::new(std::io::Cursor::new(
            b"HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nok",
        ));
        let (body10, reuse10) = read_http_response_buffered(&mut r10).ok().unwrap();
        assert_eq!(body10, b"ok");
        assert!(!reuse10);
    }
}
