// Copyright (c) 2026 The Decred Koban developers
// Use of this source code is governed by an ISC license that can be found in
// the LICENSE file.

//! Minimal pure-Rust synchronous HTTP/1.1 + TLS client over `rustls` and
//! `dcroxide-tlscrypto`, supporting optional SOCKS5 / Arti [`DialFn`] routing,
//! chunked transfer decoding, and gzip decompression.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use flate2::read::GzDecoder;
use purse_ctx::Ctx;
use purse_wsrpc::DialFn;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};

/// Default socket connect & read timeout for ecosystem API requests.
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(15);

/// Maximum HTTP response payload accepted (4 MiB).
const MAX_BODY_BYTES: usize = 4 * 1024 * 1024;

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
    let (is_https, host, port, path) = parse_url(url)?;
    let addr = if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    let host_header = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.clone()
    };

    let mut req = format!(
        "{method} {path} HTTP/1.1\r\n\
         Host: {host_header}\r\n\
         User-Agent: dcr-koban/0.1.0\r\n\
         Accept: application/json\r\n\
         Accept-Encoding: gzip\r\n\
         Connection: close\r\n"
    );
    if let Some(b) = body {
        req.push_str("Content-Type: application/json\r\n");
        req.push_str(&format!("Content-Length: {}\r\n", b.len()));
    }
    req.push_str("\r\n");

    if is_https {
        let mut tls_stream = establish_tls_stream(&host, &addr, dial)?;
        tls_stream
            .write_all(req.as_bytes())
            .map_err(|err| format!("write request failed: {err}"))?;
        if let Some(b) = body {
            tls_stream
                .write_all(b)
                .map_err(|err| format!("write body failed: {err}"))?;
        }
        tls_stream
            .flush()
            .map_err(|err| format!("flush failed: {err}"))?;
        read_http_response(tls_stream)
    } else {
        let mut plain = dial_stream(&host, &addr, dial)?;
        plain
            .write_all(req.as_bytes())
            .map_err(|err| format!("write request failed: {err}"))?;
        if let Some(b) = body {
            plain
                .write_all(b)
                .map_err(|err| format!("write body failed: {err}"))?;
        }
        plain
            .flush()
            .map_err(|err| format!("flush failed: {err}"))?;
        read_http_response(plain)
    }
}

fn dial_stream(host: &str, addr: &str, dial: Option<&DialFn>) -> Result<TcpStream, String> {
    let stream = if let Some(dial_fn) = dial {
        let ctx = Ctx::background();
        dial_fn(&ctx, addr).map_err(|err| format!("proxy dial {addr} failed: {err}"))?
    } else {
        let sock = addr
            .to_socket_addrs()
            .map_err(|err| format!("DNS resolution for {host} failed: {err}"))?
            .next()
            .ok_or_else(|| format!("no IP addresses resolved for {host}"))?;
        TcpStream::connect_timeout(&sock, DEFAULT_TIMEOUT)
            .map_err(|err| format!("connect {addr} failed: {err}"))?
    };

    let _ = stream.set_read_timeout(Some(DEFAULT_TIMEOUT));
    let _ = stream.set_write_timeout(Some(DEFAULT_TIMEOUT));
    Ok(stream)
}

fn complete_tls_handshake(
    tls_cfg: Arc<ClientConfig>,
    host: &str,
    mut stream: TcpStream,
) -> Result<StreamOwned<ClientConnection, TcpStream>, String> {
    let server_name = ServerName::try_from(host.to_string())
        .map_err(|_| format!("invalid TLS server name: {host}"))?;
    let mut conn = ClientConnection::new(tls_cfg, server_name)
        .map_err(|err| format!("TLS handshake init failed: {err}"))?;
    while conn.is_handshaking() {
        conn.complete_io(&mut stream)
            .map_err(|err| format!("TLS handshake failed: {err}"))?;
    }
    Ok(StreamOwned::new(conn, stream))
}

fn establish_tls_stream(
    host: &str,
    addr: &str,
    dial: Option<&DialFn>,
) -> Result<StreamOwned<ClientConnection, TcpStream>, String> {
    let first_stream = dial_stream(host, addr, dial)?;
    match complete_tls_handshake(build_tls_config()?, host, first_stream) {
        Ok(tls_stream) => Ok(tls_stream),
        Err(first_err) => {
            // Some legacy TLS 1.2-only Decred endpoints (such as time.decred.org:49152)
            // abort with a decode_error alert when ClientHello advertises TLS 1.3.
            // Because complete_tls_handshake runs before any HTTP request bytes are sent,
            // retrying once on a fresh socket with TLS 1.2 is safe even for POST requests.
            let retry_stream = dial_stream(host, addr, dial)?;
            complete_tls_handshake(build_tls12_config()?, host, retry_stream)
                .map_err(|retry_err| format!("{first_err} (TLS 1.2 fallback: {retry_err})"))
        }
    }
}

fn build_tls_config() -> Result<Arc<ClientConfig>, String> {
    static TLS_CONFIG: OnceLock<Result<Arc<ClientConfig>, String>> = OnceLock::new();
    TLS_CONFIG
        .get_or_init(|| {
            let mut roots = RootCertStore::empty();
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            let provider = Arc::new(dcroxide_tlscrypto::default_provider());
            let mut cfg = ClientConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
                .map_err(|err| format!("TLS config failed: {err}"))?
                .with_root_certificates(roots)
                .with_no_client_auth();
            cfg.resumption = rustls::client::Resumption::disabled();
            Ok(Arc::new(cfg))
        })
        .clone()
}

fn build_tls12_config() -> Result<Arc<ClientConfig>, String> {
    static TLS12_CONFIG: OnceLock<Result<Arc<ClientConfig>, String>> = OnceLock::new();
    TLS12_CONFIG
        .get_or_init(|| {
            let mut roots = RootCertStore::empty();
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            let provider = Arc::new(dcroxide_tlscrypto::default_provider());
            let mut cfg = ClientConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS12])
                .map_err(|err| format!("TLS 1.2 config failed: {err}"))?
                .with_root_certificates(roots)
                .with_no_client_auth();
            cfg.resumption = rustls::client::Resumption::disabled();
            Ok(Arc::new(cfg))
        })
        .clone()
}

fn parse_url(url: &str) -> Result<(bool, String, u16, String), String> {
    let trimmed = url.trim();
    if trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err("URL contains invalid control or whitespace characters".to_string());
    }
    let (is_https, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        (false, r)
    } else {
        return Err(format!("unsupported URL scheme: {trimmed}"));
    };
    let (authority, path) = match rest.find(['/', '?']) {
        Some(idx) if rest.as_bytes()[idx] == b'?' => (&rest[..idx], format!("/{}", &rest[idx..])),
        Some(idx) => (&rest[..idx], rest[idx..].to_string()),
        None => (rest, "/".to_string()),
    };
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
    if host.is_empty() || host.contains(['[', ']']) {
        return Err(format!("missing or invalid host in URL: {trimmed}"));
    }
    Ok((is_https, host, port, path))
}

const MAX_HTTP_LINE_BYTES: usize = 16 * 1024;
const MAX_HTTP_HEADERS: usize = 128;

fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    max_bytes: usize,
    context: &str,
) -> Result<String, String> {
    let mut buf = Vec::new();
    loop {
        let avail = reader
            .fill_buf()
            .map_err(|err| format!("failed to read {context}: {err}"))?;
        if avail.is_empty() {
            break;
        }
        if let Some(nl) = avail.iter().position(|&b| b == b'\n') {
            let take = nl + 1;
            if buf.len().saturating_add(take) > max_bytes {
                return Err(format!("{context} exceeds {max_bytes}-byte safety limit"));
            }
            buf.extend_from_slice(&avail[..take]);
            reader.consume(take);
            break;
        }
        let len = avail.len();
        if buf.len().saturating_add(len) > max_bytes {
            return Err(format!("{context} exceeds {max_bytes}-byte safety limit"));
        }
        buf.extend_from_slice(avail);
        reader.consume(len);
    }
    String::from_utf8(buf).map_err(|_| format!("non-UTF8 {context}"))
}

fn read_http_response<R: Read>(reader: R) -> Result<Vec<u8>, String> {
    let mut buf_reader = BufReader::new(reader);
    let status_line = read_bounded_line(&mut buf_reader, MAX_HTTP_LINE_BYTES, "HTTP status")?;
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| format!("malformed HTTP status line: {}", status_line.trim()))?;

    let mut chunked = false;
    let mut is_gzip = false;
    let mut content_len: Option<usize> = None;
    let mut header_count: usize = 0;

    loop {
        let line = read_bounded_line(&mut buf_reader, MAX_HTTP_LINE_BYTES, "HTTP header")?;
        if line == "\r\n" || line == "\n" || line.is_empty() {
            break;
        }
        header_count += 1;
        if header_count > MAX_HTTP_HEADERS {
            return Err(format!(
                "HTTP response exceeds {MAX_HTTP_HEADERS}-header safety limit"
            ));
        }
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_ascii_lowercase();
            if key == "transfer-encoding" && val.contains("chunked") {
                chunked = true;
            } else if key == "content-encoding" && val.contains("gzip") {
                is_gzip = true;
            } else if key == "content-length"
                && let Ok(n) = val.parse::<usize>()
            {
                content_len = Some(n);
            }
        }
    }

    let raw_body = if chunked {
        read_chunked_body(&mut buf_reader)?
    } else if let Some(len) = content_len {
        if len > MAX_BODY_BYTES {
            return Err("HTTP response exceeds maximum allowed size".to_string());
        }
        let mut out = vec![0u8; len];
        buf_reader
            .read_exact(&mut out)
            .map_err(|err| format!("failed to read HTTP body: {err}"))?;
        out
    } else {
        let mut out = Vec::new();
        buf_reader
            .take((MAX_BODY_BYTES + 1) as u64)
            .read_to_end(&mut out)
            .map_err(|err| format!("failed to read HTTP body: {err}"))?;
        if out.len() > MAX_BODY_BYTES {
            return Err("HTTP response exceeds maximum allowed size".to_string());
        }
        out
    };

    let decoded = if is_gzip && !raw_body.is_empty() {
        let gz = GzDecoder::new(&raw_body[..]);
        let mut out = Vec::new();
        gz.take((MAX_BODY_BYTES + 1) as u64)
            .read_to_end(&mut out)
            .map_err(|err| format!("failed to decompress gzip body: {err}"))?;
        if out.len() > MAX_BODY_BYTES {
            return Err("HTTP gzip response exceeds maximum allowed size".to_string());
        }
        out
    } else {
        raw_body
    };

    if !(200..300).contains(&status_code) {
        let snippet = String::from_utf8_lossy(&decoded);
        return Err(format!(
            "HTTP {status_code}: {}",
            snippet.chars().take(160).collect::<String>()
        ));
    }
    Ok(decoded)
}

fn read_chunked_body<R: BufRead>(reader: &mut R) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    loop {
        let size_line = read_bounded_line(reader, MAX_HTTP_LINE_BYTES, "HTTP chunk size")?;
        let hex_part = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(hex_part, 16)
            .map_err(|_| format!("invalid chunk length: {hex_part}"))?;
        if chunk_len == 0 {
            break;
        }
        if out.len().saturating_add(chunk_len) > MAX_BODY_BYTES {
            return Err("chunked HTTP response exceeds maximum allowed size".to_string());
        }
        let start = out.len();
        out.resize(start + chunk_len, 0);
        reader
            .read_exact(&mut out[start..])
            .map_err(|err| format!("chunk data read failed: {err}"))?;
        let mut crlf = [0u8; 2];
        reader
            .read_exact(&mut crlf)
            .map_err(|err| format!("chunk CRLF read failed: {err}"))?;
        if crlf != *b"\r\n" {
            return Err("malformed HTTP chunk terminator (expected CRLF)".to_string());
        }
    }
    Ok(out)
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
}
