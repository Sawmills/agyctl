//! Loopback `HTTPS_PROXY` + `AGY_CA_CERT` relay for zero-`$HOME`-breakage pinned Antigravity lanes.
//!
//! For intercepted Google Antigravity hosts (`daily-cloudcode-pa.googleapis.com`, etc.), the relay
//! swaps `Authorization: Bearer <token>` in-flight using the active `TokenSupplier`, classifies
//! 429/`RESOURCE_EXHAUSTED`/503 responses, and logs bounded sanitized evidence. Every other host
//! is tunneled raw without TLS interception.

pub mod ca;
pub mod classify;
pub mod cli;
pub mod evidence;

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use chrono::Utc;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;
use tokio_rustls::{TlsAcceptor, TlsConnector};

use crate::error::RelayError;
use crate::relay::ca::{RelayCa, is_intercepted_host};
use crate::relay::classify::{FailureClass, classify_response};
use crate::relay::evidence::{EvidenceRecord, append_evidence};

/// Supplies the current short-lived Bearer access token for a pinned lane.
pub trait TokenSupplier: Send + Sync {
    fn current_alias(&self) -> String;
    fn current_bearer_token(&self) -> Option<String>;
}

/// Static token supplier backed by one local profile or leased server token.
pub struct StaticTokenSupplier {
    alias: String,
    token: String,
}

impl StaticTokenSupplier {
    pub fn new(alias: String, token: String) -> Self {
        Self { alias, token }
    }
}

impl TokenSupplier for StaticTokenSupplier {
    fn current_alias(&self) -> String {
        self.alias.clone()
    }

    fn current_bearer_token(&self) -> Option<String> {
        (!self.token.is_empty()).then(|| self.token.clone())
    }
}

/// Handle to a running loopback relay instance.
pub struct RunningRelay {
    pub addr: SocketAddr,
    pub ca_cert_path: PathBuf,
    quota_exhausted: Arc<AtomicBool>,
    shutdown: Arc<Notify>,
}

impl RunningRelay {
    pub fn proxy_url(&self) -> String {
        format!("http://{}", self.addr)
    }

    /// True if the relay observed a 5h or weekly quota exhaustion response during this session.
    pub fn observed_quota_exhaustion(&self) -> bool {
        self.quota_exhausted.load(Ordering::Relaxed)
    }

    pub fn shutdown(&self) {
        self.shutdown.notify_waiters();
    }
}

impl Drop for RunningRelay {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Spawn a loopback HTTPS proxy relay on `bind_addr` (pass `127.0.0.1:0` for an ephemeral port).
pub async fn start_relay(
    bind_addr: SocketAddr,
    ca_dir: PathBuf,
    relay_dir: PathBuf,
    supplier: Arc<dyn TokenSupplier>,
) -> Result<RunningRelay, RelayError> {
    let ca = Arc::new(RelayCa::load_or_create(&ca_dir)?);
    let ca_cert_path = ca.cert_path().to_path_buf();
    let listener = TcpListener::bind(bind_addr).await?;
    let addr = listener.local_addr()?;

    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

    let provider = crate::config::default_crypto_provider();
    let mut client_cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| RelayError::CaInit(e.to_string()))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    client_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let tls_connector = TlsConnector::from(Arc::new(client_cfg));

    let quota_exhausted = Arc::new(AtomicBool::new(false));
    let shutdown = Arc::new(Notify::new());

    let qe_clone = Arc::clone(&quota_exhausted);
    let sd_clone = Arc::clone(&shutdown);

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = sd_clone.notified() => break,
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else { continue; };
                    let ca = Arc::clone(&ca);
                    let supplier = Arc::clone(&supplier);
                    let connector = tls_connector.clone();
                    let relay_dir = relay_dir.clone();
                    let qe = Arc::clone(&qe_clone);
                    tokio::spawn(async move {
                        let _ = handle_client(stream, ca, connector, supplier, relay_dir, qe).await;
                    });
                }
            }
        }
    });

    Ok(RunningRelay {
        addr,
        ca_cert_path,
        quota_exhausted,
        shutdown,
    })
}

async fn handle_client(
    stream: TcpStream,
    ca: Arc<RelayCa>,
    connector: TlsConnector,
    supplier: Arc<dyn TokenSupplier>,
    relay_dir: PathBuf,
    quota_exhausted: Arc<AtomicBool>,
) -> std::io::Result<()> {
    let mut reader = BufReader::new(stream);
    let mut req_line = String::new();
    if reader.read_line(&mut req_line).await? == 0 {
        return Ok(());
    }
    // Drain proxy headers until blank line.
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).await? == 0 || line == "\r\n" || line == "\n" {
            break;
        }
    }

    let parts: Vec<&str> = req_line.split_whitespace().collect();
    if parts.len() < 2 || !parts[0].eq_ignore_ascii_case("CONNECT") {
        let mut s = reader.into_inner();
        let _ = s
            .write_all(b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n")
            .await;
        return Ok(());
    }

    let target = parts[1];
    let (host, port) = match target.rsplit_once(':') {
        Some((h, p)) => (h.to_string(), p.parse::<u16>().unwrap_or(443)),
        None => (target.to_string(), 443),
    };

    let mut client_tcp = reader.into_inner();

    if !is_intercepted_host(&host) {
        // Pure raw tunnel for all non-Antigravity hosts.
        let mut upstream = TcpStream::connect((host.as_str(), port)).await?;
        client_tcp
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await?;
        let _ = tokio::io::copy_bidirectional(&mut client_tcp, &mut upstream).await;
        return Ok(());
    }

    // Intercepted Google Antigravity host: terminate local TLS, inject Bearer, classify responses.
    let server_cfg = ca
        .server_config_for_host(&host)
        .map_err(std::io::Error::other)?;
    client_tcp
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await?;

    let acceptor = TlsAcceptor::from(server_cfg);
    let mut client_tls = acceptor.accept(client_tcp).await?;

    let upstream_tcp = TcpStream::connect((host.as_str(), port)).await?;
    let server_name =
        rustls::pki_types::ServerName::try_from(host.clone()).map_err(std::io::Error::other)?;
    let mut upstream_tls = connector.connect(server_name, upstream_tcp).await?;

    proxy_http1_exchange(
        &mut client_tls,
        &mut upstream_tls,
        &host,
        supplier.as_ref(),
        &relay_dir,
        &quota_exhausted,
    )
    .await
}

/// Rewrite `Authorization: Bearer` on an HTTP/1.1 request head (case-insensitive)
/// and enforce `Connection: close` for deterministic single-exchange framing.
pub fn rewrite_request_head(raw_head: &str, bearer_token: Option<&str>) -> (String, String) {
    let mut lines = raw_head.split("\r\n");
    let first_line = lines.next().unwrap_or("");
    let path = first_line
        .split_whitespace()
        .nth(1)
        .unwrap_or("/")
        .to_string();

    let mut out = String::with_capacity(raw_head.len() + 128);
    out.push_str(first_line);
    out.push_str("\r\n");

    let mut replaced_auth = false;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if let Some((name, _val)) = line.split_once(':') {
            if name.eq_ignore_ascii_case("authorization") && bearer_token.is_some() {
                if let Some(tok) = bearer_token {
                    out.push_str(&format!("Authorization: Bearer {tok}\r\n"));
                    replaced_auth = true;
                }
                continue;
            }
            if name.eq_ignore_ascii_case("connection") {
                continue;
            }
        }
        out.push_str(line);
        out.push_str("\r\n");
    }

    if !replaced_auth && let Some(tok) = bearer_token {
        out.push_str(&format!("Authorization: Bearer {tok}\r\n"));
    }
    out.push_str("Connection: close\r\n\r\n");
    (path, out)
}

async fn proxy_http1_exchange<C, U>(
    client: &mut C,
    upstream: &mut U,
    host: &str,
    supplier: &dyn TokenSupplier,
    relay_dir: &Path,
    quota_exhausted: &AtomicBool,
) -> std::io::Result<()>
where
    C: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
{
    let Some((head, leftover)) = read_http_head(client).await? else {
        return Ok(());
    };
    let head_str = String::from_utf8_lossy(&head);
    let content_length = parse_content_length(&head_str);
    let bearer = supplier.current_bearer_token();
    let (path, rewritten) = rewrite_request_head(&head_str, bearer.as_deref());

    upstream.write_all(rewritten.as_bytes()).await?;
    if !leftover.is_empty() {
        upstream.write_all(&leftover).await?;
    }
    if let Some(cl) = content_length {
        let mut remaining = cl.saturating_sub(leftover.len());
        let mut buf = [0u8; 16384];
        while remaining > 0 {
            let take = remaining.min(buf.len());
            let n = client.read(&mut buf[..take]).await?;
            if n == 0 {
                break;
            }
            upstream.write_all(&buf[..n]).await?;
            remaining -= n;
        }
    }
    upstream.flush().await?;

    // Stream upstream response back while capturing status + first 4 KiB for error classification.
    let mut first_chunk = Vec::new();
    let mut buf = [0u8; 16384];
    loop {
        let n = upstream.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        if first_chunk.len() < 4096 {
            let need = (4096 - first_chunk.len()).min(n);
            first_chunk.extend_from_slice(&buf[..need]);
        }
        client.write_all(&buf[..n]).await?;
    }
    client.flush().await?;

    if !first_chunk.is_empty() {
        let snippet = String::from_utf8_lossy(&first_chunk);
        let status = parse_status_code(&snippet).unwrap_or(0);
        let retry_after = parse_retry_after(&snippet);
        let body_part = snippet.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("");
        let cls = classify_response(status, retry_after, body_part);
        if matches!(
            cls.class,
            FailureClass::Quota5hExhausted | FailureClass::QuotaWeeklyExhausted
        ) {
            quota_exhausted.store(true, Ordering::Relaxed);
        }
        let _ = append_evidence(
            relay_dir,
            &EvidenceRecord {
                timestamp: Utc::now(),
                alias: supplier.current_alias(),
                host: host.to_string(),
                path,
                status,
                class: cls.class,
                advice: cls.advice,
            },
        );
    }

    Ok(())
}

async fn read_http_head<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> std::io::Result<Option<(Vec<u8>, Vec<u8>)>> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 2048];
    loop {
        if let Some(pos) = find_header_end(&buf) {
            let leftover = buf.split_off(pos + 4);
            return Ok(Some((buf, leftover)));
        }
        if buf.len() > 65536 {
            return Err(std::io::Error::other("HTTP header exceeded 64 KiB"));
        }
        let n = reader.read(&mut tmp).await?;
        if n == 0 {
            return Ok(None);
        }
        buf.extend_from_slice(&tmp[..n]);
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn parse_content_length(head: &str) -> Option<usize> {
    for line in head.lines() {
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("content-length")
        {
            return v.trim().parse().ok();
        }
    }
    None
}

fn parse_status_code(resp: &str) -> Option<u16> {
    resp.lines().next()?.split_whitespace().nth(1)?.parse().ok()
}

fn parse_retry_after(resp: &str) -> Option<u64> {
    let head = resp.split_once("\r\n\r\n").map(|(h, _)| h).unwrap_or(resp);
    for line in head.lines() {
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("retry-after")
        {
            return v.trim().parse().ok();
        }
    }
    None
}
