//! Minimal standalone WebRTC DataChannel P2P client for NASDroid.
//!
//! Performs HTTP/HTTPS signaling (`/api/auth/login` -> `/api/p2p/config` -> `/api/p2p/offer`),
//! establishes a direct DTLS/SCTP `"nas-data"` WebRTC DataChannel with a NASDroid host,
//! and issues a GET request over the P2P tunnel (zero relay data bytes).
//!
//! Usage:
//!   cargo run -p nas-p2p --example p2p_client -- \
//!     --url https://nas.yourdomain.com \
//!     --passcode 123456 \
//!     --path /api/status
//!
//!   cargo run -p nas-p2p --example p2p_client -- \
//!     --url https://nas.yourdomain.com \
//!     --passcode 123456 \
//!     --path /api/files/Docs/readme.md \
//!     --out ./readme.md

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use nas_p2p::protocol::{
    decode_frame, encode_frame, is_valid_http_header_value, validate_api_path, Frame, FrameType,
    HeadPayload, OpenPayload, DATA_CHANNEL_LABEL,
};
use rtc_ice::mdns::MulticastDnsMode;
use rustls::RootCertStore;
use rustls_pki_types::{CertificateDer, ServerName};
use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::Notify;
use tokio_rustls::TlsConnector;
use webrtc::data_channel::{DataChannel, DataChannelEvent, RTCDataChannelInit};
use webrtc::peer_connection::{
    PeerConnection, PeerConnectionBuilder, PeerConnectionEventHandler, RTCConfigurationBuilder,
    RTCIceGatheringState, RTCIceServer, RTCSessionDescription, SettingEngineBuilder,
};

const MAX_SIGNALING_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
const MAX_ERROR_BODY_BYTES: usize = 64 * 1024;
const MAX_HTTP_HEADER_LINES: usize = 128;
const MAX_HTTP_HEADER_LINE_BYTES: usize = 16 * 1024;
const HTTP_IO_TIMEOUT: Duration = Duration::from_secs(15);

struct Args {
    url: String,
    passcode: Option<String>,
    path: String,
    out: Option<PathBuf>,
    ca_cert: Option<PathBuf>,
    timeout_secs: u64,
}

struct ParsedUrl {
    https: bool,
    host: String,
    port: u16,
    host_header: String,
    base_path: String,
}

struct GatherHandler {
    done: Arc<Notify>,
}

#[async_trait::async_trait]
impl PeerConnectionEventHandler for GatherHandler {
    async fn on_ice_gathering_state_change(&self, state: RTCIceGatheringState) {
        if state == RTCIceGatheringState::Complete {
            self.done.notify_waiters();
        }
    }
}

fn print_usage() {
    eprintln!(
        "Usage: p2p_client --url <http(s)://host[:port]> [options]\n\
         \n\
         Options:\n\
         \x20 --url <URL>         NASDroid base URL (HTTP or HTTPS, required)\n\
         \x20 --passcode <CODE>   Web Console passcode or one-time code (optional)\n\
         \x20 --path </api/...>   API path to fetch over P2P (default: /api/status)\n\
         \x20 --out <FILE>        Write response body to a local file instead of stdout\n\
         \x20 --ca-cert <PEM>     Extra PEM CA certificate to trust (e.g. local ca.crt)\n\
         \x20 --timeout <SECS>    Connect/frame timeout in seconds, 3..=120 (default: 15)\n\
         \x20 -h, --help          Show this help message"
    );
}

fn parse_args() -> Result<Args, String> {
    let mut url: Option<String> = None;
    let mut passcode: Option<String> = None;
    let mut path = "/api/status".to_string();
    let mut out: Option<PathBuf> = None;
    let mut ca_cert: Option<PathBuf> = None;
    let mut timeout_secs: u64 = 15;

    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                print_usage();
                std::process::exit(0);
            }
            "--url" => url = Some(it.next().ok_or("missing value for --url")?),
            "--passcode" => passcode = Some(it.next().ok_or("missing value for --passcode")?),
            "--path" => path = it.next().ok_or("missing value for --path")?,
            "--out" => out = Some(PathBuf::from(it.next().ok_or("missing value for --out")?)),
            "--ca-cert" => {
                ca_cert = Some(PathBuf::from(
                    it.next().ok_or("missing value for --ca-cert")?,
                ))
            }
            "--timeout" => {
                let raw = it.next().ok_or("missing value for --timeout")?;
                let parsed = raw
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --timeout: {raw}"))?;
                if !(3..=120).contains(&parsed) {
                    return Err(format!("--timeout must be between 3 and 120 seconds (got {parsed})"));
                }
                timeout_secs = parsed;
            }
            other => return Err(format!("unknown argument: {other}")),
        }
    }

    let url = url.ok_or("missing required --url <http(s)://host[:port]>")?;
    validate_api_path(&path).map_err(|e| format!("invalid --path `{path}`: {e}"))?;

    Ok(Args {
        url,
        passcode,
        path,
        out,
        ca_cert,
        timeout_secs,
    })
}

fn has_invalid_url_bytes(s: &str) -> bool {
    s.bytes().any(|b| b <= 0x20 || b == 0x7f)
}

fn parse_url(raw: &str) -> Result<ParsedUrl, String> {
    let trimmed = raw.trim();
    if trimmed.contains('?') || trimmed.contains('#') {
        return Err("--url must not contain query strings or fragments".to_string());
    }
    let (https, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        (false, r)
    } else {
        return Err("URL must start with http:// or https://".to_string());
    };

    let (authority, path_part) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };
    if authority.contains('@') {
        return Err("--url must not contain userinfo (`@`)".to_string());
    }
    let default_port: u16 = if https { 443 } else { 80 };

    let (host, port) = if let Some(bracketed) = authority.strip_prefix('[') {
        let end = bracketed
            .find(']')
            .ok_or("malformed IPv6 host in --url")?;
        let h = &bracketed[..end];
        let after = &bracketed[end + 1..];
        let p = if after.is_empty() {
            default_port
        } else if let Some(port_str) = after.strip_prefix(':') {
            port_str
                .parse::<u16>()
                .map_err(|_| format!("invalid port: {port_str}"))?
        } else {
            return Err(format!("unexpected trailing characters after IPv6 host: `{after}`"));
        };
        (h.to_string(), p)
    } else if let Some((h, port_str)) = authority.rsplit_once(':') {
        if h.contains(':') {
            return Err("IPv6 literals in --url must be enclosed in brackets, e.g. http://[::1]:8080".to_string());
        }
        let p = port_str
            .parse::<u16>()
            .map_err(|_| format!("invalid port: {port_str}"))?;
        (h.to_string(), p)
    } else {
        (authority.to_string(), default_port)
    };

    if host.is_empty() || has_invalid_url_bytes(&host) {
        return Err("invalid or empty host in --url".to_string());
    }
    if port == 0 {
        return Err("port must be between 1 and 65535".to_string());
    }
    let base_path = path_part.trim_end_matches('/').to_string();
    if has_invalid_url_bytes(&base_path) {
        return Err("invalid control or whitespace characters in --url path".to_string());
    }

    let host_for_hdr = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.clone()
    };
    let host_header = if port == default_port {
        host_for_hdr
    } else {
        format!("{host_for_hdr}:{port}")
    };

    Ok(ParsedUrl {
        https,
        host,
        port,
        host_header,
        base_path,
    })
}

fn parse_pem_certificates(pem: &str) -> Vec<CertificateDer<'static>> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let mut certs = Vec::new();
    let mut cursor = pem;
    while let Some(start) = cursor.find(BEGIN) {
        let after = &cursor[start + BEGIN.len()..];
        let Some(end) = after.find(END) else {
            break;
        };
        let b64: String = after[..end]
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        if let Ok(der) = STANDARD.decode(&b64) {
            certs.push(CertificateDer::from(der));
        }
        cursor = &after[end + END.len()..];
    }
    certs
}

fn load_pem_certs_from_path(path: &Path) -> Result<Vec<CertificateDer<'static>>, String> {
    let raw = fs::read(path)
        .map_err(|e| format!("failed to read `{}`: {e}", path.display()))?;
    let text = String::from_utf8_lossy(&raw);
    Ok(parse_pem_certificates(&text))
}

fn build_tls_connector(extra_ca: Option<&PathBuf>) -> Result<TlsConnector, String> {
    let mut roots = RootCertStore::empty();
    let mut loaded = 0usize;

    if let Some(ca_path) = extra_ca {
        let certs = load_pem_certs_from_path(ca_path)
            .map_err(|e| format!("--ca-cert error: {e}"))?;
        let (added, _) = roots.add_parsable_certificates(certs);
        if added == 0 {
            return Err(format!(
                "--ca-cert `{}` contained no valid PEM certificates",
                ca_path.display()
            ));
        }
        loaded += added;
    }

    if let Ok(env_file) = std::env::var("SSL_CERT_FILE") {
        let trimmed = env_file.trim();
        if !trimmed.is_empty() {
            let certs = load_pem_certs_from_path(Path::new(trimmed))
                .map_err(|e| format!("SSL_CERT_FILE error: {e}"))?;
            let (added, _) = roots.add_parsable_certificates(certs);
            if added == 0 {
                return Err(format!(
                    "SSL_CERT_FILE `{trimmed}` contained no valid PEM certificates"
                ));
            }
            loaded += added;
        }
    }

    if loaded == 0 || extra_ca.is_some() {
        for path in [
            "/etc/ssl/certs/ca-certificates.crt",
            "/etc/pki/tls/certs/ca-bundle.crt",
            "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
            "/etc/ssl/ca-bundle.pem",
            "/etc/ssl/cert.pem",
        ] {
            if let Ok(certs) = load_pem_certs_from_path(Path::new(path)) {
                let (added, _) = roots.add_parsable_certificates(certs);
                if added > 0 {
                    loaded += added;
                    break;
                }
            }
        }
    }

    if loaded == 0 {
        return Err(
            "no system CA bundle found (pass --ca-cert <pem> or set SSL_CERT_FILE)".to_string(),
        );
    }

    // rustls >= 0.23.4x deprecates ring in favor of PQ providers; ring stays aligned with workspace deps.
    #[allow(deprecated)]
    let provider = rustls::crypto::ring::default_provider();
    let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("TLS config error: {e}"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(TlsConnector::from(Arc::new(cfg)))
}

fn extract_active_cookie_header(headers: &[(String, String)]) -> Option<String> {
    let mut jar: BTreeMap<String, String> = BTreeMap::new();
    for (k, v) in headers {
        if k != "set-cookie" {
            continue;
        }
        let mut parts = v.split(';');
        let Some(pair) = parts.next().map(str::trim) else {
            continue;
        };
        let Some((raw_name, raw_val)) = pair.split_once('=') else {
            continue;
        };
        let name = raw_name.trim();
        let val = raw_val.trim();
        if name.is_empty() {
            continue;
        }
        let is_deleted = val.is_empty()
            || parts.any(|attr| {
                let a = attr.trim();
                a.split_once('=')
                    .map(|(ak, av)| ak.trim().eq_ignore_ascii_case("max-age") && av.trim() == "0")
                    .unwrap_or(false)
            });
        if is_deleted {
            jar.remove(name);
            continue;
        }
        let clean_pair = format!("{name}={val}");
        if is_valid_http_header_value(&clean_pair) {
            jar.insert(name.to_string(), val.to_string());
        }
    }
    if jar.is_empty() {
        None
    } else {
        Some(
            jar.into_iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>()
                .join("; "),
        )
    }
}

async fn read_http_line<R: AsyncRead + Unpin>(
    reader: &mut BufReader<R>,
    max_len: usize,
) -> Result<Option<String>, String> {
    let mut line = Vec::with_capacity(128);
    loop {
        let avail = reader
            .fill_buf()
            .await
            .map_err(|e| format!("read response failed: {e}"))?;
        if avail.is_empty() {
            if line.is_empty() {
                return Ok(None);
            }
            return Err("unexpected EOF in HTTP response".to_string());
        }
        if let Some(pos) = avail.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if line.len().saturating_add(take) > max_len {
                return Err("HTTP response line exceeds limit".to_string());
            }
            line.extend_from_slice(&avail[..take]);
            reader.consume(take);
            break;
        } else {
            let len = avail.len();
            if line.len().saturating_add(len) > max_len {
                return Err("HTTP response line exceeds limit".to_string());
            }
            line.extend_from_slice(avail);
            reader.consume(len);
        }
    }
    Ok(Some(
        String::from_utf8_lossy(&line)
            .trim_end_matches(['\r', '\n'])
            .to_string(),
    ))
}

async fn exchange_http<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    method: &str,
    full_path: &str,
    host_header: &str,
    cookie: Option<&str>,
    body: Option<&str>,
) -> Result<(u16, Vec<(String, String)>, Vec<u8>), String> {
    let mut req =
        format!("{method} {full_path} HTTP/1.1\r\nHost: {host_header}\r\nConnection: close\r\n");
    if let Some(c) = cookie {
        if is_valid_http_header_value(c) {
            req.push_str(&format!("Cookie: {c}\r\n"));
        }
    }
    if let Some(b) = body {
        req.push_str("Content-Type: application/json\r\n");
        req.push_str(&format!("Content-Length: {}\r\n", b.len()));
    }
    req.push_str("\r\n");

    stream
        .write_all(req.as_bytes())
        .await
        .map_err(|e| format!("write headers failed: {e}"))?;
    if let Some(b) = body {
        stream
            .write_all(b.as_bytes())
            .await
            .map_err(|e| format!("write body failed: {e}"))?;
    }
    stream
        .flush()
        .await
        .map_err(|e| format!("flush failed: {e}"))?;

    let mut reader = BufReader::with_capacity(16 * 1024, stream);
    let (status, headers, content_length, is_chunked) = loop {
        let Some(status_line) = read_http_line(&mut reader, 4096).await? else {
            return Err("connection closed before HTTP status line".to_string());
        };
        let mut parts = status_line.split_whitespace();
        let version = parts.next().unwrap_or("");
        if !version.starts_with("HTTP/1.") {
            return Err(format!("invalid HTTP status line: {status_line}"));
        }
        let status: u16 = parts
            .next()
            .ok_or("missing HTTP status code")?
            .parse()
            .map_err(|_| format!("invalid status line: {status_line}"))?;

        let mut headers = Vec::new();
        let mut content_length: Option<usize> = None;
        let mut is_chunked = false;
        let mut line_count = 0usize;

        loop {
            let Some(line) = read_http_line(&mut reader, MAX_HTTP_HEADER_LINE_BYTES).await? else {
                return Err("unexpected EOF in HTTP headers".to_string());
            };
            if line.is_empty() {
                break;
            }
            line_count += 1;
            if line_count > MAX_HTTP_HEADER_LINES {
                return Err("HTTP response contains too many headers".to_string());
            }
            if let Some((k, v)) = line.split_once(':') {
                let lk = k.trim().to_ascii_lowercase();
                let lv = v.trim().to_string();
                if lk == "transfer-encoding" && lv.to_ascii_lowercase().contains("chunked") {
                    is_chunked = true;
                } else if lk == "content-length" {
                    if let Ok(n) = lv.parse::<usize>() {
                        content_length = Some(n);
                    }
                }
                headers.push((lk, lv));
            }
        }

        // Skip informational 1xx responses (e.g. 100 Continue) except 101.
        if (100..200).contains(&status) && status != 101 {
            continue;
        }
        break (status, headers, content_length, is_chunked);
    };

    let has_no_body = method == "HEAD" || status == 204 || status == 304;
    let mut body_bytes = Vec::new();

    if !has_no_body {
        if is_chunked {
            loop {
                let Some(size_line) = read_http_line(&mut reader, 1024).await? else {
                    return Err("truncated chunked HTTP body".to_string());
                };
                let hex_len = size_line.split(';').next().unwrap_or("").trim();
                let n = usize::from_str_radix(hex_len, 16)
                    .map_err(|_| format!("invalid chunk length `{hex_len}`"))?;
                if n == 0 {
                    // Drain optional trailer headers through terminating empty line.
                    loop {
                        match read_http_line(&mut reader, 4096).await? {
                            Some(line) if line.is_empty() => break,
                            Some(_) => continue,
                            None => break,
                        }
                    }
                    break;
                }
                let next_total = body_bytes
                    .len()
                    .checked_add(n)
                    .ok_or("chunked response length overflow")?;
                if next_total > MAX_SIGNALING_RESPONSE_BYTES {
                    return Err("signaling HTTP response exceeds size limit".to_string());
                }
                let start = body_bytes.len();
                body_bytes.resize(next_total, 0);
                reader
                    .read_exact(&mut body_bytes[start..])
                    .await
                    .map_err(|e| format!("truncated chunked payload: {e}"))?;
                let mut crlf = [0u8; 2];
                reader
                    .read_exact(&mut crlf)
                    .await
                    .map_err(|e| format!("missing chunk CRLF trailer: {e}"))?;
                if &crlf != b"\r\n" {
                    return Err("malformed chunked CRLF delimiter".to_string());
                }
            }
        } else if let Some(cl) = content_length {
            if cl > MAX_SIGNALING_RESPONSE_BYTES {
                return Err("signaling HTTP response exceeds size limit".to_string());
            }
            body_bytes.resize(cl, 0);
            reader
                .read_exact(&mut body_bytes)
                .await
                .map_err(|e| format!("truncated HTTP body: {e}"))?;
        } else {
            let mut limited = reader.take((MAX_SIGNALING_RESPONSE_BYTES + 1) as u64);
            limited
                .read_to_end(&mut body_bytes)
                .await
                .map_err(|e| format!("read response body failed: {e}"))?;
            if body_bytes.len() > MAX_SIGNALING_RESPONSE_BYTES {
                return Err("signaling HTTP response exceeds size limit".to_string());
            }
        }
    }

    Ok((status, headers, body_bytes))
}

async fn http_request(
    target: &ParsedUrl,
    tls: Option<&TlsConnector>,
    method: &str,
    path: &str,
    cookie: Option<&str>,
    body: Option<&str>,
) -> Result<(u16, Vec<(String, String)>, Vec<u8>), String> {
    let full_path = format!("{}{}", target.base_path, path);
    let tcp = tokio::time::timeout(
        Duration::from_secs(10),
        TcpStream::connect((target.host.as_str(), target.port)),
    )
    .await
    .map_err(|_| format!("TCP connect timeout to {}:{}", target.host, target.port))?
    .map_err(|e| format!("TCP connect failed: {e}"))?;

    if target.https {
        let connector = tls.ok_or("TLS connector unavailable")?;
        let server_name = ServerName::try_from(target.host.clone())
            .map_err(|_| format!("invalid TLS server name `{}`", target.host))?;
        let mut tls_stream = tokio::time::timeout(
            Duration::from_secs(10),
            connector.connect(server_name, tcp),
        )
        .await
        .map_err(|_| "TLS handshake timeout".to_string())?
        .map_err(|e| format!("TLS handshake failed: {e}"))?;
        tokio::time::timeout(
            HTTP_IO_TIMEOUT,
            exchange_http(
                &mut tls_stream,
                method,
                &full_path,
                &target.host_header,
                cookie,
                body,
            ),
        )
        .await
        .map_err(|_| format!("HTTP {method} {path} timed out"))?
    } else {
        let mut tcp = tcp;
        tokio::time::timeout(
            HTTP_IO_TIMEOUT,
            exchange_http(
                &mut tcp,
                method,
                &full_path,
                &target.host_header,
                cookie,
                body,
            ),
        )
        .await
        .map_err(|_| format!("HTTP {method} {path} timed out"))?
    }
}

async fn build_client_peer(
    ice_servers: Vec<RTCIceServer>,
    handler: Arc<dyn PeerConnectionEventHandler>,
) -> Result<Arc<dyn PeerConnection>, String> {
    let cfg = RTCConfigurationBuilder::new()
        .with_ice_servers(ice_servers.clone())
        .build();
    let primary = PeerConnectionBuilder::new()
        .with_configuration(cfg)
        .with_handler(Arc::clone(&handler))
        .with_udp_addrs(vec!["0.0.0.0:0".to_string(), "[::]:0".to_string()])
        .with_dedicated_reactor_pool_size(0)
        .build()
        .await;
    match primary {
        Ok(pc) => Ok(Arc::new(pc)),
        Err(_) => {
            let fallback_cfg = RTCConfigurationBuilder::new()
                .with_ice_servers(ice_servers)
                .build();
            let setting = SettingEngineBuilder::new()
                .with_multicast_dns_mode(MulticastDnsMode::Disabled)
                .build();
            let pc = PeerConnectionBuilder::new()
                .with_configuration(fallback_cfg)
                .with_setting_engine(setting)
                .with_handler(handler)
                .with_udp_addrs(vec!["0.0.0.0:0".to_string()])
                .with_dedicated_reactor_pool_size(0)
                .build()
                .await
                .map_err(|e| format!("WebRTC PeerConnection init failed: {e}"))?;
            Ok(Arc::new(pc))
        }
    }
}

async fn recv_stream_frame(
    dc: &Arc<dyn DataChannel>,
    stream_id: u32,
    timeout: Duration,
) -> Result<Frame, String> {
    tokio::time::timeout(timeout, async {
        loop {
            match dc.poll().await {
                Some(DataChannelEvent::OnMessage(msg)) => {
                    let frame =
                        decode_frame(&msg.data).map_err(|e| format!("invalid P2P frame: {e}"))?;
                    if frame.stream_id == stream_id {
                        return Ok(frame);
                    }
                }
                Some(
                    DataChannelEvent::OnClose
                    | DataChannelEvent::OnClosing
                    | DataChannelEvent::OnError,
                )
                | None => {
                    return Err("P2P DataChannel closed unexpectedly".to_string());
                }
                _ => {}
            }
        }
    })
    .await
    .map_err(|_| "timed out waiting for P2P DataChannel frame".to_string())?
}

fn temp_part_path(dest: &Path) -> PathBuf {
    let mut name = dest
        .file_name()
        .map(|s| s.to_os_string())
        .unwrap_or_else(|| "download".into());
    name.push(format!(".part.{}", std::process::id()));
    dest.with_file_name(name)
}

async fn execute_p2p_get(
    pc: &Arc<dyn PeerConnection>,
    dc: &Arc<dyn DataChannel>,
    answer_sdp: String,
    session_id: &str,
    args: &Args,
) -> Result<(), String> {
    pc.set_remote_description(
        RTCSessionDescription::answer(answer_sdp)
            .map_err(|e| format!("invalid remote answer SDP: {e}"))?,
    )
    .await
    .map_err(|e| format!("set_remote_description failed: {e}"))?;

    let timeout = Duration::from_secs(args.timeout_secs);
    let open_res = tokio::time::timeout(timeout, async {
        loop {
            match dc.poll().await {
                Some(DataChannelEvent::OnOpen) => return Ok(()),
                Some(
                    DataChannelEvent::OnClose
                    | DataChannelEvent::OnClosing
                    | DataChannelEvent::OnError,
                )
                | None => {
                    return Err("DataChannel closed before opening".to_string());
                }
                _ => {}
            }
        }
    })
    .await;
    match open_res {
        Ok(Ok(())) => {}
        Ok(Err(e)) => return Err(e),
        Err(_) => {
            return Err(format!(
                "WebRTC DataChannel did not open within {}s (NAT/firewall may require relay fallback)",
                args.timeout_secs
            ));
        }
    }
    eprintln!(
        "[3/4] Direct WebRTC P2P DataChannel `{DATA_CHANNEL_LABEL}` OPEN (session={session_id})"
    );

    let stream_id = 1u32;
    let open_payload = serde_json::to_vec(&OpenPayload {
        m: "GET".to_string(),
        p: args.path.clone(),
        h: BTreeMap::new(),
    })
    .map_err(|e| format!("encode OPEN failed: {e}"))?;
    dc.send(encode_frame(stream_id, FrameType::Open, &open_payload))
        .await
        .map_err(|e| format!("send OPEN failed: {e}"))?;
    dc.send(encode_frame(stream_id, FrameType::End, &[]))
        .await
        .map_err(|e| format!("send END failed: {e}"))?;

    let head_frame = recv_stream_frame(dc, stream_id, timeout).await?;
    if head_frame.frame_type == FrameType::Error {
        return Err(format!(
            "remote P2P error: {}",
            String::from_utf8_lossy(&head_frame.payload)
        ));
    }
    if head_frame.frame_type != FrameType::Head {
        return Err(format!(
            "expected HEAD frame, got {:?}",
            head_frame.frame_type
        ));
    }
    let head: HeadPayload =
        serde_json::from_slice(&head_frame.payload).map_err(|e| format!("invalid HEAD: {e}"))?;

    // Reject HTTP error statuses before touching `--out`, draining a bounded snippet for diagnostics.
    if head.s >= 400 {
        let mut err_body = Vec::new();
        loop {
            let frame = recv_stream_frame(dc, stream_id, timeout).await?;
            match frame.frame_type {
                FrameType::Data => {
                    if err_body.len() < MAX_ERROR_BODY_BYTES {
                        let remain = MAX_ERROR_BODY_BYTES - err_body.len();
                        let take = frame.payload.len().min(remain);
                        err_body.extend_from_slice(&frame.payload[..take]);
                    }
                }
                FrameType::End | FrameType::Error => break,
                _ => {}
            }
        }
        return Err(format!(
            "GET {} returned HTTP {}: {}",
            args.path,
            head.s,
            String::from_utf8_lossy(&err_body).trim()
        ));
    }

    let part_path = args.out.as_deref().map(temp_part_path);
    let mut out_file = match part_path {
        Some(ref p) => Some(
            File::create(p).map_err(|e| format!("failed to create `{}`: {e}", p.display()))?,
        ),
        None => None,
    };
    let mut mem_buf = Vec::new();
    let mut total_bytes: u64 = 0;
    let mut chunks: u64 = 0;

    let stream_result: Result<(), String> = async {
        loop {
            let frame = recv_stream_frame(dc, stream_id, timeout.max(Duration::from_secs(30))).await?;
            match frame.frame_type {
                FrameType::Data => {
                    chunks += 1;
                    total_bytes += frame.payload.len() as u64;
                    if let Some(ref mut f) = out_file {
                        f.write_all(&frame.payload)
                            .map_err(|e| format!("write output failed: {e}"))?;
                    } else {
                        mem_buf.extend_from_slice(&frame.payload);
                    }
                }
                FrameType::End => break,
                FrameType::Error => {
                    return Err(format!(
                        "P2P stream error: {}",
                        String::from_utf8_lossy(&frame.payload)
                    ));
                }
                _ => {}
            }
        }
        if let Some(ref mut f) = out_file {
            f.flush().map_err(|e| format!("flush output failed: {e}"))?;
        }
        Ok(())
    }
    .await;

    drop(out_file);
    if let Err(err) = stream_result {
        if let Some(ref p) = part_path {
            let _ = fs::remove_file(p);
        }
        return Err(err);
    }

    if let (Some(ref tmp), Some(ref dest)) = (part_path, &args.out) {
        if let Err(e) = fs::rename(tmp, dest) {
            let _ = fs::remove_file(tmp);
            return Err(format!("failed to finalize `{}`: {e}", dest.display()));
        }
    }

    eprintln!(
        "[4/4] GET {} -> HTTP {} ({} bytes in {} DataChannel chunk(s))",
        args.path, head.s, total_bytes, chunks
    );
    if let Some(ref p) = args.out {
        eprintln!("Saved to {}", p.display());
    } else if let Ok(text) = String::from_utf8(mem_buf) {
        println!("{text}");
    } else {
        eprintln!("(binary payload of {total_bytes} bytes; pass --out <file> to save)");
    }

    Ok(())
}

#[tokio::main]
async fn main() {
    if let Err(err) = run().await {
        eprintln!("error: {err}");
        std::process::exit(1);
    }
}

async fn run() -> Result<(), String> {
    let args = parse_args()?;
    let target = parse_url(&args.url)?;
    let tls = if target.https {
        Some(build_tls_connector(args.ca_cert.as_ref())?)
    } else {
        None
    };

    // 1. Authenticate if a passcode was provided
    let mut cookie: Option<String> = None;
    if let Some(ref passcode) = args.passcode {
        let payload = serde_json::json!({ "passcode": passcode }).to_string();
        let (status, headers, body) = http_request(
            &target,
            tls.as_ref(),
            "POST",
            "/api/auth/login",
            None,
            Some(&payload),
        )
        .await?;
        if status != 200 {
            return Err(format!(
                "POST /api/auth/login returned HTTP {status}: {}",
                String::from_utf8_lossy(&body)
            ));
        }
        cookie = extract_active_cookie_header(&headers);
        eprintln!("[1/4] Authenticated via /api/auth/login");
    }

    // 2. Fetch ICE/STUN servers from /api/p2p/config
    let (cfg_status, _, cfg_body) = http_request(
        &target,
        tls.as_ref(),
        "GET",
        "/api/p2p/config",
        cookie.as_deref(),
        None,
    )
    .await?;
    if cfg_status != 200 {
        return Err(format!(
            "GET /api/p2p/config returned HTTP {cfg_status}: {}",
            String::from_utf8_lossy(&cfg_body)
        ));
    }
    let cfg_json: Value =
        serde_json::from_slice(&cfg_body).map_err(|e| format!("invalid config JSON: {e}"))?;
    let ice_servers: Vec<RTCIceServer> = cfg_json["ice_servers"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .into_iter()
        .filter_map(|item| {
            let urls: Vec<String> = item["urls"]
                .as_array()?
                .iter()
                .filter_map(|u| u.as_str().map(String::from))
                .collect();
            (!urls.is_empty()).then_some(RTCIceServer {
                urls,
                ..Default::default()
            })
        })
        .collect();
    eprintln!(
        "[2/4] Loaded P2P config ({} ICE server group(s))",
        ice_servers.len()
    );

    // 3. Create WebRTC offer, gather candidates, and exchange SDP via /api/p2p/offer
    let gather_done = Arc::new(Notify::new());
    let pc = build_client_peer(
        ice_servers,
        Arc::new(GatherHandler {
            done: Arc::clone(&gather_done),
        }),
    )
    .await?;

    let dc = match pc
        .create_data_channel(
            DATA_CHANNEL_LABEL,
            Some(RTCDataChannelInit {
                ordered: true,
                ..Default::default()
            }),
        )
        .await
    {
        Ok(dc) => dc,
        Err(e) => {
            let _ = pc.close().await;
            return Err(format!("create_data_channel failed: {e}"));
        }
    };

    let local_sdp = match async {
        let offer = pc
            .create_offer(None)
            .await
            .map_err(|e| format!("create_offer failed: {e}"))?;
        let gather_waiter = gather_done.notified();
        tokio::pin!(gather_waiter);
        gather_waiter.as_mut().enable();
        pc.set_local_description(offer)
            .await
            .map_err(|e| format!("set_local_description failed: {e}"))?;
        let _ = tokio::time::timeout(Duration::from_secs(2), gather_waiter).await;
        pc.local_description()
            .await
            .map(|d| d.sdp)
            .ok_or_else(|| "local SDP unavailable".to_string())
    }
    .await
    {
        Ok(sdp) => sdp,
        Err(e) => {
            let _ = pc.close().await;
            return Err(e);
        }
    };

    let offer_req = serde_json::json!({ "sdp": local_sdp }).to_string();
    let (offer_status, _, offer_body) = match http_request(
        &target,
        tls.as_ref(),
        "POST",
        "/api/p2p/offer",
        cookie.as_deref(),
        Some(&offer_req),
    )
    .await
    {
        Ok(res) => res,
        Err(e) => {
            let _ = pc.close().await;
            return Err(e);
        }
    };
    if offer_status != 200 {
        let _ = pc.close().await;
        return Err(format!(
            "POST /api/p2p/offer returned HTTP {offer_status}: {}",
            String::from_utf8_lossy(&offer_body)
        ));
    }
    let ans_json: Value = match serde_json::from_slice(&offer_body) {
        Ok(v) => v,
        Err(e) => {
            let _ = pc.close().await;
            return Err(format!("invalid answer JSON: {e}"));
        }
    };
    let session_id = match ans_json["session_id"].as_str() {
        Some(s) if !s.is_empty() => s.to_string(),
        _ => {
            let _ = pc.close().await;
            return Err("missing session_id in answer".to_string());
        }
    };
    let answer_sdp = match ans_json["sdp"].as_str() {
        Some(s) if !s.is_empty() => s.to_string(),
        _ => {
            let _ = pc.close().await;
            let _ = http_request(
                &target,
                tls.as_ref(),
                "DELETE",
                &format!("/api/p2p/session/{session_id}"),
                cookie.as_deref(),
                None,
            )
            .await;
            return Err("missing sdp in answer".to_string());
        }
    };

    // 4. Execute P2P request and unconditionally release both local PC and remote session
    let result = execute_p2p_get(&pc, &dc, answer_sdp, &session_id, &args).await;
    let _ = pc.close().await;
    let _ = http_request(
        &target,
        tls.as_ref(),
        "DELETE",
        &format!("/api/p2p/session/{session_id}"),
        cookie.as_deref(),
        None,
    )
    .await;
    result
}
