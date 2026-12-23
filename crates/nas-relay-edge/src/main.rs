mod stun;
mod sys_metrics;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use nas_mesh::RelayEdgeServer;
use rustls::RootCertStore;
use rustls_pki_types::{CertificateDer, ServerName};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_util::sync::CancellationToken;

const HEARTBEAT_IO_TIMEOUT: Duration = Duration::from_secs(10);
const COORDINATOR_SYNC_INTERVAL: Duration = Duration::from_secs(30);
const MAX_HEARTBEAT_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
const HEARTBEAT_ENDPOINT_SUFFIX: &str = "/v1/edge/heartbeat";

fn parse_env_bool(key: &str) -> Option<bool> {
    let val = std::env::var(key).ok()?;
    match val.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Some(true),
        "0" | "false" | "no" | "off" => Some(false),
        _ => None,
    }
}

fn parse_min_protocol_version(raw: Option<&str>) -> u16 {
    raw.and_then(|v| v.trim().parse::<u16>().ok())
        .filter(|&v| v >= 1)
        .unwrap_or(1)
}

fn parse_max_tunnels(raw: Option<&str>) -> i64 {
    raw.and_then(|v| v.trim().parse::<i64>().ok())
        .unwrap_or(500)
        .max(1)
}

enum PortalUrlConfig {
    Auto,
    Disabled,
    Custom(String),
}

fn parse_portal_url_env(raw: Option<&str>) -> PortalUrlConfig {
    let Some(val) = raw.map(str::trim).filter(|v| !v.is_empty()) else {
        return PortalUrlConfig::Auto;
    };
    match val.to_ascii_lowercase().as_str() {
        "none" | "off" | "false" | "0" | "-" => PortalUrlConfig::Disabled,
        _ => PortalUrlConfig::Custom(val.to_string()),
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let addr: SocketAddr = std::env::var("NAS_RELAY_LISTEN")
        .unwrap_or_else(|_| "0.0.0.0:7443".to_string())
        .parse()?;
    let edge_id = std::env::var("NAS_RELAY_EDGE_ID").unwrap_or_else(|_| "edge-1".to_string());
    let region = std::env::var("NAS_RELAY_REGION").unwrap_or_else(|_| "GLOBAL".to_string());
    let label = std::env::var("NAS_RELAY_LABEL").unwrap_or_else(|_| edge_id.clone());
    let public_ip = std::env::var("NAS_RELAY_PUBLIC_IP").unwrap_or_default();
    let public_ipv6 = std::env::var("NAS_RELAY_PUBLIC_IPV6").unwrap_or_default();
    let max_tunnels = parse_max_tunnels(std::env::var("NAS_RELAY_MAX_TUNNELS").ok().as_deref());
    let min_protocol_version = parse_min_protocol_version(
        std::env::var("NAS_RELAY_MIN_PROTOCOL_VERSION").ok().as_deref(),
    );
    let coord_url = std::env::var("NAS_RELAY_COORDINATOR_URL").unwrap_or_default();
    let edge_secret = std::env::var("NAS_RELAY_EDGE_SECRET").unwrap_or_default();

    let standalone =
        parse_env_bool("NAS_RELAY_STANDALONE").unwrap_or_else(|| coord_url.trim().is_empty());
    let is_official = parse_env_bool("NAS_RELAY_OFFICIAL").unwrap_or(!standalone);
    let trust_cf_header = parse_env_bool("NAS_RELAY_TRUST_CF_HEADER").unwrap_or(false);
    let coordinator_sync_enabled =
        !standalone && !coord_url.trim().is_empty() && !public_ip.trim().is_empty();
    let default_http_listen = if standalone {
        "0.0.0.0:7480"
    } else {
        "127.0.0.1:7480"
    };
    let http_addr: SocketAddr = std::env::var("NAS_RELAY_HTTP_LISTEN")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| default_http_listen.to_string())
        .parse()?;
    let stun_addr = match stun::parse_stun_listen_env(
        std::env::var("NAS_RELAY_STUN_LISTEN").ok().as_deref(),
    ) {
        Ok(addr) => addr,
        Err(err) => {
            eprintln!("nas-relay-edge WARNING: {err}; UDP STUN disabled");
            None
        }
    };

    let edge = if standalone {
        let srv = RelayEdgeServer::new_standalone();
        if !edge_secret.trim().is_empty() {
            srv.set_shared_secret(Some(edge_secret.clone()));
        }
        srv
    } else {
        RelayEdgeServer::new()
    };
    edge.set_edge_identity(&edge_id, &region);
    edge.set_max_tunnels(max_tunnels.max(1) as usize);
    edge.set_min_protocol_version(min_protocol_version);
    edge.set_trust_cf_header(trust_cf_header);
    match parse_portal_url_env(std::env::var("NAS_RELAY_PORTAL_URL").ok().as_deref()) {
        PortalUrlConfig::Auto => {}
        PortalUrlConfig::Disabled => edge.set_portal_url(None),
        PortalUrlConfig::Custom(url) => edge.set_portal_url(Some(url)),
    }

    let mut cached_tls: Option<TlsConnector> = None;
    let mut telemetry_sampler =
        sys_metrics::EdgeTelemetrySampler::new(edge.total_bytes_metered());
    let mut initial_sync_ran = false;
    if coordinator_sync_enabled && addr.port() != 0 {
        initial_sync_ran = true;
        match perform_coordinator_sync_tick(
            &coord_url,
            &edge_secret,
            &edge_id,
            &region,
            &label,
            &public_ip,
            &public_ipv6,
            addr.port(),
            max_tunnels,
            &edge,
            &mut telemetry_sampler,
            &mut cached_tls,
        )
        .await
        {
            Ok(()) => {
                println!("  initial coordinator sync completed before tunnel bind");
            }
            Err(err) => {
                eprintln!(
                    "nas-relay-edge WARNING: initial coordinator sync failed: {err}; starting normally and retrying every {}s",
                    COORDINATOR_SYNC_INTERVAL.as_secs()
                );
            }
        }
    }

    let shutdown = CancellationToken::new();
    let bound = edge.serve(addr, shutdown.clone()).await?;
    let http_bound = edge
        .serve_http_ingress(http_addr, is_official, shutdown.clone())
        .await?;
    let (stun_status, stun_handle) = match stun_addr {
        Some(listen_addr) => match stun::spawn_stun_server(listen_addr, shutdown.clone()).await {
            Ok((bound_stun, handle)) => (bound_stun.to_string(), Some(handle)),
            Err(err) => {
                eprintln!(
                    "nas-relay-edge WARNING: failed to bind UDP STUN responder on {listen_addr}: {err}; continuing without STUN"
                );
                (format!("failed({listen_addr})"), None)
            }
        },
        None => ("disabled".to_string(), None),
    };
    let mode_label = if standalone {
        "standalone (unlimited)"
    } else {
        "coordinated"
    };
    println!(
        "nas-relay-edge [{edge_id} / {region} / {mode_label}] tunnel={bound} http_ingress={http_bound} stun={stun_status} official={is_official} max_tunnels={} min_proto={}",
        edge.max_tunnels(),
        edge.min_protocol_version()
    );

    if coordinator_sync_enabled {
        println!(
            "  coordinator sync enabled -> {coord_url} ({}s interval)",
            COORDINATOR_SYNC_INTERVAL.as_secs()
        );
        let sync_edge = edge.clone();
        let sync_stop = shutdown.clone();
        let listen_port = bound.port();
        tokio::spawn(async move {
            let mut interval = make_coordinator_sync_interval(initial_sync_ran);
            loop {
                tokio::select! {
                    _ = sync_stop.cancelled() => break,
                    _ = interval.tick() => {
                        if let Err(err) = perform_coordinator_sync_tick(
                            &coord_url,
                            &edge_secret,
                            &edge_id,
                            &region,
                            &label,
                            &public_ip,
                            &public_ipv6,
                            listen_port,
                            max_tunnels,
                            &sync_edge,
                            &mut telemetry_sampler,
                            &mut cached_tls,
                        )
                        .await
                        {
                            eprintln!("relay-edge heartbeat sync error: {err}");
                        }
                    }
                }
            }
        });
    }

    wait_for_shutdown_signal().await?;
    shutdown.cancel();
    if let Some(handle) = stun_handle {
        let _ = tokio::time::timeout(Duration::from_secs(2), handle).await;
    }
    Ok(())
}

async fn wait_for_shutdown_signal() -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sigterm = signal(SignalKind::terminate())?;
        tokio::select! {
            res = tokio::signal::ctrl_c() => res,
            _ = sigterm.recv() => Ok(()),
        }
    }
    #[cfg(not(unix))]
    {
        tokio::signal::ctrl_c().await
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CoordinatorScheme {
    Http,
    Https,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CoordinatorEndpoint {
    scheme: CoordinatorScheme,
    host: String,
    port: u16,
    host_header: String,
    heartbeat_path: String,
}

fn parse_coordinator_url(raw: &str) -> Result<CoordinatorEndpoint, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("coordinator URL is empty".to_string());
    }
    if trimmed.bytes().any(|b| b.is_ascii_control() || b.is_ascii_whitespace()) {
        return Err("coordinator URL contains whitespace or control characters".to_string());
    }

    let (scheme, default_port, after_scheme) = if let Some(idx) = trimmed.find("://") {
        let scheme_raw = &trimmed[..idx];
        let rest = &trimmed[idx + 3..];
        if scheme_raw.eq_ignore_ascii_case("https") {
            (CoordinatorScheme::Https, 443u16, rest)
        } else if scheme_raw.eq_ignore_ascii_case("http") {
            (CoordinatorScheme::Http, 80u16, rest)
        } else {
            return Err(format!("unsupported coordinator URL scheme `{scheme_raw}`"));
        }
    } else {
        (CoordinatorScheme::Http, 80u16, trimmed)
    };

    // Strip any fragment or query string from the base URL.
    let no_frag = after_scheme.split('#').next().unwrap_or(after_scheme);
    let no_query = no_frag.split('?').next().unwrap_or(no_frag);

    let (authority, raw_path) = match no_query.find('/') {
        Some(idx) => (&no_query[..idx], &no_query[idx..]),
        None => (no_query, ""),
    };
    if authority.is_empty() {
        return Err("coordinator URL missing host".to_string());
    }
    if authority.contains('@') {
        return Err("coordinator URL must not contain userinfo".to_string());
    }

    let (host, port, is_ipv6) = if let Some(after_open) = authority.strip_prefix('[') {
        let Some(close_idx) = after_open.find(']') else {
            return Err("coordinator URL has unterminated IPv6 bracket".to_string());
        };
        let ipv6_host = &after_open[..close_idx];
        if ipv6_host.is_empty() {
            return Err("coordinator URL has empty IPv6 host".to_string());
        }
        let remainder = &after_open[close_idx + 1..];
        let port = if remainder.is_empty() {
            default_port
        } else if let Some(port_str) = remainder.strip_prefix(':') {
            parse_nonzero_port(port_str)?
        } else {
            return Err("coordinator URL has trailing characters after IPv6 host".to_string());
        };
        (ipv6_host.to_ascii_lowercase(), port, true)
    } else if let Some((h, port_str)) = authority.split_once(':') {
        if port_str.contains(':') {
            return Err("IPv6 literals in coordinator URL must be enclosed in brackets".to_string());
        }
        if h.is_empty() {
            return Err("coordinator URL missing host before port".to_string());
        }
        let port = parse_nonzero_port(port_str)?;
        (h.to_ascii_lowercase(), port, false)
    } else {
        (authority.to_ascii_lowercase(), default_port, false)
    };

    let host_header = if is_ipv6 {
        if port == default_port {
            format!("[{host}]")
        } else {
            format!("[{host}]:{port}")
        }
    } else if port == default_port {
        host.clone()
    } else {
        format!("{host}:{port}")
    };

    let clean_path = raw_path.trim_end_matches('/');
    let heartbeat_path = if clean_path.is_empty() {
        HEARTBEAT_ENDPOINT_SUFFIX.to_string()
    } else if clean_path.ends_with(HEARTBEAT_ENDPOINT_SUFFIX) {
        clean_path.to_string()
    } else {
        format!("{clean_path}{HEARTBEAT_ENDPOINT_SUFFIX}")
    };

    Ok(CoordinatorEndpoint {
        scheme,
        host,
        port,
        host_header,
        heartbeat_path,
    })
}

fn parse_nonzero_port(raw: &str) -> Result<u16, String> {
    if raw.is_empty() {
        return Err("coordinator URL has empty port".to_string());
    }
    let port: u16 = raw
        .parse()
        .map_err(|_| format!("invalid port `{raw}` in coordinator URL"))?;
    if port == 0 {
        return Err("coordinator URL port must be non-zero".to_string());
    }
    Ok(port)
}

fn parse_pem_certificates(pem_bundle: &str) -> Vec<CertificateDer<'static>> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let mut certs = Vec::new();
    let mut cursor = pem_bundle;
    while let Some(start) = cursor.find(BEGIN) {
        let after_begin = &cursor[start + BEGIN.len()..];
        let Some(end) = after_begin.find(END) else {
            break;
        };
        let b64: String = after_begin[..end]
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        if let Ok(der) = STANDARD.decode(&b64) {
            certs.push(CertificateDer::from(der));
        }
        cursor = &after_begin[end + END.len()..];
    }
    certs
}

fn build_system_tls_connector() -> Result<TlsConnector, String> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let mut roots = RootCertStore::empty();
    let mut loaded_any = false;

    if let Ok(custom_ca) = std::env::var("NAS_RELAY_CA_FILE") {
        let trimmed = custom_ca.trim();
        if !trimmed.is_empty() {
            let content = std::fs::read_to_string(trimmed)
                .map_err(|e| format!("failed to read NAS_RELAY_CA_FILE `{trimmed}`: {e}"))?;
            let certs = parse_pem_certificates(&content);
            let (added, _) = roots.add_parsable_certificates(certs);
            if added == 0 {
                return Err(format!(
                    "NAS_RELAY_CA_FILE `{trimmed}` contained no valid PEM certificates"
                ));
            }
            loaded_any = true;
        }
    }

    let mut candidates: Vec<String> = Vec::new();
    if let Ok(env_path) = std::env::var("SSL_CERT_FILE") {
        if !env_path.trim().is_empty() {
            candidates.push(env_path);
        }
    }
    for default_path in [
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/pki/tls/certs/ca-bundle.crt",
        "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
        "/etc/ssl/ca-bundle.pem",
        "/etc/ssl/cert.pem",
    ] {
        candidates.push(default_path.to_string());
    }

    for path in candidates {
        if let Ok(content) = std::fs::read_to_string(&path) {
            let certs = parse_pem_certificates(&content);
            if !certs.is_empty() {
                let (added, _) = roots.add_parsable_certificates(certs);
                if added > 0 {
                    loaded_any = true;
                    break;
                }
            }
        }
    }

    if !loaded_any {
        return Err("could not load system CA root certificates for HTTPS coordinator sync".to_string());
    }

    let cfg = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(TlsConnector::from(Arc::new(cfg)))
}

async fn send_http1_request<S>(
    stream: &mut S,
    wire: &[u8],
) -> Result<(u16, Vec<u8>), Box<dyn std::error::Error + Send + Sync>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    tokio::time::timeout(HEARTBEAT_IO_TIMEOUT, stream.write_all(wire)).await??;
    tokio::time::timeout(HEARTBEAT_IO_TIMEOUT, stream.flush()).await??;

    let mut raw_resp = Vec::new();
    let mut buf = [0u8; 8192];
    let read_res: std::io::Result<()> = tokio::time::timeout(HEARTBEAT_IO_TIMEOUT, async {
        loop {
            match stream.read(&mut buf).await {
                Ok(0) => return Ok(()),
                Ok(n) => {
                    if raw_resp.len().saturating_add(n) > MAX_HEARTBEAT_RESPONSE_BYTES {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "coordinator HTTP response exceeded maximum allowed size",
                        ));
                    }
                    raw_resp.extend_from_slice(&buf[..n]);
                }
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof && !raw_resp.is_empty() => {
                    // Some proxies close TLS without close_notify after sending the complete HTTP body;
                    // `parse_http1_response` validates Content-Length / chunked terminator completeness.
                    return Ok(());
                }
                Err(e) => return Err(e),
            }
        }
    })
    .await?;
    read_res?;

    parse_http1_response(&raw_resp).map_err(Into::into)
}

fn parse_http1_response(raw: &[u8]) -> Result<(u16, Vec<u8>), String> {
    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| "malformed HTTP response".to_string())?;
    let head = std::str::from_utf8(&raw[..sep])
        .map_err(|_| "non-UTF8 HTTP response headers".to_string())?;
    let mut lines = head.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| "empty HTTP status line".to_string())?;
    let mut status_parts = status_line.split_whitespace();
    let version = status_parts
        .next()
        .ok_or_else(|| "missing HTTP version".to_string())?;
    if !version.starts_with("HTTP/1.") {
        return Err(format!("unsupported HTTP version `{version}`"));
    }
    let status: u16 = status_parts
        .next()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| format!("invalid HTTP status line `{status_line}`"))?;

    let mut is_chunked = false;
    let mut content_length: Option<usize> = None;
    for line in lines {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        if key.eq_ignore_ascii_case("transfer-encoding") {
            if val
                .split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("chunked"))
            {
                is_chunked = true;
            }
        } else if key.eq_ignore_ascii_case("content-length") {
            let parsed = val
                .parse::<usize>()
                .map_err(|_| format!("invalid Content-Length `{val}`"))?;
            if let Some(prev) = content_length {
                if prev != parsed {
                    return Err("conflicting Content-Length headers".to_string());
                }
            } else {
                content_length = Some(parsed);
            }
        }
    }

    let body_raw = &raw[sep + 4..];
    let body = if is_chunked {
        decode_http_chunked(body_raw)?
    } else if let Some(len) = content_length {
        if body_raw.len() < len {
            return Err(format!(
                "truncated HTTP body (expected {len} bytes, got {})",
                body_raw.len()
            ));
        }
        body_raw[..len].to_vec()
    } else {
        body_raw.to_vec()
    };
    Ok((status, body))
}

fn decode_http_chunked(mut input: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut found_terminator = false;
    loop {
        let Some(crlf) = input.windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let size_str = std::str::from_utf8(&input[..crlf])
            .map_err(|_| "invalid UTF-8 in chunk size".to_string())?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let size = usize::from_str_radix(size_str, 16)
            .map_err(|_| format!("invalid chunk size `{size_str}`"))?;
        input = &input[crlf + 2..];
        if size == 0 {
            found_terminator = true;
            break;
        }
        if input.len() < size + 2 {
            return Err("truncated chunked HTTP body".to_string());
        }
        out.extend_from_slice(&input[..size]);
        if &input[size..size + 2] != b"\r\n" {
            return Err("malformed chunked HTTP framing".to_string());
        }
        input = &input[size + 2..];
    }
    if !found_terminator {
        return Err("incomplete chunked HTTP body (missing 0 terminator)".to_string());
    }
    Ok(out)
}

fn ensure_coordinator_tls_connector(
    coord_url: &str,
    cached_tls: &mut Option<TlsConnector>,
) -> Result<(), String> {
    if matches!(
        parse_coordinator_url(coord_url),
        Ok(CoordinatorEndpoint {
            scheme: CoordinatorScheme::Https,
            ..
        })
    ) && cached_tls.is_none()
    {
        *cached_tls = Some(build_system_tls_connector()?);
    }
    Ok(())
}

fn make_coordinator_sync_interval(initial_sync_ran: bool) -> tokio::time::Interval {
    let mut interval = if initial_sync_ran {
        tokio::time::interval_at(
            tokio::time::Instant::now() + COORDINATOR_SYNC_INTERVAL,
            COORDINATOR_SYNC_INTERVAL,
        )
    } else {
        tokio::time::interval(COORDINATOR_SYNC_INTERVAL)
    };
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    interval
}

#[allow(clippy::too_many_arguments)]
async fn perform_coordinator_sync_tick(
    coord_url: &str,
    edge_secret: &str,
    edge_id: &str,
    region: &str,
    label: &str,
    public_ip: &str,
    public_ipv6: &str,
    listen_port: u16,
    max_tunnels: i64,
    edge: &RelayEdgeServer,
    telemetry_sampler: &mut sys_metrics::EdgeTelemetrySampler,
    cached_tls: &mut Option<TlsConnector>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    ensure_coordinator_tls_connector(coord_url, cached_tls)?;
    let telemetry = telemetry_sampler.sample(edge.total_bytes_metered());
    push_heartbeat_and_sync_with_telemetry(
        coord_url,
        edge_secret,
        edge_id,
        region,
        label,
        public_ip,
        public_ipv6,
        listen_port,
        max_tunnels,
        edge,
        &telemetry,
        cached_tls.as_ref(),
    )
    .await
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
async fn push_heartbeat_and_sync(
    coord_url: &str,
    edge_secret: &str,
    edge_id: &str,
    region: &str,
    label: &str,
    public_ip: &str,
    public_ipv6: &str,
    listen_port: u16,
    max_tunnels: i64,
    edge: &RelayEdgeServer,
    tls_connector: Option<&TlsConnector>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let default_telemetry = sys_metrics::EdgeTelemetrySnapshot::default();
    push_heartbeat_and_sync_with_telemetry(
        coord_url,
        edge_secret,
        edge_id,
        region,
        label,
        public_ip,
        public_ipv6,
        listen_port,
        max_tunnels,
        edge,
        &default_telemetry,
        tls_connector,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn push_heartbeat_and_sync_with_telemetry(
    coord_url: &str,
    edge_secret: &str,
    edge_id: &str,
    region: &str,
    label: &str,
    public_ip: &str,
    public_ipv6: &str,
    listen_port: u16,
    max_tunnels: i64,
    edge: &RelayEdgeServer,
    telemetry: &sys_metrics::EdgeTelemetrySnapshot,
    tls_connector: Option<&TlsConnector>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let deltas = edge.take_usage_deltas();
    let alias_hits = edge.take_alias_hits();
    let res = push_heartbeat_and_sync_inner(
        coord_url,
        edge_secret,
        edge_id,
        region,
        label,
        public_ip,
        public_ipv6,
        listen_port,
        max_tunnels,
        edge,
        telemetry,
        &deltas,
        &alias_hits,
        tls_connector,
    )
    .await;
    if res.is_err() {
        edge.restore_usage_deltas(&deltas);
        edge.restore_alias_hits(&alias_hits);
    }
    res
}

#[allow(clippy::too_many_arguments)]
async fn push_heartbeat_and_sync_inner(
    coord_url: &str,
    edge_secret: &str,
    edge_id: &str,
    region: &str,
    label: &str,
    public_ip: &str,
    public_ipv6: &str,
    listen_port: u16,
    max_tunnels: i64,
    edge: &RelayEdgeServer,
    telemetry: &sys_metrics::EdgeTelemetrySnapshot,
    deltas: &HashMap<String, i64>,
    alias_hits: &HashMap<String, u64>,
    tls_connector: Option<&TlsConnector>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let endpoint = parse_coordinator_url(coord_url)?;
    if edge_secret.contains('\r') || edge_secret.contains('\n') {
        return Err("edge secret contains invalid control characters".into());
    }

    let mesh_rtts = edge.active_tunnel_rtts();
    let avg_rtt_ms: i64 = if mesh_rtts.is_empty() {
        0
    } else {
        let sum: u64 = mesh_rtts.values().map(|&v| v as u64).sum();
        ((sum + (mesh_rtts.len() as u64 / 2)) / mesh_rtts.len() as u64) as i64
    };
    let mut body = serde_json::json!({
        "edge_id": edge_id,
        "region": region,
        "label": label,
        "public_ip": public_ip.trim(),
        "public_ipv6": public_ipv6.trim(),
        "listen_port": listen_port,
        "max_tunnels": max_tunnels,
        "active_tunnels": edge.active_tunnel_count() as i64,
        "active_streams": edge.active_stream_count() as i64,
        "bytes_relayed": edge.total_bytes_metered() as i64,
        "bandwidth_mbps": telemetry.bandwidth_mbps.max(0),
        "bandwidth_kbps": telemetry.bandwidth_kbps.max(0),
        "mem_used_mb": telemetry.mem_used_mb.max(0),
        "mem_total_mb": telemetry.mem_total_mb.max(0),
        "avg_rtt_ms": avg_rtt_ms,
        "mesh_rtts": mesh_rtts,
        "usage_deltas": deltas,
        "alias_hits": alias_hits,
    });
    if let Some(obj) = body.as_object_mut() {
        if let Some(cpu) = telemetry.cpu_pct {
            obj.insert("cpu_pct".to_string(), serde_json::json!(cpu));
        }
        if let Some(load) = telemetry.load_1m {
            obj.insert("load_1m".to_string(), serde_json::json!(load));
        }
    }
    let payload = body.to_string();

    let req = format!(
        "POST {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: nas-relay-edge/0.1\r\nAccept: application/json\r\nAccept-Encoding: identity\r\nX-Edge-Secret: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        endpoint.heartbeat_path,
        endpoint.host_header,
        edge_secret,
        payload.len(),
        payload,
    );

    let tcp = tokio::time::timeout(
        HEARTBEAT_IO_TIMEOUT,
        TcpStream::connect((endpoint.host.as_str(), endpoint.port)),
    )
    .await??;

    let (status, body) = match endpoint.scheme {
        CoordinatorScheme::Http => {
            let mut stream = tcp;
            send_http1_request(&mut stream, req.as_bytes()).await?
        }
        CoordinatorScheme::Https => {
            let owned_connector;
            let connector = match tls_connector {
                Some(c) => c,
                None => {
                    owned_connector = build_system_tls_connector()?;
                    &owned_connector
                }
            };
            let server_name = ServerName::try_from(endpoint.host.clone())
                .map_err(|_| format!("invalid TLS server name `{}`", endpoint.host))?;
            let mut tls =
                tokio::time::timeout(HEARTBEAT_IO_TIMEOUT, connector.connect(server_name, tcp))
                    .await??;
            send_http1_request(&mut tls, req.as_bytes()).await?
        }
    };

    if !(200..300).contains(&status) {
        return Err(format!("coordinator returned HTTP {status}").into());
    }

    let json: serde_json::Value = serde_json::from_slice(&body)?;
    if json.get("ok").and_then(|v| v.as_bool()) == Some(false) {
        return Err("coordinator returned ok=false".into());
    }

    if let Some(bans) = json["banned_meshes"].as_array() {
        let list: Vec<String> = bans
            .iter()
            .filter_map(|v| v.as_str().map(String::from))
            .collect();
        let killed = edge.sync_banned_meshes(&list);
        if killed > 0 {
            println!("relay-edge sync terminated {killed} banned tunnel(s)");
        }
    }
    if let Some(aliases_obj) = json["aliases"].as_object() {
        let aliases: HashMap<String, String> = aliases_obj
            .iter()
            .filter_map(|(alias, mesh_val)| {
                mesh_val
                    .as_str()
                    .map(|mesh_label| (alias.clone(), mesh_label.to_string()))
            })
            .collect();
        edge.sync_aliases(&aliases);
    }
    if let Some(quotas) = json["quotas"].as_array() {
        for q in quotas {
            let rem = q["remaining_bytes"]
                .as_u64()
                .or_else(|| q["remaining_bytes"].as_i64().map(|v| v.max(0) as u64));
            let cap_mbps = q["speed_cap_mbps"]
                .as_u64()
                .map(|v| v.min(u32::MAX as u64) as u32)
                .or_else(|| {
                    q["speed_cap_mbps"]
                        .as_i64()
                        .map(|v| v.clamp(0, u32::MAX as i64) as u32)
                })
                .unwrap_or(0);
            if let (Some(m), Some(rem)) = (q["mesh_id"].as_str(), rem) {
                edge.seed_quota_with_cap(m, rem, cap_mbps);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use nas_mesh::TunnelRuntimeStatus;
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    #[test]
    fn parse_min_protocol_version_defaults_and_bounds() {
        assert_eq!(parse_min_protocol_version(None), 1);
        assert_eq!(parse_min_protocol_version(Some("")), 1);
        assert_eq!(parse_min_protocol_version(Some("0")), 1);
        assert_eq!(parse_min_protocol_version(Some("invalid")), 1);
        assert_eq!(parse_min_protocol_version(Some(" 2 ")), 2);
        assert_eq!(parse_min_protocol_version(Some("3")), 3);
    }

    #[test]
    fn parse_max_tunnels_defaults_and_clamps_and_wires_edge() {
        assert_eq!(parse_max_tunnels(None), 500);
        assert_eq!(parse_max_tunnels(Some("")), 500);
        assert_eq!(parse_max_tunnels(Some("invalid")), 500);
        assert_eq!(parse_max_tunnels(Some("0")), 1);
        assert_eq!(parse_max_tunnels(Some("-25")), 1);
        assert_eq!(parse_max_tunnels(Some(" 250 ")), 250);

        let edge = RelayEdgeServer::new();
        edge.set_max_tunnels(parse_max_tunnels(Some("42")) as usize);
        assert_eq!(edge.max_tunnels(), 42);
    }

    #[test]
    fn tunnel_runtime_status_deserializes_legacy_json_without_protocol_fields() {
        let legacy_json = serde_json::json!({
            "running": true,
            "connected": false,
            "relay_addr": "127.0.0.1:7443",
            "is_official_relay": true,
            "session_id": "",
            "mesh_id": "mesh_a6ad11cb5a3325d6",
            "mesh_dns_label": "mesh-a6ad11cb5a3325d6",
            "remaining_bytes": 0,
            "active_streams": 0,
            "reconnect_count": 0,
            "last_error": "",
        })
        .to_string();
        let parsed: TunnelRuntimeStatus = serde_json::from_str(&legacy_json).unwrap();
        assert_eq!(parsed.server_protocol_version, 0);
        assert!(parsed.negotiated_capabilities.is_empty());
    }

    #[test]
    fn parse_coordinator_url_supports_http_https_ports_ipv6_and_paths() {
        let http_def = parse_coordinator_url("http://coord.nasdroid.com").unwrap();
        assert_eq!(http_def.scheme, CoordinatorScheme::Http);
        assert_eq!(http_def.host, "coord.nasdroid.com");
        assert_eq!(http_def.port, 80);
        assert_eq!(http_def.host_header, "coord.nasdroid.com");
        assert_eq!(http_def.heartbeat_path, "/v1/edge/heartbeat");

        let https_def = parse_coordinator_url("HTTPS://Coord.Nasdroid.Com/").unwrap();
        assert_eq!(https_def.scheme, CoordinatorScheme::Https);
        assert_eq!(https_def.host, "coord.nasdroid.com");
        assert_eq!(https_def.port, 443);
        assert_eq!(https_def.host_header, "coord.nasdroid.com");
        assert_eq!(https_def.heartbeat_path, "/v1/edge/heartbeat");

        let https_custom =
            parse_coordinator_url("https://coord.nasdroid.com:8444/api/coord/?x=1#frag").unwrap();
        assert_eq!(https_custom.scheme, CoordinatorScheme::Https);
        assert_eq!(https_custom.host, "coord.nasdroid.com");
        assert_eq!(https_custom.port, 8444);
        assert_eq!(https_custom.host_header, "coord.nasdroid.com:8444");
        assert_eq!(https_custom.heartbeat_path, "/api/coord/v1/edge/heartbeat");

        let full_path =
            parse_coordinator_url("https://coord.nasdroid.com:443/v1/edge/heartbeat/").unwrap();
        assert_eq!(full_path.host_header, "coord.nasdroid.com");
        assert_eq!(full_path.heartbeat_path, "/v1/edge/heartbeat");

        let ipv6_http = parse_coordinator_url("http://[::1]:8444/sub").unwrap();
        assert_eq!(ipv6_http.scheme, CoordinatorScheme::Http);
        assert_eq!(ipv6_http.host, "::1");
        assert_eq!(ipv6_http.port, 8444);
        assert_eq!(ipv6_http.host_header, "[::1]:8444");
        assert_eq!(ipv6_http.heartbeat_path, "/sub/v1/edge/heartbeat");

        let ipv6_https = parse_coordinator_url("https://[2001:db8::1]").unwrap();
        assert_eq!(ipv6_https.scheme, CoordinatorScheme::Https);
        assert_eq!(ipv6_https.host, "2001:db8::1");
        assert_eq!(ipv6_https.port, 443);
        assert_eq!(ipv6_https.host_header, "[2001:db8::1]");
        assert_eq!(ipv6_https.heartbeat_path, "/v1/edge/heartbeat");

        let legacy_bare = parse_coordinator_url("127.0.0.1:8444").unwrap();
        assert_eq!(legacy_bare.scheme, CoordinatorScheme::Http);
        assert_eq!(legacy_bare.host, "127.0.0.1");
        assert_eq!(legacy_bare.port, 8444);
        assert_eq!(legacy_bare.host_header, "127.0.0.1:8444");
        assert_eq!(legacy_bare.heartbeat_path, "/v1/edge/heartbeat");

        for bad in [
            "",
            "   ",
            "ftp://coord.nasdroid.com",
            "http://",
            "https://:443",
            "http://coord.nasdroid.com:0",
            "http://coord.nasdroid.com:99999",
            "http://coord.nasdroid.com:abc",
            "http://[::1",
            "http://2001:db8::1:8444",
            "http://user:pass@coord.nasdroid.com",
            "http://bad host.example",
        ] {
            assert!(
                parse_coordinator_url(bad).is_err(),
                "expected invalid coordinator URL `{bad}` to be rejected"
            );
        }
    }

    #[test]
    fn parse_http1_response_handles_content_length_chunked_and_truncation() {
        let cl = b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\n{\"ok\":true}";
        let (st, body) = parse_http1_response(cl).unwrap();
        assert_eq!(st, 200);
        assert_eq!(body, br#"{"ok":true}"#);

        let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\n{\"ok\"\r\n6\r\n:true}\r\n0\r\n\r\n";
        let (st_c, body_c) = parse_http1_response(chunked).unwrap();
        assert_eq!(st_c, 200);
        assert_eq!(body_c, br#"{"ok":true}"#);

        // Truncated Content-Length and missing chunked 0-terminator MUST fail
        let cl_trunc = b"HTTP/1.1 200 OK\r\nContent-Length: 50\r\n\r\n{\"ok\":true}";
        assert!(parse_http1_response(cl_trunc).is_err());

        let chunked_trunc = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n";
        assert!(parse_http1_response(chunked_trunc).is_err());
    }

    async fn read_full_http_request<S: AsyncRead + Unpin>(stream: &mut S) -> (String, String) {
        let mut raw = Vec::new();
        let mut buf = [0u8; 4096];
        let mut header_end: Option<usize> = None;
        let mut content_len: usize = 0;

        loop {
            let n = stream.read(&mut buf).await.unwrap();
            if n == 0 {
                break;
            }
            raw.extend_from_slice(&buf[..n]);
            if header_end.is_none() {
                if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                    header_end = Some(pos + 4);
                    let head = String::from_utf8_lossy(&raw[..pos]);
                    for line in head.lines() {
                        if let Some((k, v)) = line.split_once(':') {
                            if k.trim().eq_ignore_ascii_case("content-length") {
                                content_len = v.trim().parse().unwrap_or(0);
                            }
                        }
                    }
                }
            }
            if let Some(hend) = header_end {
                if raw.len() >= hend + content_len {
                    break;
                }
            }
        }
        let hend = header_end.expect("expected valid HTTP request headers");
        let head = String::from_utf8_lossy(&raw[..hend - 4]).to_string();
        let body = String::from_utf8_lossy(&raw[hend..hend + content_len]).to_string();
        (head, body)
    }

    #[tokio::test]
    async fn heartbeat_sends_usage_deltas_seeds_quotas_and_restores_on_errors() {
        let mesh_id = "mesh_0123456789abcdef";
        let edge = RelayEdgeServer::new();
        edge.seed_quota(mesh_id, 1_000_000);
        edge.restore_usage_deltas(&HashMap::from([(mesh_id.to_string(), 250_000)]));

        // 1. Successful HTTP heartbeat with chunked response + custom base path prefix
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let (head, body) = read_full_http_request(&mut sock).await;
            assert!(
                head.starts_with("POST /coord/v1/edge/heartbeat HTTP/1.1"),
                "unexpected request line: {head}"
            );
            assert!(head.contains("X-Edge-Secret: secret-123"));
            let req_json: serde_json::Value = serde_json::from_str(&body).unwrap();
            assert_eq!(req_json["usage_deltas"][mesh_id], 250_000);

            let resp_body = serde_json::json!({
                "ok": true,
                "banned_meshes": [],
                "aliases": { "mybox": "mesh-0123456789abcdef" },
                "quotas": [
                    { "mesh_id": mesh_id, "remaining_bytes": 750_000, "speed_cap_mbps": 50 }
                ]
            })
            .to_string();
            let split = resp_body.len() / 2;
            let c1 = &resp_body[..split];
            let c2 = &resp_body[split..];
            let wire = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{}\r\n{:x}\r\n{}\r\n0\r\n\r\n",
                c1.len(),
                c1,
                c2.len(),
                c2
            );
            sock.write_all(wire.as_bytes()).await.unwrap();
            sock.shutdown().await.unwrap();
        });

        push_heartbeat_and_sync(
            &format!("http://{addr}/coord"),
            "secret-123",
            "edge-test-1",
            "SG",
            "Test Edge",
            "203.0.113.10",
            "",
            7443,
            500,
            &edge,
            None,
        )
        .await
        .unwrap();
        server_task.await.unwrap();

        assert!(
            edge.take_usage_deltas().is_empty(),
            "usage deltas must stay drained after successful heartbeat"
        );
        assert_eq!(edge.remaining_quota(mesh_id), 750_000);
        assert_eq!(edge.speed_cap_mbps(mesh_id), 50);

        // 2. Non-2xx (503) response MUST restore usage_deltas and NOT clobber quota
        edge.restore_usage_deltas(&HashMap::from([(mesh_id.to_string(), 120_000)]));
        let listener_503 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_503 = listener_503.local_addr().unwrap();
        let server_503 = tokio::spawn(async move {
            let (mut sock, _) = listener_503.accept().await.unwrap();
            let (_head, body) = read_full_http_request(&mut sock).await;
            let req_json: serde_json::Value = serde_json::from_str(&body).unwrap();
            assert_eq!(req_json["usage_deltas"][mesh_id], 120_000);
            sock.write_all(
                b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 19\r\nConnection: close\r\n\r\n{\"error\":\"db_busy\"}",
            )
            .await
            .unwrap();
            sock.shutdown().await.unwrap();
        });

        let err_503 = push_heartbeat_and_sync(
            &format!("http://{addr_503}"),
            "secret-123",
            "edge-test-1",
            "SG",
            "Test Edge",
            "203.0.113.10",
            "",
            7443,
            500,
            &edge,
            None,
        )
        .await;
        server_503.await.unwrap();
        assert!(err_503.is_err(), "non-2xx heartbeat must return Err");
        assert_eq!(edge.remaining_quota(mesh_id), 750_000);

        // 3. Invalid JSON on 200 OK MUST also restore deltas (still accumulating 120_000 + 30_000)
        edge.restore_usage_deltas(&HashMap::from([(mesh_id.to_string(), 30_000)]));
        let listener_bad = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_bad = listener_bad.local_addr().unwrap();
        let server_bad = tokio::spawn(async move {
            let (mut sock, _) = listener_bad.accept().await.unwrap();
            let (_head, body) = read_full_http_request(&mut sock).await;
            let req_json: serde_json::Value = serde_json::from_str(&body).unwrap();
            assert_eq!(req_json["usage_deltas"][mesh_id], 150_000);
            sock.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\nnot-json",
            )
            .await
            .unwrap();
            sock.shutdown().await.unwrap();
        });

        let err_bad = push_heartbeat_and_sync(
            &format!("http://{addr_bad}"),
            "secret-123",
            "edge-test-1",
            "SG",
            "Test Edge",
            "203.0.113.10",
            "",
            7443,
            500,
            &edge,
            None,
        )
        .await;
        server_bad.await.unwrap();
        assert!(err_bad.is_err(), "invalid JSON body must return Err");

        // 4. Connection failure MUST also restore deltas
        let dead_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = dead_listener.local_addr().unwrap();
        drop(dead_listener);
        let err_conn = push_heartbeat_and_sync(
            &format!("http://{dead_addr}"),
            "secret-123",
            "edge-test-1",
            "SG",
            "Test Edge",
            "203.0.113.10",
            "",
            7443,
            500,
            &edge,
            None,
        )
        .await;
        assert!(err_conn.is_err(), "connection error must return Err");

        let restored = edge.take_usage_deltas();
        assert_eq!(
            restored.get(mesh_id).copied(),
            Some(150_000),
            "all unreported usage deltas must survive repeated failures"
        );
    }

    #[tokio::test]
    async fn heartbeat_supports_https_tls_end_to_end() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let cert_key = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert_der = cert_key.cert.der().clone();
        let key_der = rustls_pki_types::PrivateKeyDer::try_from(
            cert_key.signing_key.serialize_der(),
        )
        .unwrap();

        let server_cfg = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der.clone()], key_der)
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(server_cfg));

        let mut roots = RootCertStore::empty();
        roots.add(cert_der).unwrap();
        let client_cfg = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let connector = TlsConnector::from(Arc::new(client_cfg));

        let mesh_id = "mesh_fedcba9876543210";
        let edge = RelayEdgeServer::new();
        edge.seed_quota(mesh_id, 500_000);
        edge.restore_usage_deltas(&HashMap::from([(mesh_id.to_string(), 100_000)]));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server_task = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(tcp).await.unwrap();
            let (head, body) = read_full_http_request(&mut tls).await;
            assert!(
                head.starts_with("POST /v1/edge/heartbeat HTTP/1.1"),
                "unexpected HTTPS request line: {head}"
            );
            assert!(head.contains(&format!("Host: localhost:{port}")));
            let req_json: serde_json::Value = serde_json::from_str(&body).unwrap();
            assert_eq!(req_json["usage_deltas"][mesh_id], 100_000);

            let resp_body = serde_json::json!({
                "ok": true,
                "banned_meshes": [],
                "aliases": {},
                "quotas": [
                    { "mesh_id": mesh_id, "remaining_bytes": 400_000, "speed_cap_mbps": 100 }
                ]
            })
            .to_string();
            let wire = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                resp_body.len(),
                resp_body
            );
            tls.write_all(wire.as_bytes()).await.unwrap();
            tls.shutdown().await.unwrap();
        });

        push_heartbeat_and_sync(
            &format!("https://localhost:{port}"),
            "tls-edge-secret",
            "edge-tls-1",
            "US",
            "TLS Edge",
            "203.0.113.20",
            "",
            7443,
            500,
            &edge,
            Some(&connector),
        )
        .await
        .unwrap();
        server_task.await.unwrap();

        assert!(edge.take_usage_deltas().is_empty());
        assert_eq!(edge.remaining_quota(mesh_id), 400_000);
        assert_eq!(edge.speed_cap_mbps(mesh_id), 100);
    }

    #[tokio::test]
    async fn heartbeat_sync_applies_and_updates_speed_cap_mbps() {
        let mesh_a = "mesh_1111222233334444";
        let mesh_b = "mesh_5555666677778888";
        let mesh_c = "mesh_9999aaaabbbbcccc";
        let edge = RelayEdgeServer::new();

        async fn serve_once(resp_json: serde_json::Value) -> (SocketAddr, tokio::task::JoinHandle<()>) {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let body = resp_json.to_string();
            let handle = tokio::spawn(async move {
                let (mut sock, _) = listener.accept().await.unwrap();
                let _ = read_full_http_request(&mut sock).await;
                let wire = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                sock.write_all(wire.as_bytes()).await.unwrap();
                sock.shutdown().await.unwrap();
            });
            (addr, handle)
        }

        // Sync 1: apply 10 Mbps to mesh_a, omitted cap (=0) to mesh_b, negative cap (=0) to mesh_c
        let (addr1, srv1) = serve_once(serde_json::json!({
            "ok": true,
            "banned_meshes": [],
            "aliases": {},
            "quotas": [
                { "mesh_id": mesh_a, "remaining_bytes": 2_000_000, "speed_cap_mbps": 10 },
                { "mesh_id": mesh_b, "remaining_bytes": 3_000_000 },
                { "mesh_id": mesh_c, "remaining_bytes": 4_000_000, "speed_cap_mbps": -5 }
            ]
        }))
        .await;
        push_heartbeat_and_sync(
            &format!("http://{addr1}"),
            "sec",
            "edge-cap-1",
            "SG",
            "Cap Edge",
            "203.0.113.30",
            "",
            7443,
            500,
            &edge,
            None,
        )
        .await
        .unwrap();
        srv1.await.unwrap();

        assert_eq!(edge.remaining_quota(mesh_a), 2_000_000);
        assert_eq!(edge.speed_cap_mbps(mesh_a), 10);
        assert_eq!(edge.speed_cap_mbps(mesh_b), 0);
        assert_eq!(edge.speed_cap_mbps(mesh_c), 0);

        // Sync 2: upgrade mesh_a to 50 Mbps, then drop to 0 (unlimited)
        let (addr2, srv2) = serve_once(serde_json::json!({
            "ok": true,
            "banned_meshes": [],
            "aliases": {},
            "quotas": [
                { "mesh_id": mesh_a, "remaining_bytes": 50_000_000, "speed_cap_mbps": 50 }
            ]
        }))
        .await;
        push_heartbeat_and_sync(
            &format!("http://{addr2}"),
            "sec",
            "edge-cap-1",
            "SG",
            "Cap Edge",
            "203.0.113.30",
            "",
            7443,
            500,
            &edge,
            None,
        )
        .await
        .unwrap();
        srv2.await.unwrap();
        assert_eq!(edge.speed_cap_mbps(mesh_a), 50);

        let (addr3, srv3) = serve_once(serde_json::json!({
            "ok": true,
            "banned_meshes": [],
            "aliases": {},
            "quotas": [
                { "mesh_id": mesh_a, "remaining_bytes": 50_000_000, "speed_cap_mbps": 0 }
            ]
        }))
        .await;
        push_heartbeat_and_sync(
            &format!("http://{addr3}"),
            "sec",
            "edge-cap-1",
            "SG",
            "Cap Edge",
            "203.0.113.30",
            "",
            7443,
            500,
            &edge,
            None,
        )
        .await
        .unwrap();
        srv3.await.unwrap();
        assert_eq!(edge.speed_cap_mbps(mesh_a), 0);
    }

    #[test]
    fn parse_portal_url_env_handles_auto_disabled_and_custom() {
        assert!(matches!(parse_portal_url_env(None), PortalUrlConfig::Auto));
        assert!(matches!(parse_portal_url_env(Some("  ")), PortalUrlConfig::Auto));
        assert!(matches!(parse_portal_url_env(Some("none")), PortalUrlConfig::Disabled));
        assert!(matches!(parse_portal_url_env(Some("OFF")), PortalUrlConfig::Disabled));
        assert!(matches!(
            parse_portal_url_env(Some("https://nas.example.com")),
            PortalUrlConfig::Custom(ref u) if u == "https://nas.example.com"
        ));
    }

    #[tokio::test]
    async fn heartbeat_sends_host_load_streams_and_bandwidth_telemetry() {
        let edge = RelayEdgeServer::new();
        let telemetry = sys_metrics::EdgeTelemetrySnapshot {
            bandwidth_kbps: 12_500,
            bandwidth_mbps: 13,
            cpu_pct: Some(37.4),
            mem_used_mb: 512,
            mem_total_mb: 2048,
            load_1m: Some(0.85),
        };

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let (_head, body) = read_full_http_request(&mut sock).await;
            let resp_body = r#"{"ok":true,"banned_meshes":[],"aliases":{},"quotas":[]}"#;
            let wire = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                resp_body.len(),
                resp_body
            );
            sock.write_all(wire.as_bytes()).await.unwrap();
            sock.shutdown().await.unwrap();
            serde_json::from_str::<serde_json::Value>(&body).unwrap()
        });

        push_heartbeat_and_sync_with_telemetry(
            &format!("http://{addr}"),
            "edge_sec",
            "us-buf-1",
            "US",
            "US East",
            "203.0.113.40",
            "",
            7443,
            500,
            &edge,
            &telemetry,
            None,
        )
        .await
        .unwrap();

        let sent = srv.await.unwrap();
        assert_eq!(sent["active_streams"], 0);
        assert_eq!(sent["bandwidth_kbps"], 12_500);
        assert_eq!(sent["bandwidth_mbps"], 13);
        assert_eq!(sent["cpu_pct"], 37.4);
        assert_eq!(sent["mem_used_mb"], 512);
        assert_eq!(sent["mem_total_mb"], 2048);
        assert_eq!(sent["load_1m"], 0.85);
    }

    #[tokio::test]
    async fn initial_sync_tick_prepopulates_quotas_reuses_tls_and_delays_second_interval_tick() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let cert_key = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert_der = cert_key.cert.der().clone();
        let key_der = rustls_pki_types::PrivateKeyDer::try_from(
            cert_key.signing_key.serialize_der(),
        )
        .unwrap();
        let server_cfg = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der.clone()], key_der)
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(server_cfg));

        let mut roots = RootCertStore::empty();
        roots.add(cert_der).unwrap();
        let client_cfg = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let mut cached_tls = Some(TlsConnector::from(Arc::new(client_cfg)));

        let mesh_id = "mesh_aaaa1111bbbb2222";
        let edge = RelayEdgeServer::new();
        let mut sampler = sys_metrics::EdgeTelemetrySampler::new(edge.total_bytes_metered());

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server_task = tokio::spawn(async move {
            for quota in [123_456u64, 654_321u64] {
                let (tcp, _) = listener.accept().await.unwrap();
                let mut tls = acceptor.accept(tcp).await.unwrap();
                let (_head, body) = read_full_http_request(&mut tls).await;
                let req_json: serde_json::Value = serde_json::from_str(&body).unwrap();
                assert_eq!(req_json["listen_port"], 7443);

                let resp_body = serde_json::json!({
                    "ok": true,
                    "banned_meshes": [],
                    "aliases": {},
                    "quotas": [
                        { "mesh_id": mesh_id, "remaining_bytes": quota, "speed_cap_mbps": 25 }
                    ]
                })
                .to_string();
                let wire = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    resp_body.len(),
                    resp_body
                );
                tls.write_all(wire.as_bytes()).await.unwrap();
                tls.shutdown().await.unwrap();
            }
        });

        // Initial pre-serve sync tick + second background-loop tick both reuse cached_tls
        perform_coordinator_sync_tick(
            &format!("https://localhost:{port}"),
            "sec",
            "edge-init-1",
            "SG",
            "Init Edge",
            "203.0.113.50",
            "",
            7443,
            500,
            &edge,
            &mut sampler,
            &mut cached_tls,
        )
        .await
        .unwrap();
        assert_eq!(edge.remaining_quota(mesh_id), 123_456);
        assert_eq!(edge.speed_cap_mbps(mesh_id), 25);
        assert!(cached_tls.is_some());

        perform_coordinator_sync_tick(
            &format!("https://localhost:{port}"),
            "sec",
            "edge-init-1",
            "SG",
            "Init Edge",
            "203.0.113.50",
            "",
            7443,
            500,
            &edge,
            &mut sampler,
            &mut cached_tls,
        )
        .await
        .unwrap();
        server_task.await.unwrap();
        assert_eq!(edge.remaining_quota(mesh_id), 654_321);

        // Background sync interval waits 30s when initial sync already ran, and ticks immediately otherwise
        let mut immediate = make_coordinator_sync_interval(false);
        assert!(
            tokio::time::timeout(Duration::from_millis(50), immediate.tick())
                .await
                .is_ok(),
            "interval should tick immediately when initial sync did not run"
        );
        let mut delayed = make_coordinator_sync_interval(true);
        assert!(
            tokio::time::timeout(Duration::from_millis(50), delayed.tick())
                .await
                .is_err(),
            "interval must wait 30s before second tick when initial sync already ran"
        );
    }

    #[test]
    fn set_edge_identity_wires_edge_id_and_region_on_relay_server() {
        let edge = RelayEdgeServer::new();
        assert_eq!(edge.edge_identity(), (String::new(), String::new()));

        edge.set_edge_identity("hk-1", "HK");
        assert_eq!(
            edge.edge_identity(),
            ("hk-1".to_string(), "HK".to_string())
        );

        let standalone = RelayEdgeServer::new_standalone();
        standalone.set_edge_identity("  self-hosted-1  ", " LAN ");
        assert_eq!(
            standalone.edge_identity(),
            ("self-hosted-1".to_string(), "LAN".to_string())
        );
    }
}
