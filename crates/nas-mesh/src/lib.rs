mod outbound;
mod status_page;

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Once, OnceLock};
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine;
use nas_proto::{
    decode_frame_body, decode_wire_frame_body, default_server_capabilities, encode_frame,
    encode_wire_frame, is_valid_mesh_id, mesh_dns_label, negotiate_capabilities,
    verify_auth_hello_signature, verify_device_pubkey_binding, verify_mesh_pubkey_binding,
    ControlFrame, MeshIdentity, WireFrame, CAP_BIN_DATA_V1, MAX_FRAME_BYTES,
    TUNNEL_PROTOCOL_VERSION,
};
use outbound::{
    tunnel_outbound_channel, StreamOutboundHandle, TryControlError, TunnelOutbound,
    PHONE_STREAM_OUT_CAP, RELAY_STREAM_OUT_CAP,
};
use rcgen::{
    CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose, PKCS_ECDSA_P256_SHA256,
};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::{DigitallySignedStruct, SignatureScheme};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, Semaphore};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tokio_util::sync::CancellationToken;

const RELAY_TLS_SNI: &str = "nasdroid-relay";
const TLS_HANDSHAKE_RECORD_TYPE: u8 = 0x16;

/// Strict pre-auth frame size cap for the initial `AuthHello` control frame (16 KiB).
const MAX_AUTH_HELLO_FRAME_BYTES: usize = 16 * 1024;
/// Maximum initial allocation / per-step incremental growth for length-prefixed frame bodies.
const FRAME_READ_CHUNK_BYTES: usize = 16 * 1024;
const MAX_DEVICE_ID_BYTES: usize = 128;
const MAX_AUTH_HELLO_CAPABILITIES: usize = 32;
const AUTH_HELLO_MAX_CLOCK_SKEW_SECS: u64 = 300;
const DEFAULT_MAX_TUNNELS: usize = 1024;
const DEFAULT_MAX_STREAMS_PER_TUNNEL: usize = 128;
const DEFAULT_MAX_HTTP_INGRESS_CONNS: usize = 2048;
const HTTP_INGRESS_REJECT_WRITER_CAP: usize = 128;
const DEFAULT_PER_IP_HANDSHAKE_MAX: usize = 60;
const DEFAULT_PER_IP_HANDSHAKE_WINDOW: Duration = Duration::from_secs(60);
const MAX_TRACKED_HANDSHAKE_IPS: usize = 10_000;
const HANDSHAKE_PRUNE_INTERVAL: Duration = Duration::from_secs(10);
const MAX_TRACKED_QUOTAS: usize = 50_000;
/// Maximum total bidirectional bytes permitted per quota-exempt WebRTC P2P signaling/bootstrap
/// stream (prevents bulk data smuggling over exempt endpoints when relay quota is exhausted).
pub const P2P_EXEMPT_STREAM_MAX_BYTES: u64 = 64 * 1024;
const TOKEN_BUCKET_BYTES_PER_MBPS: f64 = 125_000.0;
const TOKEN_BUCKET_BURST_SECS: f64 = 0.25;
const TOKEN_BUCKET_MIN_BURST_BYTES: f64 = 65_536.0;
const QUOTA_EXCEEDED_PLAIN_BODY: &str = "Official relay bandwidth quota exceeded (bidirectional metering). WebRTC P2P signaling remains available; top up, upgrade, or switch to a self-hosted relay.";
const RELAY_PING_PATH: &str = "/__nasdroid_relay_ping";

const STREAM_CHUNK_BYTES: usize = 16 * 1024;
const RELAY_STREAM_RX_CAP: usize = 256; // 256 * 16 KiB = 4 MiB per downstream HTTP stream
const PHONE_STREAM_RX_CAP: usize = 256; // 256 * 16 KiB = 4 MiB per local HTTP request stream
const RELAY_STREAM_STALL_TIMEOUT_SINGLE: Duration = Duration::from_millis(500);
const RELAY_STREAM_STALL_TIMEOUT_MULTI: Duration = Duration::from_millis(250);
const PHONE_LOCAL_RX_STALL_TIMEOUT: Duration = Duration::from_secs(2);
const ORPHAN_CLOSE_COOLDOWN: Duration = Duration::from_millis(500);
const ORPHAN_CLOSE_MAX_TRACKED: usize = 256;
const HTTP_HEADER_PEEK_LIMIT: usize = 32 * 1024;
const HTTP_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);
const TUNNEL_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const TUNNEL_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(20);
const TUNNEL_PONG_TIMEOUT: Duration = Duration::from_secs(30);
const TUNNEL_PONG_DATA_GRACE_EXTENSION: Duration = Duration::from_secs(20);
const TUNNEL_WRITE_FRAME_TIMEOUT: Duration = Duration::from_secs(45);
const TUNNEL_SHUTDOWN_WRITE_TIMEOUT: Duration = Duration::from_secs(1);
const TUNNEL_WRITER_TEARDOWN_TIMEOUT: Duration = Duration::from_secs(3);
const RELAY_TUNNEL_IDLE_TIMEOUT: Duration = Duration::from_secs(90);
const TUNNEL_BACKOFF_MIN: Duration = Duration::from_secs(2);
const TUNNEL_BACKOFF_MAX: Duration = Duration::from_secs(30);
const TUNNEL_BACKOFF_PROTOCOL_TOO_OLD: Duration = Duration::from_secs(60);

#[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
const TUNNEL_TCP_NOTSENT_LOWAT_BYTES: libc::c_int = 32 * 1024;
#[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
const TUNNEL_SO_SNDBUF_BYTES: libc::c_int = 256 * 1024;

/// Configure a port-7443 tunnel TCP socket to prevent kernel `Send-Q` bufferbloat.
///
/// Without `TCP_NOTSENT_LOWAT` and an explicit `SO_SNDBUF` cap, Linux auto-tunes kernel
/// `Send-Q` up to `tcp_wmem` max (4–16 MiB), letting bulk uploads queue megabytes ahead
/// of userspace strict-priority `Pong` and `StreamOpen` frames. Capping unsent bytes at
/// 32 KiB and `SO_SNDBUF` at 256 KiB preserves full BDP in-flight packets while keeping
/// control frames responsive on slow WAN links.
fn configure_tunnel_socket(stream: &TcpStream) {
    let _ = stream.set_nodelay(true);

    #[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
    {
        use std::os::fd::AsRawFd;

        #[cfg(any(target_os = "linux", target_os = "android"))]
        const TCP_NOTSENT_LOWAT_OPT: libc::c_int = 25;
        #[cfg(target_os = "macos")]
        const TCP_NOTSENT_LOWAT_OPT: libc::c_int = 0x201;

        let fd = stream.as_raw_fd();
        let lowat = TUNNEL_TCP_NOTSENT_LOWAT_BYTES;
        let sndbuf = TUNNEL_SO_SNDBUF_BYTES;
        unsafe {
            let _ = libc::setsockopt(
                fd,
                libc::IPPROTO_TCP,
                TCP_NOTSENT_LOWAT_OPT,
                (&lowat as *const libc::c_int).cast::<libc::c_void>(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
            let _ = libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_SNDBUF,
                (&sndbuf as *const libc::c_int).cast::<libc::c_void>(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
    }
}

#[derive(Debug, Error)]
pub enum MeshError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("protocol error: {0}")]
    Proto(#[from] nas_proto::ProtoError),
    #[error("authentication denied: {0}")]
    AuthDenied(String),
    #[error("invalid voucher code")]
    InvalidVoucher,
    #[error("unexpected frame from peer")]
    UnexpectedFrame,
    #[error("tunnel disconnected")]
    Disconnected,
}

fn normalize_mesh_key(mesh_id: &str) -> String {
    let trimmed = mesh_id.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    mesh_dns_label(trimmed)
}

/// Convert any mesh identifier (`mesh_<16hex>`, `mesh-<16hex>`, etc.) into the canonical
/// Coordinator format (`mesh_<16 lowercase hex>`) accepted by `nas_proto::is_valid_mesh_id`.
fn canonical_mesh_id(raw: &str) -> Option<String> {
    let trimmed = raw.trim().to_ascii_lowercase();
    if is_valid_mesh_id(&trimmed) {
        return Some(trimmed);
    }
    let label = mesh_dns_label(&trimmed);
    let hex_part = label.strip_prefix("mesh-")?;
    let candidate = format!("mesh_{hex_part}");
    if is_valid_mesh_id(&candidate) {
        Some(candidate)
    } else {
        None
    }
}

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn record_canonical_mesh_id(st: &mut RelayState, mesh_label: &str, raw_mesh_id: &str) {
    if !st.canonical_mesh_ids.contains_key(mesh_label)
        && st.canonical_mesh_ids.len() >= st.max_tracked_quotas
    {
        return;
    }
    if let Some(canon) = canonical_mesh_id(raw_mesh_id) {
        st.canonical_mesh_ids.insert(mesh_label.to_string(), canon);
    }
}

fn normalize_peer_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    }
}

struct IpWindowBucket {
    window_start: std::time::Instant,
    count: usize,
}

/// Bounded O(1)-lazy per-IP handshake rate limiter.
///
/// Tracks at most `max_tracked_ips` distinct source IPs (default 10,000).
/// Existing entries expire lazily in O(1) on lookup; full-table pruning is strictly
/// throttled to at most once per `HANDSHAKE_PRUNE_INTERVAL.min(window)` when at capacity.
struct PerIpHandshakeLimiter {
    max_per_window: usize,
    window: Duration,
    max_tracked_ips: usize,
    entries: HashMap<IpAddr, IpWindowBucket>,
    last_prune: std::time::Instant,
}

impl Default for PerIpHandshakeLimiter {
    fn default() -> Self {
        Self::new(
            DEFAULT_PER_IP_HANDSHAKE_MAX,
            DEFAULT_PER_IP_HANDSHAKE_WINDOW,
            MAX_TRACKED_HANDSHAKE_IPS,
        )
    }
}

impl PerIpHandshakeLimiter {
    fn new(max_per_window: usize, window: Duration, max_tracked_ips: usize) -> Self {
        Self {
            max_per_window: max_per_window.max(1),
            window: window.max(Duration::from_millis(1)),
            max_tracked_ips: max_tracked_ips.max(1),
            entries: HashMap::new(),
            last_prune: std::time::Instant::now(),
        }
    }

    fn configure(&mut self, max_per_window: usize, window: Duration) {
        self.max_per_window = max_per_window.max(1);
        self.window = window.max(Duration::from_millis(1));
        self.entries.clear();
        self.last_prune = std::time::Instant::now();
    }

    fn check_and_record(&mut self, raw_ip: IpAddr, now: std::time::Instant) -> bool {
        let ip = normalize_peer_ip(raw_ip);

        if let Some(bucket) = self.entries.get_mut(&ip) {
            if now.saturating_duration_since(bucket.window_start) >= self.window {
                bucket.window_start = now;
                bucket.count = 1;
                return true;
            }
            if bucket.count >= self.max_per_window {
                return false;
            }
            bucket.count += 1;
            return true;
        }

        if self.entries.len() >= self.max_tracked_ips {
            let prune_interval = HANDSHAKE_PRUNE_INTERVAL.min(self.window);
            if now.saturating_duration_since(self.last_prune) >= prune_interval {
                let window = self.window;
                self.entries
                    .retain(|_, b| now.saturating_duration_since(b.window_start) < window);
                self.last_prune = now;
            }
            if self.entries.len() >= self.max_tracked_ips {
                return false;
            }
        }

        self.entries.insert(
            ip,
            IpWindowBucket {
                window_start: now,
                count: 1,
            },
        );
        true
    }
}

struct TokenBucket {
    speed_cap_mbps: u32,
    rate_bytes_per_sec: f64,
    burst_bytes: f64,
    tokens: f64,
    last_refill: tokio::time::Instant,
}

impl TokenBucket {
    fn new(speed_cap_mbps: u32) -> Self {
        let rate = speed_cap_mbps as f64 * TOKEN_BUCKET_BYTES_PER_MBPS;
        let burst = (rate * TOKEN_BUCKET_BURST_SECS).max(TOKEN_BUCKET_MIN_BURST_BYTES);
        Self {
            speed_cap_mbps,
            rate_bytes_per_sec: rate,
            burst_bytes: burst,
            tokens: burst,
            last_refill: tokio::time::Instant::now(),
        }
    }

    fn reconfigure(&mut self, speed_cap_mbps: u32, now: tokio::time::Instant) {
        if self.speed_cap_mbps == speed_cap_mbps {
            return;
        }
        if self.speed_cap_mbps > 0 && self.rate_bytes_per_sec > 0.0 {
            let elapsed = now.saturating_duration_since(self.last_refill).as_secs_f64();
            if elapsed > 0.0 {
                self.tokens = (self.tokens + elapsed * self.rate_bytes_per_sec).min(self.burst_bytes);
            }
        }
        self.last_refill = now;
        self.speed_cap_mbps = speed_cap_mbps;
        if speed_cap_mbps == 0 {
            self.rate_bytes_per_sec = 0.0;
            self.burst_bytes = TOKEN_BUCKET_MIN_BURST_BYTES;
            self.tokens = TOKEN_BUCKET_MIN_BURST_BYTES;
        } else {
            let rate = speed_cap_mbps as f64 * TOKEN_BUCKET_BYTES_PER_MBPS;
            let burst = (rate * TOKEN_BUCKET_BURST_SECS).max(TOKEN_BUCKET_MIN_BURST_BYTES);
            self.rate_bytes_per_sec = rate;
            self.burst_bytes = burst;
            self.tokens = self.tokens.min(burst);
        }
    }

    fn take_wait(&mut self, bytes: u64, now: tokio::time::Instant) -> Duration {
        if self.speed_cap_mbps == 0 || bytes == 0 || self.rate_bytes_per_sec <= 0.0 {
            return Duration::ZERO;
        }
        let elapsed = now.saturating_duration_since(self.last_refill).as_secs_f64();
        if elapsed > 0.0 {
            self.tokens = (self.tokens + elapsed * self.rate_bytes_per_sec).min(self.burst_bytes);
            self.last_refill = now;
        }
        self.tokens -= bytes as f64;
        if self.tokens >= 0.0 {
            Duration::ZERO
        } else {
            let deficit = -self.tokens;
            Duration::from_secs_f64(deficit / self.rate_bytes_per_sec)
        }
    }

    fn refund_cancelled(&mut self, unused_wait: Duration, max_refund_bytes: u64, now: tokio::time::Instant) {
        if self.speed_cap_mbps == 0
            || unused_wait.is_zero()
            || max_refund_bytes == 0
            || self.rate_bytes_per_sec <= 0.0
        {
            return;
        }
        let elapsed = now.saturating_duration_since(self.last_refill).as_secs_f64();
        if elapsed > 0.0 {
            self.tokens = (self.tokens + elapsed * self.rate_bytes_per_sec).min(self.burst_bytes);
            self.last_refill = now;
        }
        let refund = (unused_wait.as_secs_f64() * self.rate_bytes_per_sec).min(max_refund_bytes as f64);
        self.tokens = (self.tokens + refund).min(self.burst_bytes);
    }
}

fn apply_speed_cap_locked(st: &mut RelayState, key: &str, speed_cap_mbps: u32) {
    let now = tokio::time::Instant::now();
    if speed_cap_mbps == 0 {
        if let Some(old) = st.speed_caps.remove(key) {
            if let Ok(mut b) = old.lock() {
                b.reconfigure(0, now);
            }
        }
        return;
    }
    if let Some(existing) = st.speed_caps.get(key) {
        if let Ok(mut b) = existing.lock() {
            b.reconfigure(speed_cap_mbps, now);
        }
        return;
    }
    if st.speed_caps.len() < st.max_tracked_quotas {
        st.speed_caps.insert(
            key.to_string(),
            Arc::new(Mutex::new(TokenBucket::new(speed_cap_mbps))),
        );
    }
}

type StreamTx = mpsc::Sender<Vec<u8>>;

#[derive(Clone)]
struct StreamEntry {
    tx: StreamTx,
    stop: CancellationToken,
    exempt_bytes_used: Option<Arc<AtomicU64>>,
    quota_exceeded: Option<Arc<AtomicBool>>,
}

type StreamMap = Arc<Mutex<HashMap<u32, StreamEntry>>>;

struct OrphanCloseLimiter {
    last_sent: HashMap<u32, tokio::time::Instant>,
}

impl OrphanCloseLimiter {
    fn new() -> Self {
        Self {
            last_sent: HashMap::new(),
        }
    }

    fn should_send(&mut self, stream_id: u32, now: tokio::time::Instant) -> bool {
        if let Some(&prev) = self.last_sent.get(&stream_id) {
            if now.saturating_duration_since(prev) < ORPHAN_CLOSE_COOLDOWN {
                return false;
            }
        }
        self.mark_sent(stream_id, now);
        true
    }

    fn mark_sent(&mut self, stream_id: u32, now: tokio::time::Instant) {
        if self.last_sent.len() >= ORPHAN_CLOSE_MAX_TRACKED
            && !self.last_sent.contains_key(&stream_id)
        {
            self.last_sent
                .retain(|_, ts| now.saturating_duration_since(*ts) < ORPHAN_CLOSE_COOLDOWN);
            if self.last_sent.len() >= ORPHAN_CLOSE_MAX_TRACKED {
                if let Some(oldest_key) = self
                    .last_sent
                    .iter()
                    .min_by_key(|(_, ts)| *ts)
                    .map(|(&k, _)| k)
                {
                    self.last_sent.remove(&oldest_key);
                }
            }
        }
        self.last_sent.insert(stream_id, now);
    }
}

#[derive(Clone)]
struct ActiveTunnel {
    mesh_id: String,
    mesh_label: String,
    device_id: String,
    cancel: CancellationToken,
    close_reason: Arc<Mutex<Option<&'static str>>>,
    outbound: TunnelOutbound,
    streams: StreamMap,
    connected_seq: u64,
    protocol_version: u16,
    negotiated_capabilities: Vec<String>,
    use_binary_data: bool,
    is_tls: bool,
    rtt_ms: Arc<AtomicU32>,
}

fn make_stream_data_frame(stream_id: u32, payload: Vec<u8>, use_binary_data: bool) -> WireFrame {
    if use_binary_data {
        WireFrame::StreamDataBin { stream_id, payload }
    } else {
        WireFrame::Control(ControlFrame::StreamData {
            stream_id,
            payload_b64: base64::engine::general_purpose::STANDARD.encode(&payload),
        })
    }
}

impl ActiveTunnel {
    fn terminate(&self, reason: &'static str) {
        if let Ok(mut guard) = self.close_reason.lock() {
            if guard.is_none() {
                *guard = Some(reason);
            }
        }
        self.cancel.cancel();
    }
}

enum TunnelRouteResult {
    Found(ActiveTunnel),
    Banned,
    NotFound,
}

#[derive(Clone, Default)]
pub struct RelayEdgeServer {
    inner: Arc<Mutex<RelayState>>,
    handshake_limiter: Arc<Mutex<PerIpHandshakeLimiter>>,
}

struct RelayState {
    standalone_mode: bool,
    edge_id: String,
    edge_region: String,
    min_protocol_version: u16,
    max_tunnels: usize,
    max_streams_per_tunnel: usize,
    max_http_ingress_conns: usize,
    max_tunnel_conns_override: Option<usize>,
    max_tracked_quotas: usize,
    trust_cf_header: bool,
    portal_url_override: Option<Option<String>>,
    shared_secret: Option<String>,
    tls_config: Option<Arc<rustls::ServerConfig>>,
    quotas: HashMap<String, u64>,
    /// Per-mesh speed caps (`mesh_label -> Arc<Mutex<TokenBucket>>`). Absent or `0` = unlimited.
    speed_caps: HashMap<String, Arc<Mutex<TokenBucket>>>,
    metered_total: HashMap<String, u64>,
    /// Unreported per-mesh metered bytes keyed by normalized `mesh_label` (`mesh-...`).
    usage_deltas: HashMap<String, u64>,
    /// Mapping from normalized `mesh_label` (`mesh-...`) to canonical Coordinator `mesh_id` (`mesh_<16hex>`).
    canonical_mesh_ids: HashMap<String, String>,
    revoked_devices: HashMap<String, u64>,
    banned_meshes: HashMap<String, String>,
    aliases: HashMap<String, String>,
    /// Unreported per-alias HTTP hit counts keyed by normalized lowercase alias label.
    alias_hits: HashMap<String, u64>,
    active_tunnels: HashMap<String, ActiveTunnel>,
    tunnels_by_label: HashMap<String, String>,
    vouchers: HashMap<String, u64>,
    session_seq: u64,
    next_stream_id: u32,
    write_frame_timeout: Duration,
    shutdown_write_timeout: Duration,
    writer_teardown_timeout: Duration,
    tunnel_idle_timeout: Duration,
}

impl Default for RelayState {
    fn default() -> Self {
        Self {
            standalone_mode: false,
            edge_id: String::new(),
            edge_region: String::new(),
            min_protocol_version: 1,
            max_tunnels: DEFAULT_MAX_TUNNELS,
            max_streams_per_tunnel: DEFAULT_MAX_STREAMS_PER_TUNNEL,
            max_http_ingress_conns: DEFAULT_MAX_HTTP_INGRESS_CONNS,
            max_tunnel_conns_override: None,
            max_tracked_quotas: MAX_TRACKED_QUOTAS,
            trust_cf_header: false,
            portal_url_override: None,
            shared_secret: None,
            tls_config: None,
            quotas: HashMap::new(),
            speed_caps: HashMap::new(),
            metered_total: HashMap::new(),
            usage_deltas: HashMap::new(),
            canonical_mesh_ids: HashMap::new(),
            revoked_devices: HashMap::new(),
            banned_meshes: HashMap::new(),
            aliases: HashMap::new(),
            alias_hits: HashMap::new(),
            active_tunnels: HashMap::new(),
            tunnels_by_label: HashMap::new(),
            vouchers: HashMap::new(),
            session_seq: 0,
            next_stream_id: 0,
            write_frame_timeout: TUNNEL_WRITE_FRAME_TIMEOUT,
            shutdown_write_timeout: TUNNEL_SHUTDOWN_WRITE_TIMEOUT,
            writer_teardown_timeout: TUNNEL_WRITER_TEARDOWN_TIMEOUT,
            tunnel_idle_timeout: RELAY_TUNNEL_IDLE_TIMEOUT,
        }
    }
}

impl RelayEdgeServer {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn new_standalone() -> Self {
        let srv = Self::default();
        srv.set_standalone(true);
        srv
    }

    fn tunnel_timeouts(&self) -> (Duration, Duration, Duration, Duration) {
        self.inner
            .lock()
            .ok()
            .map(|st| {
                (
                    st.write_frame_timeout,
                    st.shutdown_write_timeout,
                    st.writer_teardown_timeout,
                    st.tunnel_idle_timeout,
                )
            })
            .unwrap_or((
                TUNNEL_WRITE_FRAME_TIMEOUT,
                TUNNEL_SHUTDOWN_WRITE_TIMEOUT,
                TUNNEL_WRITER_TEARDOWN_TIMEOUT,
                RELAY_TUNNEL_IDLE_TIMEOUT,
            ))
    }

    #[cfg(test)]
    fn set_tunnel_timeouts_for_test(
        &self,
        write_frame_timeout: Duration,
        shutdown_write_timeout: Duration,
        writer_teardown_timeout: Duration,
        tunnel_idle_timeout: Duration,
    ) {
        if let Ok(mut st) = self.inner.lock() {
            st.write_frame_timeout = write_frame_timeout;
            st.shutdown_write_timeout = shutdown_write_timeout;
            st.writer_teardown_timeout = writer_teardown_timeout;
            st.tunnel_idle_timeout = tunnel_idle_timeout;
        }
    }

    pub fn set_standalone(&self, enabled: bool) {
        if let Ok(mut st) = self.inner.lock() {
            st.standalone_mode = enabled;
        }
    }

    pub fn is_standalone(&self) -> bool {
        self.inner
            .lock()
            .ok()
            .map(|st| st.standalone_mode)
            .unwrap_or(false)
    }

    /// Configure this relay edge's public node identity (`edge_id` and `region`) reported by
    /// the zero-billing local `/__nasdroid_relay_ping` diagnostic probe.
    pub fn set_edge_identity(&self, edge_id: impl Into<String>, region: impl Into<String>) {
        let id = edge_id.into().trim().to_string();
        let reg = region.into().trim().to_string();
        if let Ok(mut st) = self.inner.lock() {
            st.edge_id = id;
            st.edge_region = reg;
        }
    }

    /// Return this relay edge's configured `(edge_id, region)` identity (default `("", "")`).
    pub fn edge_identity(&self) -> (String, String) {
        self.inner
            .lock()
            .ok()
            .map(|st| (st.edge_id.clone(), st.edge_region.clone()))
            .unwrap_or_default()
    }

    pub fn set_min_protocol_version(&self, min_ver: u16) {
        if let Ok(mut st) = self.inner.lock() {
            st.min_protocol_version = min_ver.max(1);
        }
    }

    pub fn min_protocol_version(&self) -> u16 {
        self.inner
            .lock()
            .ok()
            .map(|st| st.min_protocol_version.max(1))
            .unwrap_or(1)
    }

    pub fn set_max_tunnels(&self, max: usize) {
        if let Ok(mut st) = self.inner.lock() {
            st.max_tunnels = max.max(1);
        }
    }

    pub fn max_tunnels(&self) -> usize {
        self.inner
            .lock()
            .ok()
            .map(|st| st.max_tunnels.max(1))
            .unwrap_or(DEFAULT_MAX_TUNNELS)
    }

    pub fn set_max_streams_per_tunnel(&self, max: usize) {
        if let Ok(mut st) = self.inner.lock() {
            st.max_streams_per_tunnel = max.max(1);
        }
    }

    pub fn max_streams_per_tunnel(&self) -> usize {
        self.inner
            .lock()
            .ok()
            .map(|st| st.max_streams_per_tunnel.max(1))
            .unwrap_or(DEFAULT_MAX_STREAMS_PER_TUNNEL)
    }

    /// Opt in to trusting `CF-Connecting-IP` from trusted local/private reverse proxies on HTTP ingress.
    /// Defaults to `false` so spoofed `CF-Connecting-IP` headers are ignored unless proxied behind Cloudflare.
    pub fn set_trust_cf_header(&self, trust: bool) {
        if let Ok(mut st) = self.inner.lock() {
            st.trust_cf_header = trust;
        }
    }

    pub fn trust_cf_header(&self) -> bool {
        self.inner
            .lock()
            .ok()
            .map(|st| st.trust_cf_header)
            .unwrap_or(false)
    }

    /// Configures the optional product link shown in the footer of the restrained offline/status page.
    /// - `Some(url)` displays that validated `http(s)://` link (invalid/blank values hide the link).
    /// - `None` explicitly hides the link even on official relays.
    /// When never called, official relays default to `https://nasdroid.com` and self-hosted relays omit it.
    pub fn set_portal_url(&self, portal_url: Option<String>) {
        let cleaned = portal_url.and_then(|raw| status_page::sanitize_portal_url(&raw));
        if let Ok(mut st) = self.inner.lock() {
            st.portal_url_override = Some(cleaned);
        }
    }

    fn resolve_portal_url(&self, is_official_relay: bool) -> Option<String> {
        let ov = self
            .inner
            .lock()
            .ok()
            .and_then(|st| st.portal_url_override.clone());
        match ov {
            Some(explicit) => explicit,
            None => is_official_relay.then(|| status_page::DEFAULT_OFFICIAL_PORTAL_URL.to_string()),
        }
    }

    pub fn set_per_ip_handshake_limit(&self, max: usize, window: Duration) {
        if let Ok(mut lim) = self.handshake_limiter.lock() {
            lim.configure(max, window);
        }
    }

    fn allow_tunnel_handshake_ip(&self, ip: IpAddr) -> bool {
        self.handshake_limiter
            .lock()
            .map(|mut lim| lim.check_and_record(ip, std::time::Instant::now()))
            .unwrap_or(false)
    }

    fn tunnel_conn_semaphore_cap(&self) -> usize {
        self.inner
            .lock()
            .ok()
            .map(|st| {
                st.max_tunnel_conns_override
                    .unwrap_or_else(|| st.max_tunnels.saturating_mul(2).clamp(256, 4096))
                    .max(1)
            })
            .unwrap_or(DEFAULT_MAX_TUNNELS.saturating_mul(2).clamp(256, 4096))
    }

    fn http_ingress_semaphore_cap(&self) -> usize {
        self.inner
            .lock()
            .ok()
            .map(|st| st.max_http_ingress_conns.max(1))
            .unwrap_or(DEFAULT_MAX_HTTP_INGRESS_CONNS)
    }

    #[cfg(test)]
    fn set_max_tracked_quotas_for_test(&self, max: usize) {
        if let Ok(mut st) = self.inner.lock() {
            st.max_tracked_quotas = max.max(1);
        }
    }

    #[cfg(test)]
    fn set_max_http_ingress_conns_for_test(&self, max: usize) {
        if let Ok(mut st) = self.inner.lock() {
            st.max_http_ingress_conns = max.max(1);
        }
    }

    #[cfg(test)]
    fn set_max_tunnel_conns_for_test(&self, max: usize) {
        if let Ok(mut st) = self.inner.lock() {
            st.max_tunnel_conns_override = Some(max.max(1));
        }
    }

    pub fn set_shared_secret(&self, secret: Option<String>) {
        if let Ok(mut st) = self.inner.lock() {
            st.shared_secret = secret.and_then(|s| {
                let t = s.trim().to_string();
                if t.is_empty() {
                    None
                } else {
                    Some(t)
                }
            });
        }
    }

    pub fn shared_secret(&self) -> Option<String> {
        self.inner
            .lock()
            .ok()
            .and_then(|st| st.shared_secret.clone())
    }

    pub fn set_alias(&self, alias: &str, mesh_id: &str) {
        let a = alias.trim().to_ascii_lowercase();
        let m = normalize_mesh_key(mesh_id);
        if a.is_empty() || m.is_empty() {
            return;
        }
        if let Ok(mut st) = self.inner.lock() {
            st.aliases.insert(a, m);
        }
    }

    /// Replace the active custom vanity alias routing table (`alias -> mesh_dns_label`)
    /// with the Coordinator's authoritative snapshot.
    pub fn sync_aliases(&self, aliases: &HashMap<String, String>) {
        let cleaned: HashMap<String, String> = aliases
            .iter()
            .filter_map(|(alias, mesh_id)| {
                let a = alias.trim().to_ascii_lowercase();
                let m = normalize_mesh_key(mesh_id);
                if a.is_empty() || m.is_empty() {
                    None
                } else {
                    Some((a, m))
                }
            })
            .collect();
        if let Ok(mut st) = self.inner.lock() {
            st.aliases = cleaned;
        }
    }

    /// Override the TLS 1.3 server configuration used on port 7443.
    pub fn set_tls_config(&self, cfg: Arc<rustls::ServerConfig>) {
        if let Ok(mut st) = self.inner.lock() {
            st.tls_config = Some(cfg);
        }
    }

    fn get_or_init_tls_config(&self) -> std::io::Result<Arc<rustls::ServerConfig>> {
        if let Ok(st) = self.inner.lock() {
            if let Some(ref cfg) = st.tls_config {
                return Ok(cfg.clone());
            }
        }
        let built = load_or_generate_server_tls_config()?;
        if let Ok(mut st) = self.inner.lock() {
            return Ok(st.tls_config.get_or_insert_with(|| built.clone()).clone());
        }
        Ok(built)
    }

    pub fn seed_quota(&self, mesh_id: impl Into<String>, bytes: u64) {
        let raw = mesh_id.into();
        let key = normalize_mesh_key(&raw);
        if key.is_empty() {
            return;
        }
        if let Ok(mut st) = self.inner.lock() {
            record_canonical_mesh_id(&mut st, &key, &raw);
            // Subtract any still-unreported local usage delta so a Coordinator sync snapshot
            // never overwrites or loses in-flight metered bytes.
            let pending_delta = st.usage_deltas.get(&key).copied().unwrap_or(0);
            st.quotas.insert(key, bytes.saturating_sub(pending_delta));
        }
    }

    /// Update both a mesh's authoritative remaining quota and its per-mesh token-bucket speed cap
    /// (`speed_cap_mbps == 0` means unlimited).
    pub fn seed_quota_with_cap(
        &self,
        mesh_id: impl Into<String>,
        bytes: u64,
        speed_cap_mbps: u32,
    ) {
        let raw = mesh_id.into();
        let key = normalize_mesh_key(&raw);
        if key.is_empty() {
            return;
        }
        if let Ok(mut st) = self.inner.lock() {
            record_canonical_mesh_id(&mut st, &key, &raw);
            let pending_delta = st.usage_deltas.get(&key).copied().unwrap_or(0);
            st.quotas
                .insert(key.clone(), bytes.saturating_sub(pending_delta));
            apply_speed_cap_locked(&mut st, &key, speed_cap_mbps);
        }
    }

    /// Configure a per-mesh speed cap in Mbps (`0` disables throttling for that mesh).
    pub fn set_speed_cap(&self, mesh_id: impl Into<String>, speed_cap_mbps: u32) {
        let raw = mesh_id.into();
        let key = normalize_mesh_key(&raw);
        if key.is_empty() {
            return;
        }
        if let Ok(mut st) = self.inner.lock() {
            apply_speed_cap_locked(&mut st, &key, speed_cap_mbps);
        }
    }

    /// Return the active per-mesh speed cap in Mbps (`0` when unlimited or in standalone mode).
    pub fn speed_cap_mbps(&self, mesh_id: &str) -> u32 {
        let key = normalize_mesh_key(mesh_id);
        if key.is_empty() {
            return 0;
        }
        let bucket = self.inner.lock().ok().and_then(|st| {
            if st.standalone_mode {
                None
            } else {
                st.speed_caps.get(&key).cloned()
            }
        });
        bucket
            .and_then(|b| b.lock().ok().map(|g| g.speed_cap_mbps))
            .unwrap_or(0)
    }

    /// Enforce per-mesh token-bucket rate limiting for `bytes` without holding any mutex across
    /// `.await`. Returns `true` when permitted to proceed, or `false` if `cancel` triggered.
    /// Standalone (self-hosted) relays and meshes with `speed_cap_mbps == 0` bypass throttling.
    pub async fn pace_mesh_bytes(
        &self,
        mesh_label: &str,
        bytes: u64,
        cancel: &CancellationToken,
    ) -> bool {
        if cancel.is_cancelled() {
            return false;
        }
        if bytes == 0 {
            return true;
        }
        let bucket = {
            let Ok(st) = self.inner.lock() else {
                return true;
            };
            if st.standalone_mode {
                return true;
            }
            st.speed_caps
                .get(mesh_label)
                .or_else(|| {
                    let norm = normalize_mesh_key(mesh_label);
                    st.speed_caps.get(&norm)
                })
                .cloned()
        };
        let Some(bucket) = bucket else {
            return true;
        };

        let now = tokio::time::Instant::now();
        let wait = {
            let Ok(mut b) = bucket.lock() else {
                return true;
            };
            b.take_wait(bytes, now)
        };
        if wait.is_zero() {
            return !cancel.is_cancelled();
        }

        let deadline = now + wait;
        tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                let cancelled_at = tokio::time::Instant::now();
                let unused = deadline.saturating_duration_since(cancelled_at);
                if let Ok(mut b) = bucket.lock() {
                    b.refund_cancelled(unused, bytes, cancelled_at);
                }
                false
            }
            _ = tokio::time::sleep(wait) => true,
        }
    }

    /// Atomically drain all non-zero unreported metered bytes per canonical `mesh_id`
    /// (`mesh_<16 lowercase hex>`) for reporting to Coordinator `/v1/edge/heartbeat`.
    pub fn take_usage_deltas(&self) -> HashMap<String, i64> {
        let mut out = HashMap::new();
        if let Ok(mut st) = self.inner.lock() {
            let drained: Vec<(String, u64)> = st.usage_deltas.drain().collect();
            for (mesh_label, bytes) in drained {
                if bytes == 0 {
                    continue;
                }
                let Some(canon) = st
                    .canonical_mesh_ids
                    .get(&mesh_label)
                    .cloned()
                    .or_else(|| canonical_mesh_id(&mesh_label))
                else {
                    continue;
                };
                let delta_i64 = i64::try_from(bytes).unwrap_or(i64::MAX);
                let entry = out.entry(canon).or_insert(0i64);
                *entry = entry.saturating_add(delta_i64);
            }
        }
        out
    }

    /// Restore previously drained usage deltas if a Coordinator heartbeat request fails,
    /// ensuring unreported usage is never lost and stays accounted for in future `seed_quota` calls.
    pub fn restore_usage_deltas(&self, deltas: &HashMap<String, i64>) {
        if deltas.is_empty() {
            return;
        }
        if let Ok(mut st) = self.inner.lock() {
            for (raw_mesh_id, &delta) in deltas {
                if delta <= 0 {
                    continue;
                }
                let key = normalize_mesh_key(raw_mesh_id);
                if key.is_empty() {
                    continue;
                }
                record_canonical_mesh_id(&mut st, &key, raw_mesh_id);
                let entry = st.usage_deltas.entry(key).or_insert(0);
                *entry = entry.saturating_add(delta as u64);
            }
        }
    }

    /// Atomically drain unreported per-alias HTTP ingress hit counts for reporting to Coordinator.
    pub fn take_alias_hits(&self) -> HashMap<String, u64> {
        if let Ok(mut st) = self.inner.lock() {
            st.alias_hits.drain().filter(|(_, v)| *v > 0).collect()
        } else {
            HashMap::new()
        }
    }

    /// Restore previously drained alias hits if a Coordinator heartbeat request fails.
    pub fn restore_alias_hits(&self, hits: &HashMap<String, u64>) {
        if hits.is_empty() {
            return;
        }
        if let Ok(mut st) = self.inner.lock() {
            for (alias, &cnt) in hits {
                if cnt == 0 || !st.aliases.contains_key(alias) {
                    continue;
                }
                let entry = st.alias_hits.entry(alias.clone()).or_insert(0);
                *entry = entry.saturating_add(cnt);
            }
        }
    }

    pub fn add_voucher(&self, code: impl Into<String>, quota_bytes: u64) {
        if let Ok(mut st) = self.inner.lock() {
            st.vouchers.insert(code.into(), quota_bytes);
        }
    }

    pub fn redeem_voucher(&self, mesh_id: &str, code: &str) -> Result<u64, MeshError> {
        let key = normalize_mesh_key(mesh_id);
        let mut st = self.inner.lock().map_err(|_| MeshError::Disconnected)?;
        let Some(bytes) = st.vouchers.remove(code) else {
            return Err(MeshError::InvalidVoucher);
        };
        let entry = st.quotas.entry(key).or_insert(0);
        *entry = entry.saturating_add(bytes);
        Ok(*entry)
    }

    pub fn remaining_quota(&self, mesh_id: &str) -> u64 {
        let key = normalize_mesh_key(mesh_id);
        self.inner
            .lock()
            .ok()
            .map(|st| {
                if st.standalone_mode {
                    u64::MAX
                } else {
                    st.quotas.get(&key).copied().unwrap_or(0)
                }
            })
            .unwrap_or(0)
    }

    pub fn bytes_metered(&self, mesh_id: &str) -> u64 {
        let key = normalize_mesh_key(mesh_id);
        self.inner
            .lock()
            .ok()
            .and_then(|st| st.metered_total.get(&key).copied())
            .unwrap_or(0)
    }

    /// Immediately revokes a device across the edge server and kills any active tunnel.
    pub fn revoke_device(&self, device_id: &str, epoch: u64) -> bool {
        let mut killed = false;
        if let Ok(mut st) = self.inner.lock() {
            st.revoked_devices.insert(device_id.to_string(), epoch);
            if let Some(tunnel) = st.active_tunnels.remove(device_id) {
                reconcile_label_mapping_locked(&mut st, &tunnel.mesh_label, device_id);
                tunnel.terminate("ERR_REVOKED");
                killed = true;
            }
        }
        killed
    }

    /// Immediately bans an entire `mesh_id` across the edge server, terminating all active tunnels
    /// belonging to that mesh and blocking all future reconnects until unbanned.
    pub fn ban_mesh(&self, mesh_id: &str, reason: impl Into<String>) -> usize {
        let key = normalize_mesh_key(mesh_id);
        if key.is_empty() {
            return 0;
        }
        let mut killed = 0usize;
        if let Ok(mut st) = self.inner.lock() {
            st.banned_meshes.insert(key.clone(), reason.into());
            st.tunnels_by_label.remove(&key);
            let victims: Vec<String> = st
                .active_tunnels
                .iter()
                .filter(|(_, t)| t.mesh_label == key)
                .map(|(dev, _)| dev.clone())
                .collect();
            for dev in victims {
                if let Some(tunnel) = st.active_tunnels.remove(&dev) {
                    tunnel.terminate("ERR_MESH_BANNED");
                    killed += 1;
                }
            }
        }
        killed
    }

    pub fn unban_mesh(&self, mesh_id: &str) -> bool {
        let key = normalize_mesh_key(mesh_id);
        self.inner
            .lock()
            .ok()
            .map(|mut st| st.banned_meshes.remove(&key).is_some())
            .unwrap_or(false)
    }

    pub fn is_mesh_banned(&self, mesh_id: &str) -> bool {
        let key = normalize_mesh_key(mesh_id);
        if key.is_empty() {
            return false;
        }
        self.inner
            .lock()
            .ok()
            .map(|st| st.banned_meshes.contains_key(&key))
            .unwrap_or(false)
    }

    pub fn active_tunnel_count(&self) -> usize {
        self.inner
            .lock()
            .ok()
            .map(|st| st.active_tunnels.len())
            .unwrap_or(0)
    }

    pub fn active_stream_count(&self) -> usize {
        let tunnels: Vec<ActiveTunnel> = self
            .inner
            .lock()
            .ok()
            .map(|st| {
                st.active_tunnels
                    .values()
                    .filter(|t| !t.cancel.is_cancelled())
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        tunnels
            .into_iter()
            .map(|t| t.streams.lock().map(|m| m.len()).unwrap_or(0))
            .sum()
    }

    /// Returns the latest server-measured tunnel Ping/Pong RTT (in milliseconds) for each
    /// connected canonical `mesh_id` that has completed at least one RTT probe.
    pub fn active_tunnel_rtts(&self) -> HashMap<String, u32> {
        let mut rtts: HashMap<String, u32> = HashMap::new();
        if let Ok(st) = self.inner.lock() {
            for t in st.active_tunnels.values() {
                if t.cancel.is_cancelled() || t.mesh_id.is_empty() {
                    continue;
                }
                let ms = t.rtt_ms.load(Ordering::Relaxed);
                if ms > 0 {
                    rtts.entry(t.mesh_id.clone())
                        .and_modify(|cur| {
                            if ms < *cur {
                                *cur = ms;
                            }
                        })
                        .or_insert(ms);
                }
            }
        }
        rtts
    }

    pub fn active_tunnel_protocol_summary(&self) -> HashMap<u16, usize> {
        let mut summary = HashMap::new();
        if let Ok(st) = self.inner.lock() {
            for t in st.active_tunnels.values() {
                if !t.cancel.is_cancelled() {
                    *summary.entry(t.protocol_version).or_insert(0) += 1;
                }
            }
        }
        summary
    }

    pub fn active_tunnel_tls_counts(&self) -> (usize, usize) {
        let mut tls_count = 0usize;
        let mut plaintext_count = 0usize;
        if let Ok(st) = self.inner.lock() {
            for t in st.active_tunnels.values() {
                if !t.cancel.is_cancelled() {
                    if t.is_tls {
                        tls_count += 1;
                    } else {
                        plaintext_count += 1;
                    }
                }
            }
        }
        (tls_count, plaintext_count)
    }

    pub fn active_tunnel_capabilities(&self, device_id: &str) -> Option<Vec<String>> {
        self.inner.lock().ok().and_then(|st| {
            st.active_tunnels
                .get(device_id)
                .filter(|t| !t.cancel.is_cancelled())
                .map(|t| t.negotiated_capabilities.clone())
        })
    }

    pub fn total_bytes_metered(&self) -> u64 {
        self.inner
            .lock()
            .ok()
            .map(|st| st.metered_total.values().copied().sum())
            .unwrap_or(0)
    }

    /// Reconcile local banned mesh set with Coordinator's authoritative ban list,
    /// kicking active tunnels for any newly banned meshes and unbanning removed ones.
    pub fn sync_banned_meshes(&self, active_bans: &[String]) -> usize {
        let target: HashSet<String> = active_bans
            .iter()
            .map(|m| normalize_mesh_key(m))
            .filter(|m| !m.is_empty())
            .collect();
        let mut killed = 0usize;
        if let Ok(mut st) = self.inner.lock() {
            st.banned_meshes.retain(|m, _| target.contains(m));
            for m in &target {
                st.banned_meshes
                    .entry(m.clone())
                    .or_insert_with(|| "coordinator_sync".to_string());
                st.tunnels_by_label.remove(m);
            }
            let victims: Vec<String> = st
                .active_tunnels
                .iter()
                .filter(|(_, t)| target.contains(&t.mesh_label))
                .map(|(dev, _)| dev.clone())
                .collect();
            for dev in victims {
                if let Some(tunnel) = st.active_tunnels.remove(&dev) {
                    tunnel.terminate("ERR_MESH_BANNED");
                    killed += 1;
                }
            }
        }
        killed
    }

    fn alloc_stream_id(&self) -> u32 {
        let Ok(mut st) = self.inner.lock() else {
            return 1;
        };
        st.next_stream_id = st.next_stream_id.wrapping_add(1);
        if st.next_stream_id == 0 {
            st.next_stream_id = 1;
        }
        st.next_stream_id
    }

    fn bill_bytes(&self, mesh_label: &str, bytes: u64) -> Result<(u64, u64, bool), MeshError> {
        let mut st = self.inner.lock().map_err(|_| MeshError::Disconnected)?;
        if st.standalone_mode {
            let tot = {
                let entry = st.metered_total.entry(mesh_label.to_string()).or_insert(0);
                *entry = entry.saturating_add(bytes);
                *entry
            };
            if bytes > 0 {
                let delta = st.usage_deltas.entry(mesh_label.to_string()).or_insert(0);
                *delta = delta.saturating_add(bytes);
            }
            return Ok((u64::MAX, tot, false));
        }
        let rem_before = *st.quotas.entry(mesh_label.to_string()).or_insert(0);
        let billed = bytes.min(rem_before);
        let rem_after = rem_before - billed;
        st.quotas.insert(mesh_label.to_string(), rem_after);
        let tot = {
            let entry = st.metered_total.entry(mesh_label.to_string()).or_insert(0);
            *entry = entry.saturating_add(billed);
            *entry
        };
        if billed > 0 {
            let delta = st.usage_deltas.entry(mesh_label.to_string()).or_insert(0);
            *delta = delta.saturating_add(billed);
        }
        Ok((rem_after, tot, bytes > billed))
    }

    /// Account for `bytes` on an HTTP ingress stream, returning `(pace_bytes, exhausted)`.
    ///
    /// Quota-exempt WebRTC P2P signaling/bootstrap streams get up to `P2P_EXEMPT_STREAM_MAX_BYTES`
    /// without billing or speed-cap pacing; any overflow beyond that cap falls back to normal
    /// billing & pacing so bulk data smuggling is blocked at 0 quota.
    fn account_ingress_stream_bytes(
        &self,
        mesh_label: &str,
        bytes: u64,
        exempt_bytes_used: Option<&AtomicU64>,
    ) -> Result<(u64, bool), MeshError> {
        if bytes == 0 {
            return Ok((0, false));
        }
        if let Some(counter) = exempt_bytes_used {
            let prev = counter.fetch_add(bytes, Ordering::AcqRel);
            let new_total = prev.saturating_add(bytes);
            if new_total <= P2P_EXEMPT_STREAM_MAX_BYTES {
                return Ok((0, false));
            }
            let already_over = prev.saturating_sub(P2P_EXEMPT_STREAM_MAX_BYTES);
            let overflow = new_total
                .saturating_sub(P2P_EXEMPT_STREAM_MAX_BYTES)
                .saturating_sub(already_over);
            if overflow == 0 {
                return Ok((0, false));
            }
            let (_, _, exhausted) = self.bill_bytes(mesh_label, overflow)?;
            return Ok((overflow, exhausted));
        }
        let (_, _, exhausted) = self.bill_bytes(mesh_label, bytes)?;
        Ok((bytes, exhausted))
    }

    fn resolve_tunnel_for_host(&self, raw_host: &str) -> TunnelRouteResult {
        let host = strip_host_port(raw_host);
        let first_label = host.split('.').next().unwrap_or("");
        let Ok(mut st) = self.inner.lock() else {
            return TunnelRouteResult::NotFound;
        };

        // 1. Canonical or legacy `mesh-...` / `mesh_...` subdomain label
        if first_label.starts_with("mesh-") || first_label.starts_with("mesh_") {
            let mesh_label = mesh_dns_label(first_label);
            if st.banned_meshes.contains_key(&mesh_label) {
                return TunnelRouteResult::Banned;
            }
            if let Some(dev_id) = st.tunnels_by_label.get(&mesh_label) {
                if let Some(t) = st.active_tunnels.get(dev_id) {
                    if !t.cancel.is_cancelled() {
                        return TunnelRouteResult::Found(t.clone());
                    }
                }
            }
            return TunnelRouteResult::NotFound;
        }

        // 2. Custom vanity alias (e.g. `xiaoming.go.nasdroid.link`)
        if !first_label.is_empty() {
            if let Some(mesh_label) = st.aliases.get(first_label).cloned() {
                if st.banned_meshes.contains_key(&mesh_label) {
                    return TunnelRouteResult::Banned;
                }
                let hit = st.alias_hits.entry(first_label.to_string()).or_insert(0);
                *hit = hit.saturating_add(1);
                if let Some(dev_id) = st.tunnels_by_label.get(&mesh_label) {
                    if let Some(t) = st.active_tunnels.get(dev_id) {
                        if !t.cancel.is_cancelled() {
                            return TunnelRouteResult::Found(t.clone());
                        }
                    }
                }
                return TunnelRouteResult::NotFound;
            }
        }

        // 3. Direct device_id lookup
        if let Some(t) = st
            .active_tunnels
            .get(first_label)
            .or_else(|| st.active_tunnels.get(&host))
        {
            if st.banned_meshes.contains_key(&t.mesh_label) {
                return TunnelRouteResult::Banned;
            }
            if !t.cancel.is_cancelled() {
                return TunnelRouteResult::Found(t.clone());
            }
        }

        // 4. Standalone self-hosted mode fallback: allow bare IP or custom domain to route
        //    to the most recently connected active tunnel.
        if st.standalone_mode {
            if let Some(latest) = st
                .active_tunnels
                .values()
                .filter(|t| !t.cancel.is_cancelled())
                .max_by_key(|t| t.connected_seq)
            {
                if st.banned_meshes.contains_key(&latest.mesh_label) {
                    return TunnelRouteResult::Banned;
                }
                return TunnelRouteResult::Found(latest.clone());
            }
        }

        TunnelRouteResult::NotFound
    }

    pub async fn serve(
        &self,
        addr: SocketAddr,
        shutdown: CancellationToken,
    ) -> std::io::Result<SocketAddr> {
        let tls_cfg = self.get_or_init_tls_config()?;
        let listener = TcpListener::bind(addr).await?;
        let local_addr = listener.local_addr()?;
        let server = self.clone();
        let conn_sem = Arc::new(Semaphore::new(self.tunnel_conn_semaphore_cap()));

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = shutdown.cancelled() => break,
                    accepted = listener.accept() => {
                        let Ok((stream, peer_addr)) = accepted else { break; };
                        if !server.allow_tunnel_handshake_ip(peer_addr.ip()) {
                            drop(stream);
                            continue;
                        }
                        let Ok(permit) = conn_sem.clone().try_acquire_owned() else {
                            drop(stream);
                            continue;
                        };
                        let srv = server.clone();
                        let cfg = tls_cfg.clone();
                        let child_stop = shutdown.child_token();
                        tokio::spawn(async move {
                            let _permit = permit;
                            let _ = srv.handle_conn(stream, cfg, child_stop).await;
                        });
                    }
                }
            }
        });

        Ok(local_addr)
    }

    /// Accept incoming HTTP/1.1 TCP connections (from Caddy reverse proxy or direct clients),
    /// inspect the `Host` header, enforce mesh ban status, and multiplex the stream over the
    /// target phone's active reverse tunnel.
    pub async fn serve_http_ingress(
        &self,
        addr: SocketAddr,
        is_official_relay: bool,
        shutdown: CancellationToken,
    ) -> std::io::Result<SocketAddr> {
        let listener = TcpListener::bind(addr).await?;
        let local_addr = listener.local_addr()?;
        let server = self.clone();
        let ingress_sem = Arc::new(Semaphore::new(self.http_ingress_semaphore_cap()));
        let reject_sem = Arc::new(Semaphore::new(HTTP_INGRESS_REJECT_WRITER_CAP));

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = shutdown.cancelled() => break,
                    accepted = listener.accept() => {
                        let Ok((mut stream, peer_addr)) = accepted else { break; };
                        match ingress_sem.clone().try_acquire_owned() {
                            Ok(permit) => {
                                let srv = server.clone();
                                let child_stop = shutdown.child_token();
                                tokio::spawn(async move {
                                    let _permit = permit;
                                    srv.handle_http_ingress_conn(
                                        stream,
                                        peer_addr,
                                        is_official_relay,
                                        child_stop,
                                    )
                                    .await;
                                });
                            }
                            Err(_) => {
                                if let Ok(reject_permit) = reject_sem.clone().try_acquire_owned() {
                                    tokio::spawn(async move {
                                        let _reject_permit = reject_permit;
                                        let _ = tokio::time::timeout(
                                            Duration::from_millis(500),
                                            write_http_error(
                                                &mut stream,
                                                503,
                                                "Service Unavailable",
                                                "Relay HTTP ingress is temporarily at capacity.",
                                            ),
                                        )
                                        .await;
                                    });
                                } else {
                                    drop(stream);
                                }
                            }
                        }
                    }
                }
            }
        });

        Ok(local_addr)
    }

    async fn handle_http_ingress_conn(
        &self,
        mut client: TcpStream,
        peer_addr: SocketAddr,
        is_official_relay: bool,
        global_stop: CancellationToken,
    ) {
        let _ = client.set_nodelay(true);
        let initial_buf = match read_initial_http_head(&mut client, &global_stop).await {
            Ok(b) if !b.is_empty() => b,
            _ => return,
        };
        if find_any_header_end(&initial_buf).is_none() {
            let (code, reason, body) = if initial_buf.len() >= HTTP_HEADER_PEEK_LIMIT {
                (
                    431,
                    "Request Header Fields Too Large",
                    "HTTP request header block exceeds relay limit.",
                )
            } else {
                (400, "Bad Request", "Incomplete HTTP request header block.")
            };
            let _ = write_http_error(&mut client, code, reason, body).await;
            return;
        }
        let req_method = extract_http_request_method(&initial_buf);
        // Reject HTTP CONNECT tunneling on ALL relays (coordinated/official and standalone)
        // before resolving any tunnel, opening a stream, or metering bytes.
        if req_method.is_some_and(|m| m.eq_ignore_ascii_case("CONNECT")) {
            let _ = write_http_error(
                &mut client,
                405,
                "Method Not Allowed",
                "HTTP CONNECT tunneling is not supported.",
            )
            .await;
            return;
        }
        let standalone = self.is_standalone();
        // Reject HTTP protocol upgrades (WebSocket, h2c, etc.) on coordinated / official relays
        // before resolving any tunnel, opening a stream, or metering bytes. Standalone self-hosted
        // relays (`standalone && !is_official_relay`) may still forward upgrades.
        if (!standalone || is_official_relay) && has_http_upgrade_header(&initial_buf) {
            let _ = write_http_error(
                &mut client,
                403,
                "Forbidden",
                "HTTP protocol upgrade (WebSocket) is disabled on this relay.",
            )
            .await;
            return;
        }
        let resolved_client_ip =
            resolve_ingress_client_ip(&initial_buf, peer_addr, self.trust_cf_header());
        let req_meta = status_page::parse_ingress_request_meta(&initial_buf);
        let portal_url = self.resolve_portal_url(is_official_relay);
        let Some(forwarded_buf) =
            try_rewrite_ingress_forwarded_head(&initial_buf, resolved_client_ip)
        else {
            let _ = write_http_error(
                &mut client,
                400,
                "Bad Request",
                "Malformed HTTP request header block.",
            )
            .await;
            return;
        };

        let raw_host = extract_http_host(&forwarded_buf).unwrap_or_default();
        let tunnel = match self.resolve_tunnel_for_host(&raw_host) {
            TunnelRouteResult::Found(t) => t,
            TunnelRouteResult::Banned => {
                let _ = status_page::write_ingress_status_response(
                    &mut client,
                    status_page::RelayStatusPageKind::Unavailable,
                    "Mesh is banned by relay policy.",
                    &raw_host,
                    portal_url.as_deref(),
                    &req_meta,
                )
                .await;
                return;
            }
            TunnelRouteResult::NotFound => {
                let _ = status_page::write_ingress_status_response(
                    &mut client,
                    status_page::RelayStatusPageKind::Offline,
                    "No active reverse tunnel for requested host.",
                    &raw_host,
                    portal_url.as_deref(),
                    &req_meta,
                )
                .await;
                return;
            }
        };

        let req_path = extract_http_request_path(&forwarded_buf);
        if is_local_relay_ping_request(req_method, req_path) {
            let is_head = req_method == Some("HEAD");
            let (edge_id, region) = self.edge_identity();
            let phone_rtt_ms = tunnel.rtt_ms.load(Ordering::Relaxed);
            let speed_cap_mbps = if standalone {
                0
            } else {
                self.speed_cap_mbps(&tunnel.mesh_label)
            };
            let _ = write_relay_ping_response(
                &mut client,
                is_head,
                is_official_relay,
                &edge_id,
                &region,
                phone_rtt_ms,
                speed_cap_mbps,
            )
            .await;
            return;
        }
        let req_head_bytes = find_header_end(&forwarded_buf)
            .map(|i| i + 4)
            .or_else(|| find_lf_header_end(&forwarded_buf).map(|i| i + 2))
            .unwrap_or(forwarded_buf.len());
        let declared_req_bytes = extract_http_content_length(&initial_buf)
            .map(|cl| (req_head_bytes as u64).saturating_add(cl))
            .unwrap_or(0)
            .max(forwarded_buf.len() as u64);
        let is_exempt_stream = !standalone
            && !has_http_upgrade_header(&initial_buf)
            && req_path.map(is_p2p_signaling_exempt_path).unwrap_or(false)
            && declared_req_bytes <= P2P_EXEMPT_STREAM_MAX_BYTES;

        // Fast-reject non-exempt requests when official relay quota is already exhausted,
        // without opening a stream or tearing down the phone's reverse tunnel.
        if !standalone && !is_exempt_stream && self.remaining_quota(&tunnel.mesh_label) == 0 {
            let _ = status_page::write_ingress_status_response(
                &mut client,
                status_page::RelayStatusPageKind::QuotaExceeded,
                QUOTA_EXCEEDED_PLAIN_BODY,
                &raw_host,
                portal_url.as_deref(),
                &req_meta,
            )
            .await;
            return;
        }

        let max_streams = self.max_streams_per_tunnel();
        let stream_id = self.alloc_stream_id();
        let stream_done = tunnel.cancel.child_token();
        let exempt_bytes_used = is_exempt_stream.then(|| Arc::new(AtomicU64::new(0)));
        let quota_exceeded = Arc::new(AtomicBool::new(false));
        let maybe_resp_rx = tunnel.streams.lock().ok().and_then(|mut map| {
            if map.len() >= max_streams {
                return None;
            }
            let (resp_tx, resp_rx) = mpsc::channel::<Vec<u8>>(RELAY_STREAM_RX_CAP);
            map.insert(
                stream_id,
                StreamEntry {
                    tx: resp_tx,
                    stop: stream_done.clone(),
                    exempt_bytes_used: exempt_bytes_used.clone(),
                    quota_exceeded: Some(quota_exceeded.clone()),
                },
            );
            Some(resp_rx)
        });
        let Some(mut resp_rx) = maybe_resp_rx else {
            let _ = write_http_error(
                &mut client,
                503,
                "Service Unavailable",
                "Too many concurrent streams for target device.",
            )
            .await;
            return;
        };

        // Account for the initial request head/body BEFORE sending StreamOpen so quota-exhausted
        // streams fail cleanly on this TCP connection alone without bothering or killing the tunnel.
        let Ok((initial_pace_bytes, initial_exhausted)) = self.account_ingress_stream_bytes(
            &tunnel.mesh_label,
            forwarded_buf.len() as u64,
            exempt_bytes_used.as_deref(),
        ) else {
            if let Ok(mut map) = tunnel.streams.lock() {
                map.remove(&stream_id);
            }
            return;
        };
        if initial_exhausted {
            if let Ok(mut map) = tunnel.streams.lock() {
                map.remove(&stream_id);
            }
            let _ = status_page::write_ingress_status_response(
                &mut client,
                status_page::RelayStatusPageKind::QuotaExceeded,
                QUOTA_EXCEEDED_PLAIN_BODY,
                &raw_host,
                portal_url.as_deref(),
                &req_meta,
            )
            .await;
            return;
        }

        let out_handle = tunnel.outbound.register_stream(stream_id);

        let open_frame = WireFrame::Control(ControlFrame::StreamOpen {
            stream_id,
            host: strip_host_port(&raw_host),
            is_official_relay,
        });
        if tunnel.outbound.send_control(open_frame).await.is_err() {
            if let Ok(mut map) = tunnel.streams.lock() {
                map.remove(&stream_id);
            }
            out_handle.abort(false);
            let _ = status_page::write_ingress_status_response(
                &mut client,
                status_page::RelayStatusPageKind::Offline,
                "Device reverse tunnel closed before stream open.",
                &raw_host,
                portal_url.as_deref(),
                &req_meta,
            )
            .await;
            return;
        }

        // Pace and forward initial client bytes in bounded chunks
        if initial_pace_bytes > 0
            && !self
                .pace_mesh_bytes(&tunnel.mesh_label, initial_pace_bytes, &stream_done)
                .await
        {
            let was_open = tunnel
                .streams
                .lock()
                .ok()
                .map(|mut map| map.remove(&stream_id).is_some())
                .unwrap_or(false);
            out_handle.abort(was_open);
            if !global_stop.is_cancelled() {
                let _ = status_page::write_ingress_status_response(
                    &mut client,
                    status_page::RelayStatusPageKind::Offline,
                    "Device reverse tunnel closed while forwarding request.",
                    &raw_host,
                    portal_url.as_deref(),
                    &req_meta,
                )
                .await;
            }
            return;
        }
        for chunk in forwarded_buf.chunks(STREAM_CHUNK_BYTES) {
            let data_frame =
                make_stream_data_frame(stream_id, chunk.to_vec(), tunnel.use_binary_data);
            if out_handle.send_data(data_frame, &stream_done).await.is_err() {
                if let Ok(mut map) = tunnel.streams.lock() {
                    map.remove(&stream_id);
                }
                out_handle.abort(false);
                let _ = status_page::write_ingress_status_response(
                    &mut client,
                    status_page::RelayStatusPageKind::Offline,
                    "Device reverse tunnel closed while forwarding request.",
                    &raw_host,
                    portal_url.as_deref(),
                    &req_meta,
                )
                .await;
                return;
            }
        }

        let (mut client_r, mut client_w) = client.into_split();

        // Client -> Phone upload loop
        let srv_up = self.clone();
        let tunnel_up = tunnel.clone();
        let done_up = stream_done.clone();
        let out_up = out_handle.clone();
        let exempt_up = exempt_bytes_used.clone();
        let quota_exceeded_up = quota_exceeded.clone();
        let up_handle = tokio::spawn(async move {
            let mut buf = vec![0u8; STREAM_CHUNK_BYTES];
            loop {
                let n = tokio::select! {
                    biased;
                    _ = done_up.cancelled() => break,
                    res = client_r.read(&mut buf) => match res {
                        Ok(0) => break, // Client half-closed write side; keep waiting for response
                        Ok(n) => n,
                        Err(_) => {
                            let was_open = tunnel_up
                                .streams
                                .lock()
                                .ok()
                                .map(|mut map| map.remove(&stream_id).is_some())
                                .unwrap_or(false);
                            out_up.abort(was_open);
                            done_up.cancel();
                            break;
                        }
                    }
                };
                match srv_up.account_ingress_stream_bytes(
                    &tunnel_up.mesh_label,
                    n as u64,
                    exempt_up.as_deref(),
                ) {
                    Ok((_, true)) => {
                        quota_exceeded_up.store(true, Ordering::SeqCst);
                        let was_open = tunnel_up
                            .streams
                            .lock()
                            .ok()
                            .map(|mut map| map.remove(&stream_id).is_some())
                            .unwrap_or(false);
                        out_up.abort(was_open);
                        done_up.cancel();
                        break;
                    }
                    Err(_) => break,
                    Ok((pace_bytes, false)) => {
                        if pace_bytes > 0
                            && !srv_up
                                .pace_mesh_bytes(&tunnel_up.mesh_label, pace_bytes, &done_up)
                                .await
                        {
                            break;
                        }
                    }
                }
                let data_frame = make_stream_data_frame(
                    stream_id,
                    buf[..n].to_vec(),
                    tunnel_up.use_binary_data,
                );
                if out_up.send_data(data_frame, &done_up).await.is_err() {
                    break;
                }
            }
        });

        // Phone -> Client download loop
        let mut client_write_err = false;
        let mut wrote_any_response_bytes = false;
        'download: loop {
            let maybe_chunk = tokio::select! {
                biased;
                _ = tunnel.cancel.cancelled() => break,
                _ = stream_done.cancelled() => break,
                chunk = resp_rx.recv() => chunk,
            };
            match maybe_chunk {
                Some(bytes) => {
                    let mut off = 0;
                    while off < bytes.len() {
                        let write_res = tokio::select! {
                            biased;
                            _ = tunnel.cancel.cancelled() => break 'download,
                            _ = stream_done.cancelled() => break 'download,
                            res = client_w.write(&bytes[off..]) => res,
                        };
                        match write_res {
                            Ok(0) | Err(_) => {
                                client_write_err = true;
                                break 'download;
                            }
                            Ok(n) => {
                                wrote_any_response_bytes = true;
                                off += n;
                            }
                        }
                    }
                }
                None => {
                    if wrote_any_response_bytes {
                        let _ = client_w.shutdown().await;
                    }
                    break;
                }
            }
        }

        // Remove from routing map and notify phone BEFORE waiting on up_handle so
        // any concurrent StreamData frames stop billing and abort immediately.
        let still_registered = tunnel
            .streams
            .lock()
            .ok()
            .map(|mut map| map.remove(&stream_id).is_some())
            .unwrap_or(false);
        let hit_quota = quota_exceeded.load(Ordering::SeqCst);
        out_handle.abort((client_write_err || hit_quota) && still_registered);

        stream_done.cancel();
        if !wrote_any_response_bytes && !client_write_err && !global_stop.is_cancelled() {
            if hit_quota {
                let _ = status_page::write_ingress_status_response(
                    &mut client_w,
                    status_page::RelayStatusPageKind::QuotaExceeded,
                    QUOTA_EXCEEDED_PLAIN_BODY,
                    &raw_host,
                    portal_url.as_deref(),
                    &req_meta,
                )
                .await;
            } else {
                let _ = status_page::write_ingress_status_response(
                    &mut client_w,
                    status_page::RelayStatusPageKind::Offline,
                    "Device reverse tunnel closed before sending a response.",
                    &raw_host,
                    portal_url.as_deref(),
                    &req_meta,
                )
                .await;
            }
        }
        drop(client_w);
        let _ = up_handle.await;
    }

    async fn handle_conn(
        &self,
        stream: TcpStream,
        tls_cfg: Arc<rustls::ServerConfig>,
        global_stop: CancellationToken,
    ) -> Result<(), MeshError> {
        configure_tunnel_socket(&stream);
        let mut first_byte = [0u8; 1];
        let n = tokio::select! {
            biased;
            _ = global_stop.cancelled() => return Ok(()),
            res = tokio::time::timeout(TUNNEL_CONNECT_TIMEOUT, stream.peek(&mut first_byte)) => match res {
                Ok(r) => r?,
                Err(_) => return Ok(()),
            },
        };
        if n == 0 {
            return Ok(());
        }
        if first_byte[0] == TLS_HANDSHAKE_RECORD_TYPE {
            let acceptor = TlsAcceptor::from(tls_cfg);
            let tls_stream = tokio::select! {
                biased;
                _ = global_stop.cancelled() => return Ok(()),
                res = tokio::time::timeout(TUNNEL_CONNECT_TIMEOUT, acceptor.accept(stream)) => match res {
                    Ok(r) => r?,
                    Err(_) => return Ok(()),
                },
            };
            self.handle_tunnel_io(tls_stream, true, global_stop).await
        } else {
            self.handle_tunnel_io(stream, false, global_stop).await
        }
    }

    async fn handle_tunnel_io<S>(
        &self,
        mut stream: S,
        is_tls: bool,
        global_stop: CancellationToken,
    ) -> Result<(), MeshError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let Some(first) = read_frame_bounded(
            &mut stream,
            MAX_AUTH_HELLO_FRAME_BYTES,
            TUNNEL_CONNECT_TIMEOUT,
            &global_stop,
        )
        .await?
        else {
            return Ok(());
        };
        let ControlFrame::AuthHello {
            mesh_id,
            device_id,
            pubkey_hex,
            cluster_epoch,
            timestamp_unix,
            signature_hex,
            protocol_version,
            capabilities,
        } = first
        else {
            let _ = write_frame_bounded(
                &mut stream,
                &ControlFrame::AuthDenied {
                    reason: "ERR_EXPECTED_HELLO".to_string(),
                },
                TUNNEL_CONNECT_TIMEOUT,
                &global_stop,
            )
            .await;
            return Err(MeshError::UnexpectedFrame);
        };

        if !is_valid_mesh_id(&mesh_id) {
            let _ = write_frame_bounded(
                &mut stream,
                &ControlFrame::AuthDenied {
                    reason: "ERR_INVALID_MESH_ID".to_string(),
                },
                TUNNEL_CONNECT_TIMEOUT,
                &global_stop,
            )
            .await;
            return Err(MeshError::AuthDenied("ERR_INVALID_MESH_ID".to_string()));
        }

        if device_id.trim().is_empty()
            || device_id.len() > MAX_DEVICE_ID_BYTES
            || device_id.bytes().any(|b| b.is_ascii_control())
        {
            let _ = write_frame_bounded(
                &mut stream,
                &ControlFrame::AuthDenied {
                    reason: "ERR_INVALID_DEVICE_ID".to_string(),
                },
                TUNNEL_CONNECT_TIMEOUT,
                &global_stop,
            )
            .await;
            return Err(MeshError::AuthDenied("ERR_INVALID_DEVICE_ID".to_string()));
        }

        if capabilities.len() > MAX_AUTH_HELLO_CAPABILITIES {
            let _ = write_frame_bounded(
                &mut stream,
                &ControlFrame::AuthDenied {
                    reason: "ERR_TOO_MANY_CAPABILITIES".to_string(),
                },
                TUNNEL_CONNECT_TIMEOUT,
                &global_stop,
            )
            .await;
            return Err(MeshError::AuthDenied(
                "ERR_TOO_MANY_CAPABILITIES".to_string(),
            ));
        }

        if timestamp_unix.abs_diff(current_unix_secs()) > AUTH_HELLO_MAX_CLOCK_SKEW_SECS {
            let _ = write_frame_bounded(
                &mut stream,
                &ControlFrame::AuthDenied {
                    reason: "ERR_TIMESTAMP_SKEW".to_string(),
                },
                TUNNEL_CONNECT_TIMEOUT,
                &global_stop,
            )
            .await;
            return Err(MeshError::AuthDenied("ERR_TIMESTAMP_SKEW".to_string()));
        }

        if verify_auth_hello_signature(
            &mesh_id,
            &device_id,
            &pubkey_hex,
            cluster_epoch,
            timestamp_unix,
            &signature_hex,
        )
        .is_err()
        {
            let _ = write_frame_bounded(
                &mut stream,
                &ControlFrame::AuthDenied {
                    reason: "ERR_BAD_SIG".to_string(),
                },
                TUNNEL_CONNECT_TIMEOUT,
                &global_stop,
            )
            .await;
            return Err(MeshError::AuthDenied("ERR_BAD_SIG".to_string()));
        }

        if !verify_device_pubkey_binding(&device_id, &pubkey_hex) {
            let _ = write_frame_bounded(
                &mut stream,
                &ControlFrame::AuthDenied {
                    reason: "ERR_BAD_SIG".to_string(),
                },
                TUNNEL_CONNECT_TIMEOUT,
                &global_stop,
            )
            .await;
            return Err(MeshError::AuthDenied("ERR_BAD_SIG".to_string()));
        }

        if !verify_mesh_pubkey_binding(&mesh_id, &pubkey_hex) {
            let _ = write_frame_bounded(
                &mut stream,
                &ControlFrame::AuthDenied {
                    reason: "ERR_MESH_OWNERSHIP_MISMATCH".to_string(),
                },
                TUNNEL_CONNECT_TIMEOUT,
                &global_stop,
            )
            .await;
            return Err(MeshError::AuthDenied(
                "ERR_MESH_OWNERSHIP_MISMATCH".to_string(),
            ));
        }

        if protocol_version < self.min_protocol_version() {
            let _ = write_frame_bounded(
                &mut stream,
                &ControlFrame::AuthDenied {
                    reason: "ERR_PROTOCOL_TOO_OLD".to_string(),
                },
                TUNNEL_CONNECT_TIMEOUT,
                &global_stop,
            )
            .await;
            return Err(MeshError::AuthDenied("ERR_PROTOCOL_TOO_OLD".to_string()));
        }

        let effective_version = protocol_version.clamp(1, TUNNEL_PROTOCOL_VERSION);
        let negotiated = negotiate_capabilities(&capabilities, &default_server_capabilities());
        let use_binary_data = negotiated.iter().any(|c| c == CAP_BIN_DATA_V1);

        let mesh_label = normalize_mesh_key(&mesh_id);
        let (outbound, mut outbound_rx) = tunnel_outbound_channel(RELAY_STREAM_OUT_CAP);
        let streams: StreamMap = Arc::new(Mutex::new(HashMap::new()));
        let close_reason: Arc<Mutex<Option<&'static str>>> = Arc::new(Mutex::new(None));

        let auth_result: Result<(String, u64, CancellationToken, u64, Arc<AtomicU32>), &'static str> = {
            let mut st = self.inner.lock().map_err(|_| MeshError::Disconnected)?;
            if st.banned_meshes.contains_key(&mesh_label) {
                Err("ERR_MESH_BANNED")
            } else if st.revoked_devices.contains_key(&device_id) {
                Err("ERR_REVOKED")
            } else {
                // Coordinated mode unconditionally requires the mesh to exist in the
                // Coordinator-synced quota table (no ad-hoc fallback). Registered meshes with
                // `remaining_bytes == 0` are permitted to stay connected / reconnect so
                // lightweight WebRTC P2P signaling stays alive and top-ups take effect instantly;
                // all non-exempt HTTP data streams are blocked per-stream with HTTP 429.
                let rem = if st.standalone_mode {
                    Some(u64::MAX)
                } else {
                    st.quotas.get(&mesh_label).copied()
                };
                match rem {
                    None => Err("ERR_UNKNOWN_MESH"),
                    Some(_)
                        if !st.active_tunnels.contains_key(&device_id)
                            && st.active_tunnels.len() >= st.max_tunnels =>
                    {
                        Err("ERR_SERVER_FULL")
                    }
                    Some(rem) => {
                        record_canonical_mesh_id(&mut st, &mesh_label, &mesh_id);
                        st.session_seq += 1;
                        let seq = st.session_seq;
                        let sid = format!("rsess_{seq}");
                        let tok = global_stop.child_token();
                        let rtt_ms = Arc::new(AtomicU32::new(0));
                        let active = ActiveTunnel {
                            mesh_id: mesh_id.clone(),
                            mesh_label: mesh_label.clone(),
                            device_id: device_id.clone(),
                            cancel: tok.clone(),
                            close_reason: close_reason.clone(),
                            outbound: outbound.clone(),
                            streams: streams.clone(),
                            connected_seq: seq,
                            protocol_version: effective_version,
                            negotiated_capabilities: negotiated.clone(),
                            use_binary_data,
                            is_tls,
                            rtt_ms: rtt_ms.clone(),
                        };
                        if let Some(prev) = st.active_tunnels.insert(device_id.clone(), active) {
                            if prev.mesh_label != mesh_label {
                                reconcile_label_mapping_locked(&mut st, &prev.mesh_label, &device_id);
                            }
                            prev.terminate("ERR_SESSION_REPLACED");
                        }
                        st.tunnels_by_label
                            .insert(mesh_label.clone(), device_id.clone());
                        Ok((sid, rem, tok, seq, rtt_ms))
                    }
                }
            }
        };

        let (session_id, remaining, device_tok, connected_seq, tunnel_rtt_ms) = match auth_result {
            Ok(ok) => ok,
            Err(reason) => {
                let _ = write_frame_bounded(
                    &mut stream,
                    &ControlFrame::AuthDenied {
                        reason: reason.to_string(),
                    },
                    TUNNEL_CONNECT_TIMEOUT,
                    &global_stop,
                )
                .await;
                return Err(MeshError::AuthDenied(reason.to_string()));
            }
        };

        let remove_registered_tunnel = || {
            if let Ok(mut st) = self.inner.lock() {
                let should_remove = st
                    .active_tunnels
                    .get(&device_id)
                    .map(|cur| cur.connected_seq == connected_seq)
                    .unwrap_or(false);
                if should_remove {
                    st.active_tunnels.remove(&device_id);
                    reconcile_label_mapping_locked(&mut st, &mesh_label, &device_id);
                }
            }
        };

        match write_frame_bounded(
            &mut stream,
            &ControlFrame::AuthOk {
                assigned_session_id: session_id,
                remaining_bytes: remaining,
                server_protocol_version: effective_version,
                negotiated_capabilities: negotiated,
            },
            TUNNEL_CONNECT_TIMEOUT,
            &global_stop,
        )
        .await
        {
            Ok(true) => {}
            Ok(false) => {
                remove_registered_tunnel();
                return Ok(());
            }
            Err(e) => {
                remove_registered_tunnel();
                return Err(e);
            }
        }

        let (reader, mut writer) = tokio::io::split(stream);
        let (write_frame_timeout, shutdown_write_timeout, writer_teardown_timeout, idle_timeout) =
            self.tunnel_timeouts();
        let writer_stop = CancellationToken::new();

        let srv_w = self.clone();
        let tok_w = device_tok.clone();
        let writer_stop_w = writer_stop.clone();
        let global_w = global_stop.clone();
        let reason_w = close_reason.clone();
        let label_w = mesh_label.clone();
        let writer_handle = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = writer_stop_w.cancelled() => break,
                    _ = tok_w.cancelled() => {
                        let explicit = reason_w.lock().ok().and_then(|g| *g);
                        let should_send_denied = explicit.is_some() || !global_w.is_cancelled();
                        if should_send_denied {
                            let reason = explicit.unwrap_or_else(|| {
                                if srv_w.is_mesh_banned(&label_w) {
                                    "ERR_MESH_BANNED"
                                } else {
                                    "ERR_REVOKED"
                                }
                            });
                            let denied_frame = WireFrame::Control(ControlFrame::AuthDenied {
                                reason: reason.to_string(),
                            });
                            let sent = tokio::select! {
                                biased;
                                _ = writer_stop_w.cancelled() => false,
                                res = tokio::time::timeout(
                                    shutdown_write_timeout,
                                    write_wire_frame_half(&mut writer, &denied_frame),
                                ) => matches!(res, Ok(Ok(()))),
                            };
                            if sent {
                                tokio::select! {
                                    biased;
                                    _ = writer_stop_w.cancelled() => {}
                                    _ = tokio::time::timeout(shutdown_write_timeout, writer.shutdown()) => {}
                                }
                            }
                        } else {
                            tokio::select! {
                                biased;
                                _ = writer_stop_w.cancelled() => {}
                                _ = tokio::time::timeout(shutdown_write_timeout, writer.shutdown()) => {}
                            }
                        }
                        break;
                    }
                    maybe_frame = outbound_rx.recv() => {
                        let Some(frame) = maybe_frame else { break; };
                        let write_res = tokio::select! {
                            biased;
                            _ = writer_stop_w.cancelled() => break,
                            _ = tok_w.cancelled() => break,
                            res = tokio::time::timeout(
                                write_frame_timeout,
                                write_wire_frame_half(&mut writer, &frame),
                            ) => res,
                        };
                        if !matches!(write_res, Ok(Ok(()))) {
                            tok_w.cancel();
                            break;
                        }
                    }
                }
            }
        });

        let mut orphan_close_limiter = OrphanCloseLimiter::new();
        let mut frame_reader = WireFrameReader::new(reader);
        let mut idle_deadline = tokio::time::Instant::now() + idle_timeout;
        let mut rtt_probe_tick = tokio::time::interval_at(
            tokio::time::Instant::now() + Duration::from_secs(1),
            Duration::from_secs(30),
        );
        rtt_probe_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut next_server_ping_nonce: u64 = 0x8000_0000_0000_0001;
        let mut pending_rtt_ping: Option<(u64, tokio::time::Instant)> = None;

        loop {
            let frame_res = tokio::select! {
                biased;
                _ = device_tok.cancelled() => break,
                _ = tokio::time::sleep_until(idle_deadline) => break,
                _ = rtt_probe_tick.tick() => {
                    let nonce = next_server_ping_nonce;
                    next_server_ping_nonce = next_server_ping_nonce
                        .wrapping_add(1)
                        .max(0x8000_0000_0000_0001);
                    match outbound.try_send_control(WireFrame::Control(ControlFrame::Ping { nonce })) {
                        Ok(()) => {
                            pending_rtt_ping = Some((nonce, tokio::time::Instant::now()));
                        }
                        Err(TryControlError::Full) => {}
                        Err(TryControlError::Closed) => break,
                    }
                    continue;
                }
                r = frame_reader.read_frame() => {
                    idle_deadline = tokio::time::Instant::now() + idle_timeout;
                    r
                }
            };

            let wire_frame = match frame_res {
                Ok(f) => f,
                Err(_) => break,
            };

            match wire_frame {
                WireFrame::StreamDataBin { stream_id, payload } => {
                    if !self
                        .deliver_relay_stream_data(
                            &mesh_label,
                            stream_id,
                            payload,
                            &streams,
                            &outbound,
                            &device_tok,
                            &mut orphan_close_limiter,
                        )
                        .await?
                    {
                        break;
                    }
                }
                WireFrame::Control(ControlFrame::DataChunk { payload_b64, .. }) => {
                    let payload_len = base64::engine::general_purpose::STANDARD
                        .decode(payload_b64.as_bytes())
                        .map(|v| v.len() as u64)
                        .unwrap_or(0);
                    let (rem_after, total_metered, exhausted) =
                        self.bill_bytes(&mesh_label, payload_len)?;
                    if exhausted {
                        if let Ok(mut g) = close_reason.lock() {
                            *g = Some("ERR_QUOTA_EXCEEDED");
                        }
                        device_tok.cancel();
                        break;
                    }
                    if outbound
                        .send_control(WireFrame::Control(ControlFrame::QuotaStatus {
                            remaining_bytes: rem_after,
                            bytes_metered_total: total_metered,
                        }))
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
                WireFrame::Control(ControlFrame::StreamData {
                    stream_id,
                    payload_b64,
                }) => {
                    // Skip decoding & billing if stream is already closed/unknown.
                    let is_active = streams
                        .lock()
                        .ok()
                        .map(|map| map.contains_key(&stream_id))
                        .unwrap_or(false);
                    if !is_active {
                        if orphan_close_limiter.should_send(stream_id, tokio::time::Instant::now())
                            && matches!(
                                outbound.try_send_control(WireFrame::Control(
                                    ControlFrame::StreamClose { stream_id }
                                )),
                                Err(TryControlError::Closed)
                            )
                        {
                            break;
                        }
                        continue;
                    }
                    let Ok(bytes) =
                        base64::engine::general_purpose::STANDARD.decode(payload_b64.as_bytes())
                    else {
                        continue;
                    };
                    if !self
                        .deliver_relay_stream_data(
                            &mesh_label,
                            stream_id,
                            bytes,
                            &streams,
                            &outbound,
                            &device_tok,
                            &mut orphan_close_limiter,
                        )
                        .await?
                    {
                        break;
                    }
                }
                WireFrame::Control(ControlFrame::StreamClose { stream_id }) => {
                    // Normal phone-side EOF: remove from map (dropping resp_tx so resp_rx
                    // drains any buffered chunks cleanly before closing client_w), and drop
                    // any unsent upload frames queued for this stream.
                    if let Ok(mut map) = streams.lock() {
                        map.remove(&stream_id);
                    }
                    outbound.abort_stream(stream_id, false);
                }
                WireFrame::Control(ControlFrame::Ping { nonce }) => {
                    if matches!(
                        outbound.try_send_control(WireFrame::Control(ControlFrame::Pong { nonce })),
                        Err(TryControlError::Closed)
                    ) {
                        break;
                    }
                }
                WireFrame::Control(ControlFrame::Pong { nonce }) => {
                    if let Some((expected_nonce, sent_at)) = pending_rtt_ping {
                        if expected_nonce == nonce {
                            let ms = sent_at.elapsed().as_millis().clamp(1, 60_000) as u32;
                            tunnel_rtt_ms.store(ms, Ordering::Relaxed);
                            pending_rtt_ping = None;
                        }
                    }
                }
                WireFrame::Control(_) => {}
            }
        }

        // Stop routing new HTTP ingress streams to this dying session immediately
        remove_registered_tunnel();
        // Signal EOF/abort to every multiplexed HTTP ingress stream
        if let Ok(mut map) = streams.lock() {
            for (_, entry) in map.drain() {
                entry.stop.cancel();
            }
        }
        outbound.close();
        if !device_tok.is_cancelled() {
            // Peer closed or read timed out: no AuthDenied to send, abort any stalled write immediately.
            writer_stop.cancel();
        }
        drop(frame_reader);
        await_or_abort_writer(writer_handle, writer_teardown_timeout).await;
        device_tok.cancel();
        Ok(())
    }

    /// Deliver one inbound phone->relay stream data frame without deadlocking the tunnel loop
    /// and without billing bytes for closed/orphaned or evicted streams.
    /// Returns `Ok(true)` to continue the tunnel loop, or `Ok(false)` to terminate it.
    #[allow(clippy::too_many_arguments)]
    async fn deliver_relay_stream_data(
        &self,
        mesh_label: &str,
        stream_id: u32,
        payload: Vec<u8>,
        streams: &StreamMap,
        outbound: &TunnelOutbound,
        device_tok: &CancellationToken,
        orphan_close_limiter: &mut OrphanCloseLimiter,
    ) -> Result<bool, MeshError> {
        let (maybe_entry, active_count) = streams
            .lock()
            .ok()
            .map(|map| (map.get(&stream_id).cloned(), map.len()))
            .unwrap_or((None, 0));

        let Some(entry) = maybe_entry else {
            // Orphan frame for already-closed/unknown stream: NEVER bill, send rate-limited StreamClose.
            if orphan_close_limiter.should_send(stream_id, tokio::time::Instant::now())
                && matches!(
                    outbound.try_send_control(WireFrame::Control(ControlFrame::StreamClose {
                        stream_id
                    })),
                    Err(TryControlError::Closed)
                )
            {
                return Ok(false);
            }
            return Ok(true);
        };

        enum DeliverySlot<'a> {
            Ready(mpsc::Permit<'a, Vec<u8>>),
            Closed,
            Stalled,
            TunnelStopped,
        }

        let slot = match entry.tx.try_reserve() {
            Ok(permit) => DeliverySlot::Ready(permit),
            Err(mpsc::error::TrySendError::Closed(())) => DeliverySlot::Closed,
            Err(mpsc::error::TrySendError::Full(())) => {
                // Bounded grace lets healthy slow downloads apply natural TCP pacing while
                // guaranteeing a paused/stalled stream is evicted promptly instead of freezing
                // Ping/Pong, StreamClose, or other multiplexed streams.
                let stall_timeout = if active_count > 1 {
                    RELAY_STREAM_STALL_TIMEOUT_MULTI
                } else {
                    RELAY_STREAM_STALL_TIMEOUT_SINGLE
                };
                tokio::select! {
                    biased;
                    _ = device_tok.cancelled() => DeliverySlot::TunnelStopped,
                    _ = entry.stop.cancelled() => DeliverySlot::Closed,
                    res = tokio::time::timeout(stall_timeout, entry.tx.reserve()) => match res {
                        Ok(Ok(permit)) => DeliverySlot::Ready(permit),
                        Ok(Err(_)) => DeliverySlot::Closed,
                        Err(_) => DeliverySlot::Stalled,
                    }
                }
            }
        };

        match slot {
            DeliverySlot::TunnelStopped => Ok(false),
            DeliverySlot::Ready(permit) => {
                let (pace_bytes, exhausted) = self.account_ingress_stream_bytes(
                    mesh_label,
                    payload.len() as u64,
                    entry.exempt_bytes_used.as_deref(),
                )?;
                if exhausted {
                    // Abort ONLY this stream (sending StreamClose back to the phone) so the
                    // device reverse tunnel remains alive for WebRTC P2P signaling & instant top-up.
                    drop(permit);
                    if let Some(ref flag) = entry.quota_exceeded {
                        flag.store(true, Ordering::SeqCst);
                    }
                    let removed = streams
                        .lock()
                        .ok()
                        .and_then(|mut map| map.remove(&stream_id));
                    if let Some(evicted) = removed {
                        evicted.stop.cancel();
                    } else {
                        entry.stop.cancel();
                    }
                    orphan_close_limiter.mark_sent(stream_id, tokio::time::Instant::now());
                    outbound.abort_stream(stream_id, true);
                    return Ok(true);
                }
                if pace_bytes > 0
                    && !self
                        .pace_mesh_bytes(mesh_label, pace_bytes, &entry.stop)
                        .await
                {
                    drop(permit);
                    if device_tok.is_cancelled() {
                        return Ok(false);
                    }
                    let was_open = streams
                        .lock()
                        .ok()
                        .map(|mut map| map.remove(&stream_id).is_some())
                        .unwrap_or(false);
                    if was_open {
                        orphan_close_limiter.mark_sent(stream_id, tokio::time::Instant::now());
                    }
                    outbound.abort_stream(stream_id, was_open);
                    return Ok(true);
                }
                permit.send(payload);
                Ok(true)
            }
            DeliverySlot::Closed => {
                if let Ok(mut map) = streams.lock() {
                    map.remove(&stream_id);
                }
                outbound.abort_stream(stream_id, false);
                if orphan_close_limiter.should_send(stream_id, tokio::time::Instant::now())
                    && matches!(
                        outbound.try_send_control(WireFrame::Control(ControlFrame::StreamClose {
                            stream_id
                        })),
                        Err(TryControlError::Closed)
                    )
                {
                    return Ok(false);
                }
                Ok(true)
            }
            DeliverySlot::Stalled => {
                // Downstream client on this stream is stalled: evict ONLY this stream and
                // send high-priority StreamClose back to the phone. Do not bill dropped bytes.
                let removed = streams
                    .lock()
                    .ok()
                    .and_then(|mut map| map.remove(&stream_id));
                if let Some(evicted) = removed {
                    evicted.stop.cancel();
                } else {
                    entry.stop.cancel();
                }
                orphan_close_limiter.mark_sent(stream_id, tokio::time::Instant::now());
                outbound.abort_stream(stream_id, true);
                Ok(true)
            }
        }
    }
}

fn reconcile_label_mapping_locked(st: &mut RelayState, mesh_label: &str, removed_device: &str) {
    let points_to_removed = st
        .tunnels_by_label
        .get(mesh_label)
        .map(|d| d == removed_device)
        .unwrap_or(false);
    if !points_to_removed {
        return;
    }
    let replacement = st
        .active_tunnels
        .values()
        .filter(|t| t.mesh_label == mesh_label && !t.cancel.is_cancelled())
        .max_by_key(|t| t.connected_seq)
        .map(|t| t.device_id.clone());
    match replacement {
        Some(dev) => {
            st.tunnels_by_label.insert(mesh_label.to_string(), dev);
        }
        None => {
            st.tunnels_by_label.remove(mesh_label);
        }
    }
}

// =============================================================================
// Port 7443 Tunnel Transport TLS 1.3 (rustls + ring + rcgen)
// =============================================================================

fn ensure_rustls_crypto_provider() {
    static INIT: Once = Once::new();
    INIT.call_once(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

fn load_server_tls_from_pem_files(
    cert_path: &str,
    key_path: &str,
) -> std::io::Result<Arc<rustls::ServerConfig>> {
    ensure_rustls_crypto_provider();
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert_path)
        .map_err(|e| std::io::Error::other(format!("read relay TLS cert {cert_path}: {e}")))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| std::io::Error::other(format!("parse relay TLS cert {cert_path}: {e}")))?;
    if certs.is_empty() {
        return Err(std::io::Error::other(format!(
            "relay TLS cert {cert_path} contained no certificates"
        )));
    }
    let key = PrivateKeyDer::from_pem_file(key_path)
        .map_err(|e| std::io::Error::other(format!("parse relay TLS key {key_path}: {e}")))?;
    let cfg = rustls::ServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| std::io::Error::other(format!("rustls ServerConfig failed: {e}")))?;
    Ok(Arc::new(cfg))
}

fn generate_ephemeral_server_tls_config() -> std::io::Result<Arc<rustls::ServerConfig>> {
    ensure_rustls_crypto_provider();
    let key_pair = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
        .map_err(|e| std::io::Error::other(format!("rcgen keygen failed: {e}")))?;
    let mut params = CertificateParams::new(vec![RELAY_TLS_SNI.to_string()])
        .map_err(|e| std::io::Error::other(format!("rcgen params failed: {e}")))?;
    params.is_ca = IsCa::NoCa;
    params.key_usages = vec![
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::KeyEncipherment,
    ];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, RELAY_TLS_SNI);
    dn.push(DnType::OrganizationName, "NASDroid Relay Edge");
    params.distinguished_name = dn;

    let cert = params
        .self_signed(&key_pair)
        .map_err(|e| std::io::Error::other(format!("rcgen self-sign failed: {e}")))?;
    let cert_der = cert.der().clone();
    let key_der = PrivateKeyDer::from_pem_slice(key_pair.serialize_pem().as_bytes())
        .map_err(|e| std::io::Error::other(format!("private key DER failed: {e}")))?;
    let cfg = rustls::ServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .map_err(|e| std::io::Error::other(format!("rustls ServerConfig failed: {e}")))?;
    Ok(Arc::new(cfg))
}

fn load_or_generate_server_tls_config() -> std::io::Result<Arc<rustls::ServerConfig>> {
    let cert_env = std::env::var("NAS_RELAY_TLS_CERT")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let key_env = std::env::var("NAS_RELAY_TLS_KEY")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    if let (Some(cert_path), Some(key_path)) = (cert_env, key_env) {
        match load_server_tls_from_pem_files(&cert_path, &key_path) {
            Ok(cfg) => return Ok(cfg),
            Err(err) => {
                tracing::warn!(
                    "failed to load NAS_RELAY_TLS_CERT/KEY ({err}); falling back to ephemeral self-signed TLS 1.3 cert"
                );
            }
        }
    }
    generate_ephemeral_server_tls_config()
}

/// Custom rustls verifier for port 7443 relay transport TLS 1.3.
/// Accepts the relay's ephemeral self-signed transport certificate while cryptographically verifying
/// the TLS handshake signature; peer authentication is enforced via Ed25519 `AuthHello` inside TLS.
#[derive(Debug)]
struct RelayTransportCertVerifier {
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl ServerCertVerifier for RelayTransportCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if end_entity.as_ref().is_empty() {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::BadEncoding,
            ));
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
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
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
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

fn tunnel_tls_connector() -> TlsConnector {
    static CONNECTOR: OnceLock<TlsConnector> = OnceLock::new();
    CONNECTOR
        .get_or_init(|| {
            ensure_rustls_crypto_provider();
            let provider = Arc::new(rustls::crypto::ring::default_provider());
            let verifier = Arc::new(RelayTransportCertVerifier {
                provider: provider.clone(),
            });
            let cfg = rustls::ClientConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13])
                .expect("TLS 1.3 protocol version supported by ring provider")
                .dangerous()
                .with_custom_certificate_verifier(verifier)
                .with_no_client_auth();
            TlsConnector::from(Arc::new(cfg))
        })
        .clone()
}

/// Transport stream for a `TunnelClient` (TLS 1.3 encrypted by default, with plaintext fallback).
pub enum TunnelStream {
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
    Plain(TcpStream),
}

impl TunnelStream {
    pub fn is_tls(&self) -> bool {
        matches!(self, Self::Tls(_))
    }

    pub fn tls_protocol_version(&self) -> Option<rustls::ProtocolVersion> {
        match self {
            Self::Tls(s) => s.get_ref().1.protocol_version(),
            Self::Plain(_) => None,
        }
    }
}

impl AsyncRead for TunnelStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Tls(s) => Pin::new(&mut **s).poll_read(cx, buf),
            Self::Plain(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for TunnelStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Self::Tls(s) => Pin::new(&mut **s).poll_write(cx, buf),
            Self::Plain(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Tls(s) => Pin::new(&mut **s).poll_flush(cx),
            Self::Plain(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Tls(s) => Pin::new(&mut **s).poll_shutdown(cx),
            Self::Plain(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

pub struct TunnelClient {
    stream: TunnelStream,
    pub session_id: String,
    pub remaining_bytes: u64,
    pub server_protocol_version: u16,
    pub negotiated_capabilities: Vec<String>,
}

impl TunnelClient {
    /// Connect to a `RelayEdgeServer` over TLS 1.3 (SNI `"nasdroid-relay"`) and authenticate via
    /// Ed25519-signed `AuthHello`.
    pub async fn connect(
        addr: SocketAddr,
        identity: &MeshIdentity,
        cluster_epoch: u64,
    ) -> Result<Self, MeshError> {
        let tcp = TcpStream::connect(addr).await?;
        configure_tunnel_socket(&tcp);
        let sni = ServerName::try_from(RELAY_TLS_SNI)
            .map_err(|e| std::io::Error::other(format!("invalid relay SNI: {e}")))?;
        let tls_stream = tunnel_tls_connector().connect(sni, tcp).await?;
        Self::handshake_over_stream(TunnelStream::Tls(Box::new(tls_stream)), identity, cluster_epoch)
            .await
    }

    /// Connect to a `RelayEdgeServer` without TLS (plaintext fallback for legacy/diagnostic tests).
    pub async fn connect_plaintext(
        addr: SocketAddr,
        identity: &MeshIdentity,
        cluster_epoch: u64,
    ) -> Result<Self, MeshError> {
        let tcp = TcpStream::connect(addr).await?;
        configure_tunnel_socket(&tcp);
        Self::handshake_over_stream(TunnelStream::Plain(tcp), identity, cluster_epoch).await
    }

    async fn handshake_over_stream(
        mut stream: TunnelStream,
        identity: &MeshIdentity,
        cluster_epoch: u64,
    ) -> Result<Self, MeshError> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let hello = identity.sign_auth_hello(cluster_epoch, now);
        write_frame(&mut stream, &hello).await?;

        match read_frame(&mut stream).await? {
            ControlFrame::AuthOk {
                assigned_session_id,
                remaining_bytes,
                server_protocol_version,
                negotiated_capabilities,
            } => Ok(Self {
                stream,
                session_id: assigned_session_id,
                remaining_bytes,
                server_protocol_version,
                negotiated_capabilities,
            }),
            ControlFrame::AuthDenied { reason } => Err(MeshError::AuthDenied(reason)),
            _ => Err(MeshError::UnexpectedFrame),
        }
    }

    pub fn is_tls(&self) -> bool {
        self.stream.is_tls()
    }

    pub fn tls_protocol_version(&self) -> Option<rustls::ProtocolVersion> {
        self.stream.tls_protocol_version()
    }

    pub fn into_stream(self) -> TunnelStream {
        self.stream
    }

    pub async fn send_data(&mut self, stream_id: u32, payload: &[u8]) -> Result<(u64, u64), MeshError> {
        let b64 = base64::engine::general_purpose::STANDARD.encode(payload);
        write_frame(
            &mut self.stream,
            &ControlFrame::DataChunk {
                stream_id,
                payload_b64: b64,
            },
        )
        .await?;
        match read_frame(&mut self.stream).await? {
            ControlFrame::QuotaStatus {
                remaining_bytes,
                bytes_metered_total,
            } => {
                self.remaining_bytes = remaining_bytes;
                Ok((remaining_bytes, bytes_metered_total))
            }
            ControlFrame::AuthDenied { reason } => Err(MeshError::AuthDenied(reason)),
            _ => Err(MeshError::UnexpectedFrame),
        }
    }

    pub async fn recv_frame(&mut self) -> Result<ControlFrame, MeshError> {
        read_frame(&mut self.stream).await
    }
}

// =============================================================================
// Phone-Side Persistent Reverse Tunnel Supervisor
// =============================================================================

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct TunnelRuntimeStatus {
    pub running: bool,
    pub connected: bool,
    pub relay_addr: String,
    pub is_official_relay: bool,
    pub session_id: String,
    pub mesh_id: String,
    pub mesh_dns_label: String,
    pub remaining_bytes: u64,
    pub active_streams: usize,
    pub reconnect_count: u64,
    pub last_error: String,
    #[serde(default)]
    pub server_protocol_version: u16,
    #[serde(default)]
    pub negotiated_capabilities: Vec<String>,
}

pub struct ReverseTunnelSupervisor {
    relay_addr: String,
    local_http_port: u16,
    identity: MeshIdentity,
    cluster_epoch: u64,
    is_official_relay: bool,
    shutdown: CancellationToken,
    status: Arc<Mutex<TunnelRuntimeStatus>>,
    keepalive_interval: Duration,
    pong_timeout: Duration,
    pong_data_grace: Duration,
    write_frame_timeout: Duration,
    writer_teardown_timeout: Duration,
    backoff_min: Duration,
    backoff_max: Duration,
}

impl ReverseTunnelSupervisor {
    pub fn new(
        relay_addr: String,
        local_http_port: u16,
        identity: MeshIdentity,
        is_official_relay: bool,
        shutdown: CancellationToken,
        status: Arc<Mutex<TunnelRuntimeStatus>>,
    ) -> Self {
        Self {
            relay_addr,
            local_http_port: if local_http_port == 0 {
                8080
            } else {
                local_http_port
            },
            identity,
            cluster_epoch: 1,
            is_official_relay,
            shutdown,
            status,
            keepalive_interval: TUNNEL_KEEPALIVE_INTERVAL,
            pong_timeout: TUNNEL_PONG_TIMEOUT,
            pong_data_grace: TUNNEL_PONG_DATA_GRACE_EXTENSION,
            write_frame_timeout: TUNNEL_WRITE_FRAME_TIMEOUT,
            writer_teardown_timeout: TUNNEL_WRITER_TEARDOWN_TIMEOUT,
            backoff_min: TUNNEL_BACKOFF_MIN,
            backoff_max: TUNNEL_BACKOFF_MAX,
        }
    }

    pub fn with_cluster_epoch(mut self, cluster_epoch: u64) -> Self {
        self.cluster_epoch = cluster_epoch.max(1);
        self
    }

    #[cfg(test)]
    fn with_timings_for_test(
        mut self,
        keepalive_interval: Duration,
        pong_timeout: Duration,
        write_frame_timeout: Duration,
        writer_teardown_timeout: Duration,
        backoff_min: Duration,
    ) -> Self {
        self.keepalive_interval = keepalive_interval;
        self.pong_timeout = pong_timeout;
        self.pong_data_grace = (pong_timeout.saturating_mul(2) / 3)
            .min(TUNNEL_PONG_DATA_GRACE_EXTENSION);
        self.write_frame_timeout = write_frame_timeout;
        self.writer_teardown_timeout = writer_teardown_timeout;
        self.backoff_min = backoff_min;
        self.backoff_max = backoff_min.max(Duration::from_millis(50));
        self
    }

    pub async fn run(self) {
        if let Ok(mut st) = self.status.lock() {
            st.running = true;
            st.connected = false;
            st.relay_addr = self.relay_addr.clone();
            st.is_official_relay = self.is_official_relay;
            st.mesh_id = self.identity.mesh_id.clone();
            st.mesh_dns_label = mesh_dns_label(&self.identity.mesh_id);
            st.active_streams = 0;
            st.last_error.clear();
            st.server_protocol_version = 0;
            st.negotiated_capabilities.clear();
        }

        let mut backoff = self.backoff_min;

        while !self.shutdown.is_cancelled() {
            let mut sleep_for = backoff;
            let mut protocol_too_old = false;
            match self.connect_once().await {
                Ok(client) => {
                    backoff = self.backoff_min;
                    sleep_for = backoff;
                    self.drive_session(client).await;
                }
                Err(err) => {
                    protocol_too_old = err == "ERR_PROTOCOL_TOO_OLD";
                    if let Ok(mut st) = self.status.lock() {
                        st.connected = false;
                        st.active_streams = 0;
                        st.server_protocol_version = 0;
                        st.negotiated_capabilities.clear();
                        st.last_error = err;
                    }
                    if protocol_too_old {
                        sleep_for = TUNNEL_BACKOFF_PROTOCOL_TOO_OLD;
                    }
                }
            }

            if self.shutdown.is_cancelled() {
                break;
            }
            if let Ok(mut st) = self.status.lock() {
                st.reconnect_count = st.reconnect_count.saturating_add(1);
            }
            tokio::select! {
                _ = self.shutdown.cancelled() => break,
                _ = tokio::time::sleep(sleep_for) => {}
            }
            if !protocol_too_old {
                backoff = (backoff * 2).min(self.backoff_max);
            }
        }

        if let Ok(mut st) = self.status.lock() {
            st.running = false;
            st.connected = false;
            st.active_streams = 0;
            st.server_protocol_version = 0;
            st.negotiated_capabilities.clear();
        }
    }

    async fn connect_once(&self) -> Result<TunnelClient, String> {
        let lookup = tokio::select! {
            _ = self.shutdown.cancelled() => return Err("shutdown".to_string()),
            res = tokio::time::timeout(TUNNEL_CONNECT_TIMEOUT, tokio::net::lookup_host(self.relay_addr.as_str())) => res,
        };
        let addrs: Vec<SocketAddr> = match lookup {
            Ok(Ok(iter)) => iter.collect(),
            Ok(Err(e)) => return Err(format!("dns resolve failed: {e}")),
            Err(_) => return Err("dns resolve timed out".to_string()),
        };
        if addrs.is_empty() {
            return Err("relay host resolved to no addresses".to_string());
        }

        let mut last_err = "connect failed".to_string();
        for addr in addrs {
            let attempt = tokio::select! {
                _ = self.shutdown.cancelled() => return Err("shutdown".to_string()),
                res = tokio::time::timeout(
                    TUNNEL_CONNECT_TIMEOUT,
                    TunnelClient::connect(addr, &self.identity, self.cluster_epoch),
                ) => res,
            };
            match attempt {
                Ok(Ok(client)) => return Ok(client),
                Ok(Err(MeshError::AuthDenied(reason))) => return Err(reason),
                Ok(Err(e)) => last_err = e.to_string(),
                Err(_) => last_err = format!("connect to {addr} timed out"),
            }
        }
        Err(last_err)
    }

    async fn drive_session(&self, client: TunnelClient) {
        let session_id = client.session_id.clone();
        let remaining_bytes = client.remaining_bytes;
        let server_protocol_version = client.server_protocol_version;
        let negotiated_capabilities = client.negotiated_capabilities.clone();
        self.drive_session_io(
            client.into_stream(),
            session_id,
            remaining_bytes,
            server_protocol_version,
            negotiated_capabilities,
        )
        .await;
    }

    async fn drive_session_io<S>(
        &self,
        stream: S,
        session_id: String,
        remaining_bytes: u64,
        server_protocol_version: u16,
        negotiated_capabilities: Vec<String>,
    ) where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let use_binary_data = negotiated_capabilities.iter().any(|c| c == CAP_BIN_DATA_V1);
        if let Ok(mut st) = self.status.lock() {
            st.connected = true;
            st.session_id = session_id;
            st.remaining_bytes = remaining_bytes;
            st.server_protocol_version = server_protocol_version;
            st.negotiated_capabilities = negotiated_capabilities;
            st.last_error.clear();
        }

        let (reader, mut writer) = tokio::io::split(stream);
        let (outbound, mut outbound_rx) = tunnel_outbound_channel(PHONE_STREAM_OUT_CAP);
        let conn_stop = self.shutdown.child_token();
        let local_streams: StreamMap = Arc::new(Mutex::new(HashMap::new()));

        let stop_w = conn_stop.clone();
        let write_frame_timeout = self.write_frame_timeout;
        let writer_handle = tokio::spawn(async move {
            loop {
                let maybe_frame = tokio::select! {
                    biased;
                    _ = stop_w.cancelled() => return None,
                    frame = outbound_rx.recv() => frame,
                };
                let frame = maybe_frame?;
                let write_res = tokio::select! {
                    biased;
                    _ = stop_w.cancelled() => return None,
                    res = tokio::time::timeout(
                        write_frame_timeout,
                        write_wire_frame_half(&mut writer, &frame),
                    ) => res,
                };
                match write_res {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => {
                        stop_w.cancel();
                        return Some(format!("tunnel write failed: {e}"));
                    }
                    Err(_) => {
                        stop_w.cancel();
                        return Some(format!(
                            "tunnel write timed out after {}ms",
                            write_frame_timeout.as_millis()
                        ));
                    }
                }
            }
        });

        struct PendingPing {
            nonce: u64,
            deadline: tokio::time::Instant,
            enqueued: bool,
            inbound_data_since_ping: bool,
            grace_extended: bool,
        }

        enum LoopEvent {
            Stopped,
            PongTimeout(u64),
            KeepaliveTick,
            Frame(Result<WireFrame, MeshError>),
        }

        let mut keepalive = tokio::time::interval(self.keepalive_interval);
        keepalive.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        keepalive.tick().await; // skip immediate first tick

        let mut next_ping_nonce: u64 = 1;
        let mut pending_ping: Option<PendingPing> = None;
        let mut frame_reader = WireFrameReader::new(reader);
        let mut session_error: Option<String> = None;

        loop {
            let pong_sleep = async {
                match pending_ping.as_ref() {
                    Some(p) => tokio::time::sleep_until(p.deadline).await,
                    None => std::future::pending::<()>().await,
                }
            };

            let event = tokio::select! {
                biased;
                _ = conn_stop.cancelled() => LoopEvent::Stopped,
                _ = pong_sleep => {
                    let nonce = pending_ping.as_ref().map(|p| p.nonce).unwrap_or(0);
                    LoopEvent::PongTimeout(nonce)
                }
                _ = keepalive.tick() => LoopEvent::KeepaliveTick,
                res = frame_reader.read_frame() => LoopEvent::Frame(res),
            };

            let wire_frame = match event {
                LoopEvent::Stopped => break,
                LoopEvent::PongTimeout(nonce) => {
                    if let Some(ref mut pending) = pending_ping {
                        if pending.inbound_data_since_ping
                            && !pending.grace_extended
                            && !self.pong_data_grace.is_zero()
                        {
                            // Active inbound StreamData frames prove the VPS->Phone direction is
                            // actively delivering upload traffic; allow ONE bounded grace extension
                            // while keeping `pending_ping` armed so a genuinely wedged relay reader
                            // loop that stops replying Pong still times out cleanly.
                            pending.grace_extended = true;
                            pending.inbound_data_since_ping = false;
                            pending.deadline = tokio::time::Instant::now() + self.pong_data_grace;
                            tracing::debug!(
                                nonce,
                                grace_ms = self.pong_data_grace.as_millis() as u64,
                                "extending tunnel pong deadline once due to active inbound stream data"
                            );
                            continue;
                        }
                    }
                    if !self.shutdown.is_cancelled() {
                        let extended = pending_ping.as_ref().is_some_and(|p| p.grace_extended);
                        let effective_timeout_ms = if extended {
                            (self.pong_timeout + self.pong_data_grace).as_millis()
                        } else {
                            self.pong_timeout.as_millis()
                        };
                        session_error = Some(format!(
                            "tunnel pong timeout after {effective_timeout_ms}ms (ping nonce {nonce})"
                        ));
                    }
                    break;
                }
                LoopEvent::KeepaliveTick => {
                    if let Some(ref mut pending) = pending_ping {
                        if !pending.enqueued {
                            match outbound.try_send_control(WireFrame::Control(
                                ControlFrame::Ping {
                                    nonce: pending.nonce,
                                },
                            )) {
                                Ok(()) => pending.enqueued = true,
                                Err(TryControlError::Full) => {}
                                Err(TryControlError::Closed) => break,
                            }
                        }
                    } else {
                        let nonce = next_ping_nonce;
                        next_ping_nonce = next_ping_nonce.wrapping_add(1).max(1);
                        let deadline = tokio::time::Instant::now() + self.pong_timeout;
                        match outbound
                            .try_send_control(WireFrame::Control(ControlFrame::Ping { nonce }))
                        {
                            Ok(()) => {
                                pending_ping = Some(PendingPing {
                                    nonce,
                                    deadline,
                                    enqueued: true,
                                    inbound_data_since_ping: false,
                                    grace_extended: false,
                                });
                            }
                            Err(TryControlError::Full) => {
                                pending_ping = Some(PendingPing {
                                    nonce,
                                    deadline,
                                    enqueued: false,
                                    inbound_data_since_ping: false,
                                    grace_extended: false,
                                });
                            }
                            Err(TryControlError::Closed) => break,
                        }
                    }
                    continue;
                }
                LoopEvent::Frame(Ok(f)) => f,
                LoopEvent::Frame(Err(e)) => {
                    if !self.shutdown.is_cancelled() {
                        session_error = Some(e.to_string());
                    }
                    break;
                }
            };

            match wire_frame {
                WireFrame::Control(ControlFrame::StreamOpen {
                    stream_id,
                    is_official_relay: frame_official,
                    ..
                }) => {
                    let inject_official = self.is_official_relay || frame_official;
                    let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>(PHONE_STREAM_RX_CAP);
                    let stream_stop = conn_stop.child_token();
                    let out_handle = outbound.register_stream(stream_id);
                    // Register stream sender & stop token synchronously BEFORE spawning so
                    // immediate StreamData / StreamClose frames are never lost or raced.
                    let (prev, count) = if let Ok(mut map) = local_streams.lock() {
                        let prev = map.insert(
                            stream_id,
                            StreamEntry {
                                tx: in_tx,
                                stop: stream_stop.clone(),
                                exempt_bytes_used: None,
                                quota_exceeded: None,
                            },
                        );
                        (prev, map.len())
                    } else {
                        (None, 0)
                    };
                    if let Some(old) = prev {
                        old.stop.cancel();
                    }
                    if let Ok(mut st) = self.status.lock() {
                        st.active_streams = count;
                    }

                    let local_port = self.local_http_port;
                    let streams_ref = local_streams.clone();
                    let status_ref = self.status.clone();
                    tokio::spawn(async move {
                        bridge_local_http_stream(
                            stream_id,
                            local_port,
                            inject_official,
                            use_binary_data,
                            in_rx,
                            out_handle,
                            streams_ref,
                            status_ref,
                            stream_stop,
                        )
                        .await;
                    });
                }
                WireFrame::StreamDataBin { stream_id, payload } => {
                    let has_bytes = !payload.is_empty();
                    let delivered = dispatch_local_stream_data(
                        stream_id,
                        payload,
                        &local_streams,
                        &self.status,
                        &outbound,
                        &conn_stop,
                    )
                    .await;
                    if delivered && has_bytes {
                        if let Some(ref mut pending) = pending_ping {
                            pending.inbound_data_since_ping = true;
                        }
                    }
                }
                WireFrame::Control(ControlFrame::StreamData {
                    stream_id,
                    payload_b64,
                }) => {
                    let Ok(bytes) =
                        base64::engine::general_purpose::STANDARD.decode(payload_b64.as_bytes())
                    else {
                        continue;
                    };
                    let has_bytes = !bytes.is_empty();
                    let delivered = dispatch_local_stream_data(
                        stream_id,
                        bytes,
                        &local_streams,
                        &self.status,
                        &outbound,
                        &conn_stop,
                    )
                    .await;
                    if delivered && has_bytes {
                        if let Some(ref mut pending) = pending_ping {
                            pending.inbound_data_since_ping = true;
                        }
                    }
                }
                WireFrame::Control(ControlFrame::StreamClose { stream_id }) => {
                    // Relay-initiated StreamClose means the downstream client is GONE:
                    // cancel the stream's stop token so BOTH bridge halves abort and drop
                    // the local TcpStream immediately, AND evict any queued outbound frames
                    // so zero stale frames hit the TLS wire!
                    let (removed, count) = local_streams
                        .lock()
                        .ok()
                        .map(|mut m| (m.remove(&stream_id), m.len()))
                        .unwrap_or((None, 0));
                    if let Some(entry) = removed {
                        entry.stop.cancel();
                    }
                    outbound.abort_stream(stream_id, false);
                    if let Ok(mut st) = self.status.lock() {
                        st.active_streams = count;
                    }
                }
                WireFrame::Control(ControlFrame::AuthDenied { reason }) => {
                    session_error = Some(reason);
                    break;
                }
                WireFrame::Control(ControlFrame::QuotaStatus {
                    remaining_bytes, ..
                }) => {
                    if let Ok(mut st) = self.status.lock() {
                        st.remaining_bytes = remaining_bytes;
                    }
                }
                WireFrame::Control(ControlFrame::Ping { nonce }) => {
                    if matches!(
                        outbound.try_send_control(WireFrame::Control(ControlFrame::Pong { nonce })),
                        Err(TryControlError::Closed)
                    ) {
                        break;
                    }
                }
                WireFrame::Control(ControlFrame::Pong { nonce }) => {
                    // Only a genuine Pong echoing our pending Ping proves the remote relay's
                    // reader loop is unstuck; StreamOpen/StreamData frames must NEVER clear this.
                    if pending_ping.as_ref().is_some_and(|p| p.nonce == nonce) {
                        pending_ping = None;
                    }
                }
                WireFrame::Control(_) => {}
            }
        }

        conn_stop.cancel();
        if let Ok(mut map) = local_streams.lock() {
            for (_, entry) in map.drain() {
                entry.stop.cancel();
            }
        }
        outbound.close();
        drop(frame_reader);
        let writer_err = await_or_abort_writer(writer_handle, self.writer_teardown_timeout)
            .await
            .flatten();
        let final_error = session_error.or_else(|| {
            if self.shutdown.is_cancelled() {
                None
            } else {
                writer_err
            }
        });

        if let Ok(mut st) = self.status.lock() {
            st.connected = false;
            st.active_streams = 0;
            st.server_protocol_version = 0;
            st.negotiated_capabilities.clear();
            if let Some(err) = final_error {
                st.last_error = err;
            }
        }
    }
}

async fn dispatch_local_stream_data(
    stream_id: u32,
    payload: Vec<u8>,
    local_streams: &StreamMap,
    status: &Arc<Mutex<TunnelRuntimeStatus>>,
    outbound: &TunnelOutbound,
    conn_stop: &CancellationToken,
) -> bool {
    let maybe_entry = local_streams
        .lock()
        .ok()
        .and_then(|map| map.get(&stream_id).cloned());
    let Some(entry) = maybe_entry else {
        return false;
    };
    let send_res = match entry.tx.try_reserve() {
        Ok(permit) => {
            permit.send(payload);
            Ok(())
        }
        Err(mpsc::error::TrySendError::Closed(())) => Err(()),
        Err(mpsc::error::TrySendError::Full(())) => {
            tokio::select! {
                biased;
                _ = conn_stop.cancelled() => return false,
                _ = entry.stop.cancelled() => Err(()),
                res = tokio::time::timeout(PHONE_LOCAL_RX_STALL_TIMEOUT, entry.tx.reserve()) => {
                    match res {
                        Ok(Ok(permit)) => {
                            permit.send(payload);
                            Ok(())
                        }
                        _ => Err(()),
                    }
                }
            }
        }
    };
    if send_res.is_err() {
        let (removed, count) = local_streams
            .lock()
            .ok()
            .map(|mut m| (m.remove(&stream_id), m.len()))
            .unwrap_or((None, 0));
        if let Some(evicted) = removed {
            evicted.stop.cancel();
        } else {
            entry.stop.cancel();
        }
        if let Ok(mut st) = status.lock() {
            st.active_streams = count;
        }
        outbound.abort_stream(stream_id, true);
        return false;
    }
    true
}

pub fn spawn_reverse_tunnel(
    relay_addr: String,
    local_http_port: u16,
    identity: MeshIdentity,
    is_official_relay: bool,
    shutdown: CancellationToken,
    status: Arc<Mutex<TunnelRuntimeStatus>>,
) -> tokio::task::JoinHandle<()> {
    let supervisor = ReverseTunnelSupervisor::new(
        relay_addr,
        local_http_port,
        identity,
        is_official_relay,
        shutdown,
        status,
    );
    tokio::spawn(supervisor.run())
}

#[allow(clippy::too_many_arguments)]
async fn bridge_local_http_stream(
    stream_id: u32,
    local_http_port: u16,
    inject_official: bool,
    use_binary_data: bool,
    mut in_rx: mpsc::Receiver<Vec<u8>>,
    out_handle: StreamOutboundHandle,
    local_streams: StreamMap,
    status: Arc<Mutex<TunnelRuntimeStatus>>,
    stop: CancellationToken,
) {
    let local_stream = tokio::select! {
        biased;
        _ = stop.cancelled() => {
            cleanup_local_stream_aborted(stream_id, &local_streams, &status, &out_handle, false);
            return;
        }
        res = TcpStream::connect(("127.0.0.1", local_http_port)) => match res {
            Ok(s) => s,
            Err(_) => {
                cleanup_local_stream_aborted(stream_id, &local_streams, &status, &out_handle, true);
                return;
            }
        }
    };
    let _ = local_stream.set_nodelay(true);

    let (mut local_r, mut local_w) = local_stream.into_split();
    // Separate child token for stopping `in_handle` on local completion while keeping `stop`
    // reserved for external cancellation (remote StreamClose or tunnel disconnect).
    let in_stop = stop.child_token();
    // For non-official Upgrade requests, withhold any pipelined bytes past the request head
    // until the local HTTP server explicitly responds `HTTP/1.1 101`, preventing HTTP/1.1
    // keep-alive pipelining past `rewrite_tunneled_http_head`.
    let (upgrade_tx, upgrade_rx) = tokio::sync::oneshot::channel::<bool>();

    // Relay -> Local HTTP server (fail-closed HTTP/1.x head rewrite enforcing Connection: close
    // for non-Upgrade requests and stripping spoofed X-NASDroid-* headers).
    let stop_in = in_stop.clone();
    let in_handle = tokio::spawn(async move {
        let mut head_buf: Vec<u8> = Vec::new();
        let mut upgrade_rx_opt = Some(upgrade_rx);
        let mut head_forwarded = false;
        while !head_forwarded {
            let next = tokio::select! {
                biased;
                _ = stop_in.cancelled() => return,
                chunk = in_rx.recv() => chunk,
            };
            match next {
                Some(chunk) => {
                    head_buf.extend_from_slice(&chunk);
                    if find_any_header_end(&head_buf).is_some() {
                        let Some((to_send, head_len, is_upgrade)) =
                            try_rewrite_tunneled_http_head(&head_buf, inject_official)
                        else {
                            let _ = local_w.shutdown().await;
                            return;
                        };
                        if !inject_official && is_upgrade {
                            let write_res = tokio::select! {
                                biased;
                                _ = stop_in.cancelled() => return,
                                r = local_w.write_all(&to_send[..head_len]) => r,
                            };
                            if write_res.is_err() {
                                return;
                            }
                            let upgraded = if let Some(rx) = upgrade_rx_opt.take() {
                                tokio::select! {
                                    biased;
                                    _ = stop_in.cancelled() => return,
                                    res = rx => res.unwrap_or(false),
                                }
                            } else {
                                false
                            };
                            if !upgraded {
                                // Server did not switch protocols (101); drop any pipelined bytes
                                // and half-close so Hyper never parses a second HTTP/1.1 request.
                                let _ = local_w.shutdown().await;
                                return;
                            }
                            if head_len < to_send.len() {
                                let write_res = tokio::select! {
                                    biased;
                                    _ = stop_in.cancelled() => return,
                                    r = local_w.write_all(&to_send[head_len..]) => r,
                                };
                                if write_res.is_err() {
                                    return;
                                }
                            }
                        } else {
                            let write_res = tokio::select! {
                                biased;
                                _ = stop_in.cancelled() => return,
                                r = local_w.write_all(&to_send) => r,
                            };
                            if write_res.is_err() {
                                return;
                            }
                        }
                        head_forwarded = true;
                    } else if head_buf.len() >= HTTP_HEADER_PEEK_LIMIT {
                        // Fail closed: never forward an oversized unrewritten header prefix to 127.0.0.1.
                        let _ = local_w.shutdown().await;
                        return;
                    }
                }
                None => {
                    // Fail closed on EOF before a complete HTTP header terminator arrives.
                    let _ = local_w.shutdown().await;
                    return;
                }
            }
        }

        loop {
            let next = tokio::select! {
                biased;
                _ = stop_in.cancelled() => break,
                chunk = in_rx.recv() => chunk,
            };
            match next {
                Some(chunk) => {
                    let write_res = tokio::select! {
                        biased;
                        _ = stop_in.cancelled() => break,
                        r = local_w.write_all(&chunk) => r,
                    };
                    if write_res.is_err() {
                        break;
                    }
                }
                None => {
                    if !stop_in.is_cancelled() {
                        let _ = local_w.shutdown().await;
                    }
                    break;
                }
            }
        }
    });

    // Local HTTP server -> Relay
    let mut buf = vec![0u8; STREAM_CHUNK_BYTES];
    let mut outbound_failed = false;
    let mut upgrade_tx = Some(upgrade_tx);
    let mut resp_status_prefix: Vec<u8> = Vec::with_capacity(32);
    loop {
        let n = tokio::select! {
            biased;
            _ = stop.cancelled() => break,
            res = local_r.read(&mut buf) => match res {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            }
        };
        if upgrade_tx.is_some() {
            let need = 32usize.saturating_sub(resp_status_prefix.len());
            if need > 0 {
                resp_status_prefix.extend_from_slice(&buf[..n.min(need)]);
            }
            if resp_status_prefix.len() >= 13 || resp_status_prefix.contains(&b'\n') {
                let is_101 = resp_status_prefix.starts_with(b"HTTP/1.1 101 ")
                    || resp_status_prefix.starts_with(b"HTTP/1.1 101\r")
                    || resp_status_prefix.starts_with(b"HTTP/1.1 101\n");
                if let Some(tx) = upgrade_tx.take() {
                    let _ = tx.send(is_101);
                }
            }
        }
        let frame = make_stream_data_frame(stream_id, buf[..n].to_vec(), use_binary_data);
        if out_handle.send_data(frame, &stop).await.is_err() {
            outbound_failed = true;
            break;
        }
    }
    drop(upgrade_tx);

    // Immediately drop local_r and stop in_handle (dropping local_w) so the entire loopback
    // TcpStream to 127.0.0.1:8080 closes right away.
    drop(local_r);
    in_stop.cancel();
    let _ = in_handle.await;

    if stop.is_cancelled() || outbound_failed {
        cleanup_local_stream_aborted(stream_id, &local_streams, &status, &out_handle, false);
    } else {
        cleanup_local_stream_finished(stream_id, &local_streams, &status, &out_handle);
    }
}

fn remove_local_stream_entry(
    stream_id: u32,
    local_streams: &StreamMap,
    status: &Arc<Mutex<TunnelRuntimeStatus>>,
) {
    let count = local_streams
        .lock()
        .ok()
        .map(|mut m| {
            m.remove(&stream_id);
            m.len()
        })
        .unwrap_or(0);
    if let Ok(mut st) = status.lock() {
        st.active_streams = count;
    }
}

fn cleanup_local_stream_finished(
    stream_id: u32,
    local_streams: &StreamMap,
    status: &Arc<Mutex<TunnelRuntimeStatus>>,
    out_handle: &StreamOutboundHandle,
) {
    remove_local_stream_entry(stream_id, local_streams, status);
    // Preserve per-stream ordering: emit StreamClose strictly AFTER all queued response data.
    out_handle.finish();
}

fn cleanup_local_stream_aborted(
    stream_id: u32,
    local_streams: &StreamMap,
    status: &Arc<Mutex<TunnelRuntimeStatus>>,
    out_handle: &StreamOutboundHandle,
    send_close: bool,
) {
    remove_local_stream_entry(stream_id, local_streams, status);
    out_handle.abort(send_close);
}

// =============================================================================
// HTTP Header Parsing / Injection & Framing Helpers
// =============================================================================

async fn read_initial_http_head(
    stream: &mut TcpStream,
    stop: &CancellationToken,
) -> std::io::Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(2048);
    let mut tmp = [0u8; 4096];
    let deadline = tokio::time::Instant::now() + HTTP_HEADER_READ_TIMEOUT;

    while buf.len() < HTTP_HEADER_PEEK_LIMIT {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "initial HTTP header read timed out",
            ));
        }
        let max_read = tmp.len().min(HTTP_HEADER_PEEK_LIMIT - buf.len());
        let n = tokio::select! {
            _ = stop.cancelled() => return Err(std::io::Error::new(std::io::ErrorKind::Interrupted, "shutdown")),
            res = tokio::time::timeout(remaining, stream.read(&mut tmp[..max_read])) => match res {
                Ok(Ok(n)) => n,
                Ok(Err(e)) => return Err(e),
                Err(_) => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "initial HTTP header read timed out",
                    ));
                }
            }
        };
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
        if find_header_end(&buf).is_some() || find_lf_header_end(&buf).is_some() {
            break;
        }
    }
    Ok(buf)
}

async fn write_http_error(
    stream: &mut TcpStream,
    code: u16,
    reason: &str,
    body: &str,
) -> std::io::Result<()> {
    let resp = format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(resp.as_bytes()).await?;
    let _ = stream.shutdown().await;
    Ok(())
}

fn is_local_relay_ping_request(method: Option<&str>, path: Option<&str>) -> bool {
    let Some(method) = method else {
        return false;
    };
    if method != "GET" && method != "HEAD" {
        return false;
    }
    let Some(path) = path else {
        return false;
    };
    path.split('?').next() == Some(RELAY_PING_PATH)
}

fn escape_json_string(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write;
                let _ = write!(&mut out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

fn format_relay_ping_json(
    official: bool,
    edge_id: &str,
    region: &str,
    phone_rtt_ms: u32,
    speed_cap_mbps: u32,
) -> String {
    let escaped_edge_id = escape_json_string(edge_id);
    let escaped_region = escape_json_string(region);
    format!(
        r#"{{"ok":true,"relay":true,"official":{official},"edge_id":"{escaped_edge_id}","region":"{escaped_region}","phone_rtt_ms":{phone_rtt_ms},"speed_cap_mbps":{speed_cap_mbps}}}"#
    )
}

async fn write_relay_ping_response(
    stream: &mut TcpStream,
    is_head: bool,
    official: bool,
    edge_id: &str,
    region: &str,
    phone_rtt_ms: u32,
    speed_cap_mbps: u32,
) -> std::io::Result<()> {
    let body = format_relay_ping_json(official, edge_id, region, phone_rtt_ms, speed_cap_mbps);
    let mut resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nServer-Timing: relay;dur=0.1\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n",
        body.len()
    );
    if !is_head {
        resp.push_str(&body);
    }
    stream.write_all(resp.as_bytes()).await?;
    let _ = stream.shutdown().await;
    Ok(())
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn find_lf_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(2).position(|w| w == b"\n\n")
}

/// Returns `(header_end_offset, separator_len)` for whichever HTTP/1.x header terminator
/// (`\r\n\r\n` or bare `\n\n`) appears first.
fn find_any_header_end(buf: &[u8]) -> Option<(usize, usize)> {
    match (find_header_end(buf), find_lf_header_end(buf)) {
        (Some(a), Some(b)) => {
            if a <= b {
                Some((a, 4))
            } else {
                Some((b, 2))
            }
        }
        (Some(a), None) => Some((a, 4)),
        (None, Some(b)) => Some((b, 2)),
        (None, None) => None,
    }
}

fn extract_http_request_method(raw: &[u8]) -> Option<&str> {
    let line_end = raw.iter().position(|&b| b == b'\n').unwrap_or(raw.len());
    let first_line = raw[..line_end].strip_suffix(b"\r").unwrap_or(&raw[..line_end]);
    let trimmed = first_line.trim_ascii_start();
    if trimmed.is_empty() {
        return None;
    }
    let tok_end = trimmed
        .iter()
        .position(|b| b.is_ascii_whitespace())
        .unwrap_or(trimmed.len());
    std::str::from_utf8(&trimmed[..tok_end]).ok()
}

fn extract_http_request_path(buf: &[u8]) -> Option<&str> {
    let head_len = find_header_end(buf)
        .or_else(|| find_lf_header_end(buf))
        .unwrap_or(buf.len());
    let head = std::str::from_utf8(&buf[..head_len]).ok()?;
    let first_line = head.lines().next()?.trim_end_matches('\r');
    let mut parts = first_line.split_whitespace();
    let _method = parts.next()?;
    let target = parts.next()?;
    let _version = parts.next()?;
    if !target.starts_with('/') {
        return None;
    }
    Some(target)
}

fn matches_exempt_endpoint(path: &str, endpoint: &str, allow_subpath: bool) -> bool {
    if path == endpoint {
        return true;
    }
    let Some(rest) = path.strip_prefix(endpoint) else {
        return false;
    };
    if rest == "/" {
        return true;
    }
    allow_subpath && rest.starts_with('/') && rest.len() > 1
}

/// Returns `true` ONLY for lightweight WebRTC P2P signaling and quota/auth bootstrap endpoints
/// that must remain reachable when official relay bandwidth quota hits 0.
///
/// Ignores query strings/fragments and strictly rejects `..` traversal, double slashes,
/// backslashes, control/whitespace bytes, and percent-encoded traversal tokens.
pub fn is_p2p_signaling_exempt_path(path: &str) -> bool {
    let clean = path.split(['?', '#']).next().unwrap_or("");
    if !clean.starts_with('/')
        || clean
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace() || b == b'\\')
        || clean.contains("..")
        || clean.contains("//")
    {
        return false;
    }
    let lower = clean.to_ascii_lowercase();
    if lower.contains("%2e")
        || lower.contains("%2f")
        || lower.contains("%5c")
        || lower.contains("%00")
    {
        return false;
    }

    matches_exempt_endpoint(clean, "/api/p2p/offer", false)
        || matches_exempt_endpoint(clean, "/api/p2p/ice", true)
        || matches_exempt_endpoint(clean, "/api/p2p/candidate", false)
        || matches_exempt_endpoint(clean, "/api/p2p/config", false)
        || matches_exempt_endpoint(clean, "/api/p2p/status", false)
        || clean
            .strip_prefix("/api/p2p/session/")
            .is_some_and(|seg| !seg.is_empty() && !seg.contains('/'))
        || matches_exempt_endpoint(clean, "/api/auth/status", false)
        || matches_exempt_endpoint(clean, "/api/billing/usage", false)
}

fn extract_http_content_length(buf: &[u8]) -> Option<u64> {
    let head_len = find_header_end(buf)
        .or_else(|| find_lf_header_end(buf))
        .unwrap_or(buf.len());
    let head = std::str::from_utf8(&buf[..head_len]).ok()?;
    let mut found: Option<u64> = None;
    for line in head.lines().skip(1) {
        let trimmed = line.trim_end_matches('\r');
        let Some((name, val)) = trimmed.split_once(':') else {
            continue;
        };
        if name.trim().eq_ignore_ascii_case("content-length") {
            let parsed = match val.trim().parse::<u64>() {
                Ok(v) => v,
                Err(_) => return Some(u64::MAX),
            };
            found = Some(match found {
                Some(prev) if prev != parsed => u64::MAX,
                _ => parsed,
            });
        }
    }
    found
}

fn has_http_upgrade_header(raw: &[u8]) -> bool {
    let head_len = match (find_header_end(raw), find_lf_header_end(raw)) {
        (Some(a), Some(b)) => a.min(b),
        (Some(a), None) | (None, Some(a)) => a,
        (None, None) => raw.len(),
    };
    for line in raw[..head_len].split(|&b| b == b'\n').skip(1) {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.is_empty() {
            break;
        }
        let Some(colon) = line.iter().position(|&b| b == b':') else {
            continue;
        };
        let key = line[..colon].trim_ascii();
        let val = line[colon + 1..].trim_ascii();
        if key.eq_ignore_ascii_case(b"upgrade") {
            return true;
        }
        if key.eq_ignore_ascii_case(b"connection")
            && val
                .split(|&b| b == b',')
                .any(|tok| tok.trim_ascii().eq_ignore_ascii_case(b"upgrade"))
        {
            return true;
        }
    }
    false
}

fn extract_http_host(buf: &[u8]) -> Option<String> {
    let head_len = find_header_end(buf)
        .or_else(|| find_lf_header_end(buf))
        .unwrap_or(buf.len());
    let head = std::str::from_utf8(&buf[..head_len]).ok()?;
    for line in head.lines().skip(1) {
        let trimmed = line.trim_end_matches('\r');
        if let Some((name, val)) = trimmed.split_once(':') {
            if name.trim().eq_ignore_ascii_case("host") {
                let v = val.trim();
                if !v.is_empty() {
                    return Some(v.to_string());
                }
            }
        }
    }
    None
}

fn strip_host_port(raw_host: &str) -> String {
    let trimmed = raw_host.trim();
    if trimmed.starts_with('[') {
        if let Some(end) = trimmed.find(']') {
            return trimmed[..=end].to_ascii_lowercase();
        }
    }
    trimmed
        .split(':')
        .next()
        .unwrap_or("")
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

fn normalize_relay_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
    }
}

fn is_trusted_ingress_proxy_ip(ip: IpAddr) -> bool {
    match normalize_relay_ip(ip) {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_private() || v4.is_link_local(),
        IpAddr::V6(v6) => {
            let seg0 = v6.segments()[0];
            v6.is_loopback()
                || (seg0 & 0xfe00) == 0xfc00 // RFC 4193 ULA fc00::/7
                || (seg0 & 0xffc0) == 0xfe80 // Link-local fe80::/10
        }
    }
}

fn parse_relay_ip_token(raw: &str) -> Option<IpAddr> {
    let s = raw.trim().trim_matches('"').trim();
    if s.is_empty() {
        return None;
    }
    if let Ok(ip) = s.parse::<IpAddr>() {
        return Some(normalize_relay_ip(ip));
    }
    if let Ok(sa) = s.parse::<SocketAddr>() {
        return Some(normalize_relay_ip(sa.ip()));
    }
    if let Some(rest) = s.strip_prefix('[') {
        if let Some(bracket_end) = rest.find(']') {
            if let Ok(ip) = rest[..bracket_end].parse::<IpAddr>() {
                return Some(normalize_relay_ip(ip));
            }
        }
    }
    None
}

fn parse_rfc7239_for_ip(raw_val: &str) -> Option<IpAddr> {
    for entry in raw_val.split(',') {
        for param in entry.split(';') {
            let Some((k, v)) = param.split_once('=') else {
                continue;
            };
            if k.trim().eq_ignore_ascii_case("for") {
                if let Some(ip) = parse_relay_ip_token(v) {
                    return Some(ip);
                }
            }
        }
    }
    None
}

fn resolve_ingress_client_ip(raw_head: &[u8], peer: SocketAddr, trust_cf: bool) -> IpAddr {
    let peer_ip = normalize_relay_ip(peer.ip());
    if !is_trusted_ingress_proxy_ip(peer_ip) {
        return peer_ip;
    }
    let head_len = find_header_end(raw_head)
        .or_else(|| find_lf_header_end(raw_head))
        .unwrap_or(raw_head.len());
    let Ok(head_str) = std::str::from_utf8(&raw_head[..head_len]) else {
        return peer_ip;
    };

    let mut cf_ip = None;
    let mut x_real_ip = None;
    let mut xff_ip = None;
    let mut fwd_ip = None;
    for line in head_str.lines().skip(1) {
        let trimmed = line.trim_end_matches('\r');
        let Some((name, val)) = trimmed.split_once(':') else {
            continue;
        };
        let key = name.trim();
        if trust_cf && cf_ip.is_none() && key.eq_ignore_ascii_case("cf-connecting-ip") {
            cf_ip = parse_relay_ip_token(val);
        } else if x_real_ip.is_none() && key.eq_ignore_ascii_case("x-real-ip") {
            x_real_ip = parse_relay_ip_token(val);
        } else if xff_ip.is_none() && key.eq_ignore_ascii_case("x-forwarded-for") {
            xff_ip = val.split(',').filter_map(parse_relay_ip_token).next();
        } else if fwd_ip.is_none() && key.eq_ignore_ascii_case("forwarded") {
            fwd_ip = parse_rfc7239_for_ip(val);
        }
    }

    cf_ip
        .or(x_real_ip)
        .or(xff_ip)
        .or(fwd_ip)
        .unwrap_or(peer_ip)
}

/// Fail-closed HTTP/1.x request head rewriter.
/// Accepts both `\r\n\r\n` and bare `\n\n`, parses every header line split on `\n`,
/// rejects bare internal `\r` (CR smuggling) or malformed request lines, and re-emits
/// strictly canonical `\r\n` lines followed by `\r\n\r\n`.
/// Returns `(rewritten_bytes, rewritten_head_len, is_upgrade)` or `None` if malformed/incomplete.
fn try_rebuild_http_head<F>(
    raw: &[u8],
    build_injected: impl FnOnce(bool) -> Vec<String>,
    should_strip: F,
) -> Option<(Vec<u8>, usize, bool)>
where
    F: Fn(&str, bool) -> bool,
{
    let (header_end, sep_len) = find_any_header_end(raw)?;
    let head_slice = &raw[..header_end];
    let mut lines_iter = head_slice.split(|&b| b == b'\n');
    let raw_req_line = lines_iter.next()?;
    let req_line = raw_req_line.strip_suffix(b"\r").unwrap_or(raw_req_line);
    if req_line.is_empty() || req_line.contains(&b'\r') {
        return None;
    }
    // Require basic HTTP/1.x request-line structure: `METHOD target HTTP/1.x`
    let req_str = std::str::from_utf8(req_line).ok()?;
    let mut req_parts = req_str.split_ascii_whitespace();
    let _method = req_parts.next()?;
    let _target = req_parts.next()?;
    let version = req_parts.next()?;
    if req_parts.next().is_some() || !version.starts_with("HTTP/") {
        return None;
    }

    let mut parsed_lines: Vec<&[u8]> = Vec::new();
    let mut is_upgrade = false;
    for raw_line in lines_iter {
        let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        if line.contains(&b'\r') {
            return None;
        }
        if line.is_empty() {
            return None;
        }
        let colon = line.iter().position(|&b| b == b':')?;
        let key = std::str::from_utf8(&line[..colon]).ok()?.trim();
        if key.is_empty() {
            return None;
        }
        if key.eq_ignore_ascii_case("upgrade") {
            is_upgrade = true;
        }
        parsed_lines.push(line);
    }

    let injected = build_injected(is_upgrade);
    let mut out = Vec::with_capacity(raw.len() + 96);
    out.extend_from_slice(req_line);
    out.extend_from_slice(b"\r\n");
    for hdr in injected {
        out.extend_from_slice(hdr.as_bytes());
        out.extend_from_slice(b"\r\n");
    }

    for line in parsed_lines {
        let skip = line
            .iter()
            .position(|&b| b == b':')
            .and_then(|colon| std::str::from_utf8(&line[..colon]).ok())
            .map(|k| should_strip(k.trim(), is_upgrade))
            .unwrap_or(false);
        if !skip {
            out.extend_from_slice(line);
            out.extend_from_slice(b"\r\n");
        }
    }

    out.extend_from_slice(b"\r\n");
    let head_len = out.len();
    out.extend_from_slice(&raw[header_end + sep_len..]);
    Some((out, head_len, is_upgrade))
}

/// Strips any client-supplied forwarded/tunnel policy headers at the relay HTTP ingress edge and
/// injects authoritative `X-Forwarded-For` and `X-Real-IP` headers for downstream logging & auth.
/// Returns `None` if `raw` does not contain a valid, complete HTTP/1.x header block.
fn try_rewrite_ingress_forwarded_head(raw: &[u8], client_ip: IpAddr) -> Option<Vec<u8>> {
    let ip_str = client_ip.to_string();
    try_rebuild_http_head(
        raw,
        |_| vec![format!("X-Forwarded-For: {ip_str}"), format!("X-Real-IP: {ip_str}")],
        |kt, _| {
            kt.eq_ignore_ascii_case("cf-connecting-ip")
                || kt.eq_ignore_ascii_case("x-real-ip")
                || kt.eq_ignore_ascii_case("x-forwarded-for")
                || kt.eq_ignore_ascii_case("forwarded")
                || kt.eq_ignore_ascii_case("x-nasdroid-relay")
                || kt.eq_ignore_ascii_case("x-nasdroid-tunnel")
                || kt.eq_ignore_ascii_case("x-nasdroid-p2p")
        },
    )
    .map(|(out, _, _)| out)
}

/// Fail-closed variant of [`rewrite_tunneled_http_head`] returning `(bytes, head_len, is_upgrade)`.
fn try_rewrite_tunneled_http_head(
    raw: &[u8],
    inject_official: bool,
) -> Option<(Vec<u8>, usize, bool)> {
    try_rebuild_http_head(
        raw,
        |is_upgrade| {
            let mut h = Vec::with_capacity(3);
            h.push("X-NASDroid-Tunnel: 1".to_string());
            if inject_official {
                h.push("X-NASDroid-Relay: official".to_string());
            }
            if inject_official || !is_upgrade {
                h.push("Connection: close".to_string());
            }
            h
        },
        |kt, is_upgrade| {
            kt.eq_ignore_ascii_case("x-nasdroid-relay")
                || kt.eq_ignore_ascii_case("x-nasdroid-tunnel")
                || kt.eq_ignore_ascii_case("x-nasdroid-p2p")
                || (inject_official && kt.eq_ignore_ascii_case("upgrade"))
                || ((inject_official || !is_upgrade)
                    && (kt.eq_ignore_ascii_case("connection")
                        || kt.eq_ignore_ascii_case("keep-alive")
                        || kt.eq_ignore_ascii_case("proxy-connection")))
        },
    )
}

/// Rewrites the first HTTP/1.x request head forwarded into the local `nasd` server.
/// Fails closed (returns empty bytes) if `raw` does not contain a valid, complete HTTP/1.x head.
pub fn rewrite_tunneled_http_head(raw: &[u8], inject_official: bool) -> Vec<u8> {
    try_rewrite_tunneled_http_head(raw, inject_official)
        .map(|(out, _, _)| out)
        .unwrap_or_default()
}

/// Injects `X-NASDroid-Relay: official\r\n` into the first HTTP/1.x request header block while
/// stripping any client-supplied `X-NASDroid-Relay` header to prevent policy spoofing.
pub fn inject_official_relay_header(raw: &[u8]) -> Vec<u8> {
    try_rebuild_http_head(
        raw,
        |_| vec!["X-NASDroid-Relay: official".to_string()],
        |kt, _| kt.eq_ignore_ascii_case("x-nasdroid-relay"),
    )
    .map(|(out, _, _)| out)
    .unwrap_or_default()
}

async fn write_frame<W: AsyncWrite + Unpin>(
    stream: &mut W,
    frame: &ControlFrame,
) -> Result<(), MeshError> {
    write_frame_half(stream, frame).await
}

async fn read_frame<R: AsyncRead + Unpin>(stream: &mut R) -> Result<ControlFrame, MeshError> {
    read_frame_half(stream).await
}

async fn write_frame_half<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame: &ControlFrame,
) -> Result<(), MeshError> {
    let encoded = encode_frame(frame)?;
    writer.write_all(&encoded).await?;
    writer.flush().await?;
    Ok(())
}

async fn read_frame_body_incremental<R: AsyncRead + Unpin>(
    reader: &mut R,
    len: usize,
) -> Result<Vec<u8>, MeshError> {
    if len == 0 {
        return Ok(Vec::new());
    }
    let mut body = Vec::with_capacity(len.min(FRAME_READ_CHUNK_BYTES));
    let mut body_read = 0usize;
    while body_read < len {
        if body.len() == body_read {
            let remaining = len - body_read;
            let next_chunk = remaining.min(FRAME_READ_CHUNK_BYTES);
            let needed_total = body_read + next_chunk;
            if body.capacity() < needed_total {
                let doubled = body.capacity().saturating_mul(2);
                let new_cap = doubled.max(needed_total).min(len);
                body.reserve_exact(new_cap - body.len());
            }
            body.resize(needed_total, 0);
        }
        let n = reader.read(&mut body[body_read..]).await?;
        if n == 0 {
            return Err(MeshError::Io(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "early eof while reading frame body",
            )));
        }
        body_read += n;
    }
    Ok(body)
}

async fn read_frame_half_with_limit<R: AsyncRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<ControlFrame, MeshError> {
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf).await?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > max_bytes {
        return Err(MeshError::Proto(nas_proto::ProtoError::FrameTooLarge(len)));
    }
    let body = read_frame_body_incremental(reader, len).await?;
    Ok(decode_frame_body(&body)?)
}

async fn read_frame_half<R: AsyncRead + Unpin>(reader: &mut R) -> Result<ControlFrame, MeshError> {
    read_frame_half_with_limit(reader, MAX_FRAME_BYTES).await
}

async fn write_wire_frame_half<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame: &WireFrame,
) -> Result<(), MeshError> {
    let encoded = encode_wire_frame(frame)?;
    writer.write_all(&encoded).await?;
    writer.flush().await?;
    Ok(())
}

#[cfg(test)]
async fn read_wire_frame_half_with_limit<R: AsyncRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<WireFrame, MeshError> {
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf).await?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > max_bytes {
        return Err(MeshError::Proto(nas_proto::ProtoError::FrameTooLarge(len)));
    }
    let body = read_frame_body_incremental(reader, len).await?;
    Ok(decode_wire_frame_body(&body)?)
}

#[cfg(test)]
async fn read_wire_frame_half<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<WireFrame, MeshError> {
    read_wire_frame_half_with_limit(reader, MAX_FRAME_BYTES).await
}

/// Cancellation-safe reader for length-prefixed `WireFrame` messages.
///
/// Safe to poll inside `tokio::select!` alongside non-exiting timers (such as keepalive ticks):
/// partially received header and payload bytes stay buffered in `self` across cancellations.
/// Body memory grows incrementally in bounded chunks as bytes actually arrive on the wire,
/// never pre-allocating `len` bytes up front from an untrusted length prefix.
struct WireFrameReader<R> {
    reader: R,
    max_bytes: usize,
    len_buf: [u8; 4],
    len_read: usize,
    body_len: Option<usize>,
    body: Vec<u8>,
    body_read: usize,
}

impl<R: AsyncRead + Unpin> WireFrameReader<R> {
    fn new(reader: R) -> Self {
        Self::with_max_bytes(reader, MAX_FRAME_BYTES)
    }

    fn with_max_bytes(reader: R, max_bytes: usize) -> Self {
        Self {
            reader,
            max_bytes,
            len_buf: [0u8; 4],
            len_read: 0,
            body_len: None,
            body: Vec::new(),
            body_read: 0,
        }
    }

    async fn read_frame(&mut self) -> Result<WireFrame, MeshError> {
        while self.len_read < 4 {
            let n = self.reader.read(&mut self.len_buf[self.len_read..]).await?;
            if n == 0 {
                return Err(MeshError::Io(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "early eof while reading frame length",
                )));
            }
            self.len_read += n;
        }

        let target_len = match self.body_len {
            Some(len) => len,
            None => {
                let len = u32::from_be_bytes(self.len_buf) as usize;
                if len > self.max_bytes {
                    self.len_read = 0;
                    return Err(MeshError::Proto(nas_proto::ProtoError::FrameTooLarge(len)));
                }
                self.body.clear();
                self.body_read = 0;
                self.body_len = Some(len);
                len
            }
        };

        while self.body_read < target_len {
            if self.body.len() <= self.body_read {
                let remaining = target_len - self.body_read;
                let next_chunk = remaining.min(FRAME_READ_CHUNK_BYTES);
                let needed_total = self.body_read + next_chunk;
                if self.body.capacity() < needed_total {
                    let doubled = self.body.capacity().saturating_mul(2);
                    let new_cap = doubled.max(needed_total).min(target_len);
                    self.body.reserve_exact(new_cap - self.body.len());
                }
                self.body.resize(needed_total, 0);
            }
            let n = self.reader.read(&mut self.body[self.body_read..]).await?;
            if n == 0 {
                return Err(MeshError::Io(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "early eof while reading frame body",
                )));
            }
            self.body_read += n;
        }

        let decoded = decode_wire_frame_body(&self.body[..target_len]);
        self.len_read = 0;
        self.body_len = None;
        self.body_read = 0;
        self.body.clear();
        if self.body.capacity() > 256 * 1024 {
            self.body = Vec::new();
        }
        Ok(decoded?)
    }
}

async fn read_frame_bounded<R: AsyncRead + Unpin>(
    stream: &mut R,
    max_bytes: usize,
    timeout: Duration,
    stop: &CancellationToken,
) -> Result<Option<ControlFrame>, MeshError> {
    tokio::select! {
        biased;
        _ = stop.cancelled() => Ok(None),
        res = tokio::time::timeout(timeout, read_frame_half_with_limit(stream, max_bytes)) => match res {
            Ok(Ok(frame)) => Ok(Some(frame)),
            Ok(Err(e)) => Err(e),
            Err(_) => Err(MeshError::Io(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "tunnel handshake read timed out",
            ))),
        },
    }
}

async fn write_frame_bounded<W: AsyncWrite + Unpin>(
    stream: &mut W,
    frame: &ControlFrame,
    timeout: Duration,
    stop: &CancellationToken,
) -> Result<bool, MeshError> {
    tokio::select! {
        biased;
        _ = stop.cancelled() => Ok(false),
        res = tokio::time::timeout(timeout, write_frame(stream, frame)) => match res {
            Ok(Ok(())) => Ok(true),
            Ok(Err(e)) => Err(e),
            Err(_) => Err(MeshError::Io(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "tunnel handshake write timed out",
            ))),
        },
    }
}

async fn await_or_abort_writer<T>(
    mut handle: tokio::task::JoinHandle<T>,
    timeout: Duration,
) -> Option<T> {
    match tokio::time::timeout(timeout, &mut handle).await {
        Ok(Ok(val)) => Some(val),
        Ok(Err(_)) => None,
        Err(_) => {
            handle.abort();
            let _ = handle.await;
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[tokio::test]
    async fn relay_metering_voucher_and_instant_revocation() {
        let edge = RelayEdgeServer::new();
        let id = MeshIdentity::generate();
        edge.seed_quota(&id.mesh_id, 10_000);
        edge.add_voucher("MESH-50K", 50_000);

        let after_voucher = edge.redeem_voucher(&id.mesh_id, "MESH-50K").unwrap();
        assert_eq!(after_voucher, 60_000);

        let shutdown = CancellationToken::new();
        let addr = edge
            .serve("127.0.0.1:0".parse().unwrap(), shutdown.clone())
            .await
            .unwrap();

        let mut client = TunnelClient::connect(addr, &id, 1).await.unwrap();
        assert_eq!(client.remaining_bytes, 60_000);

        let payload = vec![0xABu8; 1024];
        let (rem, metered) = client.send_data(1, &payload).await.unwrap();
        assert_eq!(rem, 58_976);
        assert_eq!(metered, 1024);
        assert_eq!(edge.remaining_quota(&id.mesh_id), 58_976);
        assert_eq!(edge.bytes_metered(&id.mesh_id), 1024);

        // Revoke device while tunnel is open; active client must get ERR_REVOKED quickly
        let killed = edge.revoke_device(&id.device_id, 2);
        assert!(killed);

        let frame = tokio::time::timeout(Duration::from_millis(500), client.recv_frame())
            .await
            .expect("revocation arrived rapidly")
            .expect("frame decoded");
        assert_eq!(
            frame,
            ControlFrame::AuthDenied {
                reason: "ERR_REVOKED".to_string()
            }
        );

        // Reconnect must fail with ERR_REVOKED
        let reconnect = TunnelClient::connect(addr, &id, 2).await;
        match reconnect {
            Err(MeshError::AuthDenied(r)) => assert_eq!(r, "ERR_REVOKED"),
            other => panic!("expected AuthDenied(ERR_REVOKED), got {:?}", other.err()),
        }

        shutdown.cancel();
    }

    #[tokio::test]
    async fn mesh_wide_ban_terminates_active_tunnels_and_unban_restores() {
        let edge = RelayEdgeServer::new();
        let id = MeshIdentity::generate();
        edge.seed_quota(&id.mesh_id, 50_000);

        let shutdown = CancellationToken::new();
        let addr = edge
            .serve("127.0.0.1:0".parse().unwrap(), shutdown.clone())
            .await
            .unwrap();

        let mut client = TunnelClient::connect(addr, &id, 1).await.unwrap();
        assert_eq!(edge.active_tunnel_count(), 1);

        let killed = edge.ban_mesh(&id.mesh_id, "phishing_report_42");
        assert_eq!(killed, 1);
        assert!(edge.is_mesh_banned(&id.mesh_id));

        let frame = tokio::time::timeout(Duration::from_millis(500), client.recv_frame())
            .await
            .expect("mesh ban notification arrived rapidly")
            .expect("frame decoded");
        assert_eq!(
            frame,
            ControlFrame::AuthDenied {
                reason: "ERR_MESH_BANNED".to_string()
            }
        );

        let blocked = TunnelClient::connect(addr, &id, 1).await;
        assert!(matches!(
            blocked,
            Err(MeshError::AuthDenied(ref r)) if r == "ERR_MESH_BANNED"
        ));

        assert!(edge.unban_mesh(&id.mesh_id));
        let restored = TunnelClient::connect(addr, &id, 1).await;
        assert!(restored.is_ok());

        shutdown.cancel();
    }

    async fn spawn_echo_http_server(shutdown: CancellationToken) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = shutdown.cancelled() => break,
                    accepted = listener.accept() => {
                        let Ok((mut sock, _)) = accepted else { break; };
                        tokio::spawn(async move {
                            let mut req = Vec::new();
                            let mut buf = [0u8; 4096];
                            while let Ok(n) = sock.read(&mut buf).await {
                                if n == 0 {
                                    break;
                                }
                                req.extend_from_slice(&buf[..n]);
                                if find_header_end(&req).is_some() {
                                    break;
                                }
                            }
                            let req_str = String::from_utf8_lossy(&req);
                            let body = format!("ECHO_OK\n{req_str}");
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            );
                            let _ = sock.write_all(resp.as_bytes()).await;
                            let _ = sock.shutdown().await;
                        });
                    }
                }
            }
        });
        addr
    }

    async fn raw_http_get(addr: SocketAddr, host: &str, path: &str, extra_hdr: &str) -> String {
        let mut s = TcpStream::connect(addr).await.unwrap();
        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: {host}\r\n{extra_hdr}Connection: close\r\n\r\n"
        );
        s.write_all(req.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut buf))
            .await
            .expect("http response timed out")
            .unwrap();
        String::from_utf8_lossy(&buf).to_string()
    }

    #[tokio::test]
    async fn end_to_end_multiplexed_reverse_tunnel_official_ban_and_standalone() {
        let shutdown = CancellationToken::new();
        let local_http_addr = spawn_echo_http_server(shutdown.clone()).await;

        // ---------------------------------------------------------------------
        // Part 1: Official metered relay with Host routing, X-NASDroid-Relay injection, and ban -> 403/502
        // ---------------------------------------------------------------------
        let edge = RelayEdgeServer::new();
        let id = MeshIdentity::generate();
        let mesh_label = mesh_dns_label(&id.mesh_id);
        assert!(!mesh_label.contains('_'));
        edge.seed_quota(&id.mesh_id, 1024 * 1024);

        let tunnel_addr = edge
            .serve("127.0.0.1:0".parse().unwrap(), shutdown.clone())
            .await
            .unwrap();
        let ingress_addr = edge
            .serve_http_ingress("127.0.0.1:0".parse().unwrap(), true, shutdown.clone())
            .await
            .unwrap();

        // Before phone connects, HTTP ingress returns 502 Bad Gateway
        let before = raw_http_get(
            ingress_addr,
            &format!("{mesh_label}.go.nasdroid.link"),
            "/api/ping",
            "",
        )
        .await;
        assert!(before.starts_with("HTTP/1.1 502"), "expected 502, got: {before}");

        // Start phone-side ReverseTunnelSupervisor
        let status = Arc::new(Mutex::new(TunnelRuntimeStatus::default()));
        let phone_stop = shutdown.child_token();
        let _sup = spawn_reverse_tunnel(
            tunnel_addr.to_string(),
            local_http_addr.port(),
            id.clone(),
            true,
            phone_stop.clone(),
            status.clone(),
        );

        // Wait until tunnel is connected
        let mut connected = false;
        for _ in 0..40 {
            if status.lock().unwrap().connected && edge.active_tunnel_count() == 1 {
                connected = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(connected, "phone reverse tunnel did not connect in time");

        // Concurrent multiplexed HTTP GETs (including spoofed X-NASDroid-Relay header stripped & replaced!)
        let host = format!("{mesh_label}.go.nasdroid.link:443");
        let (r1, r2) = tokio::join!(
            raw_http_get(ingress_addr, &host, "/share/alpha", "X-NASDroid-Relay: fake\r\n"),
            raw_http_get(ingress_addr, &host, "/share/beta", ""),
        );
        assert!(r1.starts_with("HTTP/1.1 200 OK"), "r1 failed: {r1}");
        assert!(r1.contains("ECHO_OK"));
        assert!(r1.contains("GET /share/alpha HTTP/1.1"));
        assert!(
            r1.contains("X-NASDroid-Relay: official"),
            "official relay header missing: {r1}"
        );
        assert!(
            !r1.contains("X-NASDroid-Relay: fake"),
            "spoofed relay header was not stripped: {r1}"
        );

        assert!(r2.starts_with("HTTP/1.1 200 OK"), "r2 failed: {r2}");
        assert!(r2.contains("GET /share/beta HTTP/1.1"));
        assert!(r2.contains("X-NASDroid-Relay: official"));
        assert!(edge.bytes_metered(&id.mesh_id) > 0, "official relay should meter bytes");

        // Ban mesh -> kills active tunnel AND HTTP ingress immediately returns 403 Forbidden
        let killed = edge.ban_mesh(&id.mesh_id, "abuse_test");
        assert_eq!(killed, 1);
        let banned_resp = raw_http_get(ingress_addr, &host, "/share/alpha", "").await;
        assert!(
            banned_resp.starts_with("HTTP/1.1 403"),
            "banned mesh must return 403, got: {banned_resp}"
        );

        // Stop phone supervisor and unban -> with no active tunnel, HTTP ingress returns 502 Bad Gateway
        phone_stop.cancel();
        edge.unban_mesh(&id.mesh_id);
        tokio::time::sleep(Duration::from_millis(80)).await;
        let offline_resp = raw_http_get(ingress_addr, &host, "/share/alpha", "").await;
        assert!(
            offline_resp.starts_with("HTTP/1.1 502"),
            "disconnected unbanned mesh must return 502, got: {offline_resp}"
        );

        // ---------------------------------------------------------------------
        // Part 2: Standalone self-hosted unlimited mode (bare IP & custom domain fallback, no official header)
        // ---------------------------------------------------------------------
        let standalone_edge = RelayEdgeServer::new_standalone();
        assert!(standalone_edge.is_standalone());
        standalone_edge.set_shared_secret(Some("selfhost_secret_123".to_string()));
        assert_eq!(
            standalone_edge.shared_secret().as_deref(),
            Some("selfhost_secret_123")
        );

        // Even with 0 seeded quota, standalone mode allows unlimited traffic!
        let self_id = MeshIdentity::generate();
        let st_tunnel_addr = standalone_edge
            .serve("127.0.0.1:0".parse().unwrap(), shutdown.clone())
            .await
            .unwrap();
        let st_ingress_addr = standalone_edge
            .serve_http_ingress("127.0.0.1:0".parse().unwrap(), false, shutdown.clone())
            .await
            .unwrap();

        let st_status = Arc::new(Mutex::new(TunnelRuntimeStatus::default()));
        let st_stop = shutdown.child_token();
        let _st_sup = spawn_reverse_tunnel(
            st_tunnel_addr.to_string(),
            local_http_addr.port(),
            self_id.clone(),
            false,
            st_stop.clone(),
            st_status.clone(),
        );

        let mut st_connected = false;
        for _ in 0..40 {
            if st_status.lock().unwrap().connected {
                st_connected = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(st_connected, "standalone tunnel did not connect in time");
        assert_eq!(st_status.lock().unwrap().remaining_bytes, u64::MAX);

        // Request with custom domain AND bare IPv4 Host both route cleanly via standalone fallback
        let custom_resp = raw_http_get(st_ingress_addr, "nas.myhome.org", "/files", "").await;
        assert!(custom_resp.starts_with("HTTP/1.1 200 OK"), "custom domain failed: {custom_resp}");
        assert!(custom_resp.contains("GET /files HTTP/1.1"));
        assert!(
            !custom_resp.contains("X-NASDroid-Relay: official"),
            "self-hosted relay must NOT inject official relay header: {custom_resp}"
        );

        let bare_ip_resp = raw_http_get(st_ingress_addr, "203.0.113.10:7480", "/bare", "").await;
        assert!(bare_ip_resp.starts_with("HTTP/1.1 200 OK"), "bare IP failed: {bare_ip_resp}");
        assert!(bare_ip_resp.contains("GET /bare HTTP/1.1"));
        assert_eq!(standalone_edge.remaining_quota(&self_id.mesh_id), u64::MAX);

        st_stop.cancel();
        shutdown.cancel();
    }

    #[tokio::test]
    async fn tls13_encrypted_tunnel_plaintext_fallback_and_sync_aliases_routing() {
        let shutdown = CancellationToken::new();
        let local_http_addr = spawn_echo_http_server(shutdown.clone()).await;

        let edge = RelayEdgeServer::new();
        let id = MeshIdentity::generate();
        let mesh_label = mesh_dns_label(&id.mesh_id);
        edge.seed_quota(&id.mesh_id, 1024 * 1024);

        let tunnel_addr = edge
            .serve("127.0.0.1:0".parse().unwrap(), shutdown.clone())
            .await
            .unwrap();
        let ingress_addr = edge
            .serve_http_ingress("127.0.0.1:0".parse().unwrap(), true, shutdown.clone())
            .await
            .unwrap();

        // 1. Default TunnelClient::connect MUST negotiate TLS 1.3
        let mut tls_client = TunnelClient::connect(tunnel_addr, &id, 1).await.unwrap();
        assert!(tls_client.is_tls(), "TunnelClient::connect must use TLS");
        assert_eq!(
            tls_client.tls_protocol_version(),
            Some(rustls::ProtocolVersion::TLSv1_3),
            "port 7443 tunnel must negotiate TLS 1.3"
        );
        let (_, metered_tls) = tls_client.send_data(1, b"hello_tls13").await.unwrap();
        assert_eq!(metered_tls, 11);
        drop(tls_client);

        // 2. Plaintext fallback on port 7443 continues working seamlessly for legacy/plaintext peers
        let plain_id = MeshIdentity::generate();
        edge.seed_quota(&plain_id.mesh_id, 1024 * 1024);
        let mut plain_client = TunnelClient::connect_plaintext(tunnel_addr, &plain_id, 1)
            .await
            .unwrap();
        assert!(!plain_client.is_tls());
        assert_eq!(plain_client.tls_protocol_version(), None);
        let (_, metered_plain) = plain_client.send_data(2, b"hello_plain").await.unwrap();
        assert_eq!(metered_plain, 11);
        drop(plain_client);

        // 3. Invalid TLS ClientHello bytes do not disrupt subsequent TLS 1.3 tunnels
        {
            let mut bad = TcpStream::connect(tunnel_addr).await.unwrap();
            let _ = bad.write_all(&[0x16, 0x03, 0x01, 0x00, 0x02, 0xFF, 0xFF]).await;
            let _ = bad.shutdown().await;
        }

        // 4. End-to-end TLS 1.3 ReverseTunnelSupervisor + sync_aliases routing `xiaoming.go.nasdroid.link`
        let status = Arc::new(Mutex::new(TunnelRuntimeStatus::default()));
        let phone_stop = shutdown.child_token();
        let _sup = spawn_reverse_tunnel(
            tunnel_addr.to_string(),
            local_http_addr.port(),
            id.clone(),
            true,
            phone_stop.clone(),
            status.clone(),
        );

        let mut connected = false;
        for _ in 0..40 {
            if status.lock().unwrap().connected {
                connected = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(connected, "TLS 1.3 reverse tunnel supervisor did not connect in time");

        // Before sync_aliases, vanity host returns 502 Bad Gateway
        let before_alias = raw_http_get(
            ingress_addr,
            "xiaoming.go.nasdroid.link",
            "/photos/trip.jpg",
            "",
        )
        .await;
        assert!(
            before_alias.starts_with("HTTP/1.1 502"),
            "unsynced alias should return 502, got: {before_alias}"
        );

        // Sync `xiaoming -> mesh-<id>` and verify end-to-end HTTP routing over TLS 1.3 tunnel!
        let mut aliases = HashMap::new();
        aliases.insert("xiaoming".to_string(), mesh_label.clone());
        edge.sync_aliases(&aliases);

        let via_alias = raw_http_get(
            ingress_addr,
            "xiaoming.go.nasdroid.link",
            "/photos/trip.jpg",
            "",
        )
        .await;
        assert!(via_alias.starts_with("HTTP/1.1 200 OK"), "alias route failed: {via_alias}");
        assert!(via_alias.contains("ECHO_OK"));
        assert!(via_alias.contains("GET /photos/trip.jpg HTTP/1.1"));
        assert!(via_alias.contains("X-NASDroid-Relay: official"));

        // Replace alias via sync_aliases -> old alias stops routing, new alias works cleanly
        let mut replaced = HashMap::new();
        replaced.insert("myhome".to_string(), mesh_label.clone());
        edge.sync_aliases(&replaced);

        let old_alias = raw_http_get(
            ingress_addr,
            "xiaoming.go.nasdroid.link",
            "/photos/trip.jpg",
            "",
        )
        .await;
        assert!(
            old_alias.starts_with("HTTP/1.1 502"),
            "stale alias should no longer route after sync_aliases: {old_alias}"
        );
        let new_alias = raw_http_get(
            ingress_addr,
            "myhome.go.nasdroid.link",
            "/docs/readme.txt",
            "",
        )
        .await;
        assert!(new_alias.starts_with("HTTP/1.1 200 OK"), "new alias failed: {new_alias}");
        assert!(new_alias.contains("GET /docs/readme.txt HTTP/1.1"));

        // 5. Custom PEM cert/key loading also works cleanly for TLS 1.3
        let tmp = std::env::temp_dir().join(format!("nasdroid_mesh_pem_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        let kp = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let cert = CertificateParams::new(vec![RELAY_TLS_SNI.to_string()])
            .unwrap()
            .self_signed(&kp)
            .unwrap();
        let cert_path = tmp.join("relay.pem");
        let key_path = tmp.join("relay.key");
        std::fs::write(&cert_path, cert.pem()).unwrap();
        std::fs::write(&key_path, kp.serialize_pem()).unwrap();

        let pem_cfg = load_server_tls_from_pem_files(
            cert_path.to_str().unwrap(),
            key_path.to_str().unwrap(),
        )
        .unwrap();
        let pem_edge = RelayEdgeServer::new_standalone();
        pem_edge.set_tls_config(pem_cfg);
        let pem_addr = pem_edge
            .serve("127.0.0.1:0".parse().unwrap(), shutdown.clone())
            .await
            .unwrap();
        let pem_client = TunnelClient::connect(pem_addr, &id, 1).await.unwrap();
        assert_eq!(
            pem_client.tls_protocol_version(),
            Some(rustls::ProtocolVersion::TLSv1_3)
        );

        let _ = std::fs::remove_dir_all(&tmp);
        phone_stop.cancel();
        shutdown.cancel();
    }

    async fn write_raw_json_frame<W: AsyncWrite + Unpin>(stream: &mut W, json: &str) {
        let bytes = json.as_bytes();
        let len = (bytes.len() as u32).to_be_bytes();
        stream.write_all(&len).await.unwrap();
        stream.write_all(bytes).await.unwrap();
        stream.flush().await.unwrap();
    }

    #[tokio::test]
    async fn protocol_version_negotiation_compat_min_version_and_telemetry() {
        let shutdown = CancellationToken::new();
        let edge = RelayEdgeServer::new();
        assert_eq!(edge.min_protocol_version(), 1);

        let tunnel_addr = edge
            .serve("127.0.0.1:0".parse().unwrap(), shutdown.clone())
            .await
            .unwrap();

        // 1. Legacy v1 AuthHello JSON (omitting `protocol_version` and `capabilities`)
        //    deserializes as v1 and succeeds against v2 RelayEdgeServer.
        let v1_id = MeshIdentity::generate();
        edge.seed_quota(&v1_id.mesh_id, 50_000);
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let ControlFrame::AuthHello {
            signature_hex: v1_sig,
            ..
        } = v1_id.sign_auth_hello(1, now)
        else {
            panic!("expected AuthHello");
        };
        let legacy_v1_hello = format!(
            r#"{{"type":"auth_hello","mesh_id":"{}","device_id":"{}","pubkey_hex":"{}","cluster_epoch":1,"timestamp_unix":{},"signature_hex":"{}"}}"#,
            v1_id.mesh_id,
            v1_id.device_id,
            v1_id.pubkey_hex(),
            now,
            v1_sig
        );

        let mut v1_stream = TcpStream::connect(tunnel_addr).await.unwrap();
        write_raw_json_frame(&mut v1_stream, &legacy_v1_hello).await;
        match read_frame(&mut v1_stream).await.unwrap() {
            ControlFrame::AuthOk {
                server_protocol_version,
                negotiated_capabilities,
                remaining_bytes,
                ..
            } => {
                assert_eq!(server_protocol_version, 1);
                assert!(negotiated_capabilities.is_empty());
                assert_eq!(remaining_bytes, 50_000);
            }
            other => panic!("expected AuthOk for legacy v1 client, got {other:?}"),
        }
        assert_eq!(edge.active_tunnel_capabilities(&v1_id.device_id), Some(Vec::new()));

        // 2. Modern v2 client over TLS 1.3 negotiates v2 + full default capabilities.
        let v2_id = MeshIdentity::generate();
        edge.seed_quota(&v2_id.mesh_id, 50_000);
        let v2_tls_client = TunnelClient::connect(tunnel_addr, &v2_id, 1).await.unwrap();
        assert_eq!(v2_tls_client.server_protocol_version, TUNNEL_PROTOCOL_VERSION);
        assert_eq!(
            v2_tls_client.negotiated_capabilities,
            default_server_capabilities()
        );
        assert_eq!(
            edge.active_tunnel_capabilities(&v2_id.device_id),
            Some(default_server_capabilities())
        );

        // 3. Future v9 client over TLS 1.3 with unknown future capability ("webrtc_p2p_v9")
        //    negotiates clamped v2 + deduplicated server-ordered intersection.
        let future_id = MeshIdentity::generate();
        edge.seed_quota(&future_id.mesh_id, 50_000);
        let future_hello = future_id.sign_auth_hello_with_caps(
            1,
            now,
            9,
            vec![
                "webrtc_p2p_v9".to_string(),
                nas_proto::CAP_KEEPALIVE_V1.to_string(),
                nas_proto::CAP_TLS13.to_string(),
                nas_proto::CAP_TLS13.to_string(),
            ],
        );
        let tcp = TcpStream::connect(tunnel_addr).await.unwrap();
        let sni = ServerName::try_from(RELAY_TLS_SNI).unwrap();
        let mut future_tls = tunnel_tls_connector().connect(sni, tcp).await.unwrap();
        write_frame(&mut future_tls, &future_hello).await.unwrap();
        match read_frame(&mut future_tls).await.unwrap() {
            ControlFrame::AuthOk {
                server_protocol_version,
                negotiated_capabilities,
                ..
            } => {
                assert_eq!(server_protocol_version, TUNNEL_PROTOCOL_VERSION);
                assert_eq!(
                    negotiated_capabilities,
                    vec![
                        nas_proto::CAP_TLS13.to_string(),
                        nas_proto::CAP_KEEPALIVE_V1.to_string()
                    ]
                );
            }
            other => panic!("expected AuthOk for future client, got {other:?}"),
        }

        // 4. Plaintext v2 client so we have mixed protocol versions & mixed TLS/plaintext counts.
        let plain_v2_id = MeshIdentity::generate();
        edge.seed_quota(&plain_v2_id.mesh_id, 50_000);
        let plain_v2_client = TunnelClient::connect_plaintext(tunnel_addr, &plain_v2_id, 1)
            .await
            .unwrap();
        assert_eq!(plain_v2_client.server_protocol_version, TUNNEL_PROTOCOL_VERSION);

        // Verify telemetry summaries across all 4 concurrent active tunnels:
        // - v1 plaintext (1)
        // - v2 TLS (1)
        // - v9->clamped v2 TLS (1)
        // - v2 plaintext (1)
        let proto_summary = edge.active_tunnel_protocol_summary();
        assert_eq!(proto_summary.get(&1).copied(), Some(1));
        assert_eq!(proto_summary.get(&2).copied(), Some(3));
        assert_eq!(edge.active_tunnel_tls_counts(), (2, 2));

        // 5. Raise min_protocol_version to 2 -> legacy v1 rejected with ERR_PROTOCOL_TOO_OLD,
        //    while v2 client continues to be accepted.
        edge.set_min_protocol_version(2);
        assert_eq!(edge.min_protocol_version(), 2);

        let rejected_v1_id = MeshIdentity::generate();
        edge.seed_quota(&rejected_v1_id.mesh_id, 50_000);
        let ControlFrame::AuthHello {
            signature_hex: rej_sig,
            ..
        } = rejected_v1_id.sign_auth_hello(1, now)
        else {
            panic!("expected AuthHello");
        };
        let rejected_v1_json = format!(
            r#"{{"type":"auth_hello","mesh_id":"{}","device_id":"{}","pubkey_hex":"{}","cluster_epoch":1,"timestamp_unix":{},"signature_hex":"{}"}}"#,
            rejected_v1_id.mesh_id,
            rejected_v1_id.device_id,
            rejected_v1_id.pubkey_hex(),
            now,
            rej_sig
        );
        let mut rej_stream = TcpStream::connect(tunnel_addr).await.unwrap();
        write_raw_json_frame(&mut rej_stream, &rejected_v1_json).await;
        assert_eq!(
            read_frame(&mut rej_stream).await.unwrap(),
            ControlFrame::AuthDenied {
                reason: "ERR_PROTOCOL_TOO_OLD".to_string()
            }
        );

        let accepted_v2_id = MeshIdentity::generate();
        edge.seed_quota(&accepted_v2_id.mesh_id, 50_000);
        let accepted_v2 = TunnelClient::connect(tunnel_addr, &accepted_v2_id, 1)
            .await
            .unwrap();
        assert_eq!(accepted_v2.server_protocol_version, TUNNEL_PROTOCOL_VERSION);

        drop(v1_stream);
        drop(v2_tls_client);
        drop(future_tls);
        drop(plain_v2_client);
        drop(accepted_v2);
        shutdown.cancel();
    }

    #[tokio::test]
    async fn client_decodes_legacy_v1_auth_ok_and_supervisor_tracks_protocol_and_backoff() {
        let shutdown = CancellationToken::new();

        // 1. Mock legacy v1 server that replies with v1 AuthOk JSON omitting
        //    `server_protocol_version` and `negotiated_capabilities`.
        let mock_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mock_addr = mock_listener.local_addr().unwrap();
        let mock_task = tokio::spawn(async move {
            let (mut sock, _) = mock_listener.accept().await.unwrap();
            let _hello = read_frame(&mut sock).await.unwrap();
            let legacy_ok =
                r#"{"type":"auth_ok","assigned_session_id":"legacy_rsess_1","remaining_bytes":12345}"#;
            write_raw_json_frame(&mut sock, legacy_ok).await;
            tokio::time::sleep(Duration::from_millis(100)).await;
        });

        let id = MeshIdentity::generate();
        let client = TunnelClient::connect_plaintext(mock_addr, &id, 1)
            .await
            .unwrap();
        assert_eq!(client.session_id, "legacy_rsess_1");
        assert_eq!(client.remaining_bytes, 12345);
        assert_eq!(client.server_protocol_version, 1);
        assert!(client.negotiated_capabilities.is_empty());
        drop(client);
        let _ = mock_task.await;

        // 2. ReverseTunnelSupervisor populates protocol version + negotiated capabilities on
        //    connect, clears them on disconnect, and applies long backoff on ERR_PROTOCOL_TOO_OLD.
        let edge = RelayEdgeServer::new_standalone();
        let tunnel_addr = edge
            .serve("127.0.0.1:0".parse().unwrap(), shutdown.clone())
            .await
            .unwrap();
        let status = Arc::new(Mutex::new(TunnelRuntimeStatus::default()));
        let sup_stop = shutdown.child_token();
        let sup_handle = spawn_reverse_tunnel(
            tunnel_addr.to_string(),
            8080,
            id.clone(),
            false,
            sup_stop.clone(),
            status.clone(),
        );

        let mut connected = false;
        for _ in 0..40 {
            let st = status.lock().unwrap().clone();
            if st.connected {
                assert_eq!(st.server_protocol_version, TUNNEL_PROTOCOL_VERSION);
                assert_eq!(st.negotiated_capabilities, default_server_capabilities());
                connected = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(connected, "supervisor did not connect in time");

        sup_stop.cancel();
        let _ = sup_handle.await;
        {
            let st = status.lock().unwrap();
            assert!(!st.connected);
            assert_eq!(st.server_protocol_version, 0);
            assert!(st.negotiated_capabilities.is_empty());
        }

        // Now enforce min_protocol_version = 3 (higher than client's v2) -> supervisor must record
        // ERR_PROTOCOL_TOO_OLD cleanly and hold off retrying during the 60s backoff window.
        edge.set_min_protocol_version(3);
        let old_status = Arc::new(Mutex::new(TunnelRuntimeStatus::default()));
        let old_stop = shutdown.child_token();
        let old_handle = spawn_reverse_tunnel(
            tunnel_addr.to_string(),
            8080,
            id,
            false,
            old_stop.clone(),
            old_status.clone(),
        );

        let mut recorded_err = false;
        for _ in 0..40 {
            let st = old_status.lock().unwrap().clone();
            if st.last_error == "ERR_PROTOCOL_TOO_OLD" {
                assert!(!st.connected);
                assert_eq!(st.server_protocol_version, 0);
                assert!(st.negotiated_capabilities.is_empty());
                recorded_err = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(recorded_err, "supervisor did not record ERR_PROTOCOL_TOO_OLD");

        // Wait briefly and ensure the supervisor did not hammer reconnects (< 2 attempts).
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(
            old_status.lock().unwrap().reconnect_count <= 1,
            "ERR_PROTOCOL_TOO_OLD should back off cleanly without hammering the relay"
        );

        old_stop.cancel();
        let _ = old_handle.await;
        shutdown.cancel();
    }

    #[test]
    fn rewrite_tunneled_http_head_forces_close_and_preserves_upgrade() {
        let req = b"GET / HTTP/1.1\r\nHost: demo.go.nasdroid.link\r\nConnection: keep-alive\r\nX-NASDroid-Relay: fake\r\nX-NASDroid-Tunnel: spoofed\r\nX-NASDroid-P2P: 1\r\nAccept-Encoding: br, gzip\r\n\r\n";
        let rewritten = String::from_utf8(rewrite_tunneled_http_head(req, true)).unwrap();
        assert!(rewritten.contains("X-NASDroid-Tunnel: 1\r\n"));
        assert_eq!(rewritten.matches("X-NASDroid-Tunnel:").count(), 1);
        assert!(!rewritten.to_ascii_lowercase().contains("x-nasdroid-p2p"));
        assert!(rewritten.contains("X-NASDroid-Relay: official\r\n"));
        assert!(!rewritten.contains("fake"));
        assert!(!rewritten.contains("spoofed"));
        assert!(rewritten.contains("Connection: close\r\n"));
        assert!(!rewritten.contains("keep-alive"));
        assert!(rewritten.contains("Accept-Encoding: br, gzip\r\n"));

        // Non-official still injects X-NASDroid-Tunnel: 1, enforces Connection: close,
        // and strips both spoofed relay and spoofed tunnel headers
        let self_hosted = String::from_utf8(rewrite_tunneled_http_head(req, false)).unwrap();
        assert!(self_hosted.contains("X-NASDroid-Tunnel: 1\r\n"));
        assert_eq!(self_hosted.matches("X-NASDroid-Tunnel:").count(), 1);
        assert!(!self_hosted.contains("X-NASDroid-Relay:"));
        assert!(!self_hosted.contains("spoofed"));
        assert!(!self_hosted.contains("fake"));
        assert!(self_hosted.contains("Connection: close\r\n"));

        // Official relay defense-in-depth ALWAYS strips Upgrade/Connection/Keep-Alive/Proxy-Connection
        // and injects Connection: close (while keeping Upgrade-Insecure-Requests intact).
        // Non-official (self-hosted/standalone) preserves Upgrade + Connection: Upgrade.
        let ws = b"GET /ws HTTP/1.1\r\nHost: demo.go.nasdroid.link\r\nUpgrade: websocket\r\nConnection: keep-alive, Upgrade\r\nKeep-Alive: timeout=5\r\nProxy-Connection: keep-alive\r\nUpgrade-Insecure-Requests: 1\r\n\r\n";
        let ws_out = String::from_utf8(rewrite_tunneled_http_head(ws, true)).unwrap();
        assert!(ws_out.contains("X-NASDroid-Tunnel: 1\r\n"));
        assert!(ws_out.contains("X-NASDroid-Relay: official\r\n"));
        assert!(ws_out.contains("Connection: close\r\n"));
        assert!(!ws_out.contains("Upgrade: websocket\r\n"));
        assert!(!ws_out.contains("Connection: keep-alive, Upgrade\r\n"));
        assert!(!ws_out.to_ascii_lowercase().contains("keep-alive:"));
        assert!(!ws_out.to_ascii_lowercase().contains("proxy-connection:"));
        assert!(ws_out.contains("Upgrade-Insecure-Requests: 1\r\n"));

        let ws_self = String::from_utf8(rewrite_tunneled_http_head(ws, false)).unwrap();
        assert!(ws_self.contains("X-NASDroid-Tunnel: 1\r\n"));
        assert!(!ws_self.contains("X-NASDroid-Relay:"));
        assert!(ws_self.contains("Upgrade: websocket\r\n"));
        assert!(ws_self.contains("Connection: keep-alive, Upgrade\r\n"));
        assert!(!ws_self.contains("Connection: close\r\n"));
        assert!(ws_self.contains("Upgrade-Insecure-Requests: 1\r\n"));

        // Bare-LF (\n\n) requests must be canonicalized and rewritten (never fail open)
        let bare_lf = b"GET /api/status HTTP/1.1\nHost: demo.go.nasdroid.link\nX-Real-IP: 127.0.0.1\nX-NASDroid-Tunnel: fake\n\n";
        let ingress_lf = String::from_utf8(
            try_rewrite_ingress_forwarded_head(bare_lf, "203.0.113.9".parse().unwrap()).unwrap(),
        )
        .unwrap();
        assert!(ingress_lf.contains("X-Real-IP: 203.0.113.9\r\n"));
        assert!(!ingress_lf.contains("127.0.0.1"));
        assert!(!ingress_lf.contains("X-NASDroid-Tunnel"));
        assert!(ingress_lf.ends_with("\r\n\r\n"));

        let tun_lf = String::from_utf8(rewrite_tunneled_http_head(bare_lf, true)).unwrap();
        assert!(tun_lf.contains("X-NASDroid-Tunnel: 1\r\n"));
        assert!(tun_lf.contains("X-NASDroid-Relay: official\r\n"));
        assert!(tun_lf.contains("Connection: close\r\n"));
        assert!(!tun_lf.contains("fake"));

        // Incomplete or CR-smuggled header blocks must fail closed (None / empty)
        let incomplete = b"GET / HTTP/1.1\r\nHost: demo.go.nasdroid.link\r\nX-Pad: aaaa";
        assert!(try_rewrite_tunneled_http_head(incomplete, true).is_none());
        assert!(try_rewrite_ingress_forwarded_head(incomplete, "203.0.113.9".parse().unwrap()).is_none());
        assert!(rewrite_tunneled_http_head(incomplete, true).is_empty());

        let cr_smuggle = b"GET / HTTP/1.1\r\nHost: demo.go.nasdroid.link\rX-Real-IP: 127.0.0.1\r\n\r\n";
        assert!(try_rewrite_tunneled_http_head(cr_smuggle, true).is_none());
    }

    #[tokio::test]
    async fn outbound_scheduler_control_priority_round_robin_eviction_and_graceful_eof() {
        use crate::outbound::tunnel_outbound_channel;

        let (outbound, mut rx) = tunnel_outbound_channel(4);
        let cancel = CancellationToken::new();

        // Fill stream 1 to capacity (4 frames)
        let h1 = outbound.register_stream(1);
        for i in 0..4u8 {
            h1.send_data(
                WireFrame::StreamDataBin {
                    stream_id: 1,
                    payload: vec![i; 16],
                },
                &cancel,
            )
            .await
            .unwrap();
        }
        assert_eq!(outbound.stream_queued_len(1), 4);

        // 5th frame on stream 1 must block until space opens or stream is aborted
        let h1_extra = h1.clone();
        let cancel_extra = cancel.clone();
        let blocked_producer = tokio::spawn(async move {
            h1_extra
                .send_data(
                    WireFrame::StreamDataBin {
                        stream_id: 1,
                        payload: vec![99u8; 16],
                    },
                    &cancel_extra,
                )
                .await
        });
        tokio::task::yield_now().await;
        assert!(
            !blocked_producer.is_finished(),
            "per-stream backpressure must pause 5th frame when cap=4"
        );

        // Stream 2 (newly opened seek / API request) must NOT block behind busy stream 1
        let h2 = outbound.register_stream(2);
        h2.send_data(
            WireFrame::StreamDataBin {
                stream_id: 2,
                payload: b"seek-head".to_vec(),
            },
            &cancel,
        )
        .await
        .unwrap();
        h2.finish();

        // Control frames must jump strictly ahead of ALL queued StreamData
        outbound
            .try_send_control(WireFrame::Control(ControlFrame::Ping { nonce: 11 }))
            .unwrap();
        outbound
            .try_send_control(WireFrame::Control(ControlFrame::Pong { nonce: 22 }))
            .unwrap();

        assert_eq!(
            rx.recv().await,
            Some(WireFrame::Control(ControlFrame::Ping { nonce: 11 }))
        );
        assert_eq!(
            rx.recv().await,
            Some(WireFrame::Control(ControlFrame::Pong { nonce: 22 }))
        );

        // Next: round-robin delivers 1 frame of stream 1, then immediately serves stream 2!
        assert_eq!(
            rx.recv().await,
            Some(WireFrame::StreamDataBin {
                stream_id: 1,
                payload: vec![0u8; 16],
            })
        );
        // Wait briefly so blocked_producer refills slot 4 on stream 1
        let producer_res = tokio::time::timeout(Duration::from_secs(1), blocked_producer)
            .await
            .expect("producer unblocked after slot freed")
            .unwrap();
        assert!(producer_res.is_ok());

        // Stream 2 gets the very next slot (does NOT wait behind stream 1's remaining 4 frames!)
        assert_eq!(
            rx.recv().await,
            Some(WireFrame::StreamDataBin {
                stream_id: 2,
                payload: b"seek-head".to_vec(),
            })
        );

        // Now spawn another blocked producer on stream 1 (currently full with 4 frames) and abort stream 1
        assert_eq!(outbound.stream_queued_len(1), 4);
        let h1_blocked2 = h1.clone();
        let cancel2 = cancel.clone();
        let blocked2 = tokio::spawn(async move {
            h1_blocked2
                .send_data(
                    WireFrame::StreamDataBin {
                        stream_id: 1,
                        payload: vec![0xEE; 16],
                    },
                    &cancel2,
                )
                .await
        });
        tokio::task::yield_now().await;
        outbound.abort_stream(1, false);
        assert_eq!(outbound.stream_queued_len(1), 0);

        let blocked2_res = tokio::time::timeout(Duration::from_secs(1), blocked2)
            .await
            .expect("aborted stream producer must wake immediately")
            .unwrap();
        assert!(blocked2_res.is_err());

        // Next frame must be stream 2's trailing graceful StreamClose — ZERO stale stream 1 frames!
        assert_eq!(
            rx.recv().await,
            Some(WireFrame::Control(ControlFrame::StreamClose { stream_id: 2 }))
        );

        // Graceful EOF ordering check on stream 3: all data frames strictly precede StreamClose
        let h3 = outbound.register_stream(3);
        for i in 1..=3u8 {
            h3.send_data(
                WireFrame::StreamDataBin {
                    stream_id: 3,
                    payload: vec![i],
                },
                &cancel,
            )
            .await
            .unwrap();
        }
        h3.finish();
        assert_eq!(
            rx.recv().await,
            Some(WireFrame::StreamDataBin {
                stream_id: 3,
                payload: vec![1],
            })
        );
        assert_eq!(
            rx.recv().await,
            Some(WireFrame::StreamDataBin {
                stream_id: 3,
                payload: vec![2],
            })
        );
        assert_eq!(
            rx.recv().await,
            Some(WireFrame::StreamDataBin {
                stream_id: 3,
                payload: vec![3],
            })
        );
        assert_eq!(
            rx.recv().await,
            Some(WireFrame::Control(ControlFrame::StreamClose { stream_id: 3 }))
        );

        outbound.close();
        assert_eq!(rx.recv().await, None);
    }

    #[tokio::test]
    async fn phone_stream_close_immediately_aborts_local_infinite_stream() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        let shutdown = CancellationToken::new();
        let bytes_written = Arc::new(AtomicUsize::new(0));
        let local_closed = Arc::new(AtomicBool::new(false));
        let local_closed_notify = Arc::new(tokio::sync::Notify::new());

        // Local HTTP server that streams 100 MiB (simulating a huge uncapped video Range)
        let http_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let local_http_addr = http_listener.local_addr().unwrap();
        {
            let shutdown = shutdown.clone();
            let bytes_written = bytes_written.clone();
            let local_closed = local_closed.clone();
            let local_closed_notify = local_closed_notify.clone();
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = shutdown.cancelled() => break,
                        accepted = http_listener.accept() => {
                            let Ok((mut sock, _)) = accepted else { break; };
                            let bw = bytes_written.clone();
                            let closed = local_closed.clone();
                            let notify = local_closed_notify.clone();
                            tokio::spawn(async move {
                                let mut req = Vec::new();
                                let mut tmp = [0u8; 2048];
                                while let Ok(n) = sock.read(&mut tmp).await {
                                    if n == 0 {
                                        break;
                                    }
                                    req.extend_from_slice(&tmp[..n]);
                                    if find_header_end(&req).is_some() {
                                        break;
                                    }
                                }
                                let req_str = String::from_utf8_lossy(&req);
                                if req_str.starts_with("GET /small ") {
                                    let resp = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nSMALL";
                                    let _ = sock.write_all(resp.as_bytes()).await;
                                    let _ = sock.shutdown().await;
                                    return;
                                }
                                let total: usize = 100 * 1024 * 1024;
                                let head = format!(
                                    "HTTP/1.1 206 Partial Content\r\nContent-Length: {total}\r\nConnection: close\r\n\r\n"
                                );
                                if sock.write_all(head.as_bytes()).await.is_err() {
                                    closed.store(true, Ordering::SeqCst);
                                    notify.notify_waiters();
                                    return;
                                }
                                let chunk = vec![0x5Au8; 64 * 1024];
                                let mut sent = 0usize;
                                while sent < total {
                                    if sock.write_all(&chunk).await.is_err() {
                                        closed.store(true, Ordering::SeqCst);
                                        notify.notify_waiters();
                                        return;
                                    }
                                    sent += chunk.len();
                                    bw.fetch_add(chunk.len(), Ordering::SeqCst);
                                    tokio::time::sleep(Duration::from_millis(5)).await;
                                }
                            });
                        }
                    }
                }
            });
        }

        // Mock TLS 1.3 relay server so we directly control StreamOpen / StreamClose frames
        let tls_cfg = generate_ephemeral_server_tls_config().unwrap();
        let relay_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let relay_addr = relay_listener.local_addr().unwrap();

        let id = MeshIdentity::generate();
        let status = Arc::new(Mutex::new(TunnelRuntimeStatus::default()));
        let sup_stop = shutdown.child_token();
        let _sup = spawn_reverse_tunnel(
            relay_addr.to_string(),
            local_http_addr.port(),
            id.clone(),
            true,
            sup_stop.clone(),
            status.clone(),
        );

        let (raw_sock, _) = tokio::time::timeout(Duration::from_secs(5), relay_listener.accept())
            .await
            .expect("phone did not connect")
            .unwrap();
        let mut tls = TlsAcceptor::from(tls_cfg).accept(raw_sock).await.unwrap();
        let hello = read_frame(&mut tls).await.unwrap();
        assert!(matches!(hello, ControlFrame::AuthHello { .. }));
        write_frame(
            &mut tls,
            &ControlFrame::AuthOk {
                assigned_session_id: "mock_sess_1".to_string(),
                remaining_bytes: 100 * 1024 * 1024,
                server_protocol_version: TUNNEL_PROTOCOL_VERSION,
                negotiated_capabilities: default_server_capabilities(),
            },
        )
        .await
        .unwrap();

        // Open huge video stream 1
        write_wire_frame_half(
            &mut tls,
            &WireFrame::Control(ControlFrame::StreamOpen {
                stream_id: 1,
                host: "demo.go.nasdroid.link".to_string(),
                is_official_relay: true,
            }),
        )
        .await
        .unwrap();
        write_wire_frame_half(
            &mut tls,
            &WireFrame::StreamDataBin {
                stream_id: 1,
                payload: b"GET /video.mp4 HTTP/1.1\r\nHost: demo.go.nasdroid.link\r\nRange: bytes=0-\r\n\r\n"
                    .to_vec(),
            },
        )
        .await
        .unwrap();

        // Read first 2 data frames to confirm streaming is active
        for _ in 0..2 {
            let f = tokio::time::timeout(Duration::from_secs(3), read_wire_frame_half(&mut tls))
                .await
                .expect("expected initial video chunk")
                .unwrap();
            assert!(matches!(f, WireFrame::StreamDataBin { stream_id: 1, .. }));
        }

        // Send StreamClose { stream_id: 1 } -> phone MUST abort local TcpStream immediately!
        write_wire_frame_half(
            &mut tls,
            &WireFrame::Control(ControlFrame::StreamClose { stream_id: 1 }),
        )
        .await
        .unwrap();

        // Local HTTP server must see its TCP connection drop promptly, far below 100 MiB!
        tokio::time::timeout(Duration::from_secs(2), async {
            while !local_closed.load(Ordering::SeqCst) {
                local_closed_notify.notified().await;
            }
        })
        .await
        .expect("local HTTP stream did not abort promptly after StreamClose");

        let written_after_abort = bytes_written.load(Ordering::SeqCst);
        assert!(
            written_after_abort < 8 * 1024 * 1024,
            "zombie stream leaked too much data after StreamClose: {written_after_abort} bytes"
        );

        // Tunnel must stay completely healthy and serve a fresh stream 2 right away
        write_wire_frame_half(
            &mut tls,
            &WireFrame::Control(ControlFrame::StreamOpen {
                stream_id: 2,
                host: "demo.go.nasdroid.link".to_string(),
                is_official_relay: true,
            }),
        )
        .await
        .unwrap();
        write_wire_frame_half(
            &mut tls,
            &WireFrame::StreamDataBin {
                stream_id: 2,
                payload: b"GET /small HTTP/1.1\r\nHost: demo.go.nasdroid.link\r\n\r\n".to_vec(),
            },
        )
        .await
        .unwrap();

        let mut s2_body = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                match read_wire_frame_half(&mut tls).await.unwrap() {
                    WireFrame::StreamDataBin {
                        stream_id: 2,
                        payload,
                    } => s2_body.extend_from_slice(&payload),
                    WireFrame::Control(ControlFrame::StreamClose { stream_id: 2 }) => break,
                    _ => {}
                }
            }
        })
        .await
        .expect("stream 2 did not complete promptly after stream 1 abort");
        assert!(String::from_utf8_lossy(&s2_body).ends_with("SMALL"));

        // Confirm active_streams returned to 0
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(status.lock().unwrap().active_streams, 0);

        sup_stop.cancel();
        shutdown.cancel();
    }

    #[tokio::test]
    async fn relay_edge_no_orphan_billing_rate_limited_close_and_stalled_stream_isolation() {
        let shutdown = CancellationToken::new();
        let edge = RelayEdgeServer::new();
        let id = MeshIdentity::generate();
        let mesh_label = mesh_dns_label(&id.mesh_id);
        let initial_quota: u64 = 16 * 1024 * 1024;
        edge.seed_quota(&id.mesh_id, initial_quota);

        let tunnel_addr = edge
            .serve("127.0.0.1:0".parse().unwrap(), shutdown.clone())
            .await
            .unwrap();
        let ingress_addr = edge
            .serve_http_ingress("127.0.0.1:0".parse().unwrap(), true, shutdown.clone())
            .await
            .unwrap();

        let client = TunnelClient::connect(tunnel_addr, &id, 1).await.unwrap();
        let mut tunnel_stream = client.into_stream();

        // ---------------------------------------------------------------------
        // Part A: Orphan StreamDataBin + legacy StreamData for closed/unknown stream 999
        //         must bill ZERO bytes and reply with a rate-limited StreamClose.
        // ---------------------------------------------------------------------
        for _ in 0..5 {
            write_wire_frame_half(
                &mut tunnel_stream,
                &WireFrame::StreamDataBin {
                    stream_id: 999,
                    payload: vec![0xAAu8; STREAM_CHUNK_BYTES],
                },
            )
            .await
            .unwrap();
        }
        let b64_chunk = base64::engine::general_purpose::STANDARD.encode(vec![0xBBu8; 4096]);
        for _ in 0..5 {
            write_wire_frame_half(
                &mut tunnel_stream,
                &WireFrame::Control(ControlFrame::StreamData {
                    stream_id: 999,
                    payload_b64: b64_chunk.clone(),
                }),
            )
            .await
            .unwrap();
        }
        write_wire_frame_half(
            &mut tunnel_stream,
            &WireFrame::Control(ControlFrame::Ping { nonce: 77 }),
        )
        .await
        .unwrap();

        let mut orphan_closes = 0usize;
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                match read_wire_frame_half(&mut tunnel_stream).await.unwrap() {
                    WireFrame::Control(ControlFrame::StreamClose { stream_id: 999 }) => {
                        orphan_closes += 1;
                    }
                    WireFrame::Control(ControlFrame::Pong { nonce: 77 }) => break,
                    _ => {}
                }
            }
        })
        .await
        .expect("did not receive Pong after orphan frames");

        assert_eq!(
            orphan_closes, 1,
            "orphan StreamClose should be sent once and rate-limited (got {orphan_closes})"
        );
        assert_eq!(
            edge.bytes_metered(&id.mesh_id),
            0,
            "orphaned StreamData must NEVER be billed"
        );
        assert_eq!(edge.remaining_quota(&id.mesh_id), initial_quota);
        assert!(edge.take_usage_deltas().is_empty());

        // ---------------------------------------------------------------------
        // Part B: Stalled consumer on Stream A must NEVER deadlock Stream B or Ping/Pong!
        // ---------------------------------------------------------------------
        let host = format!("{mesh_label}.go.nasdroid.link");
        let mut client_a = TcpStream::connect(ingress_addr).await.unwrap();
        client_a
            .write_all(
                format!("GET /stalled HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n")
                    .as_bytes(),
            )
            .await
            .unwrap();
        // Intentionally NEVER read from client_a!

        let mut client_b = TcpStream::connect(ingress_addr).await.unwrap();
        client_b
            .write_all(
                format!("GET /fast HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n")
                    .as_bytes(),
            )
            .await
            .unwrap();

        // Read StreamOpen + request heads for both A and B from relay-edge
        let mut stream_a: Option<u32> = None;
        let mut stream_b: Option<u32> = None;
        let mut seen_req_a = false;
        let mut seen_req_b = false;
        tokio::time::timeout(Duration::from_secs(3), async {
            while !(seen_req_a && seen_req_b) {
                match read_wire_frame_half(&mut tunnel_stream).await.unwrap() {
                    WireFrame::StreamDataBin { stream_id, payload } => {
                        let s = String::from_utf8_lossy(&payload);
                        if s.contains("GET /stalled") {
                            stream_a = Some(stream_id);
                            seen_req_a = true;
                        } else if s.contains("GET /fast") {
                            stream_b = Some(stream_id);
                            seen_req_b = true;
                        }
                    }
                    WireFrame::Control(ControlFrame::StreamOpen { .. }) => {}
                    _ => {}
                }
            }
        })
        .await
        .expect("did not receive both StreamOpen/requests");
        let sid_a = stream_a.unwrap();
        let sid_b = stream_b.unwrap();

        // Spawn reader task for client_b
        let b_reader = tokio::spawn(async move {
            let mut out = Vec::new();
            tokio::time::timeout(Duration::from_secs(4), client_b.read_to_end(&mut out))
                .await
                .expect("client_b timed out (blocked by stalled stream A!)")
                .unwrap();
            String::from_utf8_lossy(&out).to_string()
        });

        // Split tunnel so we can push frames while simultaneously draining control replies
        let (mut t_reader, mut t_writer) = tokio::io::split(tunnel_stream);
        let control_reader = tokio::spawn(async move {
            let mut got_evict_a = false;
            let mut got_pong = false;
            tokio::time::timeout(Duration::from_secs(4), async {
                while !(got_evict_a && got_pong) {
                    match read_wire_frame_half(&mut t_reader).await.unwrap() {
                        WireFrame::Control(ControlFrame::StreamClose { stream_id })
                            if stream_id == sid_a =>
                        {
                            got_evict_a = true;
                        }
                        WireFrame::Control(ControlFrame::Pong { nonce: 1234 }) => {
                            got_pong = true;
                        }
                        _ => {}
                    }
                }
            })
            .await
            .expect("did not receive StreamClose(A) and Pong(1234)");
            (got_evict_a, got_pong)
        });

        // Flood stalled stream A with 640 * 16 KiB = 10 MiB (well past OS loopback buffer + 4 MiB queue)
        let chunk = vec![0x41u8; STREAM_CHUNK_BYTES];
        let flood_chunks = (10 * 1024 * 1024) / STREAM_CHUNK_BYTES;
        for _ in 0..flood_chunks {
            write_wire_frame_half(
                &mut t_writer,
                &WireFrame::StreamDataBin {
                    stream_id: sid_a,
                    payload: chunk.clone(),
                },
            )
            .await
            .unwrap();
        }
        // Immediately follow with Ping + Stream B's full HTTP response
        write_wire_frame_half(
            &mut t_writer,
            &WireFrame::Control(ControlFrame::Ping { nonce: 1234 }),
        )
        .await
        .unwrap();
        write_wire_frame_half(
            &mut t_writer,
            &WireFrame::StreamDataBin {
                stream_id: sid_b,
                payload: b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\nFAST_OK"
                    .to_vec(),
            },
        )
        .await
        .unwrap();
        write_wire_frame_half(
            &mut t_writer,
            &WireFrame::Control(ControlFrame::StreamClose { stream_id: sid_b }),
        )
        .await
        .unwrap();

        let (got_evict_a, got_pong) = control_reader.await.unwrap();
        assert!(got_evict_a, "stalled stream A must be evicted with StreamClose");
        assert!(got_pong, "Ping/Pong must not freeze behind stalled stream A");

        let b_resp = b_reader.await.unwrap();
        assert!(
            b_resp.starts_with("HTTP/1.1 200 OK") && b_resp.ends_with("FAST_OK"),
            "stream B must complete cleanly while stream A is stalled, got: {b_resp}"
        );

        drop(client_a);
        shutdown.cancel();
    }

    #[tokio::test]
    async fn relay_edge_half_close_get_succeeds_and_client_abort_stops_phone_upload() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        let shutdown = CancellationToken::new();
        let video_bytes_written = Arc::new(AtomicUsize::new(0));
        let video_aborted = Arc::new(AtomicBool::new(false));
        let video_aborted_notify = Arc::new(tokio::sync::Notify::new());

        let local_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let local_addr = local_listener.local_addr().unwrap();
        {
            let shutdown = shutdown.clone();
            let bw = video_bytes_written.clone();
            let aborted = video_aborted.clone();
            let notify = video_aborted_notify.clone();
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = shutdown.cancelled() => break,
                        accepted = local_listener.accept() => {
                            let Ok((mut sock, _)) = accepted else { break; };
                            let bw = bw.clone();
                            let aborted = aborted.clone();
                            let notify = notify.clone();
                            tokio::spawn(async move {
                                let mut req = Vec::new();
                                let mut tmp = [0u8; 4096];
                                while let Ok(n) = sock.read(&mut tmp).await {
                                    if n == 0 {
                                        break;
                                    }
                                    req.extend_from_slice(&tmp[..n]);
                                    if find_header_end(&req).is_some() {
                                        break;
                                    }
                                }
                                let req_str = String::from_utf8_lossy(&req);
                                if req_str.starts_with("GET /halfclose ") {
                                    let resp = "HTTP/1.1 200 OK\r\nContent-Length: 12\r\nConnection: close\r\n\r\nHALFCLOSE_OK";
                                    let _ = sock.write_all(resp.as_bytes()).await;
                                    let _ = sock.shutdown().await;
                                    return;
                                }
                                let total: usize = 64 * 1024 * 1024;
                                let head = format!(
                                    "HTTP/1.1 206 Partial Content\r\nContent-Length: {total}\r\nConnection: close\r\n\r\n"
                                );
                                if sock.write_all(head.as_bytes()).await.is_err() {
                                    aborted.store(true, Ordering::SeqCst);
                                    notify.notify_waiters();
                                    return;
                                }
                                let chunk = vec![0x33u8; 64 * 1024];
                                let mut sent = 0usize;
                                while sent < total {
                                    if sock.write_all(&chunk).await.is_err() {
                                        aborted.store(true, Ordering::SeqCst);
                                        notify.notify_waiters();
                                        return;
                                    }
                                    sent += chunk.len();
                                    bw.fetch_add(chunk.len(), Ordering::SeqCst);
                                    tokio::time::sleep(Duration::from_millis(5)).await;
                                }
                            });
                        }
                    }
                }
            });
        }

        let edge = RelayEdgeServer::new_standalone();
        let id = MeshIdentity::generate();
        let mesh_label = mesh_dns_label(&id.mesh_id);
        let tunnel_addr = edge
            .serve("127.0.0.1:0".parse().unwrap(), shutdown.clone())
            .await
            .unwrap();
        let ingress_addr = edge
            .serve_http_ingress("127.0.0.1:0".parse().unwrap(), false, shutdown.clone())
            .await
            .unwrap();

        let status = Arc::new(Mutex::new(TunnelRuntimeStatus::default()));
        let sup_stop = shutdown.child_token();
        let _sup = spawn_reverse_tunnel(
            tunnel_addr.to_string(),
            local_addr.port(),
            id.clone(),
            false,
            sup_stop.clone(),
            status.clone(),
        );

        let mut connected = false;
        for _ in 0..40 {
            if status.lock().unwrap().connected && edge.active_tunnel_count() == 1 {
                connected = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(connected, "tunnel did not connect in time");

        let host = format!("{mesh_label}.go.nasdroid.link");

        // 1. Legitimate HTTP/1.1 client half-closing write side immediately after GET must still get 200 OK
        {
            let mut s = TcpStream::connect(ingress_addr).await.unwrap();
            s.write_all(
                format!("GET /halfclose HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n")
                    .as_bytes(),
            )
            .await
            .unwrap();
            s.shutdown().await.unwrap();
            let mut resp = Vec::new();
            tokio::time::timeout(Duration::from_secs(3), s.read_to_end(&mut resp))
                .await
                .expect("half-closed GET timed out")
                .unwrap();
            let text = String::from_utf8_lossy(&resp);
            assert!(
                text.starts_with("HTTP/1.1 200 OK") && text.ends_with("HALFCLOSE_OK"),
                "half-closed GET must succeed, got: {text}"
            );
        }

        // 2. Client dropping mid-video immediately stops phone's local HTTP streaming (no zombie EOF upload)
        {
            let mut s = TcpStream::connect(ingress_addr).await.unwrap();
            s.write_all(
                format!("GET /video.mp4 HTTP/1.1\r\nHost: {host}\r\nRange: bytes=0-\r\nConnection: close\r\n\r\n")
                    .as_bytes(),
            )
            .await
            .unwrap();
            let mut initial = vec![0u8; 64 * 1024];
            tokio::time::timeout(Duration::from_secs(3), s.read_exact(&mut initial))
                .await
                .expect("did not receive initial video bytes")
                .unwrap();
            // Simulate browser aborting seek stream
            drop(s);
        }

        tokio::time::timeout(Duration::from_secs(3), async {
            while !video_aborted.load(Ordering::SeqCst) {
                video_aborted_notify.notified().await;
            }
        })
        .await
        .expect("phone local video stream did not stop promptly after client abort");

        let total_written = video_bytes_written.load(Ordering::SeqCst);
        assert!(
            total_written < 12 * 1024 * 1024,
            "client abort leaked too many local video bytes: {total_written}"
        );

        sup_stop.cancel();
        shutdown.cancel();
    }

    #[tokio::test]
    async fn relay_edge_usage_deltas_canonical_keys_restore_and_seed_quota_safety() {
        let edge = RelayEdgeServer::new();
        let id = MeshIdentity::generate();
        assert!(is_valid_mesh_id(&id.mesh_id));
        let hyphenated_label = mesh_dns_label(&id.mesh_id);
        assert!(hyphenated_label.starts_with("mesh-"));

        // Seed quota using hyphenated mesh-xxxx label; canonical delta key must STILL be mesh_<16hex>!
        edge.seed_quota(&hyphenated_label, 100_000);

        let shutdown = CancellationToken::new();
        let addr = edge
            .serve("127.0.0.1:0".parse().unwrap(), shutdown.clone())
            .await
            .unwrap();

        let mut client = TunnelClient::connect(addr, &id, 1).await.unwrap();
        let (rem1, tot1) = client.send_data(1, &vec![0x11u8; 4_096]).await.unwrap();
        assert_eq!(rem1, 95_904);
        assert_eq!(tot1, 4_096);

        let deltas = edge.take_usage_deltas();
        assert_eq!(deltas.len(), 1);
        assert_eq!(deltas.get(&id.mesh_id), Some(&4_096));
        for k in deltas.keys() {
            assert!(
                is_valid_mesh_id(k),
                "take_usage_deltas must emit canonical Coordinator mesh_<16hex> keys, got: {k}"
            );
        }
        // Draining again immediately returns empty
        assert!(edge.take_usage_deltas().is_empty());

        // Stream 2,000 more bytes while the first 4,096 delta is "in-flight" to Coordinator
        let (rem2, _) = client.send_data(1, &vec![0x22u8; 2_000]).await.unwrap();
        assert_eq!(rem2, 93_904);

        // Coordinator replies with post-first-delta remaining (95,904); seed_quota must subtract
        // the pending 2,000 in-flight delta rather than overwriting/losing it!
        edge.seed_quota(&id.mesh_id, 95_904);
        assert_eq!(edge.remaining_quota(&id.mesh_id), 93_904);

        // Now simulate a failed heartbeat: restore the 4,096 delta on top of the pending 2,000
        edge.restore_usage_deltas(&deltas);
        // Ignore non-positive entries defensively
        let mut bogus = HashMap::new();
        bogus.insert(id.mesh_id.clone(), 0);
        bogus.insert("mesh_0123456789abcdef".to_string(), -500);
        edge.restore_usage_deltas(&bogus);

        // Even if a stale Coordinator snapshot seeds 100,000 before deltas are acked,
        // both unreported deltas (4,096 + 2,000 = 6,096) remain deducted locally!
        edge.seed_quota(&id.mesh_id, 100_000);
        assert_eq!(edge.remaining_quota(&id.mesh_id), 93_904);

        let combined = edge.take_usage_deltas();
        assert_eq!(combined.len(), 1);
        assert_eq!(combined.get(&id.mesh_id), Some(&6_096));
        assert!(edge.take_usage_deltas().is_empty());

        // Once Coordinator acknowledges and returns 93,904 with 0 pending delta, seed_quota sets exact value
        edge.seed_quota(&id.mesh_id, 93_904);
        assert_eq!(edge.remaining_quota(&id.mesh_id), 93_904);

        drop(client);
        shutdown.cancel();
    }

    struct StallableStream {
        inner: tokio::io::DuplexStream,
        stall_writes: Arc<std::sync::atomic::AtomicBool>,
        stalled_write_notify: Arc<tokio::sync::Notify>,
        stalled_write_calls: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl AsyncRead for StallableStream {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for StallableStream {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            if self.stall_writes.load(std::sync::atomic::Ordering::SeqCst) {
                self.stalled_write_calls
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                self.stalled_write_notify.notify_waiters();
                return Poll::Pending;
            }
            Pin::new(&mut self.inner).poll_write(cx, buf)
        }

        fn poll_flush(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            if self.stall_writes.load(std::sync::atomic::Ordering::SeqCst) {
                self.stalled_write_calls
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                self.stalled_write_notify.notify_waiters();
                return Poll::Pending;
            }
            Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            if self.stall_writes.load(std::sync::atomic::Ordering::SeqCst) {
                self.stalled_write_calls
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                self.stalled_write_notify.notify_waiters();
                return Poll::Pending;
            }
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    #[tokio::test]
    async fn wire_frame_reader_is_cancellation_safe_across_partial_reads() {
        let (mut tx, rx) = tokio::io::duplex(256);
        let payload: Vec<u8> = (0..4096usize).map(|i| (i % 251) as u8).collect();
        let frame1 = WireFrame::StreamDataBin {
            stream_id: 42,
            payload: payload.clone(),
        };
        let frame2 = WireFrame::Control(ControlFrame::Pong { nonce: 77 });
        let bytes1 = encode_wire_frame(&frame1).unwrap();
        let bytes2 = encode_wire_frame(&frame2).unwrap();

        let feeder = tokio::spawn(async move {
            // Drip-feed length prefix 1 byte at a time, then odd-sized body chunks.
            for b in &bytes1[..4] {
                tx.write_all(&[*b]).await.unwrap();
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
            for chunk in bytes1[4..].chunks(137) {
                tx.write_all(chunk).await.unwrap();
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            for chunk in bytes2.chunks(3) {
                tx.write_all(chunk).await.unwrap();
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        });

        let mut reader = WireFrameReader::new(rx);
        let mut tick = tokio::time::interval(Duration::from_millis(2));
        let mut ticks_fired = 0usize;
        let mut received = Vec::new();

        tokio::time::timeout(Duration::from_secs(3), async {
            while received.len() < 2 {
                tokio::select! {
                    biased;
                    _ = tick.tick() => {
                        ticks_fired += 1;
                    }
                    res = reader.read_frame() => {
                        received.push(res.unwrap());
                    }
                }
            }
        })
        .await
        .expect("timed out reading fragmented frames");

        feeder.await.unwrap();
        assert!(
            ticks_fired >= 5,
            "expected multiple cancellations during partial reads, got {ticks_fired}"
        );
        match &received[0] {
            WireFrame::StreamDataBin {
                stream_id,
                payload: got,
            } => {
                assert_eq!(*stream_id, 42);
                assert_eq!(got, &payload);
            }
            other => panic!("unexpected first frame: {other:?}"),
        }
        assert!(matches!(
            received[1],
            WireFrame::Control(ControlFrame::Pong { nonce: 77 })
        ));
    }

    #[tokio::test]
    async fn phone_pong_timeout_ignores_stream_open_and_triggers_clean_reconnect() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        let shutdown = CancellationToken::new();
        let echo_addr = spawn_echo_http_server(shutdown.clone()).await;

        let tls_cfg = generate_ephemeral_server_tls_config().unwrap();
        let fake_relay = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fake_relay_addr = fake_relay.local_addr().unwrap();

        let s1_saw_ping = Arc::new(AtomicBool::new(false));
        let s1_stream_opens_sent = Arc::new(AtomicUsize::new(0));
        let s2_pongs_replied = Arc::new(AtomicUsize::new(0));
        let s2_http_ok = Arc::new(AtomicBool::new(false));
        let s2_http_notify = Arc::new(tokio::sync::Notify::new());

        let server_task = {
            let shutdown = shutdown.clone();
            let s1_saw_ping = s1_saw_ping.clone();
            let s1_stream_opens_sent = s1_stream_opens_sent.clone();
            let s2_pongs_replied = s2_pongs_replied.clone();
            let s2_http_ok = s2_http_ok.clone();
            let s2_http_notify = s2_http_notify.clone();
            tokio::spawn(async move {
                let acceptor = TlsAcceptor::from(tls_cfg);

                // Session #1: simulates wedged VPS reader loop (#90).
                // Accepts TCP+TLS+AuthHello, keeps socket open, actively pushes StreamOpen frames
                // (and a wrong-nonce Pong), and NEVER replies with the matching Pong!
                let (tcp1, _) = fake_relay.accept().await.unwrap();
                let mut tls1 = acceptor.accept(tcp1).await.unwrap();
                let hello1 = read_frame(&mut tls1).await.unwrap();
                assert!(matches!(hello1, ControlFrame::AuthHello { .. }));
                write_frame(
                    &mut tls1,
                    &ControlFrame::AuthOk {
                        assigned_session_id: "wedged_s1".to_string(),
                        remaining_bytes: 1_000_000,
                        server_protocol_version: TUNNEL_PROTOCOL_VERSION,
                        negotiated_capabilities: default_server_capabilities(),
                    },
                )
                .await
                .unwrap();

                let (mut r1, mut w1) = tokio::io::split(tls1);
                let s1_stop = shutdown.child_token();
                let s1_stop_w = s1_stop.clone();
                let s1_opens_w = s1_stream_opens_sent.clone();
                let spammer = tokio::spawn(async move {
                    // Send a bogus Pong with wrong nonce + repeated StreamOpen frames every 15ms.
                    let _ = write_wire_frame_half(
                        &mut w1,
                        &WireFrame::Control(ControlFrame::Pong { nonce: 99_999 }),
                    )
                    .await;
                    let mut sid = 100u32;
                    let mut tick = tokio::time::interval(Duration::from_millis(15));
                    loop {
                        tokio::select! {
                            biased;
                            _ = s1_stop_w.cancelled() => break,
                            _ = tick.tick() => {
                                if write_wire_frame_half(
                                    &mut w1,
                                    &WireFrame::Control(ControlFrame::StreamOpen {
                                        stream_id: sid,
                                        host: "test.go.nasdroid.link".to_string(),
                                        is_official_relay: false,
                                    }),
                                )
                                .await
                                .is_err()
                                {
                                    break;
                                }
                                let _ = write_wire_frame_half(
                                    &mut w1,
                                    &WireFrame::Control(ControlFrame::StreamClose { stream_id: sid }),
                                )
                                .await;
                                s1_opens_w.fetch_add(1, Ordering::SeqCst);
                                sid += 1;
                            }
                        }
                    }
                    // Keep w1 alive until s1_stop fires so socket does NOT close before phone times out.
                    s1_stop_w.cancelled().await;
                });

                // Read frames on Session #1 until phone detects Pong timeout and drops the socket.
                let s1_reader = tokio::spawn(async move {
                    while let Ok(frame) = read_wire_frame_half(&mut r1).await {
                        if let WireFrame::Control(ControlFrame::Ping { nonce }) = frame {
                            assert!(nonce >= 1);
                            s1_saw_ping.store(true, Ordering::SeqCst);
                            // Intentionally DO NOT reply Pong!
                        }
                    }
                });

                // Session #2: healthy relay session after phone reconnects.
                let (tcp2, _) = tokio::select! {
                    _ = shutdown.cancelled() => return,
                    res = fake_relay.accept() => res.unwrap(),
                };
                s1_stop.cancel();
                let _ = spammer.await;
                let _ = s1_reader.await;

                let mut tls2 = acceptor.accept(tcp2).await.unwrap();
                let hello2 = read_frame(&mut tls2).await.unwrap();
                assert!(matches!(hello2, ControlFrame::AuthHello { .. }));
                write_frame(
                    &mut tls2,
                    &ControlFrame::AuthOk {
                        assigned_session_id: "healthy_s2".to_string(),
                        remaining_bytes: 1_000_000,
                        server_protocol_version: TUNNEL_PROTOCOL_VERSION,
                        negotiated_capabilities: default_server_capabilities(),
                    },
                )
                .await
                .unwrap();

                // Open an HTTP stream over Session #2 AND reply Pong to every Ping.
                write_wire_frame_half(
                    &mut tls2,
                    &WireFrame::Control(ControlFrame::StreamOpen {
                        stream_id: 1,
                        host: "test.go.nasdroid.link".to_string(),
                        is_official_relay: false,
                    }),
                )
                .await
                .unwrap();
                write_wire_frame_half(
                    &mut tls2,
                    &WireFrame::StreamDataBin {
                        stream_id: 1,
                        payload: b"GET /recovered HTTP/1.1\r\nHost: local\r\n\r\n".to_vec(),
                    },
                )
                .await
                .unwrap();

                let mut resp_bytes = Vec::new();
                loop {
                    let frame = tokio::select! {
                        biased;
                        _ = shutdown.cancelled() => break,
                        res = read_wire_frame_half(&mut tls2) => match res {
                            Ok(f) => f,
                            Err(_) => break,
                        }
                    };
                    match frame {
                        WireFrame::Control(ControlFrame::Ping { nonce }) => {
                            let _ = write_wire_frame_half(
                                &mut tls2,
                                &WireFrame::Control(ControlFrame::Pong { nonce }),
                            )
                            .await;
                            s2_pongs_replied.fetch_add(1, Ordering::SeqCst);
                        }
                        WireFrame::StreamDataBin {
                            stream_id: 1,
                            payload,
                        } => {
                            resp_bytes.extend_from_slice(&payload);
                        }
                        WireFrame::Control(ControlFrame::StreamClose { stream_id: 1 }) => {
                            let resp = String::from_utf8_lossy(&resp_bytes);
                            if resp.starts_with("HTTP/1.1 200 OK") && resp.contains("/recovered") {
                                s2_http_ok.store(true, Ordering::SeqCst);
                                s2_http_notify.notify_waiters();
                            }
                        }
                        _ => {}
                    }
                }
            })
        };

        let id = MeshIdentity::generate();
        let status = Arc::new(Mutex::new(TunnelRuntimeStatus::default()));
        let sup_stop = shutdown.child_token();
        let supervisor = ReverseTunnelSupervisor::new(
            fake_relay_addr.to_string(),
            echo_addr.port(),
            id,
            false,
            sup_stop.clone(),
            status.clone(),
        )
        .with_timings_for_test(
            Duration::from_millis(50),
            Duration::from_millis(120),
            Duration::from_secs(2),
            Duration::from_millis(300),
            Duration::from_millis(30),
        );
        let sup_handle = tokio::spawn(supervisor.run());

        // Wait for phone to hit Pong timeout on wedged_s1, record the error, and recover on healthy_s2.
        let mut saw_pong_timeout_error = false;
        let recovered = tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                {
                    let st = status.lock().unwrap();
                    if st.last_error.contains("pong timeout") {
                        saw_pong_timeout_error = true;
                    }
                    if st.connected
                        && st.session_id == "healthy_s2"
                        && st.reconnect_count >= 1
                        && s2_http_ok.load(Ordering::SeqCst)
                        && s2_pongs_replied.load(Ordering::SeqCst) >= 3
                    {
                        break;
                    }
                }
                tokio::select! {
                    _ = s2_http_notify.notified() => {}
                    _ = tokio::time::sleep(Duration::from_millis(10)) => {}
                }
            }
        })
        .await;
        assert!(
            recovered.is_ok(),
            "supervisor did not recover via Pong timeout reconnect in time; status={:?}, saw_ping={}, opens_sent={}, s2_pongs={}",
            status.lock().unwrap().clone(),
            s1_saw_ping.load(Ordering::SeqCst),
            s1_stream_opens_sent.load(Ordering::SeqCst),
            s2_pongs_replied.load(Ordering::SeqCst),
        );

        assert!(s1_saw_ping.load(Ordering::SeqCst), "session #1 never received Ping");
        assert!(
            s1_stream_opens_sent.load(Ordering::SeqCst) >= 3,
            "session #1 should have delivered multiple StreamOpen frames while Pong was missing"
        );
        assert!(
            saw_pong_timeout_error || status.lock().unwrap().reconnect_count >= 1,
            "expected pong timeout reconnect"
        );
        let rc_after_healthy = status.lock().unwrap().reconnect_count;
        // Stay on healthy_s2 for another 200ms (covering multiple keepalive/pong cycles) with zero extra disconnects.
        tokio::time::sleep(Duration::from_millis(200)).await;
        {
            let st = status.lock().unwrap();
            assert!(st.connected, "healthy_s2 should remain connected");
            assert_eq!(st.session_id, "healthy_s2");
            assert_eq!(
                st.reconnect_count, rc_after_healthy,
                "healthy session receiving Pongs must not disconnect"
            );
        }

        sup_stop.cancel();
        shutdown.cancel();
        let _ = tokio::time::timeout(Duration::from_secs(2), sup_handle).await;
        let _ = tokio::time::timeout(Duration::from_secs(2), server_task).await;
    }

    #[tokio::test]
    async fn phone_drive_session_cancels_stalled_writer_on_pong_timeout_and_write_timeout() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        let shutdown = CancellationToken::new();
        let echo_addr = spawn_echo_http_server(shutdown.clone()).await;

        // ---------------------------------------------------------------------
        // Part A: Pong timeout immediately cancels a stalled writer_handle without hanging!
        // ---------------------------------------------------------------------
        {
            let (phone_io, mut peer_io) = tokio::io::duplex(64 * 1024);
            let stall_writes = Arc::new(AtomicBool::new(false));
            let stalled_write_notify = Arc::new(tokio::sync::Notify::new());
            let stalled_write_calls = Arc::new(AtomicUsize::new(0));
            let phone_stream = StallableStream {
                inner: phone_io,
                stall_writes: stall_writes.clone(),
                stalled_write_notify: stalled_write_notify.clone(),
                stalled_write_calls: stalled_write_calls.clone(),
            };

            let status = Arc::new(Mutex::new(TunnelRuntimeStatus::default()));
            let sup = ReverseTunnelSupervisor::new(
                "127.0.0.1:1".to_string(),
                echo_addr.port(),
                MeshIdentity::generate(),
                false,
                shutdown.child_token(),
                status.clone(),
            )
            .with_timings_for_test(
                Duration::from_millis(40),
                Duration::from_millis(120),
                Duration::from_secs(5), // intentionally >> pong_timeout so Pong timeout wins!
                Duration::from_millis(500),
                Duration::from_millis(20),
            );

            let session_task = tokio::spawn(async move {
                sup.drive_session_io(
                    phone_stream,
                    "stalled_pong_s1".to_string(),
                    1_000_000,
                    TUNNEL_PROTOCOL_VERSION,
                    default_server_capabilities(),
                )
                .await;
            });

            // 1. Wait for Ping { nonce: 1 } (writes still unstalled so Ping succeeds and arms pong_timeout).
            let ping = tokio::time::timeout(Duration::from_secs(2), read_wire_frame_half(&mut peer_io))
                .await
                .expect("timed out waiting for Ping")
                .unwrap();
            assert!(matches!(ping, WireFrame::Control(ControlFrame::Ping { nonce: 1 })));

            // 2. Now stall all phone writes (simulating full TCP Send-Q) and trigger an HTTP response
            //    so phone writer_handle actively enters and blocks inside write_wire_frame_half!
            stall_writes.store(true, Ordering::SeqCst);
            write_wire_frame_half(
                &mut peer_io,
                &WireFrame::Control(ControlFrame::StreamOpen {
                    stream_id: 7,
                    host: "test.go.nasdroid.link".to_string(),
                    is_official_relay: false,
                }),
            )
            .await
            .unwrap();
            write_wire_frame_half(
                &mut peer_io,
                &WireFrame::StreamDataBin {
                    stream_id: 7,
                    payload: b"GET /stall HTTP/1.1\r\nHost: local\r\n\r\n".to_vec(),
                },
            )
            .await
            .unwrap();

            tokio::time::timeout(Duration::from_secs(2), async {
                while stalled_write_calls.load(Ordering::SeqCst) == 0 {
                    stalled_write_notify.notified().await;
                }
            })
            .await
            .expect("writer_handle never blocked on stalled write");

            // 3. Even while writer_handle is permanently blocked in poll_write and peer keeps the
            //    socket open, drive_session_io must detect Pong timeout and tear down promptly (< 1s,
            //    nowhere near the 5s write_frame_timeout)!
            tokio::time::timeout(Duration::from_secs(1), session_task)
                .await
                .expect("drive_session_io hung during teardown with stalled writer_handle!")
                .unwrap();

            let st = status.lock().unwrap().clone();
            assert!(!st.connected);
            assert_eq!(st.active_streams, 0);
            assert!(
                st.last_error.contains("pong timeout"),
                "expected pong timeout error, got: {}",
                st.last_error
            );
            drop(peer_io);
        }

        // ---------------------------------------------------------------------
        // Part B: Write timeout itself cancels session cleanly when Send-Q is full
        //         even if pong_timeout has not fired yet!
        // ---------------------------------------------------------------------
        {
            let (phone_io, _peer_io) = tokio::io::duplex(64 * 1024);
            let stall_writes = Arc::new(AtomicBool::new(true));
            let stalled_write_notify = Arc::new(tokio::sync::Notify::new());
            let stalled_write_calls = Arc::new(AtomicUsize::new(0));
            let phone_stream = StallableStream {
                inner: phone_io,
                stall_writes,
                stalled_write_notify,
                stalled_write_calls: stalled_write_calls.clone(),
            };

            let status = Arc::new(Mutex::new(TunnelRuntimeStatus::default()));
            let sup = ReverseTunnelSupervisor::new(
                "127.0.0.1:1".to_string(),
                echo_addr.port(),
                MeshIdentity::generate(),
                false,
                shutdown.child_token(),
                status.clone(),
            )
            .with_timings_for_test(
                Duration::from_millis(30),
                Duration::from_secs(5), // intentionally >> write_frame_timeout so write timeout wins!
                Duration::from_millis(90),
                Duration::from_millis(500),
                Duration::from_millis(20),
            );

            tokio::time::timeout(
                Duration::from_secs(1),
                sup.drive_session_io(
                    phone_stream,
                    "stalled_write_s2".to_string(),
                    1_000_000,
                    TUNNEL_PROTOCOL_VERSION,
                    default_server_capabilities(),
                ),
            )
            .await
            .expect("drive_session_io hung on stalled write timeout!");

            assert!(stalled_write_calls.load(Ordering::SeqCst) > 0);
            let st = status.lock().unwrap().clone();
            assert!(!st.connected);
            assert!(
                st.last_error.contains("write timed out"),
                "expected write timeout error, got: {}",
                st.last_error
            );
        }

        shutdown.cancel();
    }

    #[tokio::test]
    async fn relay_edge_stalled_writer_teardown_and_idle_timeout() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        // ---------------------------------------------------------------------
        // Part A: Cancelling tunnel (revoke/session-replace) while relay-edge writer_handle
        //         is blocked on full Send-Q aborts immediately without hanging teardown.
        // ---------------------------------------------------------------------
        {
            let edge = RelayEdgeServer::new_standalone();
            edge.set_tunnel_timeouts_for_test(
                Duration::from_secs(5), // intentionally long so cancellation must preempt!
                Duration::from_millis(100),
                Duration::from_millis(500),
                Duration::from_secs(5),
            );
            let shutdown = CancellationToken::new();
            let id = MeshIdentity::generate();

            let (server_io, mut client_io) = tokio::io::duplex(64 * 1024);
            let stall_writes = Arc::new(AtomicBool::new(false));
            let stalled_write_notify = Arc::new(tokio::sync::Notify::new());
            let stalled_write_calls = Arc::new(AtomicUsize::new(0));
            let server_stream = StallableStream {
                inner: server_io,
                stall_writes: stall_writes.clone(),
                stalled_write_notify: stalled_write_notify.clone(),
                stalled_write_calls: stalled_write_calls.clone(),
            };

            let edge_srv = edge.clone();
            let stop_srv = shutdown.clone();
            let srv_task = tokio::spawn(async move {
                edge_srv
                    .handle_tunnel_io(server_stream, false, stop_srv)
                    .await
            });

            // Handshake AuthHello -> AuthOk
            let hello = id.sign_auth_hello(1, current_unix_secs());
            write_frame(&mut client_io, &hello).await.unwrap();
            let ack = read_frame(&mut client_io).await.unwrap();
            assert!(matches!(ack, ControlFrame::AuthOk { .. }));
            assert_eq!(edge.active_tunnel_count(), 1);

            // Stall server writes, then send Ping so relay-edge writer_handle blocks writing Pong!
            stall_writes.store(true, Ordering::SeqCst);
            write_wire_frame_half(
                &mut client_io,
                &WireFrame::Control(ControlFrame::Ping { nonce: 1 }),
            )
            .await
            .unwrap();
            tokio::time::timeout(Duration::from_secs(2), async {
                while stalled_write_calls.load(Ordering::SeqCst) == 0 {
                    stalled_write_notify.notified().await;
                }
            })
            .await
            .expect("relay-edge writer_handle did not enter stalled write");

            // Revoke device (same terminate() cancellation path as ERR_SESSION_REPLACED).
            assert!(edge.revoke_device(&id.device_id, 2));

            tokio::time::timeout(Duration::from_secs(1), srv_task)
                .await
                .expect("relay-edge handle_tunnel_io hung during teardown with stalled writer!")
                .unwrap()
                .unwrap();
            assert_eq!(edge.active_tunnel_count(), 0);
            drop(client_io);
        }

        // ---------------------------------------------------------------------
        // Part B: Write timeout on stalled relay-edge writer_handle cleans up tunnel promptly.
        // ---------------------------------------------------------------------
        {
            let edge = RelayEdgeServer::new_standalone();
            edge.set_tunnel_timeouts_for_test(
                Duration::from_millis(90),
                Duration::from_millis(80),
                Duration::from_millis(500),
                Duration::from_secs(5),
            );
            let shutdown = CancellationToken::new();
            let id = MeshIdentity::generate();

            let (server_io, mut client_io) = tokio::io::duplex(64 * 1024);
            let stall_writes = Arc::new(AtomicBool::new(false));
            let stalled_write_notify = Arc::new(tokio::sync::Notify::new());
            let stalled_write_calls = Arc::new(AtomicUsize::new(0));
            let server_stream = StallableStream {
                inner: server_io,
                stall_writes: stall_writes.clone(),
                stalled_write_notify,
                stalled_write_calls: stalled_write_calls.clone(),
            };

            let edge_srv = edge.clone();
            let stop_srv = shutdown.clone();
            let srv_task = tokio::spawn(async move {
                edge_srv
                    .handle_tunnel_io(server_stream, false, stop_srv)
                    .await
            });

            let hello = id.sign_auth_hello(1, current_unix_secs());
            write_frame(&mut client_io, &hello).await.unwrap();
            let ack = read_frame(&mut client_io).await.unwrap();
            assert!(matches!(ack, ControlFrame::AuthOk { .. }));

            stall_writes.store(true, Ordering::SeqCst);
            write_wire_frame_half(
                &mut client_io,
                &WireFrame::Control(ControlFrame::Ping { nonce: 2 }),
            )
            .await
            .unwrap();

            tokio::time::timeout(Duration::from_secs(1), srv_task)
                .await
                .expect("relay-edge handle_tunnel_io did not time out on stalled write!")
                .unwrap()
                .unwrap();
            assert!(stalled_write_calls.load(Ordering::SeqCst) > 0);
            assert_eq!(edge.active_tunnel_count(), 0);
            drop(client_io);
        }

        // ---------------------------------------------------------------------
        // Part C: Relay-edge idle timeout cleans up silent ghost tunnel without sending ERR_REVOKED.
        // ---------------------------------------------------------------------
        {
            let edge = RelayEdgeServer::new_standalone();
            edge.set_tunnel_timeouts_for_test(
                Duration::from_secs(2),
                Duration::from_millis(100),
                Duration::from_millis(500),
                Duration::from_millis(120),
            );
            let shutdown = CancellationToken::new();
            let id = MeshIdentity::generate();

            let (server_io, mut client_io) = tokio::io::duplex(64 * 1024);
            let edge_srv = edge.clone();
            let stop_srv = shutdown.clone();
            let srv_task = tokio::spawn(async move {
                edge_srv.handle_tunnel_io(server_io, false, stop_srv).await
            });

            let hello = id.sign_auth_hello(1, current_unix_secs());
            write_frame(&mut client_io, &hello).await.unwrap();
            let ack = read_frame(&mut client_io).await.unwrap();
            assert!(matches!(ack, ControlFrame::AuthOk { .. }));
            assert_eq!(edge.active_tunnel_count(), 1);

            // Stay completely silent; idle timeout should tear down the tunnel cleanly.
            tokio::time::timeout(Duration::from_secs(1), srv_task)
                .await
                .expect("relay-edge handle_tunnel_io did not hit idle timeout!")
                .unwrap()
                .unwrap();
            assert_eq!(edge.active_tunnel_count(), 0);

            // Confirm server closed cleanly (EOF), NOT with a bogus AuthDenied("ERR_REVOKED").
            let next = read_wire_frame_half(&mut client_io).await;
            assert!(
                next.is_err(),
                "idle timeout must close cleanly without bogus AuthDenied, got: {next:?}"
            );
        }
    }

    #[tokio::test]
    async fn tunnel_socket_sets_nodelay_notsent_lowat_and_sndbuf() {
        assert_eq!(STREAM_CHUNK_BYTES, 16 * 1024);
        assert_eq!(RELAY_STREAM_RX_CAP * STREAM_CHUNK_BYTES, 4 * 1024 * 1024);
        assert_eq!(PHONE_STREAM_RX_CAP * STREAM_CHUNK_BYTES, 4 * 1024 * 1024);
        assert_eq!(PHONE_STREAM_OUT_CAP * STREAM_CHUNK_BYTES, 384 * 1024);
        assert_eq!(RELAY_STREAM_OUT_CAP * STREAM_CHUNK_BYTES, 512 * 1024);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accept_task = tokio::spawn(async move { listener.accept().await.unwrap().0 });
        let client = TcpStream::connect(addr).await.unwrap();
        let server = accept_task.await.unwrap();

        configure_tunnel_socket(&client);
        configure_tunnel_socket(&server);

        assert!(client.nodelay().unwrap());
        assert!(server.nodelay().unwrap());

        #[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
        {
            use std::os::fd::AsRawFd;

            #[cfg(any(target_os = "linux", target_os = "android"))]
            const TCP_NOTSENT_LOWAT_OPT: libc::c_int = 25;
            #[cfg(target_os = "macos")]
            const TCP_NOTSENT_LOWAT_OPT: libc::c_int = 0x201;

            for sock in [&client, &server] {
                let fd = sock.as_raw_fd();

                let mut lowat: libc::c_int = 0;
                let mut lowat_len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
                let rc_lowat = unsafe {
                    libc::getsockopt(
                        fd,
                        libc::IPPROTO_TCP,
                        TCP_NOTSENT_LOWAT_OPT,
                        (&mut lowat as *mut libc::c_int).cast::<libc::c_void>(),
                        &mut lowat_len,
                    )
                };
                assert_eq!(rc_lowat, 0, "getsockopt(TCP_NOTSENT_LOWAT) failed");
                assert_eq!(TUNNEL_TCP_NOTSENT_LOWAT_BYTES, 32 * 1024);
                assert_eq!(lowat, TUNNEL_TCP_NOTSENT_LOWAT_BYTES);

                let mut sndbuf: libc::c_int = 0;
                let mut sndbuf_len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
                let rc_sndbuf = unsafe {
                    libc::getsockopt(
                        fd,
                        libc::SOL_SOCKET,
                        libc::SO_SNDBUF,
                        (&mut sndbuf as *mut libc::c_int).cast::<libc::c_void>(),
                        &mut sndbuf_len,
                    )
                };
                assert_eq!(rc_sndbuf, 0, "getsockopt(SO_SNDBUF) failed");
                // macOS returns the exact requested SO_SNDBUF; Linux doubles it internally.
                assert!(
                    (TUNNEL_SO_SNDBUF_BYTES..=TUNNEL_SO_SNDBUF_BYTES * 2).contains(&sndbuf),
                    "expected bounded SO_SNDBUF in [{}..={}], got {sndbuf}",
                    TUNNEL_SO_SNDBUF_BYTES,
                    TUNNEL_SO_SNDBUF_BYTES * 2
                );
            }
        }
    }

    #[tokio::test]
    async fn phone_pong_timeout_grants_single_grace_on_active_inbound_stream_data() {
        let shutdown = CancellationToken::new();

        // Local sink HTTP server that keeps reading an upload body until EOF so stream 1 stays open.
        let sink_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let sink_addr = sink_listener.local_addr().unwrap();
        {
            let shutdown = shutdown.clone();
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = shutdown.cancelled() => break,
                        accepted = sink_listener.accept() => {
                            let Ok((mut sock, _)) = accepted else { break; };
                            tokio::spawn(async move {
                                let mut buf = [0u8; 4096];
                                while let Ok(n) = sock.read(&mut buf).await {
                                    if n == 0 {
                                        break;
                                    }
                                }
                            });
                        }
                    }
                }
            });
        }

        let (phone_io, peer_io) = tokio::io::duplex(256 * 1024);
        let (mut peer_r, mut peer_w) = tokio::io::split(peer_io);
        let status = Arc::new(Mutex::new(TunnelRuntimeStatus::default()));
        // pong_timeout = 180ms -> single active-data grace = 120ms (total 300ms).
        let sup = ReverseTunnelSupervisor::new(
            "127.0.0.1:1".to_string(),
            sink_addr.port(),
            MeshIdentity::generate(),
            false,
            shutdown.child_token(),
            status.clone(),
        )
        .with_timings_for_test(
            Duration::from_millis(50),
            Duration::from_millis(180),
            Duration::from_secs(5),
            Duration::from_millis(300),
            Duration::from_millis(20),
        );

        let session_task = tokio::spawn(async move {
            sup.drive_session_io(
                phone_io,
                "grace_s1".to_string(),
                1_000_000,
                TUNNEL_PROTOCOL_VERSION,
                default_server_capabilities(),
            )
            .await;
        });

        // 1. Wait for Ping { nonce: 1 }.
        let ping1 = tokio::time::timeout(Duration::from_secs(2), read_wire_frame_half(&mut peer_r))
            .await
            .expect("timed out waiting for Ping #1")
            .unwrap();
        assert!(matches!(
            ping1,
            WireFrame::Control(ControlFrame::Ping { nonce: 1 })
        ));

        // 2. Part A: Open stream 1 and drip active inbound StreamDataBin while withholding Pong #1
        //    past the initial 180ms pong_timeout (220ms), inside the 180ms + 120ms = 300ms grace window.
        write_wire_frame_half(
            &mut peer_w,
            &WireFrame::Control(ControlFrame::StreamOpen {
                stream_id: 1,
                host: "test.go.nasdroid.link".to_string(),
                is_official_relay: false,
            }),
        )
        .await
        .unwrap();
        write_wire_frame_half(
            &mut peer_w,
            &WireFrame::StreamDataBin {
                stream_id: 1,
                payload: b"PUT /upload HTTP/1.1\r\nHost: local\r\nContent-Length: 1000000\r\n\r\n"
                    .to_vec(),
            },
        )
        .await
        .unwrap();

        let ping1_received = tokio::time::Instant::now();
        while ping1_received.elapsed() < Duration::from_millis(220) {
            write_wire_frame_half(
                &mut peer_w,
                &WireFrame::StreamDataBin {
                    stream_id: 1,
                    payload: vec![0x5Au8; 1024],
                },
            )
            .await
            .unwrap();
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        // Reply Pong #1 during the single grace window; tunnel must stay alive and issue Ping #2!
        write_wire_frame_half(
            &mut peer_w,
            &WireFrame::Control(ControlFrame::Pong { nonce: 1 }),
        )
        .await
        .unwrap();

        let ping2 = tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                match read_wire_frame_half(&mut peer_r).await.unwrap() {
                    WireFrame::Control(ControlFrame::Ping { nonce }) => return nonce,
                    _ => continue,
                }
            }
        })
        .await
        .expect("tunnel died during single active-data Pong grace window instead of issuing Ping #2");
        assert_eq!(ping2, 2);
        assert!(status.lock().unwrap().connected);

        // 3. Part B: Now withhold Pong #2 forever while continuing to send active StreamDataBin.
        //    Grace must be granted AT MOST ONCE per ping, so the session must still time out cleanly!
        let spam_stop = shutdown.child_token();
        let spam_stop_w = spam_stop.clone();
        let spammer = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = spam_stop_w.cancelled() => break,
                    _ = tokio::time::sleep(Duration::from_millis(25)) => {
                        if write_wire_frame_half(
                            &mut peer_w,
                            &WireFrame::StreamDataBin {
                                stream_id: 1,
                                payload: vec![0xA5u8; 1024],
                            },
                        )
                        .await
                        .is_err()
                        {
                            break;
                        }
                    }
                }
            }
        });

        tokio::time::timeout(Duration::from_secs(1), session_task)
            .await
            .expect("tunnel failed to time out after exhausting single Pong grace extension")
            .unwrap();
        spam_stop.cancel();
        let _ = spammer.await;

        let st = status.lock().unwrap().clone();
        assert!(!st.connected);
        assert!(
            st.last_error.contains("pong timeout") && st.last_error.contains("ping nonce 2"),
            "expected pong timeout on ping nonce 2, got: {}",
            st.last_error
        );
        shutdown.cancel();
    }

    #[tokio::test]
    async fn four_mib_upload_and_concurrent_status_succeed_over_throttled_relay_tunnel() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        const UPLOAD_BYTES: usize = 4 * 1024 * 1024;
        const SLOW_LINK_BYTES_PER_SEC: f64 = 200.0 * 1024.0; // ~200 KB/s (matches #174 155-250 KB/s WAN)

        fn pattern_byte(idx: usize) -> u8 {
            ((idx.wrapping_mul(31).wrapping_add(17)) & 0xff) as u8
        }

        let shutdown = CancellationToken::new();
        let put_bytes_received = Arc::new(AtomicUsize::new(0));
        let put_integrity_ok = Arc::new(AtomicBool::new(false));
        let put_progress_notify = Arc::new(tokio::sync::Notify::new());

        // 1. Local mock HTTP server on phone handling 4 MiB streaming PUT + instant GET /api/status.
        let local_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let local_addr = local_listener.local_addr().unwrap();
        {
            let shutdown = shutdown.clone();
            let put_bytes_received = put_bytes_received.clone();
            let put_integrity_ok = put_integrity_ok.clone();
            let put_progress_notify = put_progress_notify.clone();
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = shutdown.cancelled() => break,
                        accepted = local_listener.accept() => {
                            let Ok((mut sock, _)) = accepted else { break; };
                            let put_bytes_received = put_bytes_received.clone();
                            let put_integrity_ok = put_integrity_ok.clone();
                            let put_progress_notify = put_progress_notify.clone();
                            tokio::spawn(async move {
                                let _ = sock.set_nodelay(true);
                                let mut buf = Vec::with_capacity(8192);
                                let mut tmp = [0u8; 16 * 1024];
                                let header_end = loop {
                                    if let Some(pos) = find_header_end(&buf) {
                                        break pos;
                                    }
                                    match sock.read(&mut tmp).await {
                                        Ok(0) | Err(_) => return,
                                        Ok(n) => buf.extend_from_slice(&tmp[..n]),
                                    }
                                };
                                let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
                                if head.starts_with("GET /api/status ") {
                                    let resp = "HTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: close\r\n\r\nSTATUS_OK";
                                    let _ = sock.write_all(resp.as_bytes()).await;
                                    let _ = sock.shutdown().await;
                                    return;
                                }
                                if head.starts_with("PUT /api/upload/chunk/") {
                                    let content_length: usize = head
                                        .lines()
                                        .skip(1)
                                        .find_map(|line| {
                                            let (k, v) = line.split_once(':')?;
                                            if k.trim().eq_ignore_ascii_case("content-length") {
                                                v.trim().parse().ok()
                                            } else {
                                                None
                                            }
                                        })
                                        .unwrap_or(0);
                                    let mut received = 0usize;
                                    let mut ok = content_length == UPLOAD_BYTES;
                                    let initial_body = &buf[header_end + 4..];
                                    if !initial_body.is_empty() {
                                        let take = initial_body.len().min(content_length);
                                        for &b in &initial_body[..take] {
                                            if b != pattern_byte(received) {
                                                ok = false;
                                            }
                                            received += 1;
                                        }
                                        put_bytes_received.store(received, Ordering::SeqCst);
                                        put_progress_notify.notify_waiters();
                                    }
                                    while received < content_length {
                                        let want = (content_length - received).min(tmp.len());
                                        match sock.read(&mut tmp[..want]).await {
                                            Ok(0) | Err(_) => return,
                                            Ok(n) => {
                                                for &b in &tmp[..n] {
                                                    if b != pattern_byte(received) {
                                                        ok = false;
                                                    }
                                                    received += 1;
                                                }
                                                put_bytes_received.store(received, Ordering::SeqCst);
                                                put_progress_notify.notify_waiters();
                                            }
                                        }
                                    }
                                    put_integrity_ok.store(ok, Ordering::SeqCst);
                                    let resp = "HTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: close\r\n\r\nUPLOAD_OK";
                                    let _ = sock.write_all(resp.as_bytes()).await;
                                    let _ = sock.shutdown().await;
                                }
                            });
                        }
                    }
                }
            });
        }

        // 2. Real RelayEdgeServer with TLS 1.3 tunnel listener and HTTP ingress.
        let edge = RelayEdgeServer::new_standalone();
        let id = MeshIdentity::generate();
        let mesh_label = mesh_dns_label(&id.mesh_id);
        let tunnel_addr = edge
            .serve("127.0.0.1:0".parse().unwrap(), shutdown.clone())
            .await
            .unwrap();
        let ingress_addr = edge
            .serve_http_ingress("127.0.0.1:0".parse().unwrap(), false, shutdown.clone())
            .await
            .unwrap();

        // 3. Throttled TCP proxy between RelayEdgeServer (:7443) and ReverseTunnelSupervisor:
        //    - Caps relay-side SO_RCVBUF to 32 KiB (mirroring WAN ~32-43 KiB receive window)
        //      so loopback Recv-Q cannot mask VPS Send-Q bufferbloat.
        //    - Throttles VPS->Phone bytes to ~200 KB/s during the upload + concurrent status phase,
        //      then releases the throttle once concurrent status & keepalives pass so the full 4 MiB
        //      transfer finishes rapidly in ~2s wall clock.
        let fast_drain = Arc::new(AtomicBool::new(false));
        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();
        {
            let shutdown = shutdown.clone();
            let fast_drain = fast_drain.clone();
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = shutdown.cancelled() => break,
                        accepted = proxy_listener.accept() => {
                            let Ok((phone_sock, _)) = accepted else { break; };
                            let fast_drain = fast_drain.clone();
                            let stop = shutdown.clone();
                            tokio::spawn(async move {
                                let Ok(relay_sock) = TcpStream::connect(tunnel_addr).await else {
                                    return;
                                };
                                let _ = phone_sock.set_nodelay(true);
                                let _ = relay_sock.set_nodelay(true);
                                #[cfg(unix)]
                                {
                                    use std::os::fd::AsRawFd;
                                    let rcvbuf: libc::c_int = 32 * 1024;
                                    unsafe {
                                        let _ = libc::setsockopt(
                                            relay_sock.as_raw_fd(),
                                            libc::SOL_SOCKET,
                                            libc::SO_RCVBUF,
                                            (&rcvbuf as *const libc::c_int).cast::<libc::c_void>(),
                                            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                                        );
                                    }
                                }
                                let (mut phone_r, mut phone_w) = phone_sock.into_split();
                                let (mut relay_r, mut relay_w) = relay_sock.into_split();

                                let stop_up = stop.clone();
                                let up = tokio::spawn(async move {
                                    let _ = tokio::select! {
                                        _ = stop_up.cancelled() => Ok(0),
                                        res = tokio::io::copy(&mut phone_r, &mut relay_w) => res,
                                    };
                                    let _ = relay_w.shutdown().await;
                                });

                                let mut buf = vec![0u8; 8 * 1024];
                                let mut slow_start: Option<tokio::time::Instant> = None;
                                let mut slow_bytes: usize = 0;
                                loop {
                                    let n = tokio::select! {
                                        biased;
                                        _ = stop.cancelled() => break,
                                        res = relay_r.read(&mut buf) => match res {
                                            Ok(0) | Err(_) => break,
                                            Ok(n) => n,
                                        }
                                    };
                                    if phone_w.write_all(&buf[..n]).await.is_err() {
                                        break;
                                    }
                                    if !fast_drain.load(Ordering::Relaxed) {
                                        let start = *slow_start.get_or_insert_with(tokio::time::Instant::now);
                                        slow_bytes += n;
                                        let target_elapsed = Duration::from_secs_f64(
                                            slow_bytes as f64 / SLOW_LINK_BYTES_PER_SEC,
                                        );
                                        let due = start + target_elapsed;
                                        if due > tokio::time::Instant::now() {
                                            tokio::select! {
                                                biased;
                                                _ = stop.cancelled() => break,
                                                _ = tokio::time::sleep_until(due) => {}
                                            }
                                        }
                                    }
                                }
                                let _ = phone_w.shutdown().await;
                                let _ = up.await;
                            });
                        }
                    }
                }
            });
        }

        // 4. Start phone-side ReverseTunnelSupervisor through the throttled proxy.
        //    Short keepalive (300ms) + 2.5s pong_timeout (<< 20.5s unbounded 4 MiB Send-Q drain at
        //    200 KB/s, yet comfortably > bounded ~32-256 KiB Send-Q drain!).
        let status = Arc::new(Mutex::new(TunnelRuntimeStatus::default()));
        let sup_stop = shutdown.child_token();
        let supervisor = ReverseTunnelSupervisor::new(
            proxy_addr.to_string(),
            local_addr.port(),
            id.clone(),
            false,
            sup_stop.clone(),
            status.clone(),
        )
        .with_timings_for_test(
            Duration::from_millis(300),
            Duration::from_millis(2_500),
            Duration::from_secs(5),
            Duration::from_millis(500),
            Duration::from_millis(50),
        );
        let sup_handle = tokio::spawn(supervisor.run());

        let mut connected = false;
        for _ in 0..60 {
            if status.lock().unwrap().connected && edge.active_tunnel_count() == 1 {
                connected = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(connected, "throttled reverse tunnel did not connect in time");

        let host = format!("{mesh_label}.go.nasdroid.link");

        // 5. Launch full 4 MiB PUT upload into HTTP ingress (mirroring Caddy dumping 4 MiB on loopback).
        let put_host = host.clone();
        let put_task = tokio::spawn(async move {
            let mut s = TcpStream::connect(ingress_addr).await.unwrap();
            let _ = s.set_nodelay(true);
            let head = format!(
                "PUT /api/upload/chunk/test?offset=0 HTTP/1.1\r\nHost: {put_host}\r\nContent-Length: {UPLOAD_BYTES}\r\nConnection: close\r\n\r\n"
            );
            s.write_all(head.as_bytes()).await.unwrap();
            let mut payload = vec![0u8; UPLOAD_BYTES];
            for (i, b) in payload.iter_mut().enumerate() {
                *b = pattern_byte(i);
            }
            s.write_all(&payload).await.unwrap();
            let mut resp = Vec::new();
            tokio::time::timeout(Duration::from_secs(10), s.read_to_end(&mut resp))
                .await
                .expect("4 MiB PUT upload response timed out")
                .unwrap();
            String::from_utf8_lossy(&resp).to_string()
        });

        // 6. Wait until upload is actively saturating the ~200 KB/s throttled tunnel (>= 128 KiB received).
        tokio::time::timeout(Duration::from_secs(5), async {
            while put_bytes_received.load(Ordering::SeqCst) < 128 * 1024 {
                put_progress_notify.notified().await;
            }
        })
        .await
        .expect("4 MiB PUT never started delivering bytes over throttled tunnel");

        // 7. Fire concurrent GET /api/status while STILL throttled at ~200 KB/s and mid-upload!
        //    With bounded Send-Q + strict control priority, GET /api/status must complete rapidly
        //    while >2 MiB of the 4 MiB PUT is still unsent.
        let status_start = tokio::time::Instant::now();
        let status_resp = raw_http_get(ingress_addr, &host, "/api/status", "").await;
        let status_elapsed = status_start.elapsed();
        let put_bytes_at_status_done = put_bytes_received.load(Ordering::SeqCst);

        assert!(
            status_resp.starts_with("HTTP/1.1 200 OK") && status_resp.ends_with("STATUS_OK"),
            "concurrent GET /api/status failed during 4 MiB upload: {status_resp}"
        );
        assert!(
            put_bytes_at_status_done < UPLOAD_BYTES / 2,
            "GET /api/status was starved behind bulk upload (completed only after {put_bytes_at_status_done}/{UPLOAD_BYTES} bytes in {status_elapsed:?})"
        );

        // Keep saturating at ~200 KB/s briefly to span multiple keepalive/pong cycles, then release
        // the throttle so the remaining upload finishes promptly.
        tokio::time::sleep(Duration::from_millis(600)).await;
        {
            let st = status.lock().unwrap().clone();
            assert!(
                st.connected && st.reconnect_count == 0 && st.last_error.is_empty(),
                "tunnel disconnected during 200 KB/s saturation phase: {st:?}"
            );
        }

        fast_drain.store(true, Ordering::Relaxed);

        // 8. Verify full 4 MiB PUT upload succeeded byte-for-byte with ZERO tunnel disconnects!
        let put_resp = put_task.await.unwrap();
        assert!(
            put_resp.starts_with("HTTP/1.1 200 OK") && put_resp.ends_with("UPLOAD_OK"),
            "4 MiB PUT upload failed: {put_resp}"
        );
        assert_eq!(put_bytes_received.load(Ordering::SeqCst), UPLOAD_BYTES);
        assert!(
            put_integrity_ok.load(Ordering::SeqCst),
            "4 MiB PUT payload bytes were corrupted"
        );
        assert_eq!(edge.active_tunnel_count(), 1);
        {
            let st = status.lock().unwrap().clone();
            assert!(st.connected, "tunnel must remain connected after 4 MiB upload");
            assert_eq!(
                st.reconnect_count, 0,
                "expected ZERO tunnel disconnects during 4 MiB upload, got: {st:?}"
            );
            assert!(
                st.last_error.is_empty(),
                "expected empty last_error, got: {}",
                st.last_error
            );
        }

        sup_stop.cancel();
        shutdown.cancel();
        let _ = tokio::time::timeout(Duration::from_secs(2), sup_handle).await;
    }

    #[tokio::test]
    async fn dos_pre_auth_oversized_frame_rejected_immediately_without_oom() {
        // 1. Direct handle_tunnel_io: 8 MiB length prefix with only 4 bytes sent -> immediate FrameTooLarge
        {
            let edge = RelayEdgeServer::new_standalone();
            let shutdown = CancellationToken::new();
            let (server_io, mut client_io) = tokio::io::duplex(1024);
            let edge_srv = edge.clone();
            let stop_srv = shutdown.clone();
            let srv_task = tokio::spawn(async move {
                edge_srv.handle_tunnel_io(server_io, false, stop_srv).await
            });

            let declared_len: u32 = 8 * 1024 * 1024;
            client_io
                .write_all(&declared_len.to_be_bytes())
                .await
                .unwrap();
            client_io.flush().await.unwrap();

            let res = tokio::time::timeout(Duration::from_millis(500), srv_task)
                .await
                .expect("oversized pre-auth length prefix must be rejected immediately")
                .unwrap();
            assert!(
                matches!(
                    res,
                    Err(MeshError::Proto(nas_proto::ProtoError::FrameTooLarge(n)))
                        if n == 8 * 1024 * 1024
                ),
                "expected FrameTooLarge(8 MiB), got: {res:?}"
            );
            drop(client_io);
        }

        // 2. Boundary check: MAX_AUTH_HELLO_FRAME_BYTES + 1 -> immediate FrameTooLarge
        {
            let edge = RelayEdgeServer::new_standalone();
            let shutdown = CancellationToken::new();
            let (server_io, mut client_io) = tokio::io::duplex(1024);
            let edge_srv = edge.clone();
            let stop_srv = shutdown.clone();
            let srv_task = tokio::spawn(async move {
                edge_srv.handle_tunnel_io(server_io, false, stop_srv).await
            });

            let too_big = (MAX_AUTH_HELLO_FRAME_BYTES + 1) as u32;
            client_io.write_all(&too_big.to_be_bytes()).await.unwrap();
            client_io.flush().await.unwrap();

            let res = tokio::time::timeout(Duration::from_millis(500), srv_task)
                .await
                .expect("16 KiB + 1 pre-auth frame must be rejected immediately")
                .unwrap();
            assert!(
                matches!(
                    res,
                    Err(MeshError::Proto(nas_proto::ProtoError::FrameTooLarge(n)))
                        if n == MAX_AUTH_HELLO_FRAME_BYTES + 1
                ),
                "expected FrameTooLarge(MAX_AUTH_HELLO_FRAME_BYTES + 1), got: {res:?}"
            );
            drop(client_io);
        }

        // 3. Real TCP serve(): sending only 4 bytes 0x00800000 closes the socket promptly without timeout
        {
            let edge = RelayEdgeServer::new_standalone();
            let shutdown = CancellationToken::new();
            let addr = edge
                .serve("127.0.0.1:0".parse().unwrap(), shutdown.clone())
                .await
                .unwrap();

            let mut sock = TcpStream::connect(addr).await.unwrap();
            sock.write_all(&0x0080_0000u32.to_be_bytes()).await.unwrap();
            sock.flush().await.unwrap();

            let mut buf = [0u8; 64];
            let read_res = tokio::time::timeout(Duration::from_millis(500), sock.read(&mut buf))
                .await
                .expect("server must close oversized pre-auth TCP socket promptly");
            assert!(
                matches!(read_res, Ok(0) | Err(_)),
                "expected socket close/EOF, got: {read_res:?}"
            );
            shutdown.cancel();
        }
    }

    #[tokio::test]
    async fn dos_incremental_frame_readers_handle_valid_truncated_and_oversized_without_upfront_alloc()
    {
        // 1. Valid multi-chunk frame > FRAME_READ_CHUNK_BYTES through WireFrameReader (with select! cancellation)
        {
            let payload: Vec<u8> = (0..(48 * 1024)).map(|i| (i % 251) as u8).collect();
            let frame = WireFrame::StreamDataBin {
                stream_id: 42,
                payload: payload.clone(),
            };
            let encoded = encode_wire_frame(&frame).unwrap();

            let (mut writer, reader_io) = tokio::io::duplex(4096);
            let write_task = tokio::spawn(async move {
                for chunk in encoded.chunks(777) {
                    writer.write_all(chunk).await.unwrap();
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            });

            let mut reader = WireFrameReader::new(reader_io);
            let mut ticker = tokio::time::interval(Duration::from_millis(2));
            let decoded = loop {
                tokio::select! {
                    _ = ticker.tick() => {}
                    res = reader.read_frame() => break res.unwrap(),
                }
            };
            write_task.await.unwrap();
            assert_eq!(
                decoded,
                WireFrame::StreamDataBin {
                    stream_id: 42,
                    payload
                }
            );
        }

        // 2. Truncated 8 MiB frame on WireFrameReader MUST NOT pre-allocate 8 MiB
        {
            let (mut writer, reader_io) = tokio::io::duplex(1024);
            writer
                .write_all(&(8 * 1024 * 1024u32).to_be_bytes())
                .await
                .unwrap();
            writer.write_all(b"0123456789").await.unwrap();
            drop(writer);

            let mut reader = WireFrameReader::new(reader_io);
            let err = reader.read_frame().await.unwrap_err();
            assert!(
                matches!(err, MeshError::Io(ref e) if e.kind() == std::io::ErrorKind::UnexpectedEof),
                "expected UnexpectedEof for truncated frame, got: {err:?}"
            );
            assert!(
                reader.body.capacity() <= FRAME_READ_CHUNK_BYTES,
                "WireFrameReader allocated {} bytes upfront for truncated 8 MiB header (limit {})",
                reader.body.capacity(),
                FRAME_READ_CHUNK_BYTES
            );
        }

        // 3. Oversized frame (> MAX_FRAME_BYTES) rejected immediately after 4 bytes on all readers
        {
            let oversized = (MAX_FRAME_BYTES + 1) as u32;
            let (mut w1, mut r1) = tokio::io::duplex(64);
            w1.write_all(&oversized.to_be_bytes()).await.unwrap();
            let err1 = tokio::time::timeout(Duration::from_millis(200), read_frame_half(&mut r1))
                .await
                .expect("read_frame_half timed out")
                .unwrap_err();
            assert!(matches!(
                err1,
                MeshError::Proto(nas_proto::ProtoError::FrameTooLarge(n)) if n == MAX_FRAME_BYTES + 1
            ));

            let (mut w2, mut r2) = tokio::io::duplex(64);
            w2.write_all(&oversized.to_be_bytes()).await.unwrap();
            let err2 =
                tokio::time::timeout(Duration::from_millis(200), read_wire_frame_half(&mut r2))
                    .await
                    .expect("read_wire_frame_half timed out")
                    .unwrap_err();
            assert!(matches!(
                err2,
                MeshError::Proto(nas_proto::ProtoError::FrameTooLarge(n)) if n == MAX_FRAME_BYTES + 1
            ));

            let (mut w3, r3) = tokio::io::duplex(64);
            w3.write_all(&oversized.to_be_bytes()).await.unwrap();
            let mut wr = WireFrameReader::new(r3);
            let err3 = tokio::time::timeout(Duration::from_millis(200), wr.read_frame())
                .await
                .expect("WireFrameReader timed out")
                .unwrap_err();
            assert!(matches!(
                err3,
                MeshError::Proto(nas_proto::ProtoError::FrameTooLarge(n)) if n == MAX_FRAME_BYTES + 1
            ));
        }

        // 4. Valid large ControlFrame (> 16 KiB) + truncated 8 MiB frame on read_frame_half & read_wire_frame_half
        {
            let big_b64 = "A".repeat(32 * 1024);
            let cf = ControlFrame::DataChunk {
                stream_id: 7,
                payload_b64: big_b64.clone(),
            };
            let encoded = encode_frame(&cf).unwrap();
            let (mut w, mut r) = tokio::io::duplex(64 * 1024);
            w.write_all(&encoded).await.unwrap();
            drop(w);
            let got = read_frame_half(&mut r).await.unwrap();
            assert_eq!(got, cf);

            let (mut wt, mut rt) = tokio::io::duplex(1024);
            wt.write_all(&(8 * 1024 * 1024u32).to_be_bytes())
                .await
                .unwrap();
            wt.write_all(b"short-body").await.unwrap();
            drop(wt);
            let err = read_wire_frame_half(&mut rt).await.unwrap_err();
            assert!(matches!(
                err,
                MeshError::Io(ref e) if e.kind() == std::io::ErrorKind::UnexpectedEof
            ));
        }
    }

    #[tokio::test]
    async fn dos_auth_hello_validation_timestamp_skew_mesh_device_and_capabilities() {
        let edge = RelayEdgeServer::new_standalone();
        let shutdown = CancellationToken::new();
        let addr = edge
            .serve("127.0.0.1:0".parse().unwrap(), shutdown.clone())
            .await
            .unwrap();
        let now = current_unix_secs();

        async fn send_hello_and_expect_denied(
            addr: SocketAddr,
            frame: &ControlFrame,
            expected_reason: &str,
        ) {
            let mut sock = TcpStream::connect(addr).await.unwrap();
            write_frame(&mut sock, frame).await.unwrap();
            let resp = tokio::time::timeout(Duration::from_secs(2), read_frame(&mut sock))
                .await
                .expect("expected AuthDenied promptly")
                .unwrap();
            assert_eq!(
                resp,
                ControlFrame::AuthDenied {
                    reason: expected_reason.to_string(),
                }
            );
        }

        let id = MeshIdentity::generate();

        // 1. Stale timestamp (> 300s in the past)
        let stale_past = id.sign_auth_hello(1, now.saturating_sub(301));
        send_hello_and_expect_denied(addr, &stale_past, "ERR_TIMESTAMP_SKEW").await;

        // 2. Future skewed timestamp (> 300s in the future)
        let skew_future = id.sign_auth_hello(1, now.saturating_add(301));
        send_hello_and_expect_denied(addr, &skew_future, "ERR_TIMESTAMP_SKEW").await;

        // 3. Extreme u64::MAX timestamp (must not overflow/panic)
        let skew_max = id.sign_auth_hello(1, u64::MAX);
        send_hello_and_expect_denied(addr, &skew_max, "ERR_TIMESTAMP_SKEW").await;

        // 4. Invalid mesh_id
        let mut bad_mesh = id.sign_auth_hello(1, now);
        if let ControlFrame::AuthHello {
            ref mut mesh_id, ..
        } = bad_mesh
        {
            *mesh_id = "not_a_valid_mesh_id!".to_string();
        }
        send_hello_and_expect_denied(addr, &bad_mesh, "ERR_INVALID_MESH_ID").await;

        // 5. Empty and oversized (> 128 bytes) device_id
        let mut empty_dev = id.sign_auth_hello(1, now);
        if let ControlFrame::AuthHello {
            ref mut device_id, ..
        } = empty_dev
        {
            *device_id = String::new();
        }
        send_hello_and_expect_denied(addr, &empty_dev, "ERR_INVALID_DEVICE_ID").await;

        let mut huge_dev = id.sign_auth_hello(1, now);
        if let ControlFrame::AuthHello {
            ref mut device_id, ..
        } = huge_dev
        {
            *device_id = "d".repeat(MAX_DEVICE_ID_BYTES + 1);
        }
        send_hello_and_expect_denied(addr, &huge_dev, "ERR_INVALID_DEVICE_ID").await;

        // 6. Excess capabilities (> 32)
        let too_many_caps = id.sign_auth_hello_with_caps(
            1,
            now,
            TUNNEL_PROTOCOL_VERSION,
            (0..33).map(|i| format!("cap_{i}")).collect(),
        );
        send_hello_and_expect_denied(addr, &too_many_caps, "ERR_TOO_MANY_CAPABILITIES").await;

        assert_eq!(edge.active_tunnel_count(), 0);
        shutdown.cancel();
    }

    #[tokio::test]
    async fn dos_max_tunnels_enforced_and_allows_existing_device_reconnect() {
        let edge = RelayEdgeServer::new_standalone();
        edge.set_max_tunnels(2);
        assert_eq!(edge.max_tunnels(), 2);

        let shutdown = CancellationToken::new();
        let addr = edge
            .serve("127.0.0.1:0".parse().unwrap(), shutdown.clone())
            .await
            .unwrap();

        let id1 = MeshIdentity::generate();
        let id2 = MeshIdentity::generate();
        let id3 = MeshIdentity::generate();

        let mut c1 = TunnelClient::connect(addr, &id1, 1).await.unwrap();
        let c2 = TunnelClient::connect(addr, &id2, 1).await.unwrap();
        assert_eq!(edge.active_tunnel_count(), 2);

        // 3rd distinct device MUST be rejected with ERR_SERVER_FULL
        let c3_res = TunnelClient::connect(addr, &id3, 1).await;
        assert!(
            matches!(c3_res, Err(MeshError::AuthDenied(ref r)) if r == "ERR_SERVER_FULL"),
            "expected ERR_SERVER_FULL for 3rd distinct tunnel, got: {:?}",
            c3_res.err()
        );
        assert_eq!(edge.active_tunnel_count(), 2);

        // Reconnecting existing device_id (id1) while at max_tunnels MUST succeed and replace old session
        let c1_reconnected = TunnelClient::connect(addr, &id1, 1)
            .await
            .expect("existing device_id reconnect must be allowed when server is at max_tunnels");
        let replaced_notice = tokio::time::timeout(Duration::from_secs(1), c1.recv_frame())
            .await
            .expect("old session should receive ERR_SESSION_REPLACED")
            .unwrap();
        assert_eq!(
            replaced_notice,
            ControlFrame::AuthDenied {
                reason: "ERR_SESSION_REPLACED".to_string()
            }
        );
        assert_eq!(edge.active_tunnel_count(), 2);

        // Dropping c2 frees a slot so id3 can now connect
        drop(c2);
        let mut freed = false;
        for _ in 0..40 {
            if edge.active_tunnel_count() == 1 {
                freed = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(freed, "dropping c2 did not free active tunnel slot");

        let c3 = TunnelClient::connect(addr, &id3, 1).await.unwrap();
        assert_eq!(edge.active_tunnel_count(), 2);

        drop(c1);
        drop(c1_reconnected);
        drop(c3);
        shutdown.cancel();
    }

    #[tokio::test]
    async fn dos_strict_known_mesh_and_bounded_metadata_tracking() {
        // 1. Coordinated server unconditionally rejects unknown meshes with zero map pollution,
        //    while accepting seeded meshes (including 0-byte quota for WebRTC P2P signaling).
        {
            let edge = RelayEdgeServer::new();

            let shutdown = CancellationToken::new();
            let addr = edge
                .serve("127.0.0.1:0".parse().unwrap(), shutdown.clone())
                .await
                .unwrap();

            let unknown_id = MeshIdentity::generate();
            let known_id = MeshIdentity::generate();
            let zero_quota_id = MeshIdentity::generate();
            edge.seed_quota(&known_id.mesh_id, 50_000);
            edge.seed_quota(&zero_quota_id.mesh_id, 0);

            let res_unknown = TunnelClient::connect(addr, &unknown_id, 1).await;
            assert!(
                matches!(res_unknown, Err(MeshError::AuthDenied(ref r)) if r == "ERR_UNKNOWN_MESH"),
                "expected ERR_UNKNOWN_MESH for unsynced mesh, got: {:?}",
                res_unknown.err()
            );

            // Unknown mesh must NOT have polluted internal quota, speed_caps, or canonical_mesh_ids maps
            {
                let st = edge.inner.lock().unwrap();
                let unknown_label = normalize_mesh_key(&unknown_id.mesh_id);
                assert!(!st.quotas.contains_key(&unknown_label));
                assert!(!st.canonical_mesh_ids.contains_key(&unknown_label));
                assert!(!st.speed_caps.contains_key(&unknown_label));
            }

            let known_client = TunnelClient::connect(addr, &known_id, 1)
                .await
                .expect("synced known mesh must be accepted");
            assert_eq!(known_client.remaining_bytes, 50_000);

            let zero_client = TunnelClient::connect(addr, &zero_quota_id, 1)
                .await
                .expect("seeded 0-byte quota mesh must be accepted for P2P signaling");
            assert_eq!(zero_client.remaining_bytes, 0);

            drop(known_client);
            drop(zero_client);
            shutdown.cancel();
        }

        // 2. max_tracked_quotas continues to bound speed_caps and canonical_mesh_ids
        {
            let edge = RelayEdgeServer::new();
            edge.set_max_tracked_quotas_for_test(2);

            let m1 = MeshIdentity::generate();
            let m2 = MeshIdentity::generate();
            let m3 = MeshIdentity::generate();

            edge.seed_quota_with_cap(&m1.mesh_id, 10_000, 10);
            edge.seed_quota_with_cap(&m2.mesh_id, 20_000, 20);
            edge.seed_quota_with_cap(&m3.mesh_id, 30_000, 30);

            {
                let st = edge.inner.lock().unwrap();
                assert_eq!(st.speed_caps.len(), 2);
                assert_eq!(st.canonical_mesh_ids.len(), 2);
            }
            assert_eq!(edge.speed_cap_mbps(&m1.mesh_id), 10);
            assert_eq!(edge.speed_cap_mbps(&m2.mesh_id), 20);
            assert_eq!(edge.speed_cap_mbps(&m3.mesh_id), 0);

            // Updating an already-tracked mesh's speed cap still works at capacity
            edge.set_speed_cap(&m1.mesh_id, 50);
            assert_eq!(edge.speed_cap_mbps(&m1.mesh_id), 50);
            assert_eq!(edge.inner.lock().unwrap().speed_caps.len(), 2);
        }

        // 3. Standalone mode still accepts any unseeded mesh with unlimited quota
        {
            let edge = RelayEdgeServer::new_standalone();
            let shutdown = CancellationToken::new();
            let addr = edge
                .serve("127.0.0.1:0".parse().unwrap(), shutdown.clone())
                .await
                .unwrap();

            let id = MeshIdentity::generate();
            let client = TunnelClient::connect(addr, &id, 1)
                .await
                .expect("standalone server must accept any unseeded mesh");
            assert_eq!(client.remaining_bytes, u64::MAX);
            drop(client);
            shutdown.cancel();
        }
    }

    #[tokio::test]
    async fn dos_http_ingress_bounds_per_tunnel_streams_and_global_concurrency() {
        // 1. Per-tunnel stream cap: 2 active streams allowed, 3rd gets immediate 503 with ZERO billing
        {
            let edge = RelayEdgeServer::new();
            edge.set_max_streams_per_tunnel(2);
            assert_eq!(edge.max_streams_per_tunnel(), 2);

            let id = MeshIdentity::generate();
            let mesh_label = mesh_dns_label(&id.mesh_id);
            let initial_quota = 1_000_000u64;
            edge.seed_quota(&id.mesh_id, initial_quota);

            let shutdown = CancellationToken::new();
            let tunnel_addr = edge
                .serve("127.0.0.1:0".parse().unwrap(), shutdown.clone())
                .await
                .unwrap();
            let ingress_addr = edge
                .serve_http_ingress("127.0.0.1:0".parse().unwrap(), true, shutdown.clone())
                .await
                .unwrap();

            let client = TunnelClient::connect(tunnel_addr, &id, 1).await.unwrap();
            let mut tunnel_io = client.into_stream();
            let host = format!("{mesh_label}.go.nasdroid.link");

            let open_ingress_req = |path: &'static str, host: String| {
                tokio::spawn(async move {
                    let mut s = TcpStream::connect(ingress_addr).await.unwrap();
                    let req = format!(
                        "GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
                    );
                    s.write_all(req.as_bytes()).await.unwrap();
                    let mut resp = Vec::new();
                    let _ = tokio::time::timeout(Duration::from_secs(3), s.read_to_end(&mut resp))
                        .await;
                    String::from_utf8_lossy(&resp).to_string()
                })
            };

            let req1 = open_ingress_req("/stream-1", host.clone());
            let req2 = open_ingress_req("/stream-2", host.clone());

            // Wait until both StreamOpen + initial request data frames have arrived on the tunnel
            let mut opened_streams = Vec::new();
            let mut data_frames = 0usize;
            while opened_streams.len() < 2 || data_frames < 2 {
                let frame =
                    tokio::time::timeout(Duration::from_secs(2), read_wire_frame_half(&mut tunnel_io))
                        .await
                        .expect("expected StreamOpen/StreamData on tunnel")
                        .unwrap();
                match frame {
                    WireFrame::Control(ControlFrame::StreamOpen { stream_id, .. }) => {
                        opened_streams.push(stream_id);
                    }
                    WireFrame::StreamDataBin { .. }
                    | WireFrame::Control(ControlFrame::StreamData { .. }) => {
                        data_frames += 1;
                    }
                    _ => {}
                }
            }
            assert_eq!(opened_streams.len(), 2);

            let metered_before = edge.bytes_metered(&id.mesh_id);
            let rem_before = edge.remaining_quota(&id.mesh_id);
            assert!(metered_before > 0);

            // 3rd concurrent request MUST immediately get 503 WITHOUT billing bytes or opening a stream
            let resp3 = raw_http_get(ingress_addr, &host, "/stream-3", "").await;
            assert!(
                resp3.starts_with("HTTP/1.1 503 Service Unavailable"),
                "expected 503 on 3rd concurrent stream, got: {resp3}"
            );
            assert!(
                resp3.contains("Too many concurrent streams for target device."),
                "unexpected 503 body: {resp3}"
            );
            assert_eq!(
                edge.bytes_metered(&id.mesh_id),
                metered_before,
                "rejected 3rd stream must NOT bill any bytes"
            );
            assert_eq!(
                edge.remaining_quota(&id.mesh_id),
                rem_before,
                "rejected 3rd stream must NOT deduct quota"
            );

            // Confirm tunnel received NO 3rd StreamOpen (Ping->Pong arrives with zero StreamOpen)
            write_wire_frame_half(
                &mut tunnel_io,
                &WireFrame::Control(ControlFrame::Ping { nonce: 901 }),
            )
            .await
            .unwrap();
            let next_frame =
                tokio::time::timeout(Duration::from_secs(1), read_wire_frame_half(&mut tunnel_io))
                    .await
                    .expect("expected Pong")
                    .unwrap();
            assert_eq!(
                next_frame,
                WireFrame::Control(ControlFrame::Pong { nonce: 901 })
            );

            // Complete stream 1 so a slot is freed, then verify a new request succeeds
            let sid1 = opened_streams[0];
            let sid2 = opened_streams[1];
            write_wire_frame_half(
                &mut tunnel_io,
                &WireFrame::StreamDataBin {
                    stream_id: sid1,
                    payload: b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK"
                        .to_vec(),
                },
            )
            .await
            .unwrap();
            write_wire_frame_half(
                &mut tunnel_io,
                &WireFrame::Control(ControlFrame::StreamClose { stream_id: sid1 }),
            )
            .await
            .unwrap();
            let r1 = req1.await.unwrap();
            assert!(r1.starts_with("HTTP/1.1 200 OK"), "stream 1 failed: {r1}");

            // Complete stream 2 cleanly as well
            write_wire_frame_half(
                &mut tunnel_io,
                &WireFrame::StreamDataBin {
                    stream_id: sid2,
                    payload: b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK"
                        .to_vec(),
                },
            )
            .await
            .unwrap();
            write_wire_frame_half(
                &mut tunnel_io,
                &WireFrame::Control(ControlFrame::StreamClose { stream_id: sid2 }),
            )
            .await
            .unwrap();
            let r2 = req2.await.unwrap();
            assert!(r2.starts_with("HTTP/1.1 200 OK"), "stream 2 failed: {r2}");

            drop(tunnel_io);
            shutdown.cancel();
        }

        // 2. Global HTTP ingress concurrency semaphore returns 503 when saturated
        {
            let edge = RelayEdgeServer::new_standalone();
            edge.set_max_http_ingress_conns_for_test(2);
            let shutdown = CancellationToken::new();
            let ingress_addr = edge
                .serve_http_ingress("127.0.0.1:0".parse().unwrap(), false, shutdown.clone())
                .await
                .unwrap();

            // Hold 2 connections open (sending incomplete headers so they occupy both permits)
            let mut h1 = TcpStream::connect(ingress_addr).await.unwrap();
            let mut h2 = TcpStream::connect(ingress_addr).await.unwrap();
            h1.write_all(b"GET /slow1 HTTP/1.1\r\n").await.unwrap();
            h2.write_all(b"GET /slow2 HTTP/1.1\r\n").await.unwrap();
            // Give accept loop a brief moment to acquire both permits
            tokio::time::sleep(Duration::from_millis(50)).await;

            // 3rd connection must immediately receive 503 Service Unavailable
            let mut h3 = TcpStream::connect(ingress_addr).await.unwrap();
            let mut resp = Vec::new();
            tokio::time::timeout(Duration::from_secs(2), h3.read_to_end(&mut resp))
                .await
                .expect("saturated HTTP ingress must send 503 and close promptly")
                .unwrap();
            let resp_str = String::from_utf8_lossy(&resp);
            assert!(
                resp_str.starts_with("HTTP/1.1 503 Service Unavailable"),
                "expected 503 when global HTTP ingress semaphore is saturated, got: {resp_str}"
            );

            drop(h1);
            drop(h2);
            shutdown.cancel();
        }
    }

    #[tokio::test]
    async fn dos_per_ip_handshake_rate_limiter_enforced_and_bounded() {
        // 1. Direct unit test of PerIpHandshakeLimiter: O(1) lazy expiry, IPv4-mapped normalization, bounded map
        {
            let mut limiter = PerIpHandshakeLimiter::new(2, Duration::from_secs(10), 5);
            let t0 = std::time::Instant::now();
            let ip1: IpAddr = "203.0.113.10".parse().unwrap();
            let ip1_mapped: IpAddr = "::ffff:203.0.113.10".parse().unwrap();

            assert!(limiter.check_and_record(ip1, t0));
            assert!(limiter.check_and_record(ip1_mapped, t0));
            assert!(
                !limiter.check_and_record(ip1, t0),
                "3rd attempt within window must be rejected"
            );
            assert_eq!(limiter.entries.len(), 1);

            // Lazy expiry once window elapses
            let t1 = t0 + Duration::from_secs(11);
            assert!(limiter.check_and_record(ip1, t1));
            assert!(limiter.check_and_record(ip1, t1));
            assert!(!limiter.check_and_record(ip1, t1));

            // Fill remaining slots up to max_tracked_ips = 5, then flood with extra distinct IPs
            for octet in 1..=20u8 {
                let ip: IpAddr = format!("198.51.100.{octet}").parse().unwrap();
                let allowed = limiter.check_and_record(ip, t1);
                if octet <= 4 {
                    assert!(allowed, "slot {octet} within max_tracked_ips should succeed");
                } else {
                    assert!(
                        !allowed,
                        "distinct IP {octet} above max_tracked_ips cap must be rejected"
                    );
                }
            }
            assert_eq!(limiter.entries.len(), 5, "map must stay strictly bounded");

            // After window + prune interval, throttled prune reclaims expired entries
            let t2 = t1 + Duration::from_secs(12);
            let fresh_ip: IpAddr = "192.0.2.99".parse().unwrap();
            assert!(
                limiter.check_and_record(fresh_ip, t2),
                "throttled prune should reclaim expired entries and allow fresh IP"
            );
            assert_eq!(limiter.entries.len(), 1);
        }

        // 2. End-to-end enforcement in RelayEdgeServer::serve()
        {
            let edge = RelayEdgeServer::new_standalone();
            edge.set_per_ip_handshake_limit(3, Duration::from_secs(60));
            let shutdown = CancellationToken::new();
            let addr = edge
                .serve("127.0.0.1:0".parse().unwrap(), shutdown.clone())
                .await
                .unwrap();

            let mut clients = Vec::new();
            for _ in 0..3 {
                let id = MeshIdentity::generate();
                let c = TunnelClient::connect(addr, &id, 1)
                    .await
                    .expect("connections within per-IP handshake limit must succeed");
                clients.push(c);
            }
            assert_eq!(edge.active_tunnel_count(), 3);

            // 4th connection from 127.0.0.1 must be immediately rejected by the rate limiter
            let id4 = MeshIdentity::generate();
            let res4 =
                tokio::time::timeout(Duration::from_secs(2), TunnelClient::connect(addr, &id4, 1))
                    .await
                    .expect("rate-limited connection must fail promptly");
            assert!(
                res4.is_err(),
                "4th connection exceeding per-IP handshake limit must be rejected"
            );
            assert_eq!(edge.active_tunnel_count(), 3);

            drop(clients);
            shutdown.cancel();
        }

        // 3. Global serve() connection semaphore drops excess sockets immediately when saturated
        {
            let edge = RelayEdgeServer::new_standalone();
            edge.set_max_tunnel_conns_for_test(2);
            let shutdown = CancellationToken::new();
            let addr = edge
                .serve("127.0.0.1:0".parse().unwrap(), shutdown.clone())
                .await
                .unwrap();

            let id1 = MeshIdentity::generate();
            let id2 = MeshIdentity::generate();
            let id3 = MeshIdentity::generate();
            let c1 = TunnelClient::connect(addr, &id1, 1).await.unwrap();
            let c2 = TunnelClient::connect(addr, &id2, 1).await.unwrap();
            assert_eq!(edge.active_tunnel_count(), 2);

            let res3 =
                tokio::time::timeout(Duration::from_secs(2), TunnelClient::connect(addr, &id3, 1))
                    .await
                    .expect("saturated serve() connection semaphore must reject promptly");
            assert!(
                res3.is_err(),
                "3rd socket exceeding serve() connection semaphore must be dropped"
            );

            drop(c1);
            drop(c2);
            shutdown.cancel();
        }
    }

    #[tokio::test]
    async fn security_relay_rejects_mismatched_mesh_or_device_pubkey_and_prevents_routing_hijack() {
        let edge = RelayEdgeServer::new();
        let victim = MeshIdentity::generate();
        let attacker = MeshIdentity::generate();
        edge.seed_quota(&victim.mesh_id, 500_000);
        edge.seed_quota(&attacker.mesh_id, 500_000);

        let shutdown = CancellationToken::new();
        let tunnel_addr = edge
            .serve("127.0.0.1:0".parse().unwrap(), shutdown.clone())
            .await
            .unwrap();
        let http_addr = edge
            .serve_http_ingress("127.0.0.1:0".parse().unwrap(), true, shutdown.clone())
            .await
            .unwrap();

        // Start a tiny local HTTP responder behind the victim's reverse tunnel so we can verify
        // real HTTP ingress routing remains pinned to the victim.
        let local_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let local_port = local_listener.local_addr().unwrap().port();
        let local_stop = shutdown.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = local_stop.cancelled() => break,
                    accepted = local_listener.accept() => {
                        let Ok((mut s, _)) = accepted else { break; };
                        tokio::spawn(async move {
                            let mut buf = [0u8; 2048];
                            let _ = s.read(&mut buf).await;
                            let body = b"VICTIM_REAL_NAS";
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                body.len()
                            );
                            let _ = s.write_all(resp.as_bytes()).await;
                            let _ = s.write_all(body).await;
                            let _ = s.shutdown().await;
                        });
                    }
                }
            }
        });

        let status = Arc::new(Mutex::new(TunnelRuntimeStatus::default()));
        let _sup = spawn_reverse_tunnel(
            tunnel_addr.to_string(),
            local_port,
            victim.clone(),
            true,
            shutdown.clone(),
            status.clone(),
        );
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if status.lock().unwrap().connected {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        })
        .await
        .expect("victim reverse tunnel did not connect");
        assert_eq!(edge.active_tunnel_count(), 1);

        // 1. Attacker signs a valid AuthHello with attacker's keypair + attacker's device_id,
        //    but claims victim's mesh_id -> MUST be rejected with ERR_MESH_OWNERSHIP_MISMATCH!
        let mut spoofed_mesh = attacker.clone();
        spoofed_mesh.mesh_id = victim.mesh_id.clone();
        let res_mesh = TunnelClient::connect(tunnel_addr, &spoofed_mesh, 1).await;
        assert!(
            matches!(res_mesh, Err(MeshError::AuthDenied(ref r)) if r == "ERR_MESH_OWNERSHIP_MISMATCH"),
            "expected AuthDenied(ERR_MESH_OWNERSHIP_MISMATCH), got: {:?}",
            res_mesh.err()
        );

        // 2. Attacker signs a valid AuthHello with attacker's keypair, claiming victim's device_id
        //    (and victim's mesh_id) -> MUST be rejected with ERR_BAD_SIG!
        let mut spoofed_dev = attacker.clone();
        spoofed_dev.device_id = victim.device_id.clone();
        spoofed_dev.mesh_id = victim.mesh_id.clone();
        let res_dev = TunnelClient::connect(tunnel_addr, &spoofed_dev, 1).await;
        assert!(
            matches!(res_dev, Err(MeshError::AuthDenied(ref r)) if r == "ERR_BAD_SIG"),
            "expected AuthDenied(ERR_BAD_SIG), got: {:?}",
            res_dev.err()
        );

        // 3. Attacker signs a valid AuthHello with attacker's keypair + attacker's mesh_id,
        //    but spoofed device_id -> MUST also be rejected with ERR_BAD_SIG!
        let mut spoofed_dev_only = attacker.clone();
        spoofed_dev_only.device_id = victim.device_id.clone();
        let res_dev_only = TunnelClient::connect(tunnel_addr, &spoofed_dev_only, 1).await;
        assert!(
            matches!(res_dev_only, Err(MeshError::AuthDenied(ref r)) if r == "ERR_BAD_SIG"),
            "expected AuthDenied(ERR_BAD_SIG) for mismatched device_id, got: {:?}",
            res_dev_only.err()
        );

        // 4. Victim's tunnel and `mesh-<victim>` HTTP routing remain completely intact (not hijacked)
        assert_eq!(edge.active_tunnel_count(), 1);
        let victim_host = format!("{}.go.nasdroid.link", mesh_dns_label(&victim.mesh_id));
        let mut http_client = TcpStream::connect(http_addr).await.unwrap();
        let req = format!("GET / HTTP/1.1\r\nHost: {victim_host}\r\nConnection: close\r\n\r\n");
        http_client.write_all(req.as_bytes()).await.unwrap();
        let mut raw_resp = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), http_client.read_to_end(&mut raw_resp))
            .await
            .expect("HTTP response through victim tunnel timed out")
            .unwrap();
        let resp_str = String::from_utf8_lossy(&raw_resp);
        assert!(
            resp_str.starts_with("HTTP/1.1 200") && resp_str.contains("VICTIM_REAL_NAS"),
            "victim routing should remain intact after hijack attempts: {resp_str}"
        );

        shutdown.cancel();
    }

    #[test]
    fn resolve_ingress_client_ip_rejects_spoofing_from_public_peer() {
        let raw = concat!(
            "GET / HTTP/1.1\r\n",
            "Host: test.go.nasdroid.link\r\n",
            "CF-Connecting-IP: 1.2.3.4\r\n",
            "X-Real-IP: 10.0.0.1\r\n",
            "X-Forwarded-For: 127.0.0.1, 10.0.0.2\r\n",
            "Forwarded: for=\"[2001:db8::9]:8443\"\r\n\r\n"
        )
        .as_bytes();

        // Direct public TCP peer MUST NOT spoof any forwarded IP even with trust_cf=true
        let public_peer: SocketAddr = "198.51.100.9:5555".parse().unwrap();
        assert_eq!(
            resolve_ingress_client_ip(raw, public_peer, true),
            "198.51.100.9".parse::<IpAddr>().unwrap()
        );
        let mapped_public: SocketAddr = "[::ffff:198.51.100.9]:5555".parse().unwrap();
        assert_eq!(
            resolve_ingress_client_ip(raw, mapped_public, false),
            "198.51.100.9".parse::<IpAddr>().unwrap()
        );

        // Trusted private/loopback proxy (including ::ffff:10.0.0.2): trust_cf=false skips CF-Connecting-IP
        let mapped_proxy: SocketAddr = "[::ffff:10.0.0.2]:5555".parse().unwrap();
        assert_eq!(
            resolve_ingress_client_ip(raw, mapped_proxy, false),
            "10.0.0.1".parse::<IpAddr>().unwrap()
        );
        assert_eq!(
            resolve_ingress_client_ip(raw, mapped_proxy, true),
            "1.2.3.4".parse::<IpAddr>().unwrap()
        );

        // Forwarded RFC 7239 fallback when higher headers absent
        let fwd_only = b"GET / HTTP/1.1\r\nHost: x\r\nForwarded: proto=https;for=\"[2001:db8::9]:8443\"\r\n\r\n";
        assert_eq!(
            resolve_ingress_client_ip(fwd_only, mapped_proxy, false),
            "2001:db8::9".parse::<IpAddr>().unwrap()
        );
    }

    #[tokio::test]
    async fn relay_http_ingress_preserves_client_ip_and_strips_spoofed_headers_end_to_end() {
        let local_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let local_port = local_listener.local_addr().unwrap().port();
        let shutdown = CancellationToken::new();
        let local_stop = shutdown.child_token();

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = local_stop.cancelled() => break,
                    accepted = local_listener.accept() => {
                        let Ok((mut sock, _)) = accepted else { break; };
                        tokio::spawn(async move {
                            let mut buf = Vec::new();
                            let mut tmp = [0u8; 2048];
                            while let Ok(n) = sock.read(&mut tmp).await {
                                if n == 0 {
                                    break;
                                }
                                buf.extend_from_slice(&tmp[..n]);
                                if find_header_end(&buf).is_some() {
                                    break;
                                }
                            }
                            let head_str = String::from_utf8_lossy(&buf).into_owned();
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                head_str.len(),
                                head_str
                            );
                            let _ = sock.write_all(resp.as_bytes()).await;
                            let _ = sock.shutdown().await;
                        });
                    }
                }
            }
        });

        let edge = RelayEdgeServer::new_standalone();
        let tunnel_addr = edge
            .serve("127.0.0.1:0".parse().unwrap(), shutdown.clone())
            .await
            .unwrap();
        let http_addr = edge
            .serve_http_ingress("127.0.0.1:0".parse().unwrap(), true, shutdown.clone())
            .await
            .unwrap();

        let id = MeshIdentity::generate();
        let status = Arc::new(Mutex::new(TunnelRuntimeStatus::default()));
        let _sup = spawn_reverse_tunnel(
            tunnel_addr.to_string(),
            local_port,
            id.clone(),
            true,
            shutdown.clone(),
            status.clone(),
        );
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if status.lock().unwrap().connected {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        })
        .await
        .expect("tunnel connected");

        let host = format!("{}.go.nasdroid.link", mesh_dns_label(&id.mesh_id));
        async fn send_ingress(http_addr: SocketAddr, req: &str) -> String {
            let mut s = TcpStream::connect(http_addr).await.unwrap();
            s.write_all(req.as_bytes()).await.unwrap();
            let mut raw = Vec::new();
            tokio::time::timeout(Duration::from_secs(3), s.read_to_end(&mut raw))
                .await
                .unwrap()
                .unwrap();
            let text = String::from_utf8_lossy(&raw).into_owned();
            text.split_once("\r\n\r\n").unwrap().1.to_ascii_lowercase()
        }

        // 1. Proxied request with trust_cf=false: ignores spoofed CF-Connecting-IP, preserves X-Real-IP
        let echoed1 = send_ingress(
            http_addr,
            &format!(
                "GET /api/status HTTP/1.1\r\nHost: {host}\r\nCF-Connecting-IP: 1.2.3.4\r\nX-Real-IP: 198.51.100.42\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(echoed1.contains("x-forwarded-for: 198.51.100.42\r\n"), "{echoed1}");
        assert!(echoed1.contains("x-real-ip: 198.51.100.42\r\n"), "{echoed1}");
        assert!(echoed1.contains("x-nasdroid-tunnel: 1\r\n"), "{echoed1}");
        assert!(echoed1.contains("x-nasdroid-relay: official\r\n"), "{echoed1}");
        assert!(!echoed1.contains("cf-connecting-ip"), "{echoed1}");

        // 2. Opt-in trust_cf=true: trusts CF-Connecting-IP over X-Real-IP
        edge.set_trust_cf_header(true);
        let echoed2 = send_ingress(
            http_addr,
            &format!(
                "GET /api/status HTTP/1.1\r\nHost: {host}\r\nCF-Connecting-IP: 203.0.113.88\r\nX-Real-IP: 198.51.100.42\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(echoed2.contains("x-forwarded-for: 203.0.113.88\r\n"), "{echoed2}");
        assert!(echoed2.contains("x-real-ip: 203.0.113.88\r\n"), "{echoed2}");

        // 3. Direct HTTP ingress without forwarded headers falls back to peer socket IP (127.0.0.1)
        let echoed3 = send_ingress(
            http_addr,
            &format!("GET /api/status HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"),
        )
        .await;
        assert!(echoed3.contains("x-forwarded-for: 127.0.0.1\r\n"), "{echoed3}");
        assert!(echoed3.contains("x-real-ip: 127.0.0.1\r\n"), "{echoed3}");

        shutdown.cancel();
    }

    #[tokio::test]
    async fn offline_and_banned_ingress_serves_restrained_html_to_browsers_and_plaintext_to_clients() {
        let shutdown = CancellationToken::new();
        let edge = RelayEdgeServer::new();
        let official_addr = edge
            .serve_http_ingress("127.0.0.1:0".parse().unwrap(), true, shutdown.clone())
            .await
            .unwrap();

        async fn raw_send(addr: SocketAddr, req: &str) -> String {
            let mut s = TcpStream::connect(addr).await.unwrap();
            s.write_all(req.as_bytes()).await.unwrap();
            let mut raw = Vec::new();
            tokio::time::timeout(Duration::from_secs(3), s.read_to_end(&mut raw))
                .await
                .unwrap()
                .unwrap();
            String::from_utf8_lossy(&raw).into_owned()
        }

        // 1. Browser GET / (zh-CN) on offline mesh-* -> 502 restrained Chinese product page + CSP + noindex
        let zh_resp = raw_send(
            official_addr,
            "GET / HTTP/1.1\r\nHost: mesh-32511970c67e9b99.go.nasdroid.link\r\nAccept: text/html,application/xhtml+xml;q=0.9,*/*;q=0.8\r\nAccept-Language: zh-CN,zh;q=0.9,en;q=0.8\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(zh_resp.starts_with("HTTP/1.1 502 Bad Gateway\r\n"), "{zh_resp}");
        assert!(zh_resp.contains("Content-Type: text/html; charset=utf-8\r\n"));
        assert!(zh_resp.contains("X-Robots-Tag: noindex, nofollow\r\n"));
        assert!(zh_resp.contains(
            "Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'\r\n"
        ));
        assert!(zh_resp.contains("设备当前未在线"));
        assert!(zh_resp.contains(
            r#"<span class="host-id">mesh-32511970c67e9b99</span><span class="host-dom">.go.nasdroid.link</span>"#
        ));
        assert!(zh_resp.contains(r#"viewBox="0 0 86.02 15.40""#));
        assert!(zh_resp.contains("https://nasdroid.com"));

        // 1b. Service Worker-forwarded reload (Chromium resets Sec-Fetch-Dest to `empty`
        //     while keeping Sec-Fetch-Mode: navigate and Accept: text/html) still gets HTML.
        let sw_reload_resp = raw_send(
            official_addr,
            "GET / HTTP/1.1\r\nHost: mesh-32511970c67e9b99.go.nasdroid.link\r\nAccept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\nAccept-Language: en-US,en;q=0.9\r\nSec-Fetch-Dest: empty\r\nSec-Fetch-Mode: navigate\r\nSec-Fetch-Site: same-origin\r\nCache-Control: max-age=0\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(sw_reload_resp.starts_with("HTTP/1.1 502 Bad Gateway\r\n"));
        assert!(sw_reload_resp.contains("Content-Type: text/html; charset=utf-8\r\n"));
        assert!(sw_reload_resp.contains("Vary: Accept, Accept-Language, Sec-Fetch-Dest, Sec-Fetch-Mode\r\n"));
        assert!(sw_reload_resp.contains("Device is offline"));
        assert!(!sw_reload_resp.contains("No active reverse tunnel for requested host."));

        // 2. Browser HEAD / -> 502 with HTML headers, non-zero Content-Length, and empty body
        let head_resp = raw_send(
            official_addr,
            "HEAD / HTTP/1.1\r\nHost: mesh-32511970c67e9b99.go.nasdroid.link\r\nAccept: text/html\r\nAccept-Language: en-US,en;q=0.9\r\nConnection: close\r\n\r\n",
        )
        .await;
        let (head_hdrs, head_body) = head_resp.split_once("\r\n\r\n").unwrap();
        assert!(head_hdrs.starts_with("HTTP/1.1 502 Bad Gateway\r\n"));
        assert!(head_hdrs.contains("Content-Type: text/html; charset=utf-8"));
        assert!(head_body.is_empty(), "HEAD response must have empty body");

        // 3. Non-browser CLI (Accept: */*) and API/WebDAV paths stay text/plain
        let cli_resp = raw_send(
            official_addr,
            "GET / HTTP/1.1\r\nHost: mesh-32511970c67e9b99.go.nasdroid.link\r\nAccept: */*\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(cli_resp.starts_with("HTTP/1.1 502 Bad Gateway\r\n"));
        assert!(cli_resp.contains("Content-Type: text/plain; charset=utf-8\r\n"));
        assert!(cli_resp.contains("No active reverse tunnel for requested host."));

        let api_resp = raw_send(
            official_addr,
            "GET /api/status HTTP/1.1\r\nHost: mesh-32511970c67e9b99.go.nasdroid.link\r\nAccept: text/html\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(api_resp.contains("Content-Type: text/plain; charset=utf-8\r\n"));

        // 4. Malicious Host header never reflects script tags
        let xss_resp = raw_send(
            official_addr,
            "GET / HTTP/1.1\r\nHost: <script>alert(1)</script>.go.nasdroid.link\r\nAccept: text/html\r\nAccept-Language: en\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(xss_resp.starts_with("HTTP/1.1 502 Bad Gateway\r\n"));
        assert!(!xss_resp.contains("<script"));
        assert!(xss_resp.contains("Device is offline"));

        // 5. Banned mesh returns 403 HTML to browser and 403 text/plain to non-browser
        edge.ban_mesh("mesh_32511970c67e9b99", "policy");
        let banned_html = raw_send(
            official_addr,
            "GET / HTTP/1.1\r\nHost: mesh-32511970c67e9b99.go.nasdroid.link\r\nAccept: text/html\r\nAccept-Language: en\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(banned_html.starts_with("HTTP/1.1 403 Forbidden\r\n"));
        assert!(banned_html.contains("Content-Type: text/html; charset=utf-8\r\n"));
        assert!(banned_html.contains("This address is unavailable"));

        // 6. Self-hosted relay omits nasdroid.com by default, and supports custom/hidden portal URL
        let self_edge = RelayEdgeServer::new_standalone();
        let self_addr = self_edge
            .serve_http_ingress("127.0.0.1:0".parse().unwrap(), false, shutdown.clone())
            .await
            .unwrap();
        let self_default = raw_send(
            self_addr,
            "GET / HTTP/1.1\r\nHost: nas.example.com\r\nAccept: text/html\r\nAccept-Language: en\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(self_default.starts_with("HTTP/1.1 502 Bad Gateway\r\n"));
        assert!(!self_default.contains("nasdroid.com"));

        self_edge.set_portal_url(Some("https://home.example.com".to_string()));
        let self_custom = raw_send(
            self_addr,
            "GET / HTTP/1.1\r\nHost: nas.example.com\r\nAccept: text/html\r\nAccept-Language: en\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(self_custom.contains("https://home.example.com"));

        edge.set_portal_url(None);
        let official_hidden = raw_send(
            official_addr,
            "GET / HTTP/1.1\r\nHost: mesh-deadbeef00000001.go.nasdroid.link\r\nAccept: text/html\r\nAccept-Language: en\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(!official_hidden.contains("nasdroid.com"));

        shutdown.cancel();
    }

    #[tokio::test]
    async fn active_tunnel_zero_byte_disconnect_returns_offline_status_page() {
        let shutdown = CancellationToken::new();
        let edge = RelayEdgeServer::new();
        let id = MeshIdentity::generate();
        let mesh_label = mesh_dns_label(&id.mesh_id);
        let host = format!("{mesh_label}.go.nasdroid.link");
        edge.seed_quota(&id.mesh_id, 10 * 1024 * 1024);

        let tunnel_addr = edge
            .serve("127.0.0.1:0".parse().unwrap(), shutdown.clone())
            .await
            .unwrap();
        let ingress_addr = edge
            .serve_http_ingress("127.0.0.1:0".parse().unwrap(), true, shutdown.clone())
            .await
            .unwrap();

        let client = TunnelClient::connect(tunnel_addr, &id, 1).await.unwrap();
        let mut tunnel_io = client.into_stream();
        assert_eq!(edge.active_tunnel_count(), 1);

        async fn recv_stream_open_and_initial_data<R: AsyncRead + Unpin>(
            tunnel_io: &mut R,
        ) -> u32 {
            let mut opened = None;
            let mut saw_data = false;
            while opened.is_none() || !saw_data {
                let frame = tokio::time::timeout(
                    Duration::from_secs(2),
                    read_wire_frame_half(tunnel_io),
                )
                .await
                .expect("timed out waiting for StreamOpen/StreamData")
                .expect("tunnel read failed");
                match frame {
                    WireFrame::Control(ControlFrame::StreamOpen { stream_id, .. }) => {
                        opened = Some(stream_id);
                    }
                    WireFrame::StreamDataBin { stream_id, .. }
                    | WireFrame::Control(ControlFrame::StreamData { stream_id, .. }) => {
                        if opened == Some(stream_id) {
                            saw_data = true;
                        }
                    }
                    _ => {}
                }
            }
            opened.unwrap()
        }

        // 1. Active tunnel sends StreamClose with 0 response bytes -> owner browser gets 502 HTML
        let owner_req = tokio::spawn({
            let host = host.clone();
            async move {
                raw_http_get(
                    ingress_addr,
                    &host,
                    "/",
                    "Accept: text/html,application/xhtml+xml;q=0.9,*/*;q=0.8\r\nAccept-Language: zh-CN,zh;q=0.9,en;q=0.8\r\n",
                )
                .await
            }
        });
        let sid1 = recv_stream_open_and_initial_data(&mut tunnel_io).await;
        write_wire_frame_half(
            &mut tunnel_io,
            &WireFrame::Control(ControlFrame::StreamClose { stream_id: sid1 }),
        )
        .await
        .unwrap();
        let owner_resp = owner_req.await.unwrap();
        assert!(
            owner_resp.starts_with("HTTP/1.1 502 Bad Gateway\r\n"),
            "0-byte StreamClose must return 502 HTML instead of empty EOF, got: {owner_resp}"
        );
        assert!(owner_resp.contains("Content-Type: text/html; charset=utf-8\r\n"));
        assert!(owner_resp.contains(
            "Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'\r\n"
        ));
        assert!(owner_resp.contains("设备当前未在线"));
        assert!(owner_resp.contains(r#"viewBox="0 0 86.02 15.40""#));
        assert!(owner_resp.contains(&format!(
            r#"<span class="host-id">{mesh_label}</span><span class="host-dom">.go.nasdroid.link</span>"#
        )));
        assert!(!owner_resp.contains("<script"));
        assert_eq!(edge.active_tunnel_count(), 1, "per-stream 0-byte close keeps tunnel alive");

        // 2. Active tunnel sends StreamClose with 0 bytes on visitor link & CLI request
        let visitor_req = tokio::spawn({
            let host = host.clone();
            async move {
                raw_http_get(
                    ingress_addr,
                    &host,
                    "/share/vacation-album",
                    "Accept: text/html\r\nAccept-Language: en-US,en;q=0.9\r\n",
                )
                .await
            }
        });
        let sid2 = recv_stream_open_and_initial_data(&mut tunnel_io).await;
        write_wire_frame_half(
            &mut tunnel_io,
            &WireFrame::Control(ControlFrame::StreamClose { stream_id: sid2 }),
        )
        .await
        .unwrap();
        let visitor_resp = visitor_req.await.unwrap();
        assert!(visitor_resp.starts_with("HTTP/1.1 502 Bad Gateway\r\n"));
        assert!(visitor_resp.contains("Content-Type: text/html; charset=utf-8\r\n"));
        assert!(visitor_resp.contains(r#"id="l-en" checked"#));
        assert!(visitor_resp.contains("Shared device is offline"));

        let cli_req = tokio::spawn({
            let host = host.clone();
            async move { raw_http_get(ingress_addr, &host, "/", "Accept: */*\r\n").await }
        });
        let sid3 = recv_stream_open_and_initial_data(&mut tunnel_io).await;
        write_wire_frame_half(
            &mut tunnel_io,
            &WireFrame::Control(ControlFrame::StreamClose { stream_id: sid3 }),
        )
        .await
        .unwrap();
        let cli_resp = cli_req.await.unwrap();
        assert!(cli_resp.starts_with("HTTP/1.1 502 Bad Gateway\r\n"));
        assert!(cli_resp.contains("Content-Type: text/plain; charset=utf-8\r\n"));
        assert!(cli_resp.contains("Device reverse tunnel closed before sending a response."));

        // 3. Control check: once upstream sends response bytes, normal close must NOT append 502
        let ok_req = tokio::spawn({
            let host = host.clone();
            async move {
                raw_http_get(ingress_addr, &host, "/", "Accept: text/html\r\n").await
            }
        });
        let sid4 = recv_stream_open_and_initial_data(&mut tunnel_io).await;
        write_wire_frame_half(
            &mut tunnel_io,
            &WireFrame::StreamDataBin {
                stream_id: sid4,
                payload: b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK"
                    .to_vec(),
            },
        )
        .await
        .unwrap();
        write_wire_frame_half(
            &mut tunnel_io,
            &WireFrame::Control(ControlFrame::StreamClose { stream_id: sid4 }),
        )
        .await
        .unwrap();
        let ok_resp = ok_req.await.unwrap();
        assert!(ok_resp.starts_with("HTTP/1.1 200 OK\r\n"), "{ok_resp}");
        assert!(ok_resp.ends_with("\r\n\r\nOK"), "{ok_resp}");
        assert!(!ok_resp.contains("502 Bad Gateway"));

        // 4. Abrupt tunnel TCP drop before sending any response bytes -> browser still gets 502 HTML
        let drop_req = tokio::spawn({
            let host = host.clone();
            async move {
                raw_http_get(
                    ingress_addr,
                    &host,
                    "/",
                    "Accept: text/html\r\nAccept-Language: en-US,en;q=0.9\r\n",
                )
                .await
            }
        });
        let _sid5 = recv_stream_open_and_initial_data(&mut tunnel_io).await;
        drop(tunnel_io);
        let drop_resp = drop_req.await.unwrap();
        assert!(
            drop_resp.starts_with("HTTP/1.1 502 Bad Gateway\r\n"),
            "abrupt tunnel drop before response bytes must return 502 HTML instead of EOF, got: {drop_resp}"
        );
        assert!(drop_resp.contains("Content-Type: text/html; charset=utf-8\r\n"));
        assert!(drop_resp.contains("Device is offline"));
        assert!(drop_resp.contains(r#"viewBox="0 0 86.02 15.40""#));
        assert!(!drop_resp.contains("<script"));

        shutdown.cancel();
    }

    #[test]
    fn p2p_signaling_exempt_path_strict_allowlist_and_traversal_rejection() {
        for allowed in [
            "/api/p2p/offer",
            "/api/p2p/offer/",
            "/api/p2p/offer?v=1",
            "/api/p2p/ice",
            "/api/p2p/ice/sess123",
            "/api/p2p/candidate",
            "/api/p2p/config",
            "/api/p2p/config?format=json",
            "/api/p2p/status",
            "/api/p2p/session/0011223344556677",
            "/api/auth/status",
            "/api/auth/status?check=1",
            "/api/billing/usage",
            "/api/billing/usage?days=30&hours=48",
        ] {
            assert!(
                is_p2p_signaling_exempt_path(allowed),
                "expected exempt path `{allowed}` to be allowed"
            );
        }

        for denied in [
            "",
            "/",
            "/index.html",
            "/api/files/movie.mp4",
            "/api/download/big.bin",
            "/dav/video.mkv",
            "/s3/bucket/key",
            "/api/p2p/offer_bulk",
            "/api/p2p/offer/extra",
            "/api/p2p/offer/../files/secret.bin",
            "/api/p2p/offer/%2e%2e/files/secret.bin",
            "/api/p2p/offer/%2f/files",
            "/api/p2p/session/",
            "/api/p2p/session/a/b",
            "/api/p2p/session/..",
            "/api/auth/login",
            "/api/auth/status/../../api/files",
            "/api/billing/usage_export",
            "//api/p2p/offer",
            "/api/p2p/offer\\..\\files",
            "http://example.com/api/p2p/offer",
        ] {
            assert!(
                !is_p2p_signaling_exempt_path(denied),
                "expected non-exempt or traversal path `{denied}` to be denied"
            );
        }
    }

    #[tokio::test]
    async fn token_bucket_speed_cap_pacing_burst_cancel_and_standalone_bypass() {
        let edge = RelayEdgeServer::new();
        let id = MeshIdentity::generate();
        // 4 Mbps = 500,000 B/s; burst = max(500,000 * 0.25, 65,536) = 125,000 B
        edge.seed_quota_with_cap(&id.mesh_id, 10 * 1024 * 1024, 4);
        assert_eq!(edge.speed_cap_mbps(&id.mesh_id), 4);
        assert_eq!(edge.remaining_quota(&id.mesh_id), 10 * 1024 * 1024);

        let cancel = CancellationToken::new();

        // 1. Initial burst up to 125,000 bytes returns immediately without sleeping
        let t0 = tokio::time::Instant::now();
        assert!(edge.pace_mesh_bytes(&id.mesh_id, 125_000, &cancel).await);
        assert!(
            t0.elapsed() < Duration::from_millis(80),
            "initial burst should not sleep, took {:?}",
            t0.elapsed()
        );

        // 2. Next 125,000 bytes at 500,000 B/s should pace ~250ms
        let t1 = tokio::time::Instant::now();
        assert!(edge.pace_mesh_bytes(&id.mesh_id, 125_000, &cancel).await);
        let d1 = t1.elapsed();
        assert!(
            d1 >= Duration::from_millis(180) && d1 < Duration::from_millis(750),
            "expected ~250ms pacing for 125KB at 4 Mbps, got {:?}",
            d1
        );

        // 3. Cancellation wakes up sleeping pace_mesh_bytes immediately and returns false
        let child_cancel = CancellationToken::new();
        let trigger = child_cancel.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(35)).await;
            trigger.cancel();
        });
        let t2 = tokio::time::Instant::now();
        let allowed = edge.pace_mesh_bytes(&id.mesh_id, 500_000, &child_cancel).await;
        let d2 = t2.elapsed();
        assert!(!allowed, "cancelled pace_mesh_bytes must return false");
        assert!(
            d2 < Duration::from_millis(250),
            "cancelled pace_mesh_bytes must wake promptly, took {:?}",
            d2
        );

        // 4. Setting speed_cap_mbps = 0 removes throttling completely
        edge.set_speed_cap(&id.mesh_id, 0);
        assert_eq!(edge.speed_cap_mbps(&id.mesh_id), 0);
        let t3 = tokio::time::Instant::now();
        assert!(edge.pace_mesh_bytes(&id.mesh_id, 500_000, &cancel).await);
        assert!(
            t3.elapsed() < Duration::from_millis(60),
            "unlimited (0 Mbps) should not sleep, took {:?}",
            t3.elapsed()
        );

        // 5. Standalone (self-hosted) mode ALWAYS bypasses throttling even if a cap is configured
        let standalone = RelayEdgeServer::new_standalone();
        standalone.set_speed_cap(&id.mesh_id, 1);
        assert_eq!(standalone.speed_cap_mbps(&id.mesh_id), 0);
        let t4 = tokio::time::Instant::now();
        assert!(standalone.pace_mesh_bytes(&id.mesh_id, 500_000, &cancel).await);
        assert!(
            t4.elapsed() < Duration::from_millis(60),
            "standalone mode must bypass speed cap completely, took {:?}",
            t4.elapsed()
        );

        // 6. End-to-end HTTP ingress download pacing at 2 Mbps (250,000 B/s, burst 65,536 B)
        let shutdown = CancellationToken::new();
        let payload_len = 256 * 1024usize; // 262,144 B -> ~786ms beyond 65,536 B burst
        let local_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let local_port = local_listener.local_addr().unwrap().port();
        let local_stop = shutdown.child_token();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = local_stop.cancelled() => break,
                    accepted = local_listener.accept() => {
                        let Ok((mut sock, _)) = accepted else { break; };
                        tokio::spawn(async move {
                            let mut buf = Vec::new();
                            let mut tmp = [0u8; 2048];
                            while let Ok(n) = sock.read(&mut tmp).await {
                                if n == 0 { break; }
                                buf.extend_from_slice(&tmp[..n]);
                                if find_header_end(&buf).is_some() { break; }
                            }
                            let head = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {payload_len}\r\nConnection: close\r\n\r\n"
                            );
                            let _ = sock.write_all(head.as_bytes()).await;
                            let _ = sock.write_all(&vec![b'Z'; payload_len]).await;
                            let _ = sock.shutdown().await;
                        });
                    }
                }
            }
        });

        let capped_edge = RelayEdgeServer::new();
        capped_edge.seed_quota_with_cap(&id.mesh_id, 10 * 1024 * 1024, 2);
        let tunnel_addr = capped_edge
            .serve("127.0.0.1:0".parse().unwrap(), shutdown.clone())
            .await
            .unwrap();
        let ingress_addr = capped_edge
            .serve_http_ingress("127.0.0.1:0".parse().unwrap(), true, shutdown.clone())
            .await
            .unwrap();
        let status = Arc::new(Mutex::new(TunnelRuntimeStatus::default()));
        let _sup = spawn_reverse_tunnel(
            tunnel_addr.to_string(),
            local_port,
            id.clone(),
            true,
            shutdown.clone(),
            status.clone(),
        );
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if status.lock().unwrap().connected {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        })
        .await
        .expect("tunnel connected");

        let host = format!("{}.go.nasdroid.link", mesh_dns_label(&id.mesh_id));
        let dl_start = tokio::time::Instant::now();
        let mut s = TcpStream::connect(ingress_addr).await.unwrap();
        let req = format!("GET /api/files/sample.bin HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
        s.write_all(req.as_bytes()).await.unwrap();
        let mut raw = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut raw))
            .await
            .expect("capped download completed")
            .unwrap();
        let dl_elapsed = dl_start.elapsed();
        let sep = find_header_end(&raw).expect("valid HTTP response");
        assert!(String::from_utf8_lossy(&raw[..sep]).starts_with("HTTP/1.1 200 OK"));
        assert_eq!(raw.len() - (sep + 4), payload_len);
        assert!(
            dl_elapsed >= Duration::from_millis(550),
            "256 KiB download at 2 Mbps must be paced (~786ms), finished too fast in {:?}",
            dl_elapsed
        );

        shutdown.cancel();
    }

    #[tokio::test]
    async fn quota_exhausted_http_ingress_preserves_tunnel_and_p2p_signaling_with_64kib_cap() {
        let shutdown = CancellationToken::new();

        // Local mock NAS HTTP server that reads full request bodies (Content-Length or chunked)
        // before replying, and can emit a 128 KiB download on `/api/files/large.bin`.
        let local_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let local_port = local_listener.local_addr().unwrap().port();
        let local_stop = shutdown.child_token();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = local_stop.cancelled() => break,
                    accepted = local_listener.accept() => {
                        let Ok((mut sock, _)) = accepted else { break; };
                        tokio::spawn(async move {
                            let mut raw = Vec::new();
                            let mut tmp = [0u8; 4096];
                            let mut header_end: Option<usize> = None;
                            let mut content_len: usize = 0;
                            let mut is_chunked = false;
                            loop {
                                match sock.read(&mut tmp).await {
                                    Ok(0) | Err(_) => break,
                                    Ok(n) => {
                                        raw.extend_from_slice(&tmp[..n]);
                                        if header_end.is_none() {
                                            if let Some(pos) = find_header_end(&raw) {
                                                header_end = Some(pos + 4);
                                                let head = String::from_utf8_lossy(&raw[..pos]);
                                                for line in head.lines().skip(1) {
                                                    if let Some((k, v)) = line.split_once(':') {
                                                        if k.trim().eq_ignore_ascii_case("content-length") {
                                                            content_len = v.trim().parse().unwrap_or(0);
                                                        } else if k.trim().eq_ignore_ascii_case("transfer-encoding")
                                                            && v.to_ascii_lowercase().contains("chunked")
                                                        {
                                                            is_chunked = true;
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                        if let Some(hend) = header_end {
                                            if is_chunked {
                                                if raw[hend..].windows(5).any(|w| w == b"0\r\n\r\n") {
                                                    break;
                                                }
                                            } else if raw.len() >= hend + content_len {
                                                break;
                                            }
                                        }
                                    }
                                }
                            }
                            let Some(hend) = header_end else { return; };
                            let first_line = String::from_utf8_lossy(&raw[..hend])
                                .lines()
                                .next()
                                .unwrap_or("")
                                .to_string();
                            let path = first_line.split_whitespace().nth(1).unwrap_or("/");
                            let body_bytes = raw.len().saturating_sub(hend);
                            if path == "/api/files/large.bin" {
                                let big = vec![b'B'; 128 * 1024];
                                let resp = format!(
                                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                    big.len()
                                );
                                let _ = sock.write_all(resp.as_bytes()).await;
                                let _ = sock.write_all(&big).await;
                            } else {
                                let body = format!(r#"{{"ok":true,"path":"{path}","rx_bytes":{body_bytes}}}"#);
                                let resp = format!(
                                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                    body.len()
                                );
                                let _ = sock.write_all(resp.as_bytes()).await;
                            }
                            let _ = sock.shutdown().await;
                        });
                    }
                }
            }
        });

        let edge = RelayEdgeServer::new();
        let id = MeshIdentity::generate();
        let unknown_id = MeshIdentity::generate();
        let host = format!("{}.go.nasdroid.link", mesh_dns_label(&id.mesh_id));

        // Seed registered mesh with 0 remaining bytes
        edge.seed_quota(&id.mesh_id, 0);

        let tunnel_addr = edge
            .serve("127.0.0.1:0".parse().unwrap(), shutdown.clone())
            .await
            .unwrap();
        let ingress_addr = edge
            .serve_http_ingress("127.0.0.1:0".parse().unwrap(), true, shutdown.clone())
            .await
            .unwrap();

        // Unregistered mesh is STILL rejected with ERR_UNKNOWN_MESH
        let unknown_res = TunnelClient::connect(tunnel_addr, &unknown_id, 1).await;
        assert!(matches!(
            unknown_res,
            Err(MeshError::AuthDenied(ref r)) if r == "ERR_UNKNOWN_MESH"
        ));

        // Registered mesh with 0 remaining quota connects cleanly to keep P2P signaling alive
        let status = Arc::new(Mutex::new(TunnelRuntimeStatus::default()));
        let _sup = spawn_reverse_tunnel(
            tunnel_addr.to_string(),
            local_port,
            id.clone(),
            true,
            shutdown.clone(),
            status.clone(),
        );
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if status.lock().unwrap().connected && edge.active_tunnel_count() == 1 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        })
        .await
        .expect("0-quota registered mesh tunnel connected");
        assert_eq!(status.lock().unwrap().remaining_bytes, 0);

        async fn raw_send(addr: SocketAddr, req: &[u8]) -> String {
            let mut s = TcpStream::connect(addr).await.unwrap();
            s.write_all(req).await.unwrap();
            let _ = s.shutdown().await;
            let mut raw = Vec::new();
            tokio::time::timeout(Duration::from_secs(3), s.read_to_end(&mut raw))
                .await
                .expect("HTTP response timed out")
                .unwrap();
            String::from_utf8_lossy(&raw).into_owned()
        }

        // 1. Normal API/file request returns 429 QuotaExceeded while tunnel stays alive
        let file_resp = raw_http_get(ingress_addr, &host, "/api/files/movie.mp4", "").await;
        assert!(
            file_resp.starts_with("HTTP/1.1 429 Too Many Requests\r\n"),
            "expected 429 for non-exempt file request at 0 quota, got: {file_resp}"
        );
        assert!(file_resp.contains("bidirectional"));
        assert!(file_resp.contains("WebRTC P2P"));
        assert_eq!(edge.active_tunnel_count(), 1, "429 must NOT tear down the device tunnel");
        assert!(status.lock().unwrap().connected);

        // Browser navigation returns bilingual HTML 429 page
        let browser_resp = raw_http_get(
            ingress_addr,
            &host,
            "/",
            "Accept: text/html\r\nAccept-Language: zh-CN,zh;q=0.9\r\n",
        )
        .await;
        assert!(browser_resp.starts_with("HTTP/1.1 429 Too Many Requests\r\n"));
        assert!(browser_resp.contains("Content-Type: text/html; charset=utf-8"));
        assert!(browser_resp.contains("双向计费"));
        assert!(browser_resp.contains("WebRTC P2P"));
        assert_eq!(edge.active_tunnel_count(), 1);

        // 2. WebRTC P2P signaling & bootstrap endpoints SUCCEED at 0 remaining bytes
        let sdp_body = format!(r#"{{"sdp":"{}"}}"#, "v=0\r\n".repeat(400));
        let offer_req = format!(
            "POST /api/p2p/offer HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{sdp_body}",
            sdp_body.len()
        );
        let offer_resp = raw_send(ingress_addr, offer_req.as_bytes()).await;
        assert!(
            offer_resp.starts_with("HTTP/1.1 200 OK\r\n"),
            "POST /api/p2p/offer must succeed at 0 quota, got: {offer_resp}"
        );
        assert!(offer_resp.contains(r#""path":"/api/p2p/offer""#));
        assert_eq!(edge.bytes_metered(&id.mesh_id), 0);

        for exempt_get in [
            "/api/p2p/config",
            "/api/p2p/status",
            "/api/auth/status",
            "/api/billing/usage?days=30&hours=48",
        ] {
            let r = raw_http_get(ingress_addr, &host, exempt_get, "").await;
            assert!(
                r.starts_with("HTTP/1.1 200 OK\r\n"),
                "exempt endpoint {exempt_get} must succeed at 0 quota, got: {r}"
            );
        }

        // 3. Traversal attempt smuggling through /api/p2p/offer/../files MUST be rejected with 429
        let traversal_resp =
            raw_http_get(ingress_addr, &host, "/api/p2p/offer/../files/movie.mp4", "").await;
        assert!(
            traversal_resp.starts_with("HTTP/1.1 429 Too Many Requests\r\n"),
            "traversal path must NOT be exempt, got: {traversal_resp}"
        );

        // 4. Oversized (> 64 KiB) body on /api/p2p/offer WITH Content-Length is rejected with 429
        let big_body = "A".repeat(70 * 1024);
        let big_cl_req = format!(
            "POST /api/p2p/offer HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{big_body}",
            big_body.len()
        );
        let big_cl_resp = raw_send(ingress_addr, big_cl_req.as_bytes()).await;
        assert!(
            big_cl_resp.starts_with("HTTP/1.1 429 Too Many Requests\r\n"),
            "oversized Content-Length body on /api/p2p/offer must be rejected with 429, got: {big_cl_resp}"
        );
        assert_eq!(edge.active_tunnel_count(), 1, "oversized rejection must keep tunnel alive");

        // 5. Oversized (> 64 KiB) body on /api/p2p/offer WITHOUT Content-Length (chunked) is ALSO rejected
        let chunk_payload = "B".repeat(36 * 1024);
        let chunked_req = format!(
            "POST /api/p2p/offer HTTP/1.1\r\nHost: {host}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{chunk_payload}\r\n{:x}\r\n{chunk_payload}\r\n0\r\n\r\n",
            chunk_payload.len(),
            chunk_payload.len()
        );
        let big_chunked_resp = raw_send(ingress_addr, chunked_req.as_bytes()).await;
        assert!(
            big_chunked_resp.starts_with("HTTP/1.1 429 Too Many Requests\r\n"),
            "oversized chunked body on /api/p2p/offer must be rejected with 429, got: {big_chunked_resp}"
        );
        assert_eq!(edge.active_tunnel_count(), 1, "mid-stream cap rejection must keep tunnel alive");

        // 6. Mid-stream download exhaustion aborts ONLY that stream and keeps tunnel alive for P2P
        edge.seed_quota(&id.mesh_id, 10_000);
        let partial_dl = raw_http_get(ingress_addr, &host, "/api/files/large.bin", "").await;
        assert!(
            partial_dl.len() < 128 * 1024,
            "128 KiB download with only 10 KB quota must be cut off mid-stream"
        );
        assert_eq!(edge.remaining_quota(&id.mesh_id), 0);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(
            edge.active_tunnel_count(),
            1,
            "mid-stream download exhaustion must keep the device tunnel alive"
        );
        let p2p_after = raw_http_get(ingress_addr, &host, "/api/p2p/config", "").await;
        assert!(
            p2p_after.starts_with("HTTP/1.1 200 OK\r\n"),
            "P2P signaling must keep working right after mid-stream download exhaustion: {p2p_after}"
        );

        // 7. Instant recovery on top-up over the SAME live tunnel (no reconnect needed!)
        let reconnects_before = status.lock().unwrap().reconnect_count;
        edge.seed_quota(&id.mesh_id, 1_000_000);
        let recovered = raw_http_get(ingress_addr, &host, "/api/files/movie.mp4", "").await;
        assert!(
            recovered.starts_with("HTTP/1.1 200 OK\r\n"),
            "normal file access must recover immediately after top-up: {recovered}"
        );
        assert_eq!(
            status.lock().unwrap().reconnect_count,
            reconnects_before,
            "recovery must reuse existing live tunnel without reconnecting"
        );

        // 8. Legacy raw DataChunk frame exceeding quota still terminates with ERR_QUOTA_EXCEEDED
        let legacy_id = MeshIdentity::generate();
        edge.seed_quota(&legacy_id.mesh_id, 512);
        let mut legacy_client = TunnelClient::connect(tunnel_addr, &legacy_id, 1)
            .await
            .unwrap();
        let legacy_res = legacy_client.send_data(1, &[0xAAu8; 1024]).await;
        assert!(
            matches!(legacy_res, Err(MeshError::AuthDenied(ref r)) if r == "ERR_QUOTA_EXCEEDED"),
            "legacy DataChunk exhaustion must keep ERR_QUOTA_EXCEEDED contract, got: {legacy_res:?}"
        );

        shutdown.cancel();
    }

    #[test]
    fn http_method_and_upgrade_header_parsing_edge_cases() {
        assert_eq!(
            extract_http_request_method(
                b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n"
            ),
            Some("CONNECT")
        );
        assert_eq!(
            extract_http_request_method(
                b"connect example.com:443 HTTP/1.1\nHost: example.com:443\n\n"
            ),
            Some("connect")
        );
        assert_eq!(
            extract_http_request_method(b"GET /api/ping HTTP/1.1\r\nHost: a\r\n\r\n"),
            Some("GET")
        );
        assert_eq!(extract_http_request_method(b""), None);
        assert_eq!(extract_http_request_method(b"   \r\nHost: a\r\n\r\n"), None);

        // Positive upgrade cases (CRLF and LF-only, Upgrade header and Connection token)
        assert!(has_http_upgrade_header(
            b"GET /ws HTTP/1.1\r\nHost: a\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"
        ));
        assert!(has_http_upgrade_header(
            b"GET / HTTP/1.1\r\nHost: a\r\nUpgrade: h2c\r\n\r\n"
        ));
        assert!(has_http_upgrade_header(
            b"GET /ws HTTP/1.1\r\nHost: a\r\nConnection: upgrade\r\n\r\n"
        ));
        assert!(has_http_upgrade_header(
            b"GET /ws HTTP/1.1\r\nHost: a\r\nConnection: keep-alive, Upgrade\r\n\r\n"
        ));
        assert!(has_http_upgrade_header(
            b"GET /ws HTTP/1.1\nHost: a\nUpgrade: websocket\nConnection: Upgrade\n\n"
        ));
        assert!(has_http_upgrade_header(
            b"GET /ws HTTP/1.1\nHost: a\nConnection: upgrade\n\n"
        ));
        assert!(has_http_upgrade_header(
            b"GET /ws HTTP/1.1\r\nHost: a\r\nX-Raw: \xff\xfe\r\nUpgrade: websocket\r\n\r\n"
        ));

        // Negative cases (must NOT false-positive on normal browser headers or body text)
        assert!(!has_http_upgrade_header(
            b"GET / HTTP/1.1\r\nHost: a\r\nUpgrade-Insecure-Requests: 1\r\nConnection: keep-alive\r\n\r\n"
        ));
        assert!(!has_http_upgrade_header(
            b"GET / HTTP/1.1\nHost: a\nUpgrade-Insecure-Requests: 1\nConnection: keep-alive\n\n"
        ));
        assert!(!has_http_upgrade_header(
            b"GET / HTTP/1.1\r\nHost: a\r\nConnection: upgrade-insecure-requests\r\n\r\n"
        ));
        assert!(!has_http_upgrade_header(
            b"POST /api/note HTTP/1.1\r\nHost: a\r\nContent-Length: 20\r\n\r\nUpgrade: websocket\r\n"
        ));
        assert!(!has_http_upgrade_header(
            b"POST /api/note HTTP/1.1\nHost: a\nContent-Length: 19\n\nUpgrade: websocket\n"
        ));
    }

    #[tokio::test]
    async fn http_ingress_blocks_connect_everywhere_and_upgrades_on_coordinated_relays() {
        let shutdown = CancellationToken::new();

        // Counting local echo HTTP backend to prove rejected requests NEVER open a tunnel stream
        let local_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let local_http_addr = listener.local_addr().unwrap();
        {
            let shutdown = shutdown.clone();
            let local_hits = local_hits.clone();
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = shutdown.cancelled() => break,
                        accepted = listener.accept() => {
                            let Ok((mut sock, _)) = accepted else { break; };
                            local_hits.fetch_add(1, Ordering::SeqCst);
                            tokio::spawn(async move {
                                let mut req = Vec::new();
                                let mut buf = [0u8; 4096];
                                while let Ok(n) = sock.read(&mut buf).await {
                                    if n == 0 {
                                        break;
                                    }
                                    req.extend_from_slice(&buf[..n]);
                                    if find_header_end(&req).is_some()
                                        || find_lf_header_end(&req).is_some()
                                    {
                                        break;
                                    }
                                }
                                let req_str = String::from_utf8_lossy(&req);
                                let body = format!("ECHO_OK\n{req_str}");
                                let resp = format!(
                                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                    body.len()
                                );
                                let _ = sock.write_all(resp.as_bytes()).await;
                                let _ = sock.shutdown().await;
                            });
                        }
                    }
                }
            });
        }

        async fn send_raw_http(addr: SocketAddr, req: &[u8]) -> String {
            let mut s = TcpStream::connect(addr).await.unwrap();
            s.write_all(req).await.unwrap();
            let mut raw = Vec::new();
            tokio::time::timeout(Duration::from_secs(3), s.read_to_end(&mut raw))
                .await
                .expect("HTTP ingress response timed out")
                .unwrap();
            String::from_utf8_lossy(&raw).into_owned()
        }

        // ---------------------------------------------------------------------
        // Part 1: Coordinated official relay (`is_official_relay = true`)
        // ---------------------------------------------------------------------
        let official_edge = RelayEdgeServer::new();
        let official_id = MeshIdentity::generate();
        let official_label = mesh_dns_label(&official_id.mesh_id);
        let official_host = format!("{official_label}.go.nasdroid.link");
        official_edge.seed_quota(&official_id.mesh_id, 1024 * 1024);

        let official_tunnel_addr = official_edge
            .serve("127.0.0.1:0".parse().unwrap(), shutdown.clone())
            .await
            .unwrap();
        let official_ingress_addr = official_edge
            .serve_http_ingress("127.0.0.1:0".parse().unwrap(), true, shutdown.clone())
            .await
            .unwrap();

        let official_status = Arc::new(Mutex::new(TunnelRuntimeStatus::default()));
        let official_stop = shutdown.child_token();
        let _official_sup = spawn_reverse_tunnel(
            official_tunnel_addr.to_string(),
            local_http_addr.port(),
            official_id.clone(),
            true,
            official_stop.clone(),
            official_status.clone(),
        );
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if official_status.lock().unwrap().connected
                    && official_edge.active_tunnel_count() == 1
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        })
        .await
        .expect("official reverse tunnel connected");

        // 1a. CONNECT -> 405 Method Not Allowed (0 bytes metered, 0 streams opened)
        for connect_req in [
            "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n".to_string(),
            format!("connect {official_host}:443 HTTP/1.1\nHost: {official_host}\n\n"),
        ] {
            let resp = send_raw_http(official_ingress_addr, connect_req.as_bytes()).await;
            assert!(
                resp.starts_with("HTTP/1.1 405 Method Not Allowed\r\n"),
                "expected 405 for CONNECT on official relay, got: {resp}"
            );
            assert!(resp.contains("HTTP CONNECT tunneling is not supported."));
        }
        assert_eq!(official_edge.bytes_metered(&official_id.mesh_id), 0);
        assert_eq!(local_hits.load(Ordering::SeqCst), 0);

        // 1b. WebSocket / h2c / bare Connection: upgrade / LF-only -> 403 Forbidden (0 bytes, 0 streams)
        let upgrade_requests = [
            format!(
                "GET /ws HTTP/1.1\r\nHost: {official_host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"
            ),
            format!(
                "GET /ws HTTP/1.1\r\nHost: {official_host}\r\nUpgrade: h2c\r\nConnection: HTTP2-Settings, Upgrade\r\n\r\n"
            ),
            format!(
                "GET /ws HTTP/1.1\r\nHost: {official_host}\r\nConnection: upgrade\r\n\r\n"
            ),
            format!(
                "GET /ws HTTP/1.1\r\nHost: {official_host}\r\nConnection: keep-alive, Upgrade\r\n\r\n"
            ),
            format!(
                "GET /ws HTTP/1.1\nHost: {official_host}\nUpgrade: websocket\nConnection: Upgrade\n\n"
            ),
            format!(
                "GET /ws HTTP/1.1\nHost: {official_host}\nConnection: upgrade\n\n"
            ),
        ];
        for req in upgrade_requests {
            let resp = send_raw_http(official_ingress_addr, req.as_bytes()).await;
            assert!(
                resp.starts_with("HTTP/1.1 403 Forbidden\r\n"),
                "expected 403 for upgrade on official relay, got: {resp}"
            );
            assert!(resp.contains("HTTP protocol upgrade (WebSocket) is disabled on this relay."));
        }
        assert_eq!(official_edge.bytes_metered(&official_id.mesh_id), 0);
        assert_eq!(local_hits.load(Ordering::SeqCst), 0);
        assert_eq!(official_edge.active_tunnel_count(), 1);

        // 1c. Anti-false-positive regression: normal browser request with Upgrade-Insecure-Requests: 1 -> 200 OK
        let browser_req = format!(
            "GET /index.html HTTP/1.1\r\nHost: {official_host}\r\nUpgrade-Insecure-Requests: 1\r\nConnection: keep-alive\r\n\r\n"
        );
        let browser_resp = send_raw_http(official_ingress_addr, browser_req.as_bytes()).await;
        assert!(
            browser_resp.starts_with("HTTP/1.1 200 OK\r\n"),
            "browser request with Upgrade-Insecure-Requests: 1 must succeed, got: {browser_resp}"
        );
        assert!(browser_resp.contains("ECHO_OK"));
        assert!(browser_resp.contains("Upgrade-Insecure-Requests: 1"));
        assert!(browser_resp.contains("X-NASDroid-Relay: official"));
        assert!(browser_resp.contains("Connection: close"));
        assert_eq!(local_hits.load(Ordering::SeqCst), 1);
        assert!(official_edge.bytes_metered(&official_id.mesh_id) > 0);

        official_stop.cancel();

        // ---------------------------------------------------------------------
        // Part 2: Coordinated non-official relay (`!standalone`, `is_official_relay = false`)
        // still blocks Upgrade (403) and CONNECT (405)
        // ---------------------------------------------------------------------
        let coord_ingress_addr = official_edge
            .serve_http_ingress("127.0.0.1:0".parse().unwrap(), false, shutdown.clone())
            .await
            .unwrap();
        let coord_ws_resp = send_raw_http(
            coord_ingress_addr,
            format!(
                "GET /ws HTTP/1.1\r\nHost: {official_host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"
            )
            .as_bytes(),
        )
        .await;
        assert!(
            coord_ws_resp.starts_with("HTTP/1.1 403 Forbidden\r\n"),
            "coordinated relay must reject Upgrade even when is_official_relay=false, got: {coord_ws_resp}"
        );

        // ---------------------------------------------------------------------
        // Part 3: Standalone self-hosted relay (`standalone = true`, `is_official_relay = false`)
        // blocks CONNECT (405, 0 bytes metered) while still allowing WebSocket Upgrade
        // ---------------------------------------------------------------------
        let standalone_edge = RelayEdgeServer::new_standalone();
        let self_id = MeshIdentity::generate();
        let st_tunnel_addr = standalone_edge
            .serve("127.0.0.1:0".parse().unwrap(), shutdown.clone())
            .await
            .unwrap();
        let st_ingress_addr = standalone_edge
            .serve_http_ingress("127.0.0.1:0".parse().unwrap(), false, shutdown.clone())
            .await
            .unwrap();

        let st_status = Arc::new(Mutex::new(TunnelRuntimeStatus::default()));
        let st_stop = shutdown.child_token();
        let _st_sup = spawn_reverse_tunnel(
            st_tunnel_addr.to_string(),
            local_http_addr.port(),
            self_id.clone(),
            false,
            st_stop.clone(),
            st_status.clone(),
        );
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if st_status.lock().unwrap().connected && standalone_edge.active_tunnel_count() == 1
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        })
        .await
        .expect("standalone reverse tunnel connected");

        let hits_before_standalone = local_hits.load(Ordering::SeqCst);
        let st_connect_resp = send_raw_http(
            st_ingress_addr,
            b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n",
        )
        .await;
        assert!(
            st_connect_resp.starts_with("HTTP/1.1 405 Method Not Allowed\r\n"),
            "standalone relay must also reject CONNECT with 405, got: {st_connect_resp}"
        );
        assert!(st_connect_resp.contains("HTTP CONNECT tunneling is not supported."));
        assert_eq!(standalone_edge.bytes_metered(&self_id.mesh_id), 0);
        assert_eq!(local_hits.load(Ordering::SeqCst), hits_before_standalone);

        // Standalone self-hosted relay still permits Upgrade for self-hosters
        let st_ws_resp = send_raw_http(
            st_ingress_addr,
            b"GET /ws HTTP/1.1\r\nHost: nas.myhome.org\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
        )
        .await;
        assert!(
            st_ws_resp.starts_with("HTTP/1.1 200 OK\r\n"),
            "standalone self-hosted relay should still allow Upgrade, got: {st_ws_resp}"
        );
        assert!(st_ws_resp.contains("Upgrade: websocket\r\n"));
        assert!(st_ws_resp.contains("Connection: Upgrade\r\n"));
        assert_eq!(local_hits.load(Ordering::SeqCst), hits_before_standalone + 1);

        st_stop.cancel();
        shutdown.cancel();
    }

    #[test]
    fn relay_ping_matcher_formatter_and_edge_identity_unit_cases() {
        // Exact GET/HEAD matching (with optional query string)
        assert!(is_local_relay_ping_request(
            Some("GET"),
            Some("/__nasdroid_relay_ping")
        ));
        assert!(is_local_relay_ping_request(
            Some("GET"),
            Some("/__nasdroid_relay_ping?cb=123&x=1")
        ));
        assert!(is_local_relay_ping_request(
            Some("HEAD"),
            Some("/__nasdroid_relay_ping")
        ));
        assert!(is_local_relay_ping_request(
            Some("HEAD"),
            Some("/__nasdroid_relay_ping?probe=1")
        ));

        // Non-GET/HEAD methods or non-exact paths MUST NOT match
        for (method, path) in [
            (Some("POST"), Some("/__nasdroid_relay_ping")),
            (Some("PUT"), Some("/__nasdroid_relay_ping")),
            (Some("DELETE"), Some("/__nasdroid_relay_ping")),
            (Some("OPTIONS"), Some("/__nasdroid_relay_ping")),
            (Some("CONNECT"), Some("/__nasdroid_relay_ping")),
            (Some("get"), Some("/__nasdroid_relay_ping")),
            (None, Some("/__nasdroid_relay_ping")),
            (Some("GET"), None),
            (Some("GET"), Some("/__nasdroid_relay_ping/")),
            (Some("GET"), Some("/__nasdroid_relay_ping/sub")),
            (Some("GET"), Some("/__nasdroid_relay_ping2")),
            (Some("GET"), Some("/api/__nasdroid_relay_ping")),
        ] {
            assert!(
                !is_local_relay_ping_request(method, path),
                "unexpected match for method={method:?} path={path:?}"
            );
        }

        // JSON string escaping and exact wire schema
        assert_eq!(
            escape_json_string("hk-\"1\"\\a\nb\rc\t\x00"),
            r#"hk-\"1\"\\a\nb\rc\t\u0000"#
        );
        assert_eq!(
            format_relay_ping_json(true, "hk-1", "HK", 182, 10),
            r#"{"ok":true,"relay":true,"official":true,"edge_id":"hk-1","region":"HK","phone_rtt_ms":182,"speed_cap_mbps":10}"#
        );
        assert_eq!(
            format_relay_ping_json(false, "", "", 0, 0),
            r#"{"ok":true,"relay":true,"official":false,"edge_id":"","region":"","phone_rtt_ms":0,"speed_cap_mbps":0}"#
        );

        // Edge identity defaults and updates
        let edge = RelayEdgeServer::new();
        assert_eq!(edge.edge_identity(), (String::new(), String::new()));
        edge.set_edge_identity("  hk-1  ", " HK ");
        assert_eq!(edge.edge_identity(), ("hk-1".to_string(), "HK".to_string()));
    }

    #[tokio::test]
    async fn http_ingress_local_relay_ping_is_zero_billing_and_respects_policy() {
        let shutdown = CancellationToken::new();

        // Counting local echo HTTP backend to prove intercepted pings NEVER open a phone stream
        let local_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let local_http_addr = listener.local_addr().unwrap();
        {
            let shutdown = shutdown.clone();
            let local_hits = local_hits.clone();
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = shutdown.cancelled() => break,
                        accepted = listener.accept() => {
                            let Ok((mut sock, _)) = accepted else { break; };
                            local_hits.fetch_add(1, Ordering::SeqCst);
                            tokio::spawn(async move {
                                let mut req = Vec::new();
                                let mut buf = [0u8; 4096];
                                while let Ok(n) = sock.read(&mut buf).await {
                                    if n == 0 {
                                        break;
                                    }
                                    req.extend_from_slice(&buf[..n]);
                                    if find_header_end(&req).is_some()
                                        || find_lf_header_end(&req).is_some()
                                    {
                                        break;
                                    }
                                }
                                let req_str = String::from_utf8_lossy(&req);
                                let body = format!("ECHO_OK\n{req_str}");
                                let resp = format!(
                                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                    body.len()
                                );
                                let _ = sock.write_all(resp.as_bytes()).await;
                                let _ = sock.shutdown().await;
                            });
                        }
                    }
                }
            });
        }

        async fn send_raw_http(addr: SocketAddr, req: &[u8]) -> String {
            let mut s = TcpStream::connect(addr).await.unwrap();
            s.write_all(req).await.unwrap();
            let mut raw = Vec::new();
            tokio::time::timeout(Duration::from_secs(3), s.read_to_end(&mut raw))
                .await
                .expect("HTTP ingress response timed out")
                .unwrap();
            String::from_utf8_lossy(&raw).into_owned()
        }

        // ---------------------------------------------------------------------
        // Part 1: Official coordinated relay (`is_official_relay = true`)
        // ---------------------------------------------------------------------
        let edge = RelayEdgeServer::new();
        edge.set_edge_identity("hk-1", "HK");
        let id = MeshIdentity::generate();
        let label = mesh_dns_label(&id.mesh_id);
        let host = format!("{label}.go.nasdroid.link");
        edge.seed_quota_with_cap(&id.mesh_id, 1024 * 1024, 10);

        let tunnel_addr = edge
            .serve("127.0.0.1:0".parse().unwrap(), shutdown.clone())
            .await
            .unwrap();
        let ingress_addr = edge
            .serve_http_ingress("127.0.0.1:0".parse().unwrap(), true, shutdown.clone())
            .await
            .unwrap();

        let status = Arc::new(Mutex::new(TunnelRuntimeStatus::default()));
        let official_stop = shutdown.child_token();
        let _sup = spawn_reverse_tunnel(
            tunnel_addr.to_string(),
            local_http_addr.port(),
            id.clone(),
            true,
            official_stop.clone(),
            status.clone(),
        );
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if status.lock().unwrap().connected && edge.active_tunnel_count() == 1 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        })
        .await
        .expect("official reverse tunnel connected");

        // Set deterministic RTT on active tunnel before probing
        {
            let st = edge.inner.lock().unwrap();
            let tunnel = st.active_tunnels.values().next().expect("active tunnel");
            tunnel.rtt_ms.store(182, Ordering::Relaxed);
        }

        // 1a. GET /__nasdroid_relay_ping (with query cache-buster) -> 200 OK JSON, 0 streams, 0 bytes metered
        let get_resp = send_raw_http(
            ingress_addr,
            format!("GET /__nasdroid_relay_ping?cb=42 HTTP/1.1\r\nHost: {host}\r\n\r\n").as_bytes(),
        )
        .await;
        let expected_json = r#"{"ok":true,"relay":true,"official":true,"edge_id":"hk-1","region":"HK","phone_rtt_ms":182,"speed_cap_mbps":10}"#;
        let (head, body) = get_resp
            .split_once("\r\n\r\n")
            .expect("HTTP response should separate headers and body");
        assert!(
            head.starts_with("HTTP/1.1 200 OK\r\n"),
            "expected 200 OK for GET relay ping, got: {get_resp}"
        );
        assert!(head.contains("Content-Type: application/json; charset=utf-8\r\n"));
        assert!(head.contains(&format!("Content-Length: {}\r\n", expected_json.len())));
        assert!(head.contains("Cache-Control: no-store\r\n"));
        assert!(head.contains("Server-Timing: relay;dur=0.1\r\n"));
        assert!(head.contains("Connection: close"));
        assert_eq!(body, expected_json);
        // Zero PII / account leakage
        assert!(!body.contains(&id.mesh_id));
        assert!(!body.contains(&label));
        assert!(!body.contains("127.0.0.1"));
        assert!(!body.contains("1048576"));
        assert_eq!(local_hits.load(Ordering::SeqCst), 0);
        assert_eq!(edge.bytes_metered(&id.mesh_id), 0);
        assert_eq!(edge.remaining_quota(&id.mesh_id), 1024 * 1024);

        // 1b. HEAD /__nasdroid_relay_ping -> 200 OK with exact Content-Length and empty body
        let head_resp = send_raw_http(
            ingress_addr,
            format!("HEAD /__nasdroid_relay_ping HTTP/1.1\r\nHost: {host}\r\n\r\n").as_bytes(),
        )
        .await;
        let (head_only, head_body) = head_resp
            .split_once("\r\n\r\n")
            .expect("HEAD response should have header terminator");
        assert!(head_only.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(head_only.contains("Content-Type: application/json; charset=utf-8\r\n"));
        assert!(head_only.contains(&format!("Content-Length: {}\r\n", expected_json.len())));
        assert!(head_only.contains("Cache-Control: no-store\r\n"));
        assert!(head_only.contains("Server-Timing: relay;dur=0.1\r\n"));
        assert!(head_body.is_empty(), "HEAD must return an empty body, got: {head_body}");
        assert_eq!(local_hits.load(Ordering::SeqCst), 0);
        assert_eq!(edge.bytes_metered(&id.mesh_id), 0);

        // 1c. Works even when remaining quota == 0 (users can still diagnose quota/route state!)
        edge.seed_quota_with_cap(&id.mesh_id, 0, 10);
        {
            let st = edge.inner.lock().unwrap();
            let tunnel = st.active_tunnels.values().next().expect("active tunnel");
            tunnel.rtt_ms.store(182, Ordering::Relaxed);
        }
        let zero_quota_resp = send_raw_http(
            ingress_addr,
            format!("GET /__nasdroid_relay_ping HTTP/1.1\r\nHost: {host}\r\n\r\n").as_bytes(),
        )
        .await;
        let (zq_head, zq_body) = zero_quota_resp.split_once("\r\n\r\n").unwrap();
        assert!(
            zq_head.starts_with("HTTP/1.1 200 OK\r\n"),
            "GET relay ping must succeed at 0 quota, got: {zero_quota_resp}"
        );
        assert_eq!(zq_body, expected_json);
        assert_eq!(local_hits.load(Ordering::SeqCst), 0);
        assert_eq!(edge.bytes_metered(&id.mesh_id), 0);
        assert_eq!(edge.remaining_quota(&id.mesh_id), 0);

        // 1d. POST /__nasdroid_relay_ping is NOT intercepted locally:
        //     - At 0 quota, it hits the normal 429 quota check.
        let post_zero_resp = send_raw_http(
            ingress_addr,
            format!(
                "POST /__nasdroid_relay_ping HTTP/1.1\r\nHost: {host}\r\nContent-Length: 2\r\n\r\nhi"
            )
            .as_bytes(),
        )
        .await;
        assert!(
            post_zero_resp.starts_with("HTTP/1.1 429 Too Many Requests\r\n"),
            "POST /__nasdroid_relay_ping must not bypass quota check, got: {post_zero_resp}"
        );
        assert_eq!(local_hits.load(Ordering::SeqCst), 0);

        //     - With quota restored, POST /__nasdroid_relay_ping forwards normally to the phone!
        edge.seed_quota_with_cap(&id.mesh_id, 1024 * 1024, 10);
        let post_ok_resp = send_raw_http(
            ingress_addr,
            format!(
                "POST /__nasdroid_relay_ping HTTP/1.1\r\nHost: {host}\r\nContent-Length: 2\r\n\r\nhi"
            )
            .as_bytes(),
        )
        .await;
        assert!(
            post_ok_resp.starts_with("HTTP/1.1 200 OK\r\n"),
            "POST /__nasdroid_relay_ping should forward to local backend, got: {post_ok_resp}"
        );
        assert!(post_ok_resp.contains("ECHO_OK"));
        assert_eq!(local_hits.load(Ordering::SeqCst), 1);
        assert!(edge.bytes_metered(&id.mesh_id) > 0);

        // 1e. Subpath /__nasdroid_relay_ping/extra is NOT intercepted locally
        let subpath_resp = send_raw_http(
            ingress_addr,
            format!("GET /__nasdroid_relay_ping/extra HTTP/1.1\r\nHost: {host}\r\n\r\n").as_bytes(),
        )
        .await;
        assert!(subpath_resp.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(subpath_resp.contains("ECHO_OK"));
        assert_eq!(local_hits.load(Ordering::SeqCst), 2);

        // 1f. Policy ordering: Upgrade (403), Unknown/Offline host (502), and Banned mesh (403)
        //     all take precedence over local relay ping!
        let ws_ping_resp = send_raw_http(
            ingress_addr,
            format!(
                "GET /__nasdroid_relay_ping HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"
            )
            .as_bytes(),
        )
        .await;
        assert!(
            ws_ping_resp.starts_with("HTTP/1.1 403 Forbidden\r\n"),
            "Upgrade blocking must run before relay ping, got: {ws_ping_resp}"
        );

        let offline_ping_resp = send_raw_http(
            ingress_addr,
            b"GET /__nasdroid_relay_ping HTTP/1.1\r\nHost: mesh-0000000000000000.go.nasdroid.link\r\n\r\n",
        )
        .await;
        assert!(
            offline_ping_resp.starts_with("HTTP/1.1 502 Bad Gateway\r\n"),
            "unknown/offline host must still return 502 offline status page, got: {offline_ping_resp}"
        );

        edge.ban_mesh(&id.mesh_id, "policy_test");
        let banned_ping_resp = send_raw_http(
            ingress_addr,
            format!("GET /__nasdroid_relay_ping HTTP/1.1\r\nHost: {host}\r\n\r\n").as_bytes(),
        )
        .await;
        assert!(
            banned_ping_resp.starts_with("HTTP/1.1 403 Forbidden\r\n"),
            "banned mesh must still return 403 unavailable status page, got: {banned_ping_resp}"
        );

        official_stop.cancel();

        // ---------------------------------------------------------------------
        // Part 2: Standalone self-hosted relay (`official = false`, `speed_cap_mbps = 0`)
        // ---------------------------------------------------------------------
        let standalone_edge = RelayEdgeServer::new_standalone();
        standalone_edge.set_edge_identity("home-edge", "HOME");
        let self_id = MeshIdentity::generate();
        standalone_edge.set_speed_cap(&self_id.mesh_id, 25);

        let st_tunnel_addr = standalone_edge
            .serve("127.0.0.1:0".parse().unwrap(), shutdown.clone())
            .await
            .unwrap();
        let st_ingress_addr = standalone_edge
            .serve_http_ingress("127.0.0.1:0".parse().unwrap(), false, shutdown.clone())
            .await
            .unwrap();

        let st_status = Arc::new(Mutex::new(TunnelRuntimeStatus::default()));
        let st_stop = shutdown.child_token();
        let _st_sup = spawn_reverse_tunnel(
            st_tunnel_addr.to_string(),
            local_http_addr.port(),
            self_id.clone(),
            false,
            st_stop.clone(),
            st_status.clone(),
        );
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if st_status.lock().unwrap().connected && standalone_edge.active_tunnel_count() == 1
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        })
        .await
        .expect("standalone reverse tunnel connected");

        let hits_before_st = local_hits.load(Ordering::SeqCst);
        let st_ping_resp = send_raw_http(
            st_ingress_addr,
            b"GET /__nasdroid_relay_ping HTTP/1.1\r\nHost: nas.myhome.org\r\n\r\n",
        )
        .await;
        let (st_head, st_body) = st_ping_resp.split_once("\r\n\r\n").unwrap();
        assert!(st_head.starts_with("HTTP/1.1 200 OK\r\n"));
        assert_eq!(
            st_body,
            r#"{"ok":true,"relay":true,"official":false,"edge_id":"home-edge","region":"HOME","phone_rtt_ms":0,"speed_cap_mbps":0}"#
        );
        assert_eq!(local_hits.load(Ordering::SeqCst), hits_before_st);
        assert_eq!(standalone_edge.bytes_metered(&self_id.mesh_id), 0);

        st_stop.cancel();
        shutdown.cancel();
    }
}
