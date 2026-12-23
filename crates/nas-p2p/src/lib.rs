//! Pure-Rust WebRTC DataChannel P2P transport engine for NASDroid.
//!
//! Uses `webrtc 0.21.2` (`runtime-tokio` + `crypto-ring`, zero OpenSSL / zero `aws-lc-sys`)
//! sharing the host's ambient Tokio runtime (`with_dedicated_reactor_pool_size(0)`).

pub mod protocol;
pub mod proxy;

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rand::RngCore;
use rtc_ice::mdns::MulticastDnsMode;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::sync::{mpsc, Notify};
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};
use webrtc::data_channel::{DataChannel, DataChannelEvent};
use webrtc::peer_connection::{
    PeerConnection, PeerConnectionBuilder, PeerConnectionEventHandler, RTCConfigurationBuilder,
    RTCIceCandidateInit, RTCIceGatheringState, RTCIceServer, RTCPeerConnectionState,
    RTCSessionDescription, SettingEngineBuilder,
};

use crate::protocol::{
    decode_frame, encode_error_frame, parse_and_validate_open, FrameType, DATA_CHANNEL_LABEL,
};
use crate::proxy::{
    run_loopback_http_stream, LoopbackStreamCtx, StreamBodyInput, SEND_BUFFER_HIGH_WATERMARK,
};

pub const MAX_CONCURRENT_SESSIONS: usize = 4;
pub const MAX_STREAMS_PER_SESSION: usize = 16;
pub const IDLE_SESSION_TIMEOUT: Duration = Duration::from_secs(120);
pub const UNCONNECTED_SESSION_TIMEOUT: Duration = Duration::from_secs(30);
pub const DEFAULT_ICE_GATHER_TIMEOUT: Duration = Duration::from_millis(1200);
const CLEANUP_SWEEP_INTERVAL: Duration = Duration::from_secs(15);
const STREAM_BODY_CHANNEL_CAPACITY: usize = 64;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IceServerConfig {
    pub urls: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct P2pAnswer {
    pub session_id: String,
    pub sdp: String,
}

#[derive(Debug, Error)]
pub enum P2pError {
    #[error("P2P manager is shutting down")]
    ShuttingDown,
    #[error("invalid SDP offer: {0}")]
    InvalidSdp(String),
    #[error("invalid ICE candidate: {0}")]
    InvalidCandidate(String),
    #[error("P2P session not found")]
    SessionNotFound,
    #[error("WebRTC peer setup failed: {0}")]
    WebRtc(String),
}

struct StreamHandle {
    cancel: CancellationToken,
    body_tx: Option<mpsc::Sender<StreamBodyInput>>,
}

struct PeerSession {
    session_id: String,
    local_http_port: u16,
    auth_cookie: Option<String>,
    client_ip: Mutex<Option<IpAddr>>,
    cancel: CancellationToken,
    is_connected: AtomicBool,
    closed: AtomicBool,
    created_ms: u64,
    last_activity_ms: AtomicU64,
    pc: Mutex<Option<Arc<dyn PeerConnection>>>,
    streams: Mutex<HashMap<u32, StreamHandle>>,
}

impl PeerSession {
    fn new(
        session_id: String,
        local_http_port: u16,
        auth_cookie: Option<String>,
        client_ip: Option<IpAddr>,
        cancel: CancellationToken,
    ) -> Self {
        let now = now_millis();
        Self {
            session_id,
            local_http_port,
            auth_cookie,
            client_ip: Mutex::new(client_ip),
            cancel,
            is_connected: AtomicBool::new(false),
            closed: AtomicBool::new(false),
            created_ms: now,
            last_activity_ms: AtomicU64::new(now),
            pc: Mutex::new(None),
            streams: Mutex::new(HashMap::new()),
        }
    }

    fn resolve_client_ip(&self) -> Option<String> {
        lock_unpoisoned(&self.client_ip).map(|ip| ip.to_string())
    }

    fn maybe_update_client_ip(&self, candidate: IpAddr) {
        let mut slot = lock_unpoisoned(&self.client_ip);
        let should_replace = match *slot {
            None => true,
            Some(existing) => existing.is_loopback() && !candidate.is_loopback(),
        };
        if should_replace {
            *slot = Some(candidate);
        }
    }

    fn touch(&self) {
        self.last_activity_ms.store(now_millis(), Ordering::Relaxed);
    }

    fn mark_connected(&self, counter: &AtomicUsize) {
        if !self.closed.load(Ordering::Acquire) && !self.is_connected.swap(true, Ordering::AcqRel) {
            counter.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn mark_disconnected(&self, counter: &AtomicUsize) {
        if self.is_connected.swap(false, Ordering::AcqRel) {
            counter.fetch_sub(1, Ordering::Relaxed);
        }
    }

    fn active_stream_count(&self) -> usize {
        lock_unpoisoned(&self.streams).len()
    }

    fn cancel_all_streams(&self) {
        let drained: Vec<StreamHandle> = {
            let mut guard = lock_unpoisoned(&self.streams);
            guard.drain().map(|(_, h)| h).collect()
        };
        for h in drained {
            h.cancel.cancel();
        }
    }

    async fn close_and_cleanup(&self, active_counter: &AtomicUsize) {
        if self.closed.swap(true, Ordering::AcqRel) {
            return;
        }
        self.cancel.cancel();
        self.cancel_all_streams();
        self.mark_disconnected(active_counter);
        let pc_opt = lock_unpoisoned(&self.pc).take();
        if let Some(pc) = pc_opt {
            let _ = tokio::time::timeout(Duration::from_secs(2), pc.close()).await;
        }
    }
}

struct P2pManagerInner {
    sessions: Mutex<HashMap<String, Arc<PeerSession>>>,
    active_sessions: Arc<AtomicUsize>,
    bytes_saved: Arc<AtomicU64>,
    persisted_bytes_saved: Arc<AtomicU64>,
    shutdown: CancellationToken,
    cleanup_started: AtomicBool,
    persister_started: AtomicBool,
    udp_addrs: Vec<String>,
    ice_gather_timeout: Duration,
}

#[derive(Clone)]
pub struct P2pManager {
    inner: Arc<P2pManagerInner>,
}

impl P2pManager {
    pub fn new(shutdown: CancellationToken) -> Self {
        Self::with_options(
            shutdown,
            vec!["0.0.0.0:0".to_string(), "[::]:0".to_string()],
            DEFAULT_ICE_GATHER_TIMEOUT,
        )
    }

    /// Construct a manager with explicit local UDP bind addresses and ICE gather timeout
    /// (useful for deterministic loopback tests).
    pub fn with_options(
        shutdown: CancellationToken,
        udp_addrs: Vec<String>,
        ice_gather_timeout: Duration,
    ) -> Self {
        let mgr = Self {
            inner: Arc::new(P2pManagerInner {
                sessions: Mutex::new(HashMap::new()),
                active_sessions: Arc::new(AtomicUsize::new(0)),
                bytes_saved: Arc::new(AtomicU64::new(0)),
                persisted_bytes_saved: Arc::new(AtomicU64::new(0)),
                shutdown,
                cleanup_started: AtomicBool::new(false),
                persister_started: AtomicBool::new(false),
                udp_addrs,
                ice_gather_timeout,
            }),
        };
        mgr.ensure_cleanup_task();
        mgr
    }

    fn ensure_cleanup_task(&self) {
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        if self.inner.cleanup_started.swap(true, Ordering::AcqRel) {
            return;
        }
        let weak = Arc::downgrade(&self.inner);
        let shutdown = self.inner.shutdown.clone();
        handle.spawn(async move {
            let mut interval = tokio::time::interval(CLEANUP_SWEEP_INTERVAL);
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    biased;
                    _ = shutdown.cancelled() => {
                        if let Some(inner) = weak.upgrade() {
                            let mgr = P2pManager { inner };
                            mgr.drain_and_close_all().await;
                        }
                        break;
                    }
                    _ = interval.tick() => {
                        let Some(inner) = weak.upgrade() else { break; };
                        let mgr = P2pManager { inner };
                        mgr.sweep_idle_sessions().await;
                    }
                }
            }
        });
    }

    pub fn active_sessions(&self) -> usize {
        self.inner.active_sessions.load(Ordering::Relaxed)
    }

    pub fn bytes_saved(&self) -> u64 {
        self.inner.bytes_saved.load(Ordering::Relaxed)
    }

    /// Claim the single persistence lifecycle slot for this `P2pManager`.
    /// Returns `true` exactly once so startup seeding and periodic flushing never duplicate.
    pub fn claim_persistence_slot(&self) -> bool {
        !self.inner.persister_started.swap(true, Ordering::AcqRel)
    }

    /// Seed the in-memory `bytes_saved` counter from persistent storage on startup.
    pub fn seed_bytes_saved(&self, initial: u64) {
        if initial > 0 {
            self.inner.bytes_saved.fetch_add(initial, Ordering::Relaxed);
        }
        self.inner
            .persisted_bytes_saved
            .store(initial, Ordering::Release);
    }

    /// Add incremental saved bytes (e.g. for tests) without marking them persisted.
    pub fn add_bytes_saved(&self, delta: u64) {
        if delta > 0 {
            self.inner.bytes_saved.fetch_add(delta, Ordering::Relaxed);
        }
    }

    /// Returns `true` if `bytes_saved` differs from the last persisted value.
    pub fn has_unpersisted_bytes_saved(&self) -> bool {
        self.inner.bytes_saved.load(Ordering::Acquire)
            != self.inner.persisted_bytes_saved.load(Ordering::Acquire)
    }

    /// Record the value that was just durably written to persistent storage.
    pub fn mark_bytes_saved_persisted(&self, persisted: u64) {
        self.inner
            .persisted_bytes_saved
            .store(persisted, Ordering::Release);
    }

    /// Reset the in-memory `bytes_saved` counter (and persisted baseline) to zero
    /// and return the previous value.
    pub fn reset_bytes_saved(&self) -> u64 {
        let prev = self.inner.bytes_saved.swap(0, Ordering::AcqRel);
        self.inner.persisted_bytes_saved.store(0, Ordering::Release);
        prev
    }

    pub fn session_count(&self) -> usize {
        lock_unpoisoned(&self.inner.sessions).len()
    }

    pub async fn handle_offer(
        &self,
        local_http_port: u16,
        auth_cookie: Option<String>,
        offer_sdp: String,
        ice_servers: Vec<IceServerConfig>,
    ) -> Result<P2pAnswer, P2pError> {
        self.handle_offer_with_client_ip(local_http_port, auth_cookie, None, offer_sdp, ice_servers)
            .await
    }

    pub async fn handle_offer_with_client_ip(
        &self,
        local_http_port: u16,
        auth_cookie: Option<String>,
        client_ip: Option<String>,
        offer_sdp: String,
        ice_servers: Vec<IceServerConfig>,
    ) -> Result<P2pAnswer, P2pError> {
        if self.inner.shutdown.is_cancelled() {
            return Err(P2pError::ShuttingDown);
        }
        self.ensure_cleanup_task();

        let trimmed_sdp = offer_sdp.trim();
        if trimmed_sdp.is_empty() {
            return Err(P2pError::InvalidSdp("empty SDP offer".to_string()));
        }
        let offer = RTCSessionDescription::offer(offer_sdp)
            .map_err(|e| P2pError::InvalidSdp(e.to_string()))?;

        let rtc_ice_servers: Vec<RTCIceServer> = ice_servers
            .into_iter()
            .filter(|s| !s.urls.is_empty())
            .map(|s| RTCIceServer {
                urls: s.urls,
                ..Default::default()
            })
            .collect();

        let parsed_client_ip = client_ip.as_deref().and_then(parse_valid_client_ip);
        let session_id = generate_session_id();
        let session = Arc::new(PeerSession::new(
            session_id.clone(),
            local_http_port,
            auth_cookie,
            parsed_client_ip,
            self.inner.shutdown.child_token(),
        ));

        let gather_done = Arc::new(AtomicBool::new(false));
        let gather_notify = Arc::new(Notify::new());

        let handler = Arc::new(SessionEventHandler {
            manager: self.clone(),
            session: Arc::clone(&session),
            gather_done: Arc::clone(&gather_done),
            gather_notify: Arc::clone(&gather_notify),
        });

        let pc = build_peer_connection(rtc_ice_servers, handler, self.inner.udp_addrs.clone())
            .await
            .map_err(|e| P2pError::WebRtc(e.to_string()))?;

        {
            let mut slot = lock_unpoisoned(&session.pc);
            *slot = Some(Arc::clone(&pc));
        }

        if let Err(e) = pc.set_remote_description(offer).await {
            session.close_and_cleanup(&self.inner.active_sessions).await;
            return Err(P2pError::InvalidSdp(e.to_string()));
        }

        let answer = match pc.create_answer(None).await {
            Ok(a) => a,
            Err(e) => {
                session.close_and_cleanup(&self.inner.active_sessions).await;
                return Err(P2pError::WebRtc(format!("create_answer failed: {e}")));
            }
        };

        let gather_waiter = gather_notify.notified();
        tokio::pin!(gather_waiter);
        gather_waiter.as_mut().enable();

        if let Err(e) = pc.set_local_description(answer).await {
            session.close_and_cleanup(&self.inner.active_sessions).await;
            return Err(P2pError::WebRtc(format!(
                "set_local_description failed: {e}"
            )));
        }

        if !gather_done.load(Ordering::Acquire) {
            let timeout = self.inner.ice_gather_timeout;
            tokio::select! {
                biased;
                _ = session.cancel.cancelled() => {
                    session.close_and_cleanup(&self.inner.active_sessions).await;
                    return Err(P2pError::ShuttingDown);
                }
                _ = tokio::time::timeout(timeout, gather_waiter) => {}
            }
        }

        let Some(local_desc) = pc.local_description().await else {
            session.close_and_cleanup(&self.inner.active_sessions).await;
            return Err(P2pError::WebRtc(
                "local_description unavailable after gathering".to_string(),
            ));
        };

        // Insert session into registry, evicting oldest idle sessions if over MAX_CONCURRENT_SESSIONS.
        let evicted = {
            let mut map = lock_unpoisoned(&self.inner.sessions);
            let mut to_evict = Vec::new();
            while map.len() >= MAX_CONCURRENT_SESSIONS {
                let candidate = map
                    .iter()
                    .min_by_key(|(_, s)| {
                        let busy = if s.active_stream_count() > 0 { 1u8 } else { 0u8 };
                        (busy, s.last_activity_ms.load(Ordering::Relaxed))
                    })
                    .map(|(id, _)| id.clone());
                match candidate {
                    Some(old_id) => {
                        if let Some(old_sess) = map.remove(&old_id) {
                            to_evict.push(old_sess);
                        }
                    }
                    None => break,
                }
            }
            map.insert(session_id.clone(), Arc::clone(&session));
            to_evict
        };

        for old in evicted {
            let counter = Arc::clone(&self.inner.active_sessions);
            tokio::spawn(async move {
                old.close_and_cleanup(&counter).await;
            });
        }

        Ok(P2pAnswer {
            session_id,
            sdp: local_desc.sdp,
        })
    }

    pub async fn add_ice_candidate(
        &self,
        session_id: &str,
        candidate: String,
        sdp_mid: Option<String>,
        sdp_mline_index: Option<u16>,
    ) -> Result<(), P2pError> {
        let session = {
            let map = lock_unpoisoned(&self.inner.sessions);
            map.get(session_id).cloned()
        }
        .ok_or(P2pError::SessionNotFound)?;

        session.touch();
        if candidate.trim().is_empty() {
            return Ok(());
        }

        let pc = lock_unpoisoned(&session.pc)
            .clone()
            .ok_or(P2pError::SessionNotFound)?;

        pc.add_ice_candidate(RTCIceCandidateInit {
            candidate,
            sdp_mid,
            sdp_mline_index,
            ..Default::default()
        })
        .await
        .map_err(|e| P2pError::InvalidCandidate(e.to_string()))
    }

    pub async fn close_session(&self, session_id: &str) -> bool {
        let removed = {
            let mut map = lock_unpoisoned(&self.inner.sessions);
            map.remove(session_id)
        };
        if let Some(session) = removed {
            session.close_and_cleanup(&self.inner.active_sessions).await;
            true
        } else {
            false
        }
    }

    pub async fn shutdown_all(&self) {
        self.inner.shutdown.cancel();
        self.drain_and_close_all().await;
    }

    async fn drain_and_close_all(&self) {
        let all: Vec<Arc<PeerSession>> = {
            let mut map = lock_unpoisoned(&self.inner.sessions);
            map.drain().map(|(_, s)| s).collect()
        };
        for session in all {
            session.close_and_cleanup(&self.inner.active_sessions).await;
        }
    }

    async fn sweep_idle_sessions(&self) {
        let now = now_millis();
        let idle_ms = IDLE_SESSION_TIMEOUT.as_millis() as u64;
        let unconnected_ms = UNCONNECTED_SESSION_TIMEOUT.as_millis() as u64;

        let expired: Vec<Arc<PeerSession>> = {
            let mut map = lock_unpoisoned(&self.inner.sessions);
            let expired_ids: Vec<String> = map
                .iter()
                .filter(|(_, s)| {
                    if s.closed.load(Ordering::Acquire) {
                        return true;
                    }
                    let connected = s.is_connected.load(Ordering::Acquire);
                    if !connected {
                        return now.saturating_sub(s.created_ms) >= unconnected_ms;
                    }
                    s.active_stream_count() == 0
                        && now.saturating_sub(s.last_activity_ms.load(Ordering::Relaxed)) >= idle_ms
                })
                .map(|(id, _)| id.clone())
                .collect();

            expired_ids
                .into_iter()
                .filter_map(|id| map.remove(&id))
                .collect()
        };

        for session in expired {
            debug!(session_id = %session.session_id, "evicting idle P2P session");
            session.close_and_cleanup(&self.inner.active_sessions).await;
        }
    }

    fn spawn_evict_session(&self, session_id: String) {
        let mgr = self.clone();
        tokio::spawn(async move {
            let _ = mgr.close_session(&session_id).await;
        });
    }
}

async fn build_peer_connection(
    ice_servers: Vec<RTCIceServer>,
    handler: Arc<dyn PeerConnectionEventHandler>,
    udp_addrs: Vec<String>,
) -> webrtc::error::Result<Arc<dyn PeerConnection>> {
    let config = RTCConfigurationBuilder::new()
        .with_ice_servers(ice_servers.clone())
        .build();

    let primary = PeerConnectionBuilder::new()
        .with_configuration(config)
        .with_handler(Arc::clone(&handler))
        .with_udp_addrs(udp_addrs.clone())
        .with_dedicated_reactor_pool_size(0)
        .with_data_channel_send_buffer_limit(SEND_BUFFER_HIGH_WATERMARK)
        .build()
        .await;

    match primary {
        Ok(pc) => Ok(Arc::new(pc)),
        Err(first_err) => {
            // Cellular-only Android / sandboxed hosts may reject joining the mDNS multicast
            // group (224.0.0.251:5353). Fall back cleanly to MulticastDnsMode::Disabled so
            // Host IPv4/IPv6 + STUN srflx candidates still work.
            warn!("P2P PeerConnection build with mDNS failed ({first_err}); retrying with mDNS disabled");
            let fallback_config = RTCConfigurationBuilder::new()
                .with_ice_servers(ice_servers)
                .build();
            let setting_engine = SettingEngineBuilder::new()
                .with_multicast_dns_mode(MulticastDnsMode::Disabled)
                .build();
            let pc = PeerConnectionBuilder::new()
                .with_configuration(fallback_config)
                .with_setting_engine(setting_engine)
                .with_handler(handler)
                .with_udp_addrs(udp_addrs)
                .with_dedicated_reactor_pool_size(0)
                .with_data_channel_send_buffer_limit(SEND_BUFFER_HIGH_WATERMARK)
                .build()
                .await?;
            Ok(Arc::new(pc))
        }
    }
}

struct SessionEventHandler {
    manager: P2pManager,
    session: Arc<PeerSession>,
    gather_done: Arc<AtomicBool>,
    gather_notify: Arc<Notify>,
}

#[async_trait::async_trait]
impl PeerConnectionEventHandler for SessionEventHandler {
    async fn on_ice_gathering_state_change(&self, state: RTCIceGatheringState) {
        if state == RTCIceGatheringState::Complete {
            self.gather_done.store(true, Ordering::Release);
            self.gather_notify.notify_waiters();
        }
    }

    async fn on_connection_state_change(&self, state: RTCPeerConnectionState) {
        match state {
            RTCPeerConnectionState::Connected => {
                self.session.touch();
                self.session
                    .mark_connected(&self.manager.inner.active_sessions);
                let sess = Arc::clone(&self.session);
                tokio::spawn(async move {
                    let pc = lock_unpoisoned(&sess.pc).clone();
                    if let Some(pc) = pc {
                        if let Some(remote_ip) = resolve_ice_remote_ip(&pc).await {
                            sess.maybe_update_client_ip(remote_ip);
                        }
                    }
                });
            }
            RTCPeerConnectionState::Disconnected => {
                self.session
                    .mark_disconnected(&self.manager.inner.active_sessions);
            }
            RTCPeerConnectionState::Failed | RTCPeerConnectionState::Closed => {
                self.gather_done.store(true, Ordering::Release);
                self.gather_notify.notify_waiters();
                self.manager
                    .spawn_evict_session(self.session.session_id.clone());
            }
            _ => {}
        }
    }

    async fn on_data_channel(&self, dc: Arc<dyn DataChannel>) {
        // Must spawn immediately: awaiting dc.poll() here would stall the WebRTC driver loop.
        let manager = self.manager.clone();
        let session = Arc::clone(&self.session);
        tokio::spawn(async move {
            run_data_channel_mux(manager, session, dc).await;
        });
    }
}

async fn run_data_channel_mux(
    manager: P2pManager,
    session: Arc<PeerSession>,
    dc: Arc<dyn DataChannel>,
) {
    let label = match dc.label().await {
        Ok(l) => l,
        Err(_) => return,
    };
    if label != DATA_CHANNEL_LABEL {
        debug!(session_id = %session.session_id, label = %label, "ignoring non-nas-data DataChannel");
        return;
    }

    session.touch();
    session.mark_connected(&manager.inner.active_sessions);

    loop {
        let ev = tokio::select! {
            biased;
            _ = session.cancel.cancelled() => break,
            ev = dc.poll() => ev,
        };
        let Some(event) = ev else {
            break;
        };
        match event {
            DataChannelEvent::OnOpen => {
                session.touch();
                session.mark_connected(&manager.inner.active_sessions);
            }
            DataChannelEvent::OnMessage(msg) => {
                session.touch();
                let frame = match decode_frame(&msg.data) {
                    Ok(f) => f,
                    Err(e) => {
                        debug!(session_id = %session.session_id, err = %e, "ignoring malformed P2P frame");
                        continue;
                    }
                };
                handle_mux_frame(&manager, &session, &dc, frame).await;
            }
            DataChannelEvent::OnClose | DataChannelEvent::OnClosing | DataChannelEvent::OnError => {
                break;
            }
            _ => {}
        }
    }

    let _ = manager.close_session(&session.session_id).await;
}

async fn handle_mux_frame(
    manager: &P2pManager,
    session: &Arc<PeerSession>,
    dc: &Arc<dyn DataChannel>,
    frame: crate::protocol::Frame,
) {
    let stream_id = frame.stream_id;
    match frame.frame_type {
        FrameType::Open => {
            let validated = match parse_and_validate_open(&frame.payload) {
                Ok(v) => v,
                Err(e) => {
                    let err_frame = encode_error_frame(stream_id, &e.to_string());
                    let _ = dc.send(err_frame).await;
                    return;
                }
            };

            let (body_tx, body_rx) = mpsc::channel(STREAM_BODY_CHANNEL_CAPACITY);
            let stream_cancel = session.cancel.child_token();

            let reject_reason: Option<&'static str> = {
                let mut map = lock_unpoisoned(&session.streams);
                if map.contains_key(&stream_id) {
                    Some("duplicate stream id")
                } else if map.len() >= MAX_STREAMS_PER_SESSION {
                    Some("too many concurrent streams")
                } else {
                    map.insert(
                        stream_id,
                        StreamHandle {
                            cancel: stream_cancel.clone(),
                            body_tx: Some(body_tx),
                        },
                    );
                    None
                }
            };
            if let Some(reason) = reject_reason {
                let err_frame = encode_error_frame(stream_id, reason);
                let _ = dc.send(err_frame).await;
                return;
            }

            let session_ref = Arc::clone(session);
            let dc_ref = Arc::clone(dc);
            let bytes_saved = Arc::clone(&manager.inner.bytes_saved);
            let touch_sess = Arc::clone(session);
            let touch_fn: Arc<dyn Fn() + Send + Sync> = Arc::new(move || touch_sess.touch());
            let local_port = session.local_http_port;
            let auth_cookie = session.auth_cookie.clone();
            let client_ip = session.resolve_client_ip();

            tokio::spawn(async move {
                run_loopback_http_stream(
                    LoopbackStreamCtx {
                        stream_id,
                        local_http_port: local_port,
                        auth_cookie,
                        client_ip,
                        dc: dc_ref,
                        cancel: stream_cancel,
                        bytes_saved,
                        touch: touch_fn,
                    },
                    validated,
                    body_rx,
                )
                .await;
                lock_unpoisoned(&session_ref.streams).remove(&stream_id);
            });
        }
        FrameType::Data => {
            let len = frame.payload.len() as u64;
            if len > 0 {
                manager
                    .inner
                    .bytes_saved
                    .fetch_add(len, Ordering::Relaxed);
            }
            let target = {
                let map = lock_unpoisoned(&session.streams);
                map.get(&stream_id)
                    .and_then(|h| h.body_tx.as_ref().map(|tx| (tx.clone(), h.cancel.clone())))
            };
            if let Some((tx, stream_cancel)) = target {
                tokio::select! {
                    biased;
                    _ = stream_cancel.cancelled() => {}
                    _ = session.cancel.cancelled() => {}
                    _ = tx.send(StreamBodyInput::Data(frame.payload)) => {}
                }
            }
        }
        FrameType::End => {
            let target = {
                let mut map = lock_unpoisoned(&session.streams);
                map.get_mut(&stream_id)
                    .and_then(|h| h.body_tx.take().map(|tx| (tx, h.cancel.clone())))
            };
            if let Some((tx, stream_cancel)) = target {
                tokio::select! {
                    biased;
                    _ = stream_cancel.cancelled() => {}
                    _ = session.cancel.cancelled() => {}
                    _ = tx.send(StreamBodyInput::End) => {}
                }
            }
        }
        FrameType::Cancel => {
            let removed = lock_unpoisoned(&session.streams).remove(&stream_id);
            if let Some(handle) = removed {
                handle.cancel.cancel();
            }
        }
        FrameType::Head | FrameType::Error => {}
    }
}

fn parse_valid_client_ip(raw: &str) -> Option<IpAddr> {
    let trimmed = raw.trim().trim_matches(|c| c == '[' || c == ']');
    let parsed = trimmed.parse::<IpAddr>().ok()?;
    Some(match parsed {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
    })
}

async fn resolve_ice_remote_ip(pc: &Arc<dyn PeerConnection>) -> Option<IpAddr> {
    let sctp = pc.sctp().await?;
    let pair = sctp
        .transport()
        .ice_transport()
        .get_selected_candidate_pair()
        .await
        .ok()??;
    parse_valid_client_ip(&pair.remote().address)
}

fn generate_session_id() -> String {
    let mut bytes = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut bytes);
    hex::encode(bytes)
}

fn now_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn lock_unpoisoned<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    match m.lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    }
}
