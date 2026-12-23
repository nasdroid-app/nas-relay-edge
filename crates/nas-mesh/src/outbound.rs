use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};

use nas_proto::{ControlFrame, WireFrame};
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;

/// Maximum queued control frames (`Ping`, `Pong`, `StreamOpen`, `StreamClose`, `QuotaStatus`).
pub(crate) const CONTROL_QUEUE_CAP: usize = 512;

/// Per-stream outbound data queue depth on the phone (`24 * 16 KiB = 384 KiB`).
/// Small enough to prevent loopback bufferbloat while preserving full WAN throughput.
pub(crate) const PHONE_STREAM_OUT_CAP: usize = 24;

/// Per-stream outbound data queue depth on `relay-edge` (`32 * 16 KiB = 512 KiB`).
pub(crate) const RELAY_STREAM_OUT_CAP: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TryControlError {
    Full,
    Closed,
}

struct StreamOutQueue {
    gen_id: u64,
    frames: VecDeque<WireFrame>,
    /// True once the stream producer finished normally (EOF) and wants a trailing
    /// `ControlFrame::StreamClose` emitted strictly AFTER all queued `frames` are sent.
    eof_close: bool,
    /// True while `stream_id` is currently scheduled in `ready_streams`.
    in_ready: bool,
    /// Wakes the producer waiting for space in this stream's bounded queue (or on abort/close).
    space_notify: Arc<Notify>,
}

struct OutboundState {
    closed: bool,
    next_gen: u64,
    control: VecDeque<WireFrame>,
    streams: HashMap<u32, StreamOutQueue>,
    ready_streams: VecDeque<u32>,
}

struct OutboundInner {
    per_stream_cap: usize,
    control_cap: usize,
    state: Mutex<OutboundState>,
    reader_notify: Notify,
    control_space_notify: Notify,
}

impl OutboundInner {
    fn close(&self) {
        let mut notifies = Vec::new();
        if let Ok(mut st) = self.state.lock() {
            if st.closed {
                return;
            }
            st.closed = true;
            st.control.clear();
            st.ready_streams.clear();
            for (_, q) in st.streams.drain() {
                notifies.push(q.space_notify);
            }
        }
        for n in notifies {
            n.notify_waiters();
        }
        self.control_space_notify.notify_waiters();
        self.reader_notify.notify_waiters();
    }
}

/// Priority + per-stream round-robin fair outbound scheduler for a reverse tunnel.
///
/// Scheduling guarantees:
/// 1. Control frames (`Ping`, `Pong`, `StreamOpen`, immediate `StreamClose`, `QuotaStatus`)
///    always have strict priority over `StreamData` frames.
/// 2. Each active stream has its own bounded `StreamData` queue (`per_stream_cap` frames)
///    drained in round-robin order so one busy video stream can never starve control frames
///    or another stream.
/// 3. Aborting a stream (`abort_stream`) immediately evicts every queued `StreamData` frame
///    for that stream and wakes any blocked producer so zero stale frames hit the TLS wire.
/// 4. Graceful completion (`StreamOutboundHandle::finish`) preserves ordering so all queued
///    `StreamData` frames for that stream are emitted BEFORE its trailing `StreamClose`.
#[derive(Clone)]
pub(crate) struct TunnelOutbound {
    inner: Arc<OutboundInner>,
}

pub(crate) struct TunnelOutboundRx {
    inner: Arc<OutboundInner>,
}

#[derive(Clone)]
pub(crate) struct StreamOutboundHandle {
    outbound: TunnelOutbound,
    stream_id: u32,
    gen_id: u64,
    space_notify: Arc<Notify>,
}

pub(crate) fn tunnel_outbound_channel(
    per_stream_cap: usize,
) -> (TunnelOutbound, TunnelOutboundRx) {
    tunnel_outbound_channel_with_caps(per_stream_cap, CONTROL_QUEUE_CAP)
}

pub(crate) fn tunnel_outbound_channel_with_caps(
    per_stream_cap: usize,
    control_cap: usize,
) -> (TunnelOutbound, TunnelOutboundRx) {
    let inner = Arc::new(OutboundInner {
        per_stream_cap: per_stream_cap.max(1),
        control_cap: control_cap.max(1),
        state: Mutex::new(OutboundState {
            closed: false,
            next_gen: 1,
            control: VecDeque::new(),
            streams: HashMap::new(),
            ready_streams: VecDeque::new(),
        }),
        reader_notify: Notify::new(),
        control_space_notify: Notify::new(),
    });
    (
        TunnelOutbound {
            inner: inner.clone(),
        },
        TunnelOutboundRx { inner },
    )
}

impl TunnelOutbound {
    /// Register a per-stream outbound queue synchronously before spawning the stream task.
    pub(crate) fn register_stream(&self, stream_id: u32) -> StreamOutboundHandle {
        let space_notify = Arc::new(Notify::new());
        let mut old_notify = None;
        let mut gen_id = 0;
        if let Ok(mut st) = self.inner.state.lock() {
            if !st.closed {
                gen_id = st.next_gen;
                st.next_gen = st.next_gen.wrapping_add(1).max(1);
                if let Some(prev) = st.streams.insert(
                    stream_id,
                    StreamOutQueue {
                        gen_id,
                        frames: VecDeque::new(),
                        eof_close: false,
                        in_ready: false,
                        space_notify: space_notify.clone(),
                    },
                ) {
                    old_notify = Some(prev.space_notify);
                }
            }
        }
        if let Some(n) = old_notify {
            n.notify_waiters();
        }
        StreamOutboundHandle {
            outbound: self.clone(),
            stream_id,
            gen_id,
            space_notify,
        }
    }

    /// Non-blocking strict-priority enqueue for control frames (safe inside tunnel reader loops).
    pub(crate) fn try_send_control(&self, frame: WireFrame) -> Result<(), TryControlError> {
        let Ok(mut st) = self.inner.state.lock() else {
            return Err(TryControlError::Closed);
        };
        if st.closed {
            return Err(TryControlError::Closed);
        }
        if st.control.len() >= self.inner.control_cap {
            return Err(TryControlError::Full);
        }
        st.control.push_back(frame);
        drop(st);
        self.inner.reader_notify.notify_one();
        Ok(())
    }

    /// Async strict-priority enqueue for control frames, waiting for control queue capacity.
    pub(crate) async fn send_control(&self, frame: WireFrame) -> Result<(), ()> {
        let mut pending = Some(frame);
        loop {
            let notified = self.inner.control_space_notify.notified();
            tokio::pin!(notified);
            {
                let mut st = self.inner.state.lock().map_err(|_| ())?;
                if st.closed {
                    return Err(());
                }
                if st.control.len() < self.inner.control_cap {
                    st.control.push_back(pending.take().unwrap());
                    drop(st);
                    self.inner.reader_notify.notify_one();
                    return Ok(());
                }
                // Register waiter while holding the lock to prevent lost wakeups.
                notified.as_mut().enable();
            }
            notified.await;
        }
    }

    /// Immediately evict all queued outbound `StreamData` frames for `stream_id` and wake
    /// any blocked producer. When `send_close` is true, also enqueues a high-priority
    /// `ControlFrame::StreamClose { stream_id }`.
    pub(crate) fn abort_stream(&self, stream_id: u32, send_close: bool) {
        let mut wake_producer = None;
        let mut wake_reader = false;
        if let Ok(mut st) = self.inner.state.lock() {
            if let Some(removed) = st.streams.remove(&stream_id) {
                wake_producer = Some(removed.space_notify);
            }
            if send_close && !st.closed && st.control.len() < self.inner.control_cap {
                st.control
                    .push_back(WireFrame::Control(ControlFrame::StreamClose { stream_id }));
                wake_reader = true;
            }
        }
        if let Some(n) = wake_producer {
            n.notify_waiters();
        }
        if wake_reader {
            self.inner.reader_notify.notify_one();
        }
    }

    /// Close the scheduler, dropping all pending frames and waking all blocked tasks.
    pub(crate) fn close(&self) {
        self.inner.close();
    }

    #[cfg(test)]
    pub(crate) fn stream_queued_len(&self, stream_id: u32) -> usize {
        self.inner
            .state
            .lock()
            .ok()
            .and_then(|st| st.streams.get(&stream_id).map(|q| q.frames.len()))
            .unwrap_or(0)
    }
}

impl StreamOutboundHandle {
    /// Enqueue a `StreamData` frame into this stream's bounded queue, waiting for per-stream
    /// space or aborting immediately if `cancel` fires or the stream is evicted.
    pub(crate) async fn send_data(
        &self,
        frame: WireFrame,
        cancel: &CancellationToken,
    ) -> Result<(), ()> {
        let mut pending = Some(frame);
        loop {
            if cancel.is_cancelled() {
                return Err(());
            }
            let notified = self.space_notify.notified();
            tokio::pin!(notified);
            {
                let mut st = self.outbound.inner.state.lock().map_err(|_| ())?;
                if st.closed {
                    return Err(());
                }
                let Some(q) = st
                    .streams
                    .get_mut(&self.stream_id)
                    .filter(|q| q.gen_id == self.gen_id)
                else {
                    return Err(());
                };
                if q.eof_close {
                    return Err(());
                }
                if q.frames.len() < self.outbound.inner.per_stream_cap {
                    q.frames.push_back(pending.take().unwrap());
                    if !q.in_ready {
                        q.in_ready = true;
                        st.ready_streams.push_back(self.stream_id);
                    }
                    drop(st);
                    self.outbound.inner.reader_notify.notify_one();
                    return Ok(());
                }
                // Register waiter while holding the lock to prevent lost wakeups.
                notified.as_mut().enable();
            }
            tokio::select! {
                biased;
                _ = cancel.cancelled() => return Err(()),
                _ = notified => {}
            }
        }
    }

    /// Mark normal EOF for this stream so that a trailing `ControlFrame::StreamClose` is emitted
    /// strictly AFTER every already-queued `StreamData` frame for this stream has been sent.
    /// If the stream was already aborted remotely, this is a no-op.
    pub(crate) fn finish(&self) {
        let mut wake_producer = None;
        let mut wake_reader = false;
        if let Ok(mut st) = self.outbound.inner.state.lock() {
            if st.closed {
                return;
            }
            let matches_gen = st
                .streams
                .get(&self.stream_id)
                .map(|q| q.gen_id == self.gen_id)
                .unwrap_or(false);
            if !matches_gen {
                return;
            }
            let empty_and_ctrl_room = st
                .streams
                .get(&self.stream_id)
                .map(|q| q.frames.is_empty())
                .unwrap_or(false)
                && st.control.len() < self.outbound.inner.control_cap;
            if empty_and_ctrl_room {
                if let Some(removed) = st.streams.remove(&self.stream_id) {
                    wake_producer = Some(removed.space_notify);
                }
                st.control
                    .push_back(WireFrame::Control(ControlFrame::StreamClose {
                        stream_id: self.stream_id,
                    }));
                wake_reader = true;
            } else if let Some(q) = st.streams.get_mut(&self.stream_id) {
                q.eof_close = true;
                if !q.in_ready {
                    q.in_ready = true;
                    st.ready_streams.push_back(self.stream_id);
                }
                wake_reader = true;
            }
        }
        if let Some(n) = wake_producer {
            n.notify_waiters();
        }
        if wake_reader {
            self.outbound.inner.reader_notify.notify_one();
        }
    }

    /// Immediately abort this stream generation, dropping any queued frames.
    pub(crate) fn abort(&self, send_close: bool) {
        let mut wake_producer = None;
        let mut wake_reader = false;
        if let Ok(mut st) = self.outbound.inner.state.lock() {
            let matches_gen = st
                .streams
                .get(&self.stream_id)
                .map(|q| q.gen_id == self.gen_id)
                .unwrap_or(false);
            if matches_gen {
                if let Some(removed) = st.streams.remove(&self.stream_id) {
                    wake_producer = Some(removed.space_notify);
                }
                if send_close && !st.closed && st.control.len() < self.outbound.inner.control_cap {
                    st.control
                        .push_back(WireFrame::Control(ControlFrame::StreamClose {
                            stream_id: self.stream_id,
                        }));
                    wake_reader = true;
                }
            }
        }
        if let Some(n) = wake_producer {
            n.notify_waiters();
        }
        if wake_reader {
            self.outbound.inner.reader_notify.notify_one();
        }
    }
}

impl TunnelOutboundRx {
    pub(crate) async fn recv(&mut self) -> Option<WireFrame> {
        loop {
            let notified = self.inner.reader_notify.notified();
            tokio::pin!(notified);
            {
                let mut st = self.inner.state.lock().ok()?;
                // 1. Strict priority for control frames.
                if let Some(ctrl) = st.control.pop_front() {
                    drop(st);
                    self.inner.control_space_notify.notify_waiters();
                    return Some(ctrl);
                }
                // 2. Round-robin fair scheduling across active ready streams.
                while let Some(stream_id) = st.ready_streams.pop_front() {
                    let Some(q) = st.streams.get_mut(&stream_id) else {
                        continue;
                    };
                    if let Some(frame) = q.frames.pop_front() {
                        let space_notify = q.space_notify.clone();
                        if !q.frames.is_empty() || q.eof_close {
                            st.ready_streams.push_back(stream_id);
                        } else {
                            q.in_ready = false;
                        }
                        drop(st);
                        space_notify.notify_waiters();
                        return Some(frame);
                    }
                    if q.eof_close {
                        let space_notify = q.space_notify.clone();
                        st.streams.remove(&stream_id);
                        drop(st);
                        space_notify.notify_waiters();
                        return Some(WireFrame::Control(ControlFrame::StreamClose { stream_id }));
                    }
                    q.in_ready = false;
                }
                if st.closed {
                    return None;
                }
                // Register waiter while holding the lock to prevent lost wakeups.
                notified.as_mut().enable();
            }
            notified.await;
        }
    }
}

impl Drop for TunnelOutboundRx {
    fn drop(&mut self) {
        self.inner.close();
    }
}
