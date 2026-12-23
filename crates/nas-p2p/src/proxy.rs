//! Streaming loopback HTTP/1.1 proxy bridging a multiplexed `"nas-data"` stream to `127.0.0.1:<port>`.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use webrtc::data_channel::DataChannel;

use crate::protocol::{
    encode_error_frame, encode_frame, encode_head_frame, is_hop_by_hop_response_header,
    is_valid_http_header_value, FrameType, ValidatedOpenRequest, MAX_DATA_CHUNK_BYTES,
};

/// Watermark for DataChannel send-buffer pacing (`2 MiB`).
/// Sized to fill modern browser SCTP receive windows (1-4 MiB) on high-RTT WAN links
/// while bounding worst-case memory across `MAX_CONCURRENT_SESSIONS` (4 x 2 MiB = 8 MiB).
pub const SEND_BUFFER_HIGH_WATERMARK: usize = 2 * 1024 * 1024;
const MAX_RESPONSE_HEADER_BYTES: usize = 64 * 1024;
const MAX_RESPONSE_HEADER_LINES: usize = 128;
const LOOPBACK_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug)]
pub enum StreamBodyInput {
    Data(Bytes),
    End,
}

#[derive(Debug)]
enum ProxyErr {
    Cancelled,
    ChannelClosed,
    Transport(String),
}

pub async fn send_paced_frame(
    dc: &Arc<dyn DataChannel>,
    frame: BytesMut,
    cancel: &CancellationToken,
    _pace_backpressure: bool,
) -> Result<(), ()> {
    if cancel.is_cancelled() {
        return Err(());
    }
    // `webrtc` enforces `data_channel_send_buffer_limit` inside `dc.send()` via its
    // event-driven `writable()` notifier (zero sleep polling, single pacing path).
    tokio::select! {
        biased;
        _ = cancel.cancelled() => Err(()),
        res = dc.send(frame) => res.map_err(|_| ()),
    }
}

pub struct LoopbackStreamCtx {
    pub stream_id: u32,
    pub local_http_port: u16,
    pub auth_cookie: Option<String>,
    pub client_ip: Option<String>,
    pub dc: Arc<dyn DataChannel>,
    pub cancel: CancellationToken,
    pub bytes_saved: Arc<AtomicU64>,
    pub touch: Arc<dyn Fn() + Send + Sync>,
}

pub async fn run_loopback_http_stream(
    ctx: LoopbackStreamCtx,
    req: ValidatedOpenRequest,
    body_rx: mpsc::Receiver<StreamBodyInput>,
) {
    match run_loopback_inner(&ctx, req, body_rx).await {
        Ok(()) | Err(ProxyErr::Cancelled) | Err(ProxyErr::ChannelClosed) => {}
        Err(ProxyErr::Transport(msg)) => {
            if !ctx.cancel.is_cancelled() {
                let err_frame = encode_error_frame(ctx.stream_id, &msg);
                let _ = tokio::time::timeout(Duration::from_secs(2), ctx.dc.send(err_frame)).await;
            }
        }
    }
}

async fn run_loopback_inner(
    ctx: &LoopbackStreamCtx,
    req: ValidatedOpenRequest,
    mut body_rx: mpsc::Receiver<StreamBodyInput>,
) -> Result<(), ProxyErr> {
    let stream_id = ctx.stream_id;
    let local_http_port = ctx.local_http_port;
    let auth_cookie = &ctx.auth_cookie;
    let client_ip = &ctx.client_ip;
    let dc = &ctx.dc;
    let cancel = &ctx.cancel;
    let bytes_saved = &ctx.bytes_saved;
    let touch = &ctx.touch;
    let connect_fut = TcpStream::connect(("127.0.0.1", local_http_port));
    let tcp = tokio::select! {
        biased;
        _ = cancel.cancelled() => return Err(ProxyErr::Cancelled),
        res = tokio::time::timeout(LOOPBACK_CONNECT_TIMEOUT, connect_fut) => {
            match res {
                Ok(Ok(stream)) => stream,
                Ok(Err(e)) => return Err(ProxyErr::Transport(format!("loopback connect failed: {e}"))),
                Err(_) => return Err(ProxyErr::Transport("loopback connect timeout".to_string())),
            }
        }
    };
    let _ = tcp.set_nodelay(true);

    let (read_half, mut write_half) = tcp.into_split();

    let method_has_body = matches!(req.method, "PUT" | "POST");
    let use_chunked_req = method_has_body && req.content_length.is_none();

    let mut head_wire = String::with_capacity(512);
    head_wire.push_str(req.method);
    head_wire.push(' ');
    head_wire.push_str(&req.path);
    head_wire.push_str(" HTTP/1.1\r\n");
    head_wire.push_str(&format!("Host: 127.0.0.1:{local_http_port}\r\n"));
    head_wire.push_str("Connection: close\r\n");
    head_wire.push_str("X-NASDroid-P2P: 1\r\n");
    if let Some(ref ip) = client_ip {
        let trimmed = ip.trim();
        if !trimmed.is_empty() && is_valid_http_header_value(trimmed) {
            head_wire.push_str("X-Forwarded-For: ");
            head_wire.push_str(trimmed);
            head_wire.push_str("\r\n");
            head_wire.push_str("X-Real-IP: ");
            head_wire.push_str(trimmed);
            head_wire.push_str("\r\n");
        }
    }
    if let Some(ref cookie) = auth_cookie {
        let trimmed = cookie.trim();
        if !trimmed.is_empty() && is_valid_http_header_value(trimmed) {
            head_wire.push_str("Cookie: ");
            head_wire.push_str(trimmed);
            head_wire.push_str("\r\n");
        }
    }
    for (k, v) in &req.headers {
        head_wire.push_str(k);
        head_wire.push_str(": ");
        head_wire.push_str(v);
        head_wire.push_str("\r\n");
    }
    if let Some(cl) = req.content_length {
        head_wire.push_str(&format!("Content-Length: {cl}\r\n"));
    } else if use_chunked_req {
        head_wire.push_str("Transfer-Encoding: chunked\r\n");
    }
    head_wire.push_str("\r\n");

    tokio::select! {
        biased;
        _ = cancel.cancelled() => return Err(ProxyErr::Cancelled),
        res = write_half.write_all(head_wire.as_bytes()) => {
            res.map_err(|e| ProxyErr::Transport(format!("loopback write headers failed: {e}")))?;
        }
    }

    let writer_cancel = cancel.child_token();
    let expected_cl = req.content_length;
    let (writer_task, write_half_guard) = if method_has_body && expected_cl != Some(0) {
        let w_cancel = writer_cancel.clone();
        let w_touch = Arc::clone(touch);
        let handle = tokio::spawn(async move {
            let mut written: u64 = 0;
            let mut saw_end = false;
            loop {
                let item = tokio::select! {
                    biased;
                    _ = w_cancel.cancelled() => return Ok::<(), Option<String>>(()),
                    maybe = body_rx.recv() => maybe,
                };
                match item {
                    Some(StreamBodyInput::Data(chunk)) => {
                        if chunk.is_empty() {
                            continue;
                        }
                        w_touch();
                        if let Some(cl) = expected_cl {
                            if written.saturating_add(chunk.len() as u64) > cl {
                                let _ = write_half.shutdown().await;
                                return Err(Some("request body exceeds content-length".to_string()));
                            }
                            let write_res = tokio::select! {
                                biased;
                                _ = w_cancel.cancelled() => return Ok(()),
                                r = write_half.write_all(&chunk) => r,
                            };
                            if write_res.is_err() {
                                // Server may have already sent an early HTTP error response.
                                return Ok(());
                            }
                            written = written.saturating_add(chunk.len() as u64);
                            if written == cl {
                                break;
                            }
                        } else {
                            let prefix = format!("{:x}\r\n", chunk.len());
                            let write_res = tokio::select! {
                                biased;
                                _ = w_cancel.cancelled() => return Ok(()),
                                r = async {
                                    write_half.write_all(prefix.as_bytes()).await?;
                                    write_half.write_all(&chunk).await?;
                                    write_half.write_all(b"\r\n").await
                                } => r,
                            };
                            if write_res.is_err() {
                                return Ok(());
                            }
                            written = written.saturating_add(chunk.len() as u64);
                        }
                    }
                    Some(StreamBodyInput::End) => {
                        saw_end = true;
                        break;
                    }
                    None => {
                        break;
                    }
                }
            }
            if let Some(cl) = expected_cl {
                if written < cl {
                    let _ = write_half.shutdown().await;
                    return Err(Some(format!(
                        "truncated request body: got {written} of {cl} bytes"
                    )));
                }
            } else if saw_end {
                let write_res = tokio::select! {
                    biased;
                    _ = w_cancel.cancelled() => return Ok(()),
                    r = write_half.write_all(b"0\r\n\r\n") => r,
                };
                if write_res.is_err() {
                    return Ok(());
                }
            } else {
                let _ = write_half.shutdown().await;
                return Err(Some("request body stream closed before END".to_string()));
            }
            let _ = write_half.flush().await;
            // Drop `body_rx` now so any trailing client frames never back-pressure the
            // DataChannel mux loop, while keeping `write_half` alive until the response
            // reader completes: dropping Tokio's `OwnedWriteHalf` calls `shutdown(SHUT_WR)`
            // (TCP FIN), which causes Hyper 1.x (`http1_half_close(false)`) to abort the
            // connection and cancel the Axum handler before sending a response.
            drop(body_rx);
            w_cancel.cancelled().await;
            drop(write_half);
            Ok(())
        });
        (Some(handle), None)
    } else {
        let _ = write_half.flush().await;
        drop(body_rx);
        (None, Some(write_half))
    };

    let read_res = read_http_response_and_stream(
        stream_id,
        req.method,
        read_half,
        dc,
        cancel,
        bytes_saved,
        touch,
    )
    .await;

    writer_cancel.cancel();
    drop(write_half_guard);
    if let Some(handle) = writer_task {
        if let Ok(Err(Some(body_err))) = handle.await {
            if read_res.is_err() {
                return Err(ProxyErr::Transport(body_err));
            }
        }
    }

    read_res
}

struct ParsedResponseHead {
    status: u16,
    headers: BTreeMap<String, String>,
    content_length: Option<u64>,
    is_chunked: bool,
}

async fn read_line_limited<R: AsyncRead + Unpin>(
    reader: &mut BufReader<R>,
    cancel: &CancellationToken,
    max_len: usize,
) -> Result<Option<String>, ProxyErr> {
    let mut line = Vec::with_capacity(128);
    loop {
        let available = tokio::select! {
            biased;
            _ = cancel.cancelled() => return Err(ProxyErr::Cancelled),
            res = reader.fill_buf() => {
                res.map_err(|e| ProxyErr::Transport(format!("loopback read failed: {e}")))?
            }
        };
        if available.is_empty() {
            if line.is_empty() {
                return Ok(None);
            }
            return Err(ProxyErr::Transport(
                "unexpected EOF in HTTP response header".to_string(),
            ));
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if line.len() + take > max_len {
                return Err(ProxyErr::Transport(
                    "HTTP response header line too long".to_string(),
                ));
            }
            line.extend_from_slice(&available[..take]);
            reader.consume(take);
            break;
        } else {
            let len = available.len();
            if line.len() + len > max_len {
                return Err(ProxyErr::Transport(
                    "HTTP response header line too long".to_string(),
                ));
            }
            line.extend_from_slice(available);
            reader.consume(len);
        }
    }
    let s = String::from_utf8_lossy(&line)
        .trim_end_matches(['\r', '\n'])
        .to_string();
    Ok(Some(s))
}

async fn read_response_head<R: AsyncRead + Unpin>(
    reader: &mut BufReader<R>,
    cancel: &CancellationToken,
) -> Result<ParsedResponseHead, ProxyErr> {
    loop {
        let Some(status_line) = read_line_limited(reader, cancel, 4096).await? else {
            return Err(ProxyErr::Transport(
                "loopback closed before HTTP status line".to_string(),
            ));
        };
        let mut parts = status_line.split_whitespace();
        let version = parts.next().unwrap_or("");
        if !version.starts_with("HTTP/1.") {
            return Err(ProxyErr::Transport(format!(
                "invalid HTTP status line: {status_line}"
            )));
        }
        let status = parts
            .next()
            .and_then(|s| s.parse::<u16>().ok())
            .ok_or_else(|| ProxyErr::Transport(format!("invalid HTTP status code: {status_line}")))?;

        let mut headers = BTreeMap::new();
        let mut content_length: Option<u64> = None;
        let mut is_chunked = false;
        let mut total_bytes = status_line.len();
        let mut line_count = 0usize;

        loop {
            let Some(line) = read_line_limited(reader, cancel, 8192).await? else {
                return Err(ProxyErr::Transport(
                    "unexpected EOF in HTTP headers".to_string(),
                ));
            };
            if line.is_empty() {
                break;
            }
            line_count += 1;
            total_bytes += line.len();
            if line_count > MAX_RESPONSE_HEADER_LINES || total_bytes > MAX_RESPONSE_HEADER_BYTES {
                return Err(ProxyErr::Transport(
                    "HTTP response headers exceed limit".to_string(),
                ));
            }
            if let Some((k, v)) = line.split_once(':') {
                let lower = k.trim().to_ascii_lowercase();
                let val = v.trim();
                if lower == "transfer-encoding" && val.to_ascii_lowercase().contains("chunked") {
                    is_chunked = true;
                } else if lower == "content-length" {
                    if let Ok(n) = val.parse::<u64>() {
                        content_length = Some(n);
                    }
                }
                if !is_hop_by_hop_response_header(&lower) {
                    headers
                        .entry(lower)
                        .and_modify(|existing: &mut String| {
                            existing.push_str(", ");
                            existing.push_str(val);
                        })
                        .or_insert_with(|| val.to_string());
                }
            }
        }

        // Skip informational 1xx responses (e.g., 100 Continue) except 101.
        if (100..200).contains(&status) && status != 101 {
            continue;
        }
        if is_chunked {
            content_length = None;
        }
        return Ok(ParsedResponseHead {
            status,
            headers,
            content_length,
            is_chunked,
        });
    }
}

async fn send_data_chunk(
    stream_id: u32,
    chunk: &[u8],
    dc: &Arc<dyn DataChannel>,
    cancel: &CancellationToken,
    bytes_saved: &Arc<AtomicU64>,
    touch: &Arc<dyn Fn() + Send + Sync>,
) -> Result<(), ProxyErr> {
    if chunk.is_empty() {
        return Ok(());
    }
    if cancel.is_cancelled() {
        return Err(ProxyErr::Cancelled);
    }
    let frame = encode_frame(stream_id, FrameType::Data, chunk);
    // `dc.send()` natively awaits `writable()` (event-driven driver wakeup when
    // outstanding bytes drop below `SEND_BUFFER_HIGH_WATERMARK`), avoiding
    // redundant core-mutex locks and sleep polling on every 16 KiB chunk.
    tokio::select! {
        biased;
        _ = cancel.cancelled() => return Err(ProxyErr::Cancelled),
        res = dc.send(frame) => {
            res.map_err(|_| ProxyErr::ChannelClosed)?;
        }
    }
    bytes_saved.fetch_add(chunk.len() as u64, Ordering::Relaxed);
    touch();
    Ok(())
}

async fn read_http_response_and_stream<R: AsyncRead + Unpin>(
    stream_id: u32,
    method: &str,
    read_half: R,
    dc: &Arc<dyn DataChannel>,
    cancel: &CancellationToken,
    bytes_saved: &Arc<AtomicU64>,
    touch: &Arc<dyn Fn() + Send + Sync>,
) -> Result<(), ProxyErr> {
    let mut reader = BufReader::with_capacity(128 * 1024, read_half);
    let head = read_response_head(&mut reader, cancel).await?;
    touch();

    let head_frame = encode_head_frame(stream_id, head.status, head.headers);
    tokio::select! {
        biased;
        _ = cancel.cancelled() => return Err(ProxyErr::Cancelled),
        res = dc.send(head_frame) => {
            res.map_err(|_| ProxyErr::ChannelClosed)?;
        }
    }

    let has_no_body = method == "HEAD"
        || head.status == 204
        || head.status == 304
        || (100..200).contains(&head.status);

    if !has_no_body {
        let mut buf = vec![0u8; MAX_DATA_CHUNK_BYTES];
        if head.is_chunked {
            loop {
                let Some(size_line) = read_line_limited(&mut reader, cancel, 1024).await? else {
                    return Err(ProxyErr::Transport(
                        "unexpected EOF in chunked body".to_string(),
                    ));
                };
                let hex_part = size_line.split(';').next().unwrap_or("").trim();
                let mut remaining = usize::from_str_radix(hex_part, 16).map_err(|_| {
                    ProxyErr::Transport(format!("invalid chunk size: {size_line}"))
                })?;
                if remaining == 0 {
                    // Drain optional trailer lines until empty line.
                    loop {
                        match read_line_limited(&mut reader, cancel, 4096).await? {
                            Some(line) if line.is_empty() => break,
                            Some(_) => continue,
                            None => break,
                        }
                    }
                    break;
                }
                while remaining > 0 {
                    let want = remaining.min(MAX_DATA_CHUNK_BYTES);
                    let n = tokio::select! {
                        biased;
                        _ = cancel.cancelled() => return Err(ProxyErr::Cancelled),
                        res = reader.read(&mut buf[..want]) => {
                            res.map_err(|e| ProxyErr::Transport(format!("chunked read failed: {e}")))?
                        }
                    };
                    if n == 0 {
                        return Err(ProxyErr::Transport(
                            "unexpected EOF inside chunk payload".to_string(),
                        ));
                    }
                    send_data_chunk(stream_id, &buf[..n], dc, cancel, bytes_saved, touch).await?;
                    remaining -= n;
                }
                // Consume trailing CRLF after each chunk.
                let mut crlf = [0u8; 2];
                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => return Err(ProxyErr::Cancelled),
                    res = reader.read_exact(&mut crlf) => {
                        res.map_err(|e| ProxyErr::Transport(format!("chunk trailer read failed: {e}")))?;
                    }
                }
            }
        } else if let Some(mut remaining) = head.content_length {
            while remaining > 0 {
                let want = (remaining as usize).min(MAX_DATA_CHUNK_BYTES);
                let n = tokio::select! {
                    biased;
                    _ = cancel.cancelled() => return Err(ProxyErr::Cancelled),
                    res = reader.read(&mut buf[..want]) => {
                        res.map_err(|e| ProxyErr::Transport(format!("body read failed: {e}")))?
                    }
                };
                if n == 0 {
                    return Err(ProxyErr::Transport(
                        "unexpected EOF before content-length".to_string(),
                    ));
                }
                send_data_chunk(stream_id, &buf[..n], dc, cancel, bytes_saved, touch).await?;
                remaining -= n as u64;
            }
        } else {
            loop {
                let n = tokio::select! {
                    biased;
                    _ = cancel.cancelled() => return Err(ProxyErr::Cancelled),
                    res = reader.read(&mut buf) => {
                        res.map_err(|e| ProxyErr::Transport(format!("body read failed: {e}")))?
                    }
                };
                if n == 0 {
                    break;
                }
                send_data_chunk(stream_id, &buf[..n], dc, cancel, bytes_saved, touch).await?;
            }
        }
    }

    let end_frame = encode_frame(stream_id, FrameType::End, &[]);
    tokio::select! {
        biased;
        _ = cancel.cancelled() => return Err(ProxyErr::Cancelled),
        res = dc.send(end_frame) => {
            res.map_err(|_| ProxyErr::ChannelClosed)?;
        }
    }
    touch();
    Ok(())
}
