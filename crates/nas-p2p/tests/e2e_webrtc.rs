//! End-to-end Tokio loopback WebRTC `PeerConnection` <-> `P2pManager` tests.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use nas_p2p::protocol::{
    decode_frame, encode_frame, Frame, FrameType, HeadPayload, OpenPayload, DATA_CHANNEL_LABEL,
    FRAME_HEADER_LEN, MAX_DATA_CHUNK_BYTES, MAX_OUTGOING_MESSAGE_BYTES,
};
use nas_p2p::{P2pManager, MAX_CONCURRENT_SESSIONS};
use rtc_ice::mdns::MulticastDnsMode;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;
use webrtc::data_channel::{DataChannel, DataChannelEvent, RTCDataChannelInit};
use webrtc::peer_connection::{
    PeerConnection, PeerConnectionBuilder, PeerConnectionEventHandler, RTCConfigurationBuilder,
    RTCIceGatheringState, RTCSessionDescription, SettingEngineBuilder,
};

struct ClientHandler {
    gather_notify: Arc<Notify>,
}

#[async_trait::async_trait]
impl PeerConnectionEventHandler for ClientHandler {
    async fn on_ice_gathering_state_change(&self, state: RTCIceGatheringState) {
        if state == RTCIceGatheringState::Complete {
            self.gather_notify.notify_waiters();
        }
    }
}

async fn recv_frame_for_stream(
    dc: &Arc<dyn DataChannel>,
    target_stream: u32,
    pending: &mut Vec<Frame>,
) -> Frame {
    if let Some(pos) = pending.iter().position(|f| f.stream_id == target_stream) {
        return pending.remove(pos);
    }
    loop {
        let ev = tokio::time::timeout(Duration::from_secs(10), dc.poll())
            .await
            .expect("timed out waiting for DataChannel event")
            .expect("DataChannel closed unexpectedly");
        if let DataChannelEvent::OnMessage(msg) = ev {
            assert!(
                msg.data.len() <= MAX_OUTGOING_MESSAGE_BYTES,
                "outgoing server DataChannel message exceeded 16 KiB: {} bytes",
                msg.data.len()
            );
            let frame = decode_frame(&msg.data).expect("valid server frame");
            if frame.stream_id == target_stream {
                return frame;
            }
            pending.push(frame);
        }
    }
}

async fn build_loopback_client_offer() -> (Arc<dyn PeerConnection>, Arc<dyn DataChannel>, String) {
    let gather_notify = Arc::new(Notify::new());
    let setting_engine = SettingEngineBuilder::new()
        .with_multicast_dns_mode(MulticastDnsMode::Disabled)
        .build();
    let pc = PeerConnectionBuilder::new()
        .with_configuration(RTCConfigurationBuilder::new().build())
        .with_setting_engine(setting_engine)
        .with_handler(Arc::new(ClientHandler {
            gather_notify: Arc::clone(&gather_notify),
        }))
        .with_udp_addrs(vec!["127.0.0.1:0".to_string()])
        .with_dedicated_reactor_pool_size(0)
        .build()
        .await
        .expect("build client PeerConnection");
    let pc: Arc<dyn PeerConnection> = Arc::new(pc);

    let dc = pc
        .create_data_channel(
            DATA_CHANNEL_LABEL,
            Some(RTCDataChannelInit {
                ordered: true,
                ..Default::default()
            }),
        )
        .await
        .expect("create nas-data channel");

    let offer = pc.create_offer(None).await.expect("create offer");
    let waiter = gather_notify.notified();
    tokio::pin!(waiter);
    waiter.as_mut().enable();
    pc.set_local_description(offer)
        .await
        .expect("set local offer");
    let _ = tokio::time::timeout(Duration::from_millis(800), waiter).await;
    let local = pc
        .local_description()
        .await
        .expect("local offer description");
    (pc, dc, local.sdp)
}

async fn spawn_mock_loopback_http_server(
    slow_aborted: Arc<AtomicBool>,
    expected_cookie: String,
    expected_blob: Vec<u8>,
) -> (u16, CancellationToken) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let stop = CancellationToken::new();
    let stop_clone = stop.clone();

    tokio::spawn(async move {
        loop {
            let accept_res = tokio::select! {
                _ = stop_clone.cancelled() => break,
                r = listener.accept() => r,
            };
            let Ok((socket, _)) = accept_res else { break; };
            let slow_aborted = Arc::clone(&slow_aborted);
            let expected_cookie = expected_cookie.clone();
            let expected_blob = expected_blob.clone();
            tokio::spawn(async move {
                let mut reader = BufReader::new(socket);
                let mut req_line = String::new();
                if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
                    return;
                }
                let mut parts = req_line.split_whitespace();
                let method = parts.next().unwrap_or("").to_string();
                let path = parts.next().unwrap_or("").to_string();

                let mut headers = BTreeMap::new();
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                        break;
                    }
                    let trimmed = line.trim_end_matches(['\r', '\n']);
                    if trimmed.is_empty() {
                        break;
                    }
                    if let Some((k, v)) = trimmed.split_once(':') {
                        headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
                    }
                }

                // Security assertions: server injects authenticated cookie & X-NASDroid-P2P,
                // and strips caller-spoofed tunnel/relay headers.
                let auth_ok = headers.get("cookie").map(|s| s.as_str()) == Some(expected_cookie.as_str())
                    && headers.get("x-nasdroid-p2p").map(|s| s.as_str()) == Some("1")
                    && !headers.contains_key("x-nasdroid-tunnel")
                    && !headers.contains_key("x-nasdroid-relay");

                if !auth_ok {
                    let mut sock = reader.into_inner();
                    let _ = sock
                        .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 11\r\nConnection: close\r\n\r\nheader-fail")
                        .await;
                    return;
                }

                match (method.as_str(), path.as_str()) {
                    ("GET", "/api/blob") => {
                        let mut sock = reader.into_inner();
                        let head = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nX-Test-Echo: ok\r\nConnection: close\r\n\r\n",
                            expected_blob.len()
                        );
                        let _ = sock.write_all(head.as_bytes()).await;
                        let _ = sock.write_all(&expected_blob).await;
                        let _ = sock.flush().await;
                    }
                    ("HEAD", "/api/blob") => {
                        let mut sock = reader.into_inner();
                        let head = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            expected_blob.len()
                        );
                        let _ = sock.write_all(head.as_bytes()).await;
                        let _ = sock.flush().await;
                    }
                    ("GET", "/api/chunked") => {
                        let mut sock = reader.into_inner();
                        let resp = concat!(
                            "HTTP/1.1 200 OK\r\n",
                            "Content-Type: text/plain\r\n",
                            "Transfer-Encoding: chunked\r\n",
                            "Connection: close\r\n\r\n",
                            "6\r\nhello-\r\n",
                            "7\r\nchunked\r\n",
                            "0\r\n\r\n"
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                        let _ = sock.flush().await;
                    }
                    ("PUT", "/api/upload") => {
                        let body = if headers
                            .get("transfer-encoding")
                            .map(|v| v.to_ascii_lowercase().contains("chunked"))
                            .unwrap_or(false)
                        {
                            let mut out = Vec::new();
                            loop {
                                let mut sz_line = String::new();
                                if reader.read_line(&mut sz_line).await.unwrap_or(0) == 0 {
                                    break;
                                }
                                let n = usize::from_str_radix(sz_line.trim(), 16).unwrap_or(0);
                                if n == 0 {
                                    let mut crlf = [0u8; 2];
                                    let _ = reader.read_exact(&mut crlf).await;
                                    break;
                                }
                                let mut chunk = vec![0u8; n];
                                if reader.read_exact(&mut chunk).await.is_err() {
                                    break;
                                }
                                out.extend_from_slice(&chunk);
                                let mut crlf = [0u8; 2];
                                let _ = reader.read_exact(&mut crlf).await;
                            }
                            out
                        } else {
                            let cl = headers
                                .get("content-length")
                                .and_then(|s| s.parse::<usize>().ok())
                                .unwrap_or(0);
                            let mut buf = vec![0u8; cl];
                            let _ = reader.read_exact(&mut buf).await;
                            buf
                        };
                        let checksum: u64 = body.iter().map(|&b| b as u64).sum();
                        let resp_body =
                            format!(r#"{{"received":{},"sum":{}}}"#, body.len(), checksum);
                        let mut sock = reader.into_inner();
                        let head = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            resp_body.len()
                        );
                        let _ = sock.write_all(head.as_bytes()).await;
                        let _ = sock.write_all(resp_body.as_bytes()).await;
                        let _ = sock.flush().await;
                    }
                    ("GET", "/api/slow-stream") => {
                        let mut sock = reader.into_inner();
                        let total = 32 * 1024 * 1024usize;
                        let head = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {total}\r\nConnection: close\r\n\r\n"
                        );
                        if sock.write_all(head.as_bytes()).await.is_err() {
                            slow_aborted.store(true, Ordering::Release);
                            return;
                        }
                        let chunk = vec![0xABu8; 16 * 1024];
                        let mut sent = 0usize;
                        while sent < total {
                            if sock.write_all(&chunk).await.is_err() {
                                slow_aborted.store(true, Ordering::Release);
                                return;
                            }
                            sent += chunk.len();
                            tokio::time::sleep(Duration::from_millis(10)).await;
                        }
                    }
                    _ => {
                        let mut sock = reader.into_inner();
                        let _ = sock
                            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\nConnection: close\r\n\r\nnot-found")
                            .await;
                    }
                }
            });
        }
    });

    (port, stop)
}

#[tokio::test]
async fn e2e_loopback_webrtc_get_put_chunked_cancel_security_and_bytes_saved() {
    let expected_cookie = "nas_web_session=secret-p2p-tok".to_string();
    let expected_blob: Vec<u8> = (0..(64 * 1024)).map(|i| ((i * 31) & 0xff) as u8).collect();
    let slow_aborted = Arc::new(AtomicBool::new(false));

    let (http_port, http_stop) = spawn_mock_loopback_http_server(
        Arc::clone(&slow_aborted),
        expected_cookie.clone(),
        expected_blob.clone(),
    )
    .await;

    let mgr_stop = CancellationToken::new();
    let manager = P2pManager::with_options(
        mgr_stop.clone(),
        vec!["127.0.0.1:0".to_string()],
        Duration::from_millis(800),
    );

    let (client_pc, client_dc, offer_sdp) = build_loopback_client_offer().await;

    let answer = manager
        .handle_offer(http_port, Some(expected_cookie.clone()), offer_sdp, vec![])
        .await
        .expect("handle_offer succeeds");
    assert_eq!(answer.session_id.len(), 24);
    assert!(answer.sdp.contains("m=application"));

    let remote_answer =
        RTCSessionDescription::answer(answer.sdp).expect("valid answer SDP");
    client_pc
        .set_remote_description(remote_answer)
        .await
        .expect("client sets remote answer");

    // Wait for client DataChannel to open.
    loop {
        let ev = tokio::time::timeout(Duration::from_secs(10), client_dc.poll())
            .await
            .expect("timed out waiting for DataChannel OnOpen")
            .expect("client DC closed before opening");
        if matches!(ev, DataChannelEvent::OnOpen) {
            break;
        }
    }

    // Give server DataChannel task a brief moment to register active session.
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(manager.active_sessions(), 1);

    let mut pending = Vec::new();

    // 1. GET /api/blob (64 KiB, with spoofed headers that must be stripped by server!)
    let mut spoof_hdrs = BTreeMap::new();
    spoof_hdrs.insert("Cookie".to_string(), "nas_web_session=evil".to_string());
    spoof_hdrs.insert("Host".to_string(), "evil.attacker.test".to_string());
    spoof_hdrs.insert("X-NASDroid-Tunnel".to_string(), "1".to_string());
    spoof_hdrs.insert("X-NASDroid-Relay".to_string(), "official".to_string());
    let open_get = serde_json::to_vec(&OpenPayload {
        m: "GET".to_string(),
        p: "/api/blob".to_string(),
        h: spoof_hdrs,
    })
    .unwrap();
    client_dc
        .send(encode_frame(1, FrameType::Open, &open_get))
        .await
        .unwrap();

    let head_frame = recv_frame_for_stream(&client_dc, 1, &mut pending).await;
    assert_eq!(head_frame.frame_type, FrameType::Head);
    let head: HeadPayload = serde_json::from_slice(&head_frame.payload).unwrap();
    assert_eq!(head.s, 200);
    assert_eq!(head.h.get("x-test-echo").map(String::as_str), Some("ok"));

    let mut got_blob = Vec::new();
    let mut data_chunks = 0usize;
    loop {
        let f = recv_frame_for_stream(&client_dc, 1, &mut pending).await;
        match f.frame_type {
            FrameType::Data => {
                assert!(f.payload.len() <= MAX_DATA_CHUNK_BYTES);
                assert!(f.payload.len() + FRAME_HEADER_LEN <= MAX_OUTGOING_MESSAGE_BYTES);
                data_chunks += 1;
                got_blob.extend_from_slice(&f.payload);
            }
            FrameType::End => break,
            other => panic!("unexpected frame on GET stream 1: {other:?}"),
        }
    }
    assert_eq!(got_blob, expected_blob);
    assert!(data_chunks >= 4, "64 KiB blob must be chunked into <=16 KiB frames");

    // 1b. HEAD /api/blob -> 200 with Content-Length and zero DATA frames before END
    let open_head = serde_json::to_vec(&OpenPayload {
        m: "HEAD".to_string(),
        p: "/api/blob".to_string(),
        h: BTreeMap::new(),
    })
    .unwrap();
    client_dc
        .send(encode_frame(11, FrameType::Open, &open_head))
        .await
        .unwrap();
    let head11 = recv_frame_for_stream(&client_dc, 11, &mut pending).await;
    let head11_parsed: HeadPayload = serde_json::from_slice(&head11.payload).unwrap();
    assert_eq!(head11_parsed.s, 200);
    assert_eq!(
        head11_parsed.h.get("content-length").map(String::as_str),
        Some(expected_blob.len().to_string().as_str())
    );
    let end11 = recv_frame_for_stream(&client_dc, 11, &mut pending).await;
    assert_eq!(end11.frame_type, FrameType::End);

    // 2. GET /api/chunked -> verifies Transfer-Encoding: chunked is dechunked & stripped
    let open_chunked = serde_json::to_vec(&OpenPayload {
        m: "GET".to_string(),
        p: "/api/chunked".to_string(),
        h: BTreeMap::new(),
    })
    .unwrap();
    client_dc
        .send(encode_frame(2, FrameType::Open, &open_chunked))
        .await
        .unwrap();
    let head2 = recv_frame_for_stream(&client_dc, 2, &mut pending).await;
    let head2_parsed: HeadPayload = serde_json::from_slice(&head2.payload).unwrap();
    assert_eq!(head2_parsed.s, 200);
    assert!(!head2_parsed.h.contains_key("transfer-encoding"));
    let mut chunked_body = Vec::new();
    loop {
        let f = recv_frame_for_stream(&client_dc, 2, &mut pending).await;
        match f.frame_type {
            FrameType::Data => chunked_body.extend_from_slice(&f.payload),
            FrameType::End => break,
            other => panic!("unexpected frame on chunked stream: {other:?}"),
        }
    }
    assert_eq!(chunked_body, b"hello-chunked");

    // 3. PUT /api/upload with explicit Content-Length (48 KiB uploaded across <= 16 KiB frames)
    let upload_payload: Vec<u8> = (0..(48 * 1024)).map(|i| ((i * 17 + 5) & 0xff) as u8).collect();
    let expected_sum: u64 = upload_payload.iter().map(|&b| b as u64).sum();
    let mut put_hdrs = BTreeMap::new();
    put_hdrs.insert("content-length".to_string(), upload_payload.len().to_string());
    put_hdrs.insert(
        "content-type".to_string(),
        "application/octet-stream".to_string(),
    );
    let open_put = serde_json::to_vec(&OpenPayload {
        m: "PUT".to_string(),
        p: "/api/upload".to_string(),
        h: put_hdrs,
    })
    .unwrap();
    client_dc
        .send(encode_frame(3, FrameType::Open, &open_put))
        .await
        .unwrap();
    for chunk in upload_payload.chunks(16_384) {
        client_dc
            .send(encode_frame(3, FrameType::Data, chunk))
            .await
            .unwrap();
    }
    client_dc
        .send(encode_frame(3, FrameType::End, &[]))
        .await
        .unwrap();

    let head3 = recv_frame_for_stream(&client_dc, 3, &mut pending).await;
    let head3_parsed: HeadPayload = serde_json::from_slice(&head3.payload).unwrap();
    assert_eq!(head3_parsed.s, 200);
    let mut put_resp_body = Vec::new();
    loop {
        let f = recv_frame_for_stream(&client_dc, 3, &mut pending).await;
        match f.frame_type {
            FrameType::Data => put_resp_body.extend_from_slice(&f.payload),
            FrameType::End => break,
            other => panic!("unexpected frame on PUT stream 3: {other:?}"),
        }
    }
    let put_json: serde_json::Value = serde_json::from_slice(&put_resp_body).unwrap();
    assert_eq!(put_json["received"], upload_payload.len());
    assert_eq!(put_json["sum"], expected_sum);

    // 4. PUT /api/upload WITHOUT Content-Length (uses chunked transfer on loopback!)
    let open_put_chunked = serde_json::to_vec(&OpenPayload {
        m: "PUT".to_string(),
        p: "/api/upload".to_string(),
        h: BTreeMap::new(),
    })
    .unwrap();
    client_dc
        .send(encode_frame(4, FrameType::Open, &open_put_chunked))
        .await
        .unwrap();
    client_dc
        .send(encode_frame(4, FrameType::Data, b"part1-"))
        .await
        .unwrap();
    client_dc
        .send(encode_frame(4, FrameType::Data, b"part2"))
        .await
        .unwrap();
    client_dc
        .send(encode_frame(4, FrameType::End, &[]))
        .await
        .unwrap();
    let head4 = recv_frame_for_stream(&client_dc, 4, &mut pending).await;
    assert_eq!(
        serde_json::from_slice::<HeadPayload>(&head4.payload)
            .unwrap()
            .s,
        200
    );
    let mut put4_body = Vec::new();
    loop {
        let f = recv_frame_for_stream(&client_dc, 4, &mut pending).await;
        match f.frame_type {
            FrameType::Data => put4_body.extend_from_slice(&f.payload),
            FrameType::End => break,
            other => panic!("unexpected frame on chunked PUT stream 4: {other:?}"),
        }
    }
    let put4_json: serde_json::Value = serde_json::from_slice(&put4_body).unwrap();
    assert_eq!(put4_json["received"], 11);

    // 5. Security check: forbidden path returns 0x06 ERROR directly
    let open_bad = serde_json::to_vec(&OpenPayload {
        m: "GET".to_string(),
        p: "/api/../etc/passwd".to_string(),
        h: BTreeMap::new(),
    })
    .unwrap();
    client_dc
        .send(encode_frame(5, FrameType::Open, &open_bad))
        .await
        .unwrap();
    let err_frame = recv_frame_for_stream(&client_dc, 5, &mut pending).await;
    assert_eq!(err_frame.frame_type, FrameType::Error);

    // 6. CANCEL abort on slow stream drops loopback TCP socket promptly
    let open_slow = serde_json::to_vec(&OpenPayload {
        m: "GET".to_string(),
        p: "/api/slow-stream".to_string(),
        h: BTreeMap::new(),
    })
    .unwrap();
    client_dc
        .send(encode_frame(6, FrameType::Open, &open_slow))
        .await
        .unwrap();
    let slow_head = recv_frame_for_stream(&client_dc, 6, &mut pending).await;
    assert_eq!(slow_head.frame_type, FrameType::Head);
    let slow_first_data = recv_frame_for_stream(&client_dc, 6, &mut pending).await;
    assert_eq!(slow_first_data.frame_type, FrameType::Data);

    client_dc
        .send(encode_frame(6, FrameType::Cancel, &[]))
        .await
        .unwrap();

    // Poll briefly until server observes broken pipe / reset on loopback TCP.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while !slow_aborted.load(Ordering::Acquire) && tokio::time::Instant::now() < deadline {
        let _ = tokio::time::timeout(Duration::from_millis(50), client_dc.poll()).await;
    }
    assert!(
        slow_aborted.load(Ordering::Acquire),
        "0x05 CANCEL must drop loopback TcpStream promptly"
    );

    // 7. Verify bytes_saved accounts for both RX (PUT uploads) and TX (GET downloads)
    let min_expected_saved = (expected_blob.len() + upload_payload.len() + 13 + 11) as u64;
    let saved = manager.bytes_saved();
    assert!(
        saved >= min_expected_saved,
        "expected p2p_bytes_saved >= {min_expected_saved}, got {saved}"
    );

    // 8. Close session cleanly
    assert!(manager.close_session(&answer.session_id).await);
    assert_eq!(manager.active_sessions(), 0);
    assert_eq!(manager.session_count(), 0);

    let _ = client_pc.close().await;
    manager.shutdown_all().await;
    http_stop.cancel();
}

#[tokio::test]
async fn p2p_manager_enforces_max_concurrent_sessions_and_shutdown() {
    let stop = CancellationToken::new();
    let manager = P2pManager::with_options(
        stop.clone(),
        vec!["127.0.0.1:0".to_string()],
        Duration::from_millis(200),
    );

    let mut clients = Vec::new();
    let mut session_ids = Vec::new();
    for _ in 0..(MAX_CONCURRENT_SESSIONS + 2) {
        let (pc, _dc, offer) = build_loopback_client_offer().await;
        let ans = manager
            .handle_offer(8080, None, offer, vec![])
            .await
            .expect("offer accepted");
        session_ids.push(ans.session_id);
        clients.push(pc);
    }

    assert_eq!(
        manager.session_count(),
        MAX_CONCURRENT_SESSIONS,
        "manager must evict oldest idle sessions when exceeding max {MAX_CONCURRENT_SESSIONS}"
    );

    // First evicted session should no longer be found for trickle ICE.
    let res = manager
        .add_ice_candidate(&session_ids[0], "".to_string(), None, None)
        .await;
    assert!(res.is_err(), "oldest session must have been evicted");

    // Empty end-of-candidates trickle on an active session succeeds cleanly.
    let last_id = session_ids.last().unwrap();
    manager
        .add_ice_candidate(last_id, "".to_string(), None, None)
        .await
        .expect("end-of-candidates is a no-op");

    manager.shutdown_all().await;
    assert_eq!(manager.session_count(), 0);
    assert_eq!(manager.active_sessions(), 0);
    for pc in clients {
        let _ = pc.close().await;
    }
}

#[tokio::test]
async fn e2e_webrtc_forwards_signaling_client_ip_and_strips_spoofed_headers() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_port = listener.local_addr().unwrap().port();
    let stop = CancellationToken::new();
    let srv_stop = stop.child_token();

    let captured_headers: Arc<std::sync::Mutex<Vec<String>>> = Arc::new(std::sync::Mutex::new(Vec::new()));
    let captured_ref = Arc::clone(&captured_headers);
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = srv_stop.cancelled() => break,
                accepted = listener.accept() => {
                    let Ok((sock, _)) = accepted else { break; };
                    let cap = Arc::clone(&captured_ref);
                    tokio::spawn(async move {
                        let mut reader = BufReader::new(sock);
                        let mut line = String::new();
                        let mut hdrs = Vec::new();
                        loop {
                            line.clear();
                            if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                                break;
                            }
                            if line == "\r\n" || line == "\n" {
                                break;
                            }
                            hdrs.push(line.trim_end().to_string());
                        }
                        *cap.lock().unwrap() = hdrs;
                        let mut sock = reader.into_inner();
                        let _ = sock
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                            .await;
                    });
                }
            }
        }
    });

    let mgr_stop = stop.child_token();
    let manager = P2pManager::with_options(
        mgr_stop,
        vec!["127.0.0.1:0".to_string()],
        Duration::from_millis(800),
    );
    let (client_pc, client_dc, offer_sdp) = build_loopback_client_offer().await;
    let answer = manager
        .handle_offer_with_client_ip(
            http_port,
            None,
            Some("203.0.113.55".to_string()),
            offer_sdp,
            vec![],
        )
        .await
        .expect("handle_offer_with_client_ip succeeds");
    client_pc
        .set_remote_description(RTCSessionDescription::answer(answer.sdp).unwrap())
        .await
        .unwrap();

    loop {
        let ev = tokio::time::timeout(Duration::from_secs(10), client_dc.poll())
            .await
            .expect("timed out waiting for OnOpen")
            .expect("DC closed");
        if matches!(ev, DataChannelEvent::OnOpen) {
            break;
        }
    }

    let mut hdrs = BTreeMap::new();
    hdrs.insert("X-Forwarded-For".to_string(), "1.2.3.4".to_string());
    hdrs.insert("X-Real-IP".to_string(), "5.6.7.8".to_string());
    hdrs.insert("Forwarded".to_string(), "for=9.9.9.9".to_string());
    hdrs.insert("CF-Connecting-IP".to_string(), "8.8.8.8".to_string());
    hdrs.insert("X-NASDroid-Tunnel".to_string(), "1".to_string());
    let open = serde_json::to_vec(&OpenPayload {
        m: "GET".to_string(),
        p: "/api/status".to_string(),
        h: hdrs,
    })
    .unwrap();
    client_dc
        .send(encode_frame(1, FrameType::Open, &open))
        .await
        .unwrap();
    client_dc
        .send(encode_frame(1, FrameType::End, &[]))
        .await
        .unwrap();

    let mut pending = Vec::new();
    let head = recv_frame_for_stream(&client_dc, 1, &mut pending).await;
    assert_eq!(head.frame_type, FrameType::Head);
    let head_json: HeadPayload = serde_json::from_slice(&head.payload).unwrap();
    assert_eq!(head_json.s, 200);

    let seen: Vec<String> = captured_headers
        .lock()
        .unwrap()
        .iter()
        .map(|h| h.to_ascii_lowercase())
        .collect();
    assert!(seen.iter().any(|h| h == "x-nasdroid-p2p: 1"), "missing P2P header: {seen:?}");
    assert!(
        seen.iter().any(|h| h == "x-forwarded-for: 203.0.113.55"),
        "expected forwarded client IP 203.0.113.55: {seen:?}"
    );
    assert!(
        seen.iter().any(|h| h == "x-real-ip: 203.0.113.55"),
        "expected x-real-ip 203.0.113.55: {seen:?}"
    );
    for forbidden in ["1.2.3.4", "5.6.7.8", "9.9.9.9", "8.8.8.8", "x-nasdroid-tunnel"] {
        assert!(
            !seen.iter().any(|h| h.contains(forbidden)),
            "spoofed `{forbidden}` leaked into loopback request: {seen:?}"
        );
    }

    let _ = client_pc.close().await;
    manager.shutdown_all().await;
    stop.cancel();
}
